use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::Path;
use std::process::Command as ProcessCommand;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};

use netmon::collect::{Collector, RawSnapshot, SshCollector};
use netmon::config::Config;
use netmon::enrich::{AsnTable, Enricher, OuiTable};
use netmon::identity::{Device, IdentityIndex};
use netmon::parse::{parse_arp, parse_dhcpd_conf, parse_leases, parse_states};
use netmon::report::{build_summary, render, render_devices, render_history, DeviceFlows};
use netmon::store::{DeviceRow, Store};
use netmon::types::VlanId;

#[derive(Parser)]
#[command(name = "netmon", about = "Summarize WAN connections made by internal network devices")]
struct Cli {
    /// Path to a config file (defaults: ./netmon.toml, ~/.config/netmon/config.toml).
    #[arg(long, global = true)]
    config: Option<String>,
    /// Router host to SSH into (overrides config; default "asbestos").
    #[arg(long, global = true)]
    host: Option<String>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Take one snapshot and print the WAN-connection summary (the default).
    Snapshot(SnapshotArgs),
    /// Re-take a snapshot on an interval until interrupted.
    Watch(WatchArgs),
    /// List every device ever recorded, from the history database.
    Devices,
    /// Show a device's destination history from the database (no SSH).
    History(HistoryArgs),
    /// Download the offline enrichment data (ip2asn table and OUI table).
    UpdateData,
}

#[derive(clap::Args)]
struct HistoryArgs {
    /// Device to show: an IP, hostname, or MAC. Omit for all devices.
    device: Option<String>,
    /// Only include observations newer than this (e.g. 12h, 7d, 2w; "all" for no limit).
    #[arg(long, default_value = "30d")]
    since: String,
}

#[derive(clap::Args, Default)]
struct SnapshotArgs {
    /// Include devices that are normally hidden by the ignore list.
    #[arg(long)]
    all: bool,
    /// Don't append this snapshot to the history database.
    #[arg(long)]
    no_store: bool,
}

#[derive(clap::Args)]
struct WatchArgs {
    /// Seconds between snapshots.
    #[arg(long, default_value_t = 30)]
    interval: u64,
    #[arg(long)]
    all: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let cfg = Config::load(cli.config.as_deref())?;
    let host = cli.host.clone().unwrap_or_else(|| cfg.host());

    match cli.command {
        None => run_snapshot(&cfg, &host, &SnapshotArgs::default()),
        Some(Command::Snapshot(args)) => run_snapshot(&cfg, &host, &args),
        Some(Command::Watch(args)) => run_watch(&cfg, &host, &args),
        Some(Command::Devices) => run_devices(&cfg),
        Some(Command::History(args)) => run_history(&cfg, &args),
        Some(Command::UpdateData) => update_data(&cfg),
    }
}

fn collector_for(cfg: &Config, host: &str) -> SshCollector {
    let mut c = SshCollector::new(host.to_owned());
    if let Some(p) = &cfg.leases_path {
        c.leases_path = p.clone();
    }
    if let Some(p) = &cfg.dhcpd_conf_path {
        c.dhcpd_conf_path = p.clone();
    }
    c
}

fn run_snapshot(cfg: &Config, host: &str, args: &SnapshotArgs) -> Result<()> {
    let raw = collector_for(cfg, host).collect()?;
    let summary = summarize(&raw);

    let mut store = Store::open(&cfg.db_path())?;
    let now = chrono::Utc::now().timestamp();
    if !args.no_store {
        store.record_snapshot(now, &summary)?;
    }

    // Split visible vs ignored; only visible destinations get enriched.
    let mut visible = Vec::new();
    let mut ignored = 0usize;
    for dev in summary {
        if !args.all && cfg.ignored(&dev.device).is_some() {
            ignored += 1;
        } else {
            visible.push(dev);
        }
    }

    let dest_ips: BTreeSet<IpAddr> = visible
        .iter()
        .flat_map(|d| d.dests.iter().map(|x| x.dest_ip))
        .collect();

    let asn = AsnTable::load(&cfg.asn_path()).ok();
    let oui = OuiTable::load(&cfg.oui_path()).ok();
    let enricher = Enricher::new(&store, asn.as_ref(), now, cfg.dns_ttl_secs());
    let enrichment = enricher.enrich(&dest_ips)?;

    let flow_count: usize = visible.iter().map(|d| d.dests.len()).sum();
    println!(
        "{} WAN flows across {} devices\n",
        flow_count,
        visible.len()
    );
    println!("{}", render(&visible, &enrichment, oui.as_ref()));
    if ignored > 0 {
        println!("\n{ignored} ignored device(s) hidden — pass --all to show.");
    }
    warn_if_missing_data(cfg, asn.is_some(), oui.is_some());
    Ok(())
}

fn run_watch(cfg: &Config, host: &str, args: &WatchArgs) -> Result<()> {
    let snap = SnapshotArgs { all: args.all, no_store: false };
    loop {
        let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
        println!("\n=== {ts} ===");
        if let Err(e) = run_snapshot(cfg, host, &snap) {
            eprintln!("snapshot failed: {e:#}");
        }
        std::thread::sleep(std::time::Duration::from_secs(args.interval));
    }
}

fn run_devices(cfg: &Config) -> Result<()> {
    let store = Store::open(&cfg.db_path())?;
    let rows = store.device_roster()?;
    if rows.is_empty() {
        println!("No devices recorded yet — run `netmon snapshot` first.");
        return Ok(());
    }
    let now = chrono::Utc::now().timestamp();
    let is_ignored = |row: &DeviceRow| {
        device_from_row(row)
            .map(|d| cfg.ignored(&d).is_some())
            .unwrap_or(false)
    };
    println!("{} device(s) recorded\n", rows.len());
    println!("{}", render_devices(&rows, is_ignored, now));
    Ok(())
}

fn run_history(cfg: &Config, args: &HistoryArgs) -> Result<()> {
    let store = Store::open(&cfg.db_path())?;
    let now = chrono::Utc::now().timestamp();
    let since_ts = match args.since.trim() {
        "all" | "0" => 0,
        s => now - parse_duration(s)?,
    };

    let rows = match &args.device {
        Some(selector) => {
            let ips = store.resolve_device(selector)?;
            if ips.is_empty() {
                bail!("no device in history matching {selector:?}");
            }
            let mut all = Vec::new();
            for ip in &ips {
                all.extend(store.device_history(Some(ip), since_ts)?);
            }
            all
        }
        None => store.device_history(None, since_ts)?,
    };

    if rows.is_empty() {
        println!("No matching history in the selected window.");
        return Ok(());
    }
    println!("{}", render_history(&rows, now));
    Ok(())
}

fn device_from_row(row: &DeviceRow) -> Option<Device> {
    Some(Device {
        ip: row.ip.parse().ok()?,
        mac: row.mac.as_deref().and_then(|m| m.parse().ok()),
        hostname: row.hostname.clone(),
        vlan: row.vlan.map(|v| VlanId(v as u16)),
    })
}

/// Parse a duration like `45s`, `12h`, `7d`, `2w` (bare number = seconds).
fn parse_duration(s: &str) -> Result<i64> {
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let n: i64 = num.parse().with_context(|| format!("invalid duration {s:?}"))?;
    let mult = match unit {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 604_800,
        other => bail!("unknown duration unit {other:?} (use s/m/h/d/w or 'all')"),
    };
    Ok(n * mult)
}

fn summarize(raw: &RawSnapshot) -> Vec<DeviceFlows> {
    let flows = parse_states(&raw.pf_states);
    let arp = parse_arp(&raw.arp);
    let leases = parse_leases(&raw.leases);
    let statics = parse_dhcpd_conf(&raw.dhcpd_conf);
    let index = IdentityIndex::build(&arp, &leases, &statics);
    build_summary(&flows, &index)
}

fn warn_if_missing_data(cfg: &Config, have_asn: bool, have_oui: bool) {
    if !have_asn || !have_oui {
        eprintln!(
            "\nnote: missing offline data ({}{}{}) — run `netmon update-data` for ASN/org/country and vendor names.",
            if have_asn { "" } else { "ip2asn" },
            if !have_asn && !have_oui { ", " } else { "" },
            if have_oui { "" } else { "OUI" },
        );
        let _ = cfg;
    }
}

const ASN_URL: &str = "https://iptoasn.com/data/ip2asn-v4.tsv.gz";
const OUI_URL: &str = "https://www.wireshark.org/download/automated/data/manuf";

fn update_data(cfg: &Config) -> Result<()> {
    let dir = cfg.data_dir();
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;

    println!("Downloading ip2asn table…");
    run_shell(&format!(
        "curl -fsSL {ASN_URL} | gunzip -c > {out}",
        out = sh_quote(&cfg.asn_path()),
    ))?;
    println!("Downloading OUI (MAC vendor) table…");
    run_shell(&format!(
        "curl -fsSL {OUI_URL} > {out}",
        out = sh_quote(&cfg.oui_path()),
    ))?;
    println!("Done. Data in {}", dir.display());
    Ok(())
}

fn run_shell(cmd: &str) -> Result<()> {
    let status = ProcessCommand::new("sh")
        .arg("-c")
        .arg(cmd)
        .status()
        .context("spawning sh")?;
    if !status.success() {
        bail!("command failed: {cmd}");
    }
    Ok(())
}

fn sh_quote(p: &Path) -> String {
    format!("'{}'", p.display().to_string().replace('\'', r"'\''"))
}
