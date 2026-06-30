//! Grouping flows by device and rendering the summary table.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use chrono::{Local, TimeZone};
use comfy_table::{Cell, ContentArrangement, Table};

use crate::enrich::{Enrichment, OuiTable};
use crate::identity::{Device, IdentityIndex};
use crate::store::{DestHistoryRow, DeviceRow};
use crate::types::{Direction, VlanId, WanFlow};

/// A device together with the distinct WAN destinations it talked to.
pub struct DeviceFlows {
    pub device: Device,
    pub dests: Vec<DestFlow>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DestFlow {
    pub dest_ip: IpAddr,
    pub dest_port: Option<u16>,
    pub proto: ProtoOrd,
    pub direction: DirOrd,
}

// Small ordering wrappers so we can keep `DestFlow` sortable without deriving
// Ord on the richer domain enums.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProtoOrd(pub String);
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DirOrd(pub u8);

impl DestFlow {
    fn from(flow: &WanFlow) -> Self {
        DestFlow {
            dest_ip: flow.dest_ip,
            dest_port: flow.dest_port,
            proto: ProtoOrd(flow.proto.to_string()),
            direction: DirOrd(match flow.direction {
                Direction::Outbound => 0,
                Direction::Inbound => 1,
            }),
        }
    }

    pub fn direction_str(&self) -> &'static str {
        if self.direction.0 == 0 {
            "out"
        } else {
            "in"
        }
    }
}

/// Group flows by internal device, resolving identity and deduplicating
/// destinations. Sorted by VLAN then IP for a stable, readable layout.
pub fn build_summary(flows: &[WanFlow], index: &IdentityIndex) -> Vec<DeviceFlows> {
    let mut by_ip: BTreeMap<IpAddr, std::collections::BTreeSet<DestFlow>> = BTreeMap::new();
    for flow in flows {
        by_ip
            .entry(flow.internal_ip)
            .or_default()
            .insert(DestFlow::from(flow));
    }

    let mut out: Vec<DeviceFlows> = by_ip
        .into_iter()
        .map(|(ip, dests)| DeviceFlows {
            device: index.resolve(ip),
            dests: dests.into_iter().collect(),
        })
        .collect();

    out.sort_by_key(|d| {
        let vlan = d.device.vlan.map(|v| v.0).unwrap_or(u16::MAX);
        (vlan, ip_sort_key(d.device.ip))
    });
    out
}

fn ip_sort_key(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u32::from(v4) as u128,
        IpAddr::V6(v6) => u128::from(v6),
    }
}

/// Render the device/destination summary as a table. `enrichment` supplies
/// per-dest rDNS/ASN/country; `oui` supplies MAC vendor. Both are optional so
/// the table still renders before enrichment data is available.
pub fn render(
    summary: &[DeviceFlows],
    enrichment: &HashMap<IpAddr, Enrichment>,
    oui: Option<&OuiTable>,
) -> String {
    let mut table = Table::new();
    table
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec!["Device", "VLAN", "MAC / Vendor", "Destination", "Port", "Proto", "Dir"]);

    for dev in summary {
        let mut first = true;
        for dest in &dev.dests {
            let (name, vlan, mac) = if first {
                (device_label(&dev.device), vlan_label(&dev.device), mac_label(&dev.device, oui))
            } else {
                (String::new(), String::new(), String::new())
            };
            first = false;
            table.add_row(vec![
                Cell::new(name),
                Cell::new(vlan),
                Cell::new(mac),
                Cell::new(dest_label(dest.dest_ip, enrichment.get(&dest.dest_ip))),
                Cell::new(dest.dest_port.map(|p| p.to_string()).unwrap_or_default()),
                Cell::new(dest.proto.0.clone()),
                Cell::new(dest.direction_str()),
            ]);
        }
    }
    table.to_string()
}

fn device_label(d: &Device) -> String {
    match &d.hostname {
        Some(name) => format!("{name}\n{}", d.ip),
        None => d.ip.to_string(),
    }
}

fn vlan_label(d: &Device) -> String {
    d.vlan.map(|v| v.to_string()).unwrap_or_default()
}

fn mac_label(d: &Device, oui: Option<&OuiTable>) -> String {
    let Some(mac) = d.mac else {
        return String::new();
    };
    match oui.and_then(|t| t.vendor(mac)) {
        Some(vendor) => format!("{mac}\n{vendor}"),
        None => mac.to_string(),
    }
}

fn dest_label(ip: IpAddr, e: Option<&Enrichment>) -> String {
    match e.map(dest_detail).filter(|d| !d.is_empty()) {
        Some(detail) => format!("{ip}\n{detail}"),
        None => ip.to_string(),
    }
}

/// The enrichment portion of a destination cell ("org (ASxxx) [CC]" / PTR),
/// without the IP. Shared by the live and history views.
fn dest_detail(e: &Enrichment) -> String {
    let mut detail = e.label();
    if let Some(cc) = &e.country {
        detail = if detail.is_empty() {
            format!("[{cc}]")
        } else {
            format!("{detail} [{cc}]")
        };
    }
    detail
}

/// Render the device roster (`netmon devices`). `is_ignored` marks devices the
/// configured ignore list would currently hide from live snapshots.
pub fn render_devices(
    rows: &[DeviceRow],
    is_ignored: impl Fn(&DeviceRow) -> bool,
    now: i64,
) -> String {
    let mut table = Table::new();
    table.set_content_arrangement(ContentArrangement::Dynamic).set_header(vec![
        "Device", "VLAN", "MAC", "Dests", "Snaps", "First seen", "Last seen", "Ign",
    ]);
    for row in rows {
        let device = match &row.hostname {
            Some(h) => format!("{h}\n{}", row.ip),
            None => row.ip.clone(),
        };
        table.add_row(vec![
            Cell::new(device),
            Cell::new(vlan_cell(row.vlan)),
            Cell::new(row.mac.clone().unwrap_or_default()),
            Cell::new(row.dest_count.to_string()),
            Cell::new(row.snapshots.to_string()),
            Cell::new(fmt_datetime(row.first_seen)),
            Cell::new(fmt_relative(row.last_seen, now)),
            Cell::new(if is_ignored(row) { "*" } else { "" }),
        ]);
    }
    table.to_string()
}

/// Render a device's destination history (`netmon history`). Rows are already
/// ordered by device then most-recently-seen.
pub fn render_history(rows: &[DestHistoryRow], now: i64) -> String {
    let mut table = Table::new();
    table.set_content_arrangement(ContentArrangement::Dynamic).set_header(vec![
        "Device", "Destination", "Ports", "Proto", "Snaps", "First seen", "Last seen",
    ]);
    let mut last_device: Option<&str> = None;
    for row in rows {
        let device = if last_device == Some(row.device_ip.as_str()) {
            String::new()
        } else {
            last_device = Some(row.device_ip.as_str());
            row.device_ip.clone()
        };
        let e = Enrichment {
            rdns: row.rdns.clone(),
            asn: row.asn.map(|a| a as u32),
            org: row.org.clone(),
            country: row.country.clone(),
        };
        let detail = dest_detail(&e);
        let dest = if detail.is_empty() {
            row.dest_ip.clone()
        } else {
            format!("{}\n{detail}", row.dest_ip)
        };
        table.add_row(vec![
            Cell::new(device),
            Cell::new(dest),
            Cell::new(row.ports.clone().unwrap_or_default()),
            Cell::new(row.protos.clone().unwrap_or_default()),
            Cell::new(row.snapshots.to_string()),
            Cell::new(fmt_datetime(row.first_seen)),
            Cell::new(fmt_relative(row.last_seen, now)),
        ]);
    }
    table.to_string()
}

fn vlan_cell(vlan: Option<i64>) -> String {
    vlan.map(|v| VlanId(v as u16).to_string()).unwrap_or_default()
}

fn fmt_datetime(ts: i64) -> String {
    match Local.timestamp_opt(ts, 0).single() {
        Some(dt) => dt.format("%Y-%m-%d %H:%M").to_string(),
        None => ts.to_string(),
    }
}

/// A compact "time since" string, e.g. `5m`, `3h`, `2d`.
fn fmt_relative(ts: i64, now: i64) -> String {
    let secs = (now - ts).max(0);
    if secs < 60 {
        "just now".to_owned()
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86_400 {
        format!("{}h ago", secs / 3600)
    } else {
        format!("{}d ago", secs / 86_400)
    }
}
