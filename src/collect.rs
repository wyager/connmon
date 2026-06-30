//! Collecting raw router state. The `Collector` trait is the seam that keeps
//! the rest of the program independent of *how* we reach the router: today an
//! `SshCollector` runs read-only commands over SSH; a future daemon running on
//! the router itself can implement the same trait by executing them locally.

use std::process::Command;

use anyhow::{bail, Context, Result};

/// Raw, unparsed output of the four read-only commands we collect in one shot.
pub struct RawSnapshot {
    pub pf_states: String,
    pub arp: String,
    pub leases: String,
    pub dhcpd_conf: String,
}

pub trait Collector {
    fn collect(&self) -> Result<RawSnapshot>;
}

/// Collects state by running read-only commands on the router over SSH. All
/// four commands run in a single SSH session, their outputs separated by
/// sentinels, to avoid paying connection setup four times.
pub struct SshCollector {
    pub host: String,
    pub leases_path: String,
    pub dhcpd_conf_path: String,
}

impl SshCollector {
    pub fn new(host: impl Into<String>) -> Self {
        SshCollector {
            host: host.into(),
            // Default to the chrooted ISC dhcpd lease database and config on
            // `asbestos`; both are overridable for other setups.
            leases_path: "/var/db/dhcpd/var/db/dhcpd/dhcpd.leases".to_owned(),
            dhcpd_conf_path: "/usr/local/etc/dhcpd.conf".to_owned(),
        }
    }
}

const SENTINEL: &str = "@@@NETMON-SECTION@@@";

impl Collector for SshCollector {
    fn collect(&self) -> Result<RawSnapshot> {
        // One remote shell pipeline; `echo` sentinels delimit the sections so a
        // single round-trip yields all four outputs in a fixed order.
        let remote = format!(
            "pfctl -s state; echo {SENTINEL}; arp -an; echo {SENTINEL}; \
             cat {leases}; echo {SENTINEL}; cat {conf}",
            leases = shell_quote(&self.leases_path),
            conf = shell_quote(&self.dhcpd_conf_path),
        );

        let output = Command::new("ssh")
            .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"])
            .arg(&self.host)
            .arg(&remote)
            .output()
            .with_context(|| format!("failed to spawn ssh to {}", self.host))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("ssh to {} failed: {}", self.host, stderr.trim());
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut sections = stdout.split(SENTINEL);
        let mut next = |what: &str| -> Result<String> {
            sections
                .next()
                .map(|s| s.trim_start_matches('\n').to_owned())
                .with_context(|| format!("missing {what} section in ssh output"))
        };

        Ok(RawSnapshot {
            pf_states: next("pf states")?,
            arp: next("arp")?,
            leases: next("leases")?,
            dhcpd_conf: next("dhcpd.conf")?,
        })
    }
}

/// Single-quote a string for safe inclusion in the remote `sh -c` command.
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}
