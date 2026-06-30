//! Configuration: router connection details, data/db locations, and the
//! per-device ignore list. Everything has a sensible default so netmon runs
//! with no config file at all.

use std::net::IpAddr;
use std::path::PathBuf;

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::identity::Device;
use crate::types::Mac;

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub host: Option<String>,
    pub data_dir: Option<String>,
    pub db_path: Option<String>,
    pub leases_path: Option<String>,
    pub dhcpd_conf_path: Option<String>,
    /// How long a cached reverse-DNS/ASN result stays fresh. Default 7 days.
    pub dns_ttl_days: Option<i64>,
    /// Devices we don't want to monitor (they make lots of expected
    /// connections). Each rule matches by any populated identifier.
    pub ignore: Vec<IgnoreRule>,
}

#[derive(Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub struct IgnoreRule {
    pub mac: Option<String>,
    pub hostname: Option<String>,
    pub ip: Option<String>,
    /// Free-text reminder of why this device is ignored.
    pub note: Option<String>,
}

impl IgnoreRule {
    fn matches(&self, device: &Device) -> bool {
        let mac_match = match (&self.mac, device.mac) {
            (Some(m), Some(dmac)) => m.parse::<Mac>().map(|m| m == dmac).unwrap_or(false),
            _ => false,
        };
        let host_match = match (&self.hostname, &device.hostname) {
            (Some(h), Some(dh)) => h.eq_ignore_ascii_case(dh),
            _ => false,
        };
        let ip_match = match &self.ip {
            Some(ip) => ip.parse::<IpAddr>().map(|ip| ip == device.ip).unwrap_or(false),
            None => false,
        };
        mac_match || host_match || ip_match
    }
}

impl Config {
    /// Load from an explicit path, or search `./netmon.toml` then
    /// `$HOME/.config/netmon/config.toml`. Missing config is not an error.
    pub fn load(explicit: Option<&str>) -> Result<Self> {
        let path = match explicit {
            Some(p) => Some(PathBuf::from(p)),
            None => default_config_search().into_iter().find(|p| p.exists()),
        };
        match path {
            Some(p) => {
                let text =
                    std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
                toml::from_str(&text).with_context(|| format!("parsing {}", p.display()))
            }
            None => Ok(Config::default()),
        }
    }

    pub fn host(&self) -> String {
        self.host.clone().unwrap_or_else(|| "asbestos".to_owned())
    }

    pub fn data_dir(&self) -> PathBuf {
        self.data_dir
            .clone()
            .map(PathBuf::from)
            .unwrap_or_else(|| home().join(".local/share/netmon"))
    }

    pub fn db_path(&self) -> PathBuf {
        self.db_path
            .clone()
            .map(PathBuf::from)
            .unwrap_or_else(|| self.data_dir().join("netmon.db"))
    }

    pub fn asn_path(&self) -> PathBuf {
        self.data_dir().join("ip2asn-v4.tsv")
    }

    pub fn oui_path(&self) -> PathBuf {
        self.data_dir().join("manuf")
    }

    pub fn dns_ttl_secs(&self) -> i64 {
        self.dns_ttl_days.unwrap_or(7) * 24 * 3600
    }

    /// The matching ignore rule for a device, if any.
    pub fn ignored<'a>(&'a self, device: &Device) -> Option<&'a IgnoreRule> {
        self.ignore.iter().find(|r| r.matches(device))
    }
}

fn default_config_search() -> Vec<PathBuf> {
    vec![
        PathBuf::from("netmon.toml"),
        home().join(".config/netmon/config.toml"),
    ]
}

fn home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default()
}
