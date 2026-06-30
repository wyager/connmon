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
    /// MAC address or prefix/wildcard pattern, e.g. `aa:bb:cc:dd:ee:ff`,
    /// `8c:26:aa` (vendor/OUI prefix), or `aa:bb:*:*:cc:dd`.
    pub mac: Option<String>,
    pub hostname: Option<String>,
    pub ip: Option<String>,
    /// Free-text reminder of why this device is ignored.
    pub note: Option<String>,
}

impl IgnoreRule {
    /// A rule matches a device when *every* field it specifies matches (AND).
    /// A rule with no fields matches nothing.
    fn matches(&self, device: &Device) -> bool {
        let mut constrained = false;

        if let Some(h) = &self.hostname {
            constrained = true;
            if !device.hostname.as_deref().is_some_and(|dh| h.eq_ignore_ascii_case(dh)) {
                return false;
            }
        }
        if let Some(m) = &self.mac {
            constrained = true;
            match (MacPattern::parse(m), device.mac) {
                (Ok(pat), Some(dmac)) if pat.matches(dmac) => {}
                _ => return false,
            }
        }
        if let Some(ip) = &self.ip {
            constrained = true;
            if ip.parse::<IpAddr>().ok() != Some(device.ip) {
                return false;
            }
        }

        constrained
    }

    /// Validate the rule's fields, surfacing config typos at load time.
    fn validate(&self) -> Result<()> {
        if self.mac.is_none() && self.hostname.is_none() && self.ip.is_none() {
            anyhow::bail!("ignore rule has no match fields (set mac, hostname, and/or ip)");
        }
        if let Some(m) = &self.mac {
            MacPattern::parse(m).map_err(|e| anyhow::anyhow!("ignore rule mac {m:?}: {e}"))?;
        }
        if let Some(ip) = &self.ip {
            ip.parse::<IpAddr>()
                .map_err(|_| anyhow::anyhow!("ignore rule ip {ip:?} is not a valid address"))?;
        }
        Ok(())
    }
}

/// A MAC matcher: per-octet exact bytes or `*` wildcards. Specifying fewer than
/// six octets matches as a prefix (the remaining octets are unconstrained), so
/// `8c:26:aa` matches an entire vendor (OUI) block.
struct MacPattern {
    octets: Vec<Option<u8>>,
}

impl MacPattern {
    fn parse(s: &str) -> Result<Self, String> {
        let mut octets = Vec::new();
        for tok in s.split(':') {
            let tok = tok.trim();
            if tok == "*" {
                octets.push(None);
            } else {
                let b = u8::from_str_radix(tok, 16)
                    .map_err(|_| format!("invalid octet {tok:?}"))?;
                octets.push(Some(b));
            }
        }
        if octets.is_empty() || octets.len() > 6 {
            return Err(format!("expected 1–6 colon-separated octets, got {}", octets.len()));
        }
        Ok(MacPattern { octets })
    }

    fn matches(&self, mac: Mac) -> bool {
        let bytes = mac.octets();
        self.octets
            .iter()
            .zip(bytes)
            .all(|(pat, b)| pat.map_or(true, |p| p == b))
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
                let cfg: Config =
                    toml::from_str(&text).with_context(|| format!("parsing {}", p.display()))?;
                for rule in &cfg.ignore {
                    rule.validate().with_context(|| format!("in {}", p.display()))?;
                }
                Ok(cfg)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::VlanId;

    fn device(ip: &str, mac: &str, hostname: Option<&str>) -> Device {
        Device {
            ip: ip.parse().unwrap(),
            mac: Some(mac.parse().unwrap()),
            hostname: hostname.map(|s| s.to_owned()),
            vlan: Some(VlanId(2)),
        }
    }

    fn rule(mac: Option<&str>, hostname: Option<&str>, ip: Option<&str>) -> IgnoreRule {
        IgnoreRule {
            mac: mac.map(String::from),
            hostname: hostname.map(String::from),
            ip: ip.map(String::from),
            note: None,
        }
    }

    #[test]
    fn mac_pattern_exact_prefix_and_wildcard() {
        let mac: Mac = "8c:26:aa:f0:06:89".parse().unwrap();
        assert!(MacPattern::parse("8c:26:aa:f0:06:89").unwrap().matches(mac));
        assert!(MacPattern::parse("8c:26:aa").unwrap().matches(mac)); // OUI prefix
        assert!(MacPattern::parse("8c:26:*:f0:*:89").unwrap().matches(mac));
        assert!(!MacPattern::parse("8c:26:ab").unwrap().matches(mac));
        assert!(!MacPattern::parse("8c:26:aa:f0:06:88").unwrap().matches(mac));
    }

    #[test]
    fn multiple_fields_are_anded() {
        let dev = device("10.20.2.50", "8c:26:aa:f0:06:89", Some("Mac"));
        // Both constraints hold -> match.
        assert!(rule(Some("8c:26:aa"), Some("Mac"), None).matches(&dev));
        // Hostname matches but MAC prefix does not -> no match (AND).
        assert!(!rule(Some("de:76:be"), Some("Mac"), None).matches(&dev));
        // MAC matches but hostname does not -> no match.
        assert!(!rule(Some("8c:26:aa"), Some("iPhone"), None).matches(&dev));
    }

    #[test]
    fn single_field_rules_still_match() {
        let dev = device("10.20.2.50", "8c:26:aa:f0:06:89", Some("Mac"));
        assert!(rule(None, Some("mac"), None).matches(&dev)); // case-insensitive
        assert!(rule(None, None, Some("10.20.2.50")).matches(&dev));
        assert!(!rule(None, None, Some("10.20.2.51")).matches(&dev));
    }

    #[test]
    fn empty_rule_matches_nothing_and_is_invalid() {
        let dev = device("10.20.2.50", "8c:26:aa:f0:06:89", Some("Mac"));
        assert!(!rule(None, None, None).matches(&dev));
        assert!(rule(None, None, None).validate().is_err());
        assert!(rule(Some("zz:zz"), None, None).validate().is_err());
    }
}
