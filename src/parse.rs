//! Pure parsers for the read-only command output we collect from the router.
//! Each parser is tolerant: unrecognized lines are skipped rather than failing
//! the whole parse, since these formats carry occasional oddities.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};

use crate::types::{is_internal, Direction, Mac, Proto, WanFlow};

/// An entry from `arp -an`: an IPv4 address resolved to a MAC on an interface.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ArpEntry {
    pub ip: Ipv4Addr,
    pub mac: Mac,
    pub iface: String,
}

/// One `lease` block from the dhcpd leases database.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Lease {
    pub ip: Ipv4Addr,
    pub mac: Option<Mac>,
    pub hostname: Option<String>,
    pub active: bool,
}

/// A `host` reservation from dhcpd.conf (static name <-> MAC <-> IP binding).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StaticHost {
    pub name: String,
    pub mac: Option<Mac>,
    pub ip: Ipv4Addr,
}

/// Parse `IP[:PORT]`, accepting bare IPv4/IPv6, `v4:port`, and `[v6]:port`.
fn parse_endpoint(tok: &str) -> Option<(IpAddr, Option<u16>)> {
    let tok = tok.trim_matches(|c| c == '(' || c == ')');
    if let Some(rest) = tok.strip_prefix('[') {
        // Bracketed IPv6, optionally with a port: `[::1]:443`.
        let (addr, port) = rest.split_once(']')?;
        let ip = addr.parse::<IpAddr>().ok()?;
        let port = port.strip_prefix(':').and_then(|p| p.parse().ok());
        return Some((ip, port));
    }
    match tok.matches(':').count() {
        // Bare IPv4 (or anything that parses as an address with no port).
        0 => Some((tok.parse().ok()?, None)),
        // IPv4 with a port.
        1 => {
            let (addr, port) = tok.split_once(':')?;
            Some((addr.parse::<Ipv4Addr>().ok()?.into(), port.parse().ok()))
        }
        // IPv6 without a port.
        _ => Some((tok.parse().ok()?, None)),
    }
}

/// Parse `pfctl -s state` output into deduplicated WAN flows.
///
/// Each NAT'd connection appears twice — once on the internal interface
/// (`DEST <- SRC`) and once on the WAN interface (`NATADDR (SRC) -> DEST`).
/// Both reduce to the same `(proto, internal, dest)` tuple, so we collect into
/// a set. Only flows with exactly one internal and one public endpoint are
/// kept; LAN-to-LAN and router-local traffic is dropped.
pub fn parse_states(input: &str) -> Vec<WanFlow> {
    let mut seen = HashSet::new();
    let mut flows = Vec::new();

    for line in input.lines() {
        if let Some(flow) = parse_state_line(line) {
            if seen.insert(flow.clone()) {
                flows.push(flow);
            }
        }
    }
    flows
}

fn parse_state_line(line: &str) -> Option<WanFlow> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    // Minimum: `iface proto A <- B`.
    if tokens.len() < 5 {
        return None;
    }
    let proto = Proto::parse(tokens[1]);
    let arrow = tokens.iter().position(|t| *t == "->" || *t == "<-")?;

    // Resolve the connection's originator (`src`) and target (`dest`). A
    // parenthesized token immediately before the arrow is the pre-NAT origin,
    // which takes precedence over the displayed (translated) address.
    let (src, dest) = if arrow >= 1 && tokens[arrow - 1].starts_with('(') {
        (tokens[arrow - 1], *tokens.get(arrow + 1)?)
    } else if tokens[arrow] == "->" {
        (*tokens.get(arrow.checked_sub(1)?)?, *tokens.get(arrow + 1)?)
    } else {
        (*tokens.get(arrow + 1)?, *tokens.get(arrow.checked_sub(1)?)?)
    };

    let (src_ip, src_port) = parse_endpoint(src)?;
    let (dest_ip, dest_port) = parse_endpoint(dest)?;

    // Keep only device <-> public-peer flows, orienting the internal side.
    match (is_internal(src_ip), is_internal(dest_ip)) {
        (true, false) => Some(WanFlow {
            proto,
            direction: Direction::Outbound,
            internal_ip: src_ip,
            internal_port: src_port,
            dest_ip,
            dest_port,
        }),
        (false, true) => Some(WanFlow {
            proto,
            direction: Direction::Inbound,
            internal_ip: dest_ip,
            internal_port: dest_port,
            dest_ip: src_ip,
            dest_port: src_port,
        }),
        _ => None,
    }
}

/// Parse `arp -an` output. Incomplete/unresolved entries are skipped.
pub fn parse_arp(input: &str) -> Vec<ArpEntry> {
    let mut entries = Vec::new();
    for line in input.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(at) = tokens.iter().position(|t| *t == "at") else {
            continue;
        };
        let (Some(ip_tok), Some(mac_tok)) = (tokens.get(at - 1), tokens.get(at + 1)) else {
            continue;
        };
        let Ok(ip) = ip_tok.trim_matches(|c| c == '(' || c == ')').parse::<Ipv4Addr>() else {
            continue;
        };
        let Ok(mac) = mac_tok.parse::<Mac>() else {
            continue; // "(incomplete)" and the like.
        };
        let iface = tokens
            .iter()
            .position(|t| *t == "on")
            .and_then(|on| tokens.get(on + 1))
            .map(|s| (*s).to_owned())
            .unwrap_or_default();
        entries.push(ArpEntry { ip, mac, iface });
    }
    entries
}

/// Parse the ISC dhcpd leases database into one record per `lease` block.
/// Blocks appear in append order, so callers wanting the current binding for an
/// IP should prefer the last matching record.
pub fn parse_leases(input: &str) -> Vec<Lease> {
    let mut leases = Vec::new();
    let mut current: Option<LeaseBuilder> = None;

    for raw in input.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("lease ") {
            if let Some(ip) = rest.split_whitespace().next().and_then(|s| s.parse().ok()) {
                current = Some(LeaseBuilder::new(ip));
            }
            continue;
        }
        let Some(builder) = current.as_mut() else {
            continue;
        };
        if line == "}" {
            leases.push(builder.build());
            current = None;
        } else if let Some(mac) = line.strip_prefix("hardware ethernet ") {
            builder.mac = mac.trim_end_matches(';').parse().ok();
        } else if let Some(name) = line.strip_prefix("client-hostname ") {
            builder.hostname = Some(unquote(name.trim_end_matches(';')));
        } else if line == "binding state active;" {
            builder.active = true;
        }
    }
    leases
}

struct LeaseBuilder {
    ip: Ipv4Addr,
    mac: Option<Mac>,
    hostname: Option<String>,
    active: bool,
}

impl LeaseBuilder {
    fn new(ip: Ipv4Addr) -> Self {
        LeaseBuilder { ip, mac: None, hostname: None, active: false }
    }
    fn build(&self) -> Lease {
        Lease {
            ip: self.ip,
            mac: self.mac,
            hostname: self.hostname.clone(),
            active: self.active,
        }
    }
}

/// Parse static `host` reservations from dhcpd.conf.
pub fn parse_dhcpd_conf(input: &str) -> Vec<StaticHost> {
    let mut hosts = Vec::new();
    let mut name: Option<String> = None;
    let mut mac: Option<Mac> = None;
    let mut ip: Option<Ipv4Addr> = None;

    for raw in input.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("host ") {
            name = rest.split_whitespace().next().map(|s| s.to_owned());
            mac = None;
            ip = None;
        } else if let Some(m) = line.strip_prefix("hardware ethernet ") {
            mac = m.trim_end_matches(';').parse().ok();
        } else if let Some(a) = line.strip_prefix("fixed-address ") {
            ip = a.trim_end_matches(';').trim().parse().ok();
        } else if line == "}" {
            if let (Some(n), Some(addr)) = (name.take(), ip.take()) {
                hosts.push(StaticHost { name: n, mac, ip: addr });
            }
            mac = None;
        }
    }
    hosts
}

/// Strip surrounding quotes from a dhcpd string value, leaving any octal
/// escapes verbatim (hostnames are overwhelmingly plain ASCII).
fn unquote(s: &str) -> String {
    s.trim().trim_matches('"').to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PF_STATE: &str = include_str!("../tests/fixtures/pf-state.txt");
    const ARP: &str = include_str!("../tests/fixtures/arp.txt");
    const LEASES: &str = include_str!("../tests/fixtures/dhcpd.leases");
    const DHCPD_CONF: &str = include_str!("../tests/fixtures/dhcpd.conf");

    #[test]
    fn endpoint_variants() {
        assert_eq!(
            parse_endpoint("93.184.216.34:443"),
            Some(("93.184.216.34".parse().unwrap(), Some(443)))
        );
        assert_eq!(
            parse_endpoint("(10.20.2.50:56939)"),
            Some(("10.20.2.50".parse().unwrap(), Some(56939)))
        );
        assert_eq!(
            parse_endpoint("224.0.0.1"),
            Some(("224.0.0.1".parse().unwrap(), None))
        );
    }

    #[test]
    fn nat_pair_dedups_to_one_outbound_flow() {
        let input = "\
all tcp 93.184.216.34:443 <- 10.20.2.50:56939       ESTABLISHED:ESTABLISHED
all tcp 198.51.100.7:54643 (10.20.2.50:56939) -> 93.184.216.34:443       ESTABLISHED:ESTABLISHED
";
        let flows = parse_states(input);
        assert_eq!(flows.len(), 1, "the NAT pair should collapse to one flow");
        let f = &flows[0];
        assert_eq!(f.direction, Direction::Outbound);
        assert_eq!(f.internal_ip, "10.20.2.50".parse::<IpAddr>().unwrap());
        assert_eq!(f.internal_port, Some(56939));
        assert_eq!(f.dest_ip, "93.184.216.34".parse::<IpAddr>().unwrap());
        assert_eq!(f.dest_port, Some(443));
    }

    #[test]
    fn lan_to_lan_is_dropped() {
        let input = "all udp 10.20.6.1:41641 <- 10.20.6.20:41641       NO_TRAFFIC:SINGLE\n";
        assert!(parse_states(input).is_empty());
    }

    #[test]
    fn state_table_parses_and_finds_only_internal_sources() {
        let flows = parse_states(PF_STATE);
        assert!(!flows.is_empty(), "expected some WAN flows from the fixture");
        for f in &flows {
            assert!(is_internal(f.internal_ip), "internal side must be private: {f:?}");
            assert!(!is_internal(f.dest_ip), "dest side must be public: {f:?}");
        }
    }

    #[test]
    fn arp_table_parses_and_skips_incomplete() {
        let entries = parse_arp(ARP);
        assert!(entries.len() >= 4, "expected several ARP entries");
        assert!(entries.iter().any(|e| e.iface.starts_with("ixl0")));
        // The "(incomplete)" entry must be skipped, not parsed as a MAC.
        assert!(entries
            .iter()
            .all(|e| e.ip != "10.20.6.99".parse::<Ipv4Addr>().unwrap()));
    }

    #[test]
    fn leases_have_hostnames() {
        let leases = parse_leases(LEASES);
        assert!(leases.iter().any(|l| l.hostname.is_some()));
        assert!(leases.iter().any(|l| l.active));
        assert!(leases.iter().all(|l| !l.ip.is_unspecified()));
    }

    #[test]
    fn dhcpd_conf_static_hosts() {
        let hosts = parse_dhcpd_conf(DHCPD_CONF);
        let printer = hosts.iter().find(|h| h.name == "synth-printer").expect("printer host");
        assert_eq!(printer.ip, "10.20.4.5".parse::<Ipv4Addr>().unwrap());
        assert_eq!(printer.mac, Some("02:00:00:00:04:05".parse().unwrap()));
    }
}
