//! Resolving an internal IP address to a device identity (MAC, hostname, VLAN)
//! by joining ARP, the dhcpd lease database, and static dhcpd.conf reservations.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

use crate::parse::{ArpEntry, Lease, StaticHost};
use crate::types::{vlan_of, Mac, VlanId};

/// What we know about a device on the network, before destination enrichment.
#[derive(Clone, Debug)]
pub struct Device {
    pub ip: IpAddr,
    pub mac: Option<Mac>,
    pub hostname: Option<String>,
    pub vlan: Option<VlanId>,
}

/// An index over the collected identity sources, supporting per-IP lookups.
pub struct IdentityIndex {
    mac_by_ip: HashMap<Ipv4Addr, Mac>,
    /// Best hostname per IP, already prioritized (static reservations win over
    /// dynamic lease hostnames).
    hostname_by_ip: HashMap<Ipv4Addr, String>,
}

impl IdentityIndex {
    pub fn build(arp: &[ArpEntry], leases: &[Lease], statics: &[StaticHost]) -> Self {
        let mut mac_by_ip = HashMap::new();
        for e in arp {
            mac_by_ip.insert(e.ip, e.mac);
        }
        // Static reservations are authoritative for both MAC and name.
        for h in statics {
            if let Some(mac) = h.mac {
                mac_by_ip.entry(h.ip).or_insert(mac);
            }
        }

        // Hostname priority: dynamic lease hostnames first (lowest), then
        // static reservation names overwrite them (curated, highest). Lease
        // blocks are in append order, so the last one for an IP wins.
        let mut hostname_by_ip: HashMap<Ipv4Addr, String> = HashMap::new();
        for l in leases {
            if let Some(name) = &l.hostname {
                hostname_by_ip.insert(l.ip, name.clone());
            }
        }
        for h in statics {
            hostname_by_ip.insert(h.ip, h.name.clone());
        }

        IdentityIndex { mac_by_ip, hostname_by_ip }
    }

    /// Resolve a device identity for an internal IP. Always succeeds; unknown
    /// fields are simply `None`.
    pub fn resolve(&self, ip: IpAddr) -> Device {
        let v4 = match ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        };
        Device {
            ip,
            mac: v4.and_then(|v4| self.mac_by_ip.get(&v4).copied()),
            hostname: v4.and_then(|v4| self.hostname_by_ip.get(&v4).cloned()),
            vlan: vlan_of(ip),
        }
    }
}
