//! Core domain types. These are deliberately strict newtypes so that malformed
//! data is rejected at parse time rather than surfacing as bugs later.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

/// A 48-bit hardware (MAC) address.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Mac([u8; 6]);

impl Mac {
    pub const fn new(octets: [u8; 6]) -> Self {
        Mac(octets)
    }

    pub const fn octets(&self) -> [u8; 6] {
        self.0
    }

    /// The OUI (first three octets), used for vendor lookup.
    pub const fn oui(&self) -> [u8; 3] {
        [self.0[0], self.0[1], self.0[2]]
    }

    /// True if the "locally administered" bit is set. Randomized MACs used for
    /// privacy (phones, laptops) have this set, and OUI lookup is meaningless
    /// for them.
    pub const fn is_locally_administered(&self) -> bool {
        self.0[0] & 0b0000_0010 != 0
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

impl fmt::Debug for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Mac({self})")
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid MAC address: {0:?}")]
pub struct MacParseError(String);

impl FromStr for Mac {
    type Err = MacParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut octets = [0u8; 6];
        let mut parts = s.split(':');
        for slot in octets.iter_mut() {
            let part = parts.next().ok_or_else(|| MacParseError(s.to_owned()))?;
            *slot = u8::from_str_radix(part, 16).map_err(|_| MacParseError(s.to_owned()))?;
        }
        if parts.next().is_some() {
            return Err(MacParseError(s.to_owned()));
        }
        Ok(Mac(octets))
    }
}

/// IP transport protocol, as named by `pfctl`. We keep the common cases as
/// variants and preserve anything else verbatim rather than dropping it.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum Proto {
    Tcp,
    Udp,
    Icmp,
    Other(String),
}

impl Proto {
    pub fn parse(s: &str) -> Self {
        match s {
            "tcp" => Proto::Tcp,
            "udp" => Proto::Udp,
            "icmp" | "icmp6" => Proto::Icmp,
            other => Proto::Other(other.to_owned()),
        }
    }
}

impl fmt::Display for Proto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Proto::Tcp => f.write_str("tcp"),
            Proto::Udp => f.write_str("udp"),
            Proto::Icmp => f.write_str("icmp"),
            Proto::Other(s) => f.write_str(s),
        }
    }
}

/// An 802.1Q VLAN id. In this network the third octet of a `10.20.V.H` address
/// is the VLAN id, which is how we attribute a device to a VLAN.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct VlanId(pub u16);

impl VlanId {
    /// Human-readable name for the VLANs defined in the home network. Display
    /// only — kept here so the report is readable without a live dependency on
    /// the `sdn` definitions.
    pub fn name(self) -> Option<&'static str> {
        Some(match self.0 {
            1 => "ubiquiti",
            2 => "personal",
            3 => "guest",
            4 => "media",
            6 => "security",
            7 => "automation",
            9 => "crypto",
            10 => "storage",
            11 => "dmx",
            12 => "ipmi",
            13 => "naswan",
            14 => "proxmox",
            15 => "radio",
            16 => "tv",
            17 => "torrent",
            77 => "master",
            _ => return None,
        })
    }
}

impl fmt::Display for VlanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => write!(f, "{} ({name})", self.0),
            None => write!(f, "{}", self.0),
        }
    }
}

/// Derive the VLAN id from an internal address using the `10.20.V.H` scheme.
/// Returns `None` for addresses outside that scheme.
pub fn vlan_of(ip: IpAddr) -> Option<VlanId> {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            if (a, b) == (10, 20) {
                Some(VlanId(c as u16))
            } else {
                None
            }
        }
        IpAddr::V6(_) => None,
    }
}

/// Is this address part of the internal (RFC1918 / local) network rather than a
/// public WAN destination? The router's `localspace` is `10.0.0.0/8`; we also
/// treat the other private ranges and loopback/link-local as "not a WAN peer".
pub fn is_internal(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                // CGNAT space, used by some uplinks (e.g. Starlink).
                || is_cgnat(v4)
        }
        // Unique-local, link-local, loopback, multicast IPv6.
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

fn is_cgnat(v4: Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    a == 100 && (64..=127).contains(&b)
}

/// A single observed WAN connection: an internal device talking to a public
/// peer. Produced by pairing/deduplicating `pfctl -s state` lines.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct WanFlow {
    pub proto: Proto,
    pub direction: Direction,
    pub internal_ip: IpAddr,
    pub internal_port: Option<u16>,
    pub dest_ip: IpAddr,
    pub dest_port: Option<u16>,
}

/// Who initiated the connection, per the pf state arrow.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Direction {
    /// Internal device initiated the connection outbound (the common case).
    Outbound,
    /// External peer initiated the connection inbound (e.g. a port forward).
    Inbound,
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Direction::Outbound => f.write_str("out"),
            Direction::Inbound => f.write_str("in"),
        }
    }
}
