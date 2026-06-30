//! Destination enrichment: reverse DNS, ASN/org/country (from an offline
//! ip2asn table), and MAC-vendor lookup (from an offline OUI table).
//!
//! Reverse-DNS and ASN results are cached in SQLite by the caller, so a given
//! IP is normally resolved at most once. The reverse lookups themselves are the
//! slow part, so cache misses are resolved across a small thread pool.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::thread;

use anyhow::{Context, Result};

use crate::store::Store;
use crate::types::Mac;

/// Per-destination enrichment. Every field is optional — absence is normal
/// (many cloud IPs have no PTR, unrouted space has no ASN).
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct Enrichment {
    pub rdns: Option<String>,
    pub asn: Option<u32>,
    pub org: Option<String>,
    pub country: Option<String>,
}

impl Enrichment {
    /// A compact one-line label for the table: prefer the PTR, else the org and
    /// ASN, else empty.
    pub fn label(&self) -> String {
        if let Some(rdns) = &self.rdns {
            return rdns.clone();
        }
        match (&self.org, self.asn) {
            (Some(org), Some(asn)) => format!("{org} (AS{asn})"),
            (Some(org), None) => org.clone(),
            (None, Some(asn)) => format!("AS{asn}"),
            (None, None) => String::new(),
        }
    }
}

/// Resolves cache misses and writes them back to the store.
pub struct Enricher<'a> {
    store: &'a Store,
    asn: Option<&'a AsnTable>,
    now: i64,
    ttl_secs: i64,
}

impl<'a> Enricher<'a> {
    pub fn new(store: &'a Store, asn: Option<&'a AsnTable>, now: i64, ttl_secs: i64) -> Self {
        Enricher { store, asn, now, ttl_secs }
    }

    /// Enrich exactly the given destination IPs (the caller passes only the
    /// destinations of *visible* devices, so filtered hosts never trigger
    /// lookups). Cache hits are reused; misses are resolved and persisted.
    pub fn enrich(&self, ips: &BTreeSet<IpAddr>) -> Result<HashMap<IpAddr, Enrichment>> {
        let mut out = HashMap::new();
        let mut misses = Vec::new();
        for &ip in ips {
            match self.store.get_enrichment(ip, self.now, self.ttl_secs)? {
                Some(e) => {
                    out.insert(ip, e);
                }
                None => misses.push(ip),
            }
        }

        for (ip, rdns) in resolve_ptrs(&misses) {
            let (asn, org, country) = self
                .asn
                .and_then(|t| match ip {
                    IpAddr::V4(v4) => t.lookup(v4),
                    IpAddr::V6(_) => None,
                })
                .map(|r| (Some(r.asn), Some(r.org.clone()), Some(r.country.clone())))
                .unwrap_or_default();
            let e = Enrichment { rdns, asn, org, country };
            self.store.put_enrichment(ip, &e, self.now)?;
            out.insert(ip, e);
        }
        Ok(out)
    }
}

/// Resolve PTR records for many IPs concurrently. Returns `None` for IPs with
/// no usable reverse name.
fn resolve_ptrs(ips: &[IpAddr]) -> Vec<(IpAddr, Option<String>)> {
    if ips.is_empty() {
        return Vec::new();
    }
    let workers = ips.len().min(16);
    let chunk_size = ips.len().div_ceil(workers);

    thread::scope(|scope| {
        let handles: Vec<_> = ips
            .chunks(chunk_size)
            .map(|chunk| {
                scope.spawn(move || {
                    chunk
                        .iter()
                        .map(|&ip| (ip, reverse_dns(ip)))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles.into_iter().flat_map(|h| h.join().unwrap()).collect()
    })
}

/// A single PTR lookup. `dns_lookup` returns the numeric address when there is
/// no name; we treat that as "no PTR".
fn reverse_dns(ip: IpAddr) -> Option<String> {
    let name = dns_lookup::lookup_addr(&ip).ok()?;
    if name == ip.to_string() {
        None
    } else {
        Some(name)
    }
}

// ---------------------------------------------------------------------------
// Offline ip2asn table (https://iptoasn.com, `ip2asn-v4.tsv`).
// Each row: start_ip \t end_ip \t asn \t country_code \t description
// ---------------------------------------------------------------------------

pub struct AsnRow {
    pub asn: u32,
    pub country: String,
    pub org: String,
}

pub struct AsnTable {
    /// Sorted by `start`; `(start, end, row)` with inclusive `[start, end]`.
    ranges: Vec<(u32, u32, AsnRow)>,
}

impl AsnTable {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading ip2asn table {}", path.display()))?;
        let mut ranges = Vec::new();
        for line in text.lines() {
            let mut f = line.split('\t');
            let (Some(start), Some(end), Some(asn), Some(cc), Some(org)) =
                (f.next(), f.next(), f.next(), f.next(), f.next())
            else {
                continue;
            };
            let (Ok(start), Ok(end), Ok(asn)) = (
                start.parse::<Ipv4Addr>(),
                end.parse::<Ipv4Addr>(),
                asn.parse::<u32>(),
            ) else {
                continue;
            };
            if asn == 0 {
                continue; // unrouted space
            }
            ranges.push((
                start.into(),
                end.into(),
                AsnRow { asn, country: cc.to_owned(), org: org.to_owned() },
            ));
        }
        ranges.sort_by_key(|(start, _, _)| *start);
        Ok(AsnTable { ranges })
    }

    pub fn lookup(&self, ip: Ipv4Addr) -> Option<&AsnRow> {
        let key = u32::from(ip);
        // Last range whose start <= key, then bounds-check the end.
        let idx = self.ranges.partition_point(|(start, _, _)| *start <= key);
        let (start, end, row) = self.ranges.get(idx.checked_sub(1)?)?;
        if (*start..=*end).contains(&key) {
            Some(row)
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Offline OUI table (Wireshark `manuf` format).
// ---------------------------------------------------------------------------

pub struct OuiTable {
    by_oui: HashMap<[u8; 3], String>,
}

impl OuiTable {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading OUI table {}", path.display()))?;
        let mut by_oui = HashMap::new();
        for line in text.lines() {
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            // Fields are tab-separated but space-padded for alignment.
            let mut f = line.split('\t').map(str::trim);
            let Some(prefix) = f.next() else { continue };
            // Only the plain 24-bit OUI form `XX:XX:XX`; skip finer /28 blocks.
            if prefix.len() != 8 {
                continue;
            }
            let Ok(mac3) = parse_oui(prefix) else { continue };
            let short = f.next().unwrap_or_default();
            let long = f.next().unwrap_or("");
            let name = if long.is_empty() { short } else { long };
            if !name.is_empty() {
                by_oui.insert(mac3, name.to_owned());
            }
        }
        Ok(OuiTable { by_oui })
    }

    /// Vendor for a MAC, or `None` for unknown or locally-administered
    /// (randomized) addresses, where the OUI is meaningless.
    pub fn vendor(&self, mac: Mac) -> Option<&str> {
        if mac.is_locally_administered() {
            return None;
        }
        self.by_oui.get(&mac.oui()).map(|s| s.as_str())
    }
}

fn parse_oui(s: &str) -> Result<[u8; 3], ()> {
    let mut out = [0u8; 3];
    let mut parts = s.split(':');
    for slot in out.iter_mut() {
        let p = parts.next().ok_or(())?;
        *slot = u8::from_str_radix(p, 16).map_err(|_| ())?;
    }
    Ok(out)
}
