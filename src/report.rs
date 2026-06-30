//! Grouping flows by device and rendering the summary table.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use comfy_table::{Cell, ContentArrangement, Table};

use crate::enrich::{Enrichment, OuiTable};
use crate::identity::{Device, IdentityIndex};
use crate::types::{Direction, WanFlow};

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
    let Some(e) = e else {
        return ip.to_string();
    };
    let mut detail = e.label();
    if let Some(cc) = &e.country {
        if !detail.is_empty() {
            detail = format!("{detail} [{cc}]");
        } else {
            detail = format!("[{cc}]");
        }
    }
    if detail.is_empty() {
        ip.to_string()
    } else {
        format!("{ip}\n{detail}")
    }
}
