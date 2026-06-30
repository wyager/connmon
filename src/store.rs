//! SQLite persistence: a long-lived enrichment cache (so we rarely repeat a
//! reverse-DNS or ASN lookup) and an append-only history of snapshots (so a
//! device's past destinations remain visible after the connections close).

use std::net::IpAddr;
use std::path::Path;

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};

use crate::enrich::Enrichment;
use crate::report::DeviceFlows;

pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let conn = Connection::open(path)
            .with_context(|| format!("opening sqlite db at {}", path.display()))?;
        conn.execute_batch(SCHEMA)?;
        Ok(Store { conn })
    }

    /// Fetch a cached enrichment for `ip` if present and newer than `ttl_secs`.
    pub fn get_enrichment(&self, ip: IpAddr, now: i64, ttl_secs: i64) -> Result<Option<Enrichment>> {
        let row = self
            .conn
            .query_row(
                "SELECT rdns, asn, org, country, updated_at FROM enrichment WHERE ip = ?1",
                params![ip.to_string()],
                |r| {
                    Ok((
                        r.get::<_, Option<String>>(0)?,
                        r.get::<_, Option<i64>>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, i64>(4)?,
                    ))
                },
            )
            .optional()?;

        Ok(match row {
            Some((rdns, asn, org, country, updated_at)) if now - updated_at <= ttl_secs => {
                Some(Enrichment {
                    rdns,
                    asn: asn.map(|a| a as u32),
                    org,
                    country,
                })
            }
            _ => None,
        })
    }

    pub fn put_enrichment(&self, ip: IpAddr, e: &Enrichment, now: i64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO enrichment (ip, rdns, asn, org, country, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(ip) DO UPDATE SET
               rdns=excluded.rdns, asn=excluded.asn, org=excluded.org,
               country=excluded.country, updated_at=excluded.updated_at",
            params![
                ip.to_string(),
                e.rdns,
                e.asn.map(|a| a as i64),
                e.org,
                e.country,
                now
            ],
        )?;
        Ok(())
    }

    /// Record a snapshot of the full device/flow set (including ignored devices;
    /// the ignore list is a view filter, not a recording filter).
    pub fn record_snapshot(&mut self, now: i64, summary: &[DeviceFlows]) -> Result<i64> {
        let tx = self.conn.transaction()?;
        tx.execute("INSERT INTO snapshots (ts) VALUES (?1)", params![now])?;
        let snapshot_id = tx.last_insert_rowid();
        {
            let mut stmt = tx.prepare(
                "INSERT INTO flows
                 (snapshot_id, internal_ip, mac, hostname, vlan, proto, direction, dest_ip, dest_port)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )?;
            for dev in summary {
                for d in &dev.dests {
                    stmt.execute(params![
                        snapshot_id,
                        dev.device.ip.to_string(),
                        dev.device.mac.map(|m| m.to_string()),
                        dev.device.hostname,
                        dev.device.vlan.map(|v| v.0 as i64),
                        d.proto.0,
                        d.direction_str(),
                        d.dest_ip.to_string(),
                        d.dest_port.map(|p| p as i64),
                    ])?;
                }
            }
        }
        tx.commit()?;
        Ok(snapshot_id)
    }
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS enrichment (
    ip         TEXT PRIMARY KEY,
    rdns       TEXT,
    asn        INTEGER,
    org        TEXT,
    country    TEXT,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS flows (
    snapshot_id INTEGER NOT NULL REFERENCES snapshots(id),
    internal_ip TEXT NOT NULL,
    mac         TEXT,
    hostname    TEXT,
    vlan        INTEGER,
    proto       TEXT NOT NULL,
    direction   TEXT NOT NULL,
    dest_ip     TEXT NOT NULL,
    dest_port   INTEGER
);
CREATE INDEX IF NOT EXISTS flows_dest_idx ON flows(dest_ip);
CREATE INDEX IF NOT EXISTS flows_dev_idx  ON flows(internal_ip);
";

/// One device in the roster: aggregate stats plus its most recently observed
/// identity.
pub struct DeviceRow {
    pub ip: String,
    pub mac: Option<String>,
    pub hostname: Option<String>,
    pub vlan: Option<i64>,
    pub dest_count: i64,
    pub observations: i64,
    pub snapshots: i64,
    pub first_seen: i64,
    pub last_seen: i64,
}

/// One destination in a device's history, aggregated across snapshots, with any
/// cached enrichment joined in (no fresh lookups are performed for the viewer).
pub struct DestHistoryRow {
    pub device_ip: String,
    pub dest_ip: String,
    pub ports: Option<String>,
    pub protos: Option<String>,
    pub first_seen: i64,
    pub last_seen: i64,
    pub snapshots: i64,
    pub rdns: Option<String>,
    pub asn: Option<i64>,
    pub org: Option<String>,
    pub country: Option<String>,
}

impl Store {
    /// Every device ever recorded, with first/last-seen, distinct-destination
    /// count, and its latest-known identity. Ordered by VLAN then IP.
    pub fn device_roster(&self) -> Result<Vec<DeviceRow>> {
        let mut stmt = self.conn.prepare(
            "WITH agg AS (
                 SELECT internal_ip,
                        COUNT(DISTINCT dest_ip) AS dest_count,
                        COUNT(*)                AS observations,
                        COUNT(DISTINCT f.snapshot_id) AS snapshots,
                        MIN(s.ts) AS first_seen,
                        MAX(s.ts) AS last_seen
                 FROM flows f JOIN snapshots s ON f.snapshot_id = s.id
                 GROUP BY internal_ip
             ),
             latest AS (
                 SELECT internal_ip, mac, hostname, vlan FROM (
                     SELECT internal_ip, mac, hostname, vlan,
                            ROW_NUMBER() OVER (
                                PARTITION BY internal_ip ORDER BY snapshot_id DESC
                            ) AS rn
                     FROM flows
                 ) WHERE rn = 1
             )
             SELECT a.internal_ip, l.mac, l.hostname, l.vlan,
                    a.dest_count, a.observations, a.snapshots, a.first_seen, a.last_seen
             FROM agg a JOIN latest l USING (internal_ip)
             ORDER BY COALESCE(l.vlan, 99999), a.internal_ip",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(DeviceRow {
                    ip: r.get(0)?,
                    mac: r.get(1)?,
                    hostname: r.get(2)?,
                    vlan: r.get(3)?,
                    dest_count: r.get(4)?,
                    observations: r.get(5)?,
                    snapshots: r.get(6)?,
                    first_seen: r.get(7)?,
                    last_seen: r.get(8)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Resolve a user-supplied device selector (an IP, hostname, or MAC) to the
    /// set of matching internal IPs found in history.
    pub fn resolve_device(&self, selector: &str) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT internal_ip FROM flows
             WHERE internal_ip = ?1 OR hostname = ?1 COLLATE NOCASE OR mac = ?1 COLLATE NOCASE",
        )?;
        let ips = stmt
            .query_map(params![selector], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(ips)
    }

    /// Destination history for a device (or all devices, if `ip` is `None`),
    /// limited to observations at or after `since_ts`. Aggregated per
    /// destination IP with cached enrichment joined in.
    pub fn device_history(&self, ip: Option<&str>, since_ts: i64) -> Result<Vec<DestHistoryRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT f.internal_ip, f.dest_ip,
                    GROUP_CONCAT(DISTINCT f.dest_port),
                    GROUP_CONCAT(DISTINCT f.proto),
                    MIN(s.ts), MAX(s.ts), COUNT(DISTINCT f.snapshot_id),
                    e.rdns, e.asn, e.org, e.country
             FROM flows f
             JOIN snapshots s ON f.snapshot_id = s.id
             LEFT JOIN enrichment e ON e.ip = f.dest_ip
             WHERE (?1 IS NULL OR f.internal_ip = ?1) AND s.ts >= ?2
             GROUP BY f.internal_ip, f.dest_ip
             ORDER BY f.internal_ip, MAX(s.ts) DESC",
        )?;
        let rows = stmt
            .query_map(params![ip, since_ts], |r| {
                Ok(DestHistoryRow {
                    device_ip: r.get(0)?,
                    dest_ip: r.get(1)?,
                    ports: r.get(2)?,
                    protos: r.get(3)?,
                    first_seen: r.get(4)?,
                    last_seen: r.get(5)?,
                    snapshots: r.get(6)?,
                    rdns: r.get(7)?,
                    asn: r.get(8)?,
                    org: r.get(9)?,
                    country: r.get(10)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }
}
