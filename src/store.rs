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
