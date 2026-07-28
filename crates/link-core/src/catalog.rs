//! The local MDCE catalog, SQLite-backed from its first commit (ADR-7).
//!
//! M1 uses this as a purely local index. M2 attaches the sync protocol to the
//! same table, which is exactly why this is not a JSON stopgap: tombstones and
//! TTLs would make late persistence a migration project.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

use anyhow::{ensure, Context, Result};
use link_types::MdceEntry;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

pub struct Catalog {
    conn: Mutex<Connection>,
}

/// The newest vector clock observed for each origin device.
pub type Summary = HashMap<String, u64>;

/// Identifies metadata that a peer previously received and must now remove.
/// This deliberately contains no fields from the new private entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retraction {
    pub scope: String,
    pub key: String,
    pub origin_device_id: String,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS entries (
    scope            TEXT NOT NULL,
    key              TEXT NOT NULL,
    id               TEXT NOT NULL,
    content_hash     TEXT NOT NULL,
    content_size     INTEGER NOT NULL,
    origin_device_id TEXT NOT NULL,
    vector_clock     INTEGER NOT NULL,
    modified_at      INTEGER NOT NULL,
    ttl_seconds      INTEGER,
    tags             TEXT NOT NULL,
    visibility       TEXT NOT NULL,
    provider         TEXT,
    derived_from     TEXT,
    deleted          INTEGER NOT NULL,
    PRIMARY KEY (scope, key)
);
CREATE INDEX IF NOT EXISTS entries_scope ON entries (scope);
CREATE INDEX IF NOT EXISTS entries_hash  ON entries (content_hash);
CREATE TABLE IF NOT EXISTS sync_retractions (
    scope                 TEXT NOT NULL,
    key                   TEXT NOT NULL,
    origin_device_id      TEXT NOT NULL,
    previous_vector_clock INTEGER NOT NULL,
    PRIMARY KEY (scope, key)
);
";

impl Catalog {
    pub fn open(path: &Path) -> Result<Self> {
        let in_memory = path == Path::new(":memory:");
        let conn = if in_memory {
            Connection::open_in_memory()?
        } else {
            if let Some(parent) = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
            {
                std::fs::create_dir_all(parent)?;
            }
            Connection::open(path).with_context(|| format!("opening {}", path.display()))?
        };
        if !in_memory {
            // WAL lets readers proceed while a writer is active, and the busy
            // timeout makes an overlapping writer wait rather than fail
            // immediately. M2 has the sync session and agent API writing
            // concurrently.
            conn.pragma_update(None, "journal_mode", "WAL")
                .context("enabling WAL journal mode")?;
        }
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .context("setting busy timeout")?;
        conn.execute_batch(SCHEMA)
            .context("creating catalog schema")?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Insert, or replace only if `entry` wins LWW resolution against what is
    /// stored. The single resolution point required by ADR-6.
    pub fn upsert(&self, entry: &MdceEntry) -> Result<()> {
        let existing = self.get(&entry.scope, &entry.key)?;
        if let Some(existing) = existing.as_ref() {
            if !entry.wins_over(existing) {
                return Ok(());
            }
        }
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO entries
             (scope, key, id, content_hash, content_size, origin_device_id,
              vector_clock, modified_at, ttl_seconds, tags, visibility,
              provider, derived_from, deleted)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
            params![
                entry.scope,
                entry.key,
                entry.id,
                entry.content_hash,
                u64_to_i64(entry.content_size, "content_size")?,
                entry.origin_device_id,
                u64_to_i64(entry.vector_clock, "vector_clock")?,
                u64_to_i64(entry.modified_at, "modified_at")?,
                entry
                    .ttl_seconds
                    .map(|ttl| u64_to_i64(ttl, "ttl_seconds"))
                    .transpose()?,
                serde_json::to_string(&entry.tags)?,
                serde_json::to_string(&entry.visibility)?,
                entry.provider,
                entry.derived_from,
                entry.deleted as i64,
            ],
        )?;
        match existing {
            Some(previous)
                if previous.visibility.syncs_metadata() && !entry.visibility.syncs_metadata() =>
            {
                // The peer must already have observed the prior public record
                // before we can send this identity back as a retraction.
                // No private-entry field is stored or transmitted here.
                conn.execute(
                    "INSERT OR REPLACE INTO sync_retractions
                     (scope, key, origin_device_id, previous_vector_clock)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![
                        previous.scope,
                        previous.key,
                        previous.origin_device_id,
                        u64_to_i64(previous.vector_clock, "previous_vector_clock")?,
                    ],
                )?;
            }
            _ if entry.visibility.syncs_metadata() => {
                // A later public update supersedes any undelivered retraction:
                // the update itself will replace the peer's old metadata.
                conn.execute(
                    "DELETE FROM sync_retractions WHERE scope = ?1 AND key = ?2",
                    params![entry.scope, entry.key],
                )?;
            }
            _ => {}
        }
        Ok(())
    }

    pub fn get(&self, scope: &str, key: &str) -> Result<Option<MdceEntry>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT * FROM entries WHERE scope = ?1 AND key = ?2")?;
        let found = stmt
            .query_row(params![scope, key], |row| Ok(row_to_entry(row)))
            .optional()?;
        found.transpose()
    }

    /// Trailing-wildcard scope query, matching `CollectionPolicy::matches`:
    /// `vault/health/*` returns `vault/health` and everything beneath it.
    pub fn query(&self, scope_pattern: &str) -> Result<Vec<MdceEntry>> {
        let conn = self.conn.lock().unwrap();
        let (sql, bind) = match scope_pattern.strip_suffix("/*") {
            Some(prefix) => (
                "SELECT * FROM entries WHERE scope = ?1 OR scope LIKE ?1 || '/%'",
                prefix.to_string(),
            ),
            None => (
                "SELECT * FROM entries WHERE scope = ?1",
                scope_pattern.to_string(),
            ),
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(params![bind], |row| Ok(row_to_entry(row)))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Return the latest vector clock stored for each origin device.
    pub fn summary(&self) -> Result<Summary> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT origin_device_id, MAX(vector_clock) FROM entries GROUP BY origin_device_id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        let mut summary = Summary::new();
        for row in rows {
            let (origin, clock) = row?;
            summary.insert(origin, i64_to_u64(clock, "vector_clock")?);
        }
        Ok(summary)
    }

    /// Return entries whose origin clock is newer than the peer's summary.
    pub fn entries_since(&self, have: &Summary) -> Result<Vec<MdceEntry>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT * FROM entries")?;
        let rows = stmt.query_map([], |row| Ok(row_to_entry(row)))?;
        let mut entries = Vec::new();
        for row in rows {
            let entry = row??;
            if have.get(&entry.origin_device_id).copied().unwrap_or(0) < entry.vector_clock {
                entries.push(entry);
            }
        }
        Ok(entries)
    }

    /// Mark an existing entry deleted while retaining its visibility policy.
    pub fn tombstone(&self, scope: &str, key: &str, clock: u64, now: u64) -> Result<()> {
        let mut entry = self
            .get(scope, key)?
            .ok_or_else(|| anyhow::anyhow!("cannot tombstone missing entry {scope}/{key}"))?;
        entry.vector_clock = clock;
        entry.modified_at = now;
        entry.deleted = true;
        self.upsert(&entry)
    }

    /// Remove entries whose configured TTL has elapsed.
    pub fn sweep_expired(&self, now: u64) -> Result<usize> {
        let conn = self.conn.lock().unwrap();
        let deleted = conn.execute(
            "DELETE FROM entries WHERE ttl_seconds IS NOT NULL AND modified_at + ttl_seconds <= ?1",
            params![u64_to_i64(now, "now")?],
        )?;
        Ok(deleted)
    }

    /// Retractions are sent only to peers whose summary proves they observed
    /// the prior public version. This avoids revealing a private transition to
    /// a peer that never knew the entry existed.
    pub fn retractions_since(&self, have: &Summary) -> Result<Vec<Retraction>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT scope, key, origin_device_id, previous_vector_clock FROM sync_retractions",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                Retraction {
                    scope: row.get(0)?,
                    key: row.get(1)?,
                    origin_device_id: row.get(2)?,
                },
                row.get::<_, i64>(3)?,
            ))
        })?;
        let mut retractions = Vec::new();
        for row in rows {
            let (retraction, prior_clock) = row?;
            if have.get(&retraction.origin_device_id).copied().unwrap_or(0)
                >= i64_to_u64(prior_clock, "previous_vector_clock")?
            {
                retractions.push(retraction);
            }
        }
        Ok(retractions)
    }

    /// Remove a retracted remote record only when it belongs to the origin
    /// that issued the retraction; a concurrent winner from another origin is
    /// retained for normal LWW reconciliation.
    pub fn retract(&self, retraction: &Retraction) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM entries WHERE scope = ?1 AND key = ?2 AND origin_device_id = ?3",
            params![
                retraction.scope,
                retraction.key,
                retraction.origin_device_id
            ],
        )?;
        Ok(())
    }
}

/// Decode one row. Column names must mirror `SCHEMA`.
fn row_to_entry(row: &rusqlite::Row<'_>) -> Result<MdceEntry> {
    let tags: String = row.get("tags")?;
    let visibility: String = row.get("visibility")?;
    Ok(MdceEntry {
        scope: row.get("scope")?,
        key: row.get("key")?,
        id: row.get("id")?,
        content_hash: row.get("content_hash")?,
        content_size: i64_to_u64(row.get("content_size")?, "content_size")?,
        origin_device_id: row.get("origin_device_id")?,
        vector_clock: i64_to_u64(row.get("vector_clock")?, "vector_clock")?,
        modified_at: i64_to_u64(row.get("modified_at")?, "modified_at")?,
        ttl_seconds: row
            .get::<_, Option<i64>>("ttl_seconds")?
            .map(|ttl| i64_to_u64(ttl, "ttl_seconds"))
            .transpose()?,
        tags: serde_json::from_str(&tags).context("decoding tags")?,
        visibility: serde_json::from_str(&visibility).context("decoding visibility")?,
        provider: row.get("provider")?,
        derived_from: row.get("derived_from")?,
        deleted: row.get::<_, i64>("deleted")? != 0,
    })
}

fn u64_to_i64(value: u64, field: &str) -> Result<i64> {
    ensure!(
        value <= i64::MAX as u64,
        "{field} exceeds SQLite INTEGER range"
    );
    Ok(value as i64)
}

fn i64_to_u64(value: i64, field: &str) -> Result<u64> {
    ensure!(value >= 0, "{field} is negative in catalog database");
    Ok(value as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use link_types::Visibility;

    fn entry(scope: &str, key: &str, clock: u64) -> MdceEntry {
        MdceEntry {
            id: uuid::Uuid::new_v4().to_string(),
            scope: scope.into(),
            key: key.into(),
            content_hash: "b3_00".into(),
            content_size: 4,
            origin_device_id: "origin".into(),
            vector_clock: clock,
            modified_at: 1_753_600_000,
            ttl_seconds: None,
            tags: vec![],
            visibility: Visibility::Safe,
            provider: None,
            derived_from: None,
            deleted: false,
        }
    }

    fn catalog() -> Catalog {
        Catalog::open(std::path::Path::new(":memory:")).unwrap()
    }

    #[test]
    fn upsert_then_get_roundtrips() {
        let c = catalog();
        let e = entry("mace/agent/x", "handoff.md", 1);
        c.upsert(&e).unwrap();
        assert_eq!(c.get("mace/agent/x", "handoff.md").unwrap().unwrap(), e);
    }

    #[test]
    fn a_losing_entry_does_not_overwrite_the_winner() {
        let c = catalog();
        c.upsert(&entry("mace/a", "k", 5)).unwrap();
        c.upsert(&entry("mace/a", "k", 2)).unwrap();
        assert_eq!(c.get("mace/a", "k").unwrap().unwrap().vector_clock, 5);
    }

    #[test]
    fn a_winning_entry_replaces_the_stored_one() {
        let c = catalog();
        c.upsert(&entry("mace/a", "k", 2)).unwrap();
        c.upsert(&entry("mace/a", "k", 9)).unwrap();
        assert_eq!(c.get("mace/a", "k").unwrap().unwrap().vector_clock, 9);
    }

    #[test]
    fn an_always_private_entry_never_produces_a_retraction() {
        let c = catalog();
        let mut private = entry("vault/finance", "taxes.pdf", 1);
        private.visibility = Visibility::Private;
        c.upsert(&private).unwrap();

        assert!(c.retractions_since(&Summary::new()).unwrap().is_empty());
        assert!(c
            .retractions_since(&HashMap::from([("origin".to_string(), 99)]))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn query_matches_trailing_wildcard_scopes() {
        let c = catalog();
        c.upsert(&entry("vault/health/exams", "a", 1)).unwrap();
        c.upsert(&entry("vault/health", "b", 1)).unwrap();
        c.upsert(&entry("vault/finance/q3", "c", 1)).unwrap();
        let mut found: Vec<String> = c
            .query("vault/health/*")
            .unwrap()
            .into_iter()
            .map(|e| e.key)
            .collect();
        found.sort();
        assert_eq!(found, vec!["a".to_string(), "b".to_string()]);
    }

    #[test]
    fn survives_reopen() {
        let dir = std::env::temp_dir().join(format!("mnelink-cat-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("catalog.db");
        Catalog::open(&path)
            .unwrap()
            .upsert(&entry("user/x", "k", 1))
            .unwrap();
        assert!(Catalog::open(&path)
            .unwrap()
            .get("user/x", "k")
            .unwrap()
            .is_some());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn two_connections_can_write_the_same_catalog() {
        let dir = std::env::temp_dir().join(format!("mnelink-cat-conc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("catalog.db");

        let a = Catalog::open(&path).unwrap();
        let b = Catalog::open(&path).unwrap();

        a.upsert(&entry("mace/a", "from-a", 1)).unwrap();
        b.upsert(&entry("mace/b", "from-b", 1)).unwrap();
        a.upsert(&entry("mace/a2", "from-a2", 1)).unwrap();

        assert!(a.get("mace/b", "from-b").unwrap().is_some());
        assert!(b.get("mace/a", "from-a").unwrap().is_some());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn summary_reports_the_highest_clock_per_origin() {
        let c = catalog();
        let mut a1 = entry("s", "k1", 3);
        a1.origin_device_id = "dev-a".into();
        let mut a2 = entry("s", "k2", 7);
        a2.origin_device_id = "dev-a".into();
        let mut b1 = entry("s", "k3", 2);
        b1.origin_device_id = "dev-b".into();
        for entry in [&a1, &a2, &b1] {
            c.upsert(entry).unwrap();
        }

        let summary = c.summary().unwrap();
        assert_eq!(summary.get("dev-a"), Some(&7));
        assert_eq!(summary.get("dev-b"), Some(&2));
    }

    #[test]
    fn entries_since_returns_only_what_the_peer_lacks() {
        let c = catalog();
        let mut a1 = entry("s", "k1", 3);
        a1.origin_device_id = "dev-a".into();
        let mut a2 = entry("s", "k2", 9);
        a2.origin_device_id = "dev-a".into();
        for entry in [&a1, &a2] {
            c.upsert(entry).unwrap();
        }

        let mut have = Summary::new();
        have.insert("dev-a".to_string(), 3);
        let delta = c.entries_since(&have).unwrap();
        assert_eq!(delta.len(), 1);
        assert_eq!(delta[0].vector_clock, 9);
    }

    #[test]
    fn entries_since_includes_origins_the_peer_has_never_seen() {
        let c = catalog();
        let mut b1 = entry("s", "k", 1);
        b1.origin_device_id = "dev-new".into();
        c.upsert(&b1).unwrap();
        assert_eq!(c.entries_since(&Summary::new()).unwrap().len(), 1);
    }

    #[test]
    fn sweep_removes_only_expired_entries() {
        let c = catalog();
        let mut live = entry("s", "live", 1);
        live.modified_at = 1_000;
        live.ttl_seconds = Some(500);
        let mut dead = entry("s", "dead", 1);
        dead.modified_at = 1_000;
        dead.ttl_seconds = Some(10);
        c.upsert(&live).unwrap();
        c.upsert(&dead).unwrap();

        assert_eq!(c.sweep_expired(1_100).unwrap(), 1);
        assert!(c.get("s", "live").unwrap().is_some());
        assert!(c.get("s", "dead").unwrap().is_none());
    }

    #[test]
    fn tombstone_preserves_visibility() {
        let c = catalog();
        let mut private = entry("s", "secret", 1);
        private.visibility = Visibility::Private;
        c.upsert(&private).unwrap();

        c.tombstone("s", "secret", 2, 100).unwrap();
        let tombstone = c.get("s", "secret").unwrap().unwrap();
        assert!(tombstone.deleted);
        assert_eq!(tombstone.visibility, Visibility::Private);
        assert_eq!(tombstone.vector_clock, 2);
    }

    #[test]
    fn merge_is_order_independent_commutative_and_idempotent() {
        let variants = [entry("s", "k", 1), entry("s", "k", 5), entry("s", "k", 3)];
        let orderings = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        for order in orderings {
            let c = catalog();
            for index in order {
                c.upsert(&variants[index]).unwrap();
                c.upsert(&variants[index]).unwrap();
            }
            assert_eq!(
                c.get("s", "k").unwrap().unwrap().vector_clock,
                5,
                "order {order:?} did not converge on the winner"
            );
        }
    }
}
