//! The MDCE sync leak boundary.
//!
//! Every entry that leaves this device passes through `syncable` immediately
//! before it is sent. Keep this function small enough to audit at a glance:
//! once private metadata is on the wire there is no recovery.

use link_types::MdceEntry;

use crate::catalog::Retraction;

/// A record considered for an outbound sync message.
pub trait SyncableRecord {
    fn may_sync(&self) -> bool;
}

impl SyncableRecord for MdceEntry {
    fn may_sync(&self) -> bool {
        self.visibility.syncs_metadata()
    }
}

impl SyncableRecord for Retraction {
    fn may_sync(&self) -> bool {
        // This is unconditionally true because Catalog::retractions_since
        // enforces the safety property upstream: it selects only identities
        // the peer's summary proves it already saw while public. A retraction
        // has none of the new private entry's payload or metadata.
        true
    }
}

/// Select entries permitted to appear in a sync delta.
///
/// A private entry never syncs—not its payload, metadata, or a tombstone that
/// reveals that it once existed.
pub fn syncable<T: SyncableRecord>(entries: Vec<T>) -> Vec<T> {
    entries
        .into_iter()
        .filter(SyncableRecord::may_sync)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use link_types::{MdceEntry, Visibility};

    fn e(key: &str, visibility: Visibility) -> MdceEntry {
        MdceEntry {
            id: key.into(),
            scope: "vault/x".into(),
            key: key.into(),
            content_hash: "b3_00".into(),
            content_size: 1,
            origin_device_id: "o".into(),
            vector_clock: 1,
            modified_at: 1,
            ttl_seconds: None,
            tags: vec![],
            visibility,
            provider: None,
            derived_from: None,
            deleted: false,
        }
    }

    #[test]
    fn private_entries_are_never_syncable() {
        let out = syncable(vec![
            e("a", Visibility::Private),
            e("b", Visibility::MeshLocked),
            e("c", Visibility::Safe),
        ]);
        let keys: Vec<&str> = out.iter().map(|entry| entry.key.as_str()).collect();
        assert_eq!(keys, vec!["b", "c"], "private must be dropped");
    }

    #[test]
    fn an_all_private_set_yields_nothing() {
        assert!(syncable(vec![e("a", Visibility::Private)]).is_empty());
    }

    #[test]
    fn a_private_tombstone_is_also_withheld() {
        let mut tombstone = e("a", Visibility::Private);
        tombstone.deleted = true;
        assert!(syncable(vec![tombstone]).is_empty());
    }
}
