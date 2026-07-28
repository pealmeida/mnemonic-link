//! # link-types
//!
//! Shared, dependency-light schema types for the MneLINK ecosystem.
//! This crate is the *contract* between `link-core`, the Tauri UI, and
//! external providers such as Sovereign Vault. Keep it small and stable:
//! anything here is effectively a wire/persistence format.

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Visibility (Sovereign Vault integration — see docs/PROVIDER_API.md)
// ---------------------------------------------------------------------------

/// How far an MDCE entry is allowed to travel through the mesh.
///
/// Ordering matters: `Private < MeshLocked < Safe` in *permissiveness*.
/// A provider collection's declared visibility acts as a **ceiling**:
/// an entry can never be pushed with a visibility more permissive than
/// its collection allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Visibility {
    /// Never leaves the origin device. Not even metadata is synced.
    Private,
    /// Metadata syncs across the mesh; the blob fetch requires an
    /// explicit consent approval on the origin device.
    MeshLocked,
    /// Metadata and blob are freely fetchable by any paired device.
    Safe,
}

impl Visibility {
    /// `true` if this entry's metadata may be included in MDCE sync deltas.
    pub fn syncs_metadata(self) -> bool {
        !matches!(self, Visibility::Private)
    }

    /// `true` if a remote blob fetch is allowed without a consent prompt.
    pub fn allows_unattended_fetch(self) -> bool {
        matches!(self, Visibility::Safe)
    }
}

// ---------------------------------------------------------------------------
// MDCE catalog entry
// ---------------------------------------------------------------------------

/// One entry in the MDCE (Multi-Device Context Exchange) catalog.
///
/// The index is cheap; the data is expensive. This struct is the ~200-byte
/// metadata record that syncs across the mesh. The payload itself is an
/// iroh blob addressed by `content_hash` and only moves on explicit fetch.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MdceEntry {
    /// Stable identity of this entry (uuid v4).
    pub id: String,
    /// Namespaced scope, e.g. `mace/agent/hermes-01`, `vault/finance/q3`,
    /// `user/manual-drop`. See `scopes` module for reserved namespaces.
    pub scope: String,
    /// Key within the scope, e.g. `session_handoff.md`.
    pub key: String,
    /// BLAKE3 hash of the payload, `b3_` prefixed hex.
    pub content_hash: String,
    /// Payload size in bytes.
    pub content_size: u64,
    /// Ed25519 public key (z-base32 / iroh NodeId string) of the device
    /// where the payload currently lives.
    pub origin_device_id: String,
    /// Per-device modification counter (see `LwwStamp`).
    pub vector_clock: u64,
    /// Unix timestamp (seconds) of last modification.
    pub modified_at: u64,
    /// Optional expiry; `None` means the entry does not expire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
    /// Free-form tags, e.g. `status:completed`, `project:link`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// How far this entry may travel. Defaults to `Safe` for plain
    /// MACE/user entries; providers set this per their manifest ceiling.
    #[serde(default = "default_visibility")]
    pub visibility: Visibility,
    /// Registered provider that owns this entry's scope (e.g.
    /// `sovereign-vault`). `None` for plain agent/user entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// If this entry is a sanitized derivative ("safe context"), the
    /// `content_hash` of the raw entry it was derived from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derived_from: Option<String>,
    /// Tombstone flag. Deletions propagate; they are never hard-removed
    /// until every trusted peer has converged past them.
    #[serde(default)]
    pub deleted: bool,
}

fn default_visibility() -> Visibility {
    Visibility::Safe
}

impl MdceEntry {
    /// The (scope, key) pair is the logical identity used for LWW conflict
    /// resolution across the mesh.
    pub fn logical_key(&self) -> (&str, &str) {
        (&self.scope, &self.key)
    }

    pub fn lww_stamp(&self) -> LwwStamp<'_> {
        LwwStamp {
            vector_clock: self.vector_clock,
            modified_at: self.modified_at,
            origin_device_id: &self.origin_device_id,
        }
    }

    /// LWW resolution per the LINK architecture doc §4:
    /// 1. higher vector clock wins;
    /// 2. tie → higher unix timestamp wins;
    /// 3. tie → deterministic fallback on alphanumeric origin device id.
    pub fn wins_over(&self, other: &MdceEntry) -> bool {
        self.lww_stamp() > other.lww_stamp()
    }
}

/// Comparable LWW stamp. Derived `Ord` compares fields in declaration
/// order, which encodes exactly the resolution rules above.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LwwStamp<'a> {
    pub vector_clock: u64,
    pub modified_at: u64,
    pub origin_device_id: &'a str,
}

// ---------------------------------------------------------------------------
// Provider registration (Sovereign Vault et al.)
// ---------------------------------------------------------------------------

/// Manifest a provider submits on `POST /v1/providers/register`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderManifest {
    /// Stable machine id, e.g. `sovereign-vault`.
    pub provider_id: String,
    /// Human-facing name, e.g. `Sovereign Vault`.
    pub name: String,
    /// Scope policies this provider owns. Only the registered provider
    /// may write entries into these scopes.
    pub collections: Vec<CollectionPolicy>,
}

/// Per-collection policy. `default_visibility` is both the default for
/// entries pushed without an explicit visibility *and* the permissiveness
/// ceiling for the whole collection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionPolicy {
    /// Scope pattern. Only trailing-wildcard patterns are supported:
    /// `vault/health/*` matches `vault/health/exams` and deeper.
    pub scope: String,
    pub default_visibility: Visibility,
}

impl CollectionPolicy {
    /// Trailing-wildcard scope matching (`prefix/*`).
    pub fn matches(&self, scope: &str) -> bool {
        match self.scope.strip_suffix("/*") {
            Some(prefix) => {
                scope == prefix
                    || scope
                        .strip_prefix(prefix)
                        .is_some_and(|rest| rest.starts_with('/'))
            }
            None => self.scope == scope,
        }
    }

    /// Enforce the ceiling: clamp a requested visibility to the maximum
    /// this collection allows.
    pub fn clamp(&self, requested: Visibility) -> Visibility {
        requested.min(self.default_visibility)
    }
}

// ---------------------------------------------------------------------------
// Reserved scope namespaces
// ---------------------------------------------------------------------------

pub mod scopes {
    /// Agent-to-agent context (MACE operational layer).
    pub const MACE: &str = "mace/";
    /// Sovereign Vault provider namespace.
    pub const VAULT: &str = "vault/";
    /// Manual drops made by the human through the UI.
    pub const USER: &str = "user/";
}

// ---------------------------------------------------------------------------
// Peer / discovery types shared with the UI
// ---------------------------------------------------------------------------

/// A device seen on the local network (may or may not be trusted yet).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    /// iroh NodeId (z-base32 of the Ed25519 public key).
    pub node_id: String,
    /// Best-known direct socket addresses.
    pub addrs: Vec<String>,
    /// Where we learned about this peer.
    pub source: DiscoverySource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiscoverySource {
    Mdns,
    Manual,
    /// Learned from a peer's identity beacon over the user's tailnet.
    Tailnet,
}

/// A peer the user has explicitly paired with (persisted in
/// `trusted_peers.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedPeer {
    pub node_id: String,
    /// Human alias chosen at pairing time, e.g. "MacBook Air".
    pub alias: String,
    /// Unix timestamp of pairing.
    pub paired_at: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(clock: u64, ts: u64, origin: &str) -> MdceEntry {
        MdceEntry {
            id: "x".into(),
            scope: "mace/agent/test".into(),
            key: "k".into(),
            content_hash: "b3_00".into(),
            content_size: 1,
            origin_device_id: origin.into(),
            vector_clock: clock,
            modified_at: ts,
            ttl_seconds: None,
            tags: vec![],
            visibility: Visibility::Safe,
            provider: None,
            derived_from: None,
            deleted: false,
        }
    }

    #[test]
    fn lww_clock_beats_timestamp() {
        assert!(entry(2, 100, "a").wins_over(&entry(1, 999, "z")));
    }

    #[test]
    fn lww_timestamp_breaks_clock_tie() {
        assert!(entry(1, 200, "a").wins_over(&entry(1, 100, "z")));
    }

    #[test]
    fn lww_origin_id_is_deterministic_final_tiebreak() {
        assert!(entry(1, 100, "zzz").wins_over(&entry(1, 100, "aaa")));
        assert!(!entry(1, 100, "aaa").wins_over(&entry(1, 100, "zzz")));
    }

    #[test]
    fn private_never_syncs() {
        assert!(!Visibility::Private.syncs_metadata());
        assert!(Visibility::MeshLocked.syncs_metadata());
        assert!(Visibility::Safe.syncs_metadata());
    }

    #[test]
    fn collection_ceiling_clamps_permissiveness() {
        let health = CollectionPolicy {
            scope: "vault/health/*".into(),
            default_visibility: Visibility::Private,
        };
        // A buggy provider build cannot leak a private collection.
        assert_eq!(health.clamp(Visibility::Safe), Visibility::Private);

        let projects = CollectionPolicy {
            scope: "vault/projects/*".into(),
            default_visibility: Visibility::Safe,
        };
        // Less permissive than the ceiling is always allowed.
        assert_eq!(projects.clamp(Visibility::MeshLocked), Visibility::MeshLocked);
    }

    #[test]
    fn scope_pattern_matching() {
        let p = CollectionPolicy {
            scope: "vault/health/*".into(),
            default_visibility: Visibility::Private,
        };
        assert!(p.matches("vault/health/exams"));
        assert!(p.matches("vault/health/exams/2026"));
        assert!(p.matches("vault/health"));
        assert!(!p.matches("vault/healthcare/x"));
        assert!(!p.matches("vault/finance/q3"));
    }
}
