//! Zero-trust LAN: being on the same Wi-Fi grants nothing.
//!
//! The `TrustStore` is the single source of truth for which NodeIds may
//! open connections to this device. It backs the accept-gate in
//! `iroh_adapter` and the pairing flow in the CLI/UI.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use link_types::TrustedPeer;

/// Cloneable handle to the shared trust state. Cheap to clone; all clones
/// see the same underlying store.
#[derive(Clone)]
pub struct TrustStore {
    inner: Arc<RwLock<Inner>>,
}

struct Inner {
    path: PathBuf,
    peers: HashMap<String, TrustedPeer>,
}

impl TrustStore {
    pub fn load_or_default(path: &std::path::Path) -> Result<Self> {
        let peers = if path.exists() {
            let raw = std::fs::read_to_string(path)
                .with_context(|| format!("reading {}", path.display()))?;
            let list: Vec<TrustedPeer> =
                serde_json::from_str(&raw).context("trusted_peers.json is malformed")?;
            list.into_iter().map(|p| (p.node_id.clone(), p)).collect()
        } else {
            HashMap::new()
        };
        Ok(Self {
            inner: Arc::new(RwLock::new(Inner {
                path: path.to_path_buf(),
                peers,
            })),
        })
    }

    /// The accept-gate check. Hot path: read lock only.
    pub fn is_trusted(&self, node_id: &str) -> bool {
        self.inner.read().unwrap().peers.contains_key(node_id)
    }

    pub fn list(&self) -> Vec<TrustedPeer> {
        let mut v: Vec<_> = self.inner.read().unwrap().peers.values().cloned().collect();
        v.sort_by(|a, b| a.alias.cmp(&b.alias));
        v
    }

    /// Add (or re-alias) a trusted peer and persist immediately.
    pub fn add(&self, node_id: String, alias: String) -> Result<TrustedPeer> {
        let peer = TrustedPeer {
            node_id: node_id.clone(),
            alias,
            paired_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        };
        let mut inner = self.inner.write().unwrap();
        inner.peers.insert(node_id, peer.clone());
        persist(&inner)?;
        Ok(peer)
    }

    /// Remove a peer (revoke trust) and persist immediately.
    pub fn remove(&self, node_id: &str) -> Result<bool> {
        let mut inner = self.inner.write().unwrap();
        let removed = inner.peers.remove(node_id).is_some();
        if removed {
            persist(&inner)?;
        }
        Ok(removed)
    }
}

/// Atomic-ish persistence: write to a temp file, then rename. Prevents a
/// crash mid-write from corrupting the trust store (which would fail-open
/// to an *empty* store — safe direction, but annoying).
fn persist(inner: &Inner) -> Result<()> {
    let list: Vec<&TrustedPeer> = inner.peers.values().collect();
    let json = serde_json::to_string_pretty(&list)?;
    let tmp = inner.path.with_extension("json.tmp");
    if let Some(parent) = inner.path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&tmp, json)?;
    std::fs::rename(&tmp, &inner.path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_gate() {
        let dir = std::env::temp_dir().join(format!("mnelink-trust-{}", std::process::id()));
        let path = dir.join("trusted_peers.json");

        let store = TrustStore::load_or_default(&path).unwrap();
        assert!(!store.is_trusted("abc"));
        store.add("abc".into(), "MacBook Air".into()).unwrap();
        assert!(store.is_trusted("abc"));

        // Fresh load sees the persisted peer.
        let reloaded = TrustStore::load_or_default(&path).unwrap();
        assert!(reloaded.is_trusted("abc"));
        assert_eq!(reloaded.list()[0].alias, "MacBook Air");

        reloaded.remove("abc").unwrap();
        assert!(!TrustStore::load_or_default(&path)
            .unwrap()
            .is_trusted("abc"));
        std::fs::remove_dir_all(dir).ok();
    }
}
