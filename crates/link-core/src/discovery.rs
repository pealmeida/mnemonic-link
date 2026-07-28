//! Platform-pluggable peer discovery.
//!
//! Desktop and Android use iroh's built-in mDNS/local-swarm discovery.
//! iOS will need a Bonjour-backed implementation (`NSBonjourServices` +
//! local-network permission) that feeds resolved addresses into the same
//! event stream — which is exactly why this is a trait and not a concrete
//! type. See docs/DECISIONS.md ADR-1.

use async_trait::async_trait;
use link_types::PeerInfo;
use tokio::sync::broadcast;

/// Events emitted by a discovery backend.
#[derive(Debug, Clone)]
pub enum DiscoveryEvent {
    /// A peer appeared or refreshed its announcement.
    Seen(PeerInfo),
    /// A previously seen peer expired / went away.
    Expired { node_id: String },
}

#[async_trait]
pub trait Discovery: Send + Sync {
    /// Subscribe to the live event stream. Multiple subscribers allowed
    /// (CLI `peers --watch`, the UI device list, the sync scheduler).
    fn subscribe(&self) -> broadcast::Receiver<DiscoveryEvent>;

    /// Snapshot of currently-known peers.
    async fn current_peers(&self) -> Vec<PeerInfo>;
}
