//! Transport abstraction over the P2P engine.
//!
//! `link-core` code talks to this trait; only `iroh_adapter` implements
//! it. Keeps iroh's types and version churn out of the rest of the tree,
//! and makes the "transport-agnostic architecture" claim in the thesis a
//! property of the code rather than a slide.

use async_trait::async_trait;

use crate::discovery::Discovery;

/// An inbound pairing request that arrived before any trust existed.
pub struct InboundPairing {
    pub node_id: String,
    pub stream: Box<dyn MeshStream>,
}

/// An inbound file-transfer offer from a trusted peer.
pub struct InboundOffer {
    pub node_id: String,
    pub stream: Box<dyn MeshStream>,
}

/// An inbound MDCE sync request from a trusted peer.
pub struct InboundSync {
    pub stream: Box<dyn MeshStream>,
}

/// A bidirectional newline-framed message stream to a trusted peer, opened
/// under a given ALPN (see `crate::alpn`). `send` writes bytes supplied by the
/// caller, which must include a trailing newline; `recv` returns exactly one
/// complete message without that delimiter, reassembling arbitrary QUIC read
/// boundaries along the way.
#[async_trait]
pub trait MeshStream: Send {
    async fn send(&mut self, data: &[u8]) -> anyhow::Result<()>;
    async fn recv(&mut self) -> anyhow::Result<Option<Vec<u8>>>;
    /// Finish the send side, then wait briefly for the peer to close before
    /// releasing the connection. Used by the side that sent the final message.
    async fn finish(self: Box<Self>) -> anyhow::Result<()>;
    /// Finish the send side and release the connection immediately. Used by
    /// the side that has read the final message.
    async fn close(self: Box<Self>) -> anyhow::Result<()>;
}

#[async_trait]
pub trait MeshTransport: Send + Sync {
    /// This device's NodeId in canonical string form.
    fn local_node_id(&self) -> String;

    /// The discovery backend bound to this transport.
    fn discovery(&self) -> &dyn Discovery;

    /// Open a stream to `node_id` under `alpn`. Fails if the peer is not
    /// trusted, not reachable, or rejects the connection.
    async fn open(&self, node_id: &str, alpn: &[u8]) -> anyhow::Result<Box<dyn MeshStream>>;

    /// Dial a peer on the pairing ALPN, deliberately bypassing the outbound
    /// trust gate. This is the only method that may do so; it exists solely
    /// so two strangers can exchange fingerprints.
    async fn open_pairing(&self, node_id: &str) -> anyhow::Result<Box<dyn MeshStream>>;

    /// Take the inbound pairing receiver. Returns `None` if already taken.
    fn inbound_pairing(&self) -> Option<tokio::sync::mpsc::Receiver<InboundPairing>>;

    /// Take the inbound transfer-offer receiver. Returns `None` if already taken.
    fn inbound_offers(&self) -> Option<tokio::sync::mpsc::Receiver<InboundOffer>>;

    /// Take the inbound MDCE sync receiver. Returns `None` if already taken.
    fn inbound_sync(&self) -> Option<tokio::sync::mpsc::Receiver<InboundSync>>;
}
