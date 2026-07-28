//! Transport abstraction over the P2P engine.
//!
//! `link-core` code talks to this trait; only `iroh_adapter` implements
//! it. Keeps iroh's types and version churn out of the rest of the tree,
//! and makes the "transport-agnostic architecture" claim in the thesis a
//! property of the code rather than a slide.

use async_trait::async_trait;

use crate::discovery::Discovery;

/// A bidirectional byte stream to a trusted peer, opened under a given
/// ALPN (see `crate::alpn`).
#[async_trait]
pub trait MeshStream: Send {
    async fn send(&mut self, data: &[u8]) -> anyhow::Result<()>;
    async fn recv(&mut self) -> anyhow::Result<Option<Vec<u8>>>;
    async fn finish(self: Box<Self>) -> anyhow::Result<()>;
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
}
