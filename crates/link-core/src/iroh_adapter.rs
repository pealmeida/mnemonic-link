//! The ONLY module in the workspace that may `use iroh::*` beyond the
//! re-exported `SecretKey`/`NodeId` in `identity`.
//!
//! Pinned against iroh = 1.0.3 (workspace Cargo.toml). If a version bump
//! breaks compilation, it breaks *here* and nowhere else — that is the
//! point of this file. Check docs.rs/iroh for the pinned version before
//! "fixing" call sites elsewhere.

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use iroh::{Endpoint, NodeId};
use link_types::{DiscoverySource, PeerInfo};
use tokio::sync::{broadcast, RwLock};

use crate::discovery::{Discovery, DiscoveryEvent};
use crate::identity::Identity;
use crate::transport::{MeshStream, MeshTransport};
use crate::trust::TrustStore;

/// Live iroh endpoint + discovery state + trust-gated accept loop.
pub struct IrohMesh {
    endpoint: Endpoint,
    local_node_id: String,
    discovery: MeshDiscovery,
    trust: TrustStore,
    accept_task: tokio::task::JoinHandle<()>,
}

impl IrohMesh {
    pub async fn spawn(identity: &Identity, trust: TrustStore) -> Result<Self> {
        // Local-network (mDNS/swarm) discovery only — LINK is local-first
        // and v1 has no internet relay (PRD §6). `discovery_local_network`
        // requires the `discovery-local-network` cargo feature.
        let endpoint = Endpoint::builder()
            .secret_key(identity.secret().clone())
            .alpns(vec![crate::alpn::SYNC.to_vec()])
            .discovery_local_network()
            .bind()
            .await
            .context("binding iroh endpoint")?;

        let local_node_id = identity.node_id_string();
        let discovery = MeshDiscovery::new();

        // Feed iroh's discovery stream into our platform-neutral event bus.
        discovery.spawn_ingest(&endpoint);

        // Accept loop: drop anything from an untrusted NodeId before the
        // application ever sees it (Zero-Trust LAN, arch doc §5).
        let accept_task = spawn_accept_loop(endpoint.clone(), trust.clone());

        Ok(Self {
            endpoint,
            local_node_id,
            discovery,
            trust,
            accept_task,
        })
    }

    pub async fn shutdown(self) -> Result<()> {
        self.accept_task.abort();
        self.endpoint.close().await;
        Ok(())
    }
}

#[async_trait]
impl MeshTransport for IrohMesh {
    fn local_node_id(&self) -> String {
        self.local_node_id.clone()
    }

    fn discovery(&self) -> &dyn Discovery {
        &self.discovery
    }

    async fn open(&self, node_id: &str, alpn: &[u8]) -> Result<Box<dyn MeshStream>> {
        // Outbound is also gated: we never dial devices we don't trust,
        // so a typo'd NodeId can't leak traffic to a stranger.
        if !self.trust.is_trusted(node_id) {
            bail!("refusing to dial untrusted peer {node_id}; pair it first");
        }
        let target = NodeId::from_str(node_id).context("invalid NodeId")?;
        let conn = self
            .endpoint
            .connect(target, alpn)
            .await
            .context("connecting to peer")?;
        let (send, recv) = conn.open_bi().await.context("opening bi-stream")?;
        Ok(Box::new(IrohStream { send, recv }))
    }
}

fn spawn_accept_loop(endpoint: Endpoint, trust: TrustStore) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let trust = trust.clone();
            tokio::spawn(async move {
                let connecting = match incoming.accept() {
                    Ok(c) => c,
                    Err(err) => {
                        tracing::debug!(%err, "failed to accept incoming");
                        return;
                    }
                };
                let conn = match connecting.await {
                    Ok(c) => c,
                    Err(err) => {
                        tracing::debug!(%err, "handshake failed");
                        return;
                    }
                };
                let remote = match conn.remote_node_id() {
                    Ok(id) => id.to_string(),
                    Err(_) => {
                        conn.close(0u32.into(), b"unidentified");
                        return;
                    }
                };
                if !trust.is_trusted(&remote) {
                    tracing::warn!(peer = %remote, "dropping connection from untrusted peer");
                    conn.close(0u32.into(), b"untrusted");
                    return;
                }
                tracing::info!(peer = %remote, "accepted connection from trusted peer");
                // M2: hand `conn` to the MDCE sync protocol handler based
                // on its ALPN. For M0/M1 we accept and hold; protocol
                // handlers land with the catalog.
                let _ = conn;
            });
        }
    })
}

// ---------------------------------------------------------------------------
// Discovery bridge
// ---------------------------------------------------------------------------

/// Platform-neutral discovery bus fed by iroh's local-network discovery.
pub struct MeshDiscovery {
    tx: broadcast::Sender<DiscoveryEvent>,
    known: Arc<RwLock<HashMap<String, PeerInfo>>>,
}

impl MeshDiscovery {
    fn new() -> Self {
        let (tx, _) = broadcast::channel(64);
        Self {
            tx,
            known: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Bridge iroh's discovery stream into `DiscoveryEvent`s.
    fn spawn_ingest(&self, endpoint: &Endpoint) {
        let tx = self.tx.clone();
        let known = self.known.clone();
        let mut stream = endpoint.discovery_stream();
        tokio::spawn(async move {
            use futures::StreamExt;
            while let Some(item) = stream.next().await {
                let Ok(discovered) = item else { continue };
                // NOTE(M0): field/method names on the discovery item are
                // the most version-sensitive part of this file. Against
                // iroh 1.0.x the item exposes the remote's node id and
                // its direct addresses; adjust accessors to the pinned
                // docs if the names drifted.
                let node_id = discovered.node_id().to_string();
                let addrs: Vec<String> = discovered
                    .node_addr()
                    .direct_addresses()
                    .map(|a| a.to_string())
                    .collect();
                let info = PeerInfo {
                    node_id: node_id.clone(),
                    addrs,
                    source: DiscoverySource::Mdns,
                };
                known.write().await.insert(node_id, info.clone());
                let _ = tx.send(DiscoveryEvent::Seen(info));
            }
        });
    }
}

#[async_trait]
impl Discovery for MeshDiscovery {
    fn subscribe(&self) -> broadcast::Receiver<DiscoveryEvent> {
        self.tx.subscribe()
    }

    async fn current_peers(&self) -> Vec<PeerInfo> {
        let mut v: Vec<_> = self.known.read().await.values().cloned().collect();
        v.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        v
    }
}

// ---------------------------------------------------------------------------
// Stream wrapper
// ---------------------------------------------------------------------------

struct IrohStream {
    send: iroh::endpoint::SendStream,
    recv: iroh::endpoint::RecvStream,
}

#[async_trait]
impl MeshStream for IrohStream {
    async fn send(&mut self, data: &[u8]) -> Result<()> {
        self.send.write_all(data).await.context("stream write")
    }

    async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        let mut buf = vec![0u8; 64 * 1024];
        match self.recv.read(&mut buf).await.context("stream read")? {
            Some(n) => {
                buf.truncate(n);
                Ok(Some(buf))
            }
            None => Ok(None),
        }
    }

    async fn finish(mut self: Box<Self>) -> Result<()> {
        self.send.finish().context("finishing stream")?;
        Ok(())
    }
}
