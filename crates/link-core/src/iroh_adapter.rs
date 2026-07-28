//! The ONLY module in the workspace that may `use iroh::*` beyond the
//! re-exported `SecretKey`/`EndpointId` in `identity`.
//!
//! Pinned against iroh = 1.0.3 (workspace Cargo.toml). If a version bump
//! breaks compilation, it breaks *here* and nowhere else — that is the
//! point of this file. Check docs.rs/iroh for the pinned version before
//! "fixing" call sites elsewhere.

use std::collections::HashMap;
use std::collections::VecDeque;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::{endpoint::presets, Endpoint, EndpointAddr, EndpointId, TransportAddr};
use iroh_mdns_address_lookup::{DiscoveryEvent as MdnsDiscoveryEvent, MdnsAddressLookup};
use link_types::{DiscoverySource, PeerInfo};
use tokio::sync::{broadcast, mpsc, RwLock};

use crate::blobs::{BlobProtocol, BlobStore};
use crate::discovery::{Discovery, DiscoveryEvent};
use crate::identity::Identity;
use crate::transport::{InboundOffer, InboundPairing, InboundSync, MeshStream, MeshTransport};
use crate::trust::TrustStore;
use crate::tailnet::AddressSink;

// Discovery can retain stale LAN addresses while devices restart. A dial must
// therefore fail promptly instead of leaving a pairing, transfer, or sync task
// pending forever.
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

// A blob handler is ancillary to pairing. If its actor is already stuck, do
// not let teardown keep the pairing task alive indefinitely.
const BLOB_PROTOCOL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Live iroh endpoint + discovery state + trust-gated accept loop.
pub struct IrohMesh {
    endpoint: Endpoint,
    mdns: MdnsAddressLookup,
    sink: MemorySink,
    local_node_id: String,
    discovery: MeshDiscovery,
    trust: TrustStore,
    pairing_rx: Mutex<Option<mpsc::Receiver<InboundPairing>>>,
    offers_rx: Mutex<Option<mpsc::Receiver<InboundOffer>>>,
    sync_rx: Mutex<Option<mpsc::Receiver<InboundSync>>>,
    blob_protocol: BlobProtocol,
    accept_task: tokio::task::JoinHandle<()>,
}

impl IrohMesh {
    pub async fn spawn(identity: &Identity, trust: TrustStore, blobs: BlobStore) -> Result<Self> {
        // Local-network (mDNS/swarm) discovery only. `presets::Minimal`
        // avoids the n0 relay/DNS defaults; mDNS is registered below.
        let endpoint = Endpoint::builder(presets::Minimal)
            .secret_key(identity.secret().clone())
            .alpns(vec![
                crate::alpn::SYNC.to_vec(),
                crate::alpn::PAIR.to_vec(),
                crate::alpn::SEND.to_vec(),
                crate::blobs::IROH_BLOBS_ALPN.to_vec(),
            ])
            .bind()
            .await
            .context("binding iroh endpoint")?;
        let mdns = MdnsAddressLookup::builder()
            .service_name("mnelink")
            .build(endpoint.id())
            .context("building mDNS address lookup")?;
        let sink = MemorySink::new();
        let registry = endpoint
            .address_lookup()
            .context("getting endpoint address lookup registry")?;
        registry.add(mdns.clone());
        registry.add(sink.lookup());

        let local_node_id = identity.node_id_string();
        let discovery = MeshDiscovery::new();

        discovery.spawn_ingest(mdns.clone());

        let (pairing_tx, pairing_rx) = mpsc::channel(8);
        let (offers_tx, offers_rx) = mpsc::channel(8);
        let (sync_tx, sync_rx) = mpsc::channel(8);
        let blob_protocol = blobs.protocol();

        // Accept loop: drop anything from an untrusted EndpointId before the
        // application ever sees it, except the pairing ALPN carve-out.
        let accept_task = spawn_accept_loop(
            endpoint.clone(),
            trust.clone(),
            pairing_tx,
            offers_tx,
            sync_tx,
            blob_protocol.clone(),
        );

        Ok(Self {
            endpoint,
            mdns,
            sink,
            local_node_id,
            discovery,
            trust,
            pairing_rx: Mutex::new(Some(pairing_rx)),
            offers_rx: Mutex::new(Some(offers_rx)),
            sync_rx: Mutex::new(Some(sync_rx)),
            blob_protocol,
            accept_task,
        })
    }

    pub async fn shutdown(self) -> Result<()> {
        let Self {
            endpoint,
            mdns,
            accept_task,
            blob_protocol,
            ..
        } = self;
        accept_task.abort();
        // The accept loop owns clones of the blob protocol. Wait until its
        // cancellation has released them before shutting the store down.
        let _ = accept_task.await;
        if tokio::time::timeout(BLOB_PROTOCOL_SHUTDOWN_TIMEOUT, blob_protocol.shutdown())
            .await
            .is_err()
        {
            tracing::warn!("timed out shutting down blob protocol");
        }
        drop(mdns);
        endpoint.close().await;
        Ok(())
    }

    pub async fn fetch_blob(&self, store: &BlobStore, node_id: &str, hash: &str) -> Result<()> {
        store.download_from(&self.endpoint, node_id, hash).await
    }

    /// The sink the tailnet bridge publishes addresses through.
    pub fn address_sink(&self) -> Arc<dyn crate::tailnet::AddressSink> {
        Arc::new(self.sink.clone())
    }

    /// The discovery handle, so the bridge can announce tailnet peers.
    pub fn mesh_discovery(&self) -> MeshDiscovery {
        self.discovery.clone()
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
        // so a typo'd EndpointId can't leak traffic to a stranger.
        if !self.trust.is_trusted(node_id) {
            bail!("refusing to dial untrusted peer {node_id}; pair it first");
        }
        let target = EndpointId::from_str(node_id).context("invalid EndpointId")?;
        let fingerprint = crate::identity::fingerprint_of(&target);
        let conn = tokio::time::timeout(DIAL_TIMEOUT, self.endpoint.connect(target, alpn))
            .await
            .map_err(|_| {
                anyhow!(
                    "could not reach {fingerprint} within {}s; is the device on this network and running `link pair --listen`?",
                    DIAL_TIMEOUT.as_secs()
                )
            })?
            .context("connecting to peer")?;
        let (send, recv) = conn.open_bi().await.context("opening bi-stream")?;
        Ok(Box::new(IrohStream {
            send,
            recv,
            frames: FrameReader::default(),
            _conn: Some(conn),
        }))
    }

    async fn open_pairing(&self, node_id: &str) -> Result<Box<dyn MeshStream>> {
        let target = EndpointId::from_str(node_id).context("invalid EndpointId")?;
        let fingerprint = crate::identity::fingerprint_of(&target);
        let conn = tokio::time::timeout(
            DIAL_TIMEOUT,
            self.endpoint.connect(target, crate::alpn::PAIR),
        )
        .await
        .map_err(|_| {
            anyhow!(
                "could not reach {fingerprint} within {}s; is the device on this network and running `link pair --listen`?",
                DIAL_TIMEOUT.as_secs()
            )
        })?
        .context("connecting to peer for pairing")?;
        let (send, recv) = conn.open_bi().await.context("opening pairing bi-stream")?;
        Ok(Box::new(IrohStream {
            send,
            recv,
            frames: FrameReader::default(),
            _conn: Some(conn),
        }))
    }

    fn inbound_pairing(&self) -> Option<mpsc::Receiver<InboundPairing>> {
        self.pairing_rx.lock().unwrap().take()
    }

    fn inbound_offers(&self) -> Option<mpsc::Receiver<InboundOffer>> {
        self.offers_rx.lock().unwrap().take()
    }

    fn inbound_sync(&self) -> Option<mpsc::Receiver<InboundSync>> {
        self.sync_rx.lock().unwrap().take()
    }
}

fn spawn_accept_loop(
    endpoint: Endpoint,
    trust: TrustStore,
    pairing_tx: mpsc::Sender<InboundPairing>,
    offers_tx: mpsc::Sender<InboundOffer>,
    sync_tx: mpsc::Sender<InboundSync>,
    blob_protocol: BlobProtocol,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let trust = trust.clone();
            let pairing_tx = pairing_tx.clone();
            let offers_tx = offers_tx.clone();
            let sync_tx = sync_tx.clone();
            let blob_protocol = blob_protocol.clone();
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
                let remote = conn.remote_id().to_string();
                // Verified against iroh 1.0.3: `Connection::alpn()` returns
                // `&[u8]`, not an Option. Compare it directly.
                let is_pairing = conn.alpn() == crate::alpn::PAIR;
                let is_send = conn.alpn() == crate::alpn::SEND;
                let is_sync = conn.alpn() == crate::alpn::SYNC;
                let is_blob = conn.alpn() == crate::blobs::IROH_BLOBS_ALPN;

                if !is_pairing && !trust.is_trusted(&remote) {
                    tracing::warn!(peer = %remote, "dropping connection from untrusted peer");
                    conn.close(0u32.into(), b"untrusted");
                    return;
                }

                if is_pairing {
                    // The ONE pre-trust path. Accepting here grants nothing:
                    // the responder still has to confirm a fingerprint before
                    // anything is written to the trust store.
                    let (send, recv) = match conn.accept_bi().await {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::debug!(%err, "pairing stream never opened");
                            return;
                        }
                    };
                    let inbound = InboundPairing {
                        node_id: remote.clone(),
                        stream: Box::new(IrohStream {
                            send,
                            recv,
                            frames: FrameReader::default(),
                            _conn: Some(conn),
                        }),
                    };
                    // try_send, not send: if the queue is full we drop the
                    // request rather than let an unpaired peer make us block.
                    if pairing_tx.try_send(inbound).is_err() {
                        tracing::warn!(peer = %remote, "pairing queue full; dropping request");
                    }
                    return;
                }

                if is_blob {
                    if let Err(err) = blob_protocol.accept(conn).await {
                        tracing::debug!(%err, "blob protocol handler failed");
                    }
                    return;
                }

                if is_send {
                    let (send, recv) = match conn.accept_bi().await {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::debug!(%err, "transfer offer stream never opened");
                            return;
                        }
                    };
                    let inbound = InboundOffer {
                        node_id: remote.clone(),
                        stream: Box::new(IrohStream {
                            send,
                            recv,
                            frames: FrameReader::default(),
                            _conn: Some(conn),
                        }),
                    };
                    if offers_tx.try_send(inbound).is_err() {
                        tracing::warn!(peer = %remote, "transfer offer queue full; dropping request");
                    }
                    return;
                }

                if is_sync {
                    let (send, recv) = match conn.accept_bi().await {
                        Ok(stream) => stream,
                        Err(err) => {
                            tracing::debug!(%err, "sync stream never opened");
                            return;
                        }
                    };
                    let inbound = InboundSync {
                        stream: Box::new(IrohStream {
                            send,
                            recv,
                            frames: FrameReader::default(),
                            _conn: Some(conn),
                        }),
                    };
                    if sync_tx.try_send(inbound).is_err() {
                        tracing::warn!(peer = %remote, "sync queue full; dropping request");
                    }
                    return;
                }

                tracing::info!(peer = %remote, "accepted connection from trusted peer");
                // Hold unknown trusted ALPNs open so the accept gate has a
                // stable accepted state without granting application access.
                conn.closed().await;
            });
        }
    })
}

// ---------------------------------------------------------------------------
// Discovery bridge
// ---------------------------------------------------------------------------

/// Platform-neutral discovery bus fed by iroh's local-network discovery.
#[derive(Clone)]
pub struct MeshDiscovery {
    tx: broadcast::Sender<DiscoveryEvent>,
    known: Arc<RwLock<HashMap<String, PeerInfo>>>,
}

/// `AddressSink` over iroh's in-memory address lookup. The single place
/// where tailnet-learned addresses cross into iroh.
#[derive(Debug, Clone)]
pub struct MemorySink {
    lookup: MemoryLookup,
}

impl MemorySink {
    fn new() -> Self {
        Self {
            lookup: MemoryLookup::new(),
        }
    }

    fn lookup(&self) -> MemoryLookup {
        self.lookup.clone()
    }
}

impl AddressSink for MemorySink {
    fn publish(&self, node_id: &str, addrs: Vec<std::net::SocketAddr>) {
        // A beacon is remote input. A malformed id is dropped, never trusted
        // and never a panic.
        let Ok(id) = EndpointId::from_str(node_id) else {
            tracing::debug!(node_id, "ignoring an unparseable endpoint id from a beacon");
            return;
        };
        let addr = EndpointAddr::new(id).with_addrs(addrs.into_iter().map(TransportAddr::Ip));
        // `set_` rather than `add_`, so a peer that moved to a new tailnet
        // address does not keep accumulating stale ones.
        self.lookup.set_endpoint_info(addr);
    }

    fn retract(&self, node_id: &str) {
        let Ok(id) = EndpointId::from_str(node_id) else {
            return;
        };
        self.lookup.remove_endpoint_info(id);
    }
}

/// mDNS re-announces continuously. Emit only on a real change, so consumers
/// are not woken several times a second for identical state.
fn should_emit(known: &mut HashMap<String, PeerInfo>, info: &PeerInfo) -> bool {
    let mut next = info.clone();
    next.addrs.sort();
    match known.get(&next.node_id) {
        Some(prev) if prev.addrs == next.addrs => false,
        _ => {
            known.insert(next.node_id.clone(), next);
            true
        }
    }
}

impl MeshDiscovery {
    fn new() -> Self {
        let (tx, _) = broadcast::channel(64);
        Self {
            tx,
            known: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Record a peer learned from a tailnet beacon. Reuses `should_emit`,
    /// so an unchanged peer does not wake consumers on every sweep.
    pub async fn record_tailnet_peer(&self, info: PeerInfo) {
        let mut guard = self.known.write().await;
        let emit = should_emit(&mut guard, &info);
        drop(guard);
        if emit {
            let _ = self.tx.send(DiscoveryEvent::Seen(info));
        }
    }

    /// Drop a peer we can no longer see.
    pub async fn expire_peer(&self, node_id: &str) {
        let removed = self.known.write().await.remove(node_id).is_some();
        if removed {
            let _ = self.tx.send(DiscoveryEvent::Expired {
                node_id: node_id.to_string(),
            });
        }
    }

    /// Bridge iroh's discovery stream into `DiscoveryEvent`s.
    fn spawn_ingest(&self, mdns: MdnsAddressLookup) {
        let tx = self.tx.clone();
        let known = self.known.clone();
        tokio::spawn(async move {
            use futures::StreamExt;
            let mut stream = mdns.subscribe().await;
            while let Some(item) = stream.next().await {
                match item {
                    MdnsDiscoveryEvent::Discovered { endpoint_info, .. } => {
                        let node_id = endpoint_info.endpoint_id.to_string();
                        let mut addrs: Vec<String> =
                            endpoint_info.ip_addrs().map(|a| a.to_string()).collect();
                        addrs.sort();
                        let info = PeerInfo {
                            node_id,
                            addrs,
                            source: DiscoverySource::Mdns,
                        };
                        let mut guard = known.write().await;
                        let emit = should_emit(&mut guard, &info);
                        drop(guard);
                        if emit {
                            let _ = tx.send(DiscoveryEvent::Seen(info));
                        }
                    }
                    MdnsDiscoveryEvent::Expired { endpoint_id } => {
                        let node_id = endpoint_id.to_string();
                        known.write().await.remove(&node_id);
                        let _ = tx.send(DiscoveryEvent::Expired { node_id });
                    }
                    _ => {}
                }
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
    frames: FrameReader,
    _conn: Option<iroh::endpoint::Connection>,
}

/// Incrementally reassembles the newline-delimited messages carried on a
/// QUIC byte stream. A read boundary is not a protocol message boundary.
#[derive(Default)]
struct FrameReader {
    partial: Vec<u8>,
    ready: VecDeque<Vec<u8>>,
}

impl FrameReader {
    fn push(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        self.partial.extend_from_slice(bytes);
        let mut frames = Vec::new();
        while let Some(end) = self.partial.iter().position(|byte| *byte == b'\n') {
            let frame = self.partial.drain(..end).collect();
            self.partial.drain(..1);
            frames.push(frame);
        }
        frames
    }

    fn pop(&mut self) -> Option<Vec<u8>> {
        self.ready.pop_front()
    }

    fn buffered_len(&self) -> usize {
        self.partial.len()
    }

    fn queue(&mut self, frames: Vec<Vec<u8>>) {
        self.ready.extend(frames);
    }
}

const MAX_INCOMPLETE_FRAME_BYTES: usize = 8 * 1024 * 1024;

#[async_trait]
impl MeshStream for IrohStream {
    async fn send(&mut self, data: &[u8]) -> Result<()> {
        self.send.write_all(data).await.context("stream write")
    }

    async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        if let Some(frame) = self.frames.pop() {
            return Ok(Some(frame));
        }

        let mut buf = [0u8; 64 * 1024];
        loop {
            match self.recv.read(&mut buf).await.context("stream read")? {
                Some(n) => {
                    let frames = self.frames.push(&buf[..n]);
                    self.frames.queue(frames);
                    if self.frames.buffered_len() > MAX_INCOMPLETE_FRAME_BYTES {
                        bail!("incomplete newline-framed message exceeds {MAX_INCOMPLETE_FRAME_BYTES} bytes");
                    }
                    if let Some(frame) = self.frames.pop() {
                        return Ok(Some(frame));
                    }
                }
                None if self.frames.buffered_len() == 0 => return Ok(None),
                None => bail!("stream ended with an incomplete newline-framed message"),
            }
        }
    }

    async fn finish(mut self: Box<Self>) -> Result<()> {
        self.send.finish().context("finishing stream")?;
        // Pairing is the one pre-trust protocol. Never let a peer that sends
        // a final message and then hangs keep one of our tasks alive forever.
        // Dropping after the timeout releases the connection either way.
        if let Some(conn) = self._conn.as_ref() {
            let _ = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
        }
        Ok(())
    }

    async fn close(mut self: Box<Self>) -> Result<()> {
        self.send.finish().context("finishing stream")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use link_types::{DiscoverySource, PeerInfo};

    fn peer(addrs: &[&str]) -> PeerInfo {
        PeerInfo {
            node_id: "n1".into(),
            addrs: addrs.iter().map(|a| a.to_string()).collect(),
            source: DiscoverySource::Mdns,
        }
    }

    #[test]
    fn an_unchanged_announcement_is_not_re_emitted() {
        let mut known = HashMap::new();
        assert!(should_emit(&mut known, &peer(&["1.2.3.4:1"])));
        assert!(!should_emit(&mut known, &peer(&["1.2.3.4:1"])));
    }

    #[test]
    fn a_changed_address_set_is_re_emitted() {
        let mut known = HashMap::new();
        assert!(should_emit(&mut known, &peer(&["1.2.3.4:1"])));
        assert!(should_emit(&mut known, &peer(&["1.2.3.4:1", "5.6.7.8:2"])));
    }

    #[test]
    fn frames_split_across_reads_are_reassembled() {
        let mut r = FrameReader::default();
        assert!(r.push(b"{\"a\":1").is_empty());
        assert_eq!(r.push(b"23}\n"), vec![b"{\"a\":123}".to_vec()]);
    }

    #[test]
    fn two_frames_in_one_read_both_emerge() {
        let mut r = FrameReader::default();
        assert_eq!(
            r.push(b"one\ntwo\n"),
            vec![b"one".to_vec(), b"two".to_vec()]
        );
    }

    #[test]
    fn a_trailing_partial_frame_is_held_until_complete() {
        let mut r = FrameReader::default();
        assert_eq!(r.push(b"done\npart"), vec![b"done".to_vec()]);
        assert!(r.push(b"ial").is_empty());
        assert_eq!(r.push(b"\n"), vec![b"partial".to_vec()]);
    }

    #[tokio::test]
    async fn tailnet_peers_are_recorded_and_expired() {
        let discovery = MeshDiscovery::new();
        let mut events = discovery.subscribe();

        let info = PeerInfo {
            node_id: "peer-a".into(),
            addrs: vec!["100.64.0.7:41641".into()],
            source: DiscoverySource::Tailnet,
        };
        discovery.record_tailnet_peer(info.clone()).await;

        let DiscoveryEvent::Seen(seen) = events.recv().await.unwrap() else {
            panic!("expected Seen");
        };
        assert_eq!(seen.source, DiscoverySource::Tailnet);
        assert_eq!(discovery.current_peers().await.len(), 1);

        // Re-recording identical state must not wake consumers again.
        discovery.record_tailnet_peer(info).await;
        assert!(events.try_recv().is_err(), "unchanged state must not re-emit");

        discovery.expire_peer("peer-a").await;
        let DiscoveryEvent::Expired { node_id } = events.recv().await.unwrap() else {
            panic!("expected Expired");
        };
        assert_eq!(node_id, "peer-a");
        assert!(discovery.current_peers().await.is_empty());
    }

    #[test]
    fn address_sink_ignores_an_unparseable_node_id() {
        let sink = MemorySink::new();
        // Must not panic — a hostile or buggy beacon can send anything.
        sink.publish("not-a-valid-endpoint-id", vec!["100.64.0.7:41641".parse().unwrap()]);
        sink.retract("not-a-valid-endpoint-id");
    }
}
