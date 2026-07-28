pub mod filter;

use anyhow::{bail, Context, Result};
use link_types::MdceEntry;
use serde::{Deserialize, Serialize};

use crate::catalog::{Retraction, Summary};
use crate::transport::{MeshStream, MeshTransport};
use crate::LinkNode;

/// Messages exchanged by a single MDCE sync session.
#[derive(Debug, Serialize, Deserialize)]
pub enum SyncMessage {
    Summary(Summary),
    Request(Summary),
    Delta(Vec<MdceEntry>),
    Retract(Vec<Retraction>),
    Done,
}

/// Counts of catalog records exchanged by one sync session.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SyncStats {
    pub sent: usize,
    pub received: usize,
}

fn encode(message: &SyncMessage) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(message).context("encoding sync message")?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn decode(bytes: &[u8]) -> Result<SyncMessage> {
    serde_json::from_slice(bytes).context("decoding sync message")
}

async fn receive(stream: &mut dyn MeshStream) -> Result<SyncMessage> {
    let bytes = stream
        .recv()
        .await?
        .context("sync stream closed before its next message")?;
    decode(&bytes)
}

async fn send_delta(stream: &mut dyn MeshStream, entries: Vec<MdceEntry>) -> Result<usize> {
    // This is the sole audit boundary for every entry leaving this device.
    // Keep it directly adjacent to the transmission so no future branch can
    // accidentally reuse an unfiltered delta.
    let entries = filter::syncable(entries);
    let count = entries.len();
    stream.send(&encode(&SyncMessage::Delta(entries))?).await?;
    Ok(count)
}

fn apply_delta(node: &LinkNode, entries: Vec<MdceEntry>) -> Result<usize> {
    let count = entries.len();
    for entry in entries {
        // Catalog::upsert is the only conflict-resolution point (ADR-6).
        node.catalog.upsert(&entry)?;
    }
    Ok(count)
}

fn apply_retractions(node: &LinkNode, retractions: Vec<Retraction>) -> Result<()> {
    for retraction in retractions {
        node.catalog.retract(&retraction)?;
    }
    Ok(())
}

async fn send_retractions(
    node: &LinkNode,
    stream: &mut dyn MeshStream,
    peer_summary: &Summary,
) -> Result<()> {
    // A retraction is only emitted for metadata this peer's summary proves it
    // already saw. It never contains a private entry or its fields.
    let retractions = filter::syncable(node.catalog.retractions_since(peer_summary)?);
    stream
        .send(&encode(&SyncMessage::Retract(retractions))?)
        .await
}

/// Start a trusted, bidirectional summary-and-delta sync session.
pub async fn initiate(node: &LinkNode, peer_node_id: &str) -> Result<SyncStats> {
    let mut stream = node.mesh.open(peer_node_id, crate::alpn::SYNC).await?;
    let mut stats = SyncStats::default();

    stream
        .send(&encode(&SyncMessage::Summary(node.catalog.summary()?))?)
        .await?;

    match receive(stream.as_mut()).await? {
        SyncMessage::Delta(entries) => stats.received += apply_delta(node, entries)?,
        message => bail!("expected sync delta after summary, got {message:?}"),
    }
    match receive(stream.as_mut()).await? {
        SyncMessage::Retract(retractions) => apply_retractions(node, retractions)?,
        message => bail!("expected sync retractions after delta, got {message:?}"),
    }
    let peer_summary = match receive(stream.as_mut()).await? {
        SyncMessage::Summary(summary) => summary,
        message => bail!("expected peer summary after delta, got {message:?}"),
    };

    stats.sent += send_delta(stream.as_mut(), node.catalog.entries_since(&peer_summary)?).await?;
    send_retractions(node, stream.as_mut(), &peer_summary).await?;
    stream.send(&encode(&SyncMessage::Done)?).await?;
    stream.finish().await?;
    Ok(stats)
}

/// Respond to one trusted inbound summary-and-delta sync session.
pub async fn respond(node: &LinkNode, mut stream: Box<dyn MeshStream>) -> Result<SyncStats> {
    let mut stats = SyncStats::default();
    let peer_summary = match receive(stream.as_mut()).await? {
        SyncMessage::Summary(summary) => summary,
        message => bail!("expected sync summary first, got {message:?}"),
    };

    stats.sent += send_delta(stream.as_mut(), node.catalog.entries_since(&peer_summary)?).await?;
    send_retractions(node, stream.as_mut(), &peer_summary).await?;
    stream
        .send(&encode(&SyncMessage::Summary(node.catalog.summary()?))?)
        .await?;
    match receive(stream.as_mut()).await? {
        SyncMessage::Delta(entries) => stats.received += apply_delta(node, entries)?,
        message => bail!("expected reciprocal sync delta, got {message:?}"),
    }
    match receive(stream.as_mut()).await? {
        SyncMessage::Retract(retractions) => apply_retractions(node, retractions)?,
        message => bail!("expected reciprocal sync retractions, got {message:?}"),
    }
    match receive(stream.as_mut()).await? {
        SyncMessage::Done => {}
        message => bail!("expected sync completion, got {message:?}"),
    }
    stream.close().await?;
    Ok(stats)
}
