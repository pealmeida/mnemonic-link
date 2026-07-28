use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use link_core::discovery::DiscoveryEvent;
use link_core::transport::MeshTransport;
use link_core::LinkNode;
use link_types::{MdceEntry, Visibility};

pub fn temp_root() -> (PathBuf, Cleanup) {
    let root = unique_temp_dir();
    let cleanup = Cleanup(root.clone());
    (root, cleanup)
}

#[allow(dead_code)]
pub async fn wait_for_peer(node: &LinkNode, peer_id: &str) -> Result<()> {
    let mut events = node.mesh.discovery().subscribe();
    let deadline = tokio::time::sleep(Duration::from_secs(30));
    tokio::pin!(deadline);

    loop {
        if node
            .mesh
            .discovery()
            .current_peers()
            .await
            .iter()
            .any(|peer| peer.node_id == peer_id)
        {
            return Ok(());
        }

        tokio::select! {
            _ = &mut deadline => {
                bail!("timed out waiting for node A to discover node B via mDNS");
            }
            event = events.recv() => {
                match event {
                    Ok(DiscoveryEvent::Seen(peer)) if peer.node_id == peer_id => return Ok(()),
                    Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(err) => return Err(err).context("discovery subscription closed"),
                }
            }
        }
    }
}

#[allow(dead_code)]
pub async fn pair_both_ways(a: &LinkNode, b: &LinkNode) -> Result<()> {
    let b_id = b.identity.node_id_string();
    let b_respond = async {
        let mut inbound = b
            .mesh
            .inbound_pairing()
            .context("B pairing receiver already taken")?;
        let request = inbound.recv().await.context("B pairing channel closed")?;
        link_core::pairing::respond(b, request, "node-b", |_fingerprint, _alias| async { true }).await
    };
    let (a_result, b_result) = tokio::join!(
        link_core::pairing::initiate(a, &b_id, "node-a", |_fingerprint| async { true }),
        b_respond
    );
    a_result?.context("A pairing was unexpectedly rejected")?;
    b_result?.context("B pairing was unexpectedly rejected")?;

    let a_id = a.identity.node_id_string();
    let a_respond = async {
        let mut inbound = a
            .mesh
            .inbound_pairing()
            .context("A pairing receiver already taken")?;
        let request = inbound.recv().await.context("A pairing channel closed")?;
        link_core::pairing::respond(a, request, "node-a", |_fingerprint, _alias| async { true }).await
    };
    let (b_result, a_result) = tokio::join!(
        link_core::pairing::initiate(b, &a_id, "node-b", |_fingerprint| async { true }),
        a_respond
    );
    b_result?.context("B pairing was unexpectedly rejected")?;
    a_result?.context("A pairing was unexpectedly rejected")?;
    Ok(())
}

#[allow(dead_code)]
pub fn safe_entry(scope: &str, key: &str, clock: u64, node: &LinkNode) -> MdceEntry {
    MdceEntry {
        id: format!("{}-{key}-{clock}", node.identity.node_id_string()),
        scope: scope.into(),
        key: key.into(),
        content_hash: "b3_00".into(),
        content_size: 1,
        origin_device_id: node.identity.node_id_string(),
        vector_clock: clock,
        modified_at: clock,
        ttl_seconds: None,
        tags: vec![],
        visibility: Visibility::Safe,
        provider: None,
        derived_from: None,
        deleted: false,
    }
}

fn unique_temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    std::env::temp_dir().join(format!("mnelink-m0-{}-{nanos}", std::process::id()))
}

pub struct Cleanup(PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
