use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use link_core::discovery::DiscoveryEvent;
use link_core::transport::MeshTransport;
use link_core::LinkNode;

pub fn temp_root() -> (PathBuf, Cleanup) {
    let root = unique_temp_dir();
    let cleanup = Cleanup(root.clone());
    (root, cleanup)
}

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
