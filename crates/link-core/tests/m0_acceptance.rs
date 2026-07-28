use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use link_core::discovery::DiscoveryEvent;
use link_core::transport::MeshTransport;
use link_core::{alpn, Config, LinkNode};
use tokio::time::timeout;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_in_process_nodes_discover_and_enforce_inbound_trust_gate() -> Result<()> {
    let root = unique_temp_dir();
    let _cleanup = Cleanup(root.clone());

    let node_a = LinkNode::start(Config::at(root.join("a"))).await?;
    let node_b = LinkNode::start(Config::at(root.join("b"))).await?;

    let node_a_id = node_a.identity.node_id_string();
    let node_b_id = node_b.identity.node_id_string();

    wait_for_peer(&node_a, &node_b_id).await?;

    node_b.trust.add(node_a_id.clone(), "node-a".into())?;
    assert_untrusted_inbound_is_dropped(&node_b, &node_a_id).await?;

    node_a.trust.add(node_b_id, "node-b".into())?;
    assert_trusted_inbound_is_accepted(&node_b, &node_a_id).await?;

    node_b.shutdown().await?;
    node_a.shutdown().await?;
    Ok(())
}

async fn wait_for_peer(node: &LinkNode, peer_id: &str) -> Result<()> {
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

async fn assert_untrusted_inbound_is_dropped(dialer: &LinkNode, target_id: &str) -> Result<()> {
    let Ok(mut stream) = dialer.mesh.open(target_id, alpn::SYNC).await else {
        return Ok(());
    };

    let _ = stream.send(b"probe").await;
    match timeout(Duration::from_secs(3), stream.recv()).await {
        Ok(Ok(None)) | Ok(Err(_)) => Ok(()),
        Ok(Ok(Some(bytes))) => bail!(
            "untrusted inbound unexpectedly received {} response bytes",
            bytes.len()
        ),
        Err(_) => bail!("untrusted inbound connection was not dropped"),
    }
}

async fn assert_trusted_inbound_is_accepted(dialer: &LinkNode, target_id: &str) -> Result<()> {
    let mut stream = dialer
        .mesh
        .open(target_id, alpn::SYNC)
        .await
        .context("trusted inbound should connect")?;

    stream
        .send(b"probe")
        .await
        .context("trusted inbound should remain writable")?;

    match timeout(Duration::from_millis(750), stream.recv()).await {
        Err(_) => Ok(()),
        Ok(Ok(None)) => bail!("trusted inbound connection closed unexpectedly"),
        Ok(Ok(Some(bytes))) => bail!(
            "trusted inbound unexpectedly received {} response bytes",
            bytes.len()
        ),
        Ok(Err(err)) => Err(err).context("trusted inbound stream errored"),
    }
}

fn unique_temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    std::env::temp_dir().join(format!("mnelink-m0-{}-{nanos}", std::process::id()))
}

struct Cleanup(PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
