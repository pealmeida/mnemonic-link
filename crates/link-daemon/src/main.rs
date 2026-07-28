//! `link-daemon` — headless MneLINK node.
//!
//! M0: starts the node, logs identity + discovery events, holds the
//! trust-gated endpoint open. Later milestones attach:
//!   * M2 — MDCE catalog + sync protocol handler (ALPN `mnelink/sync/1`)
//!   * M3 — MACE bridge: notify watcher on ~/context_exchange/ and the
//!           Axum server on 127.0.0.1:9482 (provider registration,
//!           /v1/context/*, /v1/blobs/*, WebSocket broadcast)

use anyhow::Result;
use link_core::discovery::DiscoveryEvent;
use link_core::transport::MeshTransport;
use link_core::{Config, LinkNode};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "link_daemon=info,link_core=info".into()),
        )
        .init();

    let node = LinkNode::start(Config::default_dirs()?).await?;
    tracing::info!(
        fingerprint = %node.identity.fingerprint(),
        "daemon up — pair this device using the id above"
    );

    let mut events = node.mesh.discovery().subscribe();
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            ev = events.recv() => if let Ok(DiscoveryEvent::Seen(p)) = ev {
                let trusted = node.trust.is_trusted(&p.node_id);
                tracing::info!(peer = %p.node_id, trusted, "peer on LAN");
            }
        }
    }

    tracing::info!("shutting down");
    node.shutdown().await
}
