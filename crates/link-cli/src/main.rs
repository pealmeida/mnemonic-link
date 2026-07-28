//! `link` — the developer CLI for MneLINK.
//!
//! This exists so every core capability is exercisable and demo-able
//! before a single pixel of UI exists. The Tauri shell will consume the
//! exact same `link-core` APIs.
//!
//! M0 demo (two terminals on one machine, or two machines on one LAN):
//! ```text
//! $ link --data-dir /tmp/node-a id
//! $ link --data-dir /tmp/node-b peers --watch     # sees node-a appear
//! ```

use std::path::PathBuf;
use std::time::Duration;

use anyhow::Result;
use clap::{Parser, Subcommand};
use link_core::discovery::DiscoveryEvent;
use link_core::identity::fingerprint_of_str;
use link_core::transport::MeshTransport;
use link_core::{Config, LinkNode};

#[derive(Parser)]
#[command(name = "link", version, about = "MneLINK developer CLI")]
struct Cli {
    /// Override the data directory (run several nodes on one machine).
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print this device's NodeId and pairing fingerprint.
    Id,
    /// List devices discovered on the local network.
    Peers {
        /// Keep running and print discovery events live.
        #[arg(long)]
        watch: bool,
    },
    /// Trust a device by NodeId (M1 will replace this with a mutual
    /// confirmation handshake; for M0 this is a manual local grant).
    Pair {
        node_id: String,
        /// Human alias for the device, e.g. "MacBook Air".
        #[arg(long, default_value = "unnamed-device")]
        alias: String,
    },
    /// Manage the trust store.
    Trust {
        #[command(subcommand)]
        action: TrustAction,
    },
}

#[derive(Subcommand)]
enum TrustAction {
    /// List trusted peers.
    List,
    /// Revoke trust for a NodeId.
    Remove { node_id: String },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "link=info,link_core=info".into()),
        )
        .init();

    let cli = Cli::parse();
    let config = match cli.data_dir {
        Some(dir) => Config::at(dir),
        None => Config::default_dirs()?,
    };

    match cli.command {
        Command::Id => {
            let node = LinkNode::start(config).await?;
            println!("node id:      {}", node.identity.node_id_string());
            println!("fingerprint:  {}", node.identity.fingerprint());
            println!("data dir:     {}", node.config.data_dir.display());
            node.shutdown().await?;
        }

        Command::Peers { watch } => {
            let node = LinkNode::start(config).await?;
            println!(
                "this device: {} ({})",
                node.identity.fingerprint(),
                node.identity.node_id_string()
            );

            if watch {
                println!("watching for peers — ctrl-c to stop\n");
                let mut events = node.mesh.discovery().subscribe();
                loop {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => break,
                        ev = events.recv() => match ev {
                            Ok(DiscoveryEvent::Seen(p)) => {
                                let trusted = if node.trust.is_trusted(&p.node_id) { "trusted" } else { "unpaired" };
                                println!("SEEN    {}  [{}]  {}", p.node_id, trusted, p.addrs.join(", "));
                            }
                            Ok(DiscoveryEvent::Expired { node_id }) => {
                                println!("EXPIRED {node_id}");
                            }
                            Err(_) => continue,
                        }
                    }
                }
            } else {
                // Give mDNS a moment to gossip before snapshotting.
                tokio::time::sleep(Duration::from_secs(3)).await;
                let peers = node.mesh.discovery().current_peers().await;
                if peers.is_empty() {
                    println!("no peers discovered (yet) — is another node running on this LAN?");
                }
                for p in peers {
                    let trusted = if node.trust.is_trusted(&p.node_id) { "trusted" } else { "unpaired" };
                    println!("{}  [{}]  {}", p.node_id, trusted, p.addrs.join(", "));
                }
            }
            node.shutdown().await?;
        }

        Command::Pair { node_id, alias } => {
            // M0: local one-sided grant. M1 replaces this with a mutual
            // fingerprint-confirmation handshake over a pairing ALPN.
            let node = LinkNode::start(config).await?;
            let peer = node.trust.add(node_id.clone(), alias)?;
            if let Ok(fp) = fingerprint_of_str(&peer.node_id) {
                println!("verify on the other device that its fingerprint is: {fp}");
            }
            println!("paired: {} as \"{}\"", peer.node_id, peer.alias);
            node.shutdown().await?;
        }

        Command::Trust { action } => {
            let node = LinkNode::start(config).await?;
            match action {
                TrustAction::List => {
                    let peers = node.trust.list();
                    if peers.is_empty() {
                        println!("no trusted peers — run `link pair <node-id>`");
                    }
                    for p in peers {
                        println!("{}  \"{}\"  paired_at={}", p.node_id, p.alias, p.paired_at);
                    }
                }
                TrustAction::Remove { node_id } => {
                    if node.trust.remove(&node_id)? {
                        println!("removed {node_id}");
                    } else {
                        println!("{node_id} was not in the trust store");
                    }
                }
            }
            node.shutdown().await?;
        }
    }

    Ok(())
}
