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

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use link_core::discovery::DiscoveryEvent;
use link_core::tailnet::TailnetAvailability;
use link_core::transport::MeshTransport;
use link_core::{Config, LinkNode};
use link_types::DiscoverySource;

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
    /// Pair with another device. Both sides must confirm the fingerprint.
    Pair {
        /// NodeId to pair with. Omit with --listen to wait for a request.
        node_id: Option<String>,
        /// Wait for an inbound pairing request instead of initiating one.
        #[arg(long)]
        listen: bool,
        /// Human alias to announce for THIS device.
        #[arg(long, default_value = "unnamed-device")]
        alias: String,
    },
    /// Send a file to a paired device.
    Send {
        path: PathBuf,
        /// Alias or NodeId of the destination device.
        target: String,
    },
    /// Receive files into a directory until interrupted.
    Receive {
        #[arg(long, default_value = "./received")]
        dest: PathBuf,
    },
    /// Push text context into the local daemon API.
    Push {
        scope: String,
        key: String,
        text: String,
    },
    /// Manage the trust store.
    Trust {
        #[command(subcommand)]
        action: TrustAction,
    },
    /// Inspect and control the Tailscale bridge.
    Tailnet {
        #[command(subcommand)]
        action: TailnetAction,
    },
}

#[derive(Subcommand)]
enum TrustAction {
    /// List trusted peers.
    List,
    /// Revoke trust for a NodeId.
    Remove { node_id: String },
}

#[derive(Subcommand)]
enum TailnetAction {
    /// Show whether a tailnet is present and whether the bridge is on.
    Status,
    /// Start discovering and reaching peers over the tailnet.
    Enable,
    /// Stop. Closes the beacon and withdraws tailnet addresses.
    Disable,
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
                                println!(
                                    "SEEN    {}  [{}]  {}  via {}",
                                    p.node_id,
                                    trusted,
                                    p.addrs.join(", "),
                                    discovery_source_name(p.source)
                                );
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
                    let trusted = if node.trust.is_trusted(&p.node_id) {
                        "trusted"
                    } else {
                        "unpaired"
                    };
                    println!(
                        "{}  [{}]  {}  via {}",
                        p.node_id,
                        trusted,
                        p.addrs.join(", "),
                        discovery_source_name(p.source)
                    );
                }
            }
            node.shutdown().await?;
        }

        Command::Pair {
            node_id,
            listen,
            alias,
        } => {
            let node = LinkNode::start(config).await?;
            if listen {
                let mut inbound = node
                    .mesh
                    .inbound_pairing()
                    .context("pairing receiver already taken")?;
                println!("this device: {}", node.identity.fingerprint());
                println!("waiting for a pairing request - ctrl-c to stop\n");
                let req = tokio::select! {
                    _ = tokio::signal::ctrl_c() => {
                        node.shutdown().await?;
                        return Ok(());
                    }
                    req = inbound.recv() => req.context("pairing channel closed")?,
                };
                // `prompt_yes_no` blocks on stdin. That is fine here: the CLI
                // is doing nothing else while it waits for the human.
                match link_core::pairing::respond(&node, req, &alias, |fp, peer_alias| async move {
                    prompt_yes_no(&format!(
                        "pair with \"{peer_alias}\"?\n  its fingerprint: {fp}\n  \
                         confirm this matches the other device's screen"
                    ))
                })
                .await?
                {
                    Some(peer) => println!("paired: {} as \"{}\"", peer.node_id, peer.alias),
                    None => println!("pairing refused"),
                }
            } else {
                let target = node_id.context("provide a NodeId, or use --listen")?;
                match link_core::pairing::initiate(&node, &target, &alias, |fp| async move {
                    prompt_yes_no(&format!(
                        "pair with {fp}?\n  confirm this matches the other device's screen"
                    ))
                })
                .await?
                {
                    Some(peer) => println!("paired: {} as \"{}\"", peer.node_id, peer.alias),
                    None => println!("pairing refused"),
                }
            }
            node.shutdown().await?;
        }

        Command::Send { path, target } => {
            let node = LinkNode::start(config).await?;
            let hash = link_core::transfer::send_file(&node, &target, &path).await?;
            println!("sent {} as {hash}", path.display());
            node.shutdown().await?;
        }

        Command::Receive { dest } => {
            let node = LinkNode::start(config).await?;
            println!("receiving into {} - ctrl-c to stop", dest.display());
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                res = link_core::transfer::accept_offers(&node, &dest) => res?,
            }
            node.shutdown().await?;
        }

        Command::Push { scope, key, text } => {
            let response = post_push(&scope, &key, &text)?;
            println!("{response}");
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

        Command::Tailnet { action } => {
            let node = LinkNode::start(config).await?;
            match action {
                TailnetAction::Status => match node.tailnet.availability().await {
                    TailnetAvailability::NotInstalled => {
                        println!("Tailscale is not installed on this device.");
                        println!("Install it from https://tailscale.com/download to reach devices on other networks.");
                    }
                    TailnetAvailability::Inactive { reason } => {
                        println!("Tailscale is installed but not ready ({reason}).");
                        println!("Run `tailscale up` and log in, then try again.");
                    }
                    TailnetAvailability::Available { peers } => {
                        let on = node.tailnet.is_enabled().await;
                        println!(
                            "Tailscale is running with {peers} online device(s). Bridge is {}.",
                            if on { "ON" } else { "OFF" }
                        );
                    }
                },
                TailnetAction::Enable => {
                    node.tailnet.enable().await?;
                    println!("Tailnet bridge enabled. Peers on your tailnet will appear in `link peers`.");
                }
                TailnetAction::Disable => {
                    node.tailnet.disable().await;
                    println!("Tailnet bridge disabled.");
                }
            }
            node.shutdown().await?;
        }
    }

    Ok(())
}

fn discovery_source_name(source: DiscoverySource) -> &'static str {
    match source {
        DiscoverySource::Mdns => "lan",
        DiscoverySource::Manual => "manual",
        DiscoverySource::Tailnet => "tailnet",
    }
}

fn post_push(scope: &str, key: &str, text: &str) -> Result<String> {
    use std::io::{Read, Write};

    let body = format!(
        "{{\"scope\":\"{}\",\"key\":\"{}\",\"text\":\"{}\"}}",
        json_escape(scope),
        json_escape(key),
        json_escape(text)
    );
    let request = format!(
        "POST /v1/context/push HTTP/1.1\r\n\
         host: 127.0.0.1:9482\r\n\
         content-type: application/json\r\n\
         content-length: {}\r\n\
         connection: close\r\n\r\n{}",
        body.len(),
        body
    );

    let mut stream = std::net::TcpStream::connect(("127.0.0.1", 9482))
        .context("connecting to local link-daemon API on 127.0.0.1:9482")?;
    stream.write_all(request.as_bytes())?;

    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    let (head, body) = response.split_once("\r\n\r\n").unwrap_or((&response, ""));
    if !head.starts_with("HTTP/1.1 200") {
        anyhow::bail!("push failed: {head}\n{body}");
    }
    Ok(body.to_string())
}

fn json_escape(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn prompt_yes_no(question: &str) -> bool {
    use std::io::{BufRead, Write};

    print!("{question} [y/N] ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}
