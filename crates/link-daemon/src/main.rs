//! `link-daemon` — headless MneLINK node.
//!
//! M0: starts the node, logs identity + discovery events, holds the
//! trust-gated endpoint open. Later milestones attach:
//!   * M2 — MDCE catalog + sync protocol handler (ALPN `mnelink/sync/1`)
//!   * M3 — MACE bridge: notify watcher on ~/context_exchange/ and the
//!     Axum server on 127.0.0.1:9482 (provider registration,
//!     /v1/context/*, /v1/blobs/*, WebSocket broadcast)

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use link_core::discovery::DiscoveryEvent;
use link_core::tailnet::sweep::SweepOutcome;
use link_core::transport::MeshTransport;
use link_core::{Config, LinkNode};
use link_daemon::{api, events};
use link_types::{DiscoverySource, PeerInfo};

struct DaemonArgs {
    data_dir: Option<PathBuf>,
    api_port: u16,
    alias: String,
    /// Insecure local-demo escape hatch; never enable on a real device.
    insecure_auto_accept_pairing: bool,
}

fn parse_args() -> Result<DaemonArgs> {
    let mut args = std::env::args().skip(1);
    let mut data_dir = None;
    let mut api_port = 9482;
    let mut alias = "This device".to_string();
    let mut insecure_auto_accept_pairing = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--data-dir" => {
                data_dir = Some(PathBuf::from(
                    args.next().context("--data-dir needs a path")?,
                ))
            }
            "--api-port" => {
                api_port = args
                    .next()
                    .context("--api-port needs a port")?
                    .parse()
                    .context("--api-port must be a valid u16")?;
            }
            "--alias" => alias = args.next().context("--alias needs a name")?,
            "--insecure-auto-accept-pairing" => insecure_auto_accept_pairing = true,
            "--help" | "-h" => {
                println!(
                    "Usage: link-daemon [--data-dir PATH] [--api-port PORT] [--alias NAME] [--insecure-auto-accept-pairing]\n\n  --insecure-auto-accept-pairing  INSECURE, local demos only: accept pairing without fingerprint confirmation"
                );
                std::process::exit(0);
            }
            _ => anyhow::bail!("unknown argument `{arg}`; use --help"),
        }
    }
    Ok(DaemonArgs {
        data_dir,
        api_port,
        alias,
        insecure_auto_accept_pairing,
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "link_daemon=info,link_core=info".into()),
        )
        .init();

    let args = parse_args()?;
    if args.insecure_auto_accept_pairing {
        tracing::warn!(
            "INSECURE DEMO MODE: pairing requests are accepted without fingerprint confirmation; use only for local demos, never on a real device"
        );
    }
    let mut config = args
        .data_dir
        .map(Config::at)
        .unwrap_or(Config::default_dirs()?);
    config.alias = Some(args.alias.clone());
    let node = Arc::new(LinkNode::start(config).await?);
    // Tailnet peers must appear in the same device list as LAN peers.
    let discovery = node.mesh.mesh_discovery();
    node.tailnet
        .on_outcome(Arc::new(move |outcome| {
            let discovery = discovery.clone();
            tokio::spawn(async move {
                match outcome {
                    SweepOutcome::Seen(identity, ip) => {
                        discovery
                            .record_tailnet_peer(PeerInfo {
                                node_id: identity.endpoint_id,
                                addrs: identity.quic_addrs,
                                source: DiscoverySource::Tailnet,
                            })
                            .await;
                        tracing::debug!(%ip, "tailnet peer seen");
                    }
                    SweepOutcome::Expired(node_id) => {
                        discovery.expire_peer(&node_id).await;
                    }
                }
            });
        }))
        .await;
    tracing::info!(
        fingerprint = %node.identity.fingerprint(),
        "daemon up — pair this device using the id above"
    );

    let providers =
        link_core::provider::ProviderRegistry::load_or_default(&node.config.providers_path())?;
    // Vault connectors run in this process but hold only a provider's
    // rights: each registers its manifest and pushes under that authority,
    // with no privileged path of its own.
    let vault_status: Arc<tokio::sync::RwLock<Vec<(String, link_vault::SyncReport)>>> =
        Arc::new(tokio::sync::RwLock::new(Vec::new()));
    let vaults: Vec<link_vault::VaultConfig> = {
        let path = node.config.vaults_path();
        if path.exists() {
            let raw = std::fs::read_to_string(&path)
                .with_context(|| format!("reading {}", path.display()))?;
            serde_json::from_str(&raw).context("vaults.json is malformed")?
        } else {
            Vec::new()
        }
    };
    let mut vault_tasks = Vec::new();
    for config in vaults {
        let name = config.name.clone();
        // A vault that cannot register must not stop the daemon: the other
        // vaults, the mesh and the API all still work without it.
        let token = match providers.register(config.manifest()) {
            Ok(token) => token,
            Err(err) => {
                tracing::warn!(vault = %name, %err, "vault could not register; skipping it");
                continue;
            }
        };
        let mut sync = link_vault::VaultSync::new(config, token);
        let node = node.clone();
        let status = vault_status.clone();
        // The connector authorizes every push against this registry, so it
        // holds exactly a provider's rights and no more.
        let registry = providers.clone();
        vault_tasks.push(tokio::spawn(async move {
            loop {
                match sync.sync_once(&node, &registry).await {
                    Ok(report) => {
                        let mut guard = status.write().await;
                        guard.retain(|(n, _)| n != &name);
                        guard.push((name.clone(), report));
                    }
                    Err(err) => {
                        // A vault that is unplugged, unmounted or renamed
                        // must not take the daemon down with it.
                        tracing::warn!(vault = %name, %err, "vault scan failed");
                    }
                }
                tokio::time::sleep(link_vault::sync::POLL_INTERVAL).await;
            }
        }));
    }
    let pairings = link_daemon::pairing_queue::PairingQueue::new();
    let api_state = api::ApiState::new(
        node.clone(),
        providers,
        pairings.clone(),
        vault_status,
        args.api_port,
        args.alias.clone(),
    );
    // A setting the user turned on must survive a restart, or every reboot
    // silently narrows what the device can reach.
    if link_daemon::settings::Settings::load_or_default(&node.config.settings_path())
        .tailnet_enabled
    {
        match node.tailnet.enable().await {
            Ok(()) => tracing::info!("tailnet bridge restored from settings"),
            Err(err) => tracing::warn!(%err, "tailnet bridge was enabled but cannot start"),
        }
    }
    let ui_events = api_state.events.clone();
    let mut api_task = tokio::spawn(api::serve(api_state, args.api_port));
    let sync_node = node.clone();
    let sync_task = tokio::spawn(async move {
        let mut inbound = sync_node
            .mesh
            .inbound_sync()
            .expect("sync receiver is only taken by the daemon");
        while let Some(request) = inbound.recv().await {
            if let Err(err) = link_core::sync::respond(&sync_node, request.stream).await {
                tracing::warn!(error = ?err, "inbound sync session failed");
            }
        }
    });
    let pair_node = node.clone();
    let pair_alias = args.alias;
    let pair_queue = pairings.clone();
    let insecure_auto_accept_pairing = args.insecure_auto_accept_pairing;
    let pair_events = ui_events.clone();
    let pairing_task = tokio::spawn(async move {
        let mut inbound = pair_node
            .mesh
            .inbound_pairing()
            .expect("pairing receiver is only taken by the daemon");
        while let Some(request) = inbound.recv().await {
            let queue = pair_queue.clone();
            let requested_at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let node_id = request.node_id.clone();
            match link_core::pairing::respond(&pair_node, request, &pair_alias, {
                let node_id = node_id.clone();
                move |fingerprint, alias| async move {
                    if insecure_auto_accept_pairing {
                        tracing::warn!(
                            peer = %node_id,
                            "INSECURE DEMO MODE: accepting pairing without confirmation"
                        );
                        return true;
                    }
                    tracing::info!(
                        peer = %node_id,
                        %fingerprint,
                        "pairing request waiting for confirmation — \
                         compare this fingerprint on the other device, then run \
                         `link pairing accept <node-id>`"
                    );
                    queue
                        .request(link_daemon::pairing_queue::PendingPairing {
                            node_id,
                            fingerprint,
                            alias,
                            requested_at,
                        })
                        .await
                }
            })
            .await
            {
                Ok(Some(_)) => pair_events.emit(events::UiEvent::Peers),
                Ok(None) => {}
                Err(err) => tracing::warn!(error = ?err, "inbound pairing failed"),
            }
        }
    });
    let receive_node = node.clone();
    let receive_dir = node.config.data_dir.join("received");
    let transfer_task = tokio::spawn(async move {
        if let Err(err) = link_core::transfer::accept_offers(&receive_node, &receive_dir).await {
            tracing::warn!(error = ?err, "inbound file transfer failed");
        }
    });
    let mut api_finished = false;
    let mut events = node.mesh.discovery().subscribe();
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            ev = events.recv() => if let Ok(DiscoveryEvent::Seen(p)) = ev {
                let trusted = node.trust.is_trusted(&p.node_id);
                tracing::info!(
                    peer = %p.node_id,
                    trusted,
                    via = api::source_name(p.source),
                    "peer discovered"
                );
                ui_events.emit(events::UiEvent::Peers);
            },
            api = &mut api_task => {
                api_finished = true;
                api.context("agent API task panicked")??;
                break;
            }
        }
    }

    tracing::info!("shutting down");
    if !api_finished {
        api_task.abort();
        let _ = api_task.await;
    }
    sync_task.abort();
    let _ = sync_task.await;
    pairings.cancel_all();
    pairing_task.abort();
    let _ = pairing_task.await;
    transfer_task.abort();
    let _ = transfer_task.await;
    for vault_task in vault_tasks {
        vault_task.abort();
        let _ = vault_task.await;
    }
    let node = Arc::try_unwrap(node).map_err(|_| anyhow::anyhow!("daemon still has node refs"))?;
    node.shutdown().await
}
