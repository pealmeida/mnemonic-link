//! # link-core
//!
//! The headless heart of MneLINK. Everything the daemon, the CLI, and the
//! Tauri shell do goes through this crate.
//!
//! Design rule (ADR-5): **no iroh types leak out of `iroh_adapter`.**
//! The rest of the codebase depends on the `Discovery` and `MeshTransport`
//! traits plus the plain types in `link-types`. This keeps the transport
//! swappable per platform (e.g. Bonjour-based discovery on iOS) and keeps
//! iroh version churn contained in a single module.

pub mod blobs;
pub mod catalog;
pub mod discovery;
pub mod identity;
pub mod iroh_adapter;
pub mod pairing;
pub mod provider;
pub mod sync;
pub mod tailnet;
pub mod transfer;
pub mod transport;
pub mod trust;

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};

// FsStore owns a separate Tokio runtime. Bound its shutdown so an unhealthy
// store cannot hold application teardown indefinitely.
const BLOB_STORE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Application-Layer Protocol Negotiation ids for MneLINK streams.
pub mod alpn {
    /// Mutual pairing handshake. The only ALPN accepted from an untrusted
    /// peer -- see `pairing.rs`.
    pub const PAIR: &[u8] = b"mnelink/pair/1";

    /// MDCE catalog sync (vector-clock summary + delta exchange). M2.
    pub const SYNC: &[u8] = b"mnelink/sync/1";

    /// File-transfer offer stream. Blob bytes still move over iroh-blobs.
    pub const SEND: &[u8] = b"mnelink/send/1";
}

/// Resolved filesystem layout for a MneLINK node.
#[derive(Debug, Clone)]
pub struct Config {
    /// Root data directory (keys, trust store, catalog db, blob store).
    pub data_dir: PathBuf,
    /// Human-readable local alias advertised by the tailnet beacon.
    pub alias: Option<String>,
}

impl Config {
    /// Platform default: e.g. `~/.local/share/mnelink` on Linux,
    /// `~/Library/Application Support/br.mnelink.app` on macOS.
    pub fn default_dirs() -> Result<Self> {
        let dirs = directories::ProjectDirs::from("br", "mnelink", "mnelink")
            .context("could not resolve a platform data directory")?;
        Ok(Self {
            data_dir: dirs.data_dir().to_path_buf(),
            alias: None,
        })
    }

    /// Override the data dir — used by tests and by running several
    /// nodes on one machine (`link --data-dir /tmp/node-b ...`).
    pub fn at(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            alias: None,
        }
    }

    pub fn key_path(&self) -> PathBuf {
        self.data_dir.join("identity.key")
    }

    pub fn trust_path(&self) -> PathBuf {
        self.data_dir.join("trusted_peers.json")
    }

    pub fn providers_path(&self) -> PathBuf {
        self.data_dir.join("providers.json")
    }

    pub fn settings_path(&self) -> PathBuf {
        self.data_dir.join("settings.json")
    }

    pub fn vaults_path(&self) -> PathBuf {
        self.data_dir.join("vaults.json")
    }

    pub fn catalog_path(&self) -> PathBuf {
        self.data_dir.join("catalog.db")
    }

    pub fn blob_path(&self) -> PathBuf {
        self.data_dir.join("blobs")
    }
}

/// A running MneLINK node: identity + trust store + transport.
///
/// This is the object the daemon and the Tauri shell own. The CLI builds
/// one per invocation.
pub struct LinkNode {
    pub config: Config,
    pub identity: identity::Identity,
    pub trust: trust::TrustStore,
    pub catalog: catalog::Catalog,
    pub blobs: blobs::BlobStore,
    pub mesh: iroh_adapter::IrohMesh,
    pub tailnet: std::sync::Arc<tailnet::TailnetBridge>,
}

impl LinkNode {
    pub async fn start(config: Config) -> Result<Self> {
        tokio::fs::create_dir_all(&config.data_dir)
            .await
            .with_context(|| format!("creating data dir {}", config.data_dir.display()))?;

        let identity = identity::Identity::load_or_create(&config.key_path())?;
        let trust = trust::TrustStore::load_or_default(&config.trust_path())?;
        let catalog = catalog::Catalog::open(&config.catalog_path())?;
        let blobs = blobs::BlobStore::open(&config.blob_path()).await?;
        let mesh = iroh_adapter::IrohMesh::spawn(&identity, trust.clone(), blobs.clone()).await?;
        let quic_port = mesh.bound_quic_port().unwrap_or(0);
        let tailnet = std::sync::Arc::new(tailnet::TailnetBridge::new(
            std::sync::Arc::new(tailnet::status::TailscaleCli::discover()),
            mesh.address_sink(),
            tailnet::beacon::BeaconIdentity {
                endpoint_id: identity.node_id_string(),
                alias: config
                    .alias
                    .clone()
                    .unwrap_or_else(|| "unnamed-device".into()),
                fingerprint: identity.fingerprint(),
                // Filled in by the bridge once it knows our tailnet address.
                quic_addrs: vec![format!("0.0.0.0:{quic_port}")],
            },
        ));

        tracing::info!(
            node_id = %identity.node_id_string(),
            fingerprint = %identity.fingerprint(),
            "link node started"
        );

        Ok(Self {
            config,
            identity,
            trust,
            catalog,
            blobs,
            mesh,
            tailnet,
        })
    }

    /// Gracefully shut down the transport and blob store.
    pub async fn shutdown(self) -> Result<()> {
        let Self {
            mesh,
            blobs,
            tailnet,
            ..
        } = self;
        // The mesh owns the blob protocol's store clone. Its shutdown first
        // stops the accept task and protocol, releasing that clone before the
        // application store actor is told to exit.
        tailnet.disable().await;
        mesh.shutdown().await?;

        match tokio::time::timeout(BLOB_STORE_SHUTDOWN_TIMEOUT, blobs.shutdown()).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => tracing::warn!(error = ?err, "failed to shut down blob store"),
            Err(_) => {
                tracing::warn!(
                    timeout_secs = BLOB_STORE_SHUTDOWN_TIMEOUT.as_secs(),
                    "timed out shutting down blob store"
                );
            }
        }
        drop(blobs);
        Ok(())
    }
}
