//! Local iroh-blobs store and protocol glue.
//!
//! This is the second ADR-5 boundary: callers work with string `b3_` hashes,
//! while the iroh-blobs store, protocol handler, endpoint, and hash types stay
//! contained here and in `iroh_adapter.rs`.

use std::path::Path;
use std::str::FromStr;

use anyhow::{ensure, Context, Result};
use iroh::protocol::ProtocolHandler;
use iroh::{Endpoint, EndpointId};
use iroh_blobs::store::fs::FsStore;
use iroh_blobs::Hash;

const HASH_PREFIX: &str = "b3_";

pub(crate) const IROH_BLOBS_ALPN: &[u8] = iroh_blobs::ALPN;

#[derive(Debug, Clone)]
pub struct BlobStore {
    inner: FsStore,
}

impl BlobStore {
    pub async fn open(path: &Path) -> Result<Self> {
        let inner = FsStore::load(path)
            .await
            .with_context(|| format!("opening blob store at {}", path.display()))?;
        Ok(Self { inner })
    }

    /// Stop the store actor and its dedicated runtime before dropping the
    /// final handle.
    pub async fn shutdown(&self) -> Result<()> {
        self.inner
            .shutdown()
            .await
            .context("shutting down blob store")?;
        Ok(())
    }

    pub async fn add_path(&self, path: &Path) -> Result<(String, u64)> {
        let size = std::fs::metadata(path)
            .with_context(|| format!("reading metadata for {}", path.display()))?
            .len();
        let tag = self
            .inner
            .blobs()
            .add_path(path)
            .await
            .with_context(|| format!("adding blob {}", path.display()))?;
        Ok((format_hash(tag.hash), size))
    }

    pub async fn export(&self, hash: &str, path: &Path) -> Result<()> {
        let hash = parse_hash(hash)?;
        self.inner
            .blobs()
            .export(hash, path)
            .await
            .with_context(|| format!("exporting blob to {}", path.display()))?;
        Ok(())
    }

    pub async fn has(&self, hash: &str) -> Result<bool> {
        let hash = parse_hash(hash)?;
        let bitfield = self.inner.blobs().observe(hash).await?;
        Ok(bitfield.is_complete())
    }

    pub(crate) async fn download_from(
        &self,
        endpoint: &Endpoint,
        node_id: &str,
        hash: &str,
    ) -> Result<()> {
        let hash = parse_hash(hash)?;
        let target = EndpointId::from_str(node_id).context("invalid EndpointId")?;
        self.inner
            .downloader(endpoint)
            .download(hash, vec![target])
            .await
            .with_context(|| format!("downloading blob {hash} from {node_id}"))?;
        Ok(())
    }

    pub(crate) fn protocol(&self) -> BlobProtocol {
        BlobProtocol {
            inner: iroh_blobs::BlobsProtocol::new(&self.inner, None),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct BlobProtocol {
    inner: iroh_blobs::BlobsProtocol,
}

impl BlobProtocol {
    pub(crate) async fn accept(&self, conn: iroh::endpoint::Connection) -> Result<()> {
        self.inner
            .accept(conn)
            .await
            .context("handling blob protocol connection")
    }

    pub(crate) async fn shutdown(&self) {
        self.inner.shutdown().await;
    }
}

fn format_hash(hash: Hash) -> String {
    format!("{HASH_PREFIX}{hash}")
}

fn parse_hash(hash: &str) -> Result<Hash> {
    let raw = hash
        .strip_prefix(HASH_PREFIX)
        .context("blob hash must use b3_ prefix")?;
    ensure!(!raw.is_empty(), "blob hash is empty");
    Hash::from_str(raw).context("invalid blob hash")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b3_hash_prefix_is_required() {
        assert!(parse_hash("abcd").is_err());
    }
}
