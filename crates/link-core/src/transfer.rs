//! Pull-based file transfer over trusted peers.
//!
//! `mnelink/send/1` carries only a small JSON offer. Blob bytes move through
//! iroh-blobs after the receiver decides to fetch the offered hash.

use std::path::{Component, Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};

use crate::transport::MeshTransport;
use crate::LinkNode;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offer {
    pub name: String,
    pub hash: String,
    pub size: u64,
}

pub async fn send_file(node: &LinkNode, target_alias_or_id: &str, path: &Path) -> Result<String> {
    let target = resolve_target(node, target_alias_or_id);
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("send path must have a UTF-8 file name")?
        .to_string();
    validate_offer_name(&name)?;

    let (hash, size) = node.blobs.add_path(path).await?;
    let offer = Offer {
        name,
        hash: hash.clone(),
        size,
    };
    let mut bytes = serde_json::to_vec(&offer).context("encoding transfer offer")?;
    bytes.push(b'\n');

    let mut stream = node.mesh.open(&target, crate::alpn::SEND).await?;
    stream.send(&bytes).await?;
    stream.finish().await?;
    Ok(hash)
}

pub async fn accept_offers(node: &LinkNode, dest_dir: &Path) -> Result<()> {
    let mut inbound = node
        .mesh
        .inbound_offers()
        .context("transfer offer receiver already taken")?;
    while let Some(offer) = inbound.recv().await {
        accept_offer(node, offer, dest_dir).await?;
    }
    Ok(())
}

pub async fn accept_one(node: &LinkNode, dest_dir: &Path) -> Result<PathBuf> {
    let mut inbound = node
        .mesh
        .inbound_offers()
        .context("transfer offer receiver already taken")?;
    let offer = inbound
        .recv()
        .await
        .context("transfer offer channel closed")?;
    accept_offer(node, offer, dest_dir).await
}

async fn accept_offer(
    node: &LinkNode,
    mut offer: crate::transport::InboundOffer,
    dest_dir: &Path,
) -> Result<PathBuf> {
    let Some(bytes) = offer.stream.recv().await? else {
        let _ = offer.stream.finish().await;
        bail!("transfer offer stream closed before an offer arrived");
    };
    let offered: Offer = serde_json::from_slice(trim_newline(&bytes)).context("decoding offer")?;
    validate_offer_name(&offered.name)?;

    node.mesh
        .fetch_blob(&node.blobs, &offer.node_id, &offered.hash)
        .await?;

    std::fs::create_dir_all(dest_dir)
        .with_context(|| format!("creating destination directory {}", dest_dir.display()))?;
    let dest = dest_dir.join(&offered.name);
    node.blobs.export(&offered.hash, &dest).await?;
    offer.stream.finish().await?;
    Ok(dest)
}

fn resolve_target(node: &LinkNode, target_alias_or_id: &str) -> String {
    node.trust
        .list()
        .into_iter()
        .find(|peer| peer.alias == target_alias_or_id)
        .map(|peer| peer.node_id)
        .unwrap_or_else(|| target_alias_or_id.to_string())
}

fn validate_offer_name(name: &str) -> Result<()> {
    ensure!(!name.is_empty(), "offer name is empty");
    ensure!(!name.contains(".."), "offer name must not contain '..'");
    let mut components = Path::new(name).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => bail!("offer name must be a plain file name"),
    }
}

fn trim_newline(bytes: &[u8]) -> &[u8] {
    bytes.strip_suffix(b"\n").unwrap_or(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offer_names_must_be_plain_files() {
        assert!(validate_offer_name("hello.txt").is_ok());
        assert!(validate_offer_name("../hello.txt").is_err());
        assert!(validate_offer_name("nested/hello.txt").is_err());
        assert!(validate_offer_name("hello..txt").is_err());
    }
}
