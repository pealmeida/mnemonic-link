use std::time::Duration;

use anyhow::Result;
use link_core::transport::MeshTransport;
use link_core::{
    alpn,
    pairing::{encode, PairMessage},
    Config, LinkNode,
};
use tokio::time::timeout;

mod common;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pairing_alpn_is_accepted_from_an_untrusted_peer() -> Result<()> {
    let (root, _cleanup) = common::temp_root();
    let a = LinkNode::start(Config::at(root.join("a"))).await?;
    let b = LinkNode::start(Config::at(root.join("b"))).await?;
    common::wait_for_peer(&a, &b.identity.node_id_string()).await?;

    // Neither node trusts the other.
    assert!(!a.trust.is_trusted(&b.identity.node_id_string()));
    let mut inbound = b.mesh.inbound_pairing().expect("receiver not yet taken");

    let mut stream = a.mesh.open_pairing(&b.identity.node_id_string()).await?;
    stream
        .send(&encode(&PairMessage::Hello {
            node_id: a.identity.node_id_string(),
            alias: "node-a".into(),
        }))
        .await?;

    let got = timeout(Duration::from_secs(10), inbound.recv())
        .await?
        .expect("pairing channel closed");
    assert_eq!(got.node_id, a.identity.node_id_string());

    a.shutdown().await?;
    b.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_pairing_alpn_is_still_dropped_when_untrusted() -> Result<()> {
    let (root, _cleanup) = common::temp_root();
    let a = LinkNode::start(Config::at(root.join("a"))).await?;
    let b = LinkNode::start(Config::at(root.join("b"))).await?;
    common::wait_for_peer(&a, &b.identity.node_id_string()).await?;

    // A trusts B so A's outbound gate allows the dial; B does not trust A,
    // so B's accept loop must still drop it.
    a.trust.add(b.identity.node_id_string(), "b".into())?;
    let mut stream = a.mesh.open(&b.identity.node_id_string(), alpn::SYNC).await?;
    let _ = stream.send(b"probe").await;
    match timeout(Duration::from_secs(5), stream.recv()).await {
        Ok(Ok(None)) | Ok(Err(_)) => {}
        Ok(Ok(Some(b))) => panic!("untrusted SYNC got {} bytes back", b.len()),
        Err(_) => panic!("untrusted SYNC connection was not dropped"),
    }

    a.shutdown().await?;
    b.shutdown().await?;
    Ok(())
}
