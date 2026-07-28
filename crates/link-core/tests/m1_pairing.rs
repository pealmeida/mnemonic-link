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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_sides_confirming_pairs_both_trust_stores() -> Result<()> {
    let (root, _cleanup) = common::temp_root();
    let a = LinkNode::start(Config::at(root.join("a"))).await?;
    let b = LinkNode::start(Config::at(root.join("b"))).await?;
    common::wait_for_peer(&a, &b.identity.node_id_string()).await?;

    let mut inbound = b.mesh.inbound_pairing().unwrap();
    let b_id = b.identity.node_id_string();
    let responder = tokio::spawn(async move {
        let req = inbound.recv().await.expect("pairing request");
        link_core::pairing::respond(&b, req, "node-b", |_fp, _alias| true).await
    });

    let paired = link_core::pairing::initiate(&a, &b_id, "node-a", |_fp| true).await?;
    let peer = paired.expect("initiator should have paired");
    assert_eq!(peer.node_id, b_id);
    assert!(a.trust.is_trusted(&b_id));

    let responder_peer = responder.await??.expect("responder should have paired");
    assert_eq!(responder_peer.node_id, a.identity.node_id_string());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_responder_refusal_leaves_both_trust_stores_empty() -> Result<()> {
    let (root, _cleanup) = common::temp_root();
    let a = LinkNode::start(Config::at(root.join("a"))).await?;
    let b = LinkNode::start(Config::at(root.join("b"))).await?;
    common::wait_for_peer(&a, &b.identity.node_id_string()).await?;

    let mut inbound = b.mesh.inbound_pairing().unwrap();
    let b_id = b.identity.node_id_string();
    let a_id = a.identity.node_id_string();
    let responder = tokio::spawn(async move {
        let req = inbound.recv().await.expect("pairing request");
        let out = link_core::pairing::respond(&b, req, "node-b", |_fp, _alias| false).await;
        (out, b)
    });

    let paired = link_core::pairing::initiate(&a, &b_id, "node-a", |_fp| true).await?;
    assert!(paired.is_none(), "initiator must not pair after a refusal");
    assert!(!a.trust.is_trusted(&b_id));

    let (out, b) = responder.await?;
    assert!(out?.is_none());
    assert!(!b.trust.is_trusted(&a_id), "refusal must not write trust");
    Ok(())
}
