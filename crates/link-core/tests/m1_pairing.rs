use std::time::Duration;

use anyhow::Result;
use link_core::transport::MeshTransport;
use link_core::{
    alpn,
    identity::Identity,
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

    stream.close().await?;
    got.stream.close().await?;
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

    let _ = stream.close().await;
    a.shutdown().await?;
    b.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pairing_dial_to_an_unreachable_node_id_times_out() -> Result<()> {
    let (root, _cleanup) = common::temp_root();
    let node = LinkNode::start(Config::at(root.join("node"))).await?;
    // Generate a valid EndpointId without starting its endpoint, so mDNS has
    // no route for it and iroh's dial would otherwise keep retrying.
    let unreachable = Identity::load_or_create(&root.join("unreachable-identity.key"))?;

    let result = timeout(
        Duration::from_secs(15),
        link_core::pairing::initiate(
            &node,
            &unreachable.node_id_string(),
            "node",
            |_fp| async { true },
        ),
    )
    .await
    .expect("pairing dial must finish within the test deadline");
    let err = result.expect_err("unreachable pairing target must time out");
    assert!(
        err.to_string().contains("could not reach"),
        "dial timeout should be distinguishable from a refusal: {err:#}"
    );
    assert!(err.to_string().contains("within 10s"));

    node.shutdown().await?;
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
        let paired = link_core::pairing::respond(&b, req, "node-b", |_fp, _alias| async { true }).await;
        (paired, b)
    });

    let paired = link_core::pairing::initiate(&a, &b_id, "node-a", |_fp| async { true }).await?;
    let peer = paired.expect("initiator should have paired");
    assert_eq!(peer.node_id, b_id);
    assert!(a.trust.is_trusted(&b_id));

    let (responder_paired, b) = responder.await?;
    let responder_peer = responder_paired?.expect("responder should have paired");
    assert_eq!(responder_peer.node_id, a.identity.node_id_string());

    a.shutdown().await?;
    b.shutdown().await?;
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
        let out = link_core::pairing::respond(&b, req, "node-b", |_fp, _alias| async { false }).await;
        (out, b)
    });

    let paired = link_core::pairing::initiate(&a, &b_id, "node-a", |_fp| async { true }).await?;
    assert!(paired.is_none(), "initiator must not pair after a refusal");
    assert!(!a.trust.is_trusted(&b_id));

    let (out, b) = responder.await?;
    assert!(out?.is_none());
    assert!(!b.trust.is_trusted(&a_id), "refusal must not write trust");

    a.shutdown().await?;
    b.shutdown().await?;
    Ok(())
}
