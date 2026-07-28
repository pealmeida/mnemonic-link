use anyhow::Result;
use link_core::transport::MeshTransport;
use link_core::{Config, LinkNode};
use std::sync::OnceLock;

mod common;

// Every test starts two endpoints advertising the same mDNS service. Run this
// integration module serially so independent fixtures cannot pair with each
// other or contend for temporary SQLite state.
fn sync_test_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_nodes_converge_on_one_catalog() -> Result<()> {
    let _guard = sync_test_lock().lock().await;
    let (root, _cleanup) = common::temp_root();
    let a = LinkNode::start(Config::at(root.join("a"))).await?;
    let b = LinkNode::start(Config::at(root.join("b"))).await?;
    common::pair_both_ways(&a, &b).await?;
    common::wait_for_peer(&a, &b.identity.node_id_string()).await?;

    a.catalog
        .upsert(&common::safe_entry("mace/a", "from-a", 1, &a))?;
    b.catalog
        .upsert(&common::safe_entry("mace/b", "from-b", 1, &b))?;

    let b_id = b.identity.node_id_string();
    let respond = async {
        let mut inbound = b.mesh.inbound_sync().expect("sync receiver not yet taken");
        let request = inbound.recv().await.expect("sync request");
        link_core::sync::respond(&b, request.stream).await
    };
    let (initiated, responded) = tokio::join!(link_core::sync::initiate(&a, &b_id), respond);
    initiated?;
    responded?;

    assert!(
        a.catalog.get("mace/b", "from-b")?.is_some(),
        "A missing B entry"
    );
    assert!(
        b.catalog.get("mace/a", "from-a")?.is_some(),
        "B missing A entry"
    );
    a.shutdown().await?;
    b.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_private_entry_never_reaches_the_peer() -> Result<()> {
    let _guard = sync_test_lock().lock().await;
    let (root, _cleanup) = common::temp_root();
    let a = LinkNode::start(Config::at(root.join("a"))).await?;
    let b = LinkNode::start(Config::at(root.join("b"))).await?;
    common::pair_both_ways(&a, &b).await?;
    common::wait_for_peer(&a, &b.identity.node_id_string()).await?;

    let mut secret = common::safe_entry("vault/health/exams", "hemograma.pdf", 1, &a);
    secret.visibility = link_types::Visibility::Private;
    a.catalog.upsert(&secret)?;
    a.catalog
        .upsert(&common::safe_entry("mace/a", "public", 1, &a))?;

    let b_id = b.identity.node_id_string();
    let respond = async {
        let mut inbound = b.mesh.inbound_sync().expect("sync receiver not yet taken");
        let request = inbound.recv().await.expect("sync request");
        link_core::sync::respond(&b, request.stream).await
    };
    let (initiated, responded) = tokio::join!(link_core::sync::initiate(&a, &b_id), respond);
    initiated?;
    responded?;

    assert!(
        b.catalog.get("mace/a", "public")?.is_some(),
        "sync did not run"
    );
    assert!(
        b.catalog
            .get("vault/health/exams", "hemograma.pdf")?
            .is_none(),
        "PRIVATE ENTRY LEAKED TO PEER"
    );
    a.shutdown().await?;
    b.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnecting_sync_sends_only_new_entries() -> Result<()> {
    let _guard = sync_test_lock().lock().await;
    let (root, _cleanup) = common::temp_root();
    let a = LinkNode::start(Config::at(root.join("a"))).await?;
    let b = LinkNode::start(Config::at(root.join("b"))).await?;
    common::pair_both_ways(&a, &b).await?;
    common::wait_for_peer(&a, &b.identity.node_id_string()).await?;

    a.catalog
        .upsert(&common::safe_entry("mace/a", "first", 1, &a))?;

    let b_id = b.identity.node_id_string();
    let initiator = async {
        link_core::sync::initiate(&a, &b_id).await?;
        for (key, clock) in [("second", 2), ("third", 3), ("fourth", 4)] {
            a.catalog
                .upsert(&common::safe_entry("mace/a", key, clock, &a))?;
        }
        link_core::sync::initiate(&a, &b_id).await
    };
    let responder = async {
        let mut inbound = b.mesh.inbound_sync().expect("sync receiver not yet taken");
        let first = inbound.recv().await.expect("first sync request");
        link_core::sync::respond(&b, first.stream).await?;
        let second = inbound.recv().await.expect("second sync request");
        link_core::sync::respond(&b, second.stream).await
    };
    let (stats, responded) = tokio::join!(initiator, responder);
    assert_eq!(
        stats?.sent, 3,
        "only post-reconnect entries should transfer"
    );
    responded?;
    for key in ["first", "second", "third", "fourth"] {
        assert!(b.catalog.get("mace/a", key)?.is_some(), "B missing {key}");
    }

    a.shutdown().await?;
    b.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changing_an_entry_to_private_retracts_remote_metadata() -> Result<()> {
    let _guard = sync_test_lock().lock().await;
    let (root, _cleanup) = common::temp_root();
    let a = LinkNode::start(Config::at(root.join("a"))).await?;
    let b = LinkNode::start(Config::at(root.join("b"))).await?;
    common::pair_both_ways(&a, &b).await?;
    common::wait_for_peer(&a, &b.identity.node_id_string()).await?;

    let public = common::safe_entry("mace/a", "transition", 1, &a);
    a.catalog.upsert(&public)?;
    let b_id = b.identity.node_id_string();
    let initiator = async {
        link_core::sync::initiate(&a, &b_id).await?;
        let mut private = public.clone();
        private.vector_clock = 2;
        private.visibility = link_types::Visibility::Private;
        a.catalog.upsert(&private)?;
        link_core::sync::initiate(&a, &b_id).await
    };
    let responder = async {
        let mut inbound = b.mesh.inbound_sync().expect("sync receiver not yet taken");
        let first = inbound.recv().await.expect("first sync request");
        link_core::sync::respond(&b, first.stream).await?;
        let second = inbound.recv().await.expect("second sync request");
        link_core::sync::respond(&b, second.stream).await
    };
    let (initiated, responded) = tokio::join!(initiator, responder);
    initiated?;
    responded?;

    assert!(
        b.catalog.get("mace/a", "transition")?.is_none(),
        "a private transition must retract the remote catalog metadata"
    );
    a.shutdown().await?;
    b.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changing_a_private_entry_to_safe_announces_it_as_new() -> Result<()> {
    let _guard = sync_test_lock().lock().await;
    let (root, _cleanup) = common::temp_root();
    let a = LinkNode::start(Config::at(root.join("a"))).await?;
    let b = LinkNode::start(Config::at(root.join("b"))).await?;
    common::pair_both_ways(&a, &b).await?;
    common::wait_for_peer(&a, &b.identity.node_id_string()).await?;

    let mut private = common::safe_entry("mace/a", "announcement", 1, &a);
    private.visibility = link_types::Visibility::Private;
    a.catalog.upsert(&private)?;
    let b_id = b.identity.node_id_string();
    let initiator = async {
        link_core::sync::initiate(&a, &b_id).await?;
        let mut safe = private.clone();
        safe.vector_clock = 2;
        safe.visibility = link_types::Visibility::Safe;
        a.catalog.upsert(&safe)?;
        link_core::sync::initiate(&a, &b_id).await
    };
    let responder = async {
        let mut inbound = b.mesh.inbound_sync().expect("sync receiver not yet taken");
        let first = inbound.recv().await.expect("first sync request");
        link_core::sync::respond(&b, first.stream).await?;
        let second = inbound.recv().await.expect("second sync request");
        link_core::sync::respond(&b, second.stream).await
    };
    let (initiated, responded) = tokio::join!(initiator, responder);
    initiated?;
    responded?;

    let announced = b
        .catalog
        .get("mace/a", "announcement")?
        .expect("private-to-safe entry must be announced as new");
    assert_eq!(announced.visibility, link_types::Visibility::Safe);
    assert_eq!(announced.vector_clock, 2);
    a.shutdown().await?;
    b.shutdown().await?;
    Ok(())
}
