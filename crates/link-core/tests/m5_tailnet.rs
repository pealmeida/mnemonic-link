//! The tailnet bridge, end to end, with a fixture status source standing in
//! for a real tailnet.
//!
//! Everything here runs on loopback. The bridge only ever learns *where* a
//! peer is from `StatusSource`, so pointing that at `127.0.0.1` makes the
//! whole path — beacon, sweep, address sink, dial — exercisable on one
//! machine, with no Tailscale installed and no second network.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use link_core::tailnet::beacon::{Beacon, BeaconIdentity, BEACON_PORT};
use link_core::tailnet::status::{StatusSource, TailnetPeer, TailnetStatus, TailnetView};
use link_core::tailnet::sweep::{SweepOutcome, SweepState};
use link_core::tailnet::{AddressSink, TailnetBridge};
use link_core::transport::MeshTransport;
use link_core::{alpn, Config, LinkNode};

mod common;

/// A tailnet that always reports one online peer at a fixed address.
struct FixtureTailnet {
    peer_ip: IpAddr,
}

#[async_trait]
impl StatusSource for FixtureTailnet {
    async fn status(&self) -> TailnetStatus {
        TailnetStatus::Running(TailnetView {
            self_addrs: vec!["127.0.0.1".parse().expect("valid loopback")],
            peers: vec![TailnetPeer {
                hostname: "fixture-peer".into(),
                addrs: vec![self.peer_ip],
            }],
        })
    }
}

#[derive(Default)]
struct CapturingSink {
    published: Mutex<Vec<(String, Vec<SocketAddr>)>>,
    retracted: Mutex<Vec<String>>,
}

impl AddressSink for CapturingSink {
    fn publish(&self, node_id: &str, addrs: Vec<SocketAddr>) {
        self.published
            .lock()
            .expect("poisoned")
            .push((node_id.to_string(), addrs));
    }
    fn retract(&self, node_id: &str) {
        self.retracted
            .lock()
            .expect("poisoned")
            .push(node_id.to_string());
    }
}

fn beacon_for(node: &LinkNode, alias: &str) -> BeaconIdentity {
    let port = node
        .mesh
        .bound_quic_port()
        .expect("the endpoint must have bound a UDP socket");
    BeaconIdentity {
        endpoint_id: node.identity.node_id_string(),
        alias: alias.into(),
        fingerprint: node.identity.fingerprint(),
        quic_addrs: vec![format!("127.0.0.1:{port}")],
    }
}

/// Node B serves a beacon; node A sweeps, learns B's endpoint id and the
/// QUIC address to reach it on. This is the whole point of the bridge: it
/// recovers, over a routed network, the one thing mDNS gives us for free on
/// a LAN.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_discovers_a_peer_through_its_beacon() -> Result<()> {
    let (root, _cleanup) = common::temp_root();
    let node_b = LinkNode::start(Config::at(root.join("b"))).await?;
    let b_id = node_b.identity.node_id_string();
    let b_port = node_b.mesh.bound_quic_port().expect("bound port");

    // Port 0: the sweep is told which port to query, so nothing here
    // depends on 9485 being free.
    let beacon = Beacon::bind("127.0.0.1:0".parse()?, beacon_for(&node_b, "node-b")).await?;

    let sink = Arc::new(CapturingSink::default());
    let mut state = SweepState::with_port(sink.clone(), beacon.local_addr().port());
    let source = FixtureTailnet {
        peer_ip: "127.0.0.1".parse()?,
    };
    let TailnetStatus::Running(view) = source.status().await else {
        panic!("the fixture must report a running tailnet");
    };

    let outcomes = state.sweep_once(&view).await;

    assert_eq!(outcomes.len(), 1, "the beacon should have been found");
    match &outcomes[0] {
        SweepOutcome::Seen(identity, _) => {
            assert_eq!(identity.endpoint_id, b_id, "we learned node B's identity");
            assert_eq!(identity.alias, "node-b");
            assert_eq!(identity.fingerprint, node_b.identity.fingerprint());
        }
        other => panic!("expected Seen, got {other:?}"),
    }

    let published = sink.published.lock().expect("poisoned").clone();
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].0, b_id);
    assert_eq!(
        published[0].1,
        vec![format!("127.0.0.1:{b_port}").parse::<SocketAddr>()?],
        "and the QUIC address to dial it on"
    );

    drop(beacon);
    node_b.shutdown().await?;
    Ok(())
}

/// The invariant that matters most in this whole milestone. Tailscale
/// supplies reachability; it supplies no trust. A device on the tailnet
/// that has not paired must get exactly what an unpaired device on a café
/// LAN gets: nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reachable_but_unpaired_peer_is_still_refused() -> Result<()> {
    let (root, _cleanup) = common::temp_root();
    let node_a = LinkNode::start(Config::at(root.join("a"))).await?;
    let node_b = LinkNode::start(Config::at(root.join("b"))).await?;
    let b_id = node_b.identity.node_id_string();
    let b_port = node_b.mesh.bound_quic_port().expect("bound port");

    // Make B genuinely reachable from A, exactly as a sweep would, skipping
    // discovery so the test isolates the trust check rather than the
    // plumbing that feeds it.
    node_a
        .mesh
        .address_sink()
        .publish(&b_id, vec![format!("127.0.0.1:{b_port}").parse()?]);

    assert!(
        !node_a.trust.is_trusted(&b_id),
        "the test is meaningless if the peer is already trusted"
    );
    let result = node_a.mesh.open(&b_id, alpn::SYNC).await;
    assert!(
        result.is_err(),
        "reachability must not imply trust: an unpaired peer stays refused"
    );

    node_a.shutdown().await?;
    node_b.shutdown().await?;
    Ok(())
}

/// Disabling the bridge must clear the device list, not merely stop
/// dialling. A device left on screen after its address is withdrawn invites
/// a click that can only fail.
///
/// This is the one test that needs the real `BEACON_PORT`, because
/// `TailnetBridge` constructs its own `SweepState` with it. If 9485 is
/// occupied the test fails loudly at bind rather than passing silently,
/// which is the outcome we want.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabling_the_bridge_expires_its_peers() -> Result<()> {
    let (root, _cleanup) = common::temp_root();
    let node_b = LinkNode::start(Config::at(root.join("b"))).await?;
    let b_id = node_b.identity.node_id_string();

    let peer_beacon = Beacon::bind(
        SocketAddr::new("127.0.0.1".parse()?, BEACON_PORT),
        beacon_for(&node_b, "node-b"),
    )
    .await
    .expect("TCP port 9485 must be free for this test");

    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let expired: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    let bridge = TailnetBridge::new(
        Arc::new(FixtureTailnet {
            peer_ip: "127.0.0.1".parse()?,
        }),
        Arc::new(CapturingSink::default()),
        BeaconIdentity {
            endpoint_id: "self-under-test".into(),
            alias: "node-a".into(),
            fingerprint: "0000-0000-0000".into(),
            quic_addrs: vec!["127.0.0.1:1".into()],
        },
    );

    let (s, e) = (seen.clone(), expired.clone());
    bridge
        .on_outcome(Arc::new(move |outcome| match outcome {
            SweepOutcome::Seen(identity, _) => {
                s.lock().expect("poisoned").push(identity.endpoint_id)
            }
            SweepOutcome::Expired(node_id) => e.lock().expect("poisoned").push(node_id),
        }))
        .await;

    // `enable` also tries to bind *our* beacon on 9485, which the fixture
    // peer already holds. That bind failing is expected and tolerated: we
    // can still discover others, they just cannot discover us.
    bridge.enable().await?;

    for _ in 0..100 {
        if !seen.lock().expect("poisoned").is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        seen.lock().expect("poisoned").as_slice(),
        std::slice::from_ref(&b_id),
        "the bridge should have discovered the fixture peer"
    );

    bridge.disable().await;

    assert!(!bridge.is_enabled().await);
    assert_eq!(
        expired.lock().expect("poisoned").as_slice(),
        [b_id],
        "disabling must expire the peer, not merely stop dialling it"
    );

    drop(peer_beacon);
    node_b.shutdown().await?;
    Ok(())
}
