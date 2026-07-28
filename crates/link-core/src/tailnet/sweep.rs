//! One pass over the tailnet: ask every online peer's beacon who it is,
//! and publish the answers as reachable addresses.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use futures::stream::{FuturesUnordered, StreamExt};

use crate::tailnet::beacon::{self, BeaconIdentity, BEACON_PORT};
use crate::tailnet::status::TailnetView;
use crate::tailnet::AddressSink;

/// Consecutive silent sweeps before a peer is withdrawn. A peer may simply
/// be busy or briefly asleep; three misses is ~90 s of silence.
pub const MISSES_BEFORE_RETRACT: u32 = 3;

/// How many beacons we query at once. Small — a tailnet is usually a
/// handful of devices, and we would rather not stampede.
const FETCH_CONCURRENCY: usize = 8;

/// What one sweep learned, for the caller to turn into discovery events.
#[derive(Debug, Clone)]
pub enum SweepOutcome {
    /// A peer answered. Carries its identity and the tailnet address we
    /// reached it on.
    Seen(BeaconIdentity, IpAddr),
    /// A peer has been silent past the threshold and was withdrawn.
    Expired(String),
}

/// Sweep bookkeeping: which peers we have seen, and how long each has
/// been silent.
pub struct SweepState {
    sink: Arc<dyn AddressSink>,
    beacon_port: u16,
    /// endpoint id → consecutive misses.
    misses: HashMap<String, u32>,
}

impl SweepState {
    pub fn new(sink: Arc<dyn AddressSink>) -> Self {
        Self::with_port(sink, BEACON_PORT)
    }

    /// Same, with an explicit beacon port. Tests use this to point the
    /// sweep at loopback beacons on OS-assigned ports.
    pub fn with_port(sink: Arc<dyn AddressSink>, beacon_port: u16) -> Self {
        Self {
            sink,
            beacon_port,
            misses: HashMap::new(),
        }
    }

    /// Query every peer in `view` and reconcile against what we knew.
    pub async fn sweep_once(&mut self, view: &TailnetView) -> Vec<SweepOutcome> {
        let targets: Vec<SocketAddr> = view
            .peers
            .iter()
            .filter_map(|p| p.preferred_addr())
            .map(|ip| SocketAddr::new(ip, self.beacon_port))
            .collect();

        let mut outcomes = Vec::new();
        let mut seen_now = Vec::new();

        let mut pending = FuturesUnordered::new();
        let mut queue = targets.into_iter();
        for addr in queue.by_ref().take(FETCH_CONCURRENCY) {
            pending.push(fetch_one(addr));
        }
        while let Some((addr, result)) = pending.next().await {
            if let Some(next) = queue.next() {
                pending.push(fetch_one(next));
            }
            // A non-answer is the common case: most tailnet devices do not
            // run MneLINK. Stay quiet about it.
            let Ok(identity) = result else { continue };

            let addrs: Vec<SocketAddr> = identity
                .quic_addrs
                .iter()
                .filter_map(|s| s.parse::<SocketAddr>().ok())
                .collect();
            if addrs.is_empty() {
                tracing::debug!(
                    endpoint_id = %identity.endpoint_id,
                    "beacon advertised no usable QUIC address"
                );
                continue;
            }

            self.sink.publish(&identity.endpoint_id, addrs);
            self.misses.remove(&identity.endpoint_id);
            seen_now.push(identity.endpoint_id.clone());
            outcomes.push(SweepOutcome::Seen(identity, addr.ip()));
        }

        // Anything previously known that did not answer this time.
        let silent: Vec<String> = self
            .misses
            .keys()
            .filter(|id| !seen_now.contains(id))
            .cloned()
            .collect();
        for id in silent {
            let count = self.misses.entry(id.clone()).or_insert(0);
            *count += 1;
            if *count >= MISSES_BEFORE_RETRACT {
                self.sink.retract(&id);
                self.misses.remove(&id);
                outcomes.push(SweepOutcome::Expired(id));
            }
        }

        // Newly seen peers start their miss counter at zero so the loop
        // above can find them next time.
        for id in seen_now {
            self.misses.entry(id).or_insert(0);
        }

        outcomes
    }

    /// Withdraw every address this sweep published, returning the peers
    /// withdrawn. Called when the bridge is disabled, so a disabled bridge
    /// leaves nothing dialable behind.
    ///
    /// The returned ids matter: withdrawing an address makes a peer
    /// unreachable, but the device list only learns that from an `Expired`
    /// event. Without them a disabled bridge leaves peers on screen that
    /// nothing can dial.
    pub fn retract_all(&mut self) -> Vec<String> {
        let retracted: Vec<String> = self.misses.keys().cloned().collect();
        for id in &retracted {
            self.sink.retract(id);
        }
        self.misses.clear();
        retracted
    }
}

async fn fetch_one(addr: SocketAddr) -> (SocketAddr, anyhow::Result<BeaconIdentity>) {
    let result = beacon::fetch(addr).await;
    (addr, result)
}

/// Re-exported for the bridge's loop timing.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tailnet::beacon::{Beacon, BeaconIdentity};
    use crate::tailnet::status::TailnetPeer;
    use std::sync::Mutex;

    #[derive(Default)]
    struct RecordingSink {
        published: Mutex<Vec<(String, Vec<SocketAddr>)>>,
        retracted: Mutex<Vec<String>>,
    }

    impl AddressSink for RecordingSink {
        fn publish(&self, node_id: &str, addrs: Vec<SocketAddr>) {
            self.published
                .lock()
                .unwrap()
                .push((node_id.to_string(), addrs));
        }
        fn retract(&self, node_id: &str) {
            self.retracted.lock().unwrap().push(node_id.to_string());
        }
    }

    fn identity(id: &str) -> BeaconIdentity {
        BeaconIdentity {
            endpoint_id: id.into(),
            alias: "peer".into(),
            fingerprint: "0000-0000-0000".into(),
            quic_addrs: vec!["100.64.0.7:41641".into()],
        }
    }

    /// A view whose single peer points at a real beacon on loopback. This
    /// is what makes the whole bridge testable without a tailnet.
    fn view_pointing_at(beacon: &Beacon) -> TailnetView {
        TailnetView {
            self_addrs: vec!["127.0.0.1".parse().unwrap()],
            peers: vec![TailnetPeer {
                hostname: "studio".into(),
                addrs: vec![beacon.local_addr().ip()],
            }],
        }
    }

    #[tokio::test]
    async fn a_responding_peer_is_published() {
        let beacon = Beacon::bind("127.0.0.1:0".parse().unwrap(), identity("peer-a"))
            .await
            .unwrap();
        let sink = Arc::new(RecordingSink::default());
        let mut state = SweepState::with_port(sink.clone(), beacon.local_addr().port());

        let outcomes = state.sweep_once(&view_pointing_at(&beacon)).await;

        assert_eq!(outcomes.len(), 1);
        assert!(matches!(&outcomes[0], SweepOutcome::Seen(id, _) if id.endpoint_id == "peer-a"));
        let published = sink.published.lock().unwrap();
        assert_eq!(published[0].0, "peer-a");
        assert_eq!(
            published[0].1,
            vec!["100.64.0.7:41641".parse::<SocketAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn a_silent_peer_is_retracted_only_after_the_miss_threshold() {
        let beacon = Beacon::bind("127.0.0.1:0".parse().unwrap(), identity("peer-a"))
            .await
            .unwrap();
        let port = beacon.local_addr().port();
        let view = view_pointing_at(&beacon);
        let sink = Arc::new(RecordingSink::default());
        let mut state = SweepState::with_port(sink.clone(), port);

        state.sweep_once(&view).await;
        drop(beacon); // the peer goes away
        tokio::time::sleep(Duration::from_millis(100)).await;

        for n in 1..MISSES_BEFORE_RETRACT {
            state.sweep_once(&view).await;
            assert!(
                sink.retracted.lock().unwrap().is_empty(),
                "must not retract after only {n} miss(es) — a peer may just be busy"
            );
        }
        let outcomes = state.sweep_once(&view).await;
        assert_eq!(sink.retracted.lock().unwrap().as_slice(), ["peer-a"]);
        assert!(matches!(&outcomes[0], SweepOutcome::Expired(id) if id == "peer-a"));
    }

    #[tokio::test]
    async fn a_peer_that_answers_again_resets_its_miss_count() {
        let beacon = Beacon::bind("127.0.0.1:0".parse().unwrap(), identity("peer-a"))
            .await
            .unwrap();
        let sink = Arc::new(RecordingSink::default());
        let mut state = SweepState::with_port(sink.clone(), beacon.local_addr().port());
        let view = view_pointing_at(&beacon);

        state.sweep_once(&view).await;
        state.sweep_once(&view).await;
        state.sweep_once(&view).await;
        state.sweep_once(&view).await;
        assert!(sink.retracted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn retract_all_withdraws_every_published_peer() {
        // Disabling the bridge must leave no reachable tailnet address
        // behind, or a "disabled" bridge would still be dialable.
        let beacon = Beacon::bind("127.0.0.1:0".parse().unwrap(), identity("peer-a"))
            .await
            .unwrap();
        let sink = Arc::new(RecordingSink::default());
        let mut state = SweepState::with_port(sink.clone(), beacon.local_addr().port());

        state.sweep_once(&view_pointing_at(&beacon)).await;
        assert!(sink.retracted.lock().unwrap().is_empty());

        // The returned ids let the caller emit Expired events, so the
        // device list stops showing peers nothing can dial any more.
        let retracted = state.retract_all();
        assert_eq!(retracted, vec!["peer-a".to_string()]);
        assert_eq!(sink.retracted.lock().unwrap().as_slice(), ["peer-a"]);

        // Idempotent: a second call must not double-retract.
        assert!(state.retract_all().is_empty());
        assert_eq!(sink.retracted.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_view_with_no_peers_yields_nothing() {
        let sink = Arc::new(RecordingSink::default());
        let mut state = SweepState::new(sink.clone());
        let outcomes = state.sweep_once(&TailnetView::default()).await;
        assert!(outcomes.is_empty());
        assert!(sink.published.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_beacon_advertising_unparseable_addresses_is_dropped() {
        let bad = BeaconIdentity {
            endpoint_id: "peer-b".into(),
            alias: "peer".into(),
            fingerprint: "0000-0000-0000".into(),
            quic_addrs: vec!["not-an-address".into()],
        };
        let beacon = Beacon::bind("127.0.0.1:0".parse().unwrap(), bad)
            .await
            .unwrap();
        let sink = Arc::new(RecordingSink::default());
        let mut state = SweepState::with_port(sink.clone(), beacon.local_addr().port());

        let outcomes = state.sweep_once(&view_pointing_at(&beacon)).await;
        assert!(
            outcomes.is_empty(),
            "a peer with no usable address is not reachable"
        );
        assert!(sink.published.lock().unwrap().is_empty());
    }
}
