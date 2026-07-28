//! Reaching paired devices across networks over the user's own Tailscale
//! network. See docs/superpowers/specs/2026-07-28-tailnet-bridge-design.md.
//!
//! Tailscale supplies *reachability*. It supplies no trust: an unpaired
//! tailnet member is refused at both accept and dial, exactly like an
//! unpaired device on a café LAN.
//!
//! ADR-5: nothing in this module may import iroh. Addresses reach the
//! endpoint through the `AddressSink` trait, implemented in `iroh_adapter`.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{bail, Result};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;

pub mod beacon;
pub mod status;
pub mod sweep;

/// How the tailnet bridge hands addresses to the transport.
///
/// This trait exists so that ADR-5 survives: `MemoryLookup` is an iroh type
/// and stays inside `iroh_adapter.rs`, while this module stays free of iroh
/// imports entirely.
pub trait AddressSink: Send + Sync {
    /// Tell the transport where `node_id` can be reached. Called on every
    /// sweep, so implementations must be idempotent.
    fn publish(&self, node_id: &str, addrs: Vec<SocketAddr>);
    /// Withdraw addresses for a peer we can no longer see.
    fn retract(&self, node_id: &str);
}

use crate::tailnet::beacon::{Beacon, BeaconIdentity, BEACON_PORT};
use crate::tailnet::status::{StatusSource, TailnetStatus};
use crate::tailnet::sweep::{SweepOutcome, SweepState, SWEEP_INTERVAL};

/// What Settings shows the user about the bridge.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum TailnetAvailability {
    /// No `tailscale` binary found.
    NotInstalled,
    /// Installed but not usable; `reason` is Tailscale's own backend state.
    Inactive { reason: String },
    /// Ready. `peers` is how many online devices are on the tailnet — not
    /// how many run MneLINK, which is only known after a sweep.
    Available { peers: usize },
}

/// Emitted for each peer the bridge learns about, so the daemon and CLI can
/// turn them into `DiscoveryEvent`s without importing the sweep internals.
pub type OutcomeSink = Arc<dyn Fn(SweepOutcome) + Send + Sync>;

/// The tailnet bridge. Off until `enable` is called.
pub struct TailnetBridge {
    source: Arc<dyn StatusSource>,
    identity: BeaconIdentity,
    on_outcome: AsyncMutex<Option<OutcomeSink>>,
    running: AsyncMutex<Option<Running>>,
    /// Shared with the sweep loop so `disable` can withdraw the addresses
    /// the loop published.
    state: Arc<AsyncMutex<SweepState>>,
}

struct Running {
    task: JoinHandle<()>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TailnetBridge {
    pub fn new(
        source: Arc<dyn StatusSource>,
        sink: Arc<dyn AddressSink>,
        identity: BeaconIdentity,
    ) -> Self {
        Self {
            source,
            identity,
            on_outcome: AsyncMutex::new(None),
            running: AsyncMutex::new(None),
            state: Arc::new(AsyncMutex::new(SweepState::new(sink))),
        }
    }

    /// Register a callback for sweep outcomes. Set this before `enable`.
    pub async fn on_outcome(&self, f: OutcomeSink) {
        *self.on_outcome.lock().await = Some(f);
    }

    pub async fn is_enabled(&self) -> bool {
        self.running.lock().await.is_some()
    }

    /// What Settings should display right now.
    pub async fn availability(&self) -> TailnetAvailability {
        match self.source.status().await {
            TailnetStatus::NotInstalled => TailnetAvailability::NotInstalled,
            TailnetStatus::Inactive { reason } => TailnetAvailability::Inactive { reason },
            TailnetStatus::Running(view) => TailnetAvailability::Available {
                peers: view.peers.len(),
            },
        }
    }

    /// Start sweeping and serving the beacon. Idempotent.
    pub async fn enable(&self) -> Result<()> {
        let mut guard = self.running.lock().await;
        if guard.is_some() {
            return Ok(());
        }

        match self.source.status().await {
            TailnetStatus::NotInstalled => bail!("Tailscale is not installed on this device"),
            TailnetStatus::Inactive { reason } => {
                bail!("Tailscale is not ready ({reason}); start it and log in first")
            }
            TailnetStatus::Running(_) => {}
        }

        let source = self.source.clone();
        let state = self.state.clone();
        let identity = self.identity.clone();
        let on_outcome = self.on_outcome.lock().await.clone();

        let task = tokio::spawn(async move {
            // Rebound whenever our own tailnet address changes — roaming,
            // or Tailscale restarting.
            let mut _beacon: Option<Beacon> = None;
            let mut bound_ip: Option<std::net::IpAddr> = None;

            loop {
                if let TailnetStatus::Running(view) = source.status().await {
                    if let Some(ip) = view.preferred_self_addr() {
                        if bound_ip != Some(ip) {
                            let mut announced = identity.clone();
                            announced.quic_addrs = identity
                                .quic_addrs
                                .iter()
                                .filter_map(|s| s.parse::<SocketAddr>().ok())
                                .map(|a| SocketAddr::new(ip, a.port()).to_string())
                                .collect();
                            match Beacon::bind(SocketAddr::new(ip, BEACON_PORT), announced).await {
                                Ok(new_beacon) => {
                                    _beacon = Some(new_beacon);
                                    bound_ip = Some(ip);
                                }
                                Err(err) => {
                                    // We can still discover others; they
                                    // just cannot discover us.
                                    tracing::warn!(%err, "could not bind the tailnet beacon");
                                    _beacon = None;
                                    bound_ip = None;
                                }
                            }
                        }
                    } else {
                        _beacon = None;
                        bound_ip = None;
                    }

                    let outcomes = state.lock().await.sweep_once(&view).await;
                    for outcome in outcomes {
                        if let Some(f) = on_outcome.as_ref() {
                            f(outcome);
                        }
                    }
                }
                tokio::time::sleep(SWEEP_INTERVAL).await;
            }
        });

        *guard = Some(Running { task });
        tracing::info!("tailnet bridge enabled");
        Ok(())
    }

    /// Stop sweeping, close the beacon, and withdraw every tailnet address.
    pub async fn disable(&self) {
        // Dropping `Running` aborts the loop, which drops the beacon.
        let was_running = self.running.lock().await.take().is_some();
        // Withdraw regardless of `was_running`: a disabled bridge must leave
        // nothing dialable behind, even if `enable` failed part-way.
        let retracted = self.state.lock().await.retract_all();
        // Tell consumers too. Withdrawing the address makes a peer
        // unreachable; without these events the device list keeps showing
        // devices that nothing can dial any more.
        if let Some(f) = self.on_outcome.lock().await.as_ref() {
            for node_id in retracted {
                f(SweepOutcome::Expired(node_id));
            }
        }
        if was_running {
            tracing::info!("tailnet bridge disabled");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tailnet::status::{TailnetStatus, TailnetView};

    struct FixedStatus(TailnetStatus);

    #[async_trait::async_trait]
    impl status::StatusSource for FixedStatus {
        async fn status(&self) -> TailnetStatus {
            self.0.clone()
        }
    }

    #[derive(Default)]
    struct NullSink;

    impl AddressSink for NullSink {
        fn publish(&self, _: &str, _: Vec<SocketAddr>) {}
        fn retract(&self, _: &str) {}
    }

    fn bridge(status: TailnetStatus) -> TailnetBridge {
        TailnetBridge::new(
            Arc::new(FixedStatus(status)),
            Arc::new(NullSink),
            BeaconIdentity {
                endpoint_id: "self".into(),
                alias: "this mac".into(),
                fingerprint: "0000-0000-0000".into(),
                quic_addrs: vec!["127.0.0.1:41641".into()],
            },
        )
    }

    #[tokio::test]
    async fn a_bridge_starts_disabled() {
        let bridge = bridge(TailnetStatus::Running(TailnetView::default()));
        assert!(!bridge.is_enabled().await);
    }

    #[tokio::test]
    async fn availability_reports_a_missing_binary() {
        let bridge = bridge(TailnetStatus::NotInstalled);
        assert_eq!(
            bridge.availability().await,
            TailnetAvailability::NotInstalled
        );
    }

    #[tokio::test]
    async fn availability_reports_the_backend_reason() {
        let bridge = bridge(TailnetStatus::Inactive {
            reason: "NeedsLogin".into(),
        });
        assert_eq!(
            bridge.availability().await,
            TailnetAvailability::Inactive {
                reason: "NeedsLogin".into()
            }
        );
    }

    #[tokio::test]
    async fn availability_counts_peers_when_running() {
        let view = TailnetView {
            self_addrs: vec!["127.0.0.1".parse().unwrap()],
            peers: vec![status::TailnetPeer {
                hostname: "studio".into(),
                addrs: vec!["127.0.0.1".parse().unwrap()],
            }],
        };
        let bridge = bridge(TailnetStatus::Running(view));
        assert_eq!(
            bridge.availability().await,
            TailnetAvailability::Available { peers: 1 }
        );
    }

    #[tokio::test]
    async fn enabling_then_disabling_leaves_no_beacon_bound() {
        let view = TailnetView {
            self_addrs: vec!["127.0.0.1".parse().unwrap()],
            peers: vec![],
        };
        let bridge = bridge(TailnetStatus::Running(view));
        bridge.enable().await.unwrap();
        assert!(bridge.is_enabled().await);
        bridge.disable().await;
        assert!(!bridge.is_enabled().await);
    }

    #[tokio::test]
    async fn enabling_without_a_tailnet_is_an_error_not_a_panic() {
        let bridge = bridge(TailnetStatus::NotInstalled);
        assert!(bridge.enable().await.is_err());
        assert!(!bridge.is_enabled().await);
    }
}
