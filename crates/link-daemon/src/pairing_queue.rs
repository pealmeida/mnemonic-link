//! Inbound pairing requests waiting for a human.
//!
//! The daemon cannot answer a pairing request by itself — that decision is
//! the product's root trust act. A request parks here, visible to the API,
//! until someone accepts or denies it.
//!
//! Every exit path resolves to a `bool`. A request must never hang: the peer
//! on the other side is holding a connection open against a handshake
//! deadline, and a caller that never wakes leaks a task.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde::Serialize;
use tokio::sync::oneshot;

/// One request awaiting an answer, as shown to the user.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PendingPairing {
    pub node_id: String,
    /// The human-checkable fingerprint. This is the value the user compares
    /// against the other device's screen.
    pub fingerprint: String,
    /// The alias the requesting device announced. Unverified: a device may
    /// call itself anything, which is exactly why the fingerprint exists.
    pub alias: String,
    pub requested_at: u64,
}

struct Waiting {
    info: PendingPairing,
    responder: oneshot::Sender<bool>,
}

/// Shared handle. Cloning is cheap and all clones see the same queue.
#[derive(Clone, Default)]
pub struct PairingQueue {
    inner: Arc<Mutex<HashMap<String, Waiting>>>,
}

impl PairingQueue {
    pub fn new() -> Self {
        Self::default()
    }

    /// What is waiting, for the API and CLI to display.
    pub fn pending(&self) -> Vec<PendingPairing> {
        let guard = self.inner.lock().expect("poisoned");
        let mut out: Vec<PendingPairing> = guard.values().map(|w| w.info.clone()).collect();
        out.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        out
    }

    /// Park a request and wait for an answer. Returns the user's decision,
    /// or `false` if the request was superseded or cancelled.
    pub async fn request(&self, info: PendingPairing) -> bool {
        let (tx, rx) = oneshot::channel();
        let node_id = info.node_id.clone();
        {
            let mut guard = self.inner.lock().expect("poisoned");
            // A retry replaces the earlier attempt. The superseded sender is
            // dropped here, which wakes its waiter with an Err below.
            guard.insert(
                node_id,
                Waiting {
                    info,
                    responder: tx,
                },
            );
        }
        // A dropped sender means superseded or cancelled: refuse, never hang.
        rx.await.unwrap_or(false)
    }

    /// Answer a waiting request. `false` when there was nothing to answer.
    pub fn resolve(&self, node_id: &str, accept: bool) -> bool {
        let waiting = {
            let mut guard = self.inner.lock().expect("poisoned");
            guard.remove(node_id)
        };
        match waiting {
            Some(w) => {
                // Send fails only if the waiter already went away, which is
                // harmless — the answer simply has nobody to reach.
                let _ = w.responder.send(accept);
                true
            }
            None => false,
        }
    }

    /// Refuse everything waiting. Used on shutdown so no peer is left
    /// holding a connection against a handshake deadline.
    pub fn cancel_all(&self) {
        let waiting: Vec<Waiting> = {
            let mut guard = self.inner.lock().expect("poisoned");
            guard.drain().map(|(_, w)| w).collect()
        };
        for w in waiting {
            let _ = w.responder.send(false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn info(node_id: &str) -> PendingPairing {
        PendingPairing {
            node_id: node_id.into(),
            fingerprint: "0000-0000-0000".into(),
            alias: "Some Device".into(),
            requested_at: 0,
        }
    }

    #[tokio::test]
    async fn a_request_waits_until_it_is_answered() {
        let q = PairingQueue::new();
        let waiter = {
            let q = q.clone();
            tokio::spawn(async move { q.request(info("peer-a")).await })
        };

        // Give the request a moment to register.
        for _ in 0..50 {
            if !q.pending().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            q.pending().len(),
            1,
            "the request must be visible while waiting"
        );
        assert_eq!(q.pending()[0].node_id, "peer-a");

        assert!(
            q.resolve("peer-a", true),
            "resolving a known request succeeds"
        );
        assert!(waiter.await.unwrap(), "the waiter observes the answer");
        assert!(q.pending().is_empty(), "and the request is cleared");
    }

    #[tokio::test]
    async fn a_denied_request_returns_false() {
        let q = PairingQueue::new();
        let waiter = {
            let q = q.clone();
            tokio::spawn(async move { q.request(info("peer-b")).await })
        };
        for _ in 0..50 {
            if !q.pending().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(q.resolve("peer-b", false));
        assert!(!waiter.await.unwrap());
    }

    #[tokio::test]
    async fn resolving_an_unknown_peer_reports_it() {
        let q = PairingQueue::new();
        assert!(!q.resolve("nobody", true), "there was nothing to answer");
    }

    /// A second request from the same peer replaces the first. Otherwise a
    /// peer that retries leaves an orphaned entry nobody can clear.
    #[tokio::test]
    async fn a_repeat_request_supersedes_the_earlier_one() {
        let q = PairingQueue::new();
        let first = {
            let q = q.clone();
            tokio::spawn(async move { q.request(info("peer-c")).await })
        };
        for _ in 0..50 {
            if !q.pending().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let second = {
            let q = q.clone();
            tokio::spawn(async move { q.request(info("peer-c")).await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;

        assert_eq!(q.pending().len(), 1, "one entry per peer, not two");
        // The superseded request must not hang forever.
        assert!(
            !first.await.unwrap(),
            "the replaced request resolves to a refusal"
        );

        assert!(q.resolve("peer-c", true));
        assert!(second.await.unwrap());
    }

    /// Dropping the queue must not leave a caller awaiting forever.
    #[tokio::test]
    async fn a_dropped_responder_refuses_rather_than_hangs() {
        let q = PairingQueue::new();
        let waiter = {
            let q = q.clone();
            tokio::spawn(async move { q.request(info("peer-d")).await })
        };
        for _ in 0..50 {
            if !q.pending().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        q.cancel_all();
        assert!(
            !waiter.await.unwrap(),
            "cancellation must refuse, never hang"
        );
    }
}
