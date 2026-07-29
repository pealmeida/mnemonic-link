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
use std::sync::atomic::{AtomicU64, Ordering};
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
    /// Distinguishes this attempt from a later retry by the same peer, so
    /// cleanup never removes someone else's entry.
    ticket: u64,
    info: PendingPairing,
    responder: oneshot::Sender<bool>,
}

/// Shared handle. Cloning is cheap and all clones see the same queue.
#[derive(Clone, Default)]
pub struct PairingQueue {
    inner: Arc<Mutex<HashMap<String, Waiting>>>,
    next_ticket: Arc<AtomicU64>,
}

/// Removes its entry when dropped — including when the caller's future is
/// cancelled by the handshake timeout. Without this a lapsed request stays
/// in the listing forever, answerable in appearance only.
struct Ticket {
    inner: Arc<Mutex<HashMap<String, Waiting>>>,
    node_id: String,
    ticket: u64,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut guard = self.inner.lock().expect("poisoned");
        // Only remove our own attempt. A retry that superseded us owns the
        // slot now and must survive our cleanup.
        if guard
            .get(&self.node_id)
            .is_some_and(|w| w.ticket == self.ticket)
        {
            guard.remove(&self.node_id);
        }
    }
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
        let ticket = self.next_ticket.fetch_add(1, Ordering::Relaxed);
        {
            let mut guard = self.inner.lock().expect("poisoned");
            // A retry replaces the earlier attempt. The superseded sender is
            // dropped here, which wakes its waiter with an Err below.
            guard.insert(
                node_id.clone(),
                Waiting {
                    ticket,
                    info,
                    responder: tx,
                },
            );
        }
        // Dropped on every exit path, including cancellation.
        let _cleanup = Ticket {
            inner: self.inner.clone(),
            node_id,
            ticket,
        };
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

    /// When the handshake times out, `pairing::respond` drops the future that
    /// is awaiting our answer. The entry must go with it — otherwise the user
    /// sees a request they can "accept" to no effect, because the peer that
    /// asked is long gone.
    #[tokio::test]
    async fn a_lapsed_request_leaves_no_ghost() {
        let q = PairingQueue::new();
        {
            let fut = q.request(info("peer-a"));
            tokio::pin!(fut);
            // Poll once so the entry registers, without letting it resolve.
            tokio::select! {
                _ = &mut fut => panic!("nothing answered it, so it must not resolve"),
                _ = tokio::time::sleep(Duration::from_millis(60)) => {}
            }
            assert_eq!(q.pending().len(), 1, "visible while genuinely waiting");
        } // the handshake timed out: the future is dropped here

        assert!(
            q.pending().is_empty(),
            "a lapsed request must not linger in the listing"
        );
        assert!(
            !q.resolve("peer-a", true),
            "and must not report itself as answerable"
        );
    }

    /// Cleanup must not eat a newer request from the same peer. A device that
    /// retries after a timeout should still be answerable.
    #[tokio::test]
    async fn cleanup_does_not_remove_a_newer_request_from_the_same_peer() {
        let q = PairingQueue::new();
        {
            let first = q.request(info("peer-b"));
            tokio::pin!(first);
            tokio::select! {
                _ = &mut first => panic!("must not resolve"),
                _ = tokio::time::sleep(Duration::from_millis(60)) => {}
            }
        } // first lapses

        let second = {
            let q = q.clone();
            tokio::spawn(async move { q.request(info("peer-b")).await })
        };
        for _ in 0..50 {
            if !q.pending().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(q.pending().len(), 1, "the retry is waiting");
        assert!(q.resolve("peer-b", true), "and can still be answered");
        assert!(second.await.unwrap());
    }
}
