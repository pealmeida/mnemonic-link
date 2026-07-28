# M7 — Pairing Consent and Two-Machine Acceptance Gaps

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let two real daemons pair without the insecure flag, keep the tailnet bridge on across restarts, and make discovery source visible so the M5 acceptance criterion is provable.

**Architecture:** `link-core::pairing` gains async confirm callbacks so a daemon can await a human instead of answering instantly. The daemon holds inbound requests in a pending queue that the loopback API resolves, mirroring the pairing prompt that already exists between two humans at two screens. Settings move from an in-memory default to a persisted file, and `PeerView` starts reporting which path found a peer.

**Tech Stack:** Rust 2021, tokio, axum 0.8, serde_json.

**Context:** These gaps were found during the macOS ↔ Windows acceptance run on 2026-07-28. Everything below is a defect in shipped code, not new capability.

## Global Constraints

- **No new crates.** The environment is offline for cargo. A `Cargo.toml` edge to an already-vendored package is fine if `Cargo.lock` gains only that edge. If you think you need a package not already in `Cargo.lock`, STOP and report.
- **Every cargo command takes `--offline`.**
- **The loopback API stays loopback.** `crates/link-daemon/src/api.rs` must keep binding `("127.0.0.1", api_port)`. Nothing in this plan changes that.
- **`--insecure-auto-accept-pairing` keeps working exactly as it does now.** `scripts/demo.sh` depends on it, and so do the two-node integration suites. It becomes one way to answer the prompt, not the only way.
- **Do not weaken the pairing handshake.** Mutual fingerprint confirmation is the product's root trust act. This plan changes *who answers* the confirm callback, never *whether* it is asked.
- **Definition of done for every task** — all four must pass:
  1. `cargo clippy --workspace --all-targets --offline -- -D warnings` — clean.
  2. `cargo test --workspace --offline --lib` — green.
  3. `cargo test --workspace --offline --bins` — green. **Do not skip.** `link-daemon` has a lib target now, but its binary tests only run under `--bins`.
  4. `cargo test --workspace --offline --no-run` — compiles.
- Commit after every task with the message given in its final step.

---

## File structure

| File | Responsibility |
|---|---|
| `crates/link-core/src/pairing.rs` | Async confirm callbacks; a timeout that accommodates a human. |
| `crates/link-daemon/src/pairing_queue.rs` | **New.** Inbound requests awaiting an answer, resolved by the API. |
| `crates/link-daemon/src/settings.rs` | **New.** Load and save `Settings` to disk. |
| `crates/link-daemon/src/api.rs` | Pending/respond routes; `PeerView.source`. |
| `crates/link-daemon/src/main.rs` | Wire the queue, restore settings on boot, fix the discovery log. |
| `crates/link-cli/src/main.rs` | `link pair pending/accept/deny`; make `link tailnet` act on the daemon. |

---

### Task 1: Async pairing confirmation

`respond` takes `confirm: impl FnOnce(&str, &str) -> bool` — synchronous — inside a 30-second handshake timeout. A daemon cannot await a human from there without blocking a runtime thread, which is why `crates/link-daemon/src/main.rs:202` passes a closure returning `insecure_auto_accept_pairing` and therefore rejects everything by default.

**Files:**
- Modify: `crates/link-core/src/pairing.rs:21` (timeout), `:49-56` (`initiate`), `:131-157` (`respond`), `:204` (the confirm call)
- Modify: `crates/link-cli/src/main.rs`, `crates/link-daemon/src/main.rs` (callers)
- Modify: `crates/link-core/tests/common/mod.rs`, `crates/link-core/tests/m1_pairing.rs` (callers)

**Interfaces:**
- Produces: `initiate<F, Fut>(node, target, alias, confirm)` where `F: FnOnce(String) -> Fut, Fut: Future<Output = bool>`; `respond<F, Fut>(node, inbound, alias, confirm)` where `F: FnOnce(String, String) -> Fut`.

- [ ] **Step 1: Write the failing test**

Append to the test module in `crates/link-core/src/pairing.rs`. If that file has no test module, create one at the end of the file.

```rust
#[cfg(test)]
mod consent_tests {
    /// The confirm callback must be able to await. Without this a daemon
    /// cannot ask a human — it can only answer instantly, which is why
    /// inbound pairing was rejected outright before M7.
    #[tokio::test]
    async fn a_confirm_callback_may_await() {
        async fn ask(_fingerprint: String, _alias: String) -> bool {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            true
        }
        // Compiles only if the bound accepts an async closure.
        fn accepts<F, Fut>(_f: F)
        where
            F: FnOnce(String, String) -> Fut,
            Fut: std::future::Future<Output = bool>,
        {
        }
        accepts(ask);
    }

    /// A human needs longer than a network round trip. The handshake budget
    /// must leave room for someone to compare fingerprints and click.
    #[test]
    fn the_handshake_budget_accommodates_a_human() {
        assert!(
            super::PAIRING_HANDSHAKE_TIMEOUT >= std::time::Duration::from_secs(90),
            "a 30s budget expires while the user is still reading the fingerprint"
        );
    }
}
```

- [ ] **Step 2: Run it to verify it fails**

Run: `cargo test -p link-core --offline --lib pairing::consent_tests`
Expected: FAIL — `the_handshake_budget_accommodates_a_human` fails on the 30-second constant.

- [ ] **Step 3: Raise the timeout**

In `crates/link-core/src/pairing.rs:21`:

```rust
/// Budget for a whole pairing handshake, including the human deciding.
///
/// This is deliberately generous: the confirm callback may be a person
/// comparing fingerprints on two screens, not just a network round trip. A
/// peer that stalls therefore ties up one task for two minutes — acceptable,
/// because pairing is rare and the accept loop handles each connection
/// independently.
pub const PAIRING_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(120);
```

- [ ] **Step 4: Make both confirms async**

Change the two public signatures. `initiate` (line 49):

```rust
pub async fn initiate<F, Fut>(
    node: &LinkNode,
    target: &str,
    alias: &str,
    confirm: F,
) -> Result<Option<TrustedPeer>>
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
```

and its call site (line 56) becomes:

```rust
    if !confirm(fingerprint.clone()).await {
```

`respond` (line 131) and `respond_handshake` (line 152) both become:

```rust
pub async fn respond<F, Fut>(
    node: &LinkNode,
    inbound: InboundPairing,
    alias: &str,
    confirm: F,
) -> Result<Option<TrustedPeer>>
where
    F: FnOnce(String, String) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
```

and the call site (line 204):

```rust
    if !confirm(fingerprint.clone(), peer_alias.clone()).await {
```

Owned `String`s rather than `&str`, because a borrow cannot be held across an await point in a caller that stores the request in a queue.

- [ ] **Step 5: Update every caller**

Find them: `grep -rn "pairing::initiate\|pairing::respond" crates/`

Sync closures become async blocks. In `crates/link-core/tests/common/mod.rs`:

```rust
        link_core::pairing::respond(b, request, "node-b", |_fingerprint, _alias| async { true }).await
```

```rust
        link_core::pairing::initiate(a, &b_id, "node-a", |_fingerprint| async { true }),
```

Apply the same shape in `crates/link-core/tests/m1_pairing.rs`, `crates/link-cli/src/main.rs`, and `crates/link-daemon/src/main.rs:202`. For the daemon, keep behaviour identical for now — Task 3 replaces it:

```rust
            match link_core::pairing::respond(&pair_node, request, &pair_alias, |_, _| async move {
                insecure_auto_accept_pairing
            })
            .await
```

- [ ] **Step 6: Run the tests**

Run: `cargo test -p link-core --offline --lib pairing`
Then: `cargo test -p link-core --offline --test m1_pairing -- --test-threads=1`
Expected: both PASS. `m1_pairing` proves the handshake still works with async confirms.

- [ ] **Step 7: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --bins
cargo test --workspace --offline --no-run
```

- [ ] **Step 8: Commit**

```bash
git add crates/
git commit -m "Let pairing confirmation await

The confirm callback was synchronous inside a 30s handshake timeout, so a
daemon could not ask a human — only answer instantly. That is why inbound
pairing was rejected outright unless started with the insecure flag.

Async callbacks, and a budget that leaves room for someone to compare
fingerprints on two screens."
```

---

### Task 2: The pending-pairing queue

**Files:**
- Create: `crates/link-daemon/src/pairing_queue.rs`
- Modify: `crates/link-daemon/src/lib.rs` (add `pub mod pairing_queue;`)

**Interfaces:**
- Consumes: nothing.
- Produces: `PendingPairing { node_id, fingerprint, alias, requested_at }`, `PairingQueue::{new, pending, request, resolve, cancel_all}`.

- [ ] **Step 1: Write the failing tests**

Create `crates/link-daemon/src/pairing_queue.rs` with only this test module:

```rust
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
        assert_eq!(q.pending().len(), 1, "the request must be visible while waiting");
        assert_eq!(q.pending()[0].node_id, "peer-a");

        assert!(q.resolve("peer-a", true), "resolving a known request succeeds");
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
        assert!(!first.await.unwrap(), "the replaced request resolves to a refusal");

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
        assert!(!waiter.await.unwrap(), "cancellation must refuse, never hang");
    }
}
```

- [ ] **Step 2: Run them to verify they fail**

Run: `cargo test -p link-daemon --offline --lib pairing_queue`
Expected: FAIL — `PairingQueue` undefined.

- [ ] **Step 3: Implement the queue**

Put this above the test module in `crates/link-daemon/src/pairing_queue.rs`:

```rust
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
            guard.insert(node_id, Waiting { info, responder: tx });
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
```

Add `pub mod pairing_queue;` to `crates/link-daemon/src/lib.rs`.

- [ ] **Step 4: Run the tests**

Run: `cargo test -p link-daemon --offline --lib pairing_queue`
Expected: PASS, 5 tests.

- [ ] **Step 5: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --bins
cargo test --workspace --offline --no-run
```

- [ ] **Step 6: Commit**

```bash
git add crates/link-daemon
git commit -m "Add the pending-pairing queue

Inbound requests park here until a human answers. Every exit path resolves
to a bool — superseded, cancelled or answered — because the peer is holding
a connection against a handshake deadline and a caller that never wakes
leaks a task."
```

---

### Task 3: Pairing consent through the API

**Files:**
- Modify: `crates/link-daemon/src/api.rs` — `ApiState`, `UI_COMMANDS`, `router`, two handlers
- Modify: `crates/link-daemon/src/main.rs:199-212` — the inbound pairing loop

**Interfaces:**
- Consumes: `PairingQueue`, `PendingPairing` (Task 2); async `pairing::respond` (Task 1).
- Produces: `GET /v1/ui/pending_pairings`, `POST /v1/ui/respond_pairing`.

- [ ] **Step 1: Write the failing test**

Append to the test module in `crates/link-daemon/src/api.rs`:

```rust
#[test]
fn pairing_routes_are_registered() {
    let routes = ui_routes();
    assert!(routes.contains(&"pending_pairings"));
    assert!(routes.contains(&"respond_pairing"));
    // respond_consent is still a stub; do not let this test paper over it.
    assert!(routes.contains(&"respond_consent"));
}
```

- [ ] **Step 2: Run it to verify it fails**

Run: `cargo test -p link-daemon --offline --lib pairing_routes_are_registered`
Expected: FAIL — neither name is in `UI_COMMANDS`.

- [ ] **Step 3: Add state and routes**

In `crates/link-daemon/src/api.rs`, add to `ApiState`:

```rust
    pub pairings: crate::pairing_queue::PairingQueue,
```

Populate it in `ApiState::new`, taking it as a new parameter after `providers`:

```rust
    pub fn new(
        node: Arc<LinkNode>,
        providers: link_core::provider::ProviderRegistry,
        pairings: crate::pairing_queue::PairingQueue,
        vaults: Arc<tokio::sync::RwLock<Vec<(String, link_vault::SyncReport)>>>,
        api_port: u16,
        alias: String,
    ) -> Self {
```

Add both names to `UI_COMMANDS`, bump the `debug_assert_eq!(ui_routes().len(), 14, ...)` to 16, and register:

```rust
        .route("/v1/ui/pending_pairings", get(pending_pairings))
        .route("/v1/ui/respond_pairing", post(respond_pairing))
```

Handlers:

```rust
#[derive(Deserialize)]
struct RespondPairingRequest {
    #[serde(rename = "nodeId")]
    node_id: String,
    accept: bool,
}

/// Inbound pairing requests waiting for a decision.
async fn pending_pairings(
    State(state): State<ApiState>,
) -> Json<Vec<crate::pairing_queue::PendingPairing>> {
    Json(state.pairings.pending())
}

/// Accept or deny a waiting request. 404 when nothing is waiting for that
/// peer — usually because the handshake already timed out.
async fn respond_pairing(
    State(state): State<ApiState>,
    Json(req): Json<RespondPairingRequest>,
) -> Response {
    if state.pairings.resolve(&req.node_id, req.accept) {
        state.events.emit(UiEvent::Peers);
        StatusCode::OK.into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            "no pairing request is waiting for that device; it may have timed out",
        )
            .into_response()
    }
}
```

- [ ] **Step 4: Wire the queue into the inbound loop**

In `crates/link-daemon/src/main.rs`, build the queue before `ApiState::new` and pass it in:

```rust
    let pairings = link_daemon::pairing_queue::PairingQueue::new();
```

Replace the inbound pairing loop (around line 201) with:

```rust
        while let Some(request) = inbound.recv().await {
            let queue = pair_queue.clone();
            let requested_at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let node_id = request.node_id.clone();
            match link_core::pairing::respond(&pair_node, request, &pair_alias, {
                let node_id = node_id.clone();
                move |fingerprint, alias| async move {
                    if insecure_auto_accept_pairing {
                        tracing::warn!(
                            peer = %node_id,
                            "INSECURE DEMO MODE: accepting pairing without confirmation"
                        );
                        return true;
                    }
                    tracing::info!(
                        peer = %node_id,
                        %fingerprint,
                        "pairing request waiting for confirmation — \
                         compare this fingerprint on the other device, then run \
                         `link pair accept <node-id>`"
                    );
                    queue
                        .request(link_daemon::pairing_queue::PendingPairing {
                            node_id,
                            fingerprint,
                            alias,
                            requested_at,
                        })
                        .await
                }
            })
            .await
            {
                Ok(Some(_)) => pair_events.emit(events::UiEvent::Peers),
                Ok(None) => {}
                Err(err) => tracing::warn!(error = ?err, "inbound pairing failed"),
            }
        }
```

Clone the queue for that task before the loop, beside the existing
`pair_node` / `pair_alias` clones:

```rust
    let pair_queue = pairings.clone();
```

The log line above is what makes this usable headlessly: it prints the
fingerprint to compare and the exact command to run.

On shutdown, before the process exits, call `pairings.cancel_all()` so no peer is left waiting.

- [ ] **Step 5: Run the tests**

Run: `cargo test -p link-daemon --offline --lib`
Then: `cargo test -p link-daemon --offline --bins`
Expected: PASS.

- [ ] **Step 6: Verify the demo still works**

Run: `cargo build --offline -p link-daemon` and confirm `scripts/demo.sh` still pairs. The insecure flag must short-circuit the queue entirely — if a demo run now hangs waiting for consent, the branch is wrong.

- [ ] **Step 7: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --bins
cargo test --workspace --offline --no-run
```

- [ ] **Step 8: Commit**

```bash
git add crates/link-daemon
git commit -m "Let a human answer an inbound pairing request

The daemon rejected every inbound request unless started with the insecure
flag, so the only working pairing path in the shipped product was the one
labelled 'never on a real device'.

Requests now park in a queue the loopback API can resolve, and the log line
prints the fingerprint to compare and the command to run — so this works on
a headless daemon, not only behind a UI."
```

---

### Task 4: `link pair pending | accept | deny`

ADR-8: the capability lands in the CLI before any UI.

**Files:**
- Modify: `crates/link-cli/src/main.rs` — the `Command` enum, the match, and a generalised daemon HTTP helper

**Interfaces:**
- Consumes: `GET /v1/ui/pending_pairings`, `POST /v1/ui/respond_pairing` (Task 3).
- Produces: `daemon_request(method, path, body) -> Result<String>`.

- [ ] **Step 1: Generalise the daemon HTTP helper**

`post_push` (`crates/link-cli/src/main.rs:320`) hard-codes one path. Extract the transport so the new commands reuse it:

```rust
/// Minimal HTTP/1.1 client for the local daemon API. Deliberately
/// hand-rolled: the CLI has no HTTP client dependency and this speaks to
/// exactly one loopback origin.
fn daemon_request(method: &str, path: &str, body: Option<&str>) -> Result<String> {
    use std::io::{Read, Write};

    let body = body.unwrap_or("");
    let request = format!(
        "{method} {path} HTTP/1.1\r\n\
         host: 127.0.0.1:9482\r\n\
         content-type: application/json\r\n\
         content-length: {}\r\n\
         connection: close\r\n\r\n{body}",
        body.len()
    );

    let mut stream = std::net::TcpStream::connect(("127.0.0.1", 9482))
        .context("connecting to the local link-daemon API on 127.0.0.1:9482; is the daemon running?")?;
    stream.write_all(request.as_bytes())?;

    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    let (head, body) = response.split_once("\r\n\r\n").unwrap_or((&response, ""));
    if !head.starts_with("HTTP/1.1 200") {
        anyhow::bail!("daemon refused {method} {path}: {head}\n{body}");
    }
    Ok(body.to_string())
}
```

Rewrite `post_push` to call it, so there is one transport rather than two.

- [ ] **Step 2: Add the subcommand**

In the `Command` enum, extend the existing `Pair` variant's neighbours with:

```rust
    /// Answer inbound pairing requests waiting on the local daemon.
    Pairing {
        #[command(subcommand)]
        action: PairingAction,
    },
```

and beside the other subcommand enums:

```rust
#[derive(clap::Subcommand)]
enum PairingAction {
    /// List requests waiting for a decision.
    Pending,
    /// Accept a request after comparing fingerprints on both devices.
    Accept { node_id: String },
    /// Refuse a request.
    Deny { node_id: String },
}
```

- [ ] **Step 3: Implement the handler**

```rust
        Command::Pairing { action } => match action {
            PairingAction::Pending => {
                let body = daemon_request("GET", "/v1/ui/pending_pairings", None)?;
                let pending: Vec<serde_json::Value> =
                    serde_json::from_str(&body).context("parsing pending pairings")?;
                if pending.is_empty() {
                    println!("No pairing requests are waiting.");
                } else {
                    println!("Compare each fingerprint against the other device's screen before accepting.\n");
                    for p in &pending {
                        println!(
                            "  {}  {}  (calls itself {:?})",
                            p["fingerprint"].as_str().unwrap_or("?"),
                            p["node_id"].as_str().unwrap_or("?"),
                            p["alias"].as_str().unwrap_or("?")
                        );
                    }
                    println!("\nAccept with: link pairing accept <node-id>");
                }
            }
            PairingAction::Accept { node_id } => {
                let body = format!("{{\"nodeId\":\"{}\",\"accept\":true}}", json_escape(&node_id));
                daemon_request("POST", "/v1/ui/respond_pairing", Some(&body))?;
                println!("Accepted. The device is now paired.");
            }
            PairingAction::Deny { node_id } => {
                let body = format!("{{\"nodeId\":\"{}\",\"accept\":false}}", json_escape(&node_id));
                daemon_request("POST", "/v1/ui/respond_pairing", Some(&body))?;
                println!("Denied.");
            }
        },
```

`serde_json` must be a dependency of `link-cli`; add `serde_json = { workspace = true }` to `crates/link-cli/Cargo.toml` if absent. It is already in `Cargo.lock`.

- [ ] **Step 4: Verify by hand**

```bash
cargo run -p link-cli --offline -- pairing pending
```
Expected with no daemon running: a clear error naming `127.0.0.1:9482` and asking whether the daemon is running. Not a panic.

- [ ] **Step 5: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --bins
cargo test --workspace --offline --no-run
```

- [ ] **Step 6: Commit**

```bash
git add crates/link-cli
git commit -m "Add link pairing pending/accept/deny

Per ADR-8 the capability reaches the CLI before any UI, which also means a
headless daemon can be paired without one. The listing prints fingerprints
first and says to compare them against the other device, because that
comparison is the entire security value of the step.

Generalises the hand-rolled daemon HTTP helper rather than adding a second."
```

---

### Task 5: Persist settings

`Settings` is built from `Settings::default()` and never read from or written to disk (`api.rs:45`), so enabling the tailnet bridge is lost on every restart.

**Files:**
- Create: `crates/link-daemon/src/settings.rs`
- Modify: `crates/link-daemon/src/api.rs` (use it in `ApiState::new` and `set_setting`)
- Modify: `crates/link-daemon/src/lib.rs` (add `pub mod settings;`)
- Modify: `crates/link-core/src/lib.rs` (add `settings_path()` beside `providers_path()`)

**Interfaces:**
- Produces: `Settings` moved here as `pub`, `Settings::load_or_default(&Path) -> Settings`, `Settings::save(&self, &Path)`.

- [ ] **Step 1: Write the failing tests**

Create `crates/link-daemon/src/settings.rs` with only this test module:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("mnelink-settings-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("settings.json")
    }

    #[test]
    fn defaults_apply_when_no_file_exists() {
        let s = Settings::load_or_default(&temp());
        assert!(s.sync_catalog);
        assert!(!s.tailnet_enabled, "the bridge is opt-in and must stay off by default");
    }

    #[test]
    fn settings_survive_a_restart() {
        let path = temp();
        {
            let mut s = Settings::load_or_default(&path);
            s.tailnet_enabled = true;
            s.save(&path).unwrap();
        }
        let reloaded = Settings::load_or_default(&path);
        assert!(
            reloaded.tailnet_enabled,
            "enabling the bridge must outlive the daemon that enabled it"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_corrupt_file_falls_back_to_defaults_rather_than_failing_to_start() {
        let path = temp();
        std::fs::write(&path, "{not json").unwrap();
        let s = Settings::load_or_default(&path);
        assert!(!s.tailnet_enabled, "and the fallback must be the safe direction");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn an_unknown_key_in_the_file_is_ignored() {
        // A settings file written by a newer build must not stop an older
        // one from starting.
        let path = temp();
        std::fs::write(&path, r#"{"sync_catalog":true,"from_the_future":42}"#).unwrap();
        let s = Settings::load_or_default(&path);
        assert!(s.sync_catalog);
        let _ = std::fs::remove_file(&path);
    }
}
```

- [ ] **Step 2: Run them to verify they fail**

Run: `cargo test -p link-daemon --offline --lib settings`
Expected: FAIL — `Settings` is not in this module.

- [ ] **Step 3: Move and extend Settings**

Put this above the test module in `crates/link-daemon/src/settings.rs`, and delete the `Settings` struct and its `Default` impl from `api.rs`:

```rust
//! Daemon settings, persisted so a restart does not silently undo a choice.

use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub sync_catalog: bool,
    pub watch_folder: bool,
    pub auto_accept_safe: bool,
    /// Reach peers over the user's Tailscale network. Off until the user
    /// turns it on: widening reachability is a deliberate act.
    pub tailnet_enabled: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            sync_catalog: true,
            watch_folder: false,
            auto_accept_safe: false,
            tailnet_enabled: false,
        }
    }
}

impl Settings {
    /// Read settings, falling back to defaults for a missing or unreadable
    /// file. A corrupt settings file must never stop the daemon starting —
    /// and `#[serde(default)]` means an unknown key from a newer build is
    /// ignored rather than fatal.
    pub fn load_or_default(path: &Path) -> Self {
        let Ok(raw) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        match serde_json::from_str(&raw) {
            Ok(settings) => settings,
            Err(err) => {
                tracing::warn!(%err, path = %path.display(), "settings file is unreadable; using defaults");
                Self::default()
            }
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        let raw = serde_json::to_string_pretty(self).context("serialising settings")?;
        std::fs::write(path, raw).with_context(|| format!("writing {}", path.display()))
    }
}
```

Add `pub mod settings;` to `crates/link-daemon/src/lib.rs`, and in `crates/link-core/src/lib.rs` beside `providers_path()`:

```rust
    pub fn settings_path(&self) -> PathBuf {
        self.data_dir.join("settings.json")
    }
```

- [ ] **Step 4: Use it in the API**

In `api.rs`, import `crate::settings::Settings`, store the path in `ApiState`:

```rust
    settings_path: std::path::PathBuf,
```

Load in `ApiState::new`:

```rust
            settings: Arc::new(Mutex::new(Settings::load_or_default(
                &node.config.settings_path(),
            ))),
            settings_path: node.config.settings_path(),
```

Note `node` is moved into the struct, so read `settings_path` from `node.config` **before** the struct literal moves it.

At the end of `set_setting`, persist:

```rust
    // Persist after acting, so a failed enable does not leave a stored
    // setting claiming the bridge is on.
    let (snapshot, path) = {
        let guard = state.settings.lock().unwrap();
        (guard.clone(), state.settings_path.clone())
    };
    if let Err(err) = snapshot.save(&path) {
        tracing::warn!(%err, "could not persist settings");
    }
```

- [ ] **Step 5: Restore the bridge on boot**

In `crates/link-daemon/src/main.rs`, after `ApiState` is built and before serving:

```rust
    // A setting the user turned on must survive a restart, or every reboot
    // silently narrows what the device can reach.
    if link_daemon::settings::Settings::load_or_default(&node.config.settings_path())
        .tailnet_enabled
    {
        match node.tailnet.enable().await {
            Ok(()) => tracing::info!("tailnet bridge restored from settings"),
            Err(err) => tracing::warn!(%err, "tailnet bridge was enabled but cannot start"),
        }
    }
```

- [ ] **Step 6: Run the tests**

Run: `cargo test -p link-daemon --offline --lib settings`
Expected: PASS, 4 tests.

- [ ] **Step 7: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --bins
cargo test --workspace --offline --no-run
```

- [ ] **Step 8: Commit**

```bash
git add crates/
git commit -m "Persist daemon settings

Settings were built from Settings::default() and never written anywhere, so
enabling the tailnet bridge lasted exactly as long as the process. A restart
silently narrowed what the device could reach.

A corrupt or future-version settings file falls back to defaults rather than
refusing to start, and the fallback is the safe direction."
```

---

### Task 6: Report which path found a peer

`PeerView` (`api.rs:133`) has no source field and `main.rs:227` logs `"peer on LAN"` for every `DiscoveryEvent::Seen` regardless of source. During the macOS ↔ Windows run this made it impossible to tell whether the tailnet sweep or mDNS discovered the peer — which is precisely what M5's acceptance criterion turns on.

**Files:**
- Modify: `crates/link-daemon/src/api.rs` — `PeerView` and `list_peers`
- Modify: `crates/link-daemon/src/main.rs:225-228` — the discovery log

**Interfaces:**
- Consumes: `link_types::DiscoverySource`, `MeshDiscovery::current_peers`.
- Produces: `PeerView.source: &'static str` — one of `"lan"`, `"manual"`, `"tailnet"`, `"unknown"`.

- [ ] **Step 1: Write the failing test**

Append to the test module in `crates/link-daemon/src/api.rs`:

```rust
#[test]
fn every_discovery_source_has_a_name() {
    use link_types::DiscoverySource;
    assert_eq!(source_name(DiscoverySource::Mdns), "lan");
    assert_eq!(source_name(DiscoverySource::Manual), "manual");
    // Without this, a tailnet peer is indistinguishable from a LAN peer and
    // the M5 acceptance criterion cannot be checked.
    assert_eq!(source_name(DiscoverySource::Tailnet), "tailnet");
}
```

- [ ] **Step 2: Run it to verify it fails**

Run: `cargo test -p link-daemon --offline --lib every_discovery_source_has_a_name`
Expected: FAIL — `source_name` undefined.

- [ ] **Step 3: Add the source to PeerView**

In `api.rs`:

```rust
fn source_name(source: link_types::DiscoverySource) -> &'static str {
    match source {
        link_types::DiscoverySource::Mdns => "lan",
        link_types::DiscoverySource::Manual => "manual",
        link_types::DiscoverySource::Tailnet => "tailnet",
    }
}
```

Add to `PeerView`:

```rust
    /// How this peer was found: "lan", "tailnet", "manual", or "unknown" for
    /// a trusted peer not currently visible on any path.
    source: &'static str,
```

In `list_peers` the `discovered` map is keyed by node id and holds the full
`PeerInfo`, so the source is already to hand. Add one field to the existing
`PeerView` literal, immediately after `online`:

```rust
                online: discovered.contains_key(&node_id),
                // A paired device we cannot currently see is "unknown", not
                // "lan" — absent is different from found-on-the-LAN.
                source: discovered
                    .get(&node_id)
                    .map(|peer| source_name(peer.source))
                    .unwrap_or("unknown"),
                rtt: None,
```

- [ ] **Step 4: Fix the misleading log**

In `crates/link-daemon/src/main.rs`, replace the `"peer on LAN"` line:

```rust
            ev = events.recv() => if let Ok(DiscoveryEvent::Seen(p)) = ev {
                let trusted = node.trust.is_trusted(&p.node_id);
                // Name the path. "peer on LAN" was logged for tailnet peers
                // too, which actively misled a cross-machine test.
                tracing::info!(
                    peer = %p.node_id,
                    trusted,
                    via = api::source_name(p.source),
                    "peer discovered"
                );
            },
```

Make `source_name` `pub(crate)` so `main.rs` can use it.

- [ ] **Step 5: Run the tests**

Run: `cargo test -p link-daemon --offline --lib`
Expected: PASS.

- [ ] **Step 6: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --bins
cargo test --workspace --offline --no-run
```

- [ ] **Step 7: Commit**

```bash
git add crates/link-daemon
git commit -m "Report which path discovered a peer

PeerView had no source field and every discovery event logged 'peer on LAN'
regardless of how the peer was found. During the macOS/Windows run that made
it impossible to tell whether the tailnet sweep or mDNS found the peer —
which is exactly what M5's acceptance criterion turns on."
```

---

### Task 7: Make `link tailnet` act on the running daemon

`TailnetAction::Enable` (`crates/link-cli/src/main.rs:296`) starts its own `LinkNode`, enables the bridge on that, prints success, and exits. It has no effect on the daemon, so the CLI reports a change that did not happen.

**Files:**
- Modify: `crates/link-cli/src/main.rs` — the `Tailnet` command handler

**Interfaces:**
- Consumes: `daemon_request` (Task 4); `POST /v1/ui/set_setting`, `GET /v1/ui/tailnet_status`.

- [ ] **Step 1: Route the commands through the daemon**

Replace the `Command::Tailnet` arm so it talks to the daemon rather than a throwaway node:

```rust
        Command::Tailnet { action } => match action {
            TailnetAction::Status => {
                let body = daemon_request("GET", "/v1/ui/tailnet_status", None)?;
                let v: serde_json::Value =
                    serde_json::from_str(&body).context("parsing tailnet status")?;
                let state = v["availability"]["state"].as_str().unwrap_or("?");
                let enabled = v["enabled"].as_bool().unwrap_or(false);
                match state {
                    "not-installed" => {
                        println!("Tailscale is not installed on this device.");
                        println!("Install it from https://tailscale.com/download to reach devices on other networks.");
                    }
                    "inactive" => {
                        let reason = v["availability"]["reason"].as_str().unwrap_or("unknown");
                        println!("Tailscale is installed but not ready ({reason}).");
                        println!("Run `tailscale up` and log in, then try again.");
                    }
                    _ => {
                        let peers = v["availability"]["peers"].as_u64().unwrap_or(0);
                        println!(
                            "Tailscale is running with {peers} online device(s). Bridge is {}.",
                            if enabled { "ON" } else { "OFF" }
                        );
                    }
                }
            }
            TailnetAction::Enable => {
                daemon_request(
                    "POST",
                    "/v1/ui/set_setting",
                    Some(r#"{"key":"tailnet_enabled","value":true}"#),
                )?;
                println!("Tailnet bridge enabled. Peers on your tailnet will appear in `link peers`.");
            }
            TailnetAction::Disable => {
                daemon_request(
                    "POST",
                    "/v1/ui/set_setting",
                    Some(r#"{"key":"tailnet_enabled","value":false}"#),
                )?;
                println!("Tailnet bridge disabled.");
            }
        },
```

The command no longer starts a `LinkNode`, so remove that setup from this arm. If no daemon is running, `daemon_request` already fails with a message naming the port and asking whether the daemon is up — which is the honest answer, unlike silently succeeding against a throwaway node.

- [ ] **Step 2: Verify by hand**

With no daemon running:
```bash
cargo run -p link-cli --offline -- tailnet enable
```
Expected: a clear connection error, **not** "Tailnet bridge enabled."

With a daemon running, `enable` then `status` must report `Bridge is ON`, and that must survive stopping and restarting the daemon (Task 5).

- [ ] **Step 3: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --bins
cargo test --workspace --offline --no-run
```

- [ ] **Step 4: Commit**

```bash
git add crates/link-cli
git commit -m "Make link tailnet act on the running daemon

The command started its own throwaway LinkNode, enabled the bridge on that,
printed success and exited — leaving the daemon untouched. It reported a
change that never happened.

With no daemon running it now fails naming the port, which is the honest
answer."
```

---

### Task 8: Documentation

**Files:**
- Modify: `docs/DECISIONS.md` (append ADR-12)
- Modify: `docs/ROADMAP.md` (add M7; correct the M0 note that pairing is one-sided)
- Modify: `docs/UI_CONTRACT.md` (the two new routes, `PeerView.source`)

- [ ] **Step 1: Append ADR-12**

```markdown
## ADR-12 — Pairing consent belongs to the daemon, not to a flag
**Status:** accepted for M7.

Until M7 the daemon answered every inbound pairing request with a constant:
the value of `--insecure-auto-accept-pairing`, which defaults to false. The
only working pairing path in the shipped product was therefore the one
labelled "INSECURE DEMO MODE… never on a real device". Two ordinary daemons
could not pair at all. This was found during the first macOS ↔ Windows
acceptance run; the two-node demo had masked it, because `demo.sh` always
starts Node B with that flag.

The cause was structural rather than an oversight: `pairing::respond` took a
synchronous `confirm` callback inside a 30-second handshake timeout, so
there was no way to await a human from inside it.

Consent callbacks are now async and the handshake budget is 120 seconds,
which is a person comparing fingerprints rather than a network round trip.
Inbound requests park in a queue the loopback API resolves, and the daemon
logs the fingerprint and the exact command to run — so a headless daemon is
pairable without a UI, which matters because the daemon is the deployment
target and the Tauri shell is optional.

Consequences:

- A stalled peer occupies one task for two minutes instead of thirty
  seconds. Acceptable: pairing is rare and each connection is independent.
- Every exit path in the queue resolves to a `bool`. A request that never
  woke would leak a task and leave the peer holding a connection against its
  own deadline.
- `--insecure-auto-accept-pairing` still short-circuits the queue, so the
  demo and the two-node suites are unaffected. It is now one way to answer
  the prompt rather than the only way.
- The fingerprint is what the user compares; the alias is decoration. The
  CLI listing prints the fingerprint first and says to compare it against
  the other device, because a device may call itself anything.
```

- [ ] **Step 2: Add M7 to the roadmap**

```markdown
## M7 — Pairing consent & acceptance gaps

Defects found during the first macOS ↔ Windows acceptance run.

- Async pairing consent; inbound requests wait for a human (ADR-12).
- `link pairing pending | accept | deny`, so a headless daemon is pairable.
- Settings persist, so enabling the tailnet bridge survives a restart.
- `PeerView.source` and an honest discovery log, so "found via tailnet" is
  distinguishable from "found on the LAN".
- `link tailnet enable` acts on the running daemon instead of a throwaway
  node it then discards.

**Accepted when:** two daemons on different physical networks, neither using
`--insecure-auto-accept-pairing`, pair after the user compares fingerprints
and accepts on the receiving device; a file transfers between them; the
receiving device shows the peer with source `tailnet`; and the bridge is
still enabled after both daemons restart.
```

- [ ] **Step 3: Update the UI contract**

Add to `docs/UI_CONTRACT.md`:

```markdown
### `GET /v1/ui/pending_pairings`

```json
[{ "node_id": "2270ced9…", "fingerprint": "2270-ced9-a83c",
   "alias": "Windows PC", "requested_at": 1785276549 }]
```

Show the **fingerprint** most prominently and tell the user to compare it
against the other device's screen. `alias` is whatever the requesting device
called itself and is not verified.

### `POST /v1/ui/respond_pairing`

`{"nodeId": "...", "accept": true}` → 200. Returns 404 when no request is
waiting for that device, which usually means the handshake timed out.

### `PeerView.source`

`list_peers` entries now carry `source`: `"lan"`, `"tailnet"`, `"manual"`,
or `"unknown"` for a paired device not currently visible on any path.
```

- [ ] **Step 4: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --bins
cargo test --workspace --offline --no-run
```

- [ ] **Step 5: Commit**

```bash
git add docs/
git commit -m "Document pairing consent and the M7 gaps

ADR-12 records why the daemon could not pair without the insecure flag: the
confirm callback was synchronous inside a 30s timeout, so there was no way
to await a human. Found on the first two-machine run, masked until then by a
demo script that always passes the flag."
```

---

## Manual acceptance (human, not agent)

The objective is a file crossing between two machines with no insecure flag.

1. Both machines: `git pull`, `cargo build -p link-daemon -p link-cli`.
2. Both: start the daemon **without** `--insecure-auto-accept-pairing`.
3. Both: `link tailnet enable`, then `link tailnet status` → `Bridge is ON`.
4. Machine A: `link peers` → machine B listed with source `tailnet`.
   *If it says `lan`, the machines are on the same network and this run does
   not test the tailnet path. Move one to a hotspot and repeat.*
5. Machine A: pair with B by node id.
6. Machine B: `link pairing pending` → compare the printed fingerprint
   against machine A's screen, then `link pairing accept <node-id>`.
7. Machine A: send a file. Confirm it lands in B's `received/` directory
   with the right contents. **This is the objective.**
8. Restart both daemons. `link tailnet status` must still say `Bridge is ON`
   without re-enabling, and the peers must still be paired.
