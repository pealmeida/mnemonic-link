# M1 — Trust & First Bytes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Two paired MneLINK devices mutually confirm a fingerprint, transfer a
file, and accept context pushed by a local agent over a localhost HTTP API.

**Architecture:** Three tracks land on the verified M0 transport. Pairing adds
ALPN `mnelink/pair/1` as the single pre-trust carve-out in the accept loop.
Transfer adds an iroh-blobs store plus a `mnelink/send/1` offer stream, keeping
the pull-based blob model (the receiver fetches; the sender only offers). Context
push adds a SQLite catalog and a minimal Axum server bound to loopback. All new
iroh usage stays inside `link-core` — `iroh_adapter.rs` for endpoint concerns,
`blobs.rs` for the blob store — preserving ADR-5.

**Tech Stack:** Rust 2021, iroh =1.0.3, iroh-mdns-address-lookup =0.4.0,
iroh-blobs =0.103.0, rusqlite 0.40 (bundled), axum 0.8, tokio, clap 4.

## Global Constraints

- **Offline builds only.** The execution environment has no network. Every
  dependency is already in `Cargo.lock` and the local cargo cache. Use
  `cargo build --offline`, `cargo test --offline`, `cargo clippy --offline`.
  **Do not add, remove, or change any dependency version** — a new crate cannot
  be fetched and will hard-fail the build.
- **ADR-5:** no `iroh::` imports outside `crates/link-core/src/iroh_adapter.rs`
  and `crates/link-core/src/blobs.rs`. Everything else uses the `Discovery` /
  `MeshTransport` traits and `link-types`.
- **ADR-7:** the catalog is SQLite from its first commit. No JSON or in-memory
  stopgap.
- **ADR-8:** every capability lands in `link-cli` before any UI.
- **Security:** the Axum server binds `127.0.0.1` **only** — never `0.0.0.0`.
  The accept loop's trust gate keeps its current semantics for every ALPN
  except `mnelink/pair/1`.
- Fingerprints are always the `xxxx-xxxx-xxxx` form from
  `link_core::identity::fingerprint_of`. Do not invent a second format.
- **No socket binding.** The execution sandbox denies binding any socket, even
  on loopback (`Failed to bind sockets: Operation not permitted`). Every test
  that starts a `LinkNode` therefore **cannot run here** — including the
  existing `m0_acceptance` suite. This is an environment limit, not a bug in
  the code, and it is not something to work around by weakening the tests.
- **Split gate.** Before each commit, all three must hold:
  1. `cargo clippy --workspace --all-targets --offline -- -D warnings` — clean.
  2. `cargo test --workspace --offline --lib` — green. These are the unit tests;
     none of them binds a socket.
  3. `cargo test --workspace --offline --no-run` — compiles. This proves the
     socket-dependent integration tests build, without running them.

  **Still write the integration tests** specified in each task. The reviewer
  runs them in an environment that permits sockets; a task is not complete
  without them just because they cannot execute here. Report clearly which
  tests you could not run.

---

## File Structure

| File | Responsibility |
|---|---|
| `crates/link-core/src/pairing.rs` | **Create.** Pairing wire messages + initiator/responder state machines. No I/O prompts — confirmation is injected as a callback so it is testable headlessly. |
| `crates/link-core/src/blobs.rs` | **Create.** iroh-blobs store lifecycle, add-file, fetch-by-hash. Second permitted `iroh::` site. |
| `crates/link-core/src/catalog.rs` | **Create.** SQLite-backed local catalog: schema, upsert, query. |
| `crates/link-core/src/transfer.rs` | **Create.** `mnelink/send/1` offer protocol on top of `blobs.rs`. |
| `crates/link-core/src/iroh_adapter.rs` | **Modify.** ALPN-aware accept loop; pairing carve-out; expose inbound pairing streams. |
| `crates/link-core/src/transport.rs` | **Modify.** Add `open_pairing` + `inbound_pairing` to the trait. |
| `crates/link-core/src/lib.rs` | **Modify.** Register new modules; extend `Config` with blob/catalog paths; extend `LinkNode`. |
| `crates/link-cli/src/main.rs` | **Modify.** `pair --listen`, rework `pair`, add `send`, `push`, `catalog`. |
| `crates/link-daemon/src/api.rs` | **Create.** Axum router + `POST /v1/context/push`. |
| `crates/link-daemon/src/main.rs` | **Modify.** Start the API server alongside the node. |
| `crates/link-core/tests/m1_pairing.rs` | **Create.** Two-node mutual pairing tests. |
| `crates/link-core/tests/m1_transfer.rs` | **Create.** Two-node file transfer test. |

---

### Task 1: Pairing wire protocol and state machines

**Files:**
- Create: `crates/link-core/src/pairing.rs`
- Modify: `crates/link-core/src/lib.rs` (add `pub mod pairing;` and the `PAIR` ALPN)

**Interfaces:**
- Consumes: `link_core::identity::fingerprint_of_str`, `link_core::trust::TrustStore`.
- Produces:
  - `link_core::alpn::PAIR: &[u8] = b"mnelink/pair/1"`
  - `pub enum PairMessage { Hello { node_id: String, alias: String }, Accept { node_id: String, alias: String }, Reject }`
  - `pub fn encode(msg: &PairMessage) -> Vec<u8>` — JSON + trailing `\n`
  - `pub fn decode(bytes: &[u8]) -> Result<PairMessage>`

The confirmation decision is a plain `bool` passed in by the caller, so both
state machines are testable without a terminal.

- [ ] **Step 1: Write the failing test**

Create `crates/link-core/src/pairing.rs` with only the test module:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_roundtrips_through_the_wire_format() {
        let msg = PairMessage::Hello {
            node_id: "abc123".into(),
            alias: "MacBook Air".into(),
        };
        let bytes = encode(&msg);
        assert_eq!(*bytes.last().unwrap(), b'\n', "messages are newline framed");
        assert_eq!(decode(&bytes).unwrap(), msg);
    }

    #[test]
    fn reject_roundtrips() {
        let bytes = encode(&PairMessage::Reject);
        assert_eq!(decode(&bytes).unwrap(), PairMessage::Reject);
    }

    #[test]
    fn decode_rejects_garbage() {
        assert!(decode(b"not json\n").is_err());
    }
}
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `cargo test --offline -p link-core pairing`
Expected: FAIL — `cannot find type PairMessage in this scope`.

- [ ] **Step 3: Write the implementation**

Put this above the test module in `crates/link-core/src/pairing.rs`:

```rust
//! Mutual pairing handshake (ALPN `mnelink/pair/1`).
//!
//! This is the ONE protocol that runs before trust exists, so it is the one
//! place the zero-trust accept gate is deliberately opened. Everything here is
//! therefore written to be boring and auditable: fixed-size JSON messages, no
//! dynamic dispatch, and no path that writes the trust store without an
//! explicit local confirmation.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PairMessage {
    /// Initiator → responder. Announces who is asking to pair.
    Hello { node_id: String, alias: String },
    /// Responder → initiator. The human on the responder said yes.
    Accept { node_id: String, alias: String },
    /// Responder → initiator. The human said no, or the request timed out.
    Reject,
}

/// Newline-framed JSON. One message per line keeps the reader trivial and
/// makes a truncated write impossible to misparse as a complete message.
pub fn encode(msg: &PairMessage) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(msg).expect("PairMessage is always serializable");
    bytes.push(b'\n');
    bytes
}

pub fn decode(bytes: &[u8]) -> Result<PairMessage> {
    let text = std::str::from_utf8(bytes).context("pairing message was not utf-8")?;
    serde_json::from_str(text.trim_end()).context("malformed pairing message")
}
```

Add to `crates/link-core/src/lib.rs`, in the `alpn` module:

```rust
    /// Mutual pairing handshake. The only ALPN accepted from an untrusted
    /// peer — see `pairing.rs`.
    pub const PAIR: &[u8] = b"mnelink/pair/1";
```

and alongside the other `pub mod` lines:

```rust
pub mod pairing;
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `cargo test --offline -p link-core pairing`
Expected: PASS — 3 tests.

- [ ] **Step 5: Commit**

```bash
git add crates/link-core/src/pairing.rs crates/link-core/src/lib.rs
git commit -m "Add pairing wire protocol for ALPN mnelink/pair/1"
```

---

### Task 2: Open the accept loop for pairing only

**Files:**
- Modify: `crates/link-core/src/transport.rs`
- Modify: `crates/link-core/src/iroh_adapter.rs`

**Interfaces:**
- Consumes: `link_core::alpn::PAIR` (Task 1).
- Produces, on the `MeshTransport` trait:
  - `async fn open_pairing(&self, node_id: &str) -> Result<Box<dyn MeshStream>>` —
    dials **bypassing** the outbound trust gate. Pairing only.
  - `fn inbound_pairing(&self) -> tokio::sync::mpsc::Receiver<InboundPairing>` —
    takes the receiver; returns `None` if already taken.
  - `pub struct InboundPairing { pub node_id: String, pub stream: Box<dyn MeshStream> }`

Today `spawn_accept_loop` drops every untrusted connection. It must now branch on
`conn.alpn()`: `PAIR` is forwarded to the pairing channel regardless of trust;
every other ALPN keeps the existing drop-if-untrusted behaviour unchanged.

- [ ] **Step 1: Write the failing test**

Create `crates/link-core/tests/m1_pairing.rs`:

```rust
use std::time::Duration;

use anyhow::Result;
use link_core::transport::MeshTransport;
use link_core::{alpn, pairing::{decode, encode, PairMessage}, Config, LinkNode};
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

    // A trusts B so A's *outbound* gate allows the dial; B does not trust A,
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
```

Create `crates/link-core/tests/common/mod.rs` by extracting the helpers that
already exist in `crates/link-core/tests/m0_acceptance.rs` — move
`wait_for_peer`, the temp-dir helper, and the `Cleanup` guard there verbatim,
exposing `pub fn temp_root() -> (PathBuf, Cleanup)` and
`pub async fn wait_for_peer(node: &LinkNode, peer_id: &str) -> Result<()>`.
Update `m0_acceptance.rs` to `mod common;` and use them, so the logic exists
once.

- [ ] **Step 2: Run the test to verify it fails**

Run: `cargo test --offline -p link-core --test m1_pairing --no-run`
Expected: FAIL to compile — `no method named open_pairing`. (Use `--no-run`:
this suite binds sockets and cannot execute in the sandbox. Compilation failure
is the red signal here.)

- [ ] **Step 3: Write the implementation**

In `crates/link-core/src/transport.rs`, add to the `MeshTransport` trait:

```rust
/// An inbound pairing request that arrived before any trust existed.
pub struct InboundPairing {
    pub node_id: String,
    pub stream: Box<dyn MeshStream>,
}
```

```rust
    /// Dial a peer on the pairing ALPN, deliberately bypassing the outbound
    /// trust gate. This is the only method that may do so; it exists solely
    /// so two strangers can exchange fingerprints.
    async fn open_pairing(&self, node_id: &str) -> Result<Box<dyn MeshStream>>;

    /// Take the inbound pairing receiver. Returns `None` if already taken.
    fn inbound_pairing(&self) -> Option<tokio::sync::mpsc::Receiver<InboundPairing>>;
```

In `iroh_adapter.rs`: add `alpns(vec![crate::alpn::SYNC.to_vec(), crate::alpn::PAIR.to_vec()])`
to the endpoint builder; hold `pairing_tx: mpsc::Sender<InboundPairing>` and
`pairing_rx: Mutex<Option<mpsc::Receiver<InboundPairing>>>` on `IrohMesh`
(channel capacity 8 — a bounded queue is itself the rate limit); pass the sender
into `spawn_accept_loop`. Replace the trust check with:

```rust
                let remote = match conn.remote_id() {
                    Ok(id) => id.to_string(),
                    Err(_) => {
                        conn.close(0u32.into(), b"unidentified");
                        return;
                    }
                };

                // Verified against iroh 1.0.3: `Connection::alpn()` returns
                // `&[u8]`, not an Option. Compare it directly.
                let is_pairing = conn.alpn() == crate::alpn::PAIR;

                if !is_pairing && !trust.is_trusted(&remote) {
                    tracing::warn!(peer = %remote, "dropping connection from untrusted peer");
                    conn.close(0u32.into(), b"untrusted");
                    return;
                }

                if is_pairing {
                    // The ONE pre-trust path. Accepting here grants nothing:
                    // the responder still has to confirm a fingerprint before
                    // anything is written to the trust store.
                    let (send, recv) = match conn.accept_bi().await {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::debug!(%err, "pairing stream never opened");
                            return;
                        }
                    };
                    let inbound = InboundPairing {
                        node_id: remote.clone(),
                        stream: Box::new(IrohStream { send, recv }),
                    };
                    // try_send, not send: if the queue is full we drop the
                    // request rather than let an unpaired peer make us block.
                    if pairing_tx.try_send(inbound).is_err() {
                        tracing::warn!(peer = %remote, "pairing queue full; dropping request");
                    }
                    return;
                }

                tracing::info!(peer = %remote, "accepted connection from trusted peer");
```

Implement `open_pairing` as a copy of `open` with the trust check removed and
`crate::alpn::PAIR` as the ALPN, documented as pairing-only.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test --offline -p link-core --no-run` (compiles) and
`cargo test --offline -p link-core --lib` (green).
Expected: both succeed. The `m1_pairing` and `m0_acceptance` suites compile but
are **not** runnable in the sandbox — the reviewer executes them.

- [ ] **Step 5: Commit**

```bash
git add crates/link-core/src/transport.rs crates/link-core/src/iroh_adapter.rs \
        crates/link-core/tests/
git commit -m "Route the pairing ALPN past the trust gate, and only that ALPN"
```

---

### Task 3: Mutual confirmation and the `link pair` CLI

**Files:**
- Modify: `crates/link-core/src/pairing.rs`
- Modify: `crates/link-cli/src/main.rs`
- Modify: `crates/link-core/tests/m1_pairing.rs`

**Interfaces:**
- Consumes: `PairMessage`, `encode`, `decode` (Task 1); `open_pairing`,
  `inbound_pairing`, `InboundPairing` (Task 2); `TrustStore::add`.
- Produces:
  - `pub async fn initiate(node: &LinkNode, target: &str, alias: &str, confirm: impl FnOnce(&str) -> bool) -> Result<Option<TrustedPeer>>`
  - `pub async fn respond(node: &LinkNode, inbound: InboundPairing, alias: &str, confirm: impl FnOnce(&str, &str) -> bool) -> Result<Option<TrustedPeer>>`

`confirm` receives the fingerprint (and, for the responder, the peer's alias) and
returns the human's answer. `Ok(None)` means a clean refusal by either side.
**Neither function may write the trust store unless its own `confirm` returned
`true` and the peer also accepted.**

- [ ] **Step 1: Write the failing test**

Append to `crates/link-core/tests/m1_pairing.rs`:

```rust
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
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test --offline -p link-core --test m1_pairing`
Expected: FAIL — `cannot find function initiate`.

- [ ] **Step 3: Write the implementation**

Add to `crates/link-core/src/pairing.rs`:

```rust
use crate::identity::fingerprint_of_str;
use crate::transport::{InboundPairing, MeshTransport};
use crate::LinkNode;
use link_types::TrustedPeer;

/// Initiator half. Confirms locally first, then dials — so a typo'd NodeId
/// never even opens a connection.
pub async fn initiate(
    node: &LinkNode,
    target: &str,
    alias: &str,
    confirm: impl FnOnce(&str) -> bool,
) -> Result<Option<TrustedPeer>> {
    let fingerprint = fingerprint_of_str(target)?;
    if !confirm(&fingerprint) {
        return Ok(None);
    }

    let mut stream = node.mesh.open_pairing(target).await?;
    stream
        .send(&encode(&PairMessage::Hello {
            node_id: node.identity.node_id_string(),
            alias: alias.to_string(),
        }))
        .await?;

    let Some(bytes) = stream.recv().await? else {
        anyhow::bail!("peer closed the pairing stream without answering");
    };
    match decode(&bytes)? {
        PairMessage::Accept { node_id, alias } => {
            if node_id != target {
                anyhow::bail!("peer answered with a different NodeId than we dialed");
            }
            Ok(Some(node.trust.add(node_id, alias)?))
        }
        PairMessage::Reject => Ok(None),
        PairMessage::Hello { .. } => anyhow::bail!("peer replied Hello to a Hello"),
    }
}

/// Responder half. `confirm` is handed the initiator's fingerprint and the
/// alias it announced.
pub async fn respond(
    node: &LinkNode,
    inbound: InboundPairing,
    alias: &str,
    confirm: impl FnOnce(&str, &str) -> bool,
) -> Result<Option<TrustedPeer>> {
    let InboundPairing {
        node_id,
        mut stream,
    } = inbound;

    let Some(bytes) = stream.recv().await? else {
        anyhow::bail!("pairing stream closed before Hello");
    };
    let PairMessage::Hello {
        node_id: claimed,
        alias: peer_alias,
    } = decode(&bytes)?
    else {
        anyhow::bail!("expected Hello as the first pairing message");
    };

    // The authenticated identity is the QUIC remote id, never the claim in
    // the payload. A mismatch means the peer is lying about who it is.
    if claimed != node_id {
        anyhow::bail!("pairing Hello claimed a NodeId that is not the connection's");
    }

    let fingerprint = fingerprint_of_str(&node_id)?;
    if !confirm(&fingerprint, &peer_alias) {
        stream.send(&encode(&PairMessage::Reject)).await?;
        return Ok(None);
    }

    let peer = node.trust.add(node_id, peer_alias)?;
    stream
        .send(&encode(&PairMessage::Accept {
            node_id: node.identity.node_id_string(),
            alias: alias.to_string(),
        }))
        .await?;
    Ok(Some(peer))
}
```

In `crates/link-cli/src/main.rs`, change the `Pair` variant to:

```rust
    /// Pair with another device. Both sides must confirm the fingerprint.
    Pair {
        /// NodeId to pair with. Omit with --listen to wait for a request.
        node_id: Option<String>,
        /// Wait for an inbound pairing request instead of initiating one.
        #[arg(long)]
        listen: bool,
        /// Human alias to announce for THIS device.
        #[arg(long, default_value = "unnamed-device")]
        alias: String,
    },
```

and the handler:

```rust
        Command::Pair {
            node_id,
            listen,
            alias,
        } => {
            let node = LinkNode::start(config).await?;
            if listen {
                let mut inbound = node
                    .mesh
                    .inbound_pairing()
                    .context("pairing receiver already taken")?;
                println!("this device: {}", node.identity.fingerprint());
                println!("waiting for a pairing request — ctrl-c to stop\n");
                let req = tokio::select! {
                    _ = tokio::signal::ctrl_c() => { node.shutdown().await?; return Ok(()); }
                    req = inbound.recv() => req.context("pairing channel closed")?,
                };
                match link_core::pairing::respond(&node, req, &alias, |fp, peer_alias| {
                    prompt_yes_no(&format!(
                        "pair with \"{peer_alias}\"?\n  its fingerprint: {fp}\n  \
                         confirm this matches the other device's screen"
                    ))
                })
                .await?
                {
                    Some(peer) => println!("paired: {} as \"{}\"", peer.node_id, peer.alias),
                    None => println!("pairing refused"),
                }
            } else {
                let target = node_id.context("provide a NodeId, or use --listen")?;
                match link_core::pairing::initiate(&node, &target, &alias, |fp| {
                    prompt_yes_no(&format!(
                        "pair with {fp}?\n  confirm this matches the other device's screen"
                    ))
                })
                .await?
                {
                    Some(peer) => println!("paired: {} as \"{}\"", peer.node_id, peer.alias),
                    None => println!("pairing refused"),
                }
            }
            node.shutdown().await?;
        }
```

Add the helper:

```rust
fn prompt_yes_no(question: &str) -> bool {
    use std::io::{BufRead, Write};
    print!("{question} [y/N] ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}
```

Add `use anyhow::Context;` to the CLI imports if it is not already present.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test --offline -p link-core --test m1_pairing --no-run`
Expected: compiles clean. The 4 tests are executed by the reviewer.

- [ ] **Step 5: Commit**

```bash
git add crates/link-core/src/pairing.rs crates/link-cli/src/main.rs \
        crates/link-core/tests/m1_pairing.rs
git commit -m "Add mutual pairing confirmation and link pair --listen"
```

---

### Task 4: SQLite catalog

**Files:**
- Create: `crates/link-core/src/catalog.rs`
- Modify: `crates/link-core/src/lib.rs` (`pub mod catalog;`, `Config::catalog_path`)

**Interfaces:**
- Consumes: `link_types::{MdceEntry, Visibility}`.
- Produces:
  - `pub struct Catalog` with
    `pub fn open(path: &Path) -> Result<Self>`,
    `pub fn upsert(&self, entry: &MdceEntry) -> Result<()>`,
    `pub fn get(&self, scope: &str, key: &str) -> Result<Option<MdceEntry>>`,
    `pub fn query(&self, scope_pattern: &str) -> Result<Vec<MdceEntry>>`.
- `Config::catalog_path()` returns `<data_dir>/catalog.db`.

`upsert` applies `MdceEntry::wins_over`: an incoming entry that loses to the
stored one is a no-op. That keeps the single auditable resolution point ADR-6
requires, and means M2's sync layer reuses this method unchanged.

`query` takes the same trailing-wildcard patterns as `CollectionPolicy::matches`
(`vault/health/*`), implemented in SQL as a `LIKE` on the prefix.

- [ ] **Step 1: Write the failing test**

Append to `crates/link-core/src/catalog.rs`:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use link_types::Visibility;

    fn entry(scope: &str, key: &str, clock: u64) -> MdceEntry {
        MdceEntry {
            id: uuid::Uuid::new_v4().to_string(),
            scope: scope.into(),
            key: key.into(),
            content_hash: "b3_00".into(),
            content_size: 4,
            origin_device_id: "origin".into(),
            vector_clock: clock,
            modified_at: 1_753_600_000,
            ttl_seconds: None,
            tags: vec![],
            visibility: Visibility::Safe,
            provider: None,
            derived_from: None,
            deleted: false,
        }
    }

    fn catalog() -> Catalog {
        Catalog::open(std::path::Path::new(":memory:")).unwrap()
    }

    #[test]
    fn upsert_then_get_roundtrips() {
        let c = catalog();
        let e = entry("mace/agent/x", "handoff.md", 1);
        c.upsert(&e).unwrap();
        assert_eq!(c.get("mace/agent/x", "handoff.md").unwrap().unwrap(), e);
    }

    #[test]
    fn a_losing_entry_does_not_overwrite_the_winner() {
        let c = catalog();
        c.upsert(&entry("mace/a", "k", 5)).unwrap();
        c.upsert(&entry("mace/a", "k", 2)).unwrap();
        assert_eq!(c.get("mace/a", "k").unwrap().unwrap().vector_clock, 5);
    }

    #[test]
    fn a_winning_entry_replaces_the_stored_one() {
        let c = catalog();
        c.upsert(&entry("mace/a", "k", 2)).unwrap();
        c.upsert(&entry("mace/a", "k", 9)).unwrap();
        assert_eq!(c.get("mace/a", "k").unwrap().unwrap().vector_clock, 9);
    }

    #[test]
    fn query_matches_trailing_wildcard_scopes() {
        let c = catalog();
        c.upsert(&entry("vault/health/exams", "a", 1)).unwrap();
        c.upsert(&entry("vault/health", "b", 1)).unwrap();
        c.upsert(&entry("vault/finance/q3", "c", 1)).unwrap();
        let mut found: Vec<String> = c
            .query("vault/health/*")
            .unwrap()
            .into_iter()
            .map(|e| e.key)
            .collect();
        found.sort();
        assert_eq!(found, vec!["a".to_string(), "b".to_string()]);
    }

    #[test]
    fn survives_reopen() {
        let dir = std::env::temp_dir().join(format!("mnelink-cat-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("catalog.db");
        Catalog::open(&path).unwrap().upsert(&entry("user/x", "k", 1)).unwrap();
        assert!(Catalog::open(&path).unwrap().get("user/x", "k").unwrap().is_some());
        std::fs::remove_dir_all(&dir).ok();
    }
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test --offline -p link-core catalog`
Expected: FAIL — `cannot find type Catalog`.

- [ ] **Step 3: Write the implementation**

Above the tests in `crates/link-core/src/catalog.rs`:

```rust
//! The local MDCE catalog, SQLite-backed from its first commit (ADR-7).
//!
//! M1 uses this as a purely local index. M2 attaches the sync protocol to the
//! *same* table — which is exactly why this is not a JSON stopgap: tombstones
//! and TTLs would make late persistence a migration project.

use std::path::Path;
use std::sync::Mutex;

use anyhow::{Context, Result};
use link_types::MdceEntry;
use rusqlite::{params, Connection, OptionalExtension};

pub struct Catalog {
    conn: Mutex<Connection>,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS entries (
    scope            TEXT NOT NULL,
    key              TEXT NOT NULL,
    id               TEXT NOT NULL,
    content_hash     TEXT NOT NULL,
    content_size     INTEGER NOT NULL,
    origin_device_id TEXT NOT NULL,
    vector_clock     INTEGER NOT NULL,
    modified_at      INTEGER NOT NULL,
    ttl_seconds      INTEGER,
    tags             TEXT NOT NULL,
    visibility       TEXT NOT NULL,
    provider         TEXT,
    derived_from     TEXT,
    deleted          INTEGER NOT NULL,
    PRIMARY KEY (scope, key)
);
CREATE INDEX IF NOT EXISTS entries_scope ON entries (scope);
CREATE INDEX IF NOT EXISTS entries_hash  ON entries (content_hash);
";

impl Catalog {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = if path == Path::new(":memory:") {
            Connection::open_in_memory()?
        } else {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            Connection::open(path).with_context(|| format!("opening {}", path.display()))?
        };
        conn.execute_batch(SCHEMA).context("creating catalog schema")?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Insert, or replace only if `entry` wins LWW resolution against what is
    /// stored. The single resolution point required by ADR-6.
    pub fn upsert(&self, entry: &MdceEntry) -> Result<()> {
        if let Some(existing) = self.get(&entry.scope, &entry.key)? {
            if !entry.wins_over(&existing) {
                return Ok(());
            }
        }
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO entries
             (scope, key, id, content_hash, content_size, origin_device_id,
              vector_clock, modified_at, ttl_seconds, tags, visibility,
              provider, derived_from, deleted)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
            params![
                entry.scope,
                entry.key,
                entry.id,
                entry.content_hash,
                entry.content_size,
                entry.origin_device_id,
                entry.vector_clock,
                entry.modified_at,
                entry.ttl_seconds,
                serde_json::to_string(&entry.tags)?,
                serde_json::to_string(&entry.visibility)?,
                entry.provider,
                entry.derived_from,
                entry.deleted as i64,
            ],
        )?;
        Ok(())
    }

    pub fn get(&self, scope: &str, key: &str) -> Result<Option<MdceEntry>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT * FROM entries WHERE scope = ?1 AND key = ?2")?;
        let found = stmt
            .query_row(params![scope, key], |row| Ok(row_to_entry(row)))
            .optional()?;
        found.transpose()
    }

    /// Trailing-wildcard scope query, matching `CollectionPolicy::matches`:
    /// `vault/health/*` returns `vault/health` and everything beneath it.
    pub fn query(&self, scope_pattern: &str) -> Result<Vec<MdceEntry>> {
        let conn = self.conn.lock().unwrap();
        let (sql, bind) = match scope_pattern.strip_suffix("/*") {
            Some(prefix) => (
                "SELECT * FROM entries WHERE scope = ?1 OR scope LIKE ?1 || '/%'",
                prefix.to_string(),
            ),
            None => ("SELECT * FROM entries WHERE scope = ?1", scope_pattern.to_string()),
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(params![bind], |row| Ok(row_to_entry(row)))?;
        let mut out = Vec::new();
        for row in rows {
            // `query_map` yields rusqlite::Result<Result<MdceEntry>>: the outer
            // error is sqlite, the inner one is JSON decoding. Propagate both.
            out.push(row??);
        }
        Ok(out)
    }
}

/// Decode one row. Column order must mirror `SCHEMA` exactly.
fn row_to_entry(row: &rusqlite::Row) -> Result<MdceEntry> {
    let tags: String = row.get("tags")?;
    let visibility: String = row.get("visibility")?;
    Ok(MdceEntry {
        scope: row.get("scope")?,
        key: row.get("key")?,
        id: row.get("id")?,
        content_hash: row.get("content_hash")?,
        content_size: row.get("content_size")?,
        origin_device_id: row.get("origin_device_id")?,
        vector_clock: row.get("vector_clock")?,
        modified_at: row.get("modified_at")?,
        ttl_seconds: row.get("ttl_seconds")?,
        tags: serde_json::from_str(&tags).context("decoding tags")?,
        visibility: serde_json::from_str(&visibility).context("decoding visibility")?,
        provider: row.get("provider")?,
        derived_from: row.get("derived_from")?,
        deleted: row.get::<_, i64>("deleted")? != 0,
    })
}
```

`get` uses `stmt.query_row(...).optional()?` which yields
`Option<Result<MdceEntry>>`; `found.transpose()` converts that to the
`Result<Option<MdceEntry>>` the signature returns.

Add to `crates/link-core/src/lib.rs`:

```rust
pub mod catalog;
```

```rust
    pub fn catalog_path(&self) -> PathBuf {
        self.data_dir.join("catalog.db")
    }
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test --offline -p link-core catalog`
Expected: PASS — 5 tests.

- [ ] **Step 5: Commit**

```bash
git add crates/link-core/src/catalog.rs crates/link-core/src/lib.rs
git commit -m "Add SQLite-backed local MDCE catalog with LWW upsert"
```

---

### Task 5: Blob store and file transfer

**Files:**
- Create: `crates/link-core/src/blobs.rs`
- Create: `crates/link-core/src/transfer.rs`
- Create: `crates/link-core/tests/m1_transfer.rs`
- Modify: `crates/link-core/src/lib.rs`, `crates/link-core/src/iroh_adapter.rs`, `crates/link-cli/src/main.rs`

**Interfaces:**
- Consumes: `blobs.rs` internals; `MeshTransport::open`; `alpn::SEND`.
- Produces:
  - `link_core::alpn::SEND: &[u8] = b"mnelink/send/1"`
  - `blobs::BlobStore` — `open(&Path)`, `add_path(&Path) -> Result<(String /*b3_ hash*/, u64 /*size*/)>`, `export(&str, &Path) -> Result<()>`, `has(&str) -> Result<bool>`
  - `transfer::Offer { pub name: String, pub hash: String, pub size: u64 }`
  - `transfer::send_file(node, target_alias_or_id, path) -> Result<String /*hash*/>`
  - `transfer::accept_offers(node, dest_dir) -> Result<()>` — long-running

Transfer is **pull-based**, matching iroh-blobs: the sender adds the file to its
store and sends an `Offer` on `mnelink/send/1`; the receiver fetches the blob by
hash. Both ends of `mnelink/send/1` require trust — it is not a pairing carve-out.

Because blob-store construction and the iroh-blobs protocol handler both touch
`iroh::`, keep them entirely inside `blobs.rs`; `transfer.rs` must import only
`blobs::BlobStore` and the transport traits.

- [ ] **Step 1: Write the failing test**

Create `crates/link-core/tests/m1_transfer.rs`:

```rust
use anyhow::Result;
use link_core::{Config, LinkNode};

mod common;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_paired_peer_receives_an_offered_file() -> Result<()> {
    let (root, _cleanup) = common::temp_root();
    let a = LinkNode::start(Config::at(root.join("a"))).await?;
    let b = LinkNode::start(Config::at(root.join("b"))).await?;
    common::wait_for_peer(&a, &b.identity.node_id_string()).await?;

    // Mutual trust, as pairing would have established.
    a.trust.add(b.identity.node_id_string(), "b".into())?;
    b.trust.add(a.identity.node_id_string(), "a".into())?;

    let payload = root.join("hello.txt");
    std::fs::write(&payload, b"mnelink transfer works")?;
    let dest = root.join("b-inbox");
    std::fs::create_dir_all(&dest)?;

    let b_id = b.identity.node_id_string();
    let receiver = tokio::spawn(async move {
        link_core::transfer::accept_one(&b, &dest).await.map(|_| dest)
    });

    link_core::transfer::send_file(&a, &b_id, &payload).await?;
    let dest = receiver.await??;

    let got = std::fs::read(dest.join("hello.txt"))?;
    assert_eq!(got, b"mnelink transfer works");
    Ok(())
}
```

Add `pub async fn accept_one(node: &LinkNode, dest_dir: &Path) -> Result<PathBuf>`
to `transfer.rs` — a single-shot form of `accept_offers`, used so the test
terminates. `accept_offers` is the loop that calls it repeatedly.

- [ ] **Step 2: Run the test to verify it fails**

Run: `cargo test --offline -p link-core --test m1_transfer --no-run`
Expected: FAIL to compile — `could not find transfer in link_core`.

- [ ] **Step 3: Write the implementation**

Build `blobs.rs` on `iroh_blobs::store::fs::FsStore` rooted at
`<data_dir>/blobs`, exposing only `String` hashes (`b3_` prefixed) across the
module boundary so ADR-5 holds. Register `iroh_blobs::BlobsProtocol` on the
endpoint in `iroh_adapter.rs` alongside the existing ALPNs, so a trusted peer can
fetch. Add `alpn::SEND` and route it in the accept loop to an offers channel
(same shape as `inbound_pairing`, but gated on trust).

`send_file` adds the path to the local store, then opens `alpn::SEND` to the
target and writes a newline-framed JSON `Offer`. `accept_one` reads one `Offer`,
fetches the blob by hash from the offering peer, and exports it to
`dest_dir/<name>`, rejecting any `name` containing a path separator or `..`
before touching the filesystem.

Add the CLI command:

```rust
    /// Send a file to a paired device.
    Send {
        path: PathBuf,
        /// Alias or NodeId of the destination device.
        target: String,
    },
    /// Receive files into a directory until interrupted.
    Receive {
        #[arg(long, default_value = "./received")]
        dest: PathBuf,
    },
```

Resolve `target` through `TrustStore::list()` by alias first, then treat it as a
literal NodeId.

- [ ] **Step 4: Run the test to verify it passes**

Run: `cargo test --offline -p link-core --test m1_transfer --no-run`
Expected: compiles clean. Executed by the reviewer.

- [ ] **Step 5: Commit**

```bash
git add crates/link-core/src/blobs.rs crates/link-core/src/transfer.rs \
        crates/link-core/src/lib.rs crates/link-core/src/iroh_adapter.rs \
        crates/link-cli/src/main.rs crates/link-core/tests/m1_transfer.rs
git commit -m "Add iroh-blobs store and mnelink/send/1 file transfer"
```

---

### Task 6: Localhost context API

**Files:**
- Create: `crates/link-daemon/src/api.rs`
- Modify: `crates/link-daemon/src/main.rs`

**Interfaces:**
- Consumes: `link_core::catalog::Catalog`, `link_core::blobs::BlobStore`,
  `link_core::LinkNode`.
- Produces: `pub async fn serve(state: ApiState) -> Result<()>` bound to
  `127.0.0.1:9482`, and `pub struct ApiState { pub node: Arc<LinkNode> }`.

`POST /v1/context/push` accepts `{ "scope": "...", "key": "...", "text": "..." }`,
writes the text into the blob store, and upserts an `MdceEntry` with
`origin_device_id` = this node, `vector_clock` = previous + 1, `modified_at` =
now, `visibility` = `Safe`. No sync — that is M2.

Reject any `scope` outside the `mace/` and `user/` namespaces with 403: `vault/`
belongs to a registered provider, and provider registration is M3. Guarding it
now stops a local script from forging `vault/*` entries before the real check
exists.

- [ ] **Step 1: Write the failing test**

Append to `crates/link-daemon/src/api.rs`:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_agent_and_user_scopes_are_writable_without_a_provider_token() {
        assert!(scope_is_pushable("mace/agent/hermes-01"));
        assert!(scope_is_pushable("user/manual-drop"));
        assert!(!scope_is_pushable("vault/finance/q3"));
        assert!(!scope_is_pushable("vaultish/nope"));
        assert!(!scope_is_pushable("../escape"));
    }
}
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `cargo test --offline -p link-daemon`
Expected: FAIL — `cannot find function scope_is_pushable`.

- [ ] **Step 3: Write the implementation**

```rust
/// Namespaces a plain local agent may write without a provider token.
/// `vault/` is deliberately excluded: it belongs to a registered provider,
/// and provider registration does not exist until M3.
fn scope_is_pushable(scope: &str) -> bool {
    (scope.starts_with(link_types::scopes::MACE) || scope.starts_with(link_types::scopes::USER))
        && !scope.contains("..")
}
```

Then the router:

```rust
pub fn router(state: ApiState) -> axum::Router {
    use axum::routing::post;
    axum::Router::new()
        .route("/v1/context/push", post(push_context))
        .with_state(state)
}

pub async fn serve(state: ApiState) -> anyhow::Result<()> {
    // Loopback ONLY. Never 0.0.0.0 — the agent API is a local trust boundary.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 9482)).await?;
    tracing::info!("agent API listening on http://127.0.0.1:9482");
    axum::serve(listener, router(state)).await?;
    Ok(())
}
```

`push_context` returns 403 when `scope_is_pushable` is false, 200 with the
created entry otherwise. Start `serve` from `link-daemon/src/main.rs` with
`tokio::spawn`, and add `link push <scope> <key> <text>` to the CLI so the
capability is exercisable per ADR-8.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test --offline -p link-daemon`
Expected: PASS.

- [ ] **Step 5: Verify end to end by hand — REVIEWER ONLY**

Binding `127.0.0.1:9482` is not permitted in the sandbox. Skip this step and
note it in your report; the reviewer runs it.

```bash
cargo run --offline -p link-daemon &
curl -s -X POST http://127.0.0.1:9482/v1/context/push \
  -H 'content-type: application/json' \
  -d '{"scope":"mace/agent/test","key":"handoff.md","text":"hello"}'
curl -s -X POST http://127.0.0.1:9482/v1/context/push \
  -H 'content-type: application/json' \
  -d '{"scope":"vault/finance/q3","key":"x","text":"should be refused"}'
```

Expected: first returns 200 with the entry; second returns 403.

- [ ] **Step 6: Commit**

```bash
git add crates/link-daemon/ crates/link-cli/src/main.rs
git commit -m "Add loopback agent API with POST /v1/context/push"
```

---

### Task 7: Collapse duplicate discovery events

**Files:**
- Modify: `crates/link-core/src/iroh_adapter.rs` (`MeshDiscovery::spawn_ingest`)

Observed during M0 verification: mDNS re-announces every few hundred ms, and
`spawn_ingest` emits a `Seen` event for every announcement. A 20-second run
produced ~30 identical `SEEN` lines per peer. Once the UI listens on
`link://peers` (M3) that becomes a re-render storm, and it makes the CLI
unreadable now.

Emit `Seen` only when the peer is new or its address set actually changed.

- [ ] **Step 1: Write the failing test**

Append to `crates/link-core/src/iroh_adapter.rs`:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use link_types::{DiscoverySource, PeerInfo};

    fn peer(addrs: &[&str]) -> PeerInfo {
        PeerInfo {
            node_id: "n1".into(),
            addrs: addrs.iter().map(|a| a.to_string()).collect(),
            source: DiscoverySource::Mdns,
        }
    }

    #[test]
    fn an_unchanged_announcement_is_not_re_emitted() {
        let mut known = HashMap::new();
        assert!(should_emit(&mut known, &peer(&["1.2.3.4:1"])));
        assert!(!should_emit(&mut known, &peer(&["1.2.3.4:1"])));
    }

    #[test]
    fn a_changed_address_set_is_re_emitted() {
        let mut known = HashMap::new();
        assert!(should_emit(&mut known, &peer(&["1.2.3.4:1"])));
        assert!(should_emit(&mut known, &peer(&["1.2.3.4:1", "5.6.7.8:2"])));
    }
}
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `cargo test --offline -p link-core iroh_adapter`
Expected: FAIL — `cannot find function should_emit`.

- [ ] **Step 3: Write the implementation**

```rust
/// mDNS re-announces continuously. Emit only on a real change, so consumers
/// (the CLI watch loop, and the UI's `link://peers` event in M3) are not
/// woken several times a second for identical state.
fn should_emit(known: &mut HashMap<String, PeerInfo>, info: &PeerInfo) -> bool {
    match known.get(&info.node_id) {
        Some(prev) if prev.addrs == info.addrs => false,
        _ => {
            known.insert(info.node_id.clone(), info.clone());
            true
        }
    }
}
```

Rework `spawn_ingest` to hold the map lock once, call `should_emit`, and send
only when it returns true. Note the shared map is behind an
`Arc<RwLock<HashMap<..>>>`, so take a write guard and pass `&mut *guard`.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test --offline -p link-core`
Expected: PASS — all tests including the two new ones.

- [ ] **Step 5: Verify by hand — REVIEWER ONLY**

Requires binding sockets, so skip it in the sandbox. The reviewer runs two nodes
for ~20 seconds as in `docs/DEV_SETUP.md` and expects roughly one `SEEN` line per
peer rather than one per announcement.

- [ ] **Step 6: Commit**

```bash
git add crates/link-core/src/iroh_adapter.rs
git commit -m "Emit discovery events only when a peer's addresses change"
```

---

## M1 Acceptance

From `docs/ROADMAP.md`, M1 is done when:

- [ ] Two devices pair with mutual fingerprint confirmation, and a refusal on
      either side leaves both trust stores unchanged.
- [ ] Paired devices exchange a file (`link send` / `link receive`).
- [ ] A script pushes context through `POST /v1/context/push` and it lands in
      the SQLite catalog.
- [ ] `cargo clippy --workspace --all-targets --offline -- -D warnings` clean and
      `cargo test --workspace --offline` green.

Deferred to M2 with a note here so it is not silently dropped: the ROADMAP's
"2 GB tarball shows sane throughput and a resumable/progress-reporting stream"
criterion. Task 5 delivers transfer correctness but not progress reporting or
resumption; those belong with the sync layer's streaming work. **Raise this with
the reviewer rather than quietly implementing it.**
