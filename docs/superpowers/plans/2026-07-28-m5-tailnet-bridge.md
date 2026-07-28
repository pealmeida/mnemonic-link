# M5 — Tailnet Bridge Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let paired MneLINK devices find and reach each other across different physical networks over the user's own Tailscale network, without adding a server or changing the trust model.

**Architecture:** A new `link-core/src/tailnet/` module reads the local Tailscale state by running `tailscale status --json`, serves a tiny identity beacon bound to this device's tailnet address, fetches every online peer's beacon, and feeds the resulting `EndpointId → SocketAddr` mappings into iroh through `MemoryLookup`. iroh then dials tailnet peers exactly as it dials mDNS peers. Pairing, trust, and visibility are untouched.

**Tech Stack:** Rust 2021, tokio, iroh 1.0.3 (`address_lookup::memory::MemoryLookup`), serde_json, the `tailscale` CLI as a subprocess.

**Spec:** `docs/superpowers/specs/2026-07-28-tailnet-bridge-design.md`

## Global Constraints

- **No new crates.** The build environment is offline. If you believe you need a new crate, stop and report instead of adding one. Enabling an extra *feature* on an already-vendored crate is fine provided `Cargo.lock` stays unchanged afterwards — check with `git diff --stat Cargo.lock`. (Task 1 legitimately needed `tokio`'s `process` feature this way.)
- **Every cargo command takes `--offline`.**
- **ADR-5: iroh types stay in `crates/link-core/src/iroh_adapter.rs`.** No file under `crates/link-core/src/tailnet/` may `use iroh::...`. The bridge talks to iroh only through the `AddressSink` trait defined in Task 3.
- **The loopback API is never bound to a tailnet address.** `127.0.0.1:9482` stays loopback. The beacon is a separate listener with no routing table.
- **The beacon serves identity and nothing else.** No catalog, no blobs, no settings.
- **Trust is unchanged.** Do not modify `trust.rs`, `pairing.rs`, or `sync/filter.rs`.
- **Beacon port:** TCP `9485`. **Sweep interval:** 30 s. **Status timeout:** 5 s. **Beacon fetch timeout:** 2 s. **Fetch concurrency:** 8. **Misses before retract:** 3.
- **Definition of done for every task** — all four must pass:
  1. `cargo clippy --workspace --all-targets --offline -- -D warnings` — clean.
  2. `cargo test --workspace --offline --lib` — green.
  3. `cargo test --workspace --offline --bins` — green. **Do not skip this.**
     `link-daemon` is a binary crate, so `--lib` silently runs none of its
     tests; Task 7's test is invisible without this line.
  4. `cargo test --workspace --offline --no-run` — compiles.
- Commit after every task, with the message given in the task's final step.

---

### Task 1: Tailscale status source

Reads local Tailscale state. Pure parsing plus one subprocess call, so it is fully testable without a tailnet.

**Files:**
- Create: `crates/link-core/src/tailnet/mod.rs`
- Create: `crates/link-core/src/tailnet/status.rs`
- Modify: `crates/link-core/src/lib.rs` (add `pub mod tailnet;` alongside the other `pub mod` lines around line 12-21)

**Interfaces:**
- Consumes: nothing.
- Produces: `TailnetStatus`, `TailnetView`, `TailnetPeer`, `parse_status(&str) -> Result<TailnetStatus>`, `trait StatusSource`, `TailscaleCli`.

- [ ] **Step 1: Write the failing tests**

Create `crates/link-core/src/tailnet/status.rs` containing only this test module for now:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    const RUNNING: &str = r#"{
      "BackendState": "Running",
      "Self": { "HostName": "mac-air", "TailscaleIPs": ["100.101.102.103", "fd7a:115c:a1e0::1"], "Online": true },
      "Peer": {
        "nodekey:aaa": { "HostName": "studio", "TailscaleIPs": ["100.64.0.7"], "Online": true },
        "nodekey:bbb": { "HostName": "phone",  "TailscaleIPs": ["100.64.0.8"], "Online": false }
      }
    }"#;

    #[test]
    fn running_status_lists_only_online_peers() {
        let TailnetStatus::Running(view) = parse_status(RUNNING).unwrap() else {
            panic!("expected Running");
        };
        assert_eq!(view.self_addrs[0], "100.101.102.103".parse::<IpAddr>().unwrap());
        assert_eq!(view.peers.len(), 1, "the offline phone must be dropped");
        assert_eq!(view.peers[0].hostname, "studio");
        assert_eq!(view.peers[0].addrs, vec!["100.64.0.7".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn stopped_backend_is_inactive_not_an_error() {
        let json = r#"{"BackendState":"Stopped","Self":null,"Peer":null}"#;
        assert_eq!(
            parse_status(json).unwrap(),
            TailnetStatus::Inactive { reason: "Stopped".into() }
        );
    }

    #[test]
    fn needs_login_is_inactive() {
        let json = r#"{"BackendState":"NeedsLogin"}"#;
        assert_eq!(
            parse_status(json).unwrap(),
            TailnetStatus::Inactive { reason: "NeedsLogin".into() }
        );
    }

    #[test]
    fn running_with_no_peers_is_still_running() {
        let json = r#"{"BackendState":"Running","Self":{"HostName":"solo","TailscaleIPs":["100.64.0.1"],"Online":true}}"#;
        let TailnetStatus::Running(view) = parse_status(json).unwrap() else {
            panic!("expected Running");
        };
        assert!(view.peers.is_empty());
        assert_eq!(view.self_addrs.len(), 1);
    }

    #[test]
    fn peers_without_addresses_are_dropped() {
        let json = r#"{"BackendState":"Running","Self":{"TailscaleIPs":["100.64.0.1"]},
          "Peer":{"nodekey:ccc":{"HostName":"ghost","TailscaleIPs":[],"Online":true}}}"#;
        let TailnetStatus::Running(view) = parse_status(json).unwrap() else {
            panic!("expected Running");
        };
        assert!(view.peers.is_empty(), "a peer with no address is unreachable");
    }

    #[test]
    fn ipv4_is_preferred_when_choosing_one_address() {
        let peer = TailnetPeer {
            hostname: "x".into(),
            addrs: vec![
                "fd7a:115c:a1e0::9".parse().unwrap(),
                "100.64.0.9".parse().unwrap(),
            ],
        };
        assert_eq!(peer.preferred_addr().unwrap(), "100.64.0.9".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn garbage_json_is_an_error() {
        assert!(parse_status("not json").is_err());
    }
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test -p link-core --offline --lib tailnet::status`
Expected: FAIL — the crate does not compile, `parse_status` and the types are undefined.

- [ ] **Step 3: Write the module scaffolding**

Create `crates/link-core/src/tailnet/mod.rs`:

```rust
//! Reaching paired devices across networks over the user's own Tailscale
//! network. See docs/superpowers/specs/2026-07-28-tailnet-bridge-design.md.
//!
//! Tailscale supplies *reachability*. It supplies no trust: an unpaired
//! tailnet member is refused at both accept and dial, exactly like an
//! unpaired device on a café LAN.
//!
//! ADR-5: nothing in this module may import iroh. Addresses reach the
//! endpoint through the `AddressSink` trait, implemented in `iroh_adapter`.

pub mod status;
```

Add to `crates/link-core/src/lib.rs`, in the `pub mod` block (keep alphabetical order — it goes after `pub mod sync;`):

```rust
pub mod tailnet;
```

- [ ] **Step 4: Implement the status types and parser**

Put this above the `#[cfg(test)] mod tests` block in `crates/link-core/src/tailnet/status.rs`:

```rust
//! Reading local Tailscale state by shelling out to `tailscale status --json`.
//!
//! Absence of Tailscale is a normal condition, not an error: most machines
//! do not run it, and the bridge simply stays unavailable.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use serde::Deserialize;

/// How long `tailscale status` may take before we kill it.
const STATUS_TIMEOUT: Duration = Duration::from_secs(5);

/// Where a `tailscale` binary might live. The macOS App Store build does
/// not put itself on `PATH`, so the bundle path is checked explicitly.
const BINARY_CANDIDATES: &[&str] = &[
    "/usr/local/bin/tailscale",
    "/opt/homebrew/bin/tailscale",
    "/usr/bin/tailscale",
    "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
];

/// The local Tailscale state, as far as the bridge cares about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TailnetStatus {
    /// No `tailscale` binary was found.
    NotInstalled,
    /// Installed, but not usable right now — stopped, logged out, starting.
    /// `reason` is Tailscale's own `BackendState`, shown verbatim in Settings.
    Inactive { reason: String },
    /// Up, logged in, with a usable view of the tailnet.
    Running(TailnetView),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TailnetView {
    /// This device's own tailnet addresses.
    pub self_addrs: Vec<IpAddr>,
    /// Online peers that have at least one address.
    pub peers: Vec<TailnetPeer>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailnetPeer {
    pub hostname: String,
    pub addrs: Vec<IpAddr>,
}

impl TailnetPeer {
    /// One address to talk to, preferring IPv4 because every tailnet has
    /// v4 while v6 depends on the host stack.
    pub fn preferred_addr(&self) -> Option<IpAddr> {
        self.addrs
            .iter()
            .find(|a| a.is_ipv4())
            .or_else(|| self.addrs.first())
            .copied()
    }
}

impl TailnetView {
    /// This device's own address, same preference rule as a peer's.
    pub fn preferred_self_addr(&self) -> Option<IpAddr> {
        self.self_addrs
            .iter()
            .find(|a| a.is_ipv4())
            .or_else(|| self.self_addrs.first())
            .copied()
    }
}

// --- Wire shape of `tailscale status --json` -------------------------------

#[derive(Deserialize)]
struct RawStatus {
    #[serde(rename = "BackendState", default)]
    backend_state: String,
    #[serde(rename = "Self", default)]
    self_node: Option<RawNode>,
    #[serde(rename = "Peer", default)]
    peer: Option<BTreeMap<String, RawNode>>,
}

#[derive(Deserialize)]
struct RawNode {
    #[serde(rename = "HostName", default)]
    host_name: String,
    #[serde(rename = "TailscaleIPs", default)]
    tailscale_ips: Vec<String>,
    #[serde(rename = "Online", default)]
    online: bool,
}

/// Addresses arrive as bare IPs, but tolerate a CIDR suffix defensively.
fn parse_addrs(raw: &[String]) -> Vec<IpAddr> {
    raw.iter()
        .filter_map(|s| s.split('/').next()?.parse::<IpAddr>().ok())
        .collect()
}

/// Parse `tailscale status --json`. `BTreeMap` keeps peer order stable
/// across sweeps, so discovery events do not churn.
pub fn parse_status(json: &str) -> Result<TailnetStatus> {
    let raw: RawStatus =
        serde_json::from_str(json).context("parsing `tailscale status --json` output")?;

    if raw.backend_state != "Running" {
        return Ok(TailnetStatus::Inactive {
            reason: raw.backend_state,
        });
    }

    let self_addrs = raw
        .self_node
        .map(|n| parse_addrs(&n.tailscale_ips))
        .unwrap_or_default();

    let peers = raw
        .peer
        .unwrap_or_default()
        .into_values()
        .filter(|n| n.online)
        .map(|n| TailnetPeer {
            hostname: n.host_name,
            addrs: parse_addrs(&n.tailscale_ips),
        })
        .filter(|p| !p.addrs.is_empty())
        .collect();

    Ok(TailnetStatus::Running(TailnetView { self_addrs, peers }))
}

// --- The source ------------------------------------------------------------

/// Where tailnet state comes from. A trait so the sweep can be tested
/// against a fixture instead of a real tailnet.
#[async_trait]
pub trait StatusSource: Send + Sync {
    async fn status(&self) -> TailnetStatus;
}

/// Reads state from the real `tailscale` CLI.
#[derive(Debug, Clone, Default)]
pub struct TailscaleCli {
    binary: Option<PathBuf>,
}

impl TailscaleCli {
    /// Locate a `tailscale` binary once, at construction.
    pub fn discover() -> Self {
        Self {
            binary: find_binary(),
        }
    }

    /// `true` when a binary was found. Settings uses this to distinguish
    /// "not installed" from "installed but stopped".
    pub fn is_installed(&self) -> bool {
        self.binary.is_some()
    }
}

fn find_binary() -> Option<PathBuf> {
    // `PATH` first, so a user-managed install wins over a bundled one.
    if let Ok(path) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join("tailscale");
            if is_executable(&candidate) {
                return Some(candidate);
            }
        }
    }
    BINARY_CANDIDATES
        .iter()
        .map(PathBuf::from)
        .find(|p| is_executable(p))
}

fn is_executable(path: &Path) -> bool {
    path.is_file()
}

#[async_trait]
impl StatusSource for TailscaleCli {
    async fn status(&self) -> TailnetStatus {
        let Some(binary) = self.binary.as_ref() else {
            return TailnetStatus::NotInstalled;
        };

        let mut child = match tokio::process::Command::new(binary)
            .args(["status", "--json"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .spawn()
        {
            Ok(child) => child,
            Err(err) => {
                tracing::debug!(%err, "could not run the tailscale binary");
                return TailnetStatus::NotInstalled;
            }
        };

        let output = match tokio::time::timeout(STATUS_TIMEOUT, child.wait_with_output()).await {
            Ok(Ok(output)) => output,
            Ok(Err(err)) => {
                tracing::debug!(%err, "tailscale status failed");
                return TailnetStatus::Inactive {
                    reason: "Unreadable".into(),
                };
            }
            Err(_) => {
                // `kill_on_drop` reaps the child when the future is dropped.
                tracing::warn!("tailscale status timed out after {STATUS_TIMEOUT:?}");
                return TailnetStatus::Inactive {
                    reason: "Timeout".into(),
                };
            }
        };

        let stdout = String::from_utf8_lossy(&output.stdout);
        match parse_status(&stdout) {
            Ok(status) => status,
            Err(err) => {
                tracing::debug!(%err, "could not parse tailscale status");
                TailnetStatus::Inactive {
                    reason: "Unreadable".into(),
                }
            }
        }
    }
}
```

Register the file in `crates/link-core/src/tailnet/mod.rs` — it already has `pub mod status;` from Step 3.

- [ ] **Step 5: Run the tests to verify they pass**

Run: `cargo test -p link-core --offline --lib tailnet::status`
Expected: PASS, 7 tests.

- [ ] **Step 6: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --no-run
```
Expected: all three clean.

- [ ] **Step 7: Commit**

```bash
git add crates/link-core/src/tailnet crates/link-core/src/lib.rs
git commit -m "Add the Tailscale status source

Reads local tailnet state via the tailscale CLI. Absence of Tailscale is a
normal condition, not an error, so the bridge stays quietly unavailable on
machines that do not run it."
```

---

### Task 2: The identity beacon

The one piece of the design that opens a non-loopback socket. It has no routing table by construction, so it cannot grow a second endpoint by accident.

**Files:**
- Create: `crates/link-core/src/tailnet/beacon.rs`
- Modify: `crates/link-core/src/tailnet/mod.rs` (add `pub mod beacon;`)

**Interfaces:**
- Consumes: nothing from Task 1.
- Produces: `BeaconIdentity { endpoint_id, alias, fingerprint, quic_addrs }`, `Beacon::bind(SocketAddr, BeaconIdentity) -> Result<Beacon>`, `Beacon::local_addr() -> SocketAddr`, `fetch(SocketAddr) -> Result<BeaconIdentity>`, `BEACON_PORT: u16`.

- [ ] **Step 1: Write the failing tests**

Create `crates/link-core/src/tailnet/beacon.rs` with only this test module for now:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    fn identity() -> BeaconIdentity {
        BeaconIdentity {
            endpoint_id: "abc123".into(),
            alias: "MacBook Air".into(),
            fingerprint: "7878-db70-b06c".into(),
            quic_addrs: vec!["100.101.102.103:41641".into()],
        }
    }

    async fn raw_request(addr: SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response
    }

    #[tokio::test]
    async fn serves_its_identity_document() {
        let beacon = Beacon::bind("127.0.0.1:0".parse().unwrap(), identity())
            .await
            .unwrap();
        let fetched = fetch(beacon.local_addr()).await.unwrap();
        assert_eq!(fetched, identity());
    }

    /// The containment test. This listener exists to answer exactly one
    /// question; anything else must be refused. This is the tailnet
    /// analogue of the private-entry leak test.
    #[tokio::test]
    async fn every_other_path_is_refused() {
        let beacon = Beacon::bind("127.0.0.1:0".parse().unwrap(), identity())
            .await
            .unwrap();
        for path in [
            "/",
            "/v1/context/query?scope=vault/",
            "/v1/ui/get_settings",
            "/v1/blobs/b3_dead",
            "/identity/../v1/ui/list_peers",
            "/identity2",
        ] {
            let response =
                raw_request(beacon.local_addr(), &format!("GET {path} HTTP/1.0\r\n\r\n")).await;
            assert!(
                response.starts_with("HTTP/1.0 404"),
                "path {path} must be refused, got: {response}"
            );
            assert!(
                !response.contains('{'),
                "path {path} must return no body, got: {response}"
            );
        }
    }

    #[tokio::test]
    async fn non_get_methods_are_refused() {
        let beacon = Beacon::bind("127.0.0.1:0".parse().unwrap(), identity())
            .await
            .unwrap();
        let response =
            raw_request(beacon.local_addr(), "POST /identity HTTP/1.0\r\n\r\n").await;
        assert!(response.starts_with("HTTP/1.0 404"), "got: {response}");
    }

    #[tokio::test]
    async fn an_oversized_request_line_is_refused() {
        let beacon = Beacon::bind("127.0.0.1:0".parse().unwrap(), identity())
            .await
            .unwrap();
        let long = "a".repeat(MAX_REQUEST_BYTES * 2);
        let response =
            raw_request(beacon.local_addr(), &format!("GET /{long} HTTP/1.0\r\n\r\n")).await;
        assert!(!response.contains('{'), "got: {response}");
    }

    #[tokio::test]
    async fn fetching_a_closed_port_errors_rather_than_hanging() {
        // Bind then drop, so the port is almost certainly free.
        let addr = {
            let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            probe.local_addr().unwrap()
        };
        assert!(fetch(addr).await.is_err());
    }

    #[tokio::test]
    async fn dropping_the_beacon_closes_the_listener() {
        let addr = {
            let beacon = Beacon::bind("127.0.0.1:0".parse().unwrap(), identity())
                .await
                .unwrap();
            beacon.local_addr()
        };
        // Give the aborted task a moment to release the socket.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(fetch(addr).await.is_err());
    }
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test -p link-core --offline --lib tailnet::beacon`
Expected: FAIL — `Beacon`, `fetch`, `BeaconIdentity`, `MAX_REQUEST_BYTES` undefined.

- [ ] **Step 3: Implement the beacon**

Put this above the test module in `crates/link-core/src/tailnet/beacon.rs`:

```rust
//! The identity beacon: one read-only document telling tailnet peers who
//! we are and where our QUIC endpoint is.
//!
//! This is deliberately hand-rolled rather than built on axum. The property
//! that matters is *this listener can never serve anything but identity*.
//! With a router that is a test somebody can regress; with a responder that
//! has no routing table it is structural.
//!
//! What it exposes — an endpoint id (a public key), an alias, a fingerprint
//! derived from that key, and socket addresses — is exactly what mDNS
//! already broadcasts unauthenticated to every LAN we join, including public
//! wifi. A tailnet is a smaller, authenticated set of devices.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// The beacon's fixed port. 9482 and 9483 are daemon API ports; reusing
/// either invites conflating the beacon with the API.
pub const BEACON_PORT: u16 = 9485;

/// The only path this listener answers.
const IDENTITY_PATH: &str = "/identity";
/// Request lines longer than this are refused unread.
const MAX_REQUEST_BYTES: usize = 1024;
/// Cap on a peer's reply, so a hostile beacon cannot exhaust our memory.
const MAX_RESPONSE_BYTES: u64 = 8 * 1024;
/// How long we wait for a peer's beacon before giving up on it this sweep.
const FETCH_TIMEOUT: Duration = Duration::from_secs(2);

const NOT_FOUND: &[u8] = b"HTTP/1.0 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

/// What a beacon publishes. Identity and reachability only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconIdentity {
    /// iroh EndpointId (z-base32 of the Ed25519 public key).
    pub endpoint_id: String,
    /// Human alias, the same one shown at pairing time.
    pub alias: String,
    /// Human-checkable fingerprint derived from the endpoint id.
    pub fingerprint: String,
    /// Where our QUIC endpoint can be reached on the tailnet.
    pub quic_addrs: Vec<String>,
}

/// A running beacon. Dropping it stops the listener.
#[derive(Debug)]
pub struct Beacon {
    local_addr: SocketAddr,
    task: JoinHandle<()>,
}

impl Beacon {
    /// Bind and start serving. `addr` should be this device's tailnet
    /// address — never `0.0.0.0`.
    pub async fn bind(addr: SocketAddr, identity: BeaconIdentity) -> Result<Self> {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding the tailnet beacon on {addr}"))?;
        let local_addr = listener
            .local_addr()
            .context("reading the beacon's bound address")?;

        let body = serde_json::to_string(&identity).context("serialising beacon identity")?;
        let response = Arc::new(format!(
            "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        ));

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    continue;
                };
                let response = response.clone();
                tokio::spawn(async move {
                    let _ = serve_one(stream, response).await;
                });
            }
        });

        tracing::info!(%local_addr, "tailnet identity beacon listening");
        Ok(Self { local_addr, task })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

impl Drop for Beacon {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Answer one connection. There is no routing table here on purpose: the
/// request either is the identity request or it is refused.
async fn serve_one(mut stream: TcpStream, response: Arc<String>) -> Result<()> {
    let mut line = Vec::new();
    {
        let mut reader = BufReader::new(&mut stream).take(MAX_REQUEST_BYTES as u64);
        reader
            .read_until(b'\n', &mut line)
            .await
            .context("reading the beacon request line")?;
    }

    // An unterminated line means it hit the cap — refuse it unparsed.
    if !line.ends_with(b"\n") {
        stream.write_all(NOT_FOUND).await.ok();
        return Ok(());
    }

    let request = String::from_utf8_lossy(&line);
    let mut parts = request.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let path = parts.next().unwrap_or_default();

    if method == "GET" && path == IDENTITY_PATH {
        stream.write_all(response.as_bytes()).await.ok();
    } else {
        stream.write_all(NOT_FOUND).await.ok();
    }
    Ok(())
}

/// Fetch a peer's identity document.
pub async fn fetch(addr: SocketAddr) -> Result<BeaconIdentity> {
    tokio::time::timeout(FETCH_TIMEOUT, fetch_inner(addr))
        .await
        .map_err(|_| anyhow::anyhow!("beacon at {addr} did not answer within {FETCH_TIMEOUT:?}"))?
}

async fn fetch_inner(addr: SocketAddr) -> Result<BeaconIdentity> {
    let mut stream = TcpStream::connect(addr)
        .await
        .with_context(|| format!("connecting to the beacon at {addr}"))?;

    // HTTP/1.0 so the server closes the connection and the read terminates.
    stream
        .write_all(format!("GET {IDENTITY_PATH} HTTP/1.0\r\nHost: {addr}\r\n\r\n").as_bytes())
        .await
        .context("sending the beacon request")?;

    let mut raw = Vec::new();
    (&mut stream)
        .take(MAX_RESPONSE_BYTES)
        .read_to_end(&mut raw)
        .await
        .context("reading the beacon response")?;

    let text = String::from_utf8_lossy(&raw);
    if !text.starts_with("HTTP/1.0 200") && !text.starts_with("HTTP/1.1 200") {
        bail!("beacon at {addr} refused the identity request");
    }
    let Some((_headers, body)) = text.split_once("\r\n\r\n") else {
        bail!("beacon at {addr} sent no body");
    };
    serde_json::from_str(body).with_context(|| format!("parsing the beacon body from {addr}"))
}
```

Add to `crates/link-core/src/tailnet/mod.rs`, after `pub mod status;`:

```rust
pub mod beacon;
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test -p link-core --offline --lib tailnet::beacon`
Expected: PASS, 6 tests. If `every_other_path_is_refused` fails, stop and fix it before continuing — that test is the containment guarantee.

- [ ] **Step 5: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --no-run
```

- [ ] **Step 6: Commit**

```bash
git add crates/link-core/src/tailnet
git commit -m "Add the tailnet identity beacon

One read-only document, no routing table. Hand-rolled rather than built on
axum so that 'this listener can never serve anything but identity' is a
structural property instead of a test somebody can regress."
```

---

### Task 3: The address sink and the tailnet discovery source

Connects the bridge to iroh without letting iroh leak out of the adapter.

**Files:**
- Modify: `crates/link-types/src/lib.rs:212` (add a `Tailnet` variant to `DiscoverySource`)
- Modify: `crates/link-core/src/tailnet/mod.rs` (add the `AddressSink` trait)
- Modify: `crates/link-core/src/iroh_adapter.rs` (add `MemoryLookup`, implement `AddressSink`, add injection methods to `MeshDiscovery`)

**Interfaces:**
- Consumes: nothing from Tasks 1-2.
- Produces: `link_core::tailnet::AddressSink`, `IrohMesh::address_sink() -> Arc<dyn AddressSink>`, `MeshDiscovery::record_tailnet_peer(PeerInfo)`, `MeshDiscovery::expire_peer(&str)`, `link_types::DiscoverySource::Tailnet`.

- [ ] **Step 1: Write the failing tests**

Append to the existing `#[cfg(test)] mod tests` in `crates/link-core/src/iroh_adapter.rs`:

```rust
#[tokio::test]
async fn tailnet_peers_are_recorded_and_expired() {
    let discovery = MeshDiscovery::new();
    let mut events = discovery.subscribe();

    let info = PeerInfo {
        node_id: "peer-a".into(),
        addrs: vec!["100.64.0.7:41641".into()],
        source: DiscoverySource::Tailnet,
    };
    discovery.record_tailnet_peer(info.clone()).await;

    let DiscoveryEvent::Seen(seen) = events.recv().await.unwrap() else {
        panic!("expected Seen");
    };
    assert_eq!(seen.source, DiscoverySource::Tailnet);
    assert_eq!(discovery.current_peers().await.len(), 1);

    // Re-recording identical state must not wake consumers again.
    discovery.record_tailnet_peer(info).await;
    assert!(events.try_recv().is_err(), "unchanged state must not re-emit");

    discovery.expire_peer("peer-a").await;
    let DiscoveryEvent::Expired { node_id } = events.recv().await.unwrap() else {
        panic!("expected Expired");
    };
    assert_eq!(node_id, "peer-a");
    assert!(discovery.current_peers().await.is_empty());
}

#[test]
fn address_sink_ignores_an_unparseable_node_id() {
    let sink = MemorySink::new();
    // Must not panic — a hostile or buggy beacon can send anything.
    sink.publish("not-a-valid-endpoint-id", vec!["100.64.0.7:41641".parse().unwrap()]);
    sink.retract("not-a-valid-endpoint-id");
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test -p link-core --offline --lib iroh_adapter`
Expected: FAIL — `record_tailnet_peer`, `expire_peer`, `MemorySink`, and `DiscoverySource::Tailnet` are undefined.

- [ ] **Step 3: Add the `Tailnet` discovery source**

In `crates/link-types/src/lib.rs`, extend the enum at line 212:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiscoverySource {
    Mdns,
    Manual,
    /// Learned from a peer's identity beacon over the user's tailnet.
    Tailnet,
}
```

- [ ] **Step 4: Define the `AddressSink` trait**

Append to `crates/link-core/src/tailnet/mod.rs`:

```rust
use std::net::SocketAddr;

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
```

- [ ] **Step 5: Implement the sink and the discovery injection points**

In `crates/link-core/src/iroh_adapter.rs`, extend the imports near line 19:

```rust
use iroh::address_lookup::memory::MemoryLookup;
use iroh::{EndpointAddr, TransportAddr};
```

Add the sink type after the `MeshDiscovery` definition (near line 353):

```rust
/// `AddressSink` over iroh's in-memory address lookup. The single place
/// where tailnet-learned addresses cross into iroh.
#[derive(Debug, Clone)]
pub struct MemorySink {
    lookup: MemoryLookup,
}

impl MemorySink {
    fn new() -> Self {
        Self {
            lookup: MemoryLookup::new(),
        }
    }

    fn lookup(&self) -> MemoryLookup {
        self.lookup.clone()
    }
}

impl crate::tailnet::AddressSink for MemorySink {
    fn publish(&self, node_id: &str, addrs: Vec<std::net::SocketAddr>) {
        // A beacon is remote input. A malformed id is dropped, never trusted
        // and never a panic.
        let Ok(id) = EndpointId::from_str(node_id) else {
            tracing::debug!(node_id, "ignoring an unparseable endpoint id from a beacon");
            return;
        };
        let addr = EndpointAddr::new(id).with_addrs(addrs.into_iter().map(TransportAddr::Ip));
        // `set_` rather than `add_`, so a peer that moved to a new tailnet
        // address does not keep accumulating stale ones.
        self.lookup.set_endpoint_info(addr);
    }

    fn retract(&self, node_id: &str) {
        let Ok(id) = EndpointId::from_str(node_id) else {
            return;
        };
        self.lookup.remove_endpoint_info(id);
    }
}
```

Add the injection methods to `impl MeshDiscovery` (the block starting at line 369), right after `fn new()`:

```rust
    /// Record a peer learned from a tailnet beacon. Reuses `should_emit`,
    /// so an unchanged peer does not wake consumers on every sweep.
    pub async fn record_tailnet_peer(&self, info: PeerInfo) {
        let mut guard = self.known.write().await;
        let emit = should_emit(&mut guard, &info);
        drop(guard);
        if emit {
            let _ = self.tx.send(DiscoveryEvent::Seen(info));
        }
    }

    /// Drop a peer we can no longer see.
    pub async fn expire_peer(&self, node_id: &str) {
        let removed = self.known.write().await.remove(node_id).is_some();
        if removed {
            let _ = self.tx.send(DiscoveryEvent::Expired {
                node_id: node_id.to_string(),
            });
        }
    }
```

In `IrohMesh::spawn`, register the sink's lookup alongside mDNS. Replace lines 71-74 with:

```rust
        let sink = MemorySink::new();
        let registry = endpoint
            .address_lookup()
            .context("getting endpoint address lookup registry")?;
        registry.add(mdns.clone());
        registry.add(sink.lookup());
```

Add `sink: MemorySink` to the `IrohMesh` struct (near line 41, beside `mdns`), set it in the `Ok(Self { ... })` block, and expose it:

```rust
    /// The sink the tailnet bridge publishes addresses through.
    pub fn address_sink(&self) -> std::sync::Arc<dyn crate::tailnet::AddressSink> {
        std::sync::Arc::new(self.sink.clone())
    }

    /// The discovery handle, so the bridge can announce tailnet peers.
    pub fn mesh_discovery(&self) -> MeshDiscovery {
        self.discovery.clone()
    }
```

`MeshDiscovery` holds an `Arc` and a `broadcast::Sender`, both cheap to clone. Add `#[derive(Clone)]` to it if it is not already `Clone`.

- [ ] **Step 6: Run the tests to verify they pass**

Run: `cargo test -p link-core --offline --lib iroh_adapter`
Expected: PASS.

- [ ] **Step 7: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --no-run
```

- [ ] **Step 8: Commit**

```bash
git add crates/link-types/src/lib.rs crates/link-core/src/iroh_adapter.rs crates/link-core/src/tailnet/mod.rs
git commit -m "Add the address sink bridging tailnet peers into iroh

MemoryLookup stays inside iroh_adapter.rs per ADR-5; the tailnet module
publishes through the AddressSink trait and imports no iroh at all."
```

---

### Task 4: The sweep

The loop that turns tailnet state into discovered peers.

**Files:**
- Create: `crates/link-core/src/tailnet/sweep.rs`
- Modify: `crates/link-core/src/tailnet/mod.rs` (add `pub mod sweep;`)

**Interfaces:**
- Consumes: `StatusSource`, `TailnetStatus`, `TailnetView` (Task 1); `beacon::fetch`, `BeaconIdentity`, `BEACON_PORT` (Task 2); `AddressSink` (Task 3).
- Produces: `SweepState::new(Arc<dyn AddressSink>) -> SweepState`, `SweepState::with_port(Arc<dyn AddressSink>, u16) -> SweepState`, `SweepState::sweep_once(&TailnetView) -> Vec<SweepOutcome>`, `SweepState::retract_all()`, `SweepOutcome::{Seen(BeaconIdentity, IpAddr), Expired(String)}`, `MISSES_BEFORE_RETRACT`, `SWEEP_INTERVAL`.

- [ ] **Step 1: Write the failing tests**

Create `crates/link-core/src/tailnet/sweep.rs` with only this test module:

```rust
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
        assert_eq!(published[0].1, vec!["100.64.0.7:41641".parse::<SocketAddr>().unwrap()]);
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

        state.retract_all();
        assert_eq!(sink.retracted.lock().unwrap().as_slice(), ["peer-a"]);

        // Idempotent: a second call must not double-retract.
        state.retract_all();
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
        let beacon = Beacon::bind("127.0.0.1:0".parse().unwrap(), bad).await.unwrap();
        let sink = Arc::new(RecordingSink::default());
        let mut state = SweepState::with_port(sink.clone(), beacon.local_addr().port());

        let outcomes = state.sweep_once(&view_pointing_at(&beacon)).await;
        assert!(outcomes.is_empty(), "a peer with no usable address is not reachable");
        assert!(sink.published.lock().unwrap().is_empty());
    }
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test -p link-core --offline --lib tailnet::sweep`
Expected: FAIL — `SweepState`, `SweepOutcome`, `MISSES_BEFORE_RETRACT` undefined.

- [ ] **Step 3: Implement the sweep**

Put this above the test module in `crates/link-core/src/tailnet/sweep.rs`:

```rust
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

    /// Withdraw every address this sweep published. Called when the bridge
    /// is disabled, so a disabled bridge leaves nothing dialable behind.
    pub fn retract_all(&mut self) {
        for id in self.misses.keys() {
            self.sink.retract(id);
        }
        self.misses.clear();
    }
}

async fn fetch_one(addr: SocketAddr) -> (SocketAddr, anyhow::Result<BeaconIdentity>) {
    let result = beacon::fetch(addr).await;
    (addr, result)
}

/// Re-exported for the bridge's loop timing.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(30);
```

Add to `crates/link-core/src/tailnet/mod.rs`:

```rust
pub mod sweep;
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test -p link-core --offline --lib tailnet::sweep`
Expected: PASS, 6 tests.

- [ ] **Step 5: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --no-run
```

- [ ] **Step 6: Commit**

```bash
git add crates/link-core/src/tailnet
git commit -m "Add the tailnet sweep

Queries every online peer's beacon and publishes the answers as reachable
addresses. A peer is withdrawn only after three consecutive silent sweeps,
because a single miss usually means busy rather than gone."
```

---

### Task 4b: Let a peer be visible on two paths at once

**A defect in Task 3, found in review.** `MeshDiscovery.known` is a
`HashMap<String, PeerInfo>` keyed by node id alone, so a peer seen on both
the LAN and the tailnet has one slot for two sources. Two consequences, both
real:

- **Event churn.** `should_emit` compares addresses. mDNS reports
  `192.168.1.5`, the beacon reports `100.64.0.7`; each announcement differs
  from the last, so every sweep and every mDNS re-announce emits a change.
  That is precisely what `should_emit` exists to prevent.
- **False disappearance.** A laptop that leaves the wifi but stays on the
  tailnet gets an mDNS `Expired`, which removes the whole entry and emits
  `Expired` — so it vanishes from the device list while still perfectly
  reachable.

The transport layer is unaffected: mDNS and `MemoryLookup` are separate
registries in iroh, so dialling still tries both address sets. This is
discovery bookkeeping only. But the spec claims a device on both paths just
works, and today the device list contradicts that.

**Files:**
- Modify: `crates/link-core/src/iroh_adapter.rs` (`MeshDiscovery.known`, `should_emit`, `record_tailnet_peer`, `expire_peer`, and the mDNS ingest loop)

**Interfaces:**
- Consumes: `DiscoverySource` (Task 3).
- Produces: unchanged public signatures — `record_tailnet_peer(PeerInfo)`, `expire_peer(&str)`, `current_peers()`. Only the internal keying changes, plus a new internal `expire_from(&str, DiscoverySource)`.

- [ ] **Step 1: Write the failing test**

Append to the test module in `crates/link-core/src/iroh_adapter.rs`:

```rust
#[tokio::test]
async fn a_peer_on_both_paths_survives_losing_one() {
    let discovery = MeshDiscovery::new();
    let mut events = discovery.subscribe();

    // Seen on the LAN, then also over the tailnet.
    discovery
        .record_peer(PeerInfo {
            node_id: "peer-a".into(),
            addrs: vec!["192.168.1.5:41641".into()],
            source: DiscoverySource::Mdns,
        })
        .await;
    let _ = events.recv().await.unwrap();

    discovery
        .record_peer(PeerInfo {
            node_id: "peer-a".into(),
            addrs: vec!["100.64.0.7:41641".into()],
            source: DiscoverySource::Tailnet,
        })
        .await;
    let _ = events.recv().await.unwrap();

    // One device, both addresses.
    let peers = discovery.current_peers().await;
    assert_eq!(peers.len(), 1, "two sources are still one device");
    assert_eq!(peers[0].addrs.len(), 2, "both paths are offered to the dialler");

    // Walking out of the building drops the LAN path only.
    discovery.expire_from("peer-a", DiscoverySource::Mdns).await;
    let peers = discovery.current_peers().await;
    assert_eq!(peers.len(), 1, "still reachable over the tailnet");
    assert_eq!(peers[0].addrs, vec!["100.64.0.7:41641".to_string()]);

    // Only when the last path goes does the device disappear.
    discovery.expire_from("peer-a", DiscoverySource::Tailnet).await;
    assert!(discovery.current_peers().await.is_empty());
    let DiscoveryEvent::Expired { node_id } = events.recv().await.unwrap() else {
        panic!("expected Expired once the last path went away");
    };
    assert_eq!(node_id, "peer-a");
}

#[tokio::test]
async fn re_announcing_one_path_does_not_churn_the_other() {
    let discovery = MeshDiscovery::new();
    let mut events = discovery.subscribe();

    let lan = PeerInfo {
        node_id: "peer-a".into(),
        addrs: vec!["192.168.1.5:41641".into()],
        source: DiscoverySource::Mdns,
    };
    let tailnet = PeerInfo {
        node_id: "peer-a".into(),
        addrs: vec!["100.64.0.7:41641".into()],
        source: DiscoverySource::Tailnet,
    };

    discovery.record_peer(lan.clone()).await;
    let _ = events.recv().await.unwrap();
    discovery.record_peer(tailnet.clone()).await;
    let _ = events.recv().await.unwrap();

    // Steady state: neither source re-announcing should wake consumers.
    discovery.record_peer(lan).await;
    discovery.record_peer(tailnet).await;
    assert!(
        events.try_recv().is_err(),
        "unchanged state on either path must not emit"
    );
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test -p link-core --offline --lib iroh_adapter`
Expected: FAIL — `record_peer` and `expire_from` are undefined, and the old single-slot map cannot hold two sources.

- [ ] **Step 3: Key the map by source**

In `crates/link-core/src/iroh_adapter.rs`, change the field (line 369):

```rust
pub struct MeshDiscovery {
    tx: broadcast::Sender<DiscoveryEvent>,
    /// node id → (source → addresses). A device may be visible on the LAN
    /// and the tailnet at once; losing one path must not hide the device.
    known: Arc<RwLock<HashMap<String, HashMap<DiscoverySource, Vec<String>>>>>,
}
```

`DiscoverySource` needs `Hash`. In `crates/link-types/src/lib.rs`, add it to the derive:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
```

Replace `should_emit` with a source-aware version:

```rust
/// Record one source's view of a peer. Returns `true` only when that
/// source's addresses actually changed, so a peer re-announcing identical
/// state does not wake consumers several times a second.
fn merge_source(
    known: &mut HashMap<String, HashMap<DiscoverySource, Vec<String>>>,
    info: &PeerInfo,
) -> bool {
    let mut addrs = info.addrs.clone();
    addrs.sort();
    let by_source = known.entry(info.node_id.clone()).or_default();
    match by_source.get(&info.source) {
        Some(prev) if *prev == addrs => false,
        _ => {
            by_source.insert(info.source, addrs);
            true
        }
    }
}
```

Replace `record_tailnet_peer` and `expire_peer` with source-aware versions,
keeping `record_tailnet_peer` as a thin wrapper so Task 7 needs no change:

```rust
    /// Record a peer as seen by one discovery source.
    pub async fn record_peer(&self, info: PeerInfo) {
        let mut guard = self.known.write().await;
        let emit = merge_source(&mut guard, &info);
        drop(guard);
        if emit {
            let _ = self.tx.send(DiscoveryEvent::Seen(info));
        }
    }

    /// Convenience wrapper for the tailnet bridge.
    pub async fn record_tailnet_peer(&self, info: PeerInfo) {
        self.record_peer(info).await;
    }

    /// Drop one source's view of a peer. The peer only expires — and only
    /// emits `Expired` — once no source can still see it.
    pub async fn expire_from(&self, node_id: &str, source: DiscoverySource) {
        let mut guard = self.known.write().await;
        let Some(by_source) = guard.get_mut(node_id) else {
            return;
        };
        by_source.remove(&source);
        let gone = by_source.is_empty();
        if gone {
            guard.remove(node_id);
        }
        drop(guard);
        if gone {
            let _ = self.tx.send(DiscoveryEvent::Expired {
                node_id: node_id.to_string(),
            });
        }
    }

    /// Withdraw the tailnet's view of a peer.
    pub async fn expire_peer(&self, node_id: &str) {
        self.expire_from(node_id, DiscoverySource::Tailnet).await;
    }
```

Update `current_peers` to merge every source's addresses into one `PeerInfo`.
Report the most direct source when a peer is visible on several, so the UI
shows "direct" rather than "tailnet" for a device in the same room:

```rust
    async fn current_peers(&self) -> Vec<PeerInfo> {
        let guard = self.known.read().await;
        let mut v: Vec<PeerInfo> = guard
            .iter()
            .map(|(node_id, by_source)| {
                let mut addrs: Vec<String> =
                    by_source.values().flatten().cloned().collect();
                addrs.sort();
                addrs.dedup();
                // Mdns < Manual < Tailnet in directness.
                let source = if by_source.contains_key(&DiscoverySource::Mdns) {
                    DiscoverySource::Mdns
                } else if by_source.contains_key(&DiscoverySource::Manual) {
                    DiscoverySource::Manual
                } else {
                    DiscoverySource::Tailnet
                };
                PeerInfo {
                    node_id: node_id.clone(),
                    addrs,
                    source,
                }
            })
            .collect();
        v.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        v
    }
```

In `spawn_ingest`, the mDNS loop must now use the source-aware calls. Replace
its `should_emit` block with `record_peer(info)` on `Discovered`, and its
`known.write().await.remove(&node_id)` with
`expire_from(&node_id, DiscoverySource::Mdns)` on `Expired`. `spawn_ingest`
holds clones of `tx` and `known` rather than `self`; give it a
`MeshDiscovery` clone instead so it can call these methods.

Also update the existing `tailnet_peers_are_recorded_and_expired` test from
Task 3, whose `expire_peer` now means "expire the tailnet path" — its
assertions still hold, since that test only ever uses one source.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test -p link-core --offline --lib iroh_adapter`
Expected: PASS, including both new tests.

- [ ] **Step 5: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --no-run
```

- [ ] **Step 6: Commit**

```bash
git add crates/link-core/src/iroh_adapter.rs crates/link-types/src/lib.rs
git commit -m "Let a peer be visible on the LAN and the tailnet at once

Discovery keyed one PeerInfo per node id, so two sources shared one slot: a
device seen on both paths churned events, and losing either path made it
vanish from the device list while still reachable on the other.

Keyed by source now. A peer expires only when no source can see it, and
current_peers merges every path's addresses, reporting the most direct
source so a device in the same room still reads as direct."
```

---

### Task 5: The bridge

Wires status, beacon, and sweep into one controllable unit, and hangs it off `LinkNode`.

**Files:**
- Modify: `crates/link-core/src/tailnet/mod.rs` (add `TailnetBridge`)
- Modify: `crates/link-core/src/lib.rs:92-127` (add `tailnet` to `LinkNode`, start it in `start`, stop it in `shutdown`)

**Interfaces:**
- Consumes: everything from Tasks 1-4.
- Produces: `TailnetBridge::new(...)`, `TailnetBridge::enable()`, `TailnetBridge::disable()`, `TailnetBridge::availability() -> TailnetAvailability`, `TailnetAvailability`.

- [ ] **Step 1: Write the failing tests**

Append to `crates/link-core/src/tailnet/mod.rs`:

```rust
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
        let b = bridge(TailnetStatus::Running(TailnetView::default()));
        assert!(!b.is_enabled().await);
    }

    #[tokio::test]
    async fn availability_reports_a_missing_binary() {
        let b = bridge(TailnetStatus::NotInstalled);
        assert_eq!(b.availability().await, TailnetAvailability::NotInstalled);
    }

    #[tokio::test]
    async fn availability_reports_the_backend_reason() {
        let b = bridge(TailnetStatus::Inactive { reason: "NeedsLogin".into() });
        assert_eq!(
            b.availability().await,
            TailnetAvailability::Inactive { reason: "NeedsLogin".into() }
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
        let b = bridge(TailnetStatus::Running(view));
        assert_eq!(b.availability().await, TailnetAvailability::Available { peers: 1 });
    }

    #[tokio::test]
    async fn enabling_then_disabling_leaves_no_beacon_bound() {
        let view = TailnetView {
            self_addrs: vec!["127.0.0.1".parse().unwrap()],
            peers: vec![],
        };
        let b = bridge(TailnetStatus::Running(view));
        b.enable().await.unwrap();
        assert!(b.is_enabled().await);
        b.disable().await;
        assert!(!b.is_enabled().await);
    }

    #[tokio::test]
    async fn enabling_without_a_tailnet_is_an_error_not_a_panic() {
        let b = bridge(TailnetStatus::NotInstalled);
        assert!(b.enable().await.is_err());
        assert!(!b.is_enabled().await);
    }
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test -p link-core --offline --lib tailnet::tests`
Expected: FAIL — `TailnetBridge` and `TailnetAvailability` undefined.

- [ ] **Step 3: Implement the bridge**

Append to `crates/link-core/src/tailnet/mod.rs`, above the test module:

```rust
use std::sync::Arc;

use anyhow::{bail, Result};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;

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

        // Refuse rather than start a loop that can never do anything.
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
            let mut beacon: Option<Beacon> = None;
            let mut bound_ip: Option<std::net::IpAddr> = None;

            loop {
                if let TailnetStatus::Running(view) = source.status().await {
                    if let Some(ip) = view.preferred_self_addr() {
                        if bound_ip != Some(ip) {
                            match Beacon::bind(SocketAddr::new(ip, BEACON_PORT), identity.clone())
                                .await
                            {
                                Ok(b) => {
                                    beacon = Some(b);
                                    bound_ip = Some(ip);
                                }
                                Err(err) => {
                                    // We can still discover others; they
                                    // just cannot discover us.
                                    tracing::warn!(%err, "could not bind the tailnet beacon");
                                    beacon = None;
                                    bound_ip = None;
                                }
                            }
                        }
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
        self.state.lock().await.retract_all();
        if was_running {
            tracing::info!("tailnet bridge disabled");
        }
    }
}
```

- [ ] **Step 4: Wire the bridge into `LinkNode`**

In `crates/link-core/src/lib.rs`, add the field to the struct at line 92:

```rust
    pub tailnet: std::sync::Arc<tailnet::TailnetBridge>,
```

In `LinkNode::start`, after the `mesh` line (line 111):

```rust
        let quic_port = mesh
            .bound_quic_port()
            .unwrap_or(0);
        let tailnet = std::sync::Arc::new(tailnet::TailnetBridge::new(
            std::sync::Arc::new(tailnet::status::TailscaleCli::discover()),
            mesh.address_sink(),
            tailnet::beacon::BeaconIdentity {
                endpoint_id: identity.node_id_string(),
                alias: config.alias.clone().unwrap_or_else(|| "unnamed-device".into()),
                fingerprint: identity.fingerprint(),
                // Filled in by the bridge once it knows our tailnet address.
                quic_addrs: vec![format!("0.0.0.0:{quic_port}")],
            },
        ));
```

Add `tailnet` to the `Ok(Self { ... })` block. In `shutdown`, before `mesh.shutdown()`:

```rust
        tailnet.disable().await;
```

Add the port accessor to `IrohMesh` in `iroh_adapter.rs`:

```rust
    /// The UDP port our QUIC endpoint bound. The beacon advertises this
    /// alongside our tailnet address, so no port pinning is needed.
    pub fn bound_quic_port(&self) -> Option<u16> {
        self.endpoint
            .bound_sockets()
            .iter()
            .find(|a| a.is_ipv4())
            .or_else(|| self.endpoint.bound_sockets().first())
            .map(|a| a.port())
    }
```

The beacon's advertised address is rewritten to the real tailnet IP inside the loop: in `TailnetBridge::enable`, before `Beacon::bind`, replace the identity's `quic_addrs`:

```rust
                            let mut announced = identity.clone();
                            announced.quic_addrs = identity
                                .quic_addrs
                                .iter()
                                .filter_map(|s| s.parse::<SocketAddr>().ok())
                                .map(|a| SocketAddr::new(ip, a.port()).to_string())
                                .collect();
```

and pass `announced` to `Beacon::bind` instead of `identity.clone()`.

If `Config` has no `alias` field, add `pub alias: Option<String>` to it with `None` in its `Default`, and set it from the daemon's existing `--alias` argument.

- [ ] **Step 5: Run the tests to verify they pass**

Run: `cargo test -p link-core --offline --lib tailnet`
Expected: PASS — all of Tasks 1, 2, 4, and 5's tests.

- [ ] **Step 6: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --no-run
```

- [ ] **Step 7: Commit**

```bash
git add crates/link-core/src
git commit -m "Add the tailnet bridge

Ties status, beacon and sweep into one unit hanging off LinkNode. Off until
enabled: detecting a tailnet does not mean using it."
```

---

### Task 6: CLI surface

ADR-8 says every capability lands in the CLI before any UI.

**Files:**
- Modify: `crates/link-cli/src/main.rs:34-74` (add the `Tailnet` command and its handler)

**Interfaces:**
- Consumes: `TailnetBridge::availability`, `TailnetBridge::enable`, `TailnetBridge::disable`, `TailnetAvailability`, `DiscoverySource::Tailnet`.
- Produces: nothing consumed by later tasks.

- [ ] **Step 1: Add the command**

In the `Command` enum, after the `Trust` variant:

```rust
    /// Inspect and control the Tailscale bridge.
    Tailnet {
        #[command(subcommand)]
        action: TailnetAction,
    },
```

And beside the existing `TrustAction` enum:

```rust
#[derive(clap::Subcommand)]
enum TailnetAction {
    /// Show whether a tailnet is present and whether the bridge is on.
    Status,
    /// Start discovering and reaching peers over the tailnet.
    Enable,
    /// Stop. Closes the beacon and withdraws tailnet addresses.
    Disable,
}
```

- [ ] **Step 2: Implement the handler**

In the command `match`, add:

```rust
        Command::Tailnet { action } => {
            let node = LinkNode::start(config).await?;
            match action {
                TailnetAction::Status => match node.tailnet.availability().await {
                    TailnetAvailability::NotInstalled => {
                        println!("Tailscale is not installed on this device.");
                        println!("Install it from https://tailscale.com/download to reach devices on other networks.");
                    }
                    TailnetAvailability::Inactive { reason } => {
                        println!("Tailscale is installed but not ready ({reason}).");
                        println!("Run `tailscale up` and log in, then try again.");
                    }
                    TailnetAvailability::Available { peers } => {
                        let on = node.tailnet.is_enabled().await;
                        println!(
                            "Tailscale is running with {peers} online device(s). Bridge is {}.",
                            if on { "ON" } else { "OFF" }
                        );
                    }
                },
                TailnetAction::Enable => {
                    node.tailnet.enable().await?;
                    println!("Tailnet bridge enabled. Peers on your tailnet will appear in `link peers`.");
                }
                TailnetAction::Disable => {
                    node.tailnet.disable().await;
                    println!("Tailnet bridge disabled.");
                }
            }
            node.shutdown().await?;
        }
```

Import `link_core::tailnet::TailnetAvailability` at the top.

- [ ] **Step 3: Show the discovery source in `link peers`**

Find where `link peers` prints a `PeerInfo` and add the source, so a user can tell a LAN peer from a tailnet peer:

```rust
    let via = match peer.source {
        DiscoverySource::Mdns => "lan",
        DiscoverySource::Manual => "manual",
        DiscoverySource::Tailnet => "tailnet",
    };
    println!("{}  {}  via {via}", peer.node_id, peer.addrs.join(", "));
```

- [ ] **Step 4: Verify by hand**

```bash
cargo run -p link-cli --offline -- tailnet status
```
Expected on a machine with Tailscale stopped: "Tailscale is installed but not ready (Stopped)." followed by the `tailscale up` hint.

- [ ] **Step 5: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --no-run
```

- [ ] **Step 6: Commit**

```bash
git add crates/link-cli/src/main.rs
git commit -m "Add link tailnet to the CLI

Per ADR-8 the capability reaches the CLI before any UI. link peers now shows
whether a device was found on the LAN or over the tailnet."
```

---

### Task 7: Daemon settings and discovery wiring

Surfaces the bridge through the loopback API, and turns sweep outcomes into discovery events.

**Files:**
- Modify: `crates/link-daemon/src/api.rs:41-53` (add `tailnet_enabled` to `Settings`)
- Modify: `crates/link-daemon/src/api.rs:307-316` (handle the new setting in `set_setting`)
- Modify: `crates/link-daemon/src/api.rs:151-171` (add `GET /v1/ui/tailnet_status`)
- Modify: `crates/link-daemon/src/main.rs` (register the outcome callback)

**Interfaces:**
- Consumes: `TailnetBridge`, `TailnetAvailability`, `SweepOutcome`, `MeshDiscovery::record_tailnet_peer`, `MeshDiscovery::expire_peer`.
- Produces: nothing consumed by later tasks.

- [ ] **Step 1: Write the failing test**

Append to the test module in `crates/link-daemon/src/api.rs`:

```rust
#[test]
fn tailnet_is_off_by_default() {
    // Detecting a tailnet must never mean using it.
    assert!(!Settings::default().tailnet_enabled);
}
```

- [ ] **Step 2: Run it to verify it fails**

Run: `cargo test -p link-daemon --offline --lib tailnet_is_off_by_default`
Expected: FAIL — no field `tailnet_enabled`.

- [ ] **Step 3: Add the setting**

In `Settings` (line 41):

```rust
struct Settings {
    sync_catalog: bool,
    watch_folder: bool,
    auto_accept_safe: bool,
    /// Reach peers over the user's Tailscale network. Off until the user
    /// turns it on: widening reachability is a deliberate act.
    tailnet_enabled: bool,
}
```

In `Default` (line 47), add `tailnet_enabled: false,`.

In `set_setting` (line 313), add the arm — and act on it, rather than only recording it:

```rust
        "tailnet_enabled" => {
            settings.tailnet_enabled = req.value;
            let bridge = state.tailnet.clone();
            let enable = req.value;
            drop(settings); // do not hold the lock across an await
            if enable {
                if let Err(err) = bridge.enable().await {
                    return (StatusCode::BAD_REQUEST, err.to_string()).into_response();
                }
            } else {
                bridge.disable().await;
            }
        }
```

Add `tailnet: Arc<TailnetBridge>` to `ApiState` (line 23) and populate it where `ApiState` is constructed.

- [ ] **Step 4: Add the status route**

Register in `router` (line 164 area):

```rust
        .route("/v1/ui/tailnet_status", get(tailnet_status))
```

And the handler:

```rust
/// What the Settings pane shows about the bridge.
async fn tailnet_status(State(state): State<ApiState>) -> Json<serde_json::Value> {
    let availability = state.tailnet.availability().await;
    let enabled = state.tailnet.is_enabled().await;
    Json(serde_json::json!({
        "availability": availability,
        "enabled": enabled,
    }))
}
```

Add `"tailnet_status"` to the route-name list at line 129 and its assertion at line 499 if that list enumerates UI routes.

- [ ] **Step 5: Turn sweep outcomes into discovery events**

In `crates/link-daemon/src/main.rs`, after the node starts and before serving:

```rust
    // Tailnet peers must appear in the same device list as LAN peers.
    let discovery = node.mesh.mesh_discovery();
    node.tailnet
        .on_outcome(std::sync::Arc::new(move |outcome| {
            let discovery = discovery.clone();
            tokio::spawn(async move {
                match outcome {
                    SweepOutcome::Seen(identity, ip) => {
                        discovery
                            .record_tailnet_peer(PeerInfo {
                                node_id: identity.endpoint_id,
                                addrs: identity.quic_addrs,
                                source: DiscoverySource::Tailnet,
                            })
                            .await;
                        tracing::debug!(%ip, "tailnet peer seen");
                    }
                    SweepOutcome::Expired(node_id) => {
                        discovery.expire_peer(&node_id).await;
                    }
                }
            });
        }))
        .await;
```

- [ ] **Step 6: Run the tests to verify they pass**

Run: `cargo test -p link-daemon --offline --lib`
Expected: PASS.

- [ ] **Step 7: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --no-run
```

- [ ] **Step 8: Commit**

```bash
git add crates/link-daemon/src
git commit -m "Surface the tailnet bridge through the daemon API

Off by default, with a status route for Settings. Sweep outcomes become
ordinary discovery events, so tailnet peers appear in the same device list
as LAN peers."
```

---

### Task 8: Integration test

Proves the whole path end to end without needing a real tailnet.

**Files:**
- Create: `crates/link-core/tests/m5_tailnet.rs`
- Read first: `crates/link-core/tests/common/mod.rs`, `crates/link-core/tests/m1_pairing.rs` (follow their two-node harness exactly)

**Interfaces:**
- Consumes: everything above.
- Produces: nothing.

- [ ] **Step 1: Read the existing harness**

Run: `cat crates/link-core/tests/common/mod.rs crates/link-core/tests/m1_pairing.rs`
Match its node setup, temp-dir handling, and shutdown pattern. Do not invent a new harness.

- [ ] **Step 2: Write the test**

Create `crates/link-core/tests/m5_tailnet.rs`:

```rust
//! The tailnet bridge, end to end, with a fixture status source standing in
//! for a real tailnet. Two nodes on loopback discover each other through
//! their beacons, pair, and exchange a private-safe catalog.

mod common;

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use link_core::tailnet::status::{StatusSource, TailnetPeer, TailnetStatus, TailnetView};
use link_core::tailnet::sweep::{SweepOutcome, SweepState};
use link_core::tailnet::AddressSink;

/// A status source that reports one peer at a caller-chosen address.
struct FixtureTailnet {
    peer_ip: IpAddr,
}

#[async_trait]
impl StatusSource for FixtureTailnet {
    async fn status(&self) -> TailnetStatus {
        TailnetStatus::Running(TailnetView {
            self_addrs: vec!["127.0.0.1".parse().unwrap()],
            peers: vec![TailnetPeer {
                hostname: "peer".into(),
                addrs: vec![self.peer_ip],
            }],
        })
    }
}

#[derive(Default)]
struct CapturingSink {
    published: Mutex<Vec<(String, Vec<SocketAddr>)>>,
}

impl AddressSink for CapturingSink {
    fn publish(&self, node_id: &str, addrs: Vec<SocketAddr>) {
        self.published
            .lock()
            .unwrap()
            .push((node_id.to_string(), addrs));
    }
    fn retract(&self, _: &str) {}
}

/// Node B serves a beacon; node A sweeps, learns B's endpoint id and QUIC
/// address, and can then dial it exactly as if it had come from mDNS.
#[tokio::test]
async fn a_node_discovers_a_peer_through_its_beacon() {
    let node_b = common::spawn_node("node-b").await;
    let b_id = node_b.identity.node_id_string();
    let b_port = node_b.mesh.bound_quic_port().unwrap();

    let beacon = link_core::tailnet::beacon::Beacon::bind(
        "127.0.0.1:0".parse().unwrap(),
        link_core::tailnet::beacon::BeaconIdentity {
            endpoint_id: b_id.clone(),
            alias: "node-b".into(),
            fingerprint: node_b.identity.fingerprint(),
            quic_addrs: vec![format!("127.0.0.1:{b_port}")],
        },
    )
    .await
    .unwrap();

    let sink = Arc::new(CapturingSink::default());
    let mut state = SweepState::with_port(sink.clone(), beacon.local_addr().port());
    let source = FixtureTailnet {
        peer_ip: "127.0.0.1".parse().unwrap(),
    };

    let TailnetStatus::Running(view) = source.status().await else {
        panic!("fixture must be running");
    };
    let outcomes = state.sweep_once(&view).await;

    assert_eq!(outcomes.len(), 1, "the beacon should have been found");
    let published = sink.published.lock().unwrap();
    assert_eq!(published[0].0, b_id, "we learned node B's endpoint id");
    assert_eq!(
        published[0].1,
        vec![format!("127.0.0.1:{b_port}").parse::<SocketAddr>().unwrap()],
        "and the QUIC address to reach it on"
    );
    drop(published);

    node_b.shutdown().await.unwrap();
}

/// An unpaired tailnet member is refused, exactly like an unpaired device
/// on a LAN. Being on the tailnet is reachability, never trust.
#[tokio::test]
async fn a_discovered_but_unpaired_peer_is_still_refused() {
    let node_a = common::spawn_node("node-a").await;
    let node_b = common::spawn_node("node-b").await;
    let b_id = node_b.identity.node_id_string();

    // Publish B's real address into A's transport, skipping discovery.
    node_a
        .mesh
        .address_sink()
        .publish(&b_id, vec![format!("127.0.0.1:{}", node_b.mesh.bound_quic_port().unwrap())
            .parse()
            .unwrap()]);

    // Reachable now, but not paired — the dial must still be refused.
    let result = node_a.mesh.open(&b_id, link_core::alpn::SYNC).await;
    assert!(
        result.is_err(),
        "reachability must not imply trust: an unpaired peer stays refused"
    );

    node_a.shutdown().await.unwrap();
    node_b.shutdown().await.unwrap();
}
```

If `common::spawn_node` has a different name or signature, adapt to it — do not change the harness.

- [ ] **Step 3: Add the disable-clears-the-device-list test**

`SweepState::retract_all` returns the peers it withdrew and
`TailnetBridge::disable` emits an `Expired` for each, so turning the bridge
off does not leave unreachable devices on screen. That plumbing is not unit
tested — a bridge-level test would need both our beacon and a fixture peer's
on the fixed port 9485. Cover it here instead:

```rust
/// Disabling the bridge must clear the device list, not just stop dialling.
/// A device left on screen after its address is withdrawn invites a click
/// that can only fail.
#[tokio::test]
async fn disabling_the_bridge_expires_its_peers() {
    use std::sync::Mutex;
    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let expired: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    let node_b = common::spawn_node("node-b").await;
    let b_id = node_b.identity.node_id_string();
    let b_port = node_b.mesh.bound_quic_port().unwrap();

    // Stand a peer beacon up on the port the bridge will actually query.
    let beacon = link_core::tailnet::beacon::Beacon::bind(
        format!("127.0.0.1:{}", link_core::tailnet::beacon::BEACON_PORT)
            .parse()
            .unwrap(),
        link_core::tailnet::beacon::BeaconIdentity {
            endpoint_id: b_id.clone(),
            alias: "node-b".into(),
            fingerprint: node_b.identity.fingerprint(),
            quic_addrs: vec![format!("127.0.0.1:{b_port}")],
        },
    )
    .await
    .expect("port 9485 must be free for this test");

    let bridge = Arc::new(link_core::tailnet::TailnetBridge::new(
        Arc::new(FixtureTailnet { peer_ip: "127.0.0.1".parse().unwrap() }),
        Arc::new(CapturingSink::default()),
        link_core::tailnet::beacon::BeaconIdentity {
            endpoint_id: "self".into(),
            alias: "node-a".into(),
            fingerprint: "0000-0000-0000".into(),
            quic_addrs: vec!["127.0.0.1:1".into()],
        },
    ));
    let (s, e) = (seen.clone(), expired.clone());
    bridge
        .on_outcome(Arc::new(move |outcome| match outcome {
            SweepOutcome::Seen(id, _) => s.lock().unwrap().push(id.endpoint_id),
            SweepOutcome::Expired(id) => e.lock().unwrap().push(id),
        }))
        .await;

    // `enable` binds our own beacon on 9485 too, which the peer beacon
    // already holds; the bridge tolerates that and still sweeps.
    let _ = bridge.enable().await;
    for _ in 0..50 {
        if !seen.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(seen.lock().unwrap().as_slice(), [b_id.clone()], "peer discovered");

    bridge.disable().await;
    assert_eq!(
        expired.lock().unwrap().as_slice(),
        [b_id],
        "disabling must expire the peer, not merely stop dialling it"
    );

    drop(beacon);
    node_b.shutdown().await.unwrap();
}
```

This test needs TCP port 9485. If it is occupied, the test fails loudly at
`Beacon::bind` rather than silently passing — which is the correct outcome.

- [ ] **Step 4: Run the tests**

Run: `cargo test -p link-core --offline --test m5_tailnet -- --test-threads=1`
Expected: PASS, 3 tests.

If a run hangs at teardown, check for `RtWrapper::drop` in a process sample before diagnosing it as a bridge bug — that is ADR-9, a known upstream iroh-blobs issue, not something to fix here.

- [ ] **Step 5: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --bins
cargo test --workspace --offline --no-run
```

- [ ] **Step 6: Commit**

```bash
git add crates/link-core/tests/m5_tailnet.rs
git commit -m "Add the tailnet integration test

A fixture status source stands in for a real tailnet, so the whole path is
testable on one machine. Includes the invariant that matters most: a
discovered but unpaired peer is still refused."
```

---

### Task 9: Documentation

**Files:**
- Modify: `docs/DECISIONS.md` (append ADR-10)
- Modify: `docs/ROADMAP.md` (add M5, and correct the out-of-scope note)
- Modify: `docs/UI_CONTRACT.md` (document the new route and setting)

- [ ] **Step 1: Add ADR-10**

Append to `docs/DECISIONS.md`:

```markdown
## ADR-10 — Tailscale as a reachability provider, never a trust provider
**Status:** accepted for M5.

mDNS stops at the subnet boundary, and the roadmap ruled out a global relay
because it means depending on someone else's server. Tailscale resolves that
tension: it is a WireGuard overlay the *user* already owns, so bridging over
it extends reach without MneLINK adding infrastructure of its own.

The bridge supplies **reachability only**. A device on the tailnet that has
not paired gets exactly what an unpaired device on a café LAN gets: nothing.
Pairing still requires mutual fingerprint confirmation, `open()` still
refuses untrusted dials, the accept loop still drops untrusted connections
outside the pairing ALPN, and the visibility ladder is unchanged — there is
no LAN-only tier, so `sync/filter.rs` was not touched.

Consequences:

- Discovery needs an identity beacon. iroh cannot dial a bare IP:
  `EndpointAddr` requires an `EndpointId`, because the peer's public key is
  pinned into TLS verification. An unknown peer therefore cannot be found by
  probing. The beacon publishes exactly what mDNS already broadcasts
  unauthenticated to every LAN we join — endpoint id, alias, fingerprint,
  socket addresses — to a smaller, authenticated set of devices.
- The beacon is hand-rolled over `tokio::net` rather than built on axum, so
  that "this listener can never serve anything but identity" is structural
  rather than a test that can regress.
- The loopback API is never bound to a tailnet address. This is an
  invariant, not a default.
- **The honest tradeoff:** Tailscale's coordination server learns device
  metadata — which devices exist, when they are online — and DERP relays may
  carry encrypted packets when no direct path can be established. MneLINK
  adds no server of its own and cannot reach anything through Tailscale's
  infrastructure without the user's own account. Users wanting the
  coordination plane self-hosted can run Headscale, which works here
  unmodified: same CLI, same JSON.
- The bridge is opt-in. Detecting a tailnet does not mean using it.
- Zero new dependencies: `MemoryLookup` ships with iroh, status comes from a
  subprocess, the beacon uses `tokio::net`.
```

- [ ] **Step 2: Add M5 to the roadmap**

Append to `docs/ROADMAP.md`, before "Out of scope":

```markdown
## M5 — Tailnet bridge

- `tailscale status --json` as a peer source behind the `StatusSource` trait.
- An identity beacon bound to this device's tailnet address, serving one
  read-only document and nothing else.
- Tailnet-learned addresses reach iroh through `MemoryLookup`, so dialling
  and pairing are unchanged.
- Opt-in, surfaced in Settings and through `link tailnet`.

**Accepted when:** two machines on different physical networks, joined to
one tailnet, discover each other, pair with fingerprint confirmation,
transfer a file, and converge their catalogs; a `private` entry still never
crosses; an unpaired tailnet member is refused at both accept and dial.
```

Then correct the out-of-scope section, which currently rules this out. Change:

```markdown
- Global internet relay / NAT hole-punching without local network access.
```

to:

```markdown
- A MneLINK-operated internet relay, or NAT hole-punching through one.
  Cross-network reach comes from the user's own overlay instead (M5, ADR-10).
```

- [ ] **Step 3: Document the API surface**

Add to `docs/UI_CONTRACT.md`, alongside the other `/v1/ui/` routes:

```markdown
### `GET /v1/ui/tailnet_status`

```json
{ "availability": { "state": "available", "peers": 3 }, "enabled": false }
```

`availability.state` is one of `not-installed`, `inactive` (with a `reason`
carrying Tailscale's own backend state, e.g. `NeedsLogin`), or `available`
(with `peers`, the count of online tailnet devices — not the count running
MneLINK, which is only known after a sweep).

### `tailnet_enabled` setting

`POST /v1/ui/set_setting` with `{"key":"tailnet_enabled","value":true}`
starts the bridge, and `false` stops it. Defaults to `false`: detecting a
tailnet never means using it. Returns 400 with an explanation when Tailscale
is absent or not logged in.
```

- [ ] **Step 4: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --no-run
```

- [ ] **Step 5: Commit**

```bash
git add docs/
git commit -m "Document the tailnet bridge

ADR-10 records why Tailscale supplies reachability and never trust, and
states the coordination-server tradeoff plainly rather than burying it."
```

---

## Manual acceptance (human, not agent)

These need two real machines and cannot be automated here.

1. On both machines: `tailscale up`, confirm `tailscale status` lists the other.
2. On both: `cargo run -p link-cli --offline -- tailnet status` → "Tailscale is running with N online device(s). Bridge is OFF."
3. On both: `link tailnet enable`.
4. On one: `link peers --watch` → the other appears within ~30 s, marked `via tailnet`.
5. Pair them; confirm the same fingerprint on both screens.
6. `link send <file> <alias>` → arrives.
7. Push a `private` entry on A; confirm it never appears in B's catalog.
8. Move one machine to a different physical network; repeat steps 4-6.
9. `link tailnet disable` on one → it disappears from the other's peer list within ~90 s.
