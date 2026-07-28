# Tailnet bridge — reaching paired devices across networks

**Status:** approved, ready for planning
**Date:** 2026-07-28

MneLINK today finds peers with mDNS, which stops at the subnet boundary.
Two devices in different buildings cannot see each other, and the roadmap
lists global relay and NAT traversal as out of scope for v1 — deliberately,
because both mean depending on someone else's server.

Tailscale resolves that tension. It is a WireGuard overlay **the user
already owns**: MneLINK adds no server of its own, and the tailnet is
authenticated, encrypted, and administered by the person using it. Bridging
over it extends reach without weakening the sovereignty claim.

## 1. What this is, and is not

Tailscale supplies **reachability**. It supplies no trust.

A device on your tailnet that has not paired with MneLINK gets exactly what
an unpaired device on your café's wifi gets: nothing. Pairing still requires
mutual fingerprint confirmation, `open()` still refuses to dial untrusted
peers, and the accept loop still drops untrusted connections outside the
pairing ALPN. None of that code changes.

### Decisions taken during design

- **Discovery parity.** The tailnet behaves like a LAN — peers appear in the
  same device list and pair the same way. A device bought while travelling
  can join without ever touching the home network.
- **Trust stays per-device.** No LAN-only visibility tier. `safe`,
  `mesh-locked`, and `private` behave identically on both paths, so
  `sync/filter.rs` is untouched. The tailnet is not a weaker channel than a
  LAN — it is end-to-end encrypted WireGuard carrying end-to-end encrypted
  QUIC. If anything it is stronger.
- **Opt-in.** A detected tailnet is surfaced in Settings and stays off until
  enabled. Silently widening reachability from one room to anywhere the
  tailnet goes is exactly the kind of change this product makes deliberate.

### Non-goals

- Binding the loopback API to the tailnet. `127.0.0.1:9482` stays loopback.
  This is a hard invariant, not a default.
- Tailscale ACL management, auth-key handling, or embedding `tsnet`.
- Ticket-based pairing (`link invite` / `link join`). Deferred, not
  rejected — `Endpoint::connect` already accepts explicit addresses, so it
  can be added later without rework.
- Headscale support as a feature. It works for free: same CLI, same JSON.
  Documented, not built.

## 2. The constraint that shaped the design

You cannot dial a bare IP address in iroh. `EndpointAddr` requires an
`EndpointId`, because iroh pins the peer's public key into TLS verification.
So "sweep the tailnet and see who answers" is not expressible — an unknown
`EndpointId` cannot be learned by probing. Something must announce it, the
way mDNS announces it on a LAN.

Hence the identity beacon. The alternative, iroh's `pkarr` DHT publishing,
would remove the beacon but publish addressing data to a public distributed
hash table — trading the sovereignty story for convenience.

## 3. Architecture

A new `link-core/src/tailnet/` module plus one registration line in
`iroh_adapter.rs`.

ADR-5 holds. `MemoryLookup` (`iroh::address_lookup::memory`) is an iroh
type, so it never leaves the adapter. The tailnet module publishes through
a local trait instead and imports no iroh at all:

```rust
pub trait AddressSink: Send + Sync {
    fn publish(&self, node_id: &str, addrs: Vec<SocketAddr>);
    fn retract(&self, node_id: &str);
}
```

`iroh_adapter.rs` implements `AddressSink` over `MemoryLookup`, registered
alongside the existing mDNS lookup via `.address_lookup(...)`.

**The feature adds no dependencies.** `MemoryLookup` ships with iroh, the
status source is a subprocess, and the beacon uses `tokio::net`. This
matters: the build environment is offline.

Inbound needs no change either — the endpoint already binds `0.0.0.0`, so
the Tailscale `utun` interface is covered.

### Components

| File | Purpose | Depends on |
|---|---|---|
| `tailnet/status.rs` | Locate the `tailscale` binary, run `status --json`, parse into `TailnetSelf` / `TailnetPeer`. | subprocess |
| `tailnet/beacon.rs` | Serve *and* fetch the identity document. | `tokio::net` |
| `tailnet/sweep.rs` | status → fetch peers' beacons → `AddressSink` + `DiscoveryEvent`. | the two above |
| `tailnet/mod.rs` | `TailnetBridge::spawn`, enable/disable, wiring. | — |

Binary lookup order: `$PATH`, then `/usr/local/bin/tailscale`, then
`/Applications/Tailscale.app/Contents/MacOS/Tailscale` (the App Store build
does not add itself to `PATH`).

### The beacon is hand-rolled, not axum

Roughly 40 lines over `tokio::net::TcpListener`: read the request line,
match exactly one path, write a fixed JSON body, close.

This is deliberate. The property we need is *this listener can never serve
anything but identity*. With a router that is a test somebody can regress;
with a responder that has no routing table it is structural. It also keeps
`link-core` free of axum.

It binds **to the tailnet address specifically** — never `0.0.0.0` — on TCP
**9485**. 9482 and 9483 are daemon API ports; reusing either invites
conflating the beacon with the API.

```json
{ "endpoint_id": "...", "alias": "MacBook Air", "fingerprint": "7878-db70-b06c",
  "quic_addrs": ["100.101.102.103:41641"] }
```

QUIC needs no pinned port: the beacon reports whatever port the endpoint
actually bound, so iroh keeps choosing freely.

### Changes outside the module

- `link-types`: a `Tailnet` variant on `DiscoverySource`. Additive; lets the
  UI distinguish "via tailnet" from "direct".
- Settings: a `tailnet_enabled` flag, default `false`, through the existing
  `get_settings` / `set_setting` routes.
- `link-cli`: `link tailnet status | enable | disable`, and `link peers`
  showing the discovery source. Per ADR-8, the CLI gets this before the UI.

Because the bridge lives in `link-core`, the CLI, the daemon, and the Tauri
shell all receive it at once.

## 4. Data flow

**Enable.** The user turns on `tailnet_enabled`; `TailnetBridge` starts the
sweep loop and runs one sweep immediately.

**Each sweep** (every 30 s):

1. Run `tailscale status --json`, 5 s timeout, killed on expiry.
2. Unavailable, stopped, or logged out → record the reason for Settings,
   sleep. Not an error.
3. Read our own tailnet IP. If it changed since the last sweep — roaming,
   or Tailscale restarting — rebind the beacon.
4. For each peer marked online, `GET http://<peer-ip>:9485/identity`, 2 s
   timeout, at most 8 concurrently.
5. Discard non-responders and malformed replies silently; they are mostly
   tailnet devices that simply do not run MneLINK.
6. For each valid reply: `sink.publish(...)` and emit
   `DiscoveryEvent::Seen(PeerInfo { source: Tailnet, .. })`.
7. Peers missing three consecutive sweeps: `sink.retract(...)` and
   `DiscoveryEvent::Expired`.

**Pairing and dialling are unchanged.** The user picks a device and pairs
with fingerprint confirmation; `open()` checks trust and calls
`endpoint.connect(EndpointId)`, and iroh resolves the address through
whichever lookup has one.

A device reachable on both paths gets addresses from mDNS *and* the beacon.
iroh tries all of them and the LAN path wins on latency by itself — no
special-casing, and a laptop that walks in the front door transitions with
no reconnection logic of ours.

## 5. Failure handling

| Condition | Behaviour |
|---|---|
| `tailscale` binary absent | Settings shows "Tailscale not detected". No retries, no log spam. |
| Daemon stopped or logged out | Same, with the reason from `status --json`. Sweep keeps polling at its normal interval. |
| `tailscale status` hangs | 5 s timeout, child killed, sweep continues. |
| Peer beacon unreachable | Skipped this sweep. Retracted after three consecutive misses. |
| Beacon reply malformed or oversized | Discarded. Request lines are length-capped. |
| Our tailnet IP changes | Detected next sweep; beacon rebinds. |
| Beacon bind fails (port in use) | Logged once, retried next sweep. Discovery of *us* is degraded; we still discover others. |
| `tailnet_enabled` turned off | Sweep stops, beacon closes, all tailnet-sourced addresses retracted. |

## 6. Security analysis

**What the beacon exposes:** an endpoint id (a public key), an alias, a
fingerprint (derived from that public key), and QUIC socket addresses.

**Why that is acceptable:** mDNS already broadcasts precisely this to every
device on every LAN we join, unauthenticated, including public wifi. A
tailnet is a smaller set of devices the user personally authorized. The
beacon is strictly less exposure than what already ships.

**What it does not expose:** catalog entries, blobs, settings, or any API
surface. Structurally, not by policy — there is no routing table.

**What does not change:** the trust store, the pairing handshake, the
untrusted-dial refusal, the accept-loop drop, and the visibility ladder.

**The honest tradeoff:** Tailscale's coordination server learns device
metadata — which devices exist and when they are online — and DERP relays
may carry encrypted packets when a direct path cannot be established.
MneLINK adds no server of its own and cannot reach anything through
Tailscale's infrastructure without the user's own account. Users who want
the coordination plane self-hosted can run Headscale, which this design
supports without modification. This belongs in an ADR, not a footnote.

## 7. Testing

The `StatusSource` trait is injectable, so the whole bridge is testable
without a real tailnet — tests supply a fixture whose peer addresses point
at loopback beacons.

- **`status.rs`** — parse captured `status --json` output: running with
  peers, stopped, logged out, no peers, IPv6-only addresses.
- **`beacon.rs`** — serve/fetch round trip; **any path other than the
  identity path returns 404 with no body**; oversized and malformed request
  lines rejected. The containment test is the important one here, and it is
  this feature's analogue of the private-entry leak test.
- **`sweep.rs`** — publish on discovery, retract after three misses,
  rebind on IP change, no panic when the status source is unavailable.
- **`m5_tailnet.rs`** integration — two nodes on loopback with a fixture
  status source: discover, pair, transfer a file, sync the catalog.
- **Manual acceptance** — two machines on genuinely different physical
  networks joined to one tailnet.

## 8. Acceptance criteria

1. With Tailscale absent or stopped, everything behaves exactly as today and
   Settings explains why the bridge is unavailable.
2. With a tailnet present, Settings offers to enable it and the bridge stays
   off until the user does.
3. Once enabled, two machines on different networks discover each other,
   pair with fingerprint confirmation, transfer a file, and converge their
   catalogs.
4. A `private` entry never appears on the remote catalog over the tailnet —
   the existing leak test, re-run across the bridge.
5. An unpaired tailnet member is refused at both accept and dial.
6. Requesting any non-identity path from the beacon returns 404.
7. Disabling the bridge closes the beacon and retracts every tailnet address.
8. `cargo clippy --workspace --all-targets --offline -- -D warnings` clean;
   `cargo test --workspace --offline --lib` green;
   `cargo test --workspace --offline --no-run` compiles.
