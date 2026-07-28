# M0 verification + M1 — design

**Date:** 2026-07-27
**Status:** approved, Phase 0 delegated to Codex
**Scope:** make the M0 scaffold real, then build M1 (trust & first bytes).

## Context

The M0 scaffold was committed without ever being compiled: the repo has no
`Cargo.lock` and no `target/`. A `cargo check --workspace` fails at
dependency resolution, before touching a single line of our own code:

```
package `link-core` depends on `iroh` with feature `discovery-local-network`
but `iroh` does not have that feature.
available features: default, fast-apple-datapath, metrics, platform-verifier,
                    portmapper, qlog, test-utils, tls-aws-lc-rs, tls-ring, ...
```

The cause is a version mismatch, not a typo. `link-core` is written against
the **iroh 0.9x** API but pinned to **iroh 1.0.3** (ADR-5). iroh 1.0 renamed
the discovery concept wholesale — `discovery` became `address_lookup`,
`NodeId` became `EndpointId` — and moved mDNS out of the main crate into
`iroh-mdns-address-lookup`, which iroh 1.0.3's own `src/address_lookup.rs`
points at by name.

So "verify M0" is a genuine API migration, not a tweak. It is therefore
split off as its own phase with a checkpoint, so M1 is planned against a
confirmed API rather than a guessed one.

**The good news, verified against the crate sources:** the replacement crate
exposes `MdnsAddressLookup::subscribe() -> impl Stream<Item = DiscoveryEvent>`
with `Discovered` / `Expired` variants that map onto our existing
`link_core::discovery::DiscoveryEvent` almost one-to-one. The `Discovery`
and `MeshTransport` traits, `link-types`, `link-cli`, and the UI contract all
survive the migration untouched. A complete rename wave in our single
external dependency lands in exactly one file. That is ADR-5 working as
designed, and it is directly usable in the thesis narrative.

---

## Phase 0 — iroh 1.0 migration + M0 verification

**Goal:** the scaffold builds, runs, discovers, and passes M0's acceptance
criteria from `docs/ROADMAP.md`. No new product features.

### 0.1 Workspace dependencies (`Cargo.toml`)

- `iroh = "=1.0.3"` — **remove** `features = ["discovery-local-network"]`.
  That feature does not exist on 1.0.x.
- **Add** `iroh-mdns-address-lookup = "=0.4.0"` (depends on `iroh 1.0`).
- `iroh-blobs = "=0.103.0"` — verified to depend on `iroh 1.0`; keep the pin.
  Not consumed until Phase 1.

All three stay exact-pinned per ADR-5.

### 0.2 `crates/link-core/src/identity.rs`

- `iroh::NodeId` → `EndpointId`. `NodeId` does not exist in iroh 1.0.3.
- Confirm the `SecretKey::generate` signature against the pinned source —
  the file's own `NOTE` block flags this as version-sensitive and offers two
  candidate spellings.
- The module's public surface stays string-based (`node_id_string`,
  `fingerprint_of_str`), so no consumer changes.

### 0.3 `crates/link-core/src/iroh_adapter.rs` — the migration

| Current call (0.9x) | iroh 1.0.3 replacement |
|---|---|
| `Endpoint::builder().discovery_local_network()` | build the endpoint first, then `MdnsAddressLookup::builder().build(endpoint.id())` and `endpoint.address_lookup()?.add(mdns.clone())` |
| `endpoint.discovery_stream()` | `mdns.subscribe().await` — retain the `MdnsAddressLookup` handle to call it |
| `conn.remote_node_id()` | `conn.remote_id()` |
| `NodeId::from_str(..)` | `EndpointId::from_str(..)` |
| `discovered.node_id()` | `DiscoveryEvent::Discovered { endpoint_info, .. }` |
| `discovered.node_addr().direct_addresses()` | addresses read off `EndpointInfo` |

Unchanged in shape (error types may shift): `Endpoint::builder()`,
`.secret_key()`, `.alpns()`, `.bind()`, `endpoint.accept()`,
`incoming.accept()`, `conn.open_bi()`, `endpoint.close()`.

Notes:

- The endpoint must exist before the mDNS lookup can be built (`build` takes
  an `EndpointId`), so the builder-chain form is not available. Construct,
  then register.
- `iroh_mdns_address_lookup::DiscoveryEvent` is `#[non_exhaustive]` — the
  match needs a wildcard arm.
- Set `service_name("mnelink")` explicitly — the **bare** name, with no
  underscore and no transport suffix. The crate wraps it itself, producing
  `<endpoint-id>._mnelink._udp.local`. Passing `"_mnelink._udp"` here would
  yield a broken `._mnelink._udp._udp.local`. The corresponding M4 iOS
  `NSBonjourServices` Info.plist entry is the wrapped form, `_mnelink._udp`
  (ADR-1). Desktop and iOS must agree on that wrapped string.
- The trust-gated accept loop and the outbound dial gate keep their current
  semantics exactly. Zero-trust LAN behaviour must not regress.

### 0.4 Acceptance criteria

Automated:

- `cargo build --workspace` succeeds.
- `cargo clippy --workspace -- -D warnings` is clean.
- `cargo test --workspace` passes, including the 5 existing `link-types`
  tests and 2 existing `identity` tests.
- **New** integration test in `link-core` running two in-process nodes:
  1. node A observes node B via mDNS within a generous timeout;
  2. an inbound connection from an untrusted NodeId is dropped;
  3. an inbound connection from a trusted NodeId is accepted.

  Items 2–3 automate the half of M0's stated acceptance criteria that a
  manual two-terminal demo cannot regression-guard.

Manual (per `README.md`):

- Two terminals running `link peers --watch` against separate `--data-dir`s
  log each other as `SEEN ... [unpaired]` within seconds.
- `link pair` then `link trust list` persists, and identity survives a
  restart.

### 0.5 Documentation truth-up

- `docs/DEV_SETUP.md`: replace the speculative "if either fails to compile,
  adjust to whichever variant compiles" guidance with the actual migration
  record and the three pinned versions.
- `docs/DECISIONS.md` ADR-5: record `iroh-mdns-address-lookup =0.4.0` as the
  third pinned crate, and note that iroh 1.0's rename wave was absorbed by
  `iroh_adapter.rs` alone.

### 0.6 Non-goals for Phase 0

No blob transfer, no catalog, no SQLite, no Axum, no pairing handshake, no
UI wiring. Those are Phase 1 and later. Do not "helpfully" start them.

---

## Checkpoint

Build and two-node discovery are verified before the M1 plan is written, so
M1 is specified against a confirmed API surface.

---

## Phase 1 — M1: trust & first bytes

Detailed planning happens after the checkpoint. Agreed shape:

### 1.1 Mutual pairing handshake

- New ALPN `mnelink/pair/1`, registered alongside `mnelink/sync/1`.
- This ALPN is the **single** carve-out in the accept loop's trust gate — by
  definition pairing must accept a connection from a peer that is not yet
  trusted. Everything else stays dropped before application code sees it.
  Because it is the only pre-trust path, it must be rate-limited and must
  never mutate the trust store without an explicit local confirmation.
- Responder UX is `link pair --listen`: a foreground command that waits for
  an inbound request, prints the peer's fingerprint (`xxxx-xxxx-xxxx`, the
  same form the UI and any future QR must render), and prompts y/n.
- Both sides display the fingerprint and both must confirm before either
  writes `trusted_peers.json`.
- This replaces M0's one-sided `link pair <node-id>` grant.

### 1.2 File transfer

- `link send <file> <alias>` over iroh-blobs, resolving `alias` through the
  trust store. Progress reporting on the sending side.

### 1.3 Context push

- Minimal Axum server bound to `127.0.0.1:9482` exclusively, exposing
  `POST /v1/context/push`.
- Payload lands in the local blob store; a catalog row is written locally
  with no sync (sync is M2).
- **The catalog row is SQLite from the first commit**, per ADR-7, which
  explicitly rejects "in-memory now, persist later" because tombstones and
  TTLs turn late persistence into a migration project. M2 then adds sync to
  an existing table instead of migrating one.

### 1.4 M1 acceptance (from ROADMAP)

Paired devices exchange a file; a Python script pushes context through the
localhost API; a large (~2 GB) payload shows sane throughput with progress
reporting.

---

## Out of scope for this spec

M2 (MDCE catalog + sync protocol), M3 (MACE bridge, providers, consent,
Tauri shell), M4 (mobile). Each gets its own spec.
