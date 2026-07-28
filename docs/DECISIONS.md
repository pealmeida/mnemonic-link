# Decision records (ADR-lite)

Traceability for the choices that shaped the architecture — useful for
the codebase and for the thesis narrative alike.

## ADR-1 — Platforms: desktop + iOS + Android in v1
Desktop is the dev platform; Android stays compiling from early on
(shares the Rust core via Tauri 2); iOS is the *validation* platform,
brought up last. iOS constraints accepted by design: no background
daemon (sync is fast reconciliation-on-open) and Bonjour-based discovery
instead of raw multicast (avoids the restricted multicast entitlement).
Consequence: discovery lives behind a trait from day one.

## ADR-2 — Both product tracks advance in lockstep
File transfer and context sync are milestone-paired against the same
underlying layer (see ROADMAP.md), so neither becomes a second-class
citizen and shared infrastructure is validated by two consumers.

## ADR-3 — Standalone repo; Sovereign Vault is a client, not a sibling
MneLINK is its own repo/app. Sovereign Vault integrates as a registered
*provider* over the localhost API (127.0.0.1:9482) — a client
relationship, not shared code. Shared schema, if ever needed, ships as
the tiny `link-types` crate.

## ADR-4 — Vault integration model
(a) Visibility of Vault items in the mesh catalog is decided by the
Vault **per collection** via its registration manifest.
(b) "Safe context" is produced by the Vault's own policy engine; MneLINK
never interprets or redacts private data.
(c) Collection visibility acts as a **ceiling**, enforced by MneLINK, so
a buggy provider build cannot leak a private collection.

## ADR-5 — Pinned iroh behind an adapter boundary
iroh is pinned to exact versions (`iroh =1.0.3`,
`iroh-mdns-address-lookup =0.4.0`, `iroh-blobs =0.103.0`) and confined
to `link-core/src/iroh_adapter.rs` (identity re-uses its key types).
The iroh 1.0 rename from discovery to address lookup is absorbed by the
adapter: mDNS lives in `iroh-mdns-address-lookup`, `NodeId` became
`EndpointId`, and consumers still see only the `Discovery` /
`MeshTransport` traits plus `link-types`. Version churn breaks one file;
platform-specific discovery (iOS Bonjour) slots in without touching
consumers.

## ADR-6 — Hand-rolled LWW CRDT, not a library
The MDCE catalog is a flat LWW map with vector clocks, tombstones, and a
deterministic three-level tiebreak (clock → timestamp → origin id). That
is ~300 lines + property tests. Libraries (automerge, loro) bring rich
document semantics we don't need and would blow the ~200 B/entry budget.
Resolution logic lives in `link-types::MdceEntry::wins_over` so every
component (and the thesis) points at one auditable function.

## ADR-7 — SQLite persistence from day one
No "in-memory now, persist later": tombstones and TTLs make late
persistence a migration project. The catalog is SQLite-backed from its
first commit (M2).

## ADR-8 — CLI-first development
Every capability lands in `link-cli` before any UI. The Tauri shell is a
consumer of the same `link-core` APIs with no privileged paths — which
keeps the core honest and scriptable for agents.

## ADR-9 — Accept the iroh-blobs teardown hang as a known upstream limit
**Status:** accepted for v0.1, with a documented workaround path.

Shutting a node down can intermittently hang. Process samples show
`iroh-blob-store-*` threads blocked in
`iroh_blobs::store::fs::RtWrapper::drop` → `block_in_place` → Tokio runtime
drop. iroh-blobs 0.103.0 creates its own runtime for the filesystem actor
and drops it from inside an async context; `Store::shutdown()` acknowledges
the metadata actor but exposes no public await for that inner runtime.

What we did: `LinkNode::shutdown` now shuts the mesh and blob protocol down
first (releasing their store clone), then awaits `BlobStore::shutdown()`
under a bounded timeout. Measured effect on the `m1_pairing` soak: from
roughly 1 hang in 4 runs to 1 in 15. Draining and serialization variants
were tried and discarded — they did not help, and left speculative code
behind.

Why we are not fixing it properly now:

- The cause is upstream in a version pinned by ADR-5, and the build
  environment is offline, so we cannot bump or patch the dependency.
- It is **teardown-only**. Pairing, transfer, catalog writes and their
  acceptance criteria are unaffected; nothing is lost or corrupted, because
  the durable work completes before the hanging drop.
- Blocking the whole product on an upstream drop-order bug is
  disproportionate to its impact.

Consequences and follow-ups:

- Treat a rare hang in CI or a local soak of the two-node suites as this
  issue until proven otherwise — check for `RtWrapper::drop` in a sample
  before diagnosing it as a MneLINK bug.
- When the pin moves (ADR-5), re-run the 15-run `m1_pairing` soak first;
  this is the acceptance test for whether the upstream fix landed.
- If it ever affects a user-facing path rather than just process exit, the
  intended fix is a bounded graceful shutdown in `link-cli` / `link-daemon`
  followed by process exit, rather than waiting on the inner runtime.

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
  coordination plane self-hosted can run Headscale. We expect that to work
  unmodified, since the bridge only shells out to the `tailscale` CLI and
  reads its JSON, both of which Headscale leaves alone — but this is
  reasoning from the interface, not a tested claim. Nothing in the test
  suite exercises Headscale.
- The bridge is opt-in. Detecting a tailnet does not mean using it.
- Zero new dependencies: `MemoryLookup` ships with iroh, status comes from a
  subprocess, the beacon uses `tokio::net`.

## ADR-11 — A generic folder connector, not an Obsidian plugin
**Status:** accepted for M6.

An Obsidian vault is a folder of markdown with YAML frontmatter. Nothing
about it is proprietary, so one filesystem connector serves Obsidian,
Logseq, plain notes and anything later — from one Rust implementation, with
no second toolchain and no plugin-store dependency.

**Publish only.** MDCE resolves conflicts by last-writer-wins, which is
correct for ~200-byte metadata and destructive for document bodies: two
devices editing one note would silently discard an edit. Obsidian Sync,
Syncthing and iCloud already occupy that ground. The connector never writes
to a vault.

**The connector is a client, not a component.** It runs inside the daemon
process but registers a manifest, receives a token, and pushes through the
same authorized path Sovereign Vault will use. It cannot write a scope its
manifest does not own.

The ceiling is enforced *structurally* rather than by convention.
`push_entry` requires an `Authorized`, whose fields are private and which
only `ProviderRegistry::authorize_push` can mint — and that clamps to the
collection ceiling as it does. A value carrying an unclamped visibility
cannot be constructed, so ADR-4(c) holds by type rather than by every caller
remembering to clamp.

This was not true when first written. `push_entry` originally took a bare
visibility and trusted it, and the only clamp on the in-process path lived
inside the connector — the very component the guarantee is meant to
constrain. The claim was in the spec, so it propagated into this ADR before
anyone checked it against the code. Worth remembering that documentation
generated from a design inherits the design's errors.

The gap this leaves — our connector never exercising HTTP — is closed by
`crates/link-daemon/tests/m6_provider_http.rs` rather than assumed away.

**Two offline constraints turned out to be features.** `notify` is not
vendored, so the connector polls, which sidesteps the partial-write
debouncing the M3 roadmap entry worried about. No YAML parser is vendored,
so frontmatter reading is limited to `mnelink` and `tags` — making ADR-4's
"MneLINK never interprets private data" a property of capability rather than
discipline. Neither limitation should be lifted casually.

**Unclassified means private, loudly.** A folder with no declared policy
shares nothing, and `vault_status` reports how many such folders exist. A
fail-closed default nobody can see is indistinguishable from a broken
connector, which is how users end up disabling safety features.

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
