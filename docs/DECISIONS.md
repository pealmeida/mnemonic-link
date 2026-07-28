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
