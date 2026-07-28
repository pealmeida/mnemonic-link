# Dev setup

## Toolchain

- Rust stable (1.79+ recommended): https://rustup.rs
- `cargo build` at the workspace root builds everything.
- `cargo test -p link-types -p link-core` runs the schema + core tests.

First build note: the workspace pins `iroh = 1.0.3` / `iroh-blobs =
0.103.0`. The adapter (`link-core/src/iroh_adapter.rs`) and key
generation (`identity.rs::generate_secret`) are written against that API
line; if either fails to compile, fix it **in those files only** against
docs.rs for the pinned versions — call sites elsewhere depend on the
traits, not on iroh. Grep for `NOTE(M0)` markers: they flag the exact
version-sensitive lines.

## Running two nodes locally

```bash
cargo run -p link-cli -- --data-dir /tmp/link-a peers --watch
cargo run -p link-cli -- --data-dir /tmp/link-b peers --watch   # 2nd terminal
```

mDNS multicast must be allowed by your OS firewall for discovery to work
across machines; two processes on one host discover each other without
special setup.

## Logging

`RUST_LOG=link_core=debug cargo run -p link-daemon`

## Mobile prerequisites (M4 — not needed yet)

- Android: Android Studio + NDK, `cargo tauri android init`.
- iOS: Xcode, `cargo tauri ios init`; add `NSLocalNetworkUsageDescription`
  and `NSBonjourServices` (e.g. `_mnelink._udp`) to Info.plist. Raw
  multicast (mDNS) needs a restricted entitlement — the plan is a
  Bonjour-backed `Discovery` implementation instead (docs/DECISIONS.md
  ADR-1).

## Suggested pre-commit

```bash
cargo fmt --all && cargo clippy --workspace -- -D warnings && cargo test --workspace
```
