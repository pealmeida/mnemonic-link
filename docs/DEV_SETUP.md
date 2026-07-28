# Dev setup

## Toolchain

- Rust stable (1.79+ recommended): https://rustup.rs
- `cargo build` at the workspace root builds everything.
- `cargo test -p link-types -p link-core` runs the schema + core tests.

M0 pins the iroh stack exactly: `iroh = 1.0.3`,
`iroh-mdns-address-lookup = 0.4.0`, and `iroh-blobs = 0.103.0`.
`link-core/src/iroh_adapter.rs` absorbs iroh 1.0's discovery to
address-lookup rename and registers mDNS under the `_mnelink._udp`
Bonjour service. `identity.rs` uses iroh 1.0's `EndpointId` and
no-argument `SecretKey::generate()`.

Call sites elsewhere depend on the `Discovery` and `MeshTransport`
traits, not on iroh directly. Version bumps should still be fixed at the
adapter boundary unless a milestone explicitly changes the trait surface.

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
