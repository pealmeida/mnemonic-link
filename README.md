# MneLINK

**The Sovereign AirDrop Alternative.** A local-first, cross-device mesh for
two intertwined jobs: frictionless file sharing between your own devices,
and context synchronization between the AI agents running on them — with
no cloud relay, no open internet ports, and nothing moving without your
say-so.

MneLINK is the operational surface for two protocols:

- **MACE** (Multi-Agent Context Exchange) — how local agents push, pull,
  and hand off context through a localhost API and a watched folder.
- **MDCE** (Multi-Device Context Exchange) — a CRDT-synced *catalog* of
  what exists across the mesh. The index is cheap (~200 B/entry) and syncs
  continuously; payloads are iroh blobs that move only on explicit fetch.

It integrates with [Sovereign Vault](https://github.com/pealmeida/sovereign-vault)
as a first-class **provider**: the Vault decides per collection how visible
its data is on the mesh (`private` / `mesh-locked` / `safe`), produces
sanitized "safe context" through its own policy engine, and MneLINK
enforces those labels mechanically as the transport. See
[`docs/PROVIDER_API.md`](docs/PROVIDER_API.md).

## Status

v0.1 has a headless daemon, loopback UI bridge, mutual mesh pairing, file
transfer, and MDCE catalog sync. See [`docs/ROADMAP.md`](docs/ROADMAP.md) for
the longer M0→M4 plan.

## Try v0.1 locally

On macOS (with Rust stable installed), run:

```bash
./scripts/demo.sh
```

It builds offline, starts two isolated local nodes, and prints the UI URL,
both fingerprints, and copy-paste commands to pair, send a file, and push
context. Open `http://127.0.0.1:9482/`; the UI shows Node A's real identity
and catalog. The first run can trigger the macOS firewall prompt for local
mesh traffic — allow it. Ctrl-C stops both nodes and removes the temporary
demo data. The demo starts disposable Node B with
`--insecure-auto-accept-pairing` for non-interactive pairing; never use that
flag on a real device.

Today, pairing, daemon-to-daemon text/file transfer, and safe catalog context
sync work. Provider registration, consent/grant flows, browser-file upload,
transfer progress/resume, and Tauri/mobile shells are not in v0.1. The UI is
fully local and has no network assets or browser-persisted state. ADR-9 records
a known upstream iroh-blobs issue: shutdown can intermittently hang; the demo
script force-stops a hung process after five seconds, so that rare exit delay
is not a new application failure.

## Try the UI right now (mock mode)

The UI is one dependency-free HTML file. Open it, or serve it to your
phone over the LAN:

```bash
python3 link-ui/serve.py     # prints every address it's reachable at
```

Mock mode seeds a small mesh — two paired devices, one unpaired, a
registered Sovereign Vault with three collections of differing
visibility, and a live catalog. A consent request fires about nine
seconds after load; Settings → Mock controls fires the rest on demand.
Switching to the real daemon is a mode flag: see
[`docs/UI_CONTRACT.md`](docs/UI_CONTRACT.md).

## Repo layout

```
crates/
  link-types    Shared schema: MDCE entries, visibility, provider
                manifests, LWW resolution. The wire/persistence contract.
  link-core     The engine: identity, trust, discovery + transport traits,
                and the iroh adapter (the ONLY module that touches iroh).
  link-cli      Developer CLI (`link`). Every capability lands here first.
  link-daemon   Headless node; grows the sync handler (M2) and the MACE
                bridge + Axum API (M3).
link-ui/      The Share / Mesh / Agents / Settings shell. One HTML file,
              zero network dependencies, runs in mock or Tauri mode.
docs/         Roadmap, provider + UI contracts, decisions, dev setup.
```

`link-ui` consumes the same `link-core` capabilities the CLI does, with
no privileged paths.

## Quickstart (M0 demo)

Requires Rust stable (see `docs/DEV_SETUP.md`).

```bash
# Terminal 1 — first node
cargo run -p link-cli -- --data-dir /tmp/link-a id
cargo run -p link-cli -- --data-dir /tmp/link-a peers --watch

# Terminal 2 — second node on the same machine (or another machine on the LAN)
cargo run -p link-cli -- --data-dir /tmp/link-b peers --watch
```

Each node prints its NodeId and a short fingerprint; within a few seconds
both should log the other as `SEEN ... [unpaired]`. Then:

```bash
# Trust node B from node A (M0: manual grant; M1 makes this a mutual
# fingerprint-confirmation handshake)
cargo run -p link-cli -- --data-dir /tmp/link-a pair <node-b-id> --alias "Node B"
cargo run -p link-cli -- --data-dir /tmp/link-a trust list
```

## Security model (v1)

- **Zero-trust LAN** — being on the same Wi-Fi grants nothing. Untrusted
  QUIC connections are dropped in the accept loop before any application
  code sees them; untrusted NodeIds are refused on outbound dial too.
- **Explicit pairing** — Ed25519 NodeId exchange, persisted in
  `trusted_peers.json`, with a short fingerprint for human verification.
- **No internet exposure** — mDNS discovery + LAN QUIC only. The agent
  API binds to `127.0.0.1` exclusively.
- **Visibility ceilings** — provider collections declare a maximum
  permissiveness that entries in them can never exceed, so a buggy
  provider build cannot leak a private collection.

## License

[MIT](LICENSE)
