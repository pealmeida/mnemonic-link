# Roadmap

Both product tracks — file transfer (the AirDrop job) and agent context
sync (MACE/MDCE) — advance **in lockstep**: each milestone pairs one
capability from each track against the same underlying layer.

## M0 — Identity & discovery ✅ (this scaffold)

- Cargo workspace: `link-types`, `link-core`, `link-cli`, `link-daemon`.
- Persisted Ed25519 identity; NodeId + human fingerprint.
- mDNS discovery via iroh local-network discovery, behind the
  `Discovery` trait.
- Trust store (`trusted_peers.json`) gating accept **and** dial.

**Accepted when:** `link peers --watch` on two machines on one LAN shows
each other within seconds; identity survives restart; untrusted inbound
connections are logged and dropped.

## M1 — Trust & first bytes

- Mutual pairing handshake over a pairing ALPN: both sides display the
  fingerprint, both must confirm. (Replaces M0's one-sided `link pair`.)
- Transfer track: `link send <file> <alias>` via iroh-blobs.
- Context track: `POST /v1/context/push` stores payload in the local blob
  store + a local-only catalog row (no sync yet).

**Accepted when:** paired devices exchange a file; a Python script pushes
context through the localhost API; the 2 GB tarball case shows sane
throughput and a resumable/progress-reporting stream.

## M2 — The MDCE catalog

- LWW map with vector clocks, persisted in SQLite from day one.
- Sync protocol on ALPN `mnelink/sync/1`: vector-clock summary exchange,
  then delta entries. Tombstones propagate deletions; TTL sweep.
- Schema already carries `visibility` / `provider` / `derived_from`
  (in `link-types` since M0 — retrofitting a CRDT schema after devices
  sync in the wild requires painful tombstone-and-recreate migrations).
- **Sync filter:** `visibility: private` entries are excluded from delta
  exchange entirely. Explicit leak test required.
- Visibility transitions: `→ private` propagates as a retraction so
  remote catalogs drop the metadata; `private →` re-announces entries
  never previously synced.
- Property tests (proptest) on merge convergence: commutativity,
  idempotence, associativity of `MdceEntry::wins_over` application.

**Accepted when:** write context on machine A, query it from machine B,
fetch the blob on demand; kill a node mid-sync and reconverge; leak test
green.

## M3 — MACE bridge, providers & minimal UI

- `notify` watcher on `~/context_exchange/` (desktop only; mobile uses
  the REST path exclusively). Debounce partial writes.
- Axum on `127.0.0.1:9482`: `/v1/context/push`, `/v1/context/query`,
  `/v1/blobs/{hash}`, `/v1/providers/register`, WebSocket catalog stream.
- Provider registration + visibility-ceiling enforcement + per-scope
  write authorization (provider token from registration).
- Consent-gated fetch for `mesh-locked` entries: prompt on origin device,
  ACL grants (`allow once` / `always for device` / `deny`) persisted
  beside `trusted_peers.json`.
- Tauri shell: Home/Share and Transfer views (consuming the same event
  streams), AI Context feed on the same WebSocket the agents use.

**Accepted when:** drag-and-drop transfer with live progress; Sovereign
Vault registers, publishes a `mesh-locked` entry + a `safe` derivative,
and a remote fetch of the locked blob triggers a consent prompt.

## M4 — Mobile bring-up

- Android: Tauri 2 target + foreground service keeping the node alive.
- iOS: Bonjour-backed `Discovery` implementation (`NSBonjourServices`
  declarations + local-network permission), foreground-only sync designed
  as fast reconciliation-on-open (the vector-clock summary makes this
  cheap). No background daemon on iOS — by platform design.
- Mesh view + pairing via QR (fingerprint embedded).

**Accepted when:** phone ↔ desktop file transfer and catalog sync; iOS
reconciles a day of missed catalog changes in under a few seconds of
foreground time.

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

## M6 — Provider path & vault connector

- `ProviderRegistry`: manifests plus hashed tokens, one `authorize`
  function deciding scope ownership and ceiling.
- `POST /v1/providers/register`; `X-Provider-Token` on context pushes.
- `link-vault`: a read-only markdown-folder connector serving Obsidian,
  polling for changes and reading two frontmatter keys.
- Unclassified folders share nothing, and `vault_status` says so.

**Accepted when:** an Obsidian vault is connected, notes in classified
folders appear in the catalog at their clamped visibility, notes in
unclassified folders produce no entry at all, frontmatter can lower but
never raise a note's visibility, and the mutation test on the unclassified
default fails when that default is flipped.

## Out of scope for v1 (unchanged from PRD)

- A MneLINK-operated internet relay, or NAT hole-punching through one.
  Cross-network reach comes from the user's own overlay instead (M5, ADR-10).
- Hierarchical permissions beyond visibility + per-device consent grants.
