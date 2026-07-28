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

## M6 — Provider path & vault connector — **built, not shipped in v1**

**Status:** implemented and tested, deliberately out of the first release.
Obsidian and Sovereign Vault integrations are not v1 work.

Nothing here is Obsidian- or Sovereign-Vault-specific: `link-vault` reads
any folder of markdown, and the provider path is generic. The connector is
**inert without a `vaults.json`**, which is not created by default, so a v1
build runs none of this unless a user writes that file deliberately.

- `ProviderRegistry`: manifests plus hashed tokens, one `authorize`
  function deciding scope ownership and ceiling.
- `POST /v1/providers/register`; `X-Provider-Token` on context pushes.
- `link-vault`: a read-only markdown-folder connector, polling for changes
  and reading two frontmatter keys.
- Unclassified folders share nothing, and `vault_status` says so.

**Before this ships**, provider registration needs the approval flow it
currently lacks — see "Known gap" below.

**Accepted when:** an Obsidian vault is connected, notes in classified
folders appear in the catalog at their clamped visibility, notes in
unclassified folders produce no entry at all, frontmatter can lower but
never raise a note's visibility, and the mutation test on the unclassified
default fails when that default is flipped.

## M7 — Pairing consent & acceptance gaps

Defects found during the first macOS ↔ Windows acceptance run.

- Async pairing consent; inbound requests wait for a human (ADR-12).
- `link pairing pending | accept | deny`, so a headless daemon is pairable.
- Settings persist, so enabling the tailnet bridge survives a restart.
- `PeerView.source` and an honest discovery log, so "found via tailnet" is
  distinguishable from "found on the LAN".
- `link tailnet enable` acts on the running daemon instead of a throwaway
  node it then discards.

**Accepted when:** two daemons on different physical networks, neither using
`--insecure-auto-accept-pairing`, pair after the user compares fingerprints
and accepts on the receiving device; a file transfers between them; the
receiving device shows the peer with source `tailnet`; and the bridge is
still enabled after both daemons restart.

## Out of scope for v1

- **Obsidian integration.** No plugin, and no supported flow for connecting
  a vault: doing so means hand-writing `vaults.json` and restarting the
  daemon. The engine exists (M6); the product surface does not.
- **Sovereign Vault integration.** Never built. Note for whoever picks this
  up: Sovereign Vault is a *secrets* vault — encrypted API keys with
  human-in-the-loop approval — not the document collection `PROVIDER_API.md`
  imagines in its `vault/health/exams` examples. Syncing secrets across a
  mesh is a materially different risk from syncing notes, and that
  assumption should be re-examined rather than inherited.
- A MneLINK-operated internet relay, or NAT hole-punching through one.
  Cross-network reach comes from the user's own overlay instead (M5, ADR-10).
- Hierarchical permissions beyond visibility + per-device consent grants.

## Known gap — provider registration has no approval step

`POST /v1/providers/register` issues a token to any local process that asks.
Registration is idempotent per `provider_id`, so a local script can
re-register an existing provider, which rotates its token — breaking the
real one — and replaces its manifest. Entries it then pushes are attributed
to that provider in the UI.

`PROVIDER_API.md` §1 calls loosening a ceiling "a deliberate, auditable
act". It is currently neither. Compare pairing a *device*, which requires
mutual fingerprint confirmation on both screens, against granting a *local
process* authority over a `vault/*` namespace, which requires nothing.

This does not affect a v1 build in practice, since no provider registers
without a `vaults.json`. It must be closed before any provider integration
ships. The designed fix is a pending-approval flow mirroring pairing:
registration returns `202` with a request id, the token is issued only on
approval, and re-registration always re-prompts with a diff of what
changed.
