# Vault connector — the provider path, and Obsidian as its first client

**Status:** approved, ready for planning
**Date:** 2026-07-28

`docs/PROVIDER_API.md` describes a provider contract that is already
vault-agnostic: a manifest of collections, a visibility ceiling per
collection, scope ownership enforced by token, and `derived_from` twins for
sanitized derivatives. Nothing in it is specific to Sovereign Vault.

None of it is implemented. `ProviderManifest` and `CollectionPolicy::clamp`
exist in `link-types` with passing tests and **no callers**. There is no
`/v1/providers/register` route, and `scope_is_pushable`
(`crates/link-daemon/src/api.rs:154`) admits only `mace/` and `user/`, so
`vault/*` is rejected outright today.

So this is not "generalise the Sovereign Vault integration". It is "build
the provider path, with a folder connector as its first client". Obsidian is
the forcing function: designing the provider path without a concrete
consumer is how you get an abstraction that does not fit.

## 1. What this is

An Obsidian vault is a folder of markdown files with YAML frontmatter.
Nothing about it is proprietary. So the connector is a **generic folder
connector** — it serves Obsidian, Logseq, plain notes, and anything else
that stores markdown in directories, from one implementation.

### Decisions taken during design

- **Generic folder connector**, not an Obsidian plugin. One Rust
  implementation, no second toolchain, no plugin-store dependency.
- **Publish only.** The vault is read-only to MneLINK. Notes become visible
  to agents and paired devices and their bodies are fetchable on demand;
  nothing is ever written back. MDCE resolves conflicts by last-writer-wins,
  which is right for 200-byte metadata and destructive for document bodies —
  two devices editing one note would silently discard an edit. Obsidian
  Sync, Syncthing and iCloud already occupy that ground.
- **Unclassified means private, loudly.** A folder with no declared policy
  shares nothing, and the UI reports how many such folders exist. Failing
  closed is the only safe direction; failing closed *silently* would leave a
  user staring at an empty catalog concluding the feature is broken.
- **Markdown only.** Images, PDFs and audio are not indexed. An attachment
  cannot carry frontmatter, so it has no way to declare its own visibility
  and would inherit its folder's ceiling blindly. An embed that does not
  resolve on a peer is honest; a binary shared at a level nobody chose is
  not.
- **In-daemon self-client.** The connector runs inside the daemon process
  but registers for a provider token and pushes through the same authorized
  path a third party would use. One process to supervise, no privileged
  shortcut.
- **Multiple vaults** from the start, each with a user-chosen name scoping
  its entries to `vault/<name>/…`. Work and personal is the obvious case and
  retrofitting single-to-multiple is painful.

### Non-goals

- Writing anything into the vault. No pull, no mirror, no conflict
  resolution. (A deliberate, user-initiated "save this note to my vault"
  action is a plausible follow-up and is not foreclosed.)
- Indexing non-markdown files.
- Interpreting note content. The connector reads exactly two frontmatter
  keys and treats the rest as opaque bytes.
- An Obsidian plugin. The folder path serves Obsidian users today; a plugin
  would be a thin front-end over the same API later.
- Replacing `~/context_exchange/` watching from the M3 roadmap. That is a
  separate MACE concern.

## 2. Constraints that shaped the design

The build environment is offline, and three crates the obvious design would
reach for are **not vendored**:

- **`notify` is absent**, so there is no filesystem watching. The connector
  polls, comparing `(path, mtime, size)`. This is a gain, not a compromise:
  the M3 roadmap entry for `notify` explicitly worried about debouncing
  partial writes, and polling a settled mtime sidesteps that entirely.
- **No YAML parser is vendored** (`serde_yaml`, `yaml-rust`, `saphyr` all
  absent). Frontmatter is read by a hand-rolled parser extracting exactly
  two keys, `mnelink` and `tags`. This is ADR-4 enforced by capability
  rather than by discipline: MneLINK *cannot* interpret your other note
  properties, because it has no parser able to.
- `walkdir` **is** vendored, so traversal is fine. So are `blake3`,
  `subtle`, `rand` and `hex`, which the provider registry needs.

On dependencies: adding a `Cargo.toml` edge to an already-vendored package
is acceptable and builds offline. It does add that edge to `Cargo.lock`, so
the check is "no package was downloaded", not "Cargo.lock is byte-identical".

## 3. Architecture

Two layers, built in order. The first is generic and unblocks Sovereign
Vault as much as it does Obsidian.

### Layer 1 — the provider path

`crates/link-core/src/provider.rs`, persisted as `providers.json` beside
`trusted_peers.json`.

```rust
pub struct ProviderRegistry { /* provider_id -> ProviderRecord */ }

struct ProviderRecord {
    manifest: ProviderManifest,
    /// BLAKE3 of the issued token. The token itself is never persisted.
    token_hash: [u8; 32],
}

impl ProviderRegistry {
    /// Idempotent per provider_id; replaces the manifest and rotates the token.
    pub fn register(&mut self, manifest: ProviderManifest) -> Result<String>;

    /// The single authorization decision: may this token write this scope,
    /// and under what ceiling? `None` means no.
    pub fn authorize(&self, token: &str, scope: &str) -> Option<&CollectionPolicy>;
}
```

`authorize` is deliberately the one site where scope ownership is decided,
the way `MdceEntry::wins_over` is the one site for LWW under ADR-6. Every
component and the thesis can point at one auditable function.

Token comparison uses `subtle::ConstantTimeEq` against the stored hash.

**Daemon changes:**

- `POST /v1/providers/register` → `{ "provider_token": "…" }`.
- `/v1/context/push` accepts an `X-Provider-Token` header.
- `scope_is_pushable` keeps its current meaning for `mace/` and `user/`
  (tokenless, localhost trust boundary). Every other scope now requires a
  token whose manifest owns it.
- Every provider push runs `policy.clamp(requested)` — already implemented
  and tested in `link-types`, currently uncalled.
- `list_providers` returns real records instead of `[]`.

### Layer 2 — the connector

`crates/link-vault`, four focused files:

| File | Purpose |
|---|---|
| `frontmatter.rs` | Read the leading `---` block; extract `mnelink` and `tags`; ignore everything else. |
| `policy.rs` | Longest-prefix folder match → ceiling. No match → `Private`. |
| `scan.rs` | `walkdir` over `*.md`, skipping `.obsidian/`, `.trash/` and dotfiles. |
| `sync.rs` | Poll loop: diff `(path, mtime, size)`, push changes, tombstone deletions. |

Configuration lives in `vaults.json` beside the other state:

```json
[{ "name": "personal",
   "path": "/Users/me/Obsidian/Personal",
   "folders": [ { "prefix": "Work",    "visibility": "safe" },
                { "prefix": "Journal", "visibility": "private" } ] }]
```

The connector builds its `ProviderManifest` from `folders` at startup and
registers as provider id `vault-<name>`.

### How the connector reaches the authorized path

Not over HTTP. No HTTP client is vendored, and `link-vault` cannot depend on
`link-daemon` because that is a binary crate.

Instead, the authorized push moves **into `link-core`**, next to the catalog
and blob store it already needs:

```rust
// link-core::provider
pub fn push_authorized(
    node: &LinkNode,
    policy: &CollectionPolicy,   // from ProviderRegistry::authorize
    req: PushRequest,
) -> Result<MdceEntry>;
```

Both callers go through it and neither can skip it:

- the HTTP handler authorizes from the `X-Provider-Token` header, then calls it;
- the connector authorizes with its own token, then calls it.

The connector therefore holds exactly a provider's rights — it cannot write
a scope its manifest does not own, and cannot exceed its ceiling — while the
HTTP route remains the path Sovereign Vault will use. The gap this leaves is
that our own connector never personally exercises HTTP, so the integration
tests hit that route directly (§7) rather than assuming it works because the
connector does.

This also removes a wart: `push_context_inner` currently lives in
`crates/link-daemon/src/api.rs` despite being pure catalog-and-blob work
with no HTTP in it. It belongs in `link-core` and moves there as part of
this change.

## 4. Data flow

A note at `Work/Projects/link.md` in the `personal` vault, where folder
`Work` is classified `safe` and the note's frontmatter says
`mnelink: mesh-locked`:

1. `policy.rs` resolves the ceiling for `Work/Projects` → `safe`.
2. `frontmatter.rs` reports a requested visibility of `mesh-locked`.
3. `clamp(mesh-locked, safe)` → `mesh-locked`. Less permissive than the
   ceiling is always allowed.
4. The body is stored as a blob; the catalog gets scope
   `vault/personal/Work/Projects`, key `link.md`, that visibility, and
   `provider: "vault-personal"`.
5. Only the ~200 B of metadata syncs. The body moves on explicit fetch,
   which for `mesh-locked` prompts on this device first.

A note under an unclassified folder resolves to `Private` and is **never
pushed at all** — no entry, no tombstone, nothing.

`GET /v1/ui/vault_status` reports, per vault: notes indexed, unclassified
folder names, and the note count behind them.

## 5. Failure handling

| Condition | Behaviour |
|---|---|
| Vault path missing or unreadable | Reported in `vault_status`; polling continues. Not fatal. |
| Individual file unreadable | Skipped and counted; reported. |
| Frontmatter malformed or absent | Treated as *no declaration*, so the folder ceiling applies. Unclassified folders are `Private`, so this fails closed. |
| `mnelink` key holds an unknown value | Same as malformed — no declaration, ceiling applies. Never a parse error that stops the scan. |
| Note moves classified → unclassified | Becomes `private`, which `PROVIDER_API` §5 already defines as propagating a retraction so remote catalogs drop it. |
| Note deleted | Tombstone, per the existing MDCE deletion path. |
| Registration fails at startup | Connector reports unavailable and retries; the daemon still runs. |

Every failure path resolves toward *less* sharing. That is the invariant.

## 6. Security analysis

**The leak boundary.** A note is shared only if its folder is explicitly
classified above `private` *and* its clamped visibility permits. Both the
default and every error path resolve to `Private`.

**Scope ownership.** Only the registered provider may write its scopes. A
rogue local script cannot forge `vault/*` entries, because the tokenless
path admits `mace/` and `user/` only.

**The ceiling holds against the connector itself.** A note whose frontmatter
requests `safe` inside a folder classified `private` stays private —
`CollectionPolicy::clamp` is enforced by the daemon, not the connector, so a
buggy connector build cannot raise its own permissions.

**Tokens are not persisted.** Only a BLAKE3 hash, compared in constant time.

**What MneLINK cannot do.** It has no YAML parser, so it cannot read your
note properties beyond the two policy keys. It never writes to the vault.
It never derives or redacts — per ADR-4 that stays a provider concern, and
this connector has no policy engine, so it publishes notes as they are and
relies solely on the visibility ladder.

## 7. Testing

- **`frontmatter.rs`** — no frontmatter; malformed block; unterminated
  block; `mnelink` valid, unknown, and absent; tags present and absent; a
  `---` inside the body not mistaken for a delimiter.
- **`policy.rs`** — longest prefix wins; unmatched → `Private`; nested
  classification overrides its parent; clamp enforced.
- **The leak test**, mirroring the one in `sync/filter.rs` and verified by
  mutation: a note under an unclassified folder never appears in a sync
  delta. Disable the default and the test must fail.
- **Ceiling test** — frontmatter requesting `safe` inside a `private` folder
  stays private, enforced daemon-side.
- **Provider auth** — `vault/*` push with no token → 403; with another
  provider's token → 403; with the right token → 200. `mace/` and `user/`
  keep working tokenless.
- **Integration** — register a provider, scan a fixture vault, assert the
  catalog contains exactly the classified notes at their clamped
  visibilities, and that unclassified notes are absent entirely.
- **The HTTP route specifically**, because the connector does not use it and
  Sovereign Vault will: register over `POST /v1/providers/register`, push
  with the returned token, and confirm the same clamping and refusals hold
  as on the in-process path. Without this the route could rot unnoticed.

## 8. Acceptance criteria

1. A provider registers over HTTP and receives a token.
2. Pushing `vault/*` without that token is refused; `mace/` and `user/`
   still work with no token.
3. A note's visibility is the minimum of its folder ceiling and its
   frontmatter request.
4. A note under an unclassified folder produces no catalog entry at all.
5. Moving a note into an unclassified folder retracts it from remote
   catalogs.
6. `vault_status` reports unclassified folders and the notes behind them.
7. Two vaults can be connected and their entries never collide.
8. The mutation test on the unclassified default fails when the default is
   flipped.
9. `cargo clippy --workspace --all-targets --offline -- -D warnings` clean;
   `cargo test --workspace --offline --lib`, `--bins`, and `--no-run` all
   green.
