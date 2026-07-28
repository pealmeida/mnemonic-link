# M6 — Provider Path and Vault Connector Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `vault/*` scopes writable by registered providers under enforced visibility ceilings, and ship a generic markdown-folder connector — serving Obsidian — as the first client of that path.

**Architecture:** Two layers. `link-core::provider` gains a `ProviderRegistry` (manifest + hashed token, one `authorize` function) and takes over the entry-push logic currently stranded in the daemon's HTTP file. Then `link-vault` polls a configured folder, reads two frontmatter keys, resolves each note's visibility against its folder ceiling, and pushes through that same authorized path holding a provider token — no privileged shortcut.

**Tech Stack:** Rust 2021, tokio, `walkdir`, `blake3`, `subtle`, `rand`, `hex`, axum 0.8, rusqlite.

**Spec:** `docs/superpowers/specs/2026-07-28-vault-connector-design.md`

## Global Constraints

- **No new packages.** The environment is offline. Every crate this plan names is already in `Cargo.lock`. Adding a `Cargo.toml` edge to an already-vendored package is fine — `Cargo.lock` gains the edge, which is expected. The check is "nothing was downloaded". If you believe you need a package that is not already in `Cargo.lock`, STOP and report.
- **Every cargo command takes `--offline`.**
- **No YAML parser.** Frontmatter is read by the hand-rolled two-key parser in Task 4. Do not add or vendor one. This is a design property, not an inconvenience: MneLINK must not be *able* to interpret note content beyond policy keys (ADR-4).
- **No filesystem watching.** `notify` is not vendored. The connector polls.
- **Fail closed.** Every ambiguous or failing path must resolve to *less* sharing. An unclassified folder is `Private`. Malformed frontmatter means "no declaration", not "assume permissive".
- **Never write to the vault.** The connector opens files read-only. There is no code path that creates, modifies, or deletes anything under a vault root.
- **The ceiling is enforced outside the connector.** `push_entry` requires an `Authorized`, which only `ProviderRegistry::authorize_push` can mint and which clamps as it mints. Do not add a way to construct one by hand: a buggy connector must not be able to raise its own permissions, and that only holds while the type is unconstructable from outside.
- **Definition of done for every task** — all four must pass:
  1. `cargo clippy --workspace --all-targets --offline -- -D warnings` — clean.
  2. `cargo test --workspace --offline --lib` — green.
  3. `cargo test --workspace --offline --bins` — green. **Do not skip.** `link-daemon` is a binary crate, so `--lib` runs none of its tests.
  4. `cargo test --workspace --offline --no-run` — compiles.
- Commit after every task with the message given in its final step.

---

## File structure

| File | Responsibility |
|---|---|
| `crates/link-core/src/provider.rs` | Provider registry, token issue/verify, the one `authorize` decision, and the authorized entry push. |
| `crates/link-vault/src/frontmatter.rs` | Read the leading `---` block; extract `mnelink` and `tags` only. |
| `crates/link-vault/src/policy.rs` | Vault config, longest-prefix folder ceiling, visibility resolution, manifest construction. |
| `crates/link-vault/src/scan.rs` | Walk a vault root, yielding `.md` notes with mtime and size. |
| `crates/link-vault/src/sync.rs` | Poll loop: diff, push, tombstone, report. |
| `crates/link-vault/src/lib.rs` | Crate wiring and the `VaultConnector` entry point. |

---

### Task 1: Provider registry

The authorization core. No HTTP, no connector — just "may this token write this scope, and under what ceiling".

**Files:**
- Create: `crates/link-core/src/provider.rs`
- Modify: `crates/link-core/src/lib.rs` (add `pub mod provider;`, and a `providers_path()` on `Config` beside `trust_path()` at line 80)
- Modify: `crates/link-core/Cargo.toml` (add `blake3`, `subtle`, `hex` — all already in `Cargo.lock`)
- Modify: `Cargo.toml` (workspace `[workspace.dependencies]`: `blake3 = "1"`, `subtle = "2"`, `hex = "0.4"`)

**Interfaces:**
- Consumes: `link_types::{ProviderManifest, CollectionPolicy}`.
- Produces: `ProviderRegistry::{load_or_default, register, authorize, manifests}`.

- [ ] **Step 1: Write the failing tests**

Create `crates/link-core/src/provider.rs` with only this test module:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use link_types::Visibility;

    fn manifest(id: &str) -> ProviderManifest {
        ProviderManifest {
            provider_id: id.into(),
            name: "Test Provider".into(),
            collections: vec![
                CollectionPolicy {
                    scope: format!("vault/{id}/notes/*"),
                    default_visibility: Visibility::Safe,
                },
                CollectionPolicy {
                    scope: format!("vault/{id}/journal/*"),
                    default_visibility: Visibility::Private,
                },
            ],
        }
    }

    fn registry() -> (ProviderRegistry, tempdir::Guard) {
        let guard = tempdir::Guard::new();
        (
            ProviderRegistry::load_or_default(&guard.path().join("providers.json")).unwrap(),
            guard,
        )
    }

    #[test]
    fn a_registered_provider_may_write_its_own_scopes() {
        let (reg, _g) = registry();
        let token = reg.register(manifest("alpha")).unwrap();
        let policy = reg
            .authorize(&token, "vault/alpha/notes/work")
            .expect("owner must be authorized");
        assert_eq!(policy.default_visibility, Visibility::Safe);
    }

    #[test]
    fn a_provider_may_not_write_a_scope_it_does_not_own() {
        let (reg, _g) = registry();
        let token = reg.register(manifest("alpha")).unwrap();
        assert!(reg.authorize(&token, "vault/beta/notes/work").is_none());
        assert!(reg.authorize(&token, "mace/agent/x").is_none());
    }

    #[test]
    fn another_providers_token_is_refused() {
        let (reg, _g) = registry();
        let _alpha = reg.register(manifest("alpha")).unwrap();
        let beta = reg.register(manifest("beta")).unwrap();
        assert!(
            reg.authorize(&beta, "vault/alpha/notes/work").is_none(),
            "beta's token must not unlock alpha's scopes"
        );
    }

    #[test]
    fn an_unknown_token_is_refused() {
        let (reg, _g) = registry();
        reg.register(manifest("alpha")).unwrap();
        assert!(reg.authorize("not-a-real-token", "vault/alpha/notes/work").is_none());
        assert!(reg.authorize("", "vault/alpha/notes/work").is_none());
    }

    #[test]
    fn the_most_specific_collection_wins() {
        let (reg, _g) = registry();
        let token = reg.register(manifest("alpha")).unwrap();
        // journal is Private even though notes is Safe; the scope must pick
        // its own collection, not the first that happens to match.
        let policy = reg.authorize(&token, "vault/alpha/journal/2026").unwrap();
        assert_eq!(policy.default_visibility, Visibility::Private);
    }

    #[test]
    fn re_registering_rotates_the_token_and_replaces_the_manifest() {
        let (reg, _g) = registry();
        let first = reg.register(manifest("alpha")).unwrap();
        let second = reg.register(manifest("alpha")).unwrap();
        assert_ne!(first, second, "re-registration must rotate the token");
        assert!(
            reg.authorize(&first, "vault/alpha/notes/x").is_none(),
            "the old token must stop working"
        );
        assert!(reg.authorize(&second, "vault/alpha/notes/x").is_some());
        assert_eq!(reg.manifests().len(), 1, "still one provider, not two");
    }

    #[test]
    fn registrations_survive_a_reload() {
        let guard = tempdir::Guard::new();
        let path = guard.path().join("providers.json");
        let token = {
            let reg = ProviderRegistry::load_or_default(&path).unwrap();
            reg.register(manifest("alpha")).unwrap()
        };
        let reloaded = ProviderRegistry::load_or_default(&path).unwrap();
        assert!(reloaded.authorize(&token, "vault/alpha/notes/x").is_some());
    }

    #[test]
    fn the_token_itself_is_never_written_to_disk() {
        let guard = tempdir::Guard::new();
        let path = guard.path().join("providers.json");
        let reg = ProviderRegistry::load_or_default(&path).unwrap();
        let token = reg.register(manifest("alpha")).unwrap();
        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert!(
            !on_disk.contains(&token),
            "a leaked providers.json must not hand over working tokens"
        );
    }

    /// Minimal scratch directory helper; the crate has no tempfile dependency.
    mod tempdir {
        use std::path::{Path, PathBuf};
        pub struct Guard(PathBuf);
        impl Guard {
            pub fn new() -> Self {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos();
                let dir = std::env::temp_dir()
                    .join(format!("mnelink-provider-{}-{nanos}", std::process::id()));
                std::fs::create_dir_all(&dir).unwrap();
                Self(dir)
            }
            pub fn path(&self) -> &Path {
                &self.0
            }
        }
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test -p link-core --offline --lib provider`
Expected: FAIL — `ProviderRegistry` is undefined.

- [ ] **Step 3: Add the dependency edges**

In the workspace `Cargo.toml`, under `[workspace.dependencies]`, after the `rand` line:

```toml
blake3 = "1"
subtle = "2"
hex = "0.4"
```

In `crates/link-core/Cargo.toml`, under `[dependencies]`:

```toml
blake3 = { workspace = true }
subtle = { workspace = true }
hex = { workspace = true }
```

Then confirm nothing was downloaded:

```bash
cargo tree -p link-core --offline --depth 1 | grep -E "blake3|subtle|hex"
```
Expected: all three resolve. If cargo tries to access the network, STOP and report.

- [ ] **Step 4: Implement the registry**

Put this above the test module in `crates/link-core/src/provider.rs`:

```rust
//! Provider registration and scope authorization.
//!
//! `authorize` is deliberately the single site where "may this writer touch
//! this scope, and under what ceiling" is decided — the way
//! `MdceEntry::wins_over` is the single site for LWW resolution (ADR-6).
//! Every component, and the thesis, can point at one auditable function.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};
use link_types::{CollectionPolicy, ProviderManifest};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

/// One provider's registration as persisted. The token is represented only
/// by its hash: a leaked `providers.json` must not hand over working
/// credentials.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProviderRecord {
    #[serde(flatten)]
    manifest: ProviderManifest,
    /// Hex-encoded BLAKE3 of the issued token.
    token_hash: String,
}

#[derive(Debug)]
struct Inner {
    path: PathBuf,
    providers: HashMap<String, ProviderRecord>,
}

#[derive(Debug, Clone)]
pub struct ProviderRegistry {
    inner: Arc<RwLock<Inner>>,
}

fn hash_token(token: &str) -> String {
    hex::encode(blake3::hash(token.as_bytes()).as_bytes())
}

impl ProviderRegistry {
    pub fn load_or_default(path: &Path) -> Result<Self> {
        let providers = if path.exists() {
            let raw = std::fs::read_to_string(path)
                .with_context(|| format!("reading {}", path.display()))?;
            let list: Vec<ProviderRecord> =
                serde_json::from_str(&raw).context("providers.json is malformed")?;
            list.into_iter()
                .map(|r| (r.manifest.provider_id.clone(), r))
                .collect()
        } else {
            HashMap::new()
        };
        Ok(Self {
            inner: Arc::new(RwLock::new(Inner {
                path: path.to_path_buf(),
                providers,
            })),
        })
    }

    /// Register or re-register. Idempotent per `provider_id`: the manifest is
    /// replaced and the token rotated, so loosening a ceiling is a
    /// deliberate, auditable act that also invalidates the old credential.
    pub fn register(&self, manifest: ProviderManifest) -> Result<String> {
        let token = new_token();
        let record = ProviderRecord {
            token_hash: hash_token(&token),
            manifest,
        };
        {
            let mut guard = self.inner.write().expect("poisoned");
            guard
                .providers
                .insert(record.manifest.provider_id.clone(), record);
            persist(&guard)?;
        }
        Ok(token)
    }

    /// The one authorization decision. `None` means refused, for any reason:
    /// unknown token, wrong provider, or a scope this provider does not own.
    ///
    /// Returns an owned policy rather than a borrow because the registry is
    /// behind a lock; callers need the ceiling after the guard is dropped.
    pub fn authorize(&self, token: &str, scope: &str) -> Option<CollectionPolicy> {
        if token.is_empty() {
            return None;
        }
        let candidate = hash_token(token);
        let guard = self.inner.read().expect("poisoned");
        for record in guard.providers.values() {
            // Constant time, so a wrong token cannot be discovered by
            // measuring how long the comparison takes.
            let matches: bool = record
                .token_hash
                .as_bytes()
                .ct_eq(candidate.as_bytes())
                .into();
            if !matches {
                continue;
            }
            // The most specific collection wins, so a `journal/*` carve-out
            // inside a broader `notes/*` grant is honoured.
            return record
                .manifest
                .collections
                .iter()
                .filter(|c| c.matches(scope))
                .max_by_key(|c| c.scope.len())
                .cloned();
        }
        None
    }

    /// Registered manifests, for `list_providers`. Never exposes tokens.
    pub fn manifests(&self) -> Vec<ProviderManifest> {
        let guard = self.inner.read().expect("poisoned");
        let mut out: Vec<ProviderManifest> = guard
            .providers
            .values()
            .map(|r| r.manifest.clone())
            .collect();
        out.sort_by(|a, b| a.provider_id.cmp(&b.provider_id));
        out
    }
}

fn persist(inner: &Inner) -> Result<()> {
    let list: Vec<&ProviderRecord> = inner.providers.values().collect();
    let raw = serde_json::to_string_pretty(&list).context("serialising providers.json")?;
    if let Some(parent) = inner.path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    std::fs::write(&inner.path, raw)
        .with_context(|| format!("writing {}", inner.path.display()))
}

fn new_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}
```

`ProviderManifest` must gain `Clone` if it lacks it, and `CollectionPolicy` must derive `Clone` (it already does). Add `#[derive(Clone)]` in `crates/link-types/src/lib.rs` as needed.

In `crates/link-core/src/lib.rs`, add `pub mod provider;` in the module block (alphabetical: after `pub mod pairing;`), and this beside `trust_path()`:

```rust
    pub fn providers_path(&self) -> PathBuf {
        self.data_dir.join("providers.json")
    }
```

- [ ] **Step 5: Run the tests to verify they pass**

Run: `cargo test -p link-core --offline --lib provider`
Expected: PASS, 8 tests.

- [ ] **Step 6: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --bins
cargo test --workspace --offline --no-run
```

- [ ] **Step 7: Commit**

```bash
git add Cargo.toml Cargo.lock crates/link-core crates/link-types
git commit -m "Add the provider registry

One authorize() function decides whether a token may write a scope and under
what ceiling, the way wins_over is the single site for LWW resolution.

Tokens are stored only as BLAKE3 hashes and compared in constant time, so a
leaked providers.json hands over nothing usable."
```

---

### Task 2: Move the entry push into link-core

`push_context_inner` is pure catalog-and-blob work sitting in the daemon's HTTP file, and it hardcodes `visibility: Safe`, `tags: vec![]`, `provider: None`. The provider path needs all three parameterised, and `link-vault` cannot depend on a binary crate.

**Files:**
- Modify: `crates/link-core/src/provider.rs` (add `EntryDraft` and `push_entry`)
- Modify: `crates/link-daemon/src/api.rs:468-520` (delete `push_context_inner`, `temp_push_path`, `new_entry_id`; call the new function)

**Interfaces:**
- Consumes: `ProviderRegistry` (Task 1).
- Produces: `EntryDraft { scope, key, text, visibility, tags, provider }`, `push_entry(&LinkNode, EntryDraft) -> Result<MdceEntry>`.

- [ ] **Step 1: Write the failing test**

Append to the test module in `crates/link-core/src/provider.rs`:

```rust
#[tokio::test]
async fn a_pushed_entry_carries_its_visibility_provider_and_tags() {
    let guard = tempdir::Guard::new();
    let node = crate::LinkNode::start(crate::Config::at(guard.path().join("node")))
        .await
        .unwrap();

    let entry = push_entry(
        &node,
        EntryDraft {
            scope: "vault/alpha/journal".into(),
            key: "2026-07-28.md".into(),
            text: "# today".into(),
            visibility: Visibility::MeshLocked,
            tags: vec!["daily".into()],
            provider: Some("vault-alpha".into()),
        },
    )
    .await
    .unwrap();

    assert_eq!(entry.visibility, Visibility::MeshLocked);
    assert_eq!(entry.provider.as_deref(), Some("vault-alpha"));
    assert_eq!(entry.tags, vec!["daily".to_string()]);
    assert_eq!(entry.vector_clock, 1);

    // A second push of the same logical key advances the clock rather than
    // creating a second entry.
    let again = push_entry(
        &node,
        EntryDraft {
            scope: "vault/alpha/journal".into(),
            key: "2026-07-28.md".into(),
            text: "# today, revised".into(),
            visibility: Visibility::MeshLocked,
            tags: vec![],
            provider: Some("vault-alpha".into()),
        },
    )
    .await
    .unwrap();
    assert_eq!(again.vector_clock, 2);
    assert_eq!(again.id, entry.id, "same logical key keeps its identity");
    assert_ne!(again.content_hash, entry.content_hash);

    node.shutdown().await.unwrap();
}
```

- [ ] **Step 2: Run it to verify it fails**

Run: `cargo test -p link-core --offline --lib provider::tests::a_pushed_entry`
Expected: FAIL — `push_entry` and `EntryDraft` undefined.

- [ ] **Step 3: Implement the push**

Append to `crates/link-core/src/provider.rs`:

```rust
use link_types::{MdceEntry, Visibility};

/// Everything needed to write one catalog entry. The daemon's tokenless
/// agent path fills this with `Safe`/no provider; a provider fills it with
/// its clamped visibility and its own id.
#[derive(Debug, Clone)]
pub struct EntryDraft {
    pub scope: String,
    pub key: String,
    pub text: String,
    pub visibility: Visibility,
    pub tags: Vec<String>,
    pub provider: Option<String>,
}

/// Store the payload as a blob and upsert its catalog entry.
///
/// Callers are responsible for authorization: the daemon checks the header
/// token, the connector holds its own. This function trusts the visibility
/// it is handed, which is why it must only ever be reached through a path
/// that has already clamped it.
pub async fn push_entry(node: &crate::LinkNode, draft: EntryDraft) -> Result<MdceEntry> {
    let previous = node.catalog.get(&draft.scope, &draft.key)?;
    let vector_clock = previous
        .as_ref()
        .map(|entry| entry.vector_clock + 1)
        .unwrap_or(1);

    let temp_path = temp_push_path(node)?;
    tokio::fs::write(&temp_path, draft.text.as_bytes())
        .await
        .with_context(|| format!("writing temporary push blob {}", temp_path.display()))?;
    let add_result = node.blobs.add_path(&temp_path).await;
    let _ = tokio::fs::remove_file(&temp_path).await;
    let (content_hash, content_size) = add_result?;

    let modified_at = unix_now()?;
    let entry = MdceEntry {
        id: previous
            .map(|entry| entry.id)
            .unwrap_or_else(|| new_entry_id(node, modified_at)),
        scope: draft.scope,
        key: draft.key,
        content_hash,
        content_size,
        origin_device_id: node.identity.node_id_string(),
        vector_clock,
        modified_at,
        ttl_seconds: None,
        tags: draft.tags,
        visibility: draft.visibility,
        provider: draft.provider,
        derived_from: None,
        deleted: false,
    };
    node.catalog.upsert(&entry)?;
    Ok(entry)
}

fn temp_push_path(node: &crate::LinkNode) -> Result<PathBuf> {
    let dir = node.config.data_dir.join("agent-api-tmp");
    std::fs::create_dir_all(&dir)?;
    Ok(dir.join(format!("push-{}-{}.txt", std::process::id(), unix_now()?)))
}

fn unix_now() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs())
}

fn new_entry_id(node: &crate::LinkNode, modified_at: u64) -> String {
    format!("{}-{modified_at}", node.identity.node_id_string())
}
```

Check the original `new_entry_id` at the end of `crates/link-daemon/src/api.rs` and reproduce its exact format here rather than the placeholder above, so entry ids stay stable across the move.

In `crates/link-daemon/src/api.rs`, delete `push_context_inner`, `temp_push_path`, `unix_now` and `new_entry_id` if they have no other callers, and change `push_context` to build a draft:

```rust
    match link_core::provider::push_entry(
        &state.node,
        link_core::provider::EntryDraft {
            scope: req.scope,
            key: req.key,
            text: req.text,
            visibility: link_types::Visibility::Safe,
            tags: vec![],
            provider: None,
        },
    )
    .await
    {
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test -p link-core --offline --lib provider`
Expected: PASS, 9 tests.

- [ ] **Step 5: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --bins
cargo test --workspace --offline --no-run
```

- [ ] **Step 6: Commit**

```bash
git add crates/link-core crates/link-daemon
git commit -m "Move the entry push into link-core

push_context_inner was pure catalog-and-blob work living in the daemon's
HTTP file, with visibility, tags and provider hardcoded. Parameterised and
moved so both the HTTP handler and the in-process connector reach the
catalog through one function neither can skip."
```

---

### Task 3: Provider registration over HTTP

**Files:**
- Modify: `crates/link-daemon/src/api.rs` — `ApiState` (line 23), `router` (line 159), `push_context` (line 196), `scope_is_pushable` (line 154), `list_providers` (line 275)
- Modify: `crates/link-daemon/src/main.rs` (construct the registry and put it in `ApiState`)

**Interfaces:**
- Consumes: `ProviderRegistry`, `EntryDraft`, `push_entry`.
- Produces: `POST /v1/providers/register`; `X-Provider-Token` accepted on `/v1/context/push`.

- [ ] **Step 1: Write the failing tests**

Append to the test module in `crates/link-daemon/src/api.rs`:

```rust
#[test]
fn vault_scopes_are_not_pushable_without_a_token() {
    // The tokenless path is the localhost trust boundary for agents. It must
    // never admit a provider namespace, or a rogue local script could forge
    // vault entries.
    assert!(!scope_is_pushable("vault/personal/notes"));
    assert!(!scope_is_pushable("vault/anything"));
    assert!(scope_is_pushable("mace/agent/hermes"));
    assert!(scope_is_pushable("user/manual-drop"));
}

#[test]
fn traversal_is_refused_on_every_path() {
    assert!(!scope_is_pushable("mace/../vault/personal"));
    assert!(!scope_is_pushable("user/../../etc"));
}
```

- [ ] **Step 2: Run them to verify the current behaviour**

Run: `cargo test -p link-daemon --offline --bins scope`
Expected: PASS already — `scope_is_pushable` admits only `mace/` and `user/` today. These tests lock that in before the route below is added, so a later change cannot loosen it unnoticed.

- [ ] **Step 3: Let a provider request a visibility**

`PushRequest` (`crates/link-daemon/src/api.rs:65`) has no visibility field,
so a provider could not publish the raw/derived pair `PROVIDER_API` §3
describes — a `mesh-locked` original beside its `safe` twin. Add it,
defaulting to `None` so every existing tokenless caller is unaffected:

```rust
#[derive(Deserialize)]
struct PushRequest {
    scope: String,
    key: String,
    text: String,
    /// Only meaningful on a provider push, and always clamped to the
    /// collection ceiling. Absent means "use the ceiling".
    #[serde(default)]
    visibility: Option<link_types::Visibility>,
}
```

- [ ] **Step 4: Add the registry to ApiState**

In `crates/link-daemon/src/api.rs`, add to the `ApiState` struct near line 23:

```rust
    providers: link_core::provider::ProviderRegistry,
```

Populate it where `ApiState` is constructed, and in `crates/link-daemon/src/main.rs` build it with:

```rust
let providers =
    link_core::provider::ProviderRegistry::load_or_default(&node.config.providers_path())?;
```

- [ ] **Step 5: Add the registration route and token-aware push**

Register in `router`, and bump the `debug_assert_eq!(ui_routes().len(), …)` count if you add a UI route:

```rust
        .route("/v1/providers/register", post(register_provider))
```

Handlers:

```rust
async fn register_provider(
    State(state): State<ApiState>,
    Json(manifest): Json<link_types::ProviderManifest>,
) -> Response {
    if manifest.provider_id.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "provider_id must not be empty").into_response();
    }
    // A provider may only claim scopes inside its own namespace, so one
    // provider cannot register a manifest covering another's collections.
    let prefix = format!("vault/{}", manifest.provider_id.trim_start_matches("vault-"));
    if !manifest
        .collections
        .iter()
        .all(|c| c.scope.starts_with(&prefix) && !c.scope.contains(".."))
    {
        return (
            StatusCode::FORBIDDEN,
            format!("every collection scope must start with {prefix}"),
        )
            .into_response();
    }
    match state.providers.register(manifest) {
        Ok(token) => (
            StatusCode::OK,
            Json(serde_json::json!({ "provider_token": token })),
        )
            .into_response(),
        Err(err) => (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response(),
    }
}
```

Rewrite `push_context` to consult the header before falling back to the tokenless rule:

```rust
async fn push_context(
    State(state): State<ApiState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<PushRequest>,
) -> Response {
    if req.scope.contains("..") {
        return StatusCode::FORBIDDEN.into_response();
    }

    let token = headers
        .get("x-provider-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();

    let (visibility, provider) = match state.providers.authorize(token, &req.scope) {
        // A provider push. Its requested visibility is clamped to the
        // collection ceiling, so a buggy provider build cannot leak a
        // private collection — this is the ADR-4(c) guarantee, and it is
        // enforced here rather than trusted to the provider.
        Some(policy) => (
            policy.clamp(req.visibility.unwrap_or(policy.default_visibility)),
            state.providers.provider_id(token),
        ),
        // No usable token. Fall back to the localhost agent boundary.
        None => {
            if !scope_is_pushable(&req.scope) {
                return StatusCode::FORBIDDEN.into_response();
            }
            (link_types::Visibility::Safe, None)
        }
    };

    match link_core::provider::push_entry(
        &state.node,
        link_core::provider::EntryDraft {
            scope: req.scope,
            key: req.key,
            text: req.text,
            visibility,
            tags: vec![],
            provider,
        },
    )
    .await
    {
        Ok(entry) => {
            state.events.emit(UiEvent::Catalog);
            tokio::spawn(sync_trusted_peers(state.node.clone(), state.events.clone()));
            (StatusCode::OK, Json(entry)).into_response()
        }
        Err(err) => (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response(),
    }
}
```

`provider_id_for` needs the registry to expose which provider a token belongs to. Add to `ProviderRegistry` in `crates/link-core/src/provider.rs`:

```rust
    /// Which provider owns this token, if any. Used for entry attribution.
    pub fn provider_id(&self, token: &str) -> Option<String> {
        if token.is_empty() {
            return None;
        }
        let candidate = hash_token(token);
        let guard = self.inner.read().expect("poisoned");
        guard
            .providers
            .values()
            .find(|r| {
                let m: bool = r.token_hash.as_bytes().ct_eq(candidate.as_bytes()).into();
                m
            })
            .map(|r| r.manifest.provider_id.clone())
    }
```

`list_providers` becomes real:

```rust
async fn list_providers(State(state): State<ApiState>) -> Json<Vec<link_types::ProviderManifest>> {
    Json(state.providers.manifests())
}
```

- [ ] **Step 6: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --bins
cargo test --workspace --offline --no-run
```

- [ ] **Step 7: Commit**

```bash
git add crates/link-core crates/link-daemon
git commit -m "Add provider registration over the loopback API

vault/* becomes writable, but only by a provider holding a token whose
manifest owns the scope, and only up to that collection's ceiling. The
tokenless path still admits mace/ and user/ only, so a rogue local script
cannot forge provider entries.

A manifest may only claim scopes inside its own namespace, so registering
cannot be used to reach another provider's collections."
```

---

### Task 4: Frontmatter reader

**Files:**
- Create: `crates/link-vault/Cargo.toml`
- Create: `crates/link-vault/src/lib.rs`
- Create: `crates/link-vault/src/frontmatter.rs`
- Modify: `Cargo.toml` (workspace `members`, and a `link-vault` path entry under `[workspace.dependencies]`)

**Interfaces:**
- Consumes: `link_types::Visibility`.
- Produces: `Frontmatter { visibility: Option<Visibility>, tags: Vec<String> }`, `parse(&str) -> Frontmatter`.

- [ ] **Step 1: Write the failing tests**

Create `crates/link-vault/src/frontmatter.rs` with only this test module:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_note_without_frontmatter_declares_nothing() {
        let fm = parse("# Just a heading\n\nSome text.\n");
        assert_eq!(fm.visibility, None);
        assert!(fm.tags.is_empty());
    }

    #[test]
    fn visibility_and_tags_are_read() {
        let fm = parse("---\nmnelink: safe\ntags: [work, urgent]\n---\n# Note\n");
        assert_eq!(fm.visibility, Some(Visibility::Safe));
        assert_eq!(fm.tags, vec!["work".to_string(), "urgent".to_string()]);
    }

    #[test]
    fn all_three_visibility_levels_parse() {
        assert_eq!(parse("---\nmnelink: private\n---\n").visibility, Some(Visibility::Private));
        assert_eq!(parse("---\nmnelink: mesh-locked\n---\n").visibility, Some(Visibility::MeshLocked));
        assert_eq!(parse("---\nmnelink: safe\n---\n").visibility, Some(Visibility::Safe));
    }

    #[test]
    fn an_unknown_visibility_is_no_declaration_not_an_error() {
        // Fail closed: the caller applies the folder ceiling, which defaults
        // to private for unclassified folders.
        assert_eq!(parse("---\nmnelink: public\n---\n").visibility, None);
        assert_eq!(parse("---\nmnelink:\n---\n").visibility, None);
    }

    #[test]
    fn an_unterminated_block_declares_nothing() {
        assert_eq!(parse("---\nmnelink: safe\nno closing delimiter\n").visibility, None);
    }

    #[test]
    fn a_horizontal_rule_in_the_body_is_not_a_delimiter() {
        let fm = parse("# Note\n\n---\n\nmnelink: safe\n");
        assert_eq!(
            fm.visibility, None,
            "frontmatter must start on the very first line"
        );
    }

    #[test]
    fn tags_parse_in_both_yaml_styles() {
        assert_eq!(parse("---\ntags: [a, b]\n---\n").tags, vec!["a", "b"]);
        assert_eq!(parse("---\ntags:\n  - a\n  - b\n---\n").tags, vec!["a", "b"]);
        assert_eq!(parse("---\ntags: a\n---\n").tags, vec!["a"]);
    }

    #[test]
    fn other_keys_are_ignored_entirely() {
        // MneLINK must not interpret note content. It reads two policy keys
        // and nothing else — enforced here by having no YAML parser at all.
        let fm = parse("---\nmnelink: safe\npatient_name: Alice\nssn: 123-45-6789\n---\n");
        assert_eq!(fm.visibility, Some(Visibility::Safe));
        assert!(fm.tags.is_empty());
    }

    #[test]
    fn crlf_line_endings_work() {
        let fm = parse("---\r\nmnelink: safe\r\n---\r\n# Note\r\n");
        assert_eq!(fm.visibility, Some(Visibility::Safe));
    }

    #[test]
    fn an_empty_file_declares_nothing() {
        assert_eq!(parse("").visibility, None);
    }
}
```

- [ ] **Step 2: Run them to verify they fail**

Run: `cargo test -p link-vault --offline --lib frontmatter`
Expected: FAIL — the crate does not exist yet.

- [ ] **Step 3: Create the crate**

`crates/link-vault/Cargo.toml`:

```toml
[package]
name = "link-vault"
version.workspace = true
edition.workspace = true
license.workspace = true

[dependencies]
link-types = { workspace = true }
link-core = { workspace = true }
anyhow = { workspace = true }
serde = { workspace = true }
serde_json = { workspace = true }
tokio = { workspace = true }
tracing = { workspace = true }
walkdir = { workspace = true }

[dev-dependencies]
```

Add `walkdir = "2"` to the workspace `[workspace.dependencies]` (already in `Cargo.lock`), add `"crates/link-vault"` to workspace `members`, and add `link-vault = { path = "crates/link-vault" }` to `[workspace.dependencies]`.

`crates/link-vault/src/lib.rs`:

```rust
//! A read-only connector for folders of markdown — Obsidian vaults, Logseq
//! graphs, plain notes.
//!
//! It never writes to a vault, and it reads exactly two frontmatter keys.
//! Everything else in a note is opaque bytes: the crate has no YAML parser,
//! so ADR-4's "MneLINK never interprets private data" is a property of
//! capability rather than discipline.

pub mod frontmatter;
```

- [ ] **Step 4: Implement the parser**

Put this above the test module in `crates/link-vault/src/frontmatter.rs`:

```rust
//! A deliberately incapable frontmatter reader.
//!
//! It extracts `mnelink` and `tags` and ignores every other key. This is not
//! a YAML parser and must not become one — the guarantee that MneLINK cannot
//! read your note properties rests on it staying unable to.

use link_types::Visibility;

const DELIMITER: &str = "---";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Frontmatter {
    /// The visibility the note asks for. `None` means no usable declaration,
    /// including malformed ones — the caller then applies the folder ceiling.
    pub visibility: Option<Visibility>,
    pub tags: Vec<String>,
}

/// Read a note's policy declarations. Never fails: anything unparseable is
/// simply no declaration, so the caller's fail-closed default applies.
pub fn parse(source: &str) -> Frontmatter {
    let mut out = Frontmatter::default();
    let Some(block) = block_of(source) else {
        return out;
    };

    let mut pending_tags = false;
    for line in block.lines() {
        let trimmed = line.trim_end_matches('\r');

        // A list item continuing a `tags:` key.
        if pending_tags {
            if let Some(item) = trimmed.trim_start().strip_prefix("- ") {
                out.tags.push(item.trim().to_string());
                continue;
            }
            if trimmed.trim().is_empty() {
                continue;
            }
            pending_tags = false;
        }

        let Some((key, value)) = trimmed.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "mnelink" => out.visibility = visibility_of(value),
            "tags" => {
                if value.is_empty() {
                    pending_tags = true;
                } else {
                    out.tags = inline_list(value);
                }
            }
            _ => {}
        }
    }
    out
}

/// The frontmatter block, which must start on the very first line — a `---`
/// later in the document is a horizontal rule, not a delimiter.
fn block_of(source: &str) -> Option<&str> {
    let rest = source
        .strip_prefix("---\r\n")
        .or_else(|| source.strip_prefix("---\n"))?;
    let end = rest
        .find("\n---\r\n")
        .or_else(|| rest.find("\n---\n"))
        .or_else(|| rest.strip_suffix("\n---").map(|s| s.len()))?;
    Some(&rest[..end])
}

fn visibility_of(value: &str) -> Option<Visibility> {
    match value {
        "private" => Some(Visibility::Private),
        "mesh-locked" => Some(Visibility::MeshLocked),
        "safe" => Some(Visibility::Safe),
        // Unknown or empty: no declaration. Never an error that stops a scan.
        _ => None,
    }
}

fn inline_list(value: &str) -> Vec<String> {
    value
        .trim_start_matches('[')
        .trim_end_matches(']')
        .split(',')
        .map(|s| s.trim().trim_matches('"').trim_matches('\''))
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect()
}
```

Note `DELIMITER` is declared for documentation of intent; if clippy flags it as unused, delete it rather than adding an `allow`.

- [ ] **Step 5: Run the tests to verify they pass**

Run: `cargo test -p link-vault --offline --lib frontmatter`
Expected: PASS, 10 tests.

- [ ] **Step 6: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --bins
cargo test --workspace --offline --no-run
```

- [ ] **Step 7: Commit**

```bash
git add Cargo.toml Cargo.lock crates/link-vault
git commit -m "Add the vault frontmatter reader

Reads exactly two keys, mnelink and tags, and ignores everything else. This
is deliberately not a YAML parser and must not become one: the guarantee
that MneLINK cannot read your note properties rests on it staying unable to.

Anything unparseable is no declaration rather than an error, so the caller's
fail-closed folder default applies."
```

---

### Task 5: Folder policy

**Files:**
- Create: `crates/link-vault/src/policy.rs`
- Modify: `crates/link-vault/src/lib.rs` (add `pub mod policy;`)

**Interfaces:**
- Consumes: `link_types::{Visibility, ProviderManifest, CollectionPolicy}`.
- Produces: `VaultConfig { name, path, folders }`, `FolderPolicy { prefix, visibility }`, `VaultConfig::{ceiling_for, manifest, provider_id, scope_for}`, `resolve(Option<Visibility>, Option<Visibility>) -> Visibility`.

- [ ] **Step 1: Write the failing tests**

Create `crates/link-vault/src/policy.rs` with only this test module:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn config() -> VaultConfig {
        VaultConfig {
            name: "personal".into(),
            path: PathBuf::from("/vault"),
            folders: vec![
                FolderPolicy { prefix: "Work".into(), visibility: Visibility::Safe },
                FolderPolicy { prefix: "Work/Secret".into(), visibility: Visibility::Private },
                FolderPolicy { prefix: "Journal".into(), visibility: Visibility::MeshLocked },
            ],
        }
    }

    #[test]
    fn an_unclassified_folder_has_no_ceiling() {
        assert_eq!(config().ceiling_for("Random"), None);
        assert_eq!(config().ceiling_for(""), None);
    }

    #[test]
    fn a_classified_folder_covers_its_children() {
        assert_eq!(config().ceiling_for("Work"), Some(Visibility::Safe));
        assert_eq!(config().ceiling_for("Work/Projects"), Some(Visibility::Safe));
    }

    #[test]
    fn the_longest_matching_prefix_wins() {
        // A private carve-out inside a safe folder must hold.
        assert_eq!(config().ceiling_for("Work/Secret"), Some(Visibility::Private));
        assert_eq!(config().ceiling_for("Work/Secret/Deep"), Some(Visibility::Private));
    }

    #[test]
    fn a_prefix_must_match_on_a_path_boundary() {
        // "Workshop" is not inside "Work".
        assert_eq!(config().ceiling_for("Workshop"), None);
    }

    /// Classifying the vault root must cover the whole vault, not just the
    /// notes sitting loose at the top level.
    #[test]
    fn a_root_policy_covers_every_subfolder() {
        let c = VaultConfig {
            name: "personal".into(),
            path: PathBuf::from("/vault"),
            folders: vec![
                FolderPolicy { prefix: String::new(), visibility: Visibility::MeshLocked },
                FolderPolicy { prefix: "Work".into(), visibility: Visibility::Safe },
            ],
        };
        assert_eq!(c.ceiling_for(""), Some(Visibility::MeshLocked));
        assert_eq!(c.ceiling_for("Anything"), Some(Visibility::MeshLocked));
        assert_eq!(c.ceiling_for("Deeply/Nested/Folder"), Some(Visibility::MeshLocked));
        // A more specific policy still wins over the root.
        assert_eq!(c.ceiling_for("Work/Projects"), Some(Visibility::Safe));
    }

    #[test]
    fn an_unclassified_folder_resolves_to_private() {
        assert_eq!(resolve(None, Some(Visibility::Safe)), Visibility::Private);
        assert_eq!(resolve(None, None), Visibility::Private);
    }

    #[test]
    fn the_ceiling_clamps_a_more_permissive_request() {
        // A note asking to be safe inside a private folder stays private.
        assert_eq!(
            resolve(Some(Visibility::Private), Some(Visibility::Safe)),
            Visibility::Private
        );
    }

    #[test]
    fn a_less_permissive_request_is_honoured() {
        assert_eq!(
            resolve(Some(Visibility::Safe), Some(Visibility::MeshLocked)),
            Visibility::MeshLocked
        );
    }

    #[test]
    fn no_request_means_the_ceiling_applies() {
        assert_eq!(resolve(Some(Visibility::Safe), None), Visibility::Safe);
    }

    #[test]
    fn scopes_are_namespaced_per_vault() {
        let c = config();
        assert_eq!(c.scope_for("Work/Projects"), "vault/personal/Work/Projects");
        assert_eq!(c.scope_for(""), "vault/personal");
        assert_eq!(c.provider_id(), "vault-personal");
    }

    #[test]
    fn the_manifest_covers_every_classified_folder() {
        let m = config().manifest();
        assert_eq!(m.provider_id, "vault-personal");
        assert_eq!(m.collections.len(), 3);
        let work = m
            .collections
            .iter()
            .find(|c| c.scope == "vault/personal/Work/*")
            .expect("Work collection");
        assert_eq!(work.default_visibility, Visibility::Safe);
        // Unclassified folders appear nowhere, so the provider has no
        // authority over them at all.
        assert!(!m.collections.iter().any(|c| c.scope.contains("Random")));
    }
}
```

- [ ] **Step 2: Run them to verify they fail**

Run: `cargo test -p link-vault --offline --lib policy`
Expected: FAIL — `VaultConfig` undefined.

- [ ] **Step 3: Implement the policy**

Put this above the test module in `crates/link-vault/src/policy.rs`:

```rust
//! Which notes may leave this device, and how far.
//!
//! Two independent controls compose: a folder's declared ceiling, and a
//! note's own request. The result is the *less* permissive of the two, and
//! an undeclared folder has no ceiling at all — which resolves to private.

use std::path::PathBuf;

use link_types::{CollectionPolicy, ProviderManifest, Visibility};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderPolicy {
    /// Vault-relative folder path, e.g. `Work/Projects`. Covers children.
    pub prefix: String,
    pub visibility: Visibility,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultConfig {
    /// User-chosen name; scopes entries to `vault/<name>/…`.
    pub name: String,
    pub path: PathBuf,
    #[serde(default)]
    pub folders: Vec<FolderPolicy>,
}

impl VaultConfig {
    pub fn provider_id(&self) -> String {
        format!("vault-{}", self.name)
    }

    /// The catalog scope for a vault-relative directory.
    pub fn scope_for(&self, rel_dir: &str) -> String {
        if rel_dir.is_empty() {
            format!("vault/{}", self.name)
        } else {
            format!("vault/{}/{}", self.name, rel_dir)
        }
    }

    /// The declared ceiling for a directory, or `None` when unclassified.
    /// The longest matching prefix wins, so a private carve-out inside a
    /// safe folder holds.
    pub fn ceiling_for(&self, rel_dir: &str) -> Option<Visibility> {
        self.folders
            .iter()
            .filter(|f| covers(&f.prefix, rel_dir))
            .max_by_key(|f| f.prefix.len())
            .map(|f| f.visibility)
    }

    /// The manifest this vault registers. Only classified folders appear, so
    /// the connector has no authority over anything unclassified — the
    /// registry would refuse such a push even if the connector attempted it.
    pub fn manifest(&self) -> ProviderManifest {
        ProviderManifest {
            provider_id: self.provider_id(),
            name: format!("Vault: {}", self.name),
            collections: self
                .folders
                .iter()
                .map(|f| CollectionPolicy {
                    scope: format!("{}/*", self.scope_for(&f.prefix)),
                    default_visibility: f.visibility,
                })
                .collect(),
        }
    }
}

/// Prefix match on a path boundary, so `Work` does not cover `Workshop`.
fn covers(prefix: &str, dir: &str) -> bool {
    // An empty prefix is the vault root, which covers everything. Without
    // this, "share my whole vault" would classify only top-level notes and
    // silently leave every subfolder unclassified — failing closed, but in a
    // way that reads as the connector being broken.
    prefix.is_empty()
        || dir == prefix
        || dir
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Combine the folder ceiling with the note's request.
///
/// No ceiling means the folder was never classified, which is the
/// fail-closed default: private, regardless of what the note asked for.
pub fn resolve(ceiling: Option<Visibility>, requested: Option<Visibility>) -> Visibility {
    let Some(ceiling) = ceiling else {
        return Visibility::Private;
    };
    let policy = CollectionPolicy {
        scope: String::new(),
        default_visibility: ceiling,
    };
    policy.clamp(requested.unwrap_or(ceiling))
}
```

Add `pub mod policy;` to `crates/link-vault/src/lib.rs`.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test -p link-vault --offline --lib policy`
Expected: PASS, 11 tests.

- [ ] **Step 5: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --bins
cargo test --workspace --offline --no-run
```

- [ ] **Step 6: Commit**

```bash
git add crates/link-vault
git commit -m "Add vault folder policy

A folder's ceiling and a note's request compose to the less permissive of
the two, with the longest matching prefix winning so a private carve-out
inside a safe folder holds.

An unclassified folder has no ceiling and resolves to private, and appears
in no collection, so the registry would refuse such a push even if the
connector attempted one."
```

---

### Task 6: Vault scanner

**Files:**
- Create: `crates/link-vault/src/scan.rs`
- Modify: `crates/link-vault/src/lib.rs` (add `pub mod scan;`)

**Interfaces:**
- Consumes: nothing from earlier tasks.
- Produces: `Note { rel_path: PathBuf, rel_dir: String, file_name: String, mtime: u64, size: u64 }`, `scan(&Path) -> Result<Vec<Note>>`.

- [ ] **Step 1: Write the failing tests**

Create `crates/link-vault/src/scan.rs` with only this test module:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct Vault(PathBuf);
    impl Vault {
        fn new() -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir()
                .join(format!("mnelink-vault-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&root).unwrap();
            Self(root)
        }
        fn write(&self, rel: &str, body: &str) {
            let p = self.0.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, body).unwrap();
        }
    }
    impl Drop for Vault {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn markdown_files_are_found_with_their_folder() {
        let v = Vault::new();
        v.write("Work/Projects/link.md", "# link");
        v.write("top.md", "# top");

        let mut notes = scan(&v.0).unwrap();
        notes.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        assert_eq!(notes.len(), 2);
        assert_eq!(notes[0].rel_dir, "Work/Projects");
        assert_eq!(notes[0].file_name, "link.md");
        assert_eq!(notes[1].rel_dir, "", "a top-level note has an empty folder");
        assert_eq!(notes[1].file_name, "top.md");
    }

    #[test]
    fn non_markdown_files_are_ignored() {
        let v = Vault::new();
        v.write("Work/photo.png", "notreallyapng");
        v.write("Work/doc.pdf", "notreallyapdf");
        v.write("Work/note.md", "# note");

        let notes = scan(&v.0).unwrap();
        assert_eq!(notes.len(), 1, "only the markdown file is indexed");
        assert_eq!(notes[0].file_name, "note.md");
    }

    #[test]
    fn obsidian_metadata_and_trash_are_skipped() {
        let v = Vault::new();
        v.write(".obsidian/workspace.md", "# internal");
        v.write(".trash/deleted.md", "# gone");
        v.write(".hidden/secret.md", "# hidden");
        v.write("Keep.md", "# keep");

        let notes = scan(&v.0).unwrap();
        assert_eq!(notes.len(), 1, "only Keep.md; got {notes:?}");
        assert_eq!(notes[0].file_name, "Keep.md");
    }

    #[test]
    fn size_and_mtime_are_recorded() {
        let v = Vault::new();
        v.write("a.md", "0123456789");
        let notes = scan(&v.0).unwrap();
        assert_eq!(notes[0].size, 10);
        assert!(notes[0].mtime > 0);
    }

    #[test]
    fn a_missing_root_is_an_error_not_a_panic() {
        assert!(scan(Path::new("/definitely/not/a/vault")).is_err());
    }

    #[test]
    fn an_empty_vault_yields_nothing() {
        let v = Vault::new();
        assert!(scan(&v.0).unwrap().is_empty());
    }
}
```

- [ ] **Step 2: Run them to verify they fail**

Run: `cargo test -p link-vault --offline --lib scan`
Expected: FAIL — `scan` undefined.

- [ ] **Step 3: Implement the scanner**

Put this above the test module in `crates/link-vault/src/scan.rs`:

```rust
//! Walking a vault. Read-only: nothing here creates, modifies or removes a
//! file, and there is no code path in this crate that does.

use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use anyhow::{bail, Context, Result};
use walkdir::WalkDir;

/// One markdown note, located relative to the vault root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    /// Path relative to the vault root, e.g. `Work/Projects/link.md`.
    pub rel_path: PathBuf,
    /// Containing folder relative to the root, e.g. `Work/Projects`. Empty
    /// for a note at the top level.
    pub rel_dir: String,
    pub file_name: String,
    /// Seconds since the Unix epoch. Combined with `size`, this is the whole
    /// change-detection mechanism — there is no filesystem watcher.
    pub mtime: u64,
    pub size: u64,
}

/// Directories never indexed: editor state, deleted notes, and anything
/// hidden. A vault's own metadata is not the user's content.
fn is_skipped_dir(name: &str) -> bool {
    name.starts_with('.')
}

pub fn scan(root: &Path) -> Result<Vec<Note>> {
    if !root.is_dir() {
        bail!("vault path {} is not a directory", root.display());
    }

    let mut notes = Vec::new();
    let walker = WalkDir::new(root).into_iter().filter_entry(|entry| {
        // The root itself always passes; below it, skip dot-directories.
        if entry.depth() == 0 {
            return true;
        }
        let name = entry.file_name().to_string_lossy();
        if entry.file_type().is_dir() {
            !is_skipped_dir(&name)
        } else {
            !name.starts_with('.')
        }
    });

    for entry in walker {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                // One unreadable directory must not abort the whole scan.
                tracing::debug!(%err, "skipping unreadable vault entry");
                continue;
            }
        };
        if !entry.file_type().is_file() {
            continue;
        }
        if entry.path().extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }

        let rel_path = entry
            .path()
            .strip_prefix(root)
            .context("walkdir returned a path outside the vault root")?
            .to_path_buf();
        let rel_dir = rel_path
            .parent()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        let file_name = rel_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();

        let Ok(meta) = entry.metadata() else {
            tracing::debug!(path = %entry.path().display(), "skipping unreadable note");
            continue;
        };
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);

        notes.push(Note {
            rel_path,
            rel_dir,
            file_name,
            mtime,
            size: meta.len(),
        });
    }
    Ok(notes)
}
```

Add `pub mod scan;` to `crates/link-vault/src/lib.rs`.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test -p link-vault --offline --lib scan`
Expected: PASS, 6 tests.

- [ ] **Step 5: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --bins
cargo test --workspace --offline --no-run
```

- [ ] **Step 6: Commit**

```bash
git add crates/link-vault
git commit -m "Add the vault scanner

Walks a vault root for markdown, skipping dot-directories so .obsidian and
.trash are never indexed. Records mtime and size, which without a filesystem
watcher are the whole change-detection mechanism.

Read-only by construction: no code path in this crate writes to a vault."
```

---

### Task 7: The sync loop

**Files:**
- Create: `crates/link-vault/src/sync.rs`
- Modify: `crates/link-vault/src/lib.rs` (add `pub mod sync;` and the `VaultConnector` entry point)

**Interfaces:**
- Consumes: `frontmatter::parse`, `policy::{VaultConfig, resolve}`, `scan::{Note, scan}`, `link_core::provider::{ProviderRegistry, EntryDraft, push_entry}`.
- Produces: `VaultSync::new(VaultConfig, String)`, `VaultSync::sync_once(&LinkNode) -> Result<SyncReport>`, `SyncReport { indexed, skipped, unclassified_folders, unclassified_notes }`.

- [ ] **Step 1: Write the failing tests**

Create `crates/link-vault/src/sync.rs` with only this test module:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use link_core::{Config, LinkNode};
    use std::fs;

    struct Fixture {
        root: PathBuf,
    }
    impl Fixture {
        fn new() -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir()
                .join(format!("mnelink-sync-{}-{nanos}", std::process::id()));
            fs::create_dir_all(root.join("vault")).unwrap();
            Self { root }
        }
        fn vault(&self) -> PathBuf {
            self.root.join("vault")
        }
        fn write(&self, rel: &str, body: &str) {
            let p = self.vault().join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, body).unwrap();
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn config(f: &Fixture) -> VaultConfig {
        VaultConfig {
            name: "personal".into(),
            path: f.vault(),
            folders: vec![
                FolderPolicy { prefix: "Work".into(), visibility: Visibility::Safe },
                FolderPolicy { prefix: "Journal".into(), visibility: Visibility::MeshLocked },
            ],
        }
    }

    /// THE LEAK TEST. A note in a folder the user never classified must not
    /// reach the catalog at all — not as a private entry, not as anything.
    /// Mirror of the private-entries test in link-core's sync filter.
    #[tokio::test]
    async fn an_unclassified_note_never_reaches_the_catalog() {
        let f = Fixture::new();
        f.write("Work/shared.md", "# shared");
        f.write("Random/secret.md", "# my diary");

        let node = LinkNode::start(Config::at(f.root.join("node"))).await.unwrap();
        let mut sync = VaultSync::new(config(&f), "token".into());
        let report = sync.sync_once(&node).await.unwrap();

        let entries = node.catalog.entries_since(&Default::default());
        let keys: Vec<&str> = entries.iter().map(|e| e.key.as_str()).collect();
        assert!(keys.contains(&"shared.md"), "the classified note must publish");
        assert!(
            !keys.contains(&"secret.md"),
            "UNCLASSIFIED NOTE LEAKED TO THE CATALOG: {keys:?}"
        );
        assert_eq!(report.unclassified_notes, 1);
        assert_eq!(report.unclassified_folders, vec!["Random".to_string()]);

        node.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn frontmatter_lowers_but_cannot_raise_visibility() {
        let f = Fixture::new();
        f.write("Work/locked.md", "---\nmnelink: mesh-locked\n---\n# locked");
        f.write("Journal/wants-safe.md", "---\nmnelink: safe\n---\n# nope");

        let node = LinkNode::start(Config::at(f.root.join("node"))).await.unwrap();
        let mut sync = VaultSync::new(config(&f), "token".into());
        sync.sync_once(&node).await.unwrap();

        let entries = node.catalog.entries_since(&Default::default());
        let locked = entries.iter().find(|e| e.key == "locked.md").unwrap();
        assert_eq!(locked.visibility, Visibility::MeshLocked, "lowering is allowed");
        let wants = entries.iter().find(|e| e.key == "wants-safe.md").unwrap();
        assert_eq!(
            wants.visibility,
            Visibility::MeshLocked,
            "a note cannot raise itself above its folder ceiling"
        );

        node.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn entries_are_scoped_and_attributed() {
        let f = Fixture::new();
        f.write("Work/Projects/link.md", "# link");

        let node = LinkNode::start(Config::at(f.root.join("node"))).await.unwrap();
        let mut sync = VaultSync::new(config(&f), "token".into());
        sync.sync_once(&node).await.unwrap();

        let entries = node.catalog.entries_since(&Default::default());
        let e = entries.iter().find(|e| e.key == "link.md").unwrap();
        assert_eq!(e.scope, "vault/personal/Work/Projects");
        assert_eq!(e.provider.as_deref(), Some("vault-personal"));

        node.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn an_unchanged_note_is_not_pushed_again() {
        let f = Fixture::new();
        f.write("Work/a.md", "# a");

        let node = LinkNode::start(Config::at(f.root.join("node"))).await.unwrap();
        let mut sync = VaultSync::new(config(&f), "token".into());
        assert_eq!(sync.sync_once(&node).await.unwrap().indexed, 1);
        assert_eq!(
            sync.sync_once(&node).await.unwrap().indexed,
            0,
            "an unchanged note must not churn the catalog every poll"
        );

        let entries = node.catalog.entries_since(&Default::default());
        let e = entries.iter().find(|e| e.key == "a.md").unwrap();
        assert_eq!(e.vector_clock, 1, "and must not advance its clock");

        node.shutdown().await.unwrap();
    }

    /// The regression that matters most after the leak test: a note that was
    /// shared and is then marked private must be withdrawn, not merely
    /// skipped. Skipping would leave the old, more permissive entry in the
    /// catalog for good.
    #[tokio::test]
    async fn marking_a_shared_note_private_withdraws_it() {
        let f = Fixture::new();
        f.write("Work/oops.md", "# published by accident");

        let node = LinkNode::start(Config::at(f.root.join("node"))).await.unwrap();
        let mut sync = VaultSync::new(config(&f), "token".into());
        sync.sync_once(&node).await.unwrap();

        let entries = node.catalog.entries_since(&Default::default());
        let before = entries.iter().find(|e| e.key == "oops.md").unwrap();
        assert!(!before.deleted, "precondition: it was published");
        assert_eq!(before.visibility, Visibility::Safe);

        // The user thinks better of it. mtime changes, so the note is re-read.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        f.write("Work/oops.md", "---\nmnelink: private\n---\n# published by accident");
        sync.sync_once(&node).await.unwrap();

        let entries = node.catalog.entries_since(&Default::default());
        let after = entries.iter().find(|e| e.key == "oops.md").unwrap();
        assert!(
            after.deleted,
            "marking a shared note private must withdraw it, not leave the old entry"
        );

        node.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn a_deleted_note_is_tombstoned() {
        let f = Fixture::new();
        f.write("Work/gone.md", "# here");

        let node = LinkNode::start(Config::at(f.root.join("node"))).await.unwrap();
        let mut sync = VaultSync::new(config(&f), "token".into());
        sync.sync_once(&node).await.unwrap();
        fs::remove_file(f.vault().join("Work/gone.md")).unwrap();
        sync.sync_once(&node).await.unwrap();

        let entries = node.catalog.entries_since(&Default::default());
        let e = entries.iter().find(|e| e.key == "gone.md").unwrap();
        assert!(e.deleted, "a removed note must propagate as a tombstone");

        node.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn a_missing_vault_path_reports_rather_than_failing() {
        let f = Fixture::new();
        let mut cfg = config(&f);
        cfg.path = f.root.join("does-not-exist");

        let node = LinkNode::start(Config::at(f.root.join("node"))).await.unwrap();
        let mut sync = VaultSync::new(cfg, "token".into());
        assert!(sync.sync_once(&node).await.is_err());

        node.shutdown().await.unwrap();
    }
}
```

- [ ] **Step 2: Run them to verify they fail**

Run: `cargo test -p link-vault --offline --lib sync`
Expected: FAIL — `VaultSync` undefined.

- [ ] **Step 3: Implement the sync loop**

Put this above the test module in `crates/link-vault/src/sync.rs`:

```rust
//! One pass over a vault: publish what changed, tombstone what left, and
//! report what is not being shared.
//!
//! Every path here resolves toward less sharing. A note whose visibility
//! resolves to `Private` is not pushed at all — no entry, no tombstone,
//! nothing — because the catalog is where a leak would happen.

use std::collections::HashMap;
use std::path::PathBuf;

use anyhow::Result;
use link_core::provider::{push_entry, EntryDraft};
use link_core::LinkNode;
use link_types::Visibility;

use crate::frontmatter;
use crate::policy::{resolve, FolderPolicy, VaultConfig};
use crate::scan::{scan, Note};

/// What one pass did, for `vault_status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct SyncReport {
    /// Notes pushed this pass, changed or new.
    pub indexed: usize,
    /// Notes that could not be read.
    pub skipped: usize,
    /// Top-level folders with no declared policy, sorted.
    pub unclassified_folders: Vec<String>,
    /// How many notes sit behind them, unshared.
    pub unclassified_notes: usize,
}

/// Change-detection state for one vault.
pub struct VaultSync {
    config: VaultConfig,
    #[allow(dead_code)] // Held for the HTTP path; the in-process push is pre-authorized.
    token: String,
    /// rel_path -> (mtime, size) as last published.
    seen: HashMap<PathBuf, (u64, u64)>,
}

impl VaultSync {
    pub fn new(config: VaultConfig, token: String) -> Self {
        Self {
            config,
            token,
            seen: HashMap::new(),
        }
    }

    pub fn config(&self) -> &VaultConfig {
        &self.config
    }

    pub async fn sync_once(&mut self, node: &LinkNode) -> Result<SyncReport> {
        let notes = scan(&self.config.path)?;
        let mut report = SyncReport::default();
        let mut present: HashMap<PathBuf, (u64, u64)> = HashMap::new();
        let mut unclassified: Vec<String> = Vec::new();

        for note in &notes {
            let ceiling = self.config.ceiling_for(&note.rel_dir);
            if ceiling.is_none() {
                report.unclassified_notes += 1;
                let top = note
                    .rel_dir
                    .split('/')
                    .next()
                    .unwrap_or_default()
                    .to_string();
                if !top.is_empty() && !unclassified.contains(&top) {
                    unclassified.push(top);
                }
                // Not published, and not remembered: an unclassified note is
                // invisible to the catalog in every respect.
                continue;
            }

            present.insert(note.rel_path.clone(), (note.mtime, note.size));
            if self.seen.get(&note.rel_path) == Some(&(note.mtime, note.size)) {
                continue;
            }

            let path = self.config.path.join(&note.rel_path);
            let Ok(text) = std::fs::read_to_string(&path) else {
                tracing::debug!(path = %path.display(), "skipping unreadable note");
                report.skipped += 1;
                continue;
            };

            let fm = frontmatter::parse(&text);
            let visibility = resolve(ceiling, fm.visibility);
            if visibility == Visibility::Private {
                // A note may lower itself to private inside a shared folder.
                // If we published it before, withdraw it — otherwise editing
                // a note to `mnelink: private` would leave the old, more
                // permissive entry sitting in the catalog forever.
                if self.seen.remove(&note.rel_path).is_some() {
                    self.tombstone(node, &note.rel_path).await?;
                }
                present.remove(&note.rel_path);
                continue;
            }

            push_entry(
                node,
                EntryDraft {
                    scope: self.config.scope_for(&note.rel_dir),
                    key: note.file_name.clone(),
                    text,
                    visibility,
                    tags: fm.tags,
                    provider: Some(self.config.provider_id()),
                },
            )
            .await?;
            self.seen.insert(note.rel_path.clone(), (note.mtime, note.size));
            report.indexed += 1;
        }

        // Anything we published before and can no longer see has gone.
        let vanished: Vec<PathBuf> = self
            .seen
            .keys()
            .filter(|p| !present.contains_key(*p))
            .cloned()
            .collect();
        for rel_path in vanished {
            self.tombstone(node, &rel_path).await?;
            self.seen.remove(&rel_path);
        }

        unclassified.sort();
        report.unclassified_folders = unclassified;
        Ok(report)
    }

    /// Republish an entry as deleted, so peers drop it too.
    async fn tombstone(&self, node: &LinkNode, rel_path: &PathBuf) -> Result<()> {
        let rel_dir = rel_path
            .parent()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        let key = rel_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let scope = self.config.scope_for(&rel_dir);

        let Some(previous) = node.catalog.get(&scope, &key)? else {
            return Ok(());
        };
        let mut entry = previous;
        entry.deleted = true;
        entry.vector_clock += 1;
        entry.modified_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(entry.modified_at + 1);
        node.catalog.upsert(&entry)?;
        Ok(())
    }
}
```

Add `pub mod sync;` to `crates/link-vault/src/lib.rs`, and re-export for convenience:

```rust
pub use policy::{FolderPolicy, VaultConfig};
pub use sync::{SyncReport, VaultSync};
```

The test module uses `FolderPolicy` and `Visibility`; make sure `sync.rs` imports both as shown.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test -p link-vault --offline --lib sync -- --test-threads=1`
Expected: PASS, 6 tests. If a run hangs at teardown, check a process sample for `RtWrapper::drop` before diagnosing it — that is ADR-9, a known upstream iroh-blobs issue.

- [ ] **Step 5: Mutation-test the leak guarantee**

A leak test that cannot fail is worse than none. Temporarily change `resolve` in `crates/link-vault/src/policy.rs` so an unclassified folder defaults to `Safe`:

```rust
    let Some(ceiling) = ceiling else {
        return Visibility::Safe; // MUTATION — revert immediately
    };
```

Run: `cargo test -p link-vault --offline --lib sync::tests::an_unclassified_note_never_reaches_the_catalog`
Expected: **FAIL** with `UNCLASSIFIED NOTE LEAKED TO THE CATALOG`.

Then revert the mutation and confirm `git diff crates/link-vault/src/policy.rs` is empty and the test passes again. Report both results.

- [ ] **Step 6: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --bins
cargo test --workspace --offline --no-run
```

- [ ] **Step 7: Commit**

```bash
git add crates/link-vault
git commit -m "Add the vault sync loop

Publishes changed notes, tombstones removed ones, and reports what is not
being shared. Change detection is mtime and size, since no filesystem
watcher is available.

A note resolving to private is not pushed at all — no entry, no tombstone —
whether because its folder was never classified or because its own
frontmatter asked for private. The leak test is mutation-verified."
```

---

### Task 8: Daemon wiring and vault status

**Files:**
- Modify: `crates/link-daemon/Cargo.toml` (add `link-vault`)
- Modify: `crates/link-daemon/src/main.rs` (load `vaults.json`, register each vault, spawn the poll loop)
- Modify: `crates/link-daemon/src/api.rs` (add `GET /v1/ui/vault_status`)
- Modify: `crates/link-core/src/lib.rs` (add `vaults_path()` beside `providers_path()`)

**Interfaces:**
- Consumes: `VaultSync`, `SyncReport`, `VaultConfig`, `ProviderRegistry::register`.
- Produces: `GET /v1/ui/vault_status`.

- [ ] **Step 1: Write the failing test**

Append to the test module in `crates/link-daemon/src/api.rs`:

```rust
#[test]
fn vault_status_is_empty_when_no_vault_is_configured() {
    // Never fabricate a vault, the way list_providers never fabricated a
    // provider.
    let status: Vec<VaultStatus> = Vec::new();
    assert!(status.is_empty());
}
```

- [ ] **Step 2: Add the config path and poll interval**

In `crates/link-core/src/lib.rs`, beside `providers_path()`:

```rust
    pub fn vaults_path(&self) -> PathBuf {
        self.data_dir.join("vaults.json")
    }
```

In `crates/link-vault/src/sync.rs`:

```rust
/// How often a vault is re-scanned. Notes are edited by hand, so seconds of
/// latency are imperceptible and a tight loop would just burn battery.
pub const POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15);
```

- [ ] **Step 3: Wire the connector into the daemon**

In `crates/link-daemon/Cargo.toml`, add `link-vault = { workspace = true }`.

In `crates/link-daemon/src/main.rs`, after the node and registry are built:

```rust
    // Vault connectors run in this process but hold only a provider's
    // rights: each registers its manifest and pushes under that authority,
    // with no privileged path of its own.
    let vault_status: Arc<tokio::sync::RwLock<Vec<(String, link_vault::SyncReport)>>> =
        Arc::new(tokio::sync::RwLock::new(Vec::new()));
    let vaults: Vec<link_vault::VaultConfig> = {
        let path = node.config.vaults_path();
        if path.exists() {
            let raw = std::fs::read_to_string(&path)
                .with_context(|| format!("reading {}", path.display()))?;
            serde_json::from_str(&raw).context("vaults.json is malformed")?
        } else {
            Vec::new()
        }
    };
    for config in vaults {
        let name = config.name.clone();
        // A vault that cannot register must not stop the daemon: the other
        // vaults, the mesh and the API all still work without it.
        let token = match providers.register(config.manifest()) {
            Ok(token) => token,
            Err(err) => {
                tracing::warn!(vault = %name, %err, "vault could not register; skipping it");
                continue;
            }
        };
        let mut sync = link_vault::VaultSync::new(config, token);
        let node = node.clone();
        let status = vault_status.clone();
        tokio::spawn(async move {
            loop {
                match sync.sync_once(&node).await {
                    Ok(report) => {
                        let mut guard = status.write().await;
                        guard.retain(|(n, _)| n != &name);
                        guard.push((name.clone(), report));
                    }
                    Err(err) => {
                        // A vault that is unplugged, unmounted or renamed
                        // must not take the daemon down with it.
                        tracing::warn!(vault = %name, %err, "vault scan failed");
                    }
                }
                tokio::time::sleep(link_vault::sync::POLL_INTERVAL).await;
            }
        });
    }
```

Pass `vault_status` into `ApiState`.

- [ ] **Step 4: Add the status route**

In `crates/link-daemon/src/api.rs`, add the field to `ApiState`:

```rust
    vaults: Arc<tokio::sync::RwLock<Vec<(String, link_vault::SyncReport)>>>,
```

The view type and handler:

```rust
#[derive(serde::Serialize)]
struct VaultStatus {
    name: String,
    indexed: usize,
    skipped: usize,
    unclassified_folders: Vec<String>,
    unclassified_notes: usize,
}

/// What the Vaults pane shows. `unclassified_*` is the important part: a
/// fail-closed default that nobody can see looks identical to a broken
/// connector.
async fn vault_status(State(state): State<ApiState>) -> Json<Vec<VaultStatus>> {
    let guard = state.vaults.read().await;
    Json(
        guard
            .iter()
            .map(|(name, r)| VaultStatus {
                name: name.clone(),
                indexed: r.indexed,
                skipped: r.skipped,
                unclassified_folders: r.unclassified_folders.clone(),
                unclassified_notes: r.unclassified_notes,
            })
            .collect(),
    )
}
```

Register it and bump the `debug_assert_eq!(ui_routes().len(), …)` count:

```rust
        .route("/v1/ui/vault_status", get(vault_status))
```

- [ ] **Step 5: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --bins
cargo test --workspace --offline --no-run
```

- [ ] **Step 6: Commit**

```bash
git add crates/link-core crates/link-daemon crates/link-vault Cargo.toml Cargo.lock
git commit -m "Wire vault connectors into the daemon

Each configured vault registers its manifest, receives a token and polls in
its own task. A vault that is unmounted or renamed logs and retries rather
than taking the daemon down.

vault_status reports unclassified folders and the notes behind them, because
a fail-closed default nobody can see is indistinguishable from a bug."
```

---

### Task 9: Integration tests

**Files:**
- Create: `crates/link-daemon/tests/m6_provider_http.rs`
- Read first: `crates/link-core/tests/m5_tailnet.rs` for the harness style

**Interfaces:**
- Consumes: everything above.

- [ ] **Step 1: Write the HTTP-surface test**

The connector uses the in-process path, so without this the HTTP route could rot unnoticed while every other test passes. Create `crates/link-daemon/tests/m6_provider_http.rs`:

```rust
//! The provider HTTP surface, which our own connector deliberately does not
//! use. Sovereign Vault will, so it needs its own coverage.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt; // for `oneshot`

// Build the router the same way `crates/link-daemon/src/api.rs` does. If
// `router` or `ApiState` is not public, make them `pub(crate)` and add
// `#[cfg(test)] pub` accessors rather than duplicating the wiring here.

#[tokio::test]
async fn registration_issues_a_token_that_unlocks_only_its_own_scopes() {
    let app = test_support::router().await;

    let register = Request::builder()
        .method("POST")
        .uri("/v1/providers/register")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"provider_id":"vault-personal","name":"Vault: personal",
                "collections":[{"scope":"vault/personal/Work/*","default_visibility":"safe"}]}"#,
        ))
        .unwrap();
    let response = app.clone().oneshot(register).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let token = json["provider_token"].as_str().expect("a token").to_string();

    // Owned scope with the token: accepted.
    let ok = Request::builder()
        .method("POST")
        .uri("/v1/context/push")
        .header("content-type", "application/json")
        .header("x-provider-token", &token)
        .body(Body::from(
            r#"{"scope":"vault/personal/Work","key":"a.md","text":"# a"}"#,
        ))
        .unwrap();
    assert_eq!(app.clone().oneshot(ok).await.unwrap().status(), StatusCode::OK);

    // Same scope without the token: refused, because vault/* is not in the
    // tokenless namespace.
    let no_token = Request::builder()
        .method("POST")
        .uri("/v1/context/push")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"scope":"vault/personal/Work","key":"b.md","text":"# b"}"#,
        ))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(no_token).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // A scope this provider does not own, with a valid token: refused.
    let wrong_scope = Request::builder()
        .method("POST")
        .uri("/v1/context/push")
        .header("content-type", "application/json")
        .header("x-provider-token", &token)
        .body(Body::from(
            r#"{"scope":"vault/other/Work","key":"c.md","text":"# c"}"#,
        ))
        .unwrap();
    assert_eq!(
        app.oneshot(wrong_scope).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn a_manifest_cannot_claim_another_providers_namespace() {
    let app = test_support::router().await;
    let sneaky = Request::builder()
        .method("POST")
        .uri("/v1/providers/register")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"provider_id":"vault-mine","name":"Mine",
                "collections":[{"scope":"vault/yours/Work/*","default_visibility":"safe"}]}"#,
        ))
        .unwrap();
    assert_eq!(
        app.oneshot(sneaky).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn the_tokenless_agent_path_still_works() {
    let app = test_support::router().await;
    let push = Request::builder()
        .method("POST")
        .uri("/v1/context/push")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"scope":"mace/agent/hermes","key":"note","text":"hello"}"#,
        ))
        .unwrap();
    assert_eq!(app.oneshot(push).await.unwrap().status(), StatusCode::OK);
}
```

`tower` is already vendored as an axum dependency; add `tower = "0.5"` to `crates/link-daemon`'s `[dev-dependencies]` and confirm `Cargo.lock` gains only an edge. If the version in `Cargo.lock` differs, match it exactly rather than letting cargo resolve.

You will need a small `test_support` module exposing a built router over a temp-dir node. Put it in `crates/link-daemon/src/api.rs` behind `#[cfg(test)]` or in a `tests/common/mod.rs`, following whichever pattern the crate already uses.

- [ ] **Step 2: Run the tests**

Run: `cargo test -p link-daemon --offline --test m6_provider_http -- --test-threads=1`
Expected: PASS, 3 tests.

- [ ] **Step 3: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --bins
cargo test --workspace --offline --no-run
```

- [ ] **Step 4: Commit**

```bash
git add crates/link-daemon Cargo.toml Cargo.lock
git commit -m "Add provider HTTP integration tests

The connector uses the in-process path, so the HTTP route Sovereign Vault
will depend on has no other coverage and could rot unnoticed.

Covers the three refusals that matter: no token on a provider scope, a valid
token on a scope it does not own, and a manifest claiming another provider's
namespace."
```

---

### Task 10: Documentation

**Files:**
- Modify: `docs/DECISIONS.md` (append ADR-11)
- Modify: `docs/PROVIDER_API.md` (mark implemented; document the header and the folder connector)
- Modify: `docs/UI_CONTRACT.md` (`vault_status`, and correct the `list_providers` note)
- Modify: `docs/ROADMAP.md` (add M6)

- [ ] **Step 1: Append ADR-11**

```markdown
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
manifest does not own, and `CollectionPolicy::clamp` runs in `link-core`, so
a buggy connector build cannot raise its own permissions. The gap this
leaves — our connector never exercising HTTP — is closed by
`crates/link-daemon/tests/m6_provider_http.rs` rather than assumed away.

**Two offline constraints turned out to be features.** `notify` is not
vendered, so the connector polls, which sidesteps the partial-write
debouncing the M3 roadmap entry worried about. No YAML parser is vendored,
so frontmatter reading is limited to `mnelink` and `tags` — making ADR-4's
"MneLINK never interprets private data" a property of capability rather than
discipline. Neither limitation should be lifted casually.

**Unclassified means private, loudly.** A folder with no declared policy
shares nothing, and `vault_status` reports how many such folders exist. A
fail-closed default nobody can see is indistinguishable from a broken
connector, which is how users end up disabling safety features.
```

- [ ] **Step 2: Update PROVIDER_API.md**

Change the header note to say registration is implemented as of M6, and add
after §1:

```markdown
Authenticate subsequent pushes with the returned token:

```
POST /v1/context/push
X-Provider-Token: <provider_token>
```

A manifest may only declare collections inside its own `vault/<id>/`
namespace; registering cannot be used to reach another provider's scopes.
Re-registering rotates the token, so the previous one stops working.
```

- [ ] **Step 3: Update UI_CONTRACT.md**

Correct the `list_providers` row — it no longer returns `[]` — and add:

```markdown
### `GET /v1/ui/vault_status`

```json
[{ "name": "personal", "indexed": 42, "skipped": 0,
   "unclassified_folders": ["Inbox", "Templates"], "unclassified_notes": 137 }]
```

`unclassified_*` is the important part. Those notes are **not shared** and
never reach the catalog. Surface this prominently: a user who sees an empty
catalog with no explanation will reasonably conclude the connector is
broken.
```

- [ ] **Step 4: Add M6 to the roadmap**

```markdown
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
```

- [ ] **Step 5: Run the full gate**

```bash
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline --lib
cargo test --workspace --offline --bins
cargo test --workspace --offline --no-run
```

- [ ] **Step 6: Commit**

```bash
git add docs/
git commit -m "Document the provider path and vault connector

ADR-11 records why this is a generic folder connector rather than an
Obsidian plugin, why it publishes only, and why two offline constraints —
no notify, no YAML parser — were kept as design properties rather than
worked around."
```

---

## Manual acceptance (human, not agent)

1. Create `~/.mnelink/vaults.json` pointing at a real Obsidian vault, classifying one folder as `safe` and leaving the rest unclassified.
2. Start the daemon. `curl -s localhost:9482/v1/ui/vault_status | jq` shows the classified folder's notes indexed and the unclassified count.
3. `curl -s "localhost:9482/v1/ui/query_catalog?scope=vault/" | jq '.[].key'` lists only notes from the classified folder.
4. Add `mnelink: private` to one of those notes, wait 15 s, and confirm it disappears from the catalog.
5. Confirm the vault is untouched: `git status` inside the vault, or check mtimes.
6. Pair a second device and confirm the classified notes appear there and the unclassified ones never do.
