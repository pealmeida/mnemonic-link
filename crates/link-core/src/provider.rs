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
use link_types::{CollectionPolicy, MdceEntry, ProviderManifest, Visibility};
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

    /// Authorize a push and clamp its visibility in one step.
    ///
    /// This is the **only** way to obtain an `Authorized` for a provider
    /// scope, and `push_entry` accepts nothing else — so a visibility that
    /// has not passed through `CollectionPolicy::clamp` cannot reach the
    /// catalog. That makes ADR-4(c) structural rather than a rule every
    /// caller has to remember.
    ///
    /// `None` means refused: unknown token, wrong provider, or a scope this
    /// provider does not own.
    pub fn authorize_push(
        &self,
        token: &str,
        scope: &str,
        requested: Option<Visibility>,
    ) -> Option<Authorized> {
        let policy = self.authorize(token, scope)?;
        Some(Authorized {
            visibility: policy.clamp(requested.unwrap_or(policy.default_visibility)),
            provider: self.provider_id(token),
        })
    }

    /// Which provider owns this token, if any. Used to attribute entries.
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
                let matches: bool = r.token_hash.as_bytes().ct_eq(candidate.as_bytes()).into();
                matches
            })
            .map(|r| r.manifest.provider_id.clone())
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
    std::fs::write(&inner.path, raw).with_context(|| format!("writing {}", inner.path.display()))
}

fn new_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

// ---------------------------------------------------------------------------
// Authorized entry push
// ---------------------------------------------------------------------------

/// Proof that a visibility has been clamped to a collection ceiling.
///
/// Deliberately unconstructable from outside except through
/// [`ProviderRegistry::authorize_push`] or [`Authorized::local_agent`]. The
/// fields are private, so no caller can assemble one with a visibility of
/// its own choosing — which is what makes "a buggy provider build cannot
/// leak a private collection" a property of the type system rather than of
/// everyone remembering to clamp.
#[derive(Debug, Clone)]
pub struct Authorized {
    visibility: Visibility,
    provider: Option<String>,
}

impl Authorized {
    /// The tokenless localhost boundary: a plain local agent writing `mace/`
    /// or `user/` scopes. Always `Safe`, never attributed to a provider.
    ///
    /// Callers must still check the scope is in that namespace —
    /// `scope_is_pushable` in the daemon — since this carries no scope.
    pub fn local_agent() -> Self {
        Self {
            visibility: Visibility::Safe,
            provider: None,
        }
    }

    pub fn visibility(&self) -> Visibility {
        self.visibility
    }

    pub fn provider(&self) -> Option<&str> {
        self.provider.as_deref()
    }
}

/// The content of one catalog entry. Carries no visibility: that comes from
/// the [`Authorized`] passed alongside it, so it cannot be spoofed here.
#[derive(Debug, Clone)]
pub struct EntryDraft {
    pub scope: String,
    pub key: String,
    pub text: String,
    pub tags: Vec<String>,
}

/// Store the payload as a blob and upsert its catalog entry.
///
/// Requires an [`Authorized`], which only the registry can mint. There is
/// therefore no path to the catalog that skips the ceiling clamp — not for
/// the HTTP handler, and not for a connector running in this process.
pub async fn push_entry(
    node: &crate::LinkNode,
    draft: EntryDraft,
    auth: &Authorized,
) -> Result<MdceEntry> {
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
        visibility: auth.visibility(),
        provider: auth.provider().map(str::to_string),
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
    format!(
        "local-{}-{modified_at}-{}",
        node.identity.node_id_string(),
        std::process::id()
    )
}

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
        assert!(reg
            .authorize("not-a-real-token", "vault/alpha/notes/work")
            .is_none());
        assert!(reg.authorize("", "vault/alpha/notes/work").is_none());
    }

    /// ADR-4(c): the ceiling is enforced by MneLINK, not trusted to the
    /// provider. A provider asking for more than its collection allows must
    /// be clamped down, however it asks.
    #[test]
    fn authorize_push_clamps_a_request_above_the_ceiling() {
        let (reg, _g) = registry();
        let token = reg.register(manifest("alpha")).unwrap();

        // journal/* is declared Private. Asking for Safe must not get it.
        let auth = reg
            .authorize_push(&token, "vault/alpha/journal/2026", Some(Visibility::Safe))
            .expect("owner is authorized");
        assert_eq!(
            auth.visibility(),
            Visibility::Private,
            "a provider must not be able to raise its own ceiling"
        );

        // notes/* is Safe, so a Safe request is honoured there.
        let auth = reg
            .authorize_push(&token, "vault/alpha/notes/work", Some(Visibility::Safe))
            .unwrap();
        assert_eq!(auth.visibility(), Visibility::Safe);

        // And a request *below* the ceiling is always honoured.
        let auth = reg
            .authorize_push(
                &token,
                "vault/alpha/notes/work",
                Some(Visibility::MeshLocked),
            )
            .unwrap();
        assert_eq!(auth.visibility(), Visibility::MeshLocked);
    }

    #[test]
    fn authorize_push_refuses_what_authorize_refuses() {
        let (reg, _g) = registry();
        let token = reg.register(manifest("alpha")).unwrap();
        assert!(reg
            .authorize_push(&token, "vault/beta/notes/x", Some(Visibility::Safe))
            .is_none());
        assert!(reg
            .authorize_push("bogus", "vault/alpha/notes/x", Some(Visibility::Safe))
            .is_none());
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

    #[tokio::test]
    async fn a_pushed_entry_carries_its_visibility_provider_and_tags() {
        let guard = tempdir::Guard::new();
        let node = crate::LinkNode::start(crate::Config::at(guard.path().join("node")))
            .await
            .unwrap();

        let reg = ProviderRegistry::load_or_default(&guard.path().join("providers.json")).unwrap();
        let token = reg.register(manifest("alpha")).unwrap();
        let auth = reg
            .authorize_push(&token, "vault/alpha/journal", Some(Visibility::MeshLocked))
            .expect("owner is authorized");

        let entry = push_entry(
            &node,
            EntryDraft {
                scope: "vault/alpha/journal".into(),
                key: "2026-07-28.md".into(),
                text: "# today".into(),
                tags: vec!["daily".into()],
            },
            &auth,
        )
        .await
        .unwrap();

        // The old push hardcoded Safe / no tags / no provider. All three must
        // now come from the draft, or a provider could not publish a
        // mesh-locked entry at all.
        // journal/* is declared Private in the manifest, so a request for
        // MeshLocked is clamped down. The caller does not get to choose.
        assert_eq!(entry.visibility, Visibility::Private);
        assert_eq!(entry.provider.as_deref(), Some("alpha"));
        assert_eq!(entry.tags, vec!["daily".to_string()]);
        assert_eq!(entry.vector_clock, 1);

        // A second push of the same logical key advances the clock rather
        // than creating a rival entry.
        let again = push_entry(
            &node,
            EntryDraft {
                scope: "vault/alpha/journal".into(),
                key: "2026-07-28.md".into(),
                text: "# today, revised".into(),
                tags: vec![],
            },
            &auth,
        )
        .await
        .unwrap();
        assert_eq!(again.vector_clock, 2);
        assert_eq!(again.id, entry.id, "same logical key keeps its identity");
        assert_ne!(again.content_hash, entry.content_hash);

        node.shutdown().await.unwrap();
    }

    /// Minimal scratch directory helper; the crate has no tempfile dependency.
    mod tempdir {
        use std::path::{Path, PathBuf};
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT: AtomicU64 = AtomicU64::new(0);

        pub struct Guard(PathBuf);
        impl Guard {
            pub fn new() -> Self {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos();
                let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
                let dir = std::env::temp_dir().join(format!(
                    "mnelink-provider-{}-{nanos}-{sequence}",
                    std::process::id()
                ));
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
