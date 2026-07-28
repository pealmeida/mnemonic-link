//! One pass over a vault: publish what changed, withdraw what left, and
//! report what is not being shared.
//!
//! Every path here resolves toward *less* sharing. A note whose visibility
//! resolves to `Private` is not pushed at all — no entry, no tombstone,
//! nothing — because the catalog is where a leak would happen.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Result;
use link_core::provider::{push_entry, EntryDraft, ProviderRegistry};
use link_core::LinkNode;
use link_types::Visibility;

use crate::frontmatter;
use crate::policy::{resolve, VaultConfig};
use crate::scan::scan;

/// How often a vault is re-scanned. Notes are edited by hand, so seconds of
/// latency are imperceptible while a tight loop would just burn battery.
pub const POLL_INTERVAL: Duration = Duration::from_secs(15);

/// What one pass did, for `vault_status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct SyncReport {
    /// Notes pushed this pass, new or changed.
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
    /// This connector's provider token. Every push is authorized with it,
    /// exactly as an out-of-process provider would.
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

    /// Adopt an edited policy, keeping what we have already published.
    ///
    /// Retaining `seen` is the point: a folder dropped from the config must
    /// be recognised as previously-published so the next pass withdraws it.
    /// Starting fresh would silently orphan those entries in the catalog.
    pub fn reconfigure(&mut self, config: VaultConfig) {
        self.config = config;
    }

    /// One pass. Takes the registry because the connector authorizes like
    /// any other provider: it holds a token, and the ceiling is applied by
    /// `link-core`, not here. A buggy connector build cannot raise its own
    /// permissions.
    pub async fn sync_once(
        &mut self,
        node: &LinkNode,
        registry: &ProviderRegistry,
    ) -> Result<SyncReport> {
        let notes = scan(&self.config.path)?;
        let mut report = SyncReport::default();
        let mut present: HashMap<PathBuf, (u64, u64)> = HashMap::new();
        let mut unclassified: Vec<String> = Vec::new();

        for note in &notes {
            let ceiling = self.config.ceiling_for(&note.rel_dir);

            // Ask `resolve` for the most permissive outcome this folder could
            // ever produce. If even that is private, nothing here can publish,
            // so skip without reading the file — a note we will not share
            // should not be loaded into memory at all.
            //
            // Routing the decision through `resolve` rather than testing
            // `ceiling.is_none()` directly keeps ONE site deciding what may
            // leave this device. Two sites means someone can "fix" the
            // default in one and change nothing.
            if resolve(ceiling, Some(Visibility::Safe)) == Visibility::Private {
                if ceiling.is_none() {
                    report.unclassified_notes += 1;
                    let top = note.rel_dir.split('/').next().unwrap_or_default();
                    if !top.is_empty() && !unclassified.iter().any(|f| f == top) {
                        unclassified.push(top.to_string());
                    }
                }
                // If we published it before — the folder was reclassified, or
                // dropped from the config entirely — withdraw it.
                present.remove(&note.rel_path);
                if self.seen.remove(&note.rel_path).is_some() {
                    self.tombstone(node, &note.rel_path).await?;
                }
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
                // permissive entry sitting in the catalog for good.
                present.remove(&note.rel_path);
                if self.seen.remove(&note.rel_path).is_some() {
                    self.tombstone(node, &note.rel_path).await?;
                }
                continue;
            }

            let scope = self.config.scope_for(&note.rel_dir);
            // The registry has the last word on visibility. Our own `resolve`
            // above only decided whether to read the file at all.
            let Some(auth) = registry.authorize_push(&self.token, &scope, Some(visibility)) else {
                tracing::warn!(
                    %scope,
                    "vault is not authorized for its own scope; re-registering may be needed"
                );
                report.skipped += 1;
                continue;
            };
            push_entry(
                node,
                EntryDraft {
                    scope,
                    key: note.file_name.clone(),
                    text,
                    tags: fm.tags,
                },
                &auth,
            )
            .await?;
            self.seen
                .insert(note.rel_path.clone(), (note.mtime, note.size));
            report.indexed += 1;
        }

        // Anything published before that we can no longer see has gone.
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
    async fn tombstone(&self, node: &LinkNode, rel_path: &Path) -> Result<()> {
        let rel_dir = rel_path
            .parent()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        let key = rel_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let scope = self.config.scope_for(&rel_dir);

        let Some(mut entry) = node.catalog.get(&scope, &key)? else {
            return Ok(());
        };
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::FolderPolicy;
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
            let root =
                std::env::temp_dir().join(format!("mnelink-sync-{}-{nanos}", std::process::id()));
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

    /// Register a vault exactly as the daemon does, returning the registry
    /// and a sync primed with the issued token.
    fn setup(f: &Fixture, cfg: VaultConfig) -> (ProviderRegistry, VaultSync) {
        let registry =
            ProviderRegistry::load_or_default(&f.root.join("providers.json")).unwrap();
        let token = registry.register(cfg.manifest()).unwrap();
        (registry, VaultSync::new(cfg, token))
    }

    fn config(f: &Fixture) -> VaultConfig {
        VaultConfig {
            name: "personal".into(),
            path: f.vault(),
            folders: vec![
                FolderPolicy {
                    prefix: "Work".into(),
                    visibility: Visibility::Safe,
                },
                FolderPolicy {
                    prefix: "Journal".into(),
                    visibility: Visibility::MeshLocked,
                },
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

        let node = LinkNode::start(Config::at(f.root.join("node")))
            .await
            .unwrap();
        let (registry, mut sync) = setup(&f, config(&f));
        let report = sync.sync_once(&node, &registry).await.unwrap();

        let entries = node.catalog.entries_since(&Default::default()).unwrap();
        let keys: Vec<&str> = entries.iter().map(|e| e.key.as_str()).collect();
        assert!(
            keys.contains(&"shared.md"),
            "the classified note must publish"
        );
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

        let node = LinkNode::start(Config::at(f.root.join("node")))
            .await
            .unwrap();
        let (registry, mut sync) = setup(&f, config(&f));
        sync.sync_once(&node, &registry).await.unwrap();

        let entries = node.catalog.entries_since(&Default::default()).unwrap();
        let locked = entries.iter().find(|e| e.key == "locked.md").unwrap();
        assert_eq!(
            locked.visibility,
            Visibility::MeshLocked,
            "lowering is allowed"
        );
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

        let node = LinkNode::start(Config::at(f.root.join("node")))
            .await
            .unwrap();
        let (registry, mut sync) = setup(&f, config(&f));
        sync.sync_once(&node, &registry).await.unwrap();

        let entries = node.catalog.entries_since(&Default::default()).unwrap();
        let e = entries.iter().find(|e| e.key == "link.md").unwrap();
        assert_eq!(e.scope, "vault/personal/Work/Projects");
        assert_eq!(e.provider.as_deref(), Some("vault-personal"));

        node.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn an_unchanged_note_is_not_pushed_again() {
        let f = Fixture::new();
        f.write("Work/a.md", "# a");

        let node = LinkNode::start(Config::at(f.root.join("node")))
            .await
            .unwrap();
        let (registry, mut sync) = setup(&f, config(&f));
        assert_eq!(sync.sync_once(&node, &registry).await.unwrap().indexed, 1);
        assert_eq!(
            sync.sync_once(&node, &registry).await.unwrap().indexed,
            0,
            "an unchanged note must not churn the catalog every poll"
        );

        let entries = node.catalog.entries_since(&Default::default()).unwrap();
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

        let node = LinkNode::start(Config::at(f.root.join("node")))
            .await
            .unwrap();
        let (registry, mut sync) = setup(&f, config(&f));
        sync.sync_once(&node, &registry).await.unwrap();

        let entries = node.catalog.entries_since(&Default::default()).unwrap();
        let before = entries.iter().find(|e| e.key == "oops.md").unwrap();
        assert!(!before.deleted, "precondition: it was published");
        assert_eq!(before.visibility, Visibility::Safe);

        // The user thinks better of it. mtime has one-second resolution, so
        // wait past it or the change would look like no change at all.
        std::thread::sleep(Duration::from_millis(1100));
        f.write(
            "Work/oops.md",
            "---\nmnelink: private\n---\n# published by accident",
        );
        sync.sync_once(&node, &registry).await.unwrap();

        let entries = node.catalog.entries_since(&Default::default()).unwrap();
        let after = entries.iter().find(|e| e.key == "oops.md").unwrap();
        assert!(
            after.deleted,
            "marking a shared note private must withdraw it, not leave the old entry"
        );

        node.shutdown().await.unwrap();
    }

    /// Un-classifying a folder must withdraw what it already published.
    /// Removing a folder from the config is how a user says "stop sharing
    /// this", and it has to mean it retroactively.
    #[tokio::test]
    async fn unclassifying_a_folder_withdraws_its_notes() {
        let f = Fixture::new();
        f.write("Work/published.md", "# published");

        let node = LinkNode::start(Config::at(f.root.join("node")))
            .await
            .unwrap();
        let (registry, mut sync) = setup(&f, config(&f));
        sync.sync_once(&node, &registry).await.unwrap();

        let entries = node.catalog.entries_since(&Default::default()).unwrap();
        assert!(!entries.iter().find(|e| e.key == "published.md").unwrap().deleted);

        // The user drops Work from the config entirely.
        let mut stripped = config(&f);
        stripped.folders.retain(|p| p.prefix != "Work");
        sync.reconfigure(stripped);
        sync.sync_once(&node, &registry).await.unwrap();

        let entries = node.catalog.entries_since(&Default::default()).unwrap();
        let e = entries.iter().find(|e| e.key == "published.md").unwrap();
        assert!(
            e.deleted,
            "un-classifying a folder must withdraw what it already shared"
        );

        node.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn a_deleted_note_is_tombstoned() {
        let f = Fixture::new();
        f.write("Work/gone.md", "# here");

        let node = LinkNode::start(Config::at(f.root.join("node")))
            .await
            .unwrap();
        let (registry, mut sync) = setup(&f, config(&f));
        sync.sync_once(&node, &registry).await.unwrap();
        fs::remove_file(f.vault().join("Work/gone.md")).unwrap();
        sync.sync_once(&node, &registry).await.unwrap();

        let entries = node.catalog.entries_since(&Default::default()).unwrap();
        let e = entries.iter().find(|e| e.key == "gone.md").unwrap();
        assert!(e.deleted, "a removed note must propagate as a tombstone");

        node.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn a_missing_vault_path_reports_rather_than_failing() {
        let f = Fixture::new();
        let mut cfg = config(&f);
        cfg.path = f.root.join("does-not-exist");

        let node = LinkNode::start(Config::at(f.root.join("node")))
            .await
            .unwrap();
        let (registry, mut sync) = setup(&f, cfg);
        assert!(sync.sync_once(&node, &registry).await.is_err());

        node.shutdown().await.unwrap();
    }
}
