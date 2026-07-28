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
