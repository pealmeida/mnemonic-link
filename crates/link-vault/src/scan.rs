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
