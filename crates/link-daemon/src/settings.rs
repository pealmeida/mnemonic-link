//! Daemon settings, persisted so a restart does not silently undo a choice.

use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub sync_catalog: bool,
    pub watch_folder: bool,
    pub auto_accept_safe: bool,
    /// Reach peers over the user's Tailscale network. Off until the user
    /// turns it on: widening reachability is a deliberate act.
    pub tailnet_enabled: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            sync_catalog: true,
            watch_folder: false,
            auto_accept_safe: false,
            tailnet_enabled: false,
        }
    }
}

impl Settings {
    /// Read settings, falling back to defaults for a missing or unreadable
    /// file. A corrupt settings file must never stop the daemon starting —
    /// and `#[serde(default)]` means an unknown key from a newer build is
    /// ignored rather than fatal.
    pub fn load_or_default(path: &Path) -> Self {
        let Ok(raw) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        match serde_json::from_str(&raw) {
            Ok(settings) => settings,
            Err(err) => {
                tracing::warn!(%err, path = %path.display(), "settings file is unreadable; using defaults");
                Self::default()
            }
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        let raw = serde_json::to_string_pretty(self).context("serialising settings")?;
        std::fs::write(path, raw).with_context(|| format!("writing {}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("mnelink-settings-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("settings.json")
    }

    #[test]
    fn defaults_apply_when_no_file_exists() {
        let s = Settings::load_or_default(&temp());
        assert!(s.sync_catalog);
        assert!(
            !s.tailnet_enabled,
            "the bridge is opt-in and must stay off by default"
        );
    }

    #[test]
    fn settings_survive_a_restart() {
        let path = temp();
        {
            let mut s = Settings::load_or_default(&path);
            s.tailnet_enabled = true;
            s.save(&path).unwrap();
        }
        let reloaded = Settings::load_or_default(&path);
        assert!(
            reloaded.tailnet_enabled,
            "enabling the bridge must outlive the daemon that enabled it"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_corrupt_file_falls_back_to_defaults_rather_than_failing_to_start() {
        let path = temp();
        std::fs::write(&path, "{not json").unwrap();
        let s = Settings::load_or_default(&path);
        assert!(
            !s.tailnet_enabled,
            "and the fallback must be the safe direction"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn an_unknown_key_in_the_file_is_ignored() {
        // A settings file written by a newer build must not stop an older
        // one from starting.
        let path = temp();
        std::fs::write(&path, r#"{"sync_catalog":true,"from_the_future":42}"#).unwrap();
        let s = Settings::load_or_default(&path);
        assert!(s.sync_catalog);
        let _ = std::fs::remove_file(&path);
    }
}
