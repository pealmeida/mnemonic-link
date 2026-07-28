//! Device identity: a persisted Ed25519 keypair.
//!
//! The public key **is** the device's NodeId on the mesh. The secret key is
//! written once to `<data_dir>/identity.key` (0600 on unix) and reused on
//! every start, so a device keeps its identity across restarts — which is
//! what makes `trusted_peers.json` meaningful.

use std::path::Path;

use anyhow::{Context, Result};
use iroh::{NodeId, SecretKey};

pub struct Identity {
    secret: SecretKey,
}

impl Identity {
    /// Load the key from `path`, or generate + persist a new one.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        if path.exists() {
            let bytes = std::fs::read(path)
                .with_context(|| format!("reading identity key {}", path.display()))?;
            let raw: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .context("identity.key is corrupt: expected exactly 32 bytes")?;
            return Ok(Self {
                secret: SecretKey::from_bytes(&raw),
            });
        }

        let secret = generate_secret();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, secret.to_bytes())
            .with_context(|| format!("writing identity key {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(Self { secret })
    }

    pub fn secret(&self) -> &SecretKey {
        &self.secret
    }

    pub fn node_id(&self) -> NodeId {
        self.secret.public()
    }

    /// Full NodeId in iroh's canonical string form (z-base32).
    pub fn node_id_string(&self) -> String {
        self.node_id().to_string()
    }

    /// Short human-checkable fingerprint for the pairing UX, shown on
    /// both devices during pairing so the user can compare them out of
    /// band ("does your screen also say `7f8a-92e1-0c4b`?").
    ///
    /// This is a *verification aid*, not a security boundary — the real
    /// check is the full NodeId exchanged during pairing.
    pub fn fingerprint(&self) -> String {
        fingerprint_of(&self.node_id())
    }
}

/// Fingerprint of a NodeId given in canonical string form. This is the
/// helper the CLI and UI use, so they never touch iroh types directly.
pub fn fingerprint_of_str(node_id: &str) -> Result<String> {
    use std::str::FromStr;
    let id = NodeId::from_str(node_id).context("invalid NodeId string")?;
    Ok(fingerprint_of(&id))
}

/// Format the first 6 bytes of a NodeId as `xxxx-xxxx-xxxx`.
pub fn fingerprint_of(node_id: &NodeId) -> String {
    let bytes = node_id.as_bytes();
    let hex: String = bytes.iter().take(6).map(|b| format!("{b:02x}")).collect();
    format!("{}-{}-{}", &hex[0..4], &hex[4..8], &hex[8..12])
}

/// The ONE version-sensitive call in this module. iroh's `SecretKey::
/// generate` signature has flip-flopped across versions between taking an
/// RNG argument and not. Against the pinned iroh 1.0.3, adjust to
/// whichever of these compiles (check docs.rs/iroh/1.0.3):
///   `SecretKey::generate(rand::rngs::OsRng)`   // rng-argument variant
///   `SecretKey::generate()`                    // no-argument variant
fn generate_secret() -> SecretKey {
    SecretKey::generate(rand::rngs::OsRng)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_persists_across_loads() {
        let dir = std::env::temp_dir().join(format!("mnelink-test-{}", std::process::id()));
        let path = dir.join("identity.key");
        let a = Identity::load_or_create(&path).unwrap();
        let b = Identity::load_or_create(&path).unwrap();
        assert_eq!(a.node_id_string(), b.node_id_string());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn fingerprint_is_stable_and_short() {
        let dir = std::env::temp_dir().join(format!("mnelink-test-fp-{}", std::process::id()));
        let id = Identity::load_or_create(&dir.join("identity.key")).unwrap();
        let fp = id.fingerprint();
        assert_eq!(fp.len(), 14); // xxxx-xxxx-xxxx
        assert_eq!(fp, id.fingerprint());
        std::fs::remove_dir_all(dir).ok();
    }
}
