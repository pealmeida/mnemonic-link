use std::collections::HashMap;

use link_core::identity::fingerprint_of_str;
use link_types::MdceEntry;
use serde::Serialize;

/// UI-facing catalog entry. Policy and display resolution happen in the
/// daemon, leaving the browser to render only the data it receives.
#[derive(Debug, Clone, Serialize)]
pub struct MdceEntryView {
    pub id: String,
    pub scope: String,
    pub key: String,
    pub content_hash: String,
    pub content_size: u64,
    pub origin: String,
    pub visibility: link_types::Visibility,
    pub provider: Option<String>,
    pub modified_at: u64,
    pub tags: Vec<String>,
    pub safe_twin: Option<SafeTwin>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SafeTwin {
    pub key: String,
    pub content_hash: String,
    pub content_size: u64,
}

pub fn to_view(
    entry: &MdceEntry,
    aliases: &HashMap<String, String>,
    all: &[MdceEntry],
) -> MdceEntryView {
    let origin = aliases
        .get(&entry.origin_device_id)
        .cloned()
        .or_else(|| fingerprint_of_str(&entry.origin_device_id).ok())
        .unwrap_or_else(|| "unknown device".to_string());
    let safe_twin = all
        .iter()
        .find(|candidate| candidate.derived_from.as_deref() == Some(&entry.content_hash))
        .map(|candidate| SafeTwin {
            key: candidate.key.clone(),
            content_hash: candidate.content_hash.clone(),
            content_size: candidate.content_size,
        });

    MdceEntryView {
        id: entry.id.clone(),
        scope: entry.scope.clone(),
        key: entry.key.clone(),
        content_hash: entry.content_hash.clone(),
        content_size: entry.content_size,
        origin,
        visibility: entry.visibility,
        provider: entry.provider.clone(),
        modified_at: entry.modified_at,
        tags: entry.tags.clone(),
        safe_twin,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use link_types::Visibility;

    fn entry(key: &str, hash: &str, derived: Option<&str>) -> MdceEntry {
        MdceEntry {
            id: key.into(),
            scope: "vault/finance/q3".into(),
            key: key.into(),
            content_hash: hash.into(),
            content_size: 10,
            origin_device_id: "node-xyz".into(),
            vector_clock: 1,
            modified_at: 1,
            ttl_seconds: None,
            tags: vec![],
            visibility: Visibility::MeshLocked,
            provider: Some("sovereign-vault".into()),
            derived_from: derived.map(str::to_string),
            deleted: false,
        }
    }

    #[test]
    fn origin_resolves_to_the_trusted_alias() {
        let mut aliases = HashMap::new();
        aliases.insert("node-xyz".to_string(), "Workstation GPU".to_string());
        let raw = entry("receipts.csv", "b3_AAAA", None);
        let view = to_view(&raw, &aliases, std::slice::from_ref(&raw));
        assert_eq!(view.origin, "Workstation GPU");
    }

    #[test]
    fn an_unknown_origin_falls_back_to_a_fingerprint_not_a_raw_id() {
        let raw = entry("receipts.csv", "b3_AAAA", None);
        let view = to_view(&raw, &HashMap::new(), std::slice::from_ref(&raw));
        assert_ne!(view.origin, "node-xyz", "must not surface the raw NodeId");
    }

    #[test]
    fn safe_twin_is_linked_by_derived_from() {
        let raw = entry("locked.pdf", "b3_AAAA", None);
        let twin = entry("locked.safe.md", "b3_BBBB", Some("b3_AAAA"));
        let all = vec![raw.clone(), twin.clone()];
        let view = to_view(&raw, &HashMap::new(), &all);
        let twin = view.safe_twin.expect("twin should be linked");
        assert_eq!(twin.content_hash, "b3_BBBB");
    }

    #[test]
    fn an_entry_with_no_derivative_has_no_twin() {
        let raw = entry("plain.txt", "b3_CCCC", None);
        assert!(to_view(&raw, &HashMap::new(), std::slice::from_ref(&raw))
            .safe_twin
            .is_none());
    }
}
