//! A deliberately incapable frontmatter reader.
//!
//! It extracts `mnelink` and `tags` and ignores every other key. This is not
//! a YAML parser and must not become one — the guarantee that MneLINK cannot
//! read your note properties rests on it staying unable to.

use link_types::Visibility;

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
