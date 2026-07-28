//! A read-only connector for folders of markdown — Obsidian vaults, Logseq
//! graphs, plain notes.
//!
//! It never writes to a vault, and it reads exactly two frontmatter keys.
//! Everything else in a note is opaque bytes: the crate has no YAML parser,
//! so ADR-4's "MneLINK never interprets private data" is a property of
//! capability rather than discipline.

pub mod frontmatter;
pub mod policy;
pub mod scan;
pub mod sync;

pub use policy::{FolderPolicy, VaultConfig};
pub use sync::{SyncReport, VaultSync};
