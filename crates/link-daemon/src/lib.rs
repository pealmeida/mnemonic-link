//! Shared daemon API surface.
//!
//! The binary owns process startup and long-running tasks; these modules are
//! also exposed as a library so the HTTP surface can be exercised directly.

pub mod api;
#[allow(clippy::new_without_default)]
pub mod events;
pub mod pairing_queue;
pub mod settings;
pub mod views;
