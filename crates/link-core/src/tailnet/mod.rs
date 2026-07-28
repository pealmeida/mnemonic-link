//! Reaching paired devices across networks over the user's own Tailscale
//! network. See docs/superpowers/specs/2026-07-28-tailnet-bridge-design.md.
//!
//! Tailscale supplies *reachability*. It supplies no trust: an unpaired
//! tailnet member is refused at both accept and dial, exactly like an
//! unpaired device on a café LAN.
//!
//! ADR-5: nothing in this module may import iroh. Addresses reach the
//! endpoint through the `AddressSink` trait, implemented in `iroh_adapter`.

use std::net::SocketAddr;

pub mod beacon;
pub mod status;
pub mod sweep;

/// How the tailnet bridge hands addresses to the transport.
///
/// This trait exists so that ADR-5 survives: `MemoryLookup` is an iroh type
/// and stays inside `iroh_adapter.rs`, while this module stays free of iroh
/// imports entirely.
pub trait AddressSink: Send + Sync {
    /// Tell the transport where `node_id` can be reached. Called on every
    /// sweep, so implementations must be idempotent.
    fn publish(&self, node_id: &str, addrs: Vec<SocketAddr>);
    /// Withdraw addresses for a peer we can no longer see.
    fn retract(&self, node_id: &str);
}
