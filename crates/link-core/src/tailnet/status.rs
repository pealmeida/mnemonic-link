//! Reading local Tailscale state by shelling out to `tailscale status --json`.
//!
//! Absence of Tailscale is a normal condition, not an error: most machines
//! do not run it, and the bridge simply stays unavailable.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use serde::Deserialize;

/// How long `tailscale status` may take before we kill it.
const STATUS_TIMEOUT: Duration = Duration::from_secs(5);

/// The executable's name on this platform. Windows needs the `.exe`
/// suffix, or joining it onto a `PATH` entry finds nothing and the bridge
/// reports "not installed" on a machine where Tailscale is running.
#[cfg(windows)]
const BINARY_NAME: &str = "tailscale.exe";
#[cfg(not(windows))]
const BINARY_NAME: &str = "tailscale";

/// Where a `tailscale` binary might live when it is not on `PATH`. The
/// macOS App Store build does not add itself, and the Windows installer
/// only updates `PATH` for shells started after installation.
#[cfg(windows)]
const BINARY_CANDIDATES: &[&str] = &[
    r"C:\Program Files\Tailscale\tailscale.exe",
    r"C:\Program Files (x86)\Tailscale\tailscale.exe",
];
#[cfg(not(windows))]
const BINARY_CANDIDATES: &[&str] = &[
    "/usr/local/bin/tailscale",
    "/opt/homebrew/bin/tailscale",
    "/usr/bin/tailscale",
    "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
];

/// The local Tailscale state, as far as the bridge cares about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TailnetStatus {
    /// No `tailscale` binary was found.
    NotInstalled,
    /// Installed, but not usable right now — stopped, logged out, starting.
    /// `reason` is Tailscale's own `BackendState`, shown verbatim in Settings.
    Inactive { reason: String },
    /// Up, logged in, with a usable view of the tailnet.
    Running(TailnetView),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TailnetView {
    /// This device's own tailnet addresses.
    pub self_addrs: Vec<IpAddr>,
    /// Online peers that have at least one address.
    pub peers: Vec<TailnetPeer>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailnetPeer {
    pub hostname: String,
    pub addrs: Vec<IpAddr>,
}

impl TailnetPeer {
    /// One address to talk to, preferring IPv4 because every tailnet has
    /// v4 while v6 depends on the host stack.
    pub fn preferred_addr(&self) -> Option<IpAddr> {
        self.addrs
            .iter()
            .find(|a| a.is_ipv4())
            .or_else(|| self.addrs.first())
            .copied()
    }
}

impl TailnetView {
    /// This device's own address, same preference rule as a peer's.
    pub fn preferred_self_addr(&self) -> Option<IpAddr> {
        self.self_addrs
            .iter()
            .find(|a| a.is_ipv4())
            .or_else(|| self.self_addrs.first())
            .copied()
    }
}

// --- Wire shape of `tailscale status --json` -------------------------------

#[derive(Deserialize)]
struct RawStatus {
    #[serde(rename = "BackendState", default)]
    backend_state: String,
    #[serde(rename = "Self", default)]
    self_node: Option<RawNode>,
    #[serde(rename = "Peer", default)]
    peer: Option<BTreeMap<String, RawNode>>,
}

#[derive(Deserialize)]
struct RawNode {
    #[serde(rename = "HostName", default)]
    host_name: String,
    #[serde(rename = "TailscaleIPs", default)]
    tailscale_ips: Vec<String>,
    #[serde(rename = "Online", default)]
    online: bool,
}

/// Addresses arrive as bare IPs, but tolerate a CIDR suffix defensively.
fn parse_addrs(raw: &[String]) -> Vec<IpAddr> {
    raw.iter()
        .filter_map(|s| s.split('/').next()?.parse::<IpAddr>().ok())
        .collect()
}

/// Parse `tailscale status --json`. `BTreeMap` keeps peer order stable
/// across sweeps, so discovery events do not churn.
pub fn parse_status(json: &str) -> Result<TailnetStatus> {
    let raw: RawStatus =
        serde_json::from_str(json).context("parsing `tailscale status --json` output")?;

    if raw.backend_state != "Running" {
        return Ok(TailnetStatus::Inactive {
            reason: raw.backend_state,
        });
    }

    let self_addrs = raw
        .self_node
        .map(|n| parse_addrs(&n.tailscale_ips))
        .unwrap_or_default();

    let peers = raw
        .peer
        .unwrap_or_default()
        .into_values()
        .filter(|n| n.online)
        .map(|n| TailnetPeer {
            hostname: n.host_name,
            addrs: parse_addrs(&n.tailscale_ips),
        })
        .filter(|p| !p.addrs.is_empty())
        .collect();

    Ok(TailnetStatus::Running(TailnetView { self_addrs, peers }))
}

// --- The source ------------------------------------------------------------

/// Where tailnet state comes from. A trait so the sweep can be tested
/// against a fixture instead of a real tailnet.
#[async_trait]
pub trait StatusSource: Send + Sync {
    async fn status(&self) -> TailnetStatus;
}

/// Reads state from the real `tailscale` CLI.
#[derive(Debug, Clone, Default)]
pub struct TailscaleCli {
    binary: Option<PathBuf>,
}

impl TailscaleCli {
    /// Locate a `tailscale` binary once, at construction.
    pub fn discover() -> Self {
        Self {
            binary: find_binary(),
        }
    }

    /// `true` when a binary was found. Settings uses this to distinguish
    /// "not installed" from "installed but stopped".
    pub fn is_installed(&self) -> bool {
        self.binary.is_some()
    }
}

fn find_binary() -> Option<PathBuf> {
    // `PATH` first, so a user-managed install wins over a bundled one.
    if let Ok(path) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join(BINARY_NAME);
            if is_executable(&candidate) {
                return Some(candidate);
            }
        }
    }
    BINARY_CANDIDATES
        .iter()
        .map(PathBuf::from)
        .find(|p| is_executable(p))
}

fn is_executable(path: &Path) -> bool {
    path.is_file()
}

#[async_trait]
impl StatusSource for TailscaleCli {
    async fn status(&self) -> TailnetStatus {
        let Some(binary) = self.binary.as_ref() else {
            return TailnetStatus::NotInstalled;
        };

        let child = match tokio::process::Command::new(binary)
            .args(["status", "--json"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .spawn()
        {
            Ok(child) => child,
            Err(err) => {
                tracing::debug!(%err, "could not run the tailscale binary");
                return TailnetStatus::NotInstalled;
            }
        };

        let output = match tokio::time::timeout(STATUS_TIMEOUT, child.wait_with_output()).await {
            Ok(Ok(output)) => output,
            Ok(Err(err)) => {
                tracing::debug!(%err, "tailscale status failed");
                return TailnetStatus::Inactive {
                    reason: "Unreadable".into(),
                };
            }
            Err(_) => {
                // `kill_on_drop` reaps the child when the future is dropped.
                tracing::warn!("tailscale status timed out after {STATUS_TIMEOUT:?}");
                return TailnetStatus::Inactive {
                    reason: "Timeout".into(),
                };
            }
        };

        let stdout = String::from_utf8_lossy(&output.stdout);
        match parse_status(&stdout) {
            Ok(status) => status,
            Err(err) => {
                tracing::debug!(%err, "could not parse tailscale status");
                TailnetStatus::Inactive {
                    reason: "Unreadable".into(),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    const RUNNING: &str = r#"{
      "BackendState": "Running",
      "Self": { "HostName": "mac-air", "TailscaleIPs": ["100.101.102.103", "fd7a:115c:a1e0::1"], "Online": true },
      "Peer": {
        "nodekey:aaa": { "HostName": "studio", "TailscaleIPs": ["100.64.0.7"], "Online": true },
        "nodekey:bbb": { "HostName": "phone",  "TailscaleIPs": ["100.64.0.8"], "Online": false }
      }
    }"#;

    #[test]
    fn running_status_lists_only_online_peers() {
        let TailnetStatus::Running(view) = parse_status(RUNNING).unwrap() else {
            panic!("expected Running");
        };
        assert_eq!(
            view.self_addrs[0],
            "100.101.102.103".parse::<IpAddr>().unwrap()
        );
        assert_eq!(view.peers.len(), 1, "the offline phone must be dropped");
        assert_eq!(view.peers[0].hostname, "studio");
        assert_eq!(
            view.peers[0].addrs,
            vec!["100.64.0.7".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn stopped_backend_is_inactive_not_an_error() {
        let json = r#"{"BackendState":"Stopped","Self":null,"Peer":null}"#;
        assert_eq!(
            parse_status(json).unwrap(),
            TailnetStatus::Inactive {
                reason: "Stopped".into()
            }
        );
    }

    #[test]
    fn needs_login_is_inactive() {
        let json = r#"{"BackendState":"NeedsLogin"}"#;
        assert_eq!(
            parse_status(json).unwrap(),
            TailnetStatus::Inactive {
                reason: "NeedsLogin".into()
            }
        );
    }

    #[test]
    fn running_with_no_peers_is_still_running() {
        let json = r#"{"BackendState":"Running","Self":{"HostName":"solo","TailscaleIPs":["100.64.0.1"],"Online":true}}"#;
        let TailnetStatus::Running(view) = parse_status(json).unwrap() else {
            panic!("expected Running");
        };
        assert!(view.peers.is_empty());
        assert_eq!(view.self_addrs.len(), 1);
    }

    #[test]
    fn peers_without_addresses_are_dropped() {
        let json = r#"{"BackendState":"Running","Self":{"TailscaleIPs":["100.64.0.1"]},
          "Peer":{"nodekey:ccc":{"HostName":"ghost","TailscaleIPs":[],"Online":true}}}"#;
        let TailnetStatus::Running(view) = parse_status(json).unwrap() else {
            panic!("expected Running");
        };
        assert!(
            view.peers.is_empty(),
            "a peer with no address is unreachable"
        );
    }

    #[test]
    fn ipv4_is_preferred_when_choosing_one_address() {
        let peer = TailnetPeer {
            hostname: "x".into(),
            addrs: vec![
                "fd7a:115c:a1e0::9".parse().unwrap(),
                "100.64.0.9".parse().unwrap(),
            ],
        };
        assert_eq!(
            peer.preferred_addr().unwrap(),
            "100.64.0.9".parse::<IpAddr>().unwrap()
        );
    }

    /// The Windows executable needs its suffix, or a PATH search finds
    /// nothing and the bridge reports "not installed" on a machine where
    /// Tailscale is running perfectly.
    #[test]
    fn the_binary_name_carries_the_platform_suffix() {
        if cfg!(windows) {
            assert_eq!(BINARY_NAME, "tailscale.exe");
        } else {
            assert_eq!(BINARY_NAME, "tailscale");
        }
        assert!(
            BINARY_CANDIDATES
                .iter()
                .all(|p| p.ends_with(BINARY_NAME) || p.ends_with("Tailscale")),
            "every fallback path must point at this platform's executable"
        );
    }

    #[test]
    fn garbage_json_is_an_error() {
        assert!(parse_status("not json").is_err());
    }
}
