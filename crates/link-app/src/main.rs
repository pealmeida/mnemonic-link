//! `link-app` — the Tauri desktop shell for MneLINK on macOS.
//!
//! The window hosts the same `link-ui` surface the browser serves, loaded from
//! the local daemon at `127.0.0.1:9482`. That keeps ADR-8 intact: the shell is
//! a consumer of the same loopback API the CLI and any agent uses, with no
//! privileged path of its own. It is a *window*, not a second implementation.
//!
//! If no daemon is listening, the app starts one as a child process and waits
//! for it to answer before opening the window, so the shell is launchable on
//! its own rather than requiring a terminal alongside it.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::net::TcpStream;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

const API_HOST: &str = "127.0.0.1";
const API_PORT: u16 = 9482;
/// How long to wait for a daemon we spawned to start answering.
const DAEMON_READY_TIMEOUT: Duration = Duration::from_secs(30);

fn daemon_is_listening() -> bool {
    TcpStream::connect_timeout(
        &format!("{API_HOST}:{API_PORT}").parse().expect("valid addr"),
        Duration::from_millis(250),
    )
    .is_ok()
}

/// Start a daemon next to this binary. Returns `None` when one is already up,
/// so launching the app twice does not fight over the port.
fn spawn_daemon_if_needed() -> Option<Child> {
    if daemon_is_listening() {
        tracing::info!("reusing the daemon already listening on {API_HOST}:{API_PORT}");
        return None;
    }

    let exe = std::env::current_exe().ok()?;
    let daemon = exe.with_file_name("link-daemon");
    if !daemon.exists() {
        tracing::error!(
            path = %daemon.display(),
            "link-daemon not found next to link-app; build it with `cargo build -p link-daemon`"
        );
        return None;
    }

    tracing::info!(path = %daemon.display(), "starting a daemon for this session");
    let child = Command::new(daemon)
        .arg("--alias")
        .arg("This Mac")
        .spawn()
        .map_err(|err| tracing::error!(%err, "could not start link-daemon"))
        .ok()?;

    let deadline = Instant::now() + DAEMON_READY_TIMEOUT;
    while Instant::now() < deadline {
        if daemon_is_listening() {
            return Some(child);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    tracing::error!("daemon did not start answering within {DAEMON_READY_TIMEOUT:?}");
    Some(child)
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "link_app=info,link_core=info".into()),
        )
        .init();

    // Held for the process lifetime; dropping it would orphan the daemon.
    let daemon = spawn_daemon_if_needed();

    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("error while running the MneLINK shell");

    // Only stop a daemon this process started. One that was already running
    // belongs to whoever launched it.
    if let Some(mut child) = daemon {
        tracing::info!("stopping the daemon this app started");
        let _ = child.kill();
        let _ = child.wait();
    }
}
