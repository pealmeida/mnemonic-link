//! The identity beacon: one read-only document telling tailnet peers who
//! we are and where our QUIC endpoint is.
//!
//! This is deliberately hand-rolled rather than built on axum. The property
//! that matters is *this listener can never serve anything but identity*.
//! With a router that is a test somebody can regress; with a responder that
//! has no routing table it is structural.
//!
//! What it exposes — an endpoint id (a public key), an alias, a fingerprint
//! derived from that key, and socket addresses — is exactly what mDNS
//! already broadcasts unauthenticated to every LAN we join, including public
//! wifi. A tailnet is a smaller, authenticated set of devices.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// The beacon's fixed port. 9482 and 9483 are daemon API ports; reusing
/// either invites conflating the beacon with the API.
pub const BEACON_PORT: u16 = 9485;

/// The only path this listener answers.
const IDENTITY_PATH: &str = "/identity";
/// Request lines longer than this are refused unread.
const MAX_REQUEST_BYTES: usize = 1024;
/// Cap on a peer's reply, so a hostile beacon cannot exhaust our memory.
const MAX_RESPONSE_BYTES: u64 = 8 * 1024;
/// How long we wait for a peer's beacon before giving up on it this sweep.
const FETCH_TIMEOUT: Duration = Duration::from_secs(2);

const NOT_FOUND: &[u8] =
    b"HTTP/1.0 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

/// What a beacon publishes. Identity and reachability only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconIdentity {
    /// iroh EndpointId (z-base32 of the Ed25519 public key).
    pub endpoint_id: String,
    /// Human alias, the same one shown at pairing time.
    pub alias: String,
    /// Human-checkable fingerprint derived from the endpoint id.
    pub fingerprint: String,
    /// Where our QUIC endpoint can be reached on the tailnet.
    pub quic_addrs: Vec<String>,
}

/// A running beacon. Dropping it stops the listener.
#[derive(Debug)]
pub struct Beacon {
    local_addr: SocketAddr,
    task: JoinHandle<()>,
}

impl Beacon {
    /// Bind and start serving. `addr` should be this device's tailnet
    /// address — never `0.0.0.0`.
    pub async fn bind(addr: SocketAddr, identity: BeaconIdentity) -> Result<Self> {
        if addr.ip().is_unspecified() {
            bail!("refusing to bind the tailnet beacon to an unspecified address");
        }
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding the tailnet beacon on {addr}"))?;
        let local_addr = listener
            .local_addr()
            .context("reading the beacon's bound address")?;

        let body = serde_json::to_string(&identity).context("serialising beacon identity")?;
        let response = Arc::new(format!(
            "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        ));

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    continue;
                };
                let response = response.clone();
                tokio::spawn(async move {
                    let _ = serve_one(stream, response).await;
                });
            }
        });

        tracing::info!(%local_addr, "tailnet identity beacon listening");
        Ok(Self { local_addr, task })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

impl Drop for Beacon {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Answer one connection. There is no routing table here on purpose: the
/// request either is the identity request or it is refused.
async fn serve_one(mut stream: TcpStream, response: Arc<String>) -> Result<()> {
    let mut line = Vec::new();
    {
        let mut reader = BufReader::new(&mut stream).take(MAX_REQUEST_BYTES as u64);
        reader
            .read_until(b'\n', &mut line)
            .await
            .context("reading the beacon request line")?;
    }

    // An unterminated line means it hit the cap — refuse it unparsed.
    if !line.ends_with(b"\n") {
        stream.write_all(NOT_FOUND).await.ok();
        return Ok(());
    }

    let request = String::from_utf8_lossy(&line);
    let mut parts = request.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let path = parts.next().unwrap_or_default();

    if method == "GET" && path == IDENTITY_PATH {
        stream.write_all(response.as_bytes()).await.ok();
    } else {
        stream.write_all(NOT_FOUND).await.ok();
    }
    Ok(())
}

/// Fetch a peer's identity document.
pub async fn fetch(addr: SocketAddr) -> Result<BeaconIdentity> {
    tokio::time::timeout(FETCH_TIMEOUT, fetch_inner(addr))
        .await
        .map_err(|_| anyhow::anyhow!("beacon at {addr} did not answer within {FETCH_TIMEOUT:?}"))?
}

async fn fetch_inner(addr: SocketAddr) -> Result<BeaconIdentity> {
    let mut stream = TcpStream::connect(addr)
        .await
        .with_context(|| format!("connecting to the beacon at {addr}"))?;

    // HTTP/1.0 so the server closes the connection and the read terminates.
    stream
        .write_all(format!("GET {IDENTITY_PATH} HTTP/1.0\r\nHost: {addr}\r\n\r\n").as_bytes())
        .await
        .context("sending the beacon request")?;

    let mut raw = Vec::new();
    (&mut stream)
        .take(MAX_RESPONSE_BYTES)
        .read_to_end(&mut raw)
        .await
        .context("reading the beacon response")?;

    let text = String::from_utf8_lossy(&raw);
    if !text.starts_with("HTTP/1.0 200") && !text.starts_with("HTTP/1.1 200") {
        bail!("beacon at {addr} refused the identity request");
    }
    let Some((_headers, body)) = text.split_once("\r\n\r\n") else {
        bail!("beacon at {addr} sent no body");
    };
    serde_json::from_str(body).with_context(|| format!("parsing the beacon body from {addr}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    fn identity() -> BeaconIdentity {
        BeaconIdentity {
            endpoint_id: "abc123".into(),
            alias: "MacBook Air".into(),
            fingerprint: "7878-db70-b06c".into(),
            quic_addrs: vec!["100.101.102.103:41641".into()],
        }
    }

    async fn raw_request(addr: SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response
    }

    #[tokio::test]
    async fn serves_its_identity_document() {
        let beacon = Beacon::bind("127.0.0.1:0".parse().unwrap(), identity())
            .await
            .unwrap();
        let fetched = fetch(beacon.local_addr()).await.unwrap();
        assert_eq!(fetched, identity());
    }

    /// The containment test. This listener exists to answer exactly one
    /// question; anything else must be refused. This is the tailnet
    /// analogue of the private-entry leak test.
    #[tokio::test]
    async fn every_other_path_is_refused() {
        let beacon = Beacon::bind("127.0.0.1:0".parse().unwrap(), identity())
            .await
            .unwrap();
        for path in [
            "/",
            "/v1/context/query?scope=vault/",
            "/v1/ui/get_settings",
            "/v1/blobs/b3_dead",
            "/identity/../v1/ui/list_peers",
            "/identity2",
        ] {
            let response =
                raw_request(beacon.local_addr(), &format!("GET {path} HTTP/1.0\r\n\r\n")).await;
            assert!(
                response.starts_with("HTTP/1.0 404"),
                "path {path} must be refused, got: {response}"
            );
            assert!(
                !response.contains('{'),
                "path {path} must return no body, got: {response}"
            );
        }
    }

    #[tokio::test]
    async fn non_get_methods_are_refused() {
        let beacon = Beacon::bind("127.0.0.1:0".parse().unwrap(), identity())
            .await
            .unwrap();
        let response = raw_request(beacon.local_addr(), "POST /identity HTTP/1.0\r\n\r\n").await;
        assert!(response.starts_with("HTTP/1.0 404"), "got: {response}");
    }

    #[tokio::test]
    async fn an_oversized_request_line_is_refused() {
        let beacon = Beacon::bind("127.0.0.1:0".parse().unwrap(), identity())
            .await
            .unwrap();
        let long = "a".repeat(MAX_REQUEST_BYTES * 2);
        let response = raw_request(
            beacon.local_addr(),
            &format!("GET /{long} HTTP/1.0\r\n\r\n"),
        )
        .await;
        assert!(!response.contains('{'), "got: {response}");
    }

    #[tokio::test]
    async fn fetching_a_closed_port_errors_rather_than_hanging() {
        // Bind then drop, so the port is almost certainly free.
        let addr = {
            let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            probe.local_addr().unwrap()
        };
        assert!(fetch(addr).await.is_err());
    }

    #[tokio::test]
    async fn dropping_the_beacon_closes_the_listener() {
        let addr = {
            let beacon = Beacon::bind("127.0.0.1:0".parse().unwrap(), identity())
                .await
                .unwrap();
            beacon.local_addr()
        };
        // Give the aborted task a moment to release the socket.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(fetch(addr).await.is_err());
    }
}
