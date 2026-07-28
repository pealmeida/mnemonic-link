//! Mutual pairing handshake (ALPN `mnelink/pair/1`).
//!
//! This is the ONE protocol that runs before trust exists, so it is the one
//! place the zero-trust accept gate is deliberately opened. Everything here is
//! therefore written to be boring and auditable: fixed-size JSON messages, no
//! dynamic dispatch, and no path that writes the trust store without an
//! explicit local confirmation.

use std::time::Duration;

use anyhow::{Context, Result};
use link_types::TrustedPeer;
use serde::{Deserialize, Serialize};

use crate::identity::fingerprint_of_str;
use crate::transport::{InboundPairing, MeshTransport};
use crate::LinkNode;

// Pairing runs before trust exists, so a broken or hostile peer must not be
// able to hold either side's task indefinitely after a connection is made.
/// Budget for a whole pairing handshake, including the human deciding.
///
/// Deliberately generous: the confirm callback may be a person comparing
/// fingerprints on two screens, not just a network round trip. A peer that
/// stalls therefore occupies one task for two minutes — acceptable, because
/// pairing is rare and each connection is handled independently.
pub const PAIRING_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PairMessage {
    /// Initiator -> responder. Announces who is asking to pair.
    Hello { node_id: String, alias: String },
    /// Responder -> initiator. The human on the responder said yes.
    Accept { node_id: String, alias: String },
    /// Responder -> initiator. The human said no, or the request timed out.
    Reject,
}

/// Newline-framed JSON. One message per line keeps the reader trivial and
/// makes a truncated write impossible to misparse as a complete message.
pub fn encode(msg: &PairMessage) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(msg).expect("PairMessage is always serializable");
    bytes.push(b'\n');
    bytes
}

pub fn decode(bytes: &[u8]) -> Result<PairMessage> {
    let text = std::str::from_utf8(bytes).context("pairing message was not utf-8")?;
    serde_json::from_str(text.trim_end()).context("malformed pairing message")
}

/// Initiator half. Confirms locally first, then dials, so a typo'd NodeId
/// never even opens a connection.
pub async fn initiate<F, Fut>(
    node: &LinkNode,
    target: &str,
    alias: &str,
    confirm: F,
) -> Result<Option<TrustedPeer>>
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let fingerprint = fingerprint_of_str(target)?;
    if !confirm(fingerprint.clone()).await {
        return Ok(None);
    }

    match tokio::time::timeout(
        PAIRING_HANDSHAKE_TIMEOUT,
        initiate_handshake(node, target, alias),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => anyhow::bail!(
            "pairing handshake with {fingerprint} timed out after {}s; try pairing again",
            PAIRING_HANDSHAKE_TIMEOUT.as_secs()
        ),
    }
}

async fn initiate_handshake(
    node: &LinkNode,
    target: &str,
    alias: &str,
) -> Result<Option<TrustedPeer>> {
    let mut stream = node.mesh.open_pairing(target).await?;
    if let Err(err) = stream
        .send(&encode(&PairMessage::Hello {
            node_id: node.identity.node_id_string(),
            alias: alias.to_string(),
        }))
        .await
    {
        let _ = stream.close().await;
        return Err(err);
    }

    let bytes = match stream.recv().await {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            let _ = stream.close().await;
            anyhow::bail!("peer closed the pairing stream without answering");
        }
        Err(err) => {
            let _ = stream.close().await;
            return Err(err);
        }
    };
    let message = match decode(&bytes) {
        Ok(message) => message,
        Err(err) => {
            let _ = stream.close().await;
            return Err(err);
        }
    };
    match message {
        PairMessage::Accept { node_id, alias } => {
            if node_id != target {
                let _ = stream.close().await;
                anyhow::bail!("peer answered with a different NodeId than we dialed");
            }
            stream.close().await?;
            Ok(Some(node.trust.add(node_id, alias)?))
        }
        PairMessage::Reject => {
            stream.close().await?;
            Ok(None)
        }
        PairMessage::Hello { .. } => {
            let _ = stream.close().await;
            anyhow::bail!("peer replied Hello to a Hello");
        }
    }
}

/// Responder half. `confirm` is handed the initiator's fingerprint and the
/// alias it announced.
pub async fn respond<F, Fut>(
    node: &LinkNode,
    inbound: InboundPairing,
    alias: &str,
    confirm: F,
) -> Result<Option<TrustedPeer>>
where
    F: FnOnce(String, String) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let peer_id = inbound.node_id.clone();
    match tokio::time::timeout(
        PAIRING_HANDSHAKE_TIMEOUT,
        respond_handshake(node, inbound, alias, confirm),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => anyhow::bail!(
            "pairing handshake with {peer_id} timed out after {}s; try pairing again",
            PAIRING_HANDSHAKE_TIMEOUT.as_secs()
        ),
    }
}

async fn respond_handshake<F, Fut>(
    node: &LinkNode,
    inbound: InboundPairing,
    alias: &str,
    confirm: F,
) -> Result<Option<TrustedPeer>>
where
    F: FnOnce(String, String) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let InboundPairing {
        node_id,
        mut stream,
    } = inbound;

    let bytes = match stream.recv().await {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            let _ = stream.close().await;
            anyhow::bail!("pairing stream closed before Hello");
        }
        Err(err) => {
            let _ = stream.close().await;
            return Err(err);
        }
    };
    let message = match decode(&bytes) {
        Ok(message) => message,
        Err(err) => {
            let _ = stream.close().await;
            return Err(err);
        }
    };
    let PairMessage::Hello {
        node_id: claimed,
        alias: peer_alias,
    } = message
    else {
        let _ = stream.close().await;
        anyhow::bail!("expected Hello as the first pairing message");
    };

    // The authenticated identity is the QUIC remote id, never the claim in
    // the payload. A mismatch means the peer is lying about who it is.
    if claimed != node_id {
        let _ = stream.close().await;
        anyhow::bail!("pairing Hello claimed a NodeId that is not the connection's");
    }

    let fingerprint = match fingerprint_of_str(&node_id) {
        Ok(fingerprint) => fingerprint,
        Err(err) => {
            let _ = stream.close().await;
            return Err(err);
        }
    };
    if !confirm(fingerprint.clone(), peer_alias.clone()).await {
        if let Err(err) = stream.send(&encode(&PairMessage::Reject)).await {
            let _ = stream.close().await;
            return Err(err);
        }
        stream.finish().await?;
        return Ok(None);
    }

    let peer = match node.trust.add(node_id, peer_alias) {
        Ok(peer) => peer,
        Err(err) => {
            let _ = stream.close().await;
            return Err(err);
        }
    };
    if let Err(err) = stream
        .send(&encode(&PairMessage::Accept {
            node_id: node.identity.node_id_string(),
            alias: alias.to_string(),
        }))
        .await
    {
        let _ = stream.close().await;
        return Err(err);
    }
    stream.finish().await?;
    Ok(Some(peer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_roundtrips_through_the_wire_format() {
        let msg = PairMessage::Hello {
            node_id: "abc123".into(),
            alias: "MacBook Air".into(),
        };
        let bytes = encode(&msg);
        assert_eq!(*bytes.last().unwrap(), b'\n', "messages are newline framed");
        assert_eq!(decode(&bytes).unwrap(), msg);
    }

    #[test]
    fn reject_roundtrips() {
        let bytes = encode(&PairMessage::Reject);
        assert_eq!(decode(&bytes).unwrap(), PairMessage::Reject);
    }

    #[test]
    fn decode_rejects_garbage() {
        assert!(decode(b"not json\n").is_err());
    }
}

#[cfg(test)]
mod consent_tests {
    /// The confirm callback must be able to await. Without this a daemon
    /// cannot ask a human — it can only answer instantly, which is why
    /// inbound pairing was rejected outright before M7.
    #[tokio::test]
    async fn a_confirm_callback_may_await() {
        async fn ask(_fingerprint: String, _alias: String) -> bool {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            true
        }
        fn accepts<F, Fut>(_f: F)
        where
            F: FnOnce(String, String) -> Fut,
            Fut: std::future::Future<Output = bool>,
        {
        }
        accepts(ask);
    }

    /// A human needs longer than a network round trip. The handshake budget
    /// must leave room for someone to compare fingerprints and answer.
    #[test]
    fn the_handshake_budget_accommodates_a_human() {
        assert!(
            super::PAIRING_HANDSHAKE_TIMEOUT >= std::time::Duration::from_secs(90),
            "a 30s budget expires while the user is still reading the fingerprint"
        );
    }
}
