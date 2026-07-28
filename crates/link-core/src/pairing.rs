//! Mutual pairing handshake (ALPN `mnelink/pair/1`).
//!
//! This is the ONE protocol that runs before trust exists, so it is the one
//! place the zero-trust accept gate is deliberately opened. Everything here is
//! therefore written to be boring and auditable: fixed-size JSON messages, no
//! dynamic dispatch, and no path that writes the trust store without an
//! explicit local confirmation.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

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
