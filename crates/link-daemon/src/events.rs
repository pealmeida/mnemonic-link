use serde::Serialize;
use tokio::sync::broadcast;

#[derive(Clone)]
pub struct Events(broadcast::Sender<UiEvent>);

impl Events {
    pub fn new() -> Self {
        let (sender, _) = broadcast::channel(64);
        Self(sender)
    }

    pub fn emit(&self, event: UiEvent) {
        let _ = self.0.send(event);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<UiEvent> {
        self.0.subscribe()
    }
}

// Grants and consent are reserved contract events for M3-full. Keeping their
// wire shapes here prevents the UI contract from drifting while no producer
// exists in this MVP.
#[allow(dead_code)]
#[derive(Debug, Clone, Serialize)]
pub enum UiEvent {
    Peers,
    Catalog,
    Grants,
    Transfer {
        id: String,
        node_id: String,
        percent: u8,
        rate_bps: u64,
    },
    Consent {
        id: String,
        device: String,
        fingerprint: String,
        scope: String,
        key: String,
        hash: String,
        size: u64,
    },
}

impl UiEvent {
    pub fn frame(&self) -> String {
        match self {
            Self::Peers => serde_json::json!({ "event": "link://peers" }),
            Self::Catalog => serde_json::json!({ "event": "link://catalog" }),
            Self::Grants => serde_json::json!({ "event": "link://grants" }),
            Self::Transfer {
                id,
                node_id,
                percent,
                rate_bps,
            } => serde_json::json!({
                "event": "link://transfer",
                "payload": { "id": id, "node_id": node_id, "percent": percent, "rate_bps": rate_bps },
            }),
            Self::Consent {
                id,
                device,
                fingerprint,
                scope,
                key,
                hash,
                size,
            } => serde_json::json!({
                "event": "link://consent",
                "payload": {
                    "id": id, "device": device, "fingerprint": fingerprint,
                    "scope": scope, "key": key, "hash": hash, "size": size,
                },
            }),
        }
        .to_string()
    }
}

/// Wait for a single event, returning `None` after `wait` elapses. Axum's
/// WebSocket feature is intentionally not enabled in this dependency-locked
/// MVP, so the HTTP bridge uses this long-poll seam and retries immediately.
pub async fn next_frame(events: Events, wait: std::time::Duration) -> Option<String> {
    let mut receiver = events.subscribe();
    match tokio::time::timeout(wait, receiver.recv()).await {
        Ok(Ok(event)) => Some(event.frame()),
        Ok(Err(broadcast::error::RecvError::Lagged(_)))
        | Ok(Err(broadcast::error::RecvError::Closed))
        | Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_subscriber_receives_a_verbatim_link_event_frame() {
        let events = Events::new();
        let mut receiver = events.subscribe();
        events.emit(UiEvent::Catalog);
        assert_eq!(
            receiver.recv().await.unwrap().frame(),
            r#"{"event":"link://catalog"}"#
        );
    }

    #[test]
    fn transfer_frame_keeps_the_contract_payload_shape() {
        assert_eq!(
            UiEvent::Transfer {
                id: "tx_1".into(),
                node_id: "node-a".into(),
                percent: 100,
                rate_bps: 42,
            }
            .frame(),
            r#"{"event":"link://transfer","payload":{"id":"tx_1","node_id":"node-a","percent":100,"rate_bps":42}}"#
        );
    }
}
