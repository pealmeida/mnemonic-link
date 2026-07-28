use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use link_core::catalog::Catalog;
use link_core::LinkNode;
use link_types::{MdceEntry, Visibility};
use serde::Deserialize;

#[derive(Clone)]
pub struct ApiState {
    pub node: Arc<LinkNode>,
}

#[derive(Debug, Deserialize)]
struct PushRequest {
    scope: String,
    key: String,
    text: String,
}

/// Namespaces a plain local agent may write without a provider token.
/// `vault/` is deliberately excluded: it belongs to a registered provider,
/// and provider registration does not exist until M3.
fn scope_is_pushable(scope: &str) -> bool {
    (scope.starts_with(link_types::scopes::MACE) || scope.starts_with(link_types::scopes::USER))
        && !scope.contains("..")
}

pub fn router(state: ApiState) -> axum::Router {
    use axum::routing::post;

    axum::Router::new()
        .route("/v1/context/push", post(push_context))
        .with_state(state)
}

pub async fn serve(state: ApiState) -> Result<()> {
    // Loopback ONLY. Never 0.0.0.0: this API is a local trust boundary.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 9482)).await?;
    tracing::info!("agent API listening on http://127.0.0.1:9482");
    axum::serve(listener, router(state)).await?;
    Ok(())
}

async fn push_context(State(state): State<ApiState>, Json(req): Json<PushRequest>) -> Response {
    if !scope_is_pushable(&req.scope) {
        return StatusCode::FORBIDDEN.into_response();
    }

    match push_context_inner(&state.node, req).await {
        Ok(entry) => (StatusCode::OK, Json(entry)).into_response(),
        Err(err) => (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response(),
    }
}

async fn push_context_inner(node: &LinkNode, req: PushRequest) -> Result<MdceEntry> {
    let catalog = Catalog::open(&node.config.catalog_path())?;
    let previous = catalog.get(&req.scope, &req.key)?;
    let vector_clock = previous
        .as_ref()
        .map(|entry| entry.vector_clock + 1)
        .unwrap_or(1);

    let temp_path = temp_push_path(node)?;
    tokio::fs::write(&temp_path, req.text.as_bytes())
        .await
        .with_context(|| format!("writing temporary push blob {}", temp_path.display()))?;
    let add_result = node.blobs.add_path(&temp_path).await;
    let _ = tokio::fs::remove_file(&temp_path).await;
    let (content_hash, content_size) = add_result?;

    let modified_at = unix_now()?;
    let entry = MdceEntry {
        id: previous
            .map(|entry| entry.id)
            .unwrap_or_else(|| new_entry_id(node, modified_at)),
        scope: req.scope,
        key: req.key,
        content_hash,
        content_size,
        origin_device_id: node.identity.node_id_string(),
        vector_clock,
        modified_at,
        ttl_seconds: None,
        tags: vec![],
        visibility: Visibility::Safe,
        provider: None,
        derived_from: None,
        deleted: false,
    };
    catalog.upsert(&entry)?;
    Ok(entry)
}

fn temp_push_path(node: &LinkNode) -> Result<std::path::PathBuf> {
    let dir = node.config.data_dir.join("agent-api-tmp");
    std::fs::create_dir_all(&dir)?;
    Ok(dir.join(format!("push-{}-{}.txt", std::process::id(), unix_now()?)))
}

fn unix_now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs())
}

fn new_entry_id(node: &LinkNode, modified_at: u64) -> String {
    format!(
        "local-{}-{modified_at}-{}",
        node.identity.node_id_string(),
        std::process::id()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_agent_and_user_scopes_are_writable_without_a_provider_token() {
        assert!(scope_is_pushable("mace/agent/hermes-01"));
        assert!(scope_is_pushable("user/manual-drop"));
        assert!(!scope_is_pushable("vault/finance/q3"));
        assert!(!scope_is_pushable("vaultish/nope"));
        assert!(!scope_is_pushable("../escape"));
    }
}
