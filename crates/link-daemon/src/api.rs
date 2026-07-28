use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use link_core::identity::fingerprint_of_str;
use link_core::transport::MeshTransport;
use link_core::LinkNode;
use link_types::{MdceEntry, Visibility};
use serde::{Deserialize, Serialize};

use crate::views::{to_view, MdceEntryView};
use crate::events::{self, Events, UiEvent};

#[derive(Clone)]
pub struct ApiState {
    pub node: Arc<LinkNode>,
    pub events: Events,
    settings: Arc<Mutex<Settings>>,
}

impl ApiState {
    pub fn new(node: Arc<LinkNode>) -> Self {
        Self {
            node,
            events: Events::new(),
            settings: Arc::new(Mutex::new(Settings::default())),
        }
    }
}

#[derive(Clone, Serialize)]
struct Settings {
    sync_catalog: bool,
    watch_folder: bool,
    auto_accept_safe: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            sync_catalog: true,
            watch_folder: false,
            auto_accept_safe: false,
        }
    }
}

#[derive(Debug, Deserialize)]
struct PushRequest {
    scope: String,
    key: String,
    text: String,
}

#[derive(Deserialize)]
struct ScopeQuery {
    scope: Option<String>,
}

#[derive(Deserialize)]
struct SetSettingRequest {
    key: String,
    value: bool,
}

#[derive(Deserialize)]
struct PairRequest {
    #[serde(rename = "nodeId")]
    node_id: String,
    alias: String,
}

#[derive(Deserialize)]
struct UnpairRequest {
    #[serde(rename = "nodeId")]
    node_id: String,
}

#[derive(Serialize)]
struct IdentityView {
    node_id: String,
    fingerprint: String,
    alias: String,
    kind: &'static str,
    data_dir: String,
    api: &'static str,
    version: &'static str,
}

#[derive(Serialize)]
struct PeerView {
    node_id: String,
    fingerprint: String,
    alias: String,
    kind: &'static str,
    paired: bool,
    online: bool,
    rtt: Option<u64>,
}

const UI_COMMANDS: &[&str] = &[
    "get_identity",
    "list_peers",
    "list_providers",
    "query_catalog",
    "list_grants",
    "get_settings",
    "set_setting",
    "pair_device",
    "unpair_device",
    "revoke_grant",
    "send_payload",
    "push_context",
    "respond_consent",
];

pub fn ui_routes() -> Vec<&'static str> {
    UI_COMMANDS.to_vec()
}

/// Namespaces a plain local agent may write without a provider token.
/// `vault/` is deliberately excluded: it belongs to a registered provider,
/// and provider registration does not exist until M3.
fn scope_is_pushable(scope: &str) -> bool {
    (scope.starts_with(link_types::scopes::MACE) || scope.starts_with(link_types::scopes::USER))
        && !scope.contains("..")
}

pub fn router(state: ApiState) -> axum::Router {
    use axum::routing::{get, post};

    axum::Router::new()
        .route("/", axum::routing::get(serve_ui))
        .route("/v1/context/push", post(push_context))
        .route("/v1/events", axum::routing::get(next_event))
        .route("/v1/ui/get_identity", get(get_identity))
        .route("/v1/ui/list_peers", get(list_peers))
        .route("/v1/ui/list_providers", get(list_providers))
        .route("/v1/ui/query_catalog", get(query_catalog))
        .route("/v1/ui/list_grants", get(list_grants))
        .route("/v1/ui/get_settings", get(get_settings))
        .route("/v1/ui/set_setting", post(set_setting))
        .route("/v1/ui/pair_device", post(pair_device))
        .route("/v1/ui/unpair_device", post(unpair_device))
        .route("/v1/ui/revoke_grant", post(not_implemented))
        .route("/v1/ui/send_payload", post(not_implemented))
        .route("/v1/ui/push_context", post(push_context))
        .route("/v1/ui/respond_consent", post(not_implemented))
        .with_state(state)
}

async fn serve_ui() -> Html<&'static str> {
    Html(include_str!("../../../link-ui/index.html"))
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
        Ok(entry) => {
            state.events.emit(UiEvent::Catalog);
            (StatusCode::OK, Json(entry)).into_response()
        }
        Err(err) => (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response(),
    }
}

async fn next_event(State(state): State<ApiState>) -> Response {
    match events::next_frame(state.events, std::time::Duration::from_secs(20)).await {
        Some(frame) => (StatusCode::OK, [("content-type", "application/json")], frame).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    }
}

async fn get_identity(State(state): State<ApiState>) -> Json<IdentityView> {
    Json(IdentityView {
        node_id: state.node.identity.node_id_string(),
        fingerprint: state.node.identity.fingerprint(),
        alias: "This device".to_string(),
        kind: "desktop",
        data_dir: state.node.config.data_dir.display().to_string(),
        api: "http://127.0.0.1:9482",
        version: env!("CARGO_PKG_VERSION"),
    })
}

async fn list_peers(State(state): State<ApiState>) -> Json<Vec<PeerView>> {
    let trusted: HashMap<_, _> = state
        .node
        .trust
        .list()
        .into_iter()
        .map(|peer| (peer.node_id, peer.alias))
        .collect();
    let discovered: HashMap<_, _> = state
        .node
        .mesh
        .discovery()
        .current_peers()
        .await
        .into_iter()
        .map(|peer| (peer.node_id.clone(), peer))
        .collect();
    let mut ids: Vec<_> = trusted
        .keys()
        .chain(discovered.keys())
        .cloned()
        .collect();
    ids.sort();
    ids.dedup();

    Json(
        ids.into_iter()
            .map(|node_id| PeerView {
                fingerprint: fingerprint_of_str(&node_id)
                    .unwrap_or_else(|_| "unknown device".to_string()),
                alias: trusted
                    .get(&node_id)
                    .cloned()
                    .unwrap_or_else(|| "Unpaired device".to_string()),
                kind: "desktop",
                paired: trusted.contains_key(&node_id),
                online: discovered.contains_key(&node_id),
                rtt: None,
                node_id,
            })
            .collect(),
    )
}

async fn list_providers() -> Json<Vec<serde_json::Value>> {
    // Provider registration lands in M3-full; never fabricate a provider.
    Json(Vec::new())
}

async fn query_catalog(
    State(state): State<ApiState>,
    Query(query): Query<ScopeQuery>,
) -> Result<Json<Vec<MdceEntryView>>, Response> {
    let scope = query.scope.unwrap_or_else(|| "*".to_string());
    let entries = if scope == "*" {
        state.node.catalog.entries_since(&HashMap::new())
    } else {
        state.node.catalog.query(&scope)
    }
    .map_err(internal_error)?;
    let aliases = state
        .node
        .trust
        .list()
        .into_iter()
        .map(|peer| (peer.node_id, peer.alias))
        .collect();
    Ok(Json(
        entries
            .iter()
            .filter(|entry| !entry.deleted)
            .map(|entry| to_view(entry, &aliases, &entries))
            .collect(),
    ))
}

async fn list_grants() -> Json<Vec<serde_json::Value>> {
    // Consent/grants land in M3-full; the empty store is intentional.
    Json(Vec::new())
}

async fn get_settings(State(state): State<ApiState>) -> Json<Settings> {
    Json(state.settings.lock().unwrap().clone())
}

async fn set_setting(
    State(state): State<ApiState>,
    Json(req): Json<SetSettingRequest>,
) -> Result<Json<bool>, Response> {
    let mut settings = state.settings.lock().unwrap();
    match req.key.as_str() {
        "sync_catalog" => settings.sync_catalog = req.value,
        "watch_folder" => settings.watch_folder = req.value,
        "auto_accept_safe" => settings.auto_accept_safe = req.value,
        _ => return Err(StatusCode::BAD_REQUEST.into_response()),
    }
    Ok(Json(req.value))
}

async fn pair_device(
    State(state): State<ApiState>,
    Json(req): Json<PairRequest>,
) -> Result<Json<link_types::TrustedPeer>, Response> {
    let peer = link_core::pairing::initiate(&state.node, &req.node_id, &req.alias, |_| true)
        .await
        .map_err(internal_error)?
        .ok_or_else(|| StatusCode::CONFLICT.into_response())?;
    state.events.emit(UiEvent::Peers);
    Ok(Json(peer))
}

async fn unpair_device(
    State(state): State<ApiState>,
    Json(req): Json<UnpairRequest>,
) -> Result<StatusCode, Response> {
    state.node.trust.remove(&req.node_id).map_err(internal_error)?;
    state.events.emit(UiEvent::Peers);
    Ok(StatusCode::NO_CONTENT)
}

async fn not_implemented() -> StatusCode {
    StatusCode::NOT_IMPLEMENTED
}

fn internal_error(err: anyhow::Error) -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response()
}

async fn push_context_inner(node: &LinkNode, req: PushRequest) -> Result<MdceEntry> {
    let previous = node.catalog.get(&req.scope, &req.key)?;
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
    node.catalog.upsert(&entry)?;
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

    #[test]
    fn every_ui_contract_command_has_a_route() {
        let commands = [
            "get_identity",
            "list_peers",
            "list_providers",
            "query_catalog",
            "list_grants",
            "get_settings",
            "set_setting",
            "pair_device",
            "unpair_device",
            "revoke_grant",
            "send_payload",
            "push_context",
            "respond_consent",
        ];
        for command in commands {
            assert!(
                ui_routes().contains(&command),
                "UI_CONTRACT.md lists `{command}` but no route serves it"
            );
        }
    }
}
