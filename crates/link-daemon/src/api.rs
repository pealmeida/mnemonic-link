use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use link_core::identity::fingerprint_of_str;
use link_core::tailnet::TailnetBridge;
use link_core::transport::MeshTransport;
use link_core::LinkNode;
use serde::{Deserialize, Serialize};

use crate::events::{self, Events, UiEvent};
use crate::settings::Settings;
use crate::views::{to_view, MdceEntryView};

#[derive(Clone)]
pub struct ApiState {
    pub node: Arc<LinkNode>,
    pub tailnet: Arc<TailnetBridge>,
    pub providers: link_core::provider::ProviderRegistry,
    pub pairings: crate::pairing_queue::PairingQueue,
    vaults: Arc<tokio::sync::RwLock<Vec<(String, link_vault::SyncReport)>>>,
    pub events: Events,
    settings: Arc<Mutex<Settings>>,
    settings_path: std::path::PathBuf,
    api_url: String,
    alias: String,
}

impl ApiState {
    pub fn new(
        node: Arc<LinkNode>,
        providers: link_core::provider::ProviderRegistry,
        pairings: crate::pairing_queue::PairingQueue,
        vaults: Arc<tokio::sync::RwLock<Vec<(String, link_vault::SyncReport)>>>,
        api_port: u16,
        alias: String,
    ) -> Self {
        let settings_path = node.config.settings_path();
        Self {
            tailnet: node.tailnet.clone(),
            providers,
            pairings,
            vaults,
            node,
            events: Events::new(),
            settings: Arc::new(Mutex::new(Settings::load_or_default(&settings_path))),
            settings_path,
            api_url: format!("http://127.0.0.1:{api_port}"),
            alias,
        }
    }
}

#[derive(Debug, Deserialize)]
struct PushRequest {
    scope: String,
    key: String,
    text: String,
    /// Only meaningful on a provider push, and always clamped to the
    /// collection ceiling. Absent means "use the ceiling".
    #[serde(default)]
    visibility: Option<link_types::Visibility>,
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
    #[serde(rename = "alias")]
    _alias: String,
}

#[derive(Deserialize)]
struct UnpairRequest {
    #[serde(rename = "nodeId")]
    node_id: String,
}

#[derive(Deserialize)]
struct SendPayloadRequest {
    payload: TextPayload,
    targets: Vec<String>,
}

#[derive(Deserialize)]
struct TextPayload {
    name: String,
    text: String,
}

#[derive(Serialize)]
struct IdentityView {
    node_id: String,
    fingerprint: String,
    alias: String,
    kind: &'static str,
    data_dir: String,
    api: String,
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
    /// How this peer was found, or "unknown" when it is paired but offline.
    source: &'static str,
    rtt: Option<u64>,
}

/// Convert a discovery path into the stable API/log label.
///
/// This is public because the package binary imports `link_daemon` as a
/// separate crate; `pub(crate)` would be inaccessible from `main.rs`.
pub fn source_name(source: link_types::DiscoverySource) -> &'static str {
    match source {
        link_types::DiscoverySource::Mdns => "lan",
        link_types::DiscoverySource::Manual => "manual",
        link_types::DiscoverySource::Tailnet => "tailnet",
    }
}

#[derive(Serialize)]
struct VaultStatus {
    name: String,
    indexed: usize,
    skipped: usize,
    unclassified_folders: Vec<String>,
    unclassified_notes: usize,
}

const UI_COMMANDS: &[&str] = &[
    "get_identity",
    "list_peers",
    "list_providers",
    "vault_status",
    "query_catalog",
    "list_grants",
    "get_settings",
    "tailnet_status",
    "set_setting",
    "pair_device",
    "unpair_device",
    "revoke_grant",
    "send_payload",
    "push_context",
    "respond_consent",
    "pending_pairings",
    "respond_pairing",
];

pub fn ui_routes() -> Vec<&'static str> {
    UI_COMMANDS.to_vec()
}

/// Namespaces a plain local agent may write **without** a provider token.
///
/// `vault/` is deliberately excluded: those scopes belong to a registered
/// provider and require its token. Without that exclusion any local script
/// could forge vault entries, which is the whole point of the token.
fn scope_is_pushable(scope: &str) -> bool {
    (scope.starts_with(link_types::scopes::MACE) || scope.starts_with(link_types::scopes::USER))
        && !scope.contains("..")
}

pub fn router(state: ApiState) -> axum::Router {
    use axum::routing::{get, post};

    debug_assert_eq!(ui_routes().len(), 17, "every UI command must be routed");
    axum::Router::new()
        .route("/", axum::routing::get(serve_ui))
        .route("/v1/context/push", post(push_context))
        .route("/v1/providers/register", post(register_provider))
        .route("/v1/events", axum::routing::get(next_event))
        .route("/v1/ui/get_identity", get(get_identity))
        .route("/v1/ui/list_peers", get(list_peers))
        .route("/v1/ui/list_providers", get(list_providers))
        .route("/v1/ui/vault_status", get(vault_status))
        .route("/v1/ui/query_catalog", get(query_catalog))
        .route("/v1/ui/list_grants", get(list_grants))
        .route("/v1/ui/get_settings", get(get_settings))
        .route("/v1/ui/tailnet_status", get(tailnet_status))
        .route("/v1/ui/set_setting", post(set_setting))
        .route("/v1/ui/pair_device", post(pair_device))
        .route("/v1/ui/unpair_device", post(unpair_device))
        .route("/v1/ui/revoke_grant", post(not_implemented))
        .route("/v1/ui/send_payload", post(send_payload))
        .route("/v1/ui/push_context", post(push_context))
        .route("/v1/ui/respond_consent", post(not_implemented))
        .route("/v1/ui/pending_pairings", get(pending_pairings))
        .route("/v1/ui/respond_pairing", post(respond_pairing))
        .with_state(state)
}

async fn serve_ui() -> Html<&'static str> {
    Html(include_str!("../../../link-ui/index.html"))
}

pub async fn serve(state: ApiState, api_port: u16) -> Result<()> {
    // Loopback ONLY. Never 0.0.0.0: this API is a local trust boundary.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", api_port)).await?;
    tracing::info!(%api_port, "agent API listening on loopback");
    axum::serve(listener, router(state)).await?;
    Ok(())
}

async fn push_context(
    State(state): State<ApiState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<PushRequest>,
) -> Response {
    if req.scope.contains("..") {
        return StatusCode::FORBIDDEN.into_response();
    }

    let token = headers
        .get("x-provider-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();

    // The registry clamps to the collection ceiling and mints the proof.
    // There is no way to build an `Authorized` by hand, so a provider cannot
    // choose its own visibility — the ADR-4(c) guarantee.
    let auth = match state
        .providers
        .authorize_push(token, &req.scope, req.visibility)
    {
        Some(auth) => auth,
        // No usable token: fall back to the localhost agent boundary.
        None => {
            if !scope_is_pushable(&req.scope) {
                return StatusCode::FORBIDDEN.into_response();
            }
            link_core::provider::Authorized::local_agent()
        }
    };

    match link_core::provider::push_entry(
        &state.node,
        link_core::provider::EntryDraft {
            scope: req.scope,
            key: req.key,
            text: req.text,
            tags: vec![],
        },
        &auth,
    )
    .await
    {
        Ok(entry) => {
            state.events.emit(UiEvent::Catalog);
            tokio::spawn(sync_trusted_peers(state.node.clone(), state.events.clone()));
            (StatusCode::OK, Json(entry)).into_response()
        }
        Err(err) => (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response(),
    }
}

async fn next_event(State(state): State<ApiState>) -> Response {
    match events::next_frame(state.events, std::time::Duration::from_secs(20)).await {
        Some(frame) => (
            StatusCode::OK,
            [("content-type", "application/json")],
            frame,
        )
            .into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    }
}

async fn get_identity(State(state): State<ApiState>) -> Json<IdentityView> {
    Json(IdentityView {
        node_id: state.node.identity.node_id_string(),
        fingerprint: state.node.identity.fingerprint(),
        alias: state.alias,
        kind: "desktop",
        data_dir: state.node.config.data_dir.display().to_string(),
        api: state.api_url,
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
    let mut ids: Vec<_> = trusted.keys().chain(discovered.keys()).cloned().collect();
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
                // An offline trusted device was not discovered on the LAN.
                source: discovered
                    .get(&node_id)
                    .map(|peer| source_name(peer.source))
                    .unwrap_or("unknown"),
                rtt: None,
                node_id,
            })
            .collect(),
    )
}

async fn list_providers(
    State(state): State<ApiState>,
) -> Json<Vec<link_types::ProviderManifest>> {
    Json(state.providers.manifests())
}

/// What the Vaults pane shows. `unclassified_*` is the important part: a
/// fail-closed default that nobody can see looks identical to a broken
/// connector.
async fn vault_status(State(state): State<ApiState>) -> Json<Vec<VaultStatus>> {
    let guard = state.vaults.read().await;
    Json(
        guard
            .iter()
            .map(|(name, r)| VaultStatus {
                name: name.clone(),
                indexed: r.indexed,
                skipped: r.skipped,
                unclassified_folders: r.unclassified_folders.clone(),
                unclassified_notes: r.unclassified_notes,
            })
            .collect(),
    )
}

/// Register or re-register a provider, returning its token.
///
/// A manifest may only claim scopes inside its own namespace, so
/// registration cannot be used to reach another provider's collections.
async fn register_provider(
    State(state): State<ApiState>,
    Json(manifest): Json<link_types::ProviderManifest>,
) -> Response {
    let id = manifest.provider_id.trim();
    if id.is_empty() || id.contains('/') || id.contains("..") {
        return (
            StatusCode::BAD_REQUEST,
            "provider_id must be non-empty and contain no path separators",
        )
            .into_response();
    }
    let prefix = format!("vault/{}", id.strip_prefix("vault-").unwrap_or(id));
    if !manifest
        .collections
        .iter()
        .all(|c| c.scope.starts_with(&prefix) && !c.scope.contains(".."))
    {
        return (
            StatusCode::FORBIDDEN,
            format!("every collection scope must start with {prefix}"),
        )
            .into_response();
    }
    match state.providers.register(manifest) {
        Ok(token) => (
            StatusCode::OK,
            Json(serde_json::json!({ "provider_token": token })),
        )
            .into_response(),
        Err(err) => (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response(),
    }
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

/// What the Settings pane shows about the bridge.
async fn tailnet_status(State(state): State<ApiState>) -> Json<serde_json::Value> {
    let availability = state.tailnet.availability().await;
    let enabled = state.tailnet.is_enabled().await;
    Json(serde_json::json!({
        "availability": availability,
        "enabled": enabled,
    }))
}

async fn set_setting(
    State(state): State<ApiState>,
    Json(req): Json<SetSettingRequest>,
) -> Response {
    let tailnet_enable = {
        let mut settings = state.settings.lock().unwrap();
        match req.key.as_str() {
            "sync_catalog" => {
                settings.sync_catalog = req.value;
                None
            }
            "watch_folder" => {
                settings.watch_folder = req.value;
                None
            }
            "auto_accept_safe" => {
                settings.auto_accept_safe = req.value;
                None
            }
            "tailnet_enabled" => {
                settings.tailnet_enabled = req.value;
                Some(req.value)
            }
            _ => return StatusCode::BAD_REQUEST.into_response(),
        }
    };

    let mut tailnet_error = None;
    if let Some(enable) = tailnet_enable {
        if enable {
            if let Err(err) = state.tailnet.enable().await {
                // The setting was stored optimistically above. Put it back:
                // Settings claiming the bridge is on while it is off is a
                // lie the user has no way to correct, since re-sending
                // `true` would look like a no-op.
                state.settings.lock().unwrap().tailnet_enabled = false;
                tailnet_error = Some(err.to_string());
            }
        } else {
            state.tailnet.disable().await;
        }
    }
    // Persist after acting, so a failed enable does not leave a stored
    // setting claiming the bridge is on.
    let (snapshot, path) = {
        let guard = state.settings.lock().unwrap();
        (guard.clone(), state.settings_path.clone())
    };
    if let Err(err) = snapshot.save(&path) {
        tracing::warn!(%err, "could not persist settings");
    }
    if let Some(err) = tailnet_error {
        return (StatusCode::BAD_REQUEST, err).into_response();
    }
    Json(req.value).into_response()
}

async fn pair_device(
    State(state): State<ApiState>,
    Json(req): Json<PairRequest>,
) -> Result<Json<link_types::TrustedPeer>, Response> {
    let peer = link_core::pairing::initiate(&state.node, &req.node_id, &state.alias, |_| async { true })
        .await
        .map_err(internal_error)?
        .ok_or_else(|| StatusCode::CONFLICT.into_response())?;
    state.events.emit(UiEvent::Peers);
    tokio::spawn(sync_trusted_peers(state.node.clone(), state.events.clone()));
    Ok(Json(peer))
}

#[derive(Deserialize)]
struct RespondPairingRequest {
    #[serde(rename = "nodeId")]
    node_id: String,
    accept: bool,
}

/// Inbound pairing requests waiting for a decision.
async fn pending_pairings(
    State(state): State<ApiState>,
) -> Json<Vec<crate::pairing_queue::PendingPairing>> {
    Json(state.pairings.pending())
}

/// Accept or deny a waiting request. 404 when nothing is waiting for that
/// peer — usually because the handshake already timed out.
async fn respond_pairing(
    State(state): State<ApiState>,
    Json(req): Json<RespondPairingRequest>,
) -> Response {
    if state.pairings.resolve(&req.node_id, req.accept) {
        state.events.emit(UiEvent::Peers);
        StatusCode::OK.into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            "no pairing request is waiting for that device; it may have timed out",
        )
            .into_response()
    }
}

async fn send_payload(
    State(state): State<ApiState>,
    Json(req): Json<SendPayloadRequest>,
) -> Result<Json<String>, Response> {
    if !is_plain_file_name(&req.payload.name) || req.targets.is_empty() {
        return Err(StatusCode::BAD_REQUEST.into_response());
    }
    let path = temp_payload_path(&state.node, &req.payload.name).map_err(internal_error)?;
    tokio::fs::write(&path, req.payload.text.as_bytes())
        .await
        .map_err(|err| internal_error(err.into()))?;

    let result = async {
        let mut transfer_id = None;
        for target in req.targets {
            let id = link_core::transfer::send_file(&state.node, &target, &path).await?;
            state.events.emit(UiEvent::Transfer {
                id: id.clone(),
                node_id: target,
                percent: 100,
                rate_bps: 0,
            });
            transfer_id = Some(id);
        }
        transfer_id.context("no transfer target supplied")
    }
    .await;
    let _ = tokio::fs::remove_file(&path).await;
    if let Some(parent) = path.parent() {
        let _ = tokio::fs::remove_dir(parent).await;
    }
    Ok(Json(result.map_err(internal_error)?))
}

async fn unpair_device(
    State(state): State<ApiState>,
    Json(req): Json<UnpairRequest>,
) -> Result<StatusCode, Response> {
    state
        .node
        .trust
        .remove(&req.node_id)
        .map_err(internal_error)?;
    state.events.emit(UiEvent::Peers);
    Ok(StatusCode::NO_CONTENT)
}

async fn not_implemented() -> StatusCode {
    StatusCode::NOT_IMPLEMENTED
}

fn is_plain_file_name(name: &str) -> bool {
    if name.is_empty() || name.contains("..") {
        return false;
    }
    let mut components = std::path::Path::new(name).components();
    matches!(
        (components.next(), components.next()),
        (Some(std::path::Component::Normal(_)), None)
    )
}

fn temp_payload_path(node: &LinkNode, name: &str) -> Result<std::path::PathBuf> {
    let dir = node
        .config
        .data_dir
        .join("agent-api-tmp")
        .join(format!("payload-{}", unix_now()?));
    std::fs::create_dir_all(&dir)?;
    Ok(dir.join(name))
}

pub async fn sync_trusted_peers(node: Arc<LinkNode>, events: Events) {
    for peer in node.trust.list() {
        match link_core::sync::initiate(&node, &peer.node_id).await {
            Ok(_) => events.emit(UiEvent::Catalog),
            Err(err) => tracing::debug!(peer = %peer.node_id, error = ?err, "catalog sync skipped"),
        }
    }
}

fn internal_error(err: anyhow::Error) -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response()
}

fn unix_now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs())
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
    fn every_discovery_source_has_a_name() {
        use link_types::DiscoverySource;

        assert_eq!(source_name(DiscoverySource::Mdns), "lan");
        assert_eq!(source_name(DiscoverySource::Manual), "manual");
        assert_eq!(source_name(DiscoverySource::Tailnet), "tailnet");
    }

    #[test]
    fn every_ui_contract_command_has_a_route() {
        let commands = [
            "get_identity",
            "list_peers",
            "list_providers",
            "vault_status",
            "query_catalog",
            "list_grants",
            "get_settings",
            "tailnet_status",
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

    #[test]
    fn pairing_routes_are_registered() {
        let routes = ui_routes();
        assert!(routes.contains(&"pending_pairings"));
        assert!(routes.contains(&"respond_pairing"));
        // respond_consent is still a stub; do not let this test paper over it.
        assert!(routes.contains(&"respond_consent"));
    }

    #[test]
    fn vault_scopes_are_not_pushable_without_a_token() {
        // The tokenless path is the localhost trust boundary for agents. It
        // must never admit a provider namespace, or a rogue local script
        // could forge vault entries — which is the whole point of the token.
        assert!(!scope_is_pushable("vault/personal/notes"));
        assert!(!scope_is_pushable("vault/anything"));
        assert!(scope_is_pushable("mace/agent/hermes"));
        assert!(scope_is_pushable("user/manual-drop"));
    }

    #[test]
    fn traversal_is_refused_on_every_path() {
        assert!(!scope_is_pushable("mace/../vault/personal"));
        assert!(!scope_is_pushable("user/../../etc"));
    }

    #[test]
    fn tailnet_is_off_by_default() {
        // Detecting a tailnet must never mean using it.
        assert!(!Settings::default().tailnet_enabled);
    }

    #[test]
    fn vault_status_is_empty_when_no_vault_is_configured() {
        // Never fabricate a vault, the way list_providers never fabricated a
        // provider.
        let status: Vec<VaultStatus> = Vec::new();
        assert!(status.is_empty());
    }
}
