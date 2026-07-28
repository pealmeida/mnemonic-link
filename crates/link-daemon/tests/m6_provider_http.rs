//! The provider HTTP surface, which our own connector deliberately does not
//! use. Sovereign Vault will, so it needs its own coverage.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

#[tokio::test]
async fn registration_issues_a_token_that_unlocks_only_its_own_scopes() {
    let test_app = test_support::router().await;

    let register = request(
        "/v1/providers/register",
        r#"{"provider_id":"vault-personal","name":"Vault: personal",
            "collections":[{"scope":"vault/personal/Work/*","default_visibility":"safe"}]}"#,
    );
    let response = test_app.app.clone().oneshot(register).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let token = json["provider_token"]
        .as_str()
        .expect("registration returns a provider token")
        .to_string();

    // The valid request first proves this route and payload are accepted;
    // the following 403s therefore exercise authorization, not routing or
    // JSON deserialization.
    let owned = provider_request(
        &token,
        r##"{"scope":"vault/personal/Work","key":"a.md","text":"# a"}"##,
    );
    assert_eq!(
        test_app.app.clone().oneshot(owned).await.unwrap().status(),
        StatusCode::OK
    );

    // The same well-formed provider scope without a token is refused.
    let no_token = request(
        "/v1/context/push",
        r##"{"scope":"vault/personal/Work","key":"b.md","text":"# b"}"##,
    );
    assert_eq!(
        test_app
            .app
            .clone()
            .oneshot(no_token)
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // The valid token does not unlock a different provider's scope.
    let wrong_scope = provider_request(
        &token,
        r##"{"scope":"vault/other/Work","key":"c.md","text":"# c"}"##,
    );
    assert_eq!(
        test_app
            .app
            .clone()
            .oneshot(wrong_scope)
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    test_app.shutdown().await;
}

#[tokio::test]
async fn a_manifest_cannot_claim_another_providers_namespace() {
    let test_app = test_support::router().await;

    // This is syntactically valid manifest JSON. Its body assertion pins the
    // rejection to the namespace check rather than a route or decode failure.
    let sneaky = request(
        "/v1/providers/register",
        r#"{"provider_id":"vault-mine","name":"Mine",
            "collections":[{"scope":"vault/yours/Work/*","default_visibility":"safe"}]}"#,
    );
    let response = test_app.app.clone().oneshot(sneaky).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    assert_eq!(
        std::str::from_utf8(&body).unwrap(),
        "every collection scope must start with vault/mine"
    );

    // A matching manifest sent over the same route is accepted.
    let owned = request(
        "/v1/providers/register",
        r#"{"provider_id":"vault-mine","name":"Mine",
            "collections":[{"scope":"vault/mine/Work/*","default_visibility":"safe"}]}"#,
    );
    assert_eq!(
        test_app.app.clone().oneshot(owned).await.unwrap().status(),
        StatusCode::OK
    );

    test_app.shutdown().await;
}

#[tokio::test]
async fn the_tokenless_agent_path_still_works() {
    let test_app = test_support::router().await;
    let push = request(
        "/v1/context/push",
        r#"{"scope":"mace/agent/hermes","key":"note","text":"hello"}"#,
    );
    assert_eq!(
        test_app.app.clone().oneshot(push).await.unwrap().status(),
        StatusCode::OK
    );

    test_app.shutdown().await;
}

#[tokio::test]
async fn a_provider_cannot_raise_a_private_collection_visibility_over_http() {
    let test_app = test_support::router().await;

    let register = request(
        "/v1/providers/register",
        r#"{"provider_id":"vault-personal","name":"Vault: personal",
            "collections":[
                {"scope":"vault/personal/Journal/*","default_visibility":"private"},
                {"scope":"vault/personal/Work/*","default_visibility":"safe"}
            ]}"#,
    );
    let response = test_app.app.clone().oneshot(register).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let token = json["provider_token"]
        .as_str()
        .expect("registration returns a provider token");

    let push = provider_request(
        token,
        r##"{"scope":"vault/personal/Journal","key":"today.md","text":"# today",
            "visibility":"safe"}"##,
    );
    let response = test_app.app.clone().oneshot(push).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let entry: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(entry["visibility"], "private");

    // This control proves the HTTP field was parsed and passed through to
    // authorization; otherwise the private assertion above could pass merely
    // because the handler ignored `visibility` and used the default.
    let lowered = provider_request(
        token,
        r#"{"scope":"vault/personal/Work","key":"shared.md","text":"shared",
            "visibility":"mesh-locked"}"#,
    );
    let response = test_app.app.clone().oneshot(lowered).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let entry: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(entry["visibility"], "mesh-locked");

    test_app.shutdown().await;
}

fn request(uri: &str, body: &'static str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap()
}

fn provider_request(token: &str, body: &'static str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/v1/context/push")
        .header("content-type", "application/json")
        .header("x-provider-token", token)
        .body(Body::from(body))
        .unwrap()
}

mod test_support {
    use super::*;
    use link_core::{Config, LinkNode};

    pub struct TestApp {
        pub app: axum::Router,
        node: Arc<LinkNode>,
        _temp: TempDir,
    }

    impl TestApp {
        pub async fn shutdown(self) {
            let Self { app, node, _temp } = self;
            drop(app);
            // Successful pushes spawn an empty peer-sync task. Let it drop
            // its node clone before taking sole ownership for shutdown.
            tokio::task::yield_now().await;
            let node = Arc::try_unwrap(node)
                .map_err(|_| ())
                .expect("the router was the only remaining node owner");
            node.shutdown().await.expect("shut down test node");
        }
    }

    pub async fn router() -> TestApp {
        let temp = TempDir::new();
        let config = Config::at(temp.path().join("node"));
        let providers =
            link_core::provider::ProviderRegistry::load_or_default(&config.providers_path())
                .expect("create provider registry");
        let node = Arc::new(LinkNode::start(config).await.expect("start test node"));
        let vaults = Arc::new(tokio::sync::RwLock::new(Vec::new()));
        let state = link_daemon::api::ApiState::new(
            node.clone(),
            providers,
            link_daemon::pairing_queue::PairingQueue::new(),
            vaults,
            9482,
            "HTTP integration test".into(),
        );

        TestApp {
            app: link_daemon::api::router(state),
            node,
            _temp: temp,
        }
    }

    pub struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock is after the Unix epoch")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "mnelink-m6-provider-http-{}-{nanos}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).expect("create test directory");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}
