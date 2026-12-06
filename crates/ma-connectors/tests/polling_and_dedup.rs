use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use bytes::Bytes;
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use ma_connectors::{ConnectorPoller, ConnectorRegistry, GithubConnector, GitlabConnector};
use ma_core::config::CredentialProfile;
use ma_core::domain::SecretBytes;
use ma_core::manifest::{TriggerManifest, TriggerMode};
use ma_core::traits::{Connector, ResolvedCredential, SecretProvider, StateStore, WebhookRequest};
use ma_secrets::{CredentialResolver, EnvFileSecretProvider};
use ma_store::SqliteStateStore;
use serde_json::{Value, json};
use sha2::Sha256;
use tempfile::TempDir;
use tokio::net::TcpListener;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Default)]
struct MockPollState {
    etag: String,
    payload: Value,
    request_count: usize,
    seen_if_none_match: Vec<Option<String>>,
    rate_limit_once_retry_after: Option<u64>,
}

async fn spawn_mock_github_poll_server(state: Arc<Mutex<MockPollState>>) -> String {
    async fn list_pulls(
        State(state): State<Arc<Mutex<MockPollState>>>,
        headers: HeaderMap,
    ) -> Response {
        let mut guard = state.lock().unwrap();
        guard.request_count += 1;
        let inm = headers
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        guard.seen_if_none_match.push(inm.clone());

        if let Some(retry_after) = guard.rate_limit_once_retry_after.take() {
            let mut resp = (StatusCode::TOO_MANY_REQUESTS, "rate limited").into_response();
            resp.headers_mut().insert(
                header::RETRY_AFTER,
                HeaderValue::from_str(&retry_after.to_string()).unwrap(),
            );
            return resp;
        }

        if inm.as_deref() == Some(guard.etag.as_str()) {
            let mut resp = StatusCode::NOT_MODIFIED.into_response();
            resp.headers_mut()
                .insert(header::ETAG, HeaderValue::from_str(&guard.etag).unwrap());
            return resp;
        }

        let body = serde_json::to_vec(&guard.payload).unwrap();
        let mut resp = (StatusCode::OK, body).into_response();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        resp.headers_mut()
            .insert(header::ETAG, HeaderValue::from_str(&guard.etag).unwrap());
        resp
    }

    let app = Router::new()
        .route("/repos/{owner}/{repo}/pulls", get(list_pulls))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

async fn spawn_mock_gitlab_poll_server(state: Arc<Mutex<MockPollState>>) -> String {
    async fn list_mrs(
        State(state): State<Arc<Mutex<MockPollState>>>,
        headers: HeaderMap,
    ) -> Response {
        let mut guard = state.lock().unwrap();
        guard.request_count += 1;
        let inm = headers
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        guard.seen_if_none_match.push(inm.clone());

        if let Some(retry_after) = guard.rate_limit_once_retry_after.take() {
            let mut resp = (StatusCode::TOO_MANY_REQUESTS, "rate limited").into_response();
            resp.headers_mut().insert(
                header::RETRY_AFTER,
                HeaderValue::from_str(&retry_after.to_string()).unwrap(),
            );
            return resp;
        }

        if inm.as_deref() == Some(guard.etag.as_str()) {
            let mut resp = StatusCode::NOT_MODIFIED.into_response();
            resp.headers_mut()
                .insert(header::ETAG, HeaderValue::from_str(&guard.etag).unwrap());
            return resp;
        }

        let body = serde_json::to_vec(&guard.payload).unwrap();
        let mut resp = (StatusCode::OK, body).into_response();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        resp.headers_mut()
            .insert(header::ETAG, HeaderValue::from_str(&guard.etag).unwrap());
        resp
    }

    let app = Router::new()
        .route("/projects/{project}/merge_requests", get(list_mrs))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

fn set_mock_response(state: &Mutex<MockPollState>, etag: &str, payload: Value) {
    let mut s = state.lock().unwrap();
    etag.clone_into(&mut s.etag);
    s.payload = payload;
}

fn build_credential_resolver(tmp: &TempDir) -> Arc<CredentialResolver> {
    let env_path = tmp.path().join("secrets.env");
    std::fs::write(
        &env_path,
        "gh_token=ghp_mock_read\ngl_token=glpat_mock_read\n",
    )
    .unwrap();
    let provider: Arc<dyn SecretProvider> =
        Arc::new(EnvFileSecretProvider::open(&env_path).unwrap());

    let mut profiles = BTreeMap::new();
    profiles.insert(
        "github-read".to_owned(),
        CredentialProfile::StaticToken {
            secret: "gh_token".to_owned(),
        },
    );
    profiles.insert(
        "gitlab-read".to_owned(),
        CredentialProfile::GitlabToken {
            secret: "gl_token".to_owned(),
            host: "127.0.0.1".to_owned(),
        },
    );
    Arc::new(CredentialResolver::new(profiles, provider))
}

#[expect(
    clippy::too_many_lines,
    reason = "end-to-end GitHub conditional ETag polling, Retry-After backoff, and push/poll dedup test"
)]
#[tokio::test]
async fn github_etag_poller_zero_backfill_304_retry_after_and_push_dedup() {
    let tmp = TempDir::new().unwrap();
    let store: Arc<dyn StateStore> =
        Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let creds = build_credential_resolver(&tmp);

    let t0 = DateTime::parse_from_rfc3339("2026-12-01T18:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let clock_val = Arc::new(Mutex::new(t0));
    let clock_clone = Arc::clone(&clock_val);

    let mock_state = Arc::new(Mutex::new(MockPollState {
        etag: "\"etag-v1\"".to_owned(),
        payload: json!([
            {
                "number": 10,
                "title": "Old historical PR",
                "draft": false,
                "created_at": "2026-11-01T10:00:00Z",
                "updated_at": "2026-11-15T10:00:00Z",
                "head": { "sha": "000000000000old1", "ref": "old-branch" },
                "base": { "sha": "base000000000000", "ref": "main" },
                "labels": []
            }
        ]),
        ..MockPollState::default()
    }));
    let base_url = spawn_mock_github_poll_server(Arc::clone(&mock_state)).await;

    let gh = Arc::new(
        GithubConnector::new()
            .with_api_base_url(&base_url)
            .with_clock(Arc::new(move || *clock_clone.lock().unwrap())),
    );
    let mut registry = ConnectorRegistry::new();
    registry.register(Arc::clone(&gh) as Arc<dyn Connector>);

    let poller = ConnectorPoller::new(Arc::clone(&store), registry, creds);
    let trigger = TriggerManifest {
        schema_version: "v1".to_owned(),
        name: "github-pr".to_owned(),
        connector: "github".to_owned(),
        mode: TriggerMode::PushOrPoll,
        webhook_credential: Some("github-webhook".to_owned()),
        poll_credential: Some("github-read".to_owned()),
        poll_interval: None,
        schedule: None,
        repos: vec!["acme/payments".to_owned()],
        events: vec!["vcs.pr.opened".to_owned(), "vcs.pr.synchronized".to_owned()],
    };

    // 1. First poll initializes cursor at "now" -> ZERO historical backfill!
    let first = poller.poll_trigger(&trigger, t0).await.unwrap();
    assert!(
        first.events.is_empty(),
        "must never backfill historical PRs"
    );
    assert!(first.cursor_updated);
    assert!(
        store
            .get_cursor("github-pr", "poll")
            .await
            .unwrap()
            .is_some()
    );

    // 2. Second poll sends If-None-Match: "etag-v1" and receives 304 Not Modified
    let t1 = t0 + Duration::seconds(60);
    *clock_val.lock().unwrap() = t1;
    let second = poller.poll_trigger(&trigger, t1).await.unwrap();
    assert_eq!(second.events.len(), 0);
    assert_eq!(
        mock_state
            .lock()
            .unwrap()
            .seen_if_none_match
            .last()
            .unwrap(),
        &Some("\"etag-v1\"".to_owned())
    );

    // 3. Mock returns 429 with Retry-After: 120; poller backs off and skips outbound HTTP during window
    mock_state.lock().unwrap().rate_limit_once_retry_after = Some(120);
    let t2 = t1 + Duration::seconds(60);
    *clock_val.lock().unwrap() = t2;
    let rl = poller.poll_trigger(&trigger, t2).await.unwrap();
    assert_eq!(rl.events.len(), 0);
    let reqs_after_429 = mock_state.lock().unwrap().request_count;

    // 30s later (still inside 120s backoff) -> ZERO HTTP requests sent!
    let t3 = t2 + Duration::seconds(30);
    *clock_val.lock().unwrap() = t3;
    let during_backoff = poller.poll_trigger(&trigger, t3).await.unwrap();
    assert_eq!(during_backoff.events.len(), 0);
    assert_eq!(mock_state.lock().unwrap().request_count, reqs_after_429);

    // 4. After backoff expires (130s later), PR #10 has a new commit pushed -> emits vcs.pr.synchronized
    let new_sha = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b";
    let t4 = t2 + Duration::seconds(130);
    *clock_val.lock().unwrap() = t4;
    set_mock_response(
        &mock_state,
        "\"etag-v2\"",
        json!([
            {
                "number": 10,
                "title": "Old historical PR",
                "draft": false,
                "created_at": "2026-11-01T10:00:00Z",
                "updated_at": t4.to_rfc3339(),
                "head": { "sha": new_sha, "ref": "old-branch" },
                "base": { "sha": "base000000000000", "ref": "main" },
                "labels": [{ "name": "payments" }]
            }
        ]),
    );
    let batch = poller.poll_trigger(&trigger, t4).await.unwrap();
    assert_eq!(batch.events.len(), 1);
    let poll_ev = &batch.events[0];
    assert_eq!(poll_ev.event_type, "vcs.pr.synchronized");
    assert_eq!(
        poll_ev.idempotency_key,
        "github:acme/payments#10:9f86d081884c:vcs.pr.synchronized"
    );

    // 5. Push webhook for the exact same PR commit produces identical semantic idempotency_key
    //    and deduplicates cleanly inside SQLite StateStore!
    let webhook_body = Bytes::from(
        serde_json::to_vec(&json!({
            "action": "synchronize",
            "number": 10,
            "repository": {
                "full_name": "acme/payments",
                "clone_url": "https://github.com/acme/payments.git"
            },
            "pull_request": {
                "number": 10,
                "title": "Old historical PR",
                "draft": false,
                "updated_at": t4.to_rfc3339(),
                "head": { "sha": new_sha, "ref": "old-branch" },
                "base": { "sha": "base000000000000", "ref": "main" },
                "labels": [{ "name": "payments" }]
            }
        }))
        .unwrap(),
    );
    let mut mac = HmacSha256::new_from_slice(b"whsec").unwrap();
    mac.update(&webhook_body);
    let sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
    let mut wh_headers = BTreeMap::new();
    wh_headers.insert("x-github-event".to_owned(), "pull_request".to_owned());
    wh_headers.insert("x-github-delivery".to_owned(), "gh-overlap-1".to_owned());
    wh_headers.insert("x-hub-signature-256".to_owned(), sig);
    let push_events = gh
        .verify_and_parse_webhook(
            &WebhookRequest {
                headers: wh_headers,
                body: webhook_body,
            },
            &trigger,
            &ResolvedCredential {
                profile_name: "github-webhook".to_owned(),
                secret: Some(SecretBytes::new(b"whsec".to_vec())),
                extra: BTreeMap::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(push_events[0].idempotency_key, poll_ev.idempotency_key);

    // Insert push event first, then poll event -> second insert MUST deduplicate (`false`)!
    assert!(
        store
            .insert_trigger_event_and_runs(push_events[0].clone(), Vec::new(), None)
            .await
            .unwrap()
    );
    assert!(
        !store
            .insert_trigger_event_and_runs(poll_ev.clone(), Vec::new(), None)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn gitlab_etag_poller_zero_backfill_304_and_new_mr_detection() {
    let tmp = TempDir::new().unwrap();
    let store: Arc<dyn StateStore> =
        Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let creds = build_credential_resolver(&tmp);

    let t0 = DateTime::parse_from_rfc3339("2026-12-01T18:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let clock_val = Arc::new(Mutex::new(t0));
    let clock_clone = Arc::clone(&clock_val);

    let mock_state = Arc::new(Mutex::new(MockPollState {
        etag: "W/\"gl-v1\"".to_owned(),
        payload: json!([
            {
                "iid": 3,
                "title": "Existing MR",
                "draft": false,
                "created_at": "2026-11-20T00:00:00Z",
                "updated_at": "2026-11-21T00:00:00Z",
                "sha": "oldmrsha0000001",
                "source_branch": "old",
                "target_branch": "main",
                "diff_refs": { "base_sha": "base111111111111" },
                "labels": ["legacy"]
            }
        ]),
        ..MockPollState::default()
    }));
    let base_url = spawn_mock_gitlab_poll_server(Arc::clone(&mock_state)).await;

    let gl = Arc::new(
        GitlabConnector::new()
            .with_api_base_url(&base_url)
            .with_clock(Arc::new(move || *clock_clone.lock().unwrap())),
    );
    let mut registry = ConnectorRegistry::new();
    registry.register(gl);

    let poller = ConnectorPoller::new(Arc::clone(&store), registry, creds);
    let trigger = TriggerManifest {
        schema_version: "v1".to_owned(),
        name: "gitlab-mr".to_owned(),
        connector: "gitlab".to_owned(),
        mode: TriggerMode::Poll,
        webhook_credential: None,
        poll_credential: Some("gitlab-read".to_owned()),
        poll_interval: None,
        schedule: None,
        repos: vec!["acme/payments".to_owned()],
        events: vec!["vcs.pr.opened".to_owned(), "vcs.pr.synchronized".to_owned()],
    };

    // Initial poll -> zero historical backfill
    let first = poller.poll_trigger(&trigger, t0).await.unwrap();
    assert_eq!(first.events.len(), 0);

    // Second poll -> 304 Not Modified
    let t1 = t0 + Duration::seconds(60);
    *clock_val.lock().unwrap() = t1;
    let second = poller.poll_trigger(&trigger, t1).await.unwrap();
    assert_eq!(second.events.len(), 0);

    // Third poll -> Brand-new MR #4 opened at t2 -> emits vcs.pr.opened
    let t2 = t1 + Duration::seconds(60);
    *clock_val.lock().unwrap() = t2;
    set_mock_response(
        &mock_state,
        "W/\"gl-v2\"",
        json!([
            {
                "iid": 4,
                "title": "Brand new MR",
                "draft": false,
                "created_at": t2.to_rfc3339(),
                "updated_at": t2.to_rfc3339(),
                "sha": "abcdef1234569999",
                "source_branch": "feat/new",
                "target_branch": "main",
                "diff_refs": { "base_sha": "base222222222222" },
                "labels": ["security"]
            }
        ]),
    );
    let third = poller.poll_trigger(&trigger, t2).await.unwrap();
    assert_eq!(third.events.len(), 1);
    assert_eq!(third.events[0].connector, "gitlab");
    assert_eq!(third.events[0].event_type, "vcs.pr.opened");
    assert_eq!(
        third.events[0].idempotency_key,
        "gitlab:acme/payments#4:abcdef123456:vcs.pr.opened"
    );
    assert_eq!(third.events[0].concurrency_key, "gitlab:acme/payments#4");
}
