use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Duration, TimeZone, Utc};
use ma_connectors::normalize::{
    CanonicalPrEvent, PollCursor, RepoPollState, parse_rate_limit_backoff,
};
use ma_connectors::{GithubConnector, GitlabConnector};
use ma_core::domain::SecretBytes;
use ma_core::ids::{ActionId, FlowRunId};
use ma_core::manifest::{TriggerManifest, TriggerMode};
use ma_core::traits::{ActionRequest, Connector, ResolvedCredential};
use serde_json::{Value, json};
use tokio::net::TcpListener;

/// One request seen by a [`MockServer`].
#[derive(Debug, Clone)]
struct SeenRequest {
    method: Method,
    headers: HeaderMap,
}

type Responder = dyn Fn(&Method, &Uri, &str) -> Response + Send + Sync;

struct MockServer {
    base_url: String,
    seen: Arc<Mutex<Vec<SeenRequest>>>,
}

#[derive(Clone)]
struct MockState {
    responder: Arc<Responder>,
    seen: Arc<Mutex<Vec<SeenRequest>>>,
    base_url: Arc<Mutex<String>>,
}

async fn spawn_mock<F>(responder: F) -> MockServer
where
    F: Fn(&Method, &Uri, &str) -> Response + Send + Sync + 'static,
{
    async fn handle(
        State(state): State<MockState>,
        method: Method,
        uri: Uri,
        headers: HeaderMap,
    ) -> Response {
        state.seen.lock().unwrap().push(SeenRequest {
            method: method.clone(),
            headers,
        });
        let base = state.base_url.lock().unwrap().clone();
        (state.responder)(&method, &uri, &base)
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let state = MockState {
        responder: Arc::new(responder),
        seen: Arc::clone(&seen),
        base_url: Arc::new(Mutex::new(base_url.clone())),
    };
    let app = Router::new().fallback(handle).with_state(state);
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    MockServer { base_url, seen }
}

fn json_response(status: StatusCode, body: &Value, link_next: Option<String>) -> Response {
    let mut resp = (status, serde_json::to_vec(body).unwrap()).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Some(next) = link_next {
        resp.headers_mut().insert(
            header::LINK,
            HeaderValue::from_str(&format!("<{next}>; rel=\"next\"")).unwrap(),
        );
    }
    resp
}

fn trigger(connector: &str, repos: &[&str]) -> TriggerManifest {
    TriggerManifest {
        schema_version: "v1".to_owned(),
        name: format!("{connector}-pr"),
        connector: connector.to_owned(),
        mode: TriggerMode::Poll,
        webhook_credential: None,
        poll_credential: Some(format!("{connector}-read")),
        poll_interval: None,
        schedule: None,
        repos: repos.iter().map(|r| (*r).to_owned()).collect(),
        events: Vec::new(),
    }
}

fn creds(token: &str) -> ResolvedCredential {
    ResolvedCredential {
        profile_name: "read".to_owned(),
        secret: Some(SecretBytes::new(token.as_bytes().to_vec())),
        extra: BTreeMap::new(),
    }
}

fn fixed_clock(now: DateTime<Utc>) -> ma_connectors::ClockFn {
    Arc::new(move || now)
}

fn github_pr(number: u64, sha: &str, updated_at: &str) -> Value {
    json!({
        "number": number,
        "title": format!("PR {number}"),
        "draft": false,
        "created_at": "2026-11-01T00:00:00Z",
        "updated_at": updated_at,
        "head": { "sha": sha, "ref": "feature" },
        "base": { "sha": "base", "ref": "main" },
        "labels": [],
    })
}

fn cursor_with(repo: &str, watermark: DateTime<Utc>, seen: &[(u64, &str)]) -> String {
    let mut cursor = PollCursor::default();
    cursor.repos.insert(
        repo.to_owned(),
        RepoPollState {
            etag: None,
            watermark,
            seen_shas: seen.iter().map(|(n, s)| (*n, (*s).to_owned())).collect(),
            backoff_until: None,
        },
    );
    cursor.to_json_string().unwrap()
}

#[test]
fn rate_limit_backoff_is_clamped_and_never_panics_on_huge_values() {
    let now = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();
    let cap = now + Duration::hours(1);

    assert_eq!(
        parse_rate_limit_backoff(Some("9223372036854775807"), None, now),
        cap
    );
    assert_eq!(
        parse_rate_limit_backoff(Some("Fri, 31 Dec 9999 23:59:59 GMT"), None, now),
        cap
    );
    assert_eq!(
        parse_rate_limit_backoff(None, Some("253402300799"), now),
        cap
    );
    assert_eq!(
        parse_rate_limit_backoff(Some("30"), None, now),
        now + Duration::seconds(30)
    );
}

#[test]
fn non_ascii_head_sha_does_not_panic_when_building_idempotency_key() {
    let event = CanonicalPrEvent {
        trigger: "t".to_owned(),
        connector: "github".to_owned(),
        event_type: "vcs.pr.opened".to_owned(),
        occurred_at: Utc::now(),
        provider_delivery_id: None,
        repo: "acme/payments".to_owned(),
        clone_url: "https://github.com/acme/payments.git".to_owned(),
        pr_number: 1,
        title: String::new(),
        head_sha: format!("a{}", "é".repeat(10)),
        base_sha: String::new(),
        head_ref: String::new(),
        base_ref: String::new(),
        is_draft: false,
        labels: Vec::new(),
        raw: Value::Null,
    }
    .into_trigger_event();
    assert!(
        event
            .idempotency_key
            .starts_with("github:acme/payments#1:a")
    );
}

#[tokio::test]
async fn gitlab_poll_does_not_follow_redirects_with_the_private_token() {
    let elsewhere = spawn_mock(|_, _, _| json_response(StatusCode::OK, &json!([]), None)).await;
    let target = format!("{}/stolen", elsewhere.base_url);
    let origin = spawn_mock(move |_, _, _| {
        let mut resp = StatusCode::FOUND.into_response();
        resp.headers_mut()
            .insert(header::LOCATION, HeaderValue::from_str(&target).unwrap());
        resp
    })
    .await;

    let gitlab = GitlabConnector::new().with_api_base_url(&origin.base_url);
    let result = gitlab
        .poll(
            &trigger("gitlab", &["acme/payments"]),
            None,
            &creds("glpat-secret"),
        )
        .await;

    assert!(result.is_err(), "a redirect must surface as an error");
    let origin_seen = origin.seen.lock().unwrap().clone();
    assert_eq!(origin_seen.len(), 1);
    assert_eq!(
        origin_seen[0].headers.get("private-token").unwrap(),
        "glpat-secret"
    );
    assert!(
        elsewhere.seen.lock().unwrap().is_empty(),
        "the PRIVATE-TOKEN must never be replayed to a redirect target"
    );
}

#[tokio::test]
async fn one_failing_repo_does_not_block_polling_of_the_others() {
    let server = spawn_mock(|_, uri, _| {
        if uri.path().starts_with("/repos/acme/broken/") {
            (StatusCode::INTERNAL_SERVER_ERROR, "boom").into_response()
        } else {
            json_response(
                StatusCode::OK,
                &json!([github_pr(1, "sha-1", "2026-12-01T00:00:00Z")]),
                None,
            )
        }
    })
    .await;
    let github = GithubConnector::new().with_api_base_url(&server.base_url);

    let batch = github
        .poll(
            &trigger("github", &["acme/broken", "acme/healthy"]),
            None,
            &creds("ghp"),
        )
        .await
        .expect("a single failing repository must not fail the whole poll");
    let cursor = PollCursor::parse(batch.next_cursor.as_deref()).unwrap();
    assert!(cursor.repos.contains_key("acme/healthy"));
    assert!(!cursor.repos.contains_key("acme/broken"));
}

#[tokio::test]
async fn unauthorized_repo_still_aborts_the_poll() {
    let server =
        spawn_mock(|_, _, _| (StatusCode::UNAUTHORIZED, "bad token").into_response()).await;
    let github = GithubConnector::new().with_api_base_url(&server.base_url);

    let err = github
        .poll(
            &trigger("github", &["acme/a", "acme/b"]),
            None,
            &creds("ghp"),
        )
        .await
        .expect_err("401 must abort");
    assert!(err.is_unauthorized());
    assert_eq!(server.seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn poll_follows_link_pagination_and_prunes_closed_pull_requests() {
    let now = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();
    let watermark = now - Duration::hours(1);
    let server = spawn_mock(|_, uri, base| {
        if uri.query().is_some_and(|q| q.contains("page=2")) {
            json_response(
                StatusCode::OK,
                &json!([github_pr(2, "sha-2-new", "2026-12-01T11:30:00Z")]),
                None,
            )
        } else {
            json_response(
                StatusCode::OK,
                &json!([github_pr(1, "sha-1", "2026-12-01T11:45:00Z")]),
                Some(format!(
                    "{base}/repos/acme/payments/pulls?state=open&page=2"
                )),
            )
        }
    })
    .await;
    let github = GithubConnector::new()
        .with_api_base_url(&server.base_url)
        .with_clock(fixed_clock(now));
    let cursor = cursor_with(
        "acme/payments",
        watermark,
        &[(1, "sha-1"), (2, "sha-2-old"), (99, "sha-closed")],
    );

    let batch = github
        .poll(
            &trigger("github", &["acme/payments"]),
            Some(&cursor),
            &creds("ghp"),
        )
        .await
        .expect("poll");

    assert_eq!(batch.events.len(), 1, "the push on page 2 must be seen");
    assert_eq!(batch.events[0].data["pr_number"], 2);
    let next = PollCursor::parse(batch.next_cursor.as_deref()).unwrap();
    let seen = &next.repos["acme/payments"].seen_shas;
    assert_eq!(seen.keys().copied().collect::<Vec<_>>(), vec![1, 2]);
}

#[tokio::test]
async fn poll_ignores_next_links_pointing_at_another_origin() {
    let elsewhere = spawn_mock(|_, _, _| json_response(StatusCode::OK, &json!([]), None)).await;
    let foreign = format!("{}/repos/acme/payments/pulls?page=2", elsewhere.base_url);
    let server = spawn_mock(move |_, _, _| {
        json_response(
            StatusCode::OK,
            &json!([github_pr(1, "sha-1", "2026-12-01T11:45:00Z")]),
            Some(foreign.clone()),
        )
    })
    .await;
    let github = GithubConnector::new().with_api_base_url(&server.base_url);

    github
        .poll(&trigger("github", &["acme/payments"]), None, &creds("ghp"))
        .await
        .expect("poll");
    assert!(elsewhere.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn create_review_finds_the_idempotency_marker_on_a_later_page() {
    let run_id = FlowRunId::new();
    let marker = ma_connectors::normalize::format_review_marker(&run_id, "post-review");
    let server = spawn_mock(move |method, uri, base| {
        if *method == Method::POST {
            return json_response(StatusCode::OK, &json!({ "id": 1 }), None);
        }
        if uri.query().is_some_and(|q| q.contains("page=2")) {
            json_response(
                StatusCode::OK,
                &json!([{ "id": 77, "body": format!("done {marker}") }]),
                None,
            )
        } else {
            json_response(
                StatusCode::OK,
                &json!([{ "id": 5, "body": "unrelated" }]),
                Some(format!(
                    "{base}/repos/acme/payments/pulls/42/reviews?per_page=100&page=2"
                )),
            )
        }
    })
    .await;
    let github = GithubConnector::new().with_api_base_url(&server.base_url);
    let req = ActionRequest {
        action_id: ActionId::new(),
        flow_run_id: run_id.clone(),
        step_id: "post-review".to_owned(),
        capability: "vcs.pr.create_review".to_owned(),
        target: json!({ "repo": "acme/payments", "pr_number": 42 }),
        params: json!({ "verdict": "comment", "summary": "ok" }),
        idempotency_key: format!("{run_id}:post-review"),
    };

    let outcome = github
        .execute_action(&req, &creds("ghs"))
        .await
        .expect("action");
    assert_eq!(outcome.result["skipped_duplicate"], true);
    assert_eq!(outcome.result["existing_review_id"], 77);
    assert!(
        server
            .seen
            .lock()
            .unwrap()
            .iter()
            .all(|r| r.method != Method::POST),
        "a duplicate review must not be posted"
    );
}
