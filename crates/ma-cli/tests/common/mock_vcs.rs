//! In-process GitHub/GitLab REST mock shared by the `ma-cli` connector and reference E2E tests.

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::net::TcpListener;

/// Recorded provider writes plus knobs that shape the mock's responses.
#[derive(Default)]
pub struct MockVcsState {
    /// GitHub reviews posted to `/repos/{owner}/{repo}/pulls/{pr}/reviews`.
    pub gh_reviews: Vec<Value>,
    /// When `true`, a GitHub review carrying inline comments is rejected with `422`.
    pub gh_422_on_inline: bool,
    /// Number of `422` rejections served for inline reviews.
    pub gh_422_count: usize,
    /// `ETag` served for the GitLab merge-request list (`"gl-etag-init"` when empty).
    pub gl_etag: String,
    /// Merge requests listed at `/projects/{project}/merge_requests`.
    pub gl_mrs: Vec<Value>,
    /// Number of `304 Not Modified` answers served for the merge-request list.
    pub gl_poll_304_count: usize,
    /// GitLab merge-request notes posted.
    pub gl_notes: Vec<Value>,
    /// GitLab merge-request discussions posted.
    pub gl_discussions: Vec<Value>,
    /// Number of GitLab merge-request approvals.
    pub gl_approvals: usize,
}

/// Serves the mock on an ephemeral loopback port and returns its `http://` base URL.
pub async fn spawn_mock_vcs_server(state: Arc<Mutex<MockVcsState>>) -> String {
    let app = Router::new()
        .route(
            "/repos/{owner}/{repo}/pulls/{pr}/reviews",
            get(gh_list_reviews).post(gh_post_review),
        )
        .route(
            "/repos/{owner}/{repo}/pulls",
            get(|| async { Json(json!([])) }),
        )
        .route("/projects/{project}/merge_requests", get(gl_list_mrs))
        .route(
            "/projects/{project}/merge_requests/{iid}/notes",
            get(gl_list_notes).post(gl_post_note),
        )
        .route(
            "/projects/{project}/merge_requests/{iid}/discussions",
            post(gl_post_discussion),
        )
        .route(
            "/projects/{project}/merge_requests/{iid}/approve",
            post(gl_approve),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

async fn gh_list_reviews(State(state): State<Arc<Mutex<MockVcsState>>>) -> Json<Value> {
    Json(Value::Array(state.lock().unwrap().gh_reviews.clone()))
}

async fn gh_post_review(
    State(state): State<Arc<Mutex<MockVcsState>>>,
    Json(body): Json<Value>,
) -> Response {
    let mut g = state.lock().unwrap();
    let has_inline = body
        .get("comments")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty());
    if g.gh_422_on_inline && has_inline {
        g.gh_422_count += 1;
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "message": "Validation Failed",
                "errors": ["Line could not be resolved in diff"]
            })),
        )
            .into_response();
    }
    let rec = json!({
        "id": g.gh_reviews.len() + 1,
        "body": body.get("body").cloned().unwrap_or(json!("")),
        "event": body.get("event").cloned().unwrap_or(json!("COMMENT")),
        "commit_id": body.get("commit_id").cloned().unwrap_or(Value::Null),
        "comments": body.get("comments").cloned().unwrap_or(json!([]))
    });
    g.gh_reviews.push(rec.clone());
    (StatusCode::OK, Json(rec)).into_response()
}

async fn gl_list_mrs(
    State(state): State<Arc<Mutex<MockVcsState>>>,
    headers: HeaderMap,
) -> Response {
    let mut g = state.lock().unwrap();
    let etag = if g.gl_etag.is_empty() {
        "\"gl-etag-init\"".to_owned()
    } else {
        g.gl_etag.clone()
    };
    if headers
        .get("if-none-match")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|inm| inm == etag)
    {
        g.gl_poll_304_count += 1;
        return Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header("etag", etag)
            .body(Body::empty())
            .unwrap();
    }
    let payload = serde_json::to_vec(&g.gl_mrs).unwrap();
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/json")
        .header("etag", etag)
        .body(Body::from(payload))
        .unwrap()
}

async fn gl_list_notes(State(state): State<Arc<Mutex<MockVcsState>>>) -> Json<Value> {
    Json(Value::Array(state.lock().unwrap().gl_notes.clone()))
}

async fn gl_post_note(
    State(state): State<Arc<Mutex<MockVcsState>>>,
    Json(body): Json<Value>,
) -> Response {
    let mut g = state.lock().unwrap();
    let rec = json!({
        "id": g.gl_notes.len() + 1,
        "body": body.get("body").cloned().unwrap_or(json!(""))
    });
    g.gl_notes.push(rec.clone());
    (StatusCode::CREATED, Json(rec)).into_response()
}

async fn gl_post_discussion(
    State(state): State<Arc<Mutex<MockVcsState>>>,
    Json(body): Json<Value>,
) -> Response {
    let mut g = state.lock().unwrap();
    g.gl_discussions.push(body);
    (StatusCode::CREATED, Json(json!({ "id": "disc_1" }))).into_response()
}

async fn gl_approve(State(state): State<Arc<Mutex<MockVcsState>>>) -> Response {
    state.lock().unwrap().gl_approvals += 1;
    (StatusCode::CREATED, Json(json!({ "approved": true }))).into_response()
}
