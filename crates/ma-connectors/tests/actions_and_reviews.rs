use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use ma_connectors::normalize::format_review_marker;
use ma_connectors::{
    ActionDispatchOutcome, ActionDispatchSpec, ActionExecutor, ConnectorRegistry, GithubConnector,
    GitlabConnector,
};
use ma_core::config::CredentialProfile;
use ma_core::domain::{
    ActionStatus, FailureClass, FailureCode, FlowRunRecord, FlowRunStatus, SecretBytes,
};
use ma_core::ids::{ActionId, BundleDigest, FlowRunId};
use ma_core::manifest::ActionApproval;
use ma_core::traits::{ActionRequest, Connector, ResolvedCredential, SecretProvider, StateStore};
use ma_secrets::{CredentialResolver, EnvFileSecretProvider};
use ma_store::SqliteStateStore;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;

#[derive(Default)]
struct MockGithubReviewState {
    reviews: Vec<Value>,
    post_count: usize,
    reject_inline_with_422: bool,
}

async fn spawn_mock_github_review_server(state: Arc<Mutex<MockGithubReviewState>>) -> String {
    async fn list_reviews(State(state): State<Arc<Mutex<MockGithubReviewState>>>) -> Json<Value> {
        let guard = state.lock().unwrap();
        Json(Value::Array(guard.reviews.clone()))
    }

    async fn create_review(
        State(state): State<Arc<Mutex<MockGithubReviewState>>>,
        Json(body): Json<Value>,
    ) -> Response {
        let mut guard = state.lock().unwrap();
        guard.post_count += 1;

        let has_inline = body
            .get("comments")
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty());
        if guard.reject_inline_with_422 && has_inline {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "message": "Line could not be resolved" })),
            )
                .into_response();
        }

        let id = guard.reviews.len() + 100;
        let stored = json!({
            "id": id,
            "body": body.get("body").cloned().unwrap_or(json!("")),
            "state": body.get("event").cloned().unwrap_or(json!("COMMENT")),
            "comments": body.get("comments").cloned().unwrap_or(json!([]))
        });
        guard.reviews.push(stored.clone());
        (StatusCode::OK, Json(stored)).into_response()
    }

    let app = Router::new()
        .route(
            "/repos/{owner}/{repo}/pulls/{pr}/reviews",
            get(list_reviews).post(create_review),
        )
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

#[derive(Default)]
struct MockGitlabReviewState {
    notes: Vec<Value>,
    discussions: Vec<Value>,
    approvals: usize,
    note_post_count: usize,
    reject_discussion_with_422: bool,
}

async fn spawn_mock_gitlab_review_server(state: Arc<Mutex<MockGitlabReviewState>>) -> String {
    async fn list_notes(State(state): State<Arc<Mutex<MockGitlabReviewState>>>) -> Json<Value> {
        let guard = state.lock().unwrap();
        Json(Value::Array(guard.notes.clone()))
    }

    async fn create_note(
        State(state): State<Arc<Mutex<MockGitlabReviewState>>>,
        Json(body): Json<Value>,
    ) -> Response {
        let mut guard = state.lock().unwrap();
        guard.note_post_count += 1;
        let id = guard.notes.len() + 200;
        let stored = json!({
            "id": id,
            "body": body.get("body").cloned().unwrap_or(json!(""))
        });
        guard.notes.push(stored.clone());
        (StatusCode::CREATED, Json(stored)).into_response()
    }

    async fn create_discussion(
        State(state): State<Arc<Mutex<MockGitlabReviewState>>>,
        Json(body): Json<Value>,
    ) -> Response {
        let mut guard = state.lock().unwrap();
        if guard.reject_discussion_with_422 {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "message": "line_code cannot be blank" })),
            )
                .into_response();
        }
        guard.discussions.push(body.clone());
        (StatusCode::CREATED, Json(json!({ "id": "disc-1" }))).into_response()
    }

    async fn approve_mr(State(state): State<Arc<Mutex<MockGitlabReviewState>>>) -> Response {
        let mut guard = state.lock().unwrap();
        guard.approvals += 1;
        (StatusCode::CREATED, Json(json!({ "approved": true }))).into_response()
    }

    let app = Router::new()
        .route(
            "/projects/{project}/merge_requests/{iid}/notes",
            get(list_notes).post(create_note),
        )
        .route(
            "/projects/{project}/merge_requests/{iid}/discussions",
            post(create_discussion),
        )
        .route(
            "/projects/{project}/merge_requests/{iid}/approve",
            post(approve_mr),
        )
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

fn test_creds(profile: &str, token: &str) -> ResolvedCredential {
    ResolvedCredential {
        profile_name: profile.to_owned(),
        secret: Some(SecretBytes::new(token.as_bytes().to_vec())),
        extra: BTreeMap::new(),
    }
}

fn build_resolver(tmp: &TempDir) -> Arc<CredentialResolver> {
    let env_path = tmp.path().join("secrets.env");
    std::fs::write(&env_path, "gh_write=ghs_write\ngl_write=glpat_write\n").unwrap();
    let provider: Arc<dyn SecretProvider> =
        Arc::new(EnvFileSecretProvider::open(&env_path).unwrap());
    let mut profiles = BTreeMap::new();
    profiles.insert(
        "github-write".to_owned(),
        CredentialProfile::StaticToken {
            secret: "gh_write".to_owned(),
        },
    );
    profiles.insert(
        "gitlab-write".to_owned(),
        CredentialProfile::GitlabToken {
            secret: "gl_write".to_owned(),
            host: "127.0.0.1".to_owned(),
        },
    );
    Arc::new(CredentialResolver::new(profiles, provider))
}

async fn insert_run(store: &Arc<dyn StateStore>, status: FlowRunStatus) -> FlowRunId {
    let id = FlowRunId::new();
    let digest: BundleDigest = format!("sha256:{}", "a".repeat(64)).parse().unwrap();
    store
        .insert_flow_run(FlowRunRecord {
            id: id.clone(),
            flow_name: "pr-review".to_owned(),
            bundle_digest: digest,
            trigger_event_id: None,
            status,
            concurrency_key: Some("github:acme/payments#42".to_owned()),
            input_json: json!({}),
            output_json: None,
            failure_class: None,
            failure_code: None,
            error_message: None,
            trace_id: "0123456789abcdef0123456789abcdef".to_owned(),
            created_at: Utc::now(),
            started_at: Some(Utc::now()),
            finished_at: None,
        })
        .await
        .unwrap();
    id
}

#[tokio::test]
async fn github_create_review_embeds_marker_skips_duplicate_on_recovery_and_folds_422_comments() {
    let mock_state = Arc::new(Mutex::new(MockGithubReviewState {
        reject_inline_with_422: true,
        ..MockGithubReviewState::default()
    }));
    let base_url = spawn_mock_github_review_server(Arc::clone(&mock_state)).await;
    let gh = GithubConnector::new().with_api_base_url(&base_url);

    let run_id = FlowRunId::new();
    let req = ActionRequest {
        action_id: ActionId::new(),
        flow_run_id: run_id.clone(),
        step_id: "post-review".to_owned(),
        capability: "vcs.pr.create_review".to_owned(),
        target: json!({
            "repo": "acme/payments",
            "pr_number": 42,
            "commit_sha": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"
        }),
        params: json!({
            "verdict": "request_changes",
            "summary": "Found missing idempotency check.",
            "comments": [
                { "path": "src/payout.rs", "line": 999, "side": "RIGHT", "body": "Validate key uniqueness." },
                { "path": "src/auth.rs", "line": 42, "side": "LEFT", "body": "Avoid timing leak." }
            ],
            "warnings": ["sheriff timed out"]
        }),
        idempotency_key: format!("{run_id}:post-review"),
    };

    // 1. First call gets 422 on inline comments -> folds comments into review body & records warning!
    let outcome = gh
        .execute_action(&req, &test_creds("github-write", "ghs_test"))
        .await
        .unwrap();

    assert_eq!(outcome.warnings.len(), 1);
    assert!(outcome.warnings[0].contains("422"));
    assert_eq!(outcome.result["degraded_comments"], 2);
    assert_eq!(outcome.result["skipped_duplicate"], false);

    let marker = format_review_marker(&run_id, "post-review");
    let (post_count, review_count, posted_body) = {
        let guard = mock_state.lock().unwrap();
        (
            guard.post_count,
            guard.reviews.len(),
            guard.reviews[0]["body"].as_str().unwrap().to_owned(),
        )
    };
    // 1 initial POST (422) + 1 fallback POST (200) = 2 POSTs total
    assert_eq!(post_count, 2);
    assert_eq!(review_count, 1);
    assert!(posted_body.contains(&marker));
    assert!(posted_body.contains("src/payout.rs:999"));
    assert!(posted_body.contains("Validate key uniqueness."));
    assert!(posted_body.contains("src/auth.rs:42"));
    assert!(posted_body.contains("sheriff timed out"));

    // 2. Crash recovery replay -> queries existing PR reviews, finds marker, skips duplicate POST!
    let recovered = gh
        .execute_action(&req, &test_creds("github-write", "ghs_test"))
        .await
        .unwrap();
    assert_eq!(recovered.result["skipped_duplicate"], true);
    assert_eq!(mock_state.lock().unwrap().post_count, 2);
}

#[tokio::test]
async fn gitlab_create_review_embeds_marker_folds_422_approves_and_deduplicates() {
    let mock_state = Arc::new(Mutex::new(MockGitlabReviewState {
        reject_discussion_with_422: true,
        ..MockGitlabReviewState::default()
    }));
    let base_url = spawn_mock_gitlab_review_server(Arc::clone(&mock_state)).await;
    let gl = GitlabConnector::new().with_api_base_url(&base_url);

    let run_id = FlowRunId::new();
    let req = ActionRequest {
        action_id: ActionId::new(),
        flow_run_id: run_id.clone(),
        step_id: "post-approval".to_owned(),
        capability: "vcs.pr.create_review".to_owned(),
        target: json!({
            "repo": "acme/payments",
            "pr_number": 7,
            "commit_sha": "abcdef1234567890"
        }),
        params: json!({
            "verdict": "approve",
            "summary": "Looks great!",
            "comments": [
                { "path": "src/lib.rs", "line": 120, "side": "RIGHT", "body": "Nit: simplify match." }
            ]
        }),
        idempotency_key: format!("{run_id}:post-approval"),
    };

    let outcome = gl
        .execute_action(&req, &test_creds("gitlab-write", "glpat_test"))
        .await
        .unwrap();
    assert_eq!(outcome.warnings.len(), 1);
    assert_eq!(outcome.result["degraded_comments"], 1);
    assert_eq!(outcome.result["approved"], true);

    let marker = format_review_marker(&run_id, "post-approval");
    let (note_post_count, approvals, note_body) = {
        let guard = mock_state.lock().unwrap();
        (
            guard.note_post_count,
            guard.approvals,
            guard.notes[0]["body"].as_str().unwrap().to_owned(),
        )
    };
    assert_eq!(note_post_count, 1);
    assert_eq!(approvals, 1);
    assert!(note_body.contains(&marker));
    assert!(note_body.contains("src/lib.rs:120"));

    // Crash recovery skips duplicate note & approval
    let recovered = gl
        .execute_action(&req, &test_creds("gitlab-write", "glpat_test"))
        .await
        .unwrap();
    assert_eq!(recovered.result["skipped_duplicate"], true);
    assert_eq!(mock_state.lock().unwrap().note_post_count, 1);
    assert_eq!(mock_state.lock().unwrap().approvals, 1);
}

#[expect(
    clippy::too_many_lines,
    reason = "end-to-end ActionExecutor approval lifecycle test across all modes and CAS conflicts"
)]
#[tokio::test]
async fn action_executor_handles_auto_dry_run_require_human_reject_timeout_resubmit_and_cancel_conflict()
 {
    let tmp = TempDir::new().unwrap();
    let store: Arc<dyn StateStore> =
        Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let creds = build_resolver(&tmp);

    let mock_gh = Arc::new(Mutex::new(MockGithubReviewState::default()));
    let gh_url = spawn_mock_github_review_server(Arc::clone(&mock_gh)).await;
    let mut registry = ConnectorRegistry::new();
    registry.register(Arc::new(GithubConnector::new().with_api_base_url(&gh_url)));

    let executor = ActionExecutor::new(Arc::clone(&store), registry, creds);

    // 1. dry_run: succeeds & records exact payload WITHOUT calling mock GitHub
    let dry_run_id = insert_run(&store, FlowRunStatus::Running).await;
    let dry = executor
        .dispatch(ActionDispatchSpec {
            flow_run_id: dry_run_id,
            step_id: "post-review".to_owned(),
            connector: "github".to_owned(),
            capability: "vcs.pr.create_review".to_owned(),
            credential_profile: Some("github-write".to_owned()),
            approval: ActionApproval::DryRun,
            target: json!({ "repo": "acme/payments", "pr_number": 10 }),
            params: json!({ "verdict": "comment", "summary": "Dry run review" }),
        })
        .await
        .unwrap();
    match dry {
        ActionDispatchOutcome::DryRun { record } => {
            assert_eq!(record.status, ActionStatus::Succeeded);
            assert_eq!(record.result_json.unwrap()["dry_run"], true);
        }
        other => panic!("expected DryRun outcome, got {other:?}"),
    }
    assert_eq!(mock_gh.lock().unwrap().post_count, 0);

    // 2. auto: executes immediately on host
    let auto_run_id = insert_run(&store, FlowRunStatus::Running).await;
    let auto = executor
        .dispatch(ActionDispatchSpec {
            flow_run_id: auto_run_id,
            step_id: "post-review".to_owned(),
            connector: "github".to_owned(),
            capability: "vcs.pr.create_review".to_owned(),
            credential_profile: Some("github-write".to_owned()),
            approval: ActionApproval::Auto,
            target: json!({ "repo": "acme/payments", "pr_number": 11 }),
            params: json!({ "verdict": "comment", "summary": "Auto review" }),
        })
        .await
        .unwrap();
    assert!(matches!(auto, ActionDispatchOutcome::Executed { .. }));
    assert_eq!(mock_gh.lock().unwrap().post_count, 1);

    // 3. require_human -> reject -> resubmit -> approve
    let human_run_id = insert_run(&store, FlowRunStatus::WaitingApproval).await;
    let paused = executor
        .dispatch(ActionDispatchSpec {
            flow_run_id: human_run_id.clone(),
            step_id: "post-approval".to_owned(),
            connector: "github".to_owned(),
            capability: "vcs.pr.create_review".to_owned(),
            credential_profile: Some("github-write".to_owned()),
            approval: ActionApproval::RequireHuman,
            target: json!({ "repo": "acme/payments", "pr_number": 12 }),
            params: json!({ "verdict": "approve", "summary": "Approve after human review" }),
        })
        .await
        .unwrap();
    let act_id = match paused {
        ActionDispatchOutcome::WaitingApproval { record } => {
            assert_eq!(record.status, ActionStatus::WaitingApproval);
            record.id
        }
        other => panic!("expected WaitingApproval, got {other:?}"),
    };
    assert_eq!(mock_gh.lock().unwrap().post_count, 1);

    let rejected = executor
        .reject_action(&act_id, Some("needs another pass".to_owned()))
        .await
        .unwrap();
    assert_eq!(rejected.status, ActionStatus::Rejected);
    assert_eq!(
        store
            .get_flow_run(&human_run_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        FlowRunStatus::Failed
    );

    // Resubmit moves back to waiting_approval, then approve executes cleanly!
    let resubmitted = executor.resubmit_action(&act_id).await.unwrap();
    assert_eq!(resubmitted.status, ActionStatus::WaitingApproval);
    assert_eq!(
        store
            .get_flow_run(&human_run_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        FlowRunStatus::WaitingApproval
    );

    let approved = executor
        .approve_action(&act_id, Some("github-write"))
        .await
        .unwrap();
    assert_eq!(approved.status, ActionStatus::Succeeded);
    assert_eq!(mock_gh.lock().unwrap().post_count, 2);
    assert_eq!(
        store
            .get_flow_run(&human_run_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        FlowRunStatus::Succeeded
    );

    // 4. TimedOut distinct non-retried state
    let timeout_run_id = insert_run(&store, FlowRunStatus::WaitingApproval).await;
    let paused_to = executor
        .dispatch(ActionDispatchSpec {
            flow_run_id: timeout_run_id.clone(),
            step_id: "post-approval".to_owned(),
            connector: "github".to_owned(),
            capability: "vcs.pr.create_review".to_owned(),
            credential_profile: Some("github-write".to_owned()),
            approval: ActionApproval::RequireHuman,
            target: json!({ "repo": "acme/payments", "pr_number": 13 }),
            params: json!({ "verdict": "approve", "summary": "Timeout test" }),
        })
        .await
        .unwrap();
    let to_id = match paused_to {
        ActionDispatchOutcome::WaitingApproval { record } => record.id,
        other => panic!("expected WaitingApproval, got {other:?}"),
    };
    let timed_out = executor
        .timeout_action(&to_id, Some("approval TTL elapsed".to_owned()))
        .await
        .unwrap();
    assert_eq!(timed_out.status, ActionStatus::TimedOut);

    // 5. Superseded/cancelled run invalidates pending Action -> late approve & resubmit BOTH return Conflict!
    let cancel_run_id = insert_run(&store, FlowRunStatus::WaitingApproval).await;
    let paused_cancel = executor
        .dispatch(ActionDispatchSpec {
            flow_run_id: cancel_run_id.clone(),
            step_id: "post-approval".to_owned(),
            connector: "github".to_owned(),
            capability: "vcs.pr.create_review".to_owned(),
            credential_profile: Some("github-write".to_owned()),
            approval: ActionApproval::RequireHuman,
            target: json!({ "repo": "acme/payments", "pr_number": 14 }),
            params: json!({ "verdict": "approve", "summary": "Superseded test" }),
        })
        .await
        .unwrap();
    let cancel_act_id = match paused_cancel {
        ActionDispatchOutcome::WaitingApproval { record } => record.id,
        other => panic!("expected WaitingApproval, got {other:?}"),
    };
    store
        .update_flow_run_status(
            &cancel_run_id,
            FlowRunStatus::Cancelled,
            None,
            Some(FailureClass::Cancelled),
            Some(FailureCode::Superseded),
            Some("superseded by new commit".to_owned()),
        )
        .await
        .unwrap();

    let late_approve_err = executor
        .approve_action(&cancel_act_id, Some("github-write"))
        .await
        .unwrap_err();
    assert!(late_approve_err.is_conflict());

    let late_resubmit_err = executor.resubmit_action(&cancel_act_id).await.unwrap_err();
    assert!(late_resubmit_err.is_conflict());
}
