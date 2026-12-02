use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use hmac::{Hmac, Mac};
use ma_cli::cli::context::CliExitCode;
use ma_cli::cli::run_cli_with_exit;
use ma_cli::server::start_daemon_with_connectors;
use ma_connectors::{ConnectorRegistry, GithubConnector, GitlabConnector};
use ma_core::config::{CredentialProfile, RuntimeConfig};
use ma_core::domain::{ActionRecord, ActionStatus, FlowRunStatus, Page};
use ma_core::manifest::{
    ActionApproval, AgentManifest, CliConfig, CliProfile, ConcurrencyConfig, ConcurrencyConflict,
    EgressPolicy, FlowManifest, FlowStep, FlowTriggerBinding, ManifestBundle, OutputMode,
    ResourceLimits, StepKind, TriggerManifest, TriggerMode,
};
use ma_core::traits::SandboxBackend;
use ma_store::{BundleStore, LocalFsObjectStore};
use ma_vmm::{FakeGuestScenario, FakeSandboxBackend};
use serde_json::{Value, json};
use sha2::Sha256;
use tempfile::TempDir;
use tokio::net::TcpListener;

type HmacSha256 = Hmac<Sha256>;

#[derive(Default)]
struct MockProviderState {
    gh_reviews: Vec<Value>,
    gl_notes: Vec<Value>,
    gl_approvals: usize,
}

async fn spawn_mock_providers(state: Arc<Mutex<MockProviderState>>) -> String {
    async fn gh_list(State(state): State<Arc<Mutex<MockProviderState>>>) -> Json<Value> {
        Json(Value::Array(state.lock().unwrap().gh_reviews.clone()))
    }
    async fn gh_post(
        State(state): State<Arc<Mutex<MockProviderState>>>,
        Json(body): Json<Value>,
    ) -> Response {
        let mut g = state.lock().unwrap();
        let rec = json!({
            "id": g.gh_reviews.len() + 1,
            "body": body.get("body").cloned().unwrap_or(json!("")),
            "event": body.get("event").cloned().unwrap_or(json!("COMMENT"))
        });
        g.gh_reviews.push(rec.clone());
        (StatusCode::OK, Json(rec)).into_response()
    }
    async fn gl_list(State(state): State<Arc<Mutex<MockProviderState>>>) -> Json<Value> {
        Json(Value::Array(state.lock().unwrap().gl_notes.clone()))
    }
    async fn gl_post(
        State(state): State<Arc<Mutex<MockProviderState>>>,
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
    async fn gl_approve(State(state): State<Arc<Mutex<MockProviderState>>>) -> Response {
        state.lock().unwrap().gl_approvals += 1;
        (StatusCode::CREATED, Json(json!({ "approved": true }))).into_response()
    }

    let app = Router::new()
        .route(
            "/repos/{owner}/{repo}/pulls/{pr}/reviews",
            get(gh_list).post(gh_post),
        )
        .route(
            "/projects/{project}/merge_requests/{iid}/notes",
            get(gl_list).post(gl_post),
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

#[expect(
    clippy::too_many_lines,
    reason = "manifest fixture constructs cross-provider pr-review bundle for daemon E2E test"
)]
fn build_e2e_bundle() -> ManifestBundle {
    let mut cred_map = BTreeMap::new();
    cred_map.insert("github".to_owned(), "github-write".to_owned());
    cred_map.insert("gitlab".to_owned(), "gitlab-write".to_owned());

    let mut target = BTreeMap::new();
    target.insert("repo".to_owned(), "event.data.repo".to_owned());
    target.insert("pr_number".to_owned(), "event.data.pr_number".to_owned());
    target.insert("commit_sha".to_owned(), "event.data.head_sha".to_owned());

    let mut review_inputs = BTreeMap::new();
    review_inputs.insert("repo".to_owned(), "event.data.repo".to_owned());
    review_inputs.insert("pr_number".to_owned(), "event.data.pr_number".to_owned());
    review_inputs.insert("title".to_owned(), "event.data.title".to_owned());
    review_inputs.insert("head_sha".to_owned(), "event.data.head_sha".to_owned());
    review_inputs.insert("base_sha".to_owned(), "event.data.base_sha".to_owned());

    let mut approve_params = BTreeMap::new();
    approve_params.insert("verdict".to_owned(), "\"approve\"".to_owned());
    approve_params.insert(
        "summary".to_owned(),
        "steps.review.output.summary".to_owned(),
    );
    approve_params.insert(
        "comments".to_owned(),
        "steps.review.output.comments".to_owned(),
    );

    ManifestBundle {
        triggers: vec![
            TriggerManifest {
                schema_version: "v1".to_owned(),
                name: "github-pr".to_owned(),
                connector: "github".to_owned(),
                mode: TriggerMode::Push,
                webhook_credential: Some("github-webhook".to_owned()),
                poll_credential: None,
                poll_interval: None,
                schedule: None,
                repos: vec!["acme/payments".to_owned()],
                events: vec!["vcs.pr.opened".to_owned(), "vcs.pr.synchronized".to_owned()],
            },
            TriggerManifest {
                schema_version: "v1".to_owned(),
                name: "gitlab-mr".to_owned(),
                connector: "gitlab".to_owned(),
                mode: TriggerMode::Push,
                webhook_credential: Some("gitlab-webhook".to_owned()),
                poll_credential: None,
                poll_interval: None,
                schedule: None,
                repos: vec!["acme/payments".to_owned()],
                events: vec!["vcs.pr.opened".to_owned(), "vcs.pr.synchronized".to_owned()],
            },
        ],
        agents: vec![AgentManifest {
            schema_version: "v1".to_owned(),
            name: "code-reviewer".to_owned(),
            version: "1.0.0".to_owned(),
            description: "Reviews PR diffs".to_owned(),
            image: format!("ghcr.io/acme/reviewer@sha256:{}", "1".repeat(64)),
            resources: ResourceLimits {
                vcpus: 1,
                memory_mib: 512,
                scratch_disk_mib: 512,
            },
            timeout: Duration::from_secs(30),
            cli: CliConfig {
                profile: CliProfile::Claude,
                output_mode: OutputMode::File,
                command: None,
                args: Vec::new(),
                workdir: None,
            },
            secrets: BTreeMap::new(),
            env: BTreeMap::new(),
            egress: EgressPolicy::default(),
            consults: Vec::new(),
            input_schema: json!({
                "type": "object",
                "required": ["repo", "pr_number", "title", "head_sha", "base_sha"]
            }),
            output_schema: json!({
                "type": "object",
                "required": ["verdict", "summary", "comments"]
            }),
            prompt_template: "Review PR #{{ input.pr_number }}".to_owned(),
        }],
        flows: vec![FlowManifest {
            schema_version: "v1".to_owned(),
            name: "pr-review".to_owned(),
            triggers: vec![
                FlowTriggerBinding {
                    trigger_ref: "github-pr".to_owned(),
                    filter: Some("!event.data.is_draft".to_owned()),
                },
                FlowTriggerBinding {
                    trigger_ref: "gitlab-mr".to_owned(),
                    filter: Some("!event.data.is_draft".to_owned()),
                },
            ],
            concurrency: Some(ConcurrencyConfig {
                group: "event.concurrency_key".to_owned(),
                on_conflict: ConcurrencyConflict::CancelInProgress,
            }),
            fail_fast: true,
            consultation_limits: None,
            consultations: BTreeMap::new(),
            steps: vec![
                FlowStep {
                    id: "review".to_owned(),
                    kind: StepKind::Invocation,
                    depends_on: Vec::new(),
                    when: None,
                    agent: Some("code-reviewer@^1.0".to_owned()),
                    retries: None,
                    allow_consult: Vec::new(),
                    secrets: BTreeMap::new(),
                    workspace: None,
                    inputs: review_inputs,
                    connector: None,
                    capability: None,
                    credential_by_connector: BTreeMap::new(),
                    credential: None,
                    approval: None,
                    target: BTreeMap::new(),
                    params: BTreeMap::new(),
                },
                FlowStep {
                    id: "post-approval".to_owned(),
                    kind: StepKind::Action,
                    depends_on: vec!["review".to_owned()],
                    when: None,
                    agent: None,
                    retries: None,
                    allow_consult: Vec::new(),
                    secrets: BTreeMap::new(),
                    workspace: None,
                    inputs: BTreeMap::new(),
                    connector: Some("event.connector".to_owned()),
                    capability: Some("vcs.pr.create_review".to_owned()),
                    credential_by_connector: cred_map,
                    credential: None,
                    approval: Some(ActionApproval::RequireHuman),
                    target,
                    params: approve_params,
                },
            ],
        }],
    }
}

fn sign_gh(secret: &[u8], body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

#[tokio::test]
async fn cli_rejects_all_flag_on_approve_and_reject_with_exit_code_2() {
    let err = run_cli_with_exit(["micro-agents", "approve", "--all"])
        .await
        .unwrap_err();
    assert_eq!(err.exit_code(), CliExitCode::Validation);
    assert_eq!(err.exit_code().as_u8(), 2);

    let err = run_cli_with_exit([
        "micro-agents",
        "approve",
        "act_01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "--all",
    ])
    .await
    .unwrap_err();
    assert_eq!(err.exit_code(), CliExitCode::Validation);
    assert_eq!(err.exit_code().as_u8(), 2);

    let err = run_cli_with_exit(["micro-agents", "reject", "--all"])
        .await
        .unwrap_err();
    assert_eq!(err.exit_code(), CliExitCode::Validation);
    assert_eq!(err.exit_code().as_u8(), 2);

    let err = run_cli_with_exit([
        "micro-agents",
        "reject",
        "act_01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "--all",
        "--reason",
        "nope",
    ])
    .await
    .unwrap_err();
    assert_eq!(err.exit_code(), CliExitCode::Validation);
    assert_eq!(err.exit_code().as_u8(), 2);
}

#[expect(
    clippy::too_many_lines,
    reason = "end-to-end daemon webhook, actions API, CLI approve/reject/resubmit, and 409 supersede test"
)]
#[tokio::test]
async fn daemon_webhook_actions_approve_reject_resubmit_and_409_on_supersede_e2e() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    std::fs::create_dir_all(&runtime_dir).unwrap();

    let env_secrets = runtime_dir.join("secrets.env");
    std::fs::write(
        &env_secrets,
        "gh_wh=gh_secret\ngl_wh=gl_secret\ngh_wr=ghs_write\ngl_wr=glpat_write\n",
    )
    .unwrap();

    let mut cfg = RuntimeConfig {
        runtime_dir: runtime_dir.clone(),
        ..RuntimeConfig::default()
    };
    cfg.vmm.backend = "fake".to_owned();
    cfg.secrets.provider = "env_file".to_owned();
    cfg.secrets.file = Some(env_secrets);
    cfg.listeners.webhooks.http_bind = Some("127.0.0.1:0".to_owned());
    cfg.credentials.insert(
        "github-webhook".to_owned(),
        CredentialProfile::HmacSecret {
            algorithm: "sha256".to_owned(),
            secret: "gh_wh".to_owned(),
        },
    );
    cfg.credentials.insert(
        "gitlab-webhook".to_owned(),
        CredentialProfile::StaticToken {
            secret: "gl_wh".to_owned(),
        },
    );
    cfg.credentials.insert(
        "github-write".to_owned(),
        CredentialProfile::StaticToken {
            secret: "gh_wr".to_owned(),
        },
    );
    cfg.credentials.insert(
        "gitlab-write".to_owned(),
        CredentialProfile::GitlabToken {
            secret: "gl_wr".to_owned(),
            host: "127.0.0.1".to_owned(),
        },
    );

    // Pre-publish active manifest bundle into runtime ObjectStore
    let obj_store = LocalFsObjectStore::new(cfg.object_store_local_root()).unwrap();
    let bundle_store = BundleStore::new(obj_store);
    bundle_store
        .publish(
            &build_e2e_bundle(),
            ma_core::validate::ValidationMode::Strict,
            Some(&cfg),
        )
        .await
        .unwrap();

    let mock_state = Arc::new(Mutex::new(MockProviderState::default()));
    let mock_url = spawn_mock_providers(Arc::clone(&mock_state)).await;
    let mut registry = ConnectorRegistry::new();
    registry.register(Arc::new(
        GithubConnector::new().with_api_base_url(&mock_url),
    ));
    registry.register(Arc::new(
        GitlabConnector::new().with_api_base_url(&mock_url),
    ));

    let fake_backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(
            serde_json::to_vec(&json!({
                "verdict": "approve",
                "summary": "All checks look solid!",
                "comments": []
            }))
            .unwrap(),
        ),
        ..FakeGuestScenario::default()
    }));

    let daemon = start_daemon_with_connectors(
        cfg,
        Arc::clone(&fake_backend) as Arc<dyn SandboxBackend>,
        false,
        &BTreeMap::new(),
        registry,
    )
    .await
    .unwrap();

    let wh_addr = daemon.webhook_http_addr().unwrap();
    let sock_str = daemon.sock_path().to_string_lossy().into_owned();
    let http = reqwest::Client::new();

    // 1. Disallowed repo webhook returns 403 Forbidden
    let bad_repo_body = serde_json::to_vec(&json!({
        "action": "opened",
        "number": 1,
        "repository": { "full_name": "evil/repo" },
        "pull_request": {
            "number": 1,
            "title": "Evil",
            "draft": false,
            "head": { "sha": "1111222233334444", "ref": "x" },
            "base": { "sha": "0000000000000000", "ref": "main" }
        }
    }))
    .unwrap();
    let resp = http
        .post(format!("http://{wh_addr}/webhooks/v1/github-pr"))
        .header("X-GitHub-Event", "pull_request")
        .header("X-Hub-Signature-256", sign_gh(b"gh_secret", &bad_repo_body))
        .body(bad_repo_body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 2. Valid GitHub webhook -> 202 Accepted -> Flow Run parks in waiting_approval
    let gh_body = serde_json::to_vec(&json!({
        "action": "opened",
        "number": 42,
        "repository": { "full_name": "acme/payments", "clone_url": "https://github.com/acme/payments.git" },
        "pull_request": {
            "number": 42,
            "title": "Add checks",
            "draft": false,
            "head": { "sha": "aaaa111122223333", "ref": "feat/check" },
            "base": { "sha": "0000111122223333", "ref": "main" },
            "labels": []
        }
    }))
    .unwrap();
    let resp = http
        .post(format!("http://{wh_addr}/webhooks/v1/github-pr"))
        .header("X-GitHub-Event", "pull_request")
        .header("X-GitHub-Delivery", "e2e-gh-1")
        .header("X-Hub-Signature-256", sign_gh(b"gh_secret", &gh_body))
        .body(gh_body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);

    // Poll via `micro-agents --json actions list` until waiting_approval Action appears
    let mut first_action: Option<ActionRecord> = None;
    for _ in 0..50 {
        let out = run_cli_with_exit([
            "micro-agents",
            "--socket",
            &sock_str,
            "--json",
            "actions",
            "list",
            "--status",
            "waiting_approval",
        ])
        .await
        .unwrap();
        let page: Page<ActionRecord> = serde_json::from_str(&out).unwrap();
        if let Some(act) = page.items.into_iter().next() {
            first_action = Some(act);
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let first_action = first_action.expect("waiting_approval action must appear");
    assert_eq!(first_action.status, ActionStatus::WaitingApproval);
    assert_eq!(first_action.target_json["repo"], "acme/payments");
    assert_eq!(first_action.target_json["pr_number"], 42);

    // Verify GET /api/v1/actions/{id} directly over local Operator IPC
    let ipc = ma_cli::ipc::LocalIpcClient::new(daemon.sock_path());
    let get_resp = ipc
        .request(
            http::Method::GET,
            &format!("/api/v1/actions/{}", first_action.id),
            None,
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status, StatusCode::OK);
    let fetched_action: ActionRecord = serde_json::from_slice(&get_resp.body).unwrap();
    assert_eq!(fetched_action.id, first_action.id);
    assert_eq!(fetched_action.params_json["verdict"], "approve");

    // 3. Reject via CLI -> status becomes rejected; resubmit via API -> approve via CLI!
    let reject_out = run_cli_with_exit([
        "micro-agents",
        "--socket",
        &sock_str,
        "--json",
        "reject",
        first_action.id.as_str(),
        "--reason",
        "double check diff",
    ])
    .await
    .unwrap();
    let rejected: ActionRecord = serde_json::from_str(&reject_out).unwrap();
    assert_eq!(rejected.status, ActionStatus::Rejected);

    // Resubmit via `POST /api/v1/actions/{id}/resubmit` (via CLI `actions resubmit` or IPC)
    let resubmit_out = run_cli_with_exit([
        "micro-agents",
        "--socket",
        &sock_str,
        "--json",
        "actions",
        "resubmit",
        first_action.id.as_str(),
    ])
    .await
    .unwrap();
    let resubmitted: ActionRecord = serde_json::from_str(&resubmit_out).unwrap();
    assert_eq!(resubmitted.status, ActionStatus::WaitingApproval);

    // Approve via CLI `micro-agents approve <id>` -> executes host-only review on mock GitHub!
    let approve_out = run_cli_with_exit([
        "micro-agents",
        "--socket",
        &sock_str,
        "--json",
        "approve",
        first_action.id.as_str(),
    ])
    .await
    .unwrap();
    let approved: ActionRecord = serde_json::from_str(&approve_out).unwrap();
    assert_eq!(approved.status, ActionStatus::Succeeded);
    assert_eq!(mock_state.lock().unwrap().gh_reviews.len(), 1);

    // 4. GitLab MR opened -> waiting_approval -> superseded by MR update -> late CLI approve returns exit code 4 (409 Conflict)!
    let gl_body_1 = serde_json::to_vec(&json!({
        "object_kind": "merge_request",
        "project": { "path_with_namespace": "acme/payments", "git_http_url": "https://gitlab.com/acme/payments.git" },
        "object_attributes": {
            "iid": 55,
            "title": "GitLab check",
            "action": "open",
            "draft": false,
            "source_branch": "feat/gl",
            "target_branch": "main",
            "last_commit": { "id": "dddd111122223333" },
            "diff_refs": { "base_sha": "0000111122223333" }
        },
        "labels": []
    }))
    .unwrap();
    let resp = http
        .post(format!("http://{wh_addr}/webhooks/v1/gitlab-mr"))
        .header("X-Gitlab-Token", "gl_secret")
        .header("X-Gitlab-Event-UUID", "e2e-gl-1")
        .body(gl_body_1)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);

    let mut gl_action: Option<ActionRecord> = None;
    for _ in 0..50 {
        let out = run_cli_with_exit([
            "micro-agents",
            "--socket",
            &sock_str,
            "--json",
            "actions",
            "list",
            "--status",
            "waiting_approval",
        ])
        .await
        .unwrap();
        let page: Page<ActionRecord> = serde_json::from_str(&out).unwrap();
        if let Some(act) = page.items.into_iter().find(|a| a.connector == "gitlab") {
            gl_action = Some(act);
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let gl_action = gl_action.expect("gitlab waiting_approval action must appear");

    // Superseding GitLab MR push
    let gl_body_2 = serde_json::to_vec(&json!({
        "object_kind": "merge_request",
        "project": { "path_with_namespace": "acme/payments", "git_http_url": "https://gitlab.com/acme/payments.git" },
        "object_attributes": {
            "iid": 55,
            "title": "GitLab check",
            "action": "update",
            "draft": false,
            "source_branch": "feat/gl",
            "target_branch": "main",
            "last_commit": { "id": "eeee111122223333" },
            "diff_refs": { "base_sha": "0000111122223333" }
        },
        "labels": []
    }))
    .unwrap();
    let resp = http
        .post(format!("http://{wh_addr}/webhooks/v1/gitlab-mr"))
        .header("X-Gitlab-Token", "gl_secret")
        .header("X-Gitlab-Event-UUID", "e2e-gl-2")
        .body(gl_body_2)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);

    // Late approve on the superseded Action MUST return 409 Conflict (CLI exit code 4)
    let late_err = run_cli_with_exit([
        "micro-agents",
        "--socket",
        &sock_str,
        "approve",
        gl_action.id.as_str(),
    ])
    .await
    .unwrap_err();
    assert_eq!(late_err.exit_code(), CliExitCode::AuthOrPolicy);
    assert!(
        late_err.to_string().contains("409"),
        "expected 409 Conflict in error message, got: {late_err}"
    );

    // Inspect the superseded Flow Run status via CLI -> Cancelled
    let inspect_out = run_cli_with_exit([
        "micro-agents",
        "--socket",
        &sock_str,
        "--json",
        "inspect",
        gl_action.flow_run_id.as_str(),
    ])
    .await
    .unwrap();
    let detail: Value = serde_json::from_str(&inspect_out).unwrap();
    let status: FlowRunStatus =
        serde_json::from_value(detail["flow_run"]["status"].clone()).unwrap();
    assert_eq!(status, FlowRunStatus::Cancelled);

    daemon.shutdown().await.unwrap();
}
