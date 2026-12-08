use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use chrono::Utc;
use hmac::{Hmac, Mac};
use ma_connectors::{ActionExecutor, ConnectorRegistry, GithubConnector, GitlabConnector};
use ma_core::config::CredentialProfile;
use ma_core::domain::{ActionStatus, FailureClass, FlowRunStatus};
use ma_core::ids::{BundleDigest, FlowRunId};
use ma_core::manifest::{
    ActionApproval, AgentManifest, CliConfig, CliProfile, ConcurrencyConfig, ConcurrencyConflict,
    EgressPolicy, FlowManifest, FlowStep, FlowTriggerBinding, ManifestBundle, OutputMode,
    ResourceLimits, StepKind, TriggerManifest, TriggerMode, compute_bundle_digest,
};
use ma_core::traits::{ObjectStore, SandboxBackend, SecretProvider, StateStore, WebhookRequest};
use ma_flow::FlowRunner;
use ma_flow::triggers::{IngestOutcome, TriggerIngestor, TriggerIngestorConfig};
use ma_secrets::{CredentialResolver, EnvFileSecretProvider};
use ma_store::{LocalFsObjectStore, SqliteStateStore};
use ma_vmm::{FakeGuestScenario, FakeSandboxBackend};
use serde_json::{Value, json};
use sha2::Sha256;
use tempfile::TempDir;
use tokio::net::TcpListener;

type HmacSha256 = Hmac<Sha256>;

#[derive(Default)]
struct MockVcsState {
    gh_reviews: Vec<Value>,
    gl_notes: Vec<Value>,
    gl_approvals: usize,
}

async fn spawn_mock_vcs_server(state: Arc<Mutex<MockVcsState>>) -> String {
    async fn gh_list(State(state): State<Arc<Mutex<MockVcsState>>>) -> Json<Value> {
        Json(Value::Array(state.lock().unwrap().gh_reviews.clone()))
    }
    async fn gh_post(
        State(state): State<Arc<Mutex<MockVcsState>>>,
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
    async fn gl_list(State(state): State<Arc<Mutex<MockVcsState>>>) -> Json<Value> {
        Json(Value::Array(state.lock().unwrap().gl_notes.clone()))
    }
    async fn gl_post(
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
    async fn gl_approve(State(state): State<Arc<Mutex<MockVcsState>>>) -> Response {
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
    reason = "manifest fixture constructs full V1 cross-provider pr-review bundle"
)]
fn cross_provider_pr_review_bundle() -> (ManifestBundle, BundleDigest) {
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

    let mut review_params = BTreeMap::new();
    review_params.insert(
        "verdict".to_owned(),
        "steps.review.output.verdict".to_owned(),
    );
    review_params.insert(
        "summary".to_owned(),
        "steps.review.output.summary".to_owned(),
    );
    review_params.insert(
        "comments".to_owned(),
        "steps.review.output.comments".to_owned(),
    );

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

    let bundle = ManifestBundle {
        triggers: vec![
            TriggerManifest {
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
            },
            TriggerManifest {
                schema_version: "v1".to_owned(),
                name: "gitlab-mr".to_owned(),
                connector: "gitlab".to_owned(),
                mode: TriggerMode::PushOrPoll,
                webhook_credential: Some("gitlab-webhook".to_owned()),
                poll_credential: Some("gitlab-read".to_owned()),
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
            prompt_template: "Review PR #{{ input.pr_number }} in {{ input.repo }}".to_owned(),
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
                    id: "post-review".to_owned(),
                    kind: StepKind::Action,
                    depends_on: vec!["review".to_owned()],
                    when: Some("steps.review.output.verdict != \"approve\"".to_owned()),
                    agent: None,
                    retries: None,
                    allow_consult: Vec::new(),
                    secrets: BTreeMap::new(),
                    workspace: None,
                    inputs: BTreeMap::new(),
                    connector: Some("event.connector".to_owned()),
                    capability: Some("vcs.pr.create_review".to_owned()),
                    credential_by_connector: cred_map.clone(),
                    credential: None,
                    approval: Some(ActionApproval::Auto),
                    target: target.clone(),
                    params: review_params,
                },
                FlowStep {
                    id: "post-approval".to_owned(),
                    kind: StepKind::Action,
                    depends_on: vec!["review".to_owned()],
                    when: Some("steps.review.output.verdict == \"approve\"".to_owned()),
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
    };
    let digest = compute_bundle_digest(&bundle).unwrap();
    (bundle, digest)
}

fn build_creds(tmp: &TempDir) -> Arc<CredentialResolver> {
    let env_path = tmp.path().join("secrets.env");
    std::fs::write(
        &env_path,
        "gh_wh=gh_hmac_secret\ngl_wh=gl_token_secret\ngh_wr=ghs_write\ngl_wr=glpat_write\n",
    )
    .unwrap();
    let provider: Arc<dyn SecretProvider> =
        Arc::new(EnvFileSecretProvider::open(&env_path).unwrap());
    let mut profiles = BTreeMap::new();
    profiles.insert(
        "github-webhook".to_owned(),
        CredentialProfile::HmacSecret {
            algorithm: "sha256".to_owned(),
            secret: "gh_wh".to_owned(),
        },
    );
    profiles.insert(
        "gitlab-webhook".to_owned(),
        CredentialProfile::StaticToken {
            secret: "gl_wh".to_owned(),
        },
    );
    profiles.insert(
        "github-write".to_owned(),
        CredentialProfile::StaticToken {
            secret: "gh_wr".to_owned(),
        },
    );
    profiles.insert(
        "gitlab-write".to_owned(),
        CredentialProfile::GitlabToken {
            secret: "gl_wr".to_owned(),
            host: "127.0.0.1".to_owned(),
        },
    );
    Arc::new(CredentialResolver::new(profiles, provider))
}

fn sign_gh(secret: &[u8], body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

#[expect(
    clippy::too_many_lines,
    reason = "end-to-end cross-provider GitHub/GitLab webhook, auto/human action, and supersede test"
)]
#[tokio::test]
async fn single_cross_provider_pr_review_flow_runs_identically_for_github_and_gitlab_and_handles_supersede()
 {
    let tmp = TempDir::new().unwrap();
    let store: Arc<dyn StateStore> =
        Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let creds = build_creds(&tmp);

    let vcs_state = Arc::new(Mutex::new(MockVcsState::default()));
    let vcs_url = spawn_mock_vcs_server(Arc::clone(&vcs_state)).await;

    let mut registry = ConnectorRegistry::new();
    registry.register(Arc::new(GithubConnector::new().with_api_base_url(&vcs_url)));
    registry.register(Arc::new(GitlabConnector::new().with_api_base_url(&vcs_url)));

    let action_executor =
        ActionExecutor::new(Arc::clone(&store), registry.clone(), Arc::clone(&creds));

    let fake_backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(
            serde_json::to_vec(&json!({
                "verdict": "request_changes",
                "summary": "Missing validation on GitHub PR",
                "comments": []
            }))
            .unwrap(),
        ),
        ..FakeGuestScenario::default()
    }));

    let runner = FlowRunner::new(
        Arc::clone(&store),
        Arc::clone(&objects),
        Arc::clone(&fake_backend) as Arc<dyn SandboxBackend>,
        tmp.path().join("sandboxes"),
    )
    .with_action_executor(action_executor.clone());

    let ingestor = TriggerIngestor::new(
        Arc::clone(&store),
        runner,
        Arc::clone(&creds),
        TriggerIngestorConfig::default(),
    )
    .with_connectors(registry);

    let (bundle, digest) = cross_provider_pr_review_bundle();

    // 1. Disallowed repo on GitHub webhook -> Forbidden
    let bad_repo_body = Bytes::from(
        serde_json::to_vec(&json!({
            "action": "opened",
            "number": 1,
            "repository": { "full_name": "evil/repo" },
            "pull_request": {
                "number": 1,
                "title": "Evil",
                "draft": false,
                "head": { "sha": "1111111111111111", "ref": "x" },
                "base": { "sha": "2222222222222222", "ref": "main" }
            }
        }))
        .unwrap(),
    );
    let mut bad_headers = BTreeMap::new();
    bad_headers.insert("x-github-event".to_owned(), "pull_request".to_owned());
    bad_headers.insert(
        "x-hub-signature-256".to_owned(),
        sign_gh(b"gh_hmac_secret", &bad_repo_body),
    );
    let err = ingestor
        .ingest_http_webhook(
            &bundle,
            &digest,
            "github-pr",
            &WebhookRequest {
                headers: bad_headers,
                body: bad_repo_body,
            },
            Utc::now(),
        )
        .await
        .unwrap_err();
    assert!(err.is_forbidden());

    // 2. GitHub PR webhook -> auto post-review executes against mock GitHub
    let gh_body = Bytes::from(
        serde_json::to_vec(&json!({
            "action": "opened",
            "number": 42,
            "repository": {
                "full_name": "acme/payments",
                "clone_url": "https://github.com/acme/payments.git"
            },
            "pull_request": {
                "number": 42,
                "title": "Payout check",
                "draft": false,
                "head": { "sha": "aaaa111122223333", "ref": "feat/a" },
                "base": { "sha": "0000111122223333", "ref": "main" },
                "labels": []
            }
        }))
        .unwrap(),
    );
    let mut gh_headers = BTreeMap::new();
    gh_headers.insert("x-github-event".to_owned(), "pull_request".to_owned());
    gh_headers.insert("x-github-delivery".to_owned(), "gh-d1".to_owned());
    gh_headers.insert(
        "x-hub-signature-256".to_owned(),
        sign_gh(b"gh_hmac_secret", &gh_body),
    );
    let gh_out = ingestor
        .ingest_http_webhook(
            &bundle,
            &digest,
            "github-pr",
            &WebhookRequest {
                headers: gh_headers,
                body: gh_body,
            },
            Utc::now(),
        )
        .await
        .unwrap();
    let gh_run_id = match gh_out {
        IngestOutcome::Accepted { flow_run_ids, .. } => flow_run_ids[0].clone(),
        other => panic!("expected Accepted, got {other:?}"),
    };

    // Wait for background run to finish
    let status = wait_for_status(store.as_ref(), &gh_run_id, FlowRunStatus::is_terminal).await;
    assert_eq!(status, FlowRunStatus::Succeeded);
    assert_eq!(vcs_state.lock().unwrap().gh_reviews.len(), 1);

    // 3. GitLab MR webhook -> verdict == approve -> parks Flow Run in waiting_approval
    fake_backend.set_default_scenario(FakeGuestScenario {
        output_json: Some(
            serde_json::to_vec(&json!({
                "verdict": "approve",
                "summary": "Looks solid on GitLab MR",
                "comments": []
            }))
            .unwrap(),
        ),
        ..FakeGuestScenario::default()
    });
    let gl_body_1 = Bytes::from(
        serde_json::to_vec(&json!({
            "object_kind": "merge_request",
            "project": {
                "path_with_namespace": "acme/payments",
                "git_http_url": "https://gitlab.com/acme/payments.git"
            },
            "object_attributes": {
                "iid": 99,
                "title": "GitLab MR",
                "action": "open",
                "draft": false,
                "source_branch": "feat/gl",
                "target_branch": "main",
                "last_commit": { "id": "bbbb111122223333" },
                "diff_refs": { "base_sha": "0000111122223333" }
            },
            "labels": []
        }))
        .unwrap(),
    );
    let mut gl_headers_1 = BTreeMap::new();
    gl_headers_1.insert("x-gitlab-token".to_owned(), "gl_token_secret".to_owned());
    gl_headers_1.insert("x-gitlab-event-uuid".to_owned(), "gl-u1".to_owned());
    let gl_out_1 = ingestor
        .ingest_http_webhook(
            &bundle,
            &digest,
            "gitlab-mr",
            &WebhookRequest {
                headers: gl_headers_1,
                body: gl_body_1,
            },
            Utc::now(),
        )
        .await
        .unwrap();
    let gl_run_1 = match gl_out_1 {
        IngestOutcome::Accepted { flow_run_ids, .. } => flow_run_ids[0].clone(),
        other => panic!("expected Accepted, got {other:?}"),
    };

    wait_for_status(store.as_ref(), &gl_run_1, |s| {
        s == FlowRunStatus::WaitingApproval
    })
    .await;
    let gl_actions = store.list_actions_for_run(&gl_run_1).await.unwrap();
    assert_eq!(gl_actions.len(), 1);
    assert_eq!(gl_actions[0].status, ActionStatus::WaitingApproval);
    let stale_action_id = gl_actions[0].id.clone();

    // 4. Superseding GitLab MR update cancels waiting_approval run & invalidates its Action!
    fake_backend.set_default_scenario(FakeGuestScenario {
        output_json: Some(
            serde_json::to_vec(&json!({
                "verdict": "comment",
                "summary": "Updated commit looks clean",
                "comments": []
            }))
            .unwrap(),
        ),
        ..FakeGuestScenario::default()
    });
    let gl_body_2 = Bytes::from(
        serde_json::to_vec(&json!({
            "object_kind": "merge_request",
            "project": {
                "path_with_namespace": "acme/payments",
                "git_http_url": "https://gitlab.com/acme/payments.git"
            },
            "object_attributes": {
                "iid": 99,
                "title": "GitLab MR",
                "action": "update",
                "draft": false,
                "source_branch": "feat/gl",
                "target_branch": "main",
                "last_commit": { "id": "cccc111122223333" },
                "diff_refs": { "base_sha": "0000111122223333" }
            },
            "labels": []
        }))
        .unwrap(),
    );
    let mut gl_headers_2 = BTreeMap::new();
    gl_headers_2.insert("x-gitlab-token".to_owned(), "gl_token_secret".to_owned());
    gl_headers_2.insert("x-gitlab-event-uuid".to_owned(), "gl-u2".to_owned());
    let gl_out_2 = ingestor
        .ingest_http_webhook(
            &bundle,
            &digest,
            "gitlab-mr",
            &WebhookRequest {
                headers: gl_headers_2,
                body: gl_body_2,
            },
            Utc::now(),
        )
        .await
        .unwrap();
    let gl_run_2 = match gl_out_2 {
        IngestOutcome::Accepted { flow_run_ids, .. } => flow_run_ids[0].clone(),
        other => panic!("expected Accepted, got {other:?}"),
    };

    // Prior run & action are immediately Cancelled; late approve returns Conflict!
    assert_eq!(
        store.get_flow_run(&gl_run_1).await.unwrap().unwrap().status,
        FlowRunStatus::Cancelled
    );
    assert_eq!(
        store
            .get_action(&stale_action_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        ActionStatus::Cancelled
    );
    let conflict = action_executor
        .approve_action(&stale_action_id, Some("gitlab-write"))
        .await
        .unwrap_err();
    assert!(conflict.is_conflict());

    // Wait for superseding run to finish and post GitLab note
    let status = wait_for_status(store.as_ref(), &gl_run_2, FlowRunStatus::is_terminal).await;
    assert_eq!(status, FlowRunStatus::Succeeded);
    assert_eq!(vcs_state.lock().unwrap().gl_notes.len(), 1);
}

#[tokio::test]
async fn action_target_binding_rejects_untrusted_step_output_references_per_adr_0001() {
    let tmp = TempDir::new().unwrap();
    let store: Arc<dyn StateStore> =
        Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let creds = build_creds(&tmp);
    let fake_backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(
            serde_json::to_vec(&json!({
                "verdict": "comment",
                "summary": "Trying to hijack target",
                "comments": [],
                "evil_repo": "victim/secret-repo"
            }))
            .unwrap(),
        ),
        ..FakeGuestScenario::default()
    }));

    let action_executor = ActionExecutor::new(
        Arc::clone(&store),
        ConnectorRegistry::with_defaults(),
        creds,
    );
    let runner = FlowRunner::new(
        Arc::clone(&store),
        Arc::clone(&objects),
        Arc::clone(&fake_backend) as Arc<dyn SandboxBackend>,
        tmp.path().join("sandboxes"),
    )
    .with_action_executor(action_executor);

    let (mut bundle, _) = cross_provider_pr_review_bundle();
    // Tamper post-review target.repo to reference untrusted steps.review.output.evil_repo
    bundle.flows[0].steps[1].target.insert(
        "repo".to_owned(),
        "steps.review.output.evil_repo".to_owned(),
    );
    let digest = compute_bundle_digest(&bundle).unwrap();

    let event = ma_core::domain::TriggerEvent {
        id: ma_core::ids::TriggerEventId::new(),
        trigger: "github-pr".to_owned(),
        connector: "github".to_owned(),
        event_type: "vcs.pr.opened".to_owned(),
        occurred_at: Utc::now(),
        idempotency_key: "github:acme/payments#5:111111111111:vcs.pr.opened".to_owned(),
        concurrency_key: "github:acme/payments#5".to_owned(),
        provider_delivery_id: None,
        data: json!({
            "repo": "acme/payments",
            "pr_number": 5,
            "title": "Test",
            "head_sha": "1111111111111111",
            "base_sha": "0000000000000000",
            "is_draft": false,
            "labels": []
        }),
        raw: json!({}),
    };

    let result = runner
        .execute_flow(
            &bundle,
            digest,
            "pr-review",
            event.data.clone(),
            Some(event),
        )
        .await
        .unwrap();

    assert_eq!(result.flow_run.status, FlowRunStatus::Failed);
    assert_eq!(result.flow_run.failure_class, Some(FailureClass::Policy));
}

/// Polls `run_id` until its status satisfies `done`, panicking after a 10 s deadline.
async fn wait_for_status(
    store: &dyn StateStore,
    run_id: &FlowRunId,
    done: impl Fn(FlowRunStatus) -> bool,
) -> FlowRunStatus {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let status = store.get_flow_run(run_id).await.unwrap().unwrap().status;
            if done(status) {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("flow run {run_id:?} never reached the expected status"))
}
