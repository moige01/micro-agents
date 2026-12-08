#[path = "common/daemon.rs"]
mod daemon;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::routing::get;
use bytes::Bytes;
use chrono::Utc;
use daemon::start_test_daemon;
use http::StatusCode;
use ma_cli::problem::ProblemDetails;
use ma_cli::server::auth::{
    IDEMPOTENCY_KEY_HEADER, IDEMPOTENCY_REPLAYED_HEADER, hash_bearer_token,
};
use ma_cli::server::listeners::{
    ConnectionLimits, ReloadableCertResolver, spawn_bound_http_listener_with_limits,
};
use ma_cli::server::{DaemonHandle, open_secret_provider};
use ma_core::config::{
    ListenersConfig, OperatorListenerConfig, OperatorRole, OperatorTokenConfig, RuntimeConfig,
    SecretsConfig, WebhookListenerConfig,
};
use ma_core::domain::{
    ArtifactRecord, FlowRunRecord, FlowRunStatus, InvocationRecord, InvocationStatus, PhaseTimings,
};
use ma_core::ids::{ArtifactId, BundleDigest, FlowRunId, InvocationId, ObjectKey};
use ma_core::manifest::{ManifestBundle, load_bundle_from_dir};
use ma_core::traits::{ObjectStore, StateStore};
use ma_core::validate::ValidationMode;
use ma_secrets::MasterKey;
use ma_store::{BundleStore, LocalFsObjectStore, SqliteStateStore};
use ma_vmm::{FakeGuestScenario, FakeSandboxBackend};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

const ADMIN_TOKEN: &str = "tok-admin";
const OPERATOR_TOKEN: &str = "tok-op";
const OTHER_OPERATOR_TOKEN: &str = "tok-op-2";

fn token_cfg(name: &str, role: OperatorRole, raw: &str) -> OperatorTokenConfig {
    OperatorTokenConfig {
        name: name.to_owned(),
        role,
        token_sha256: Some(hash_bearer_token(raw)),
        secret: None,
    }
}

fn operator_listener() -> OperatorListenerConfig {
    OperatorListenerConfig {
        http_bind: Some("127.0.0.1:0".to_owned()),
        tokens: vec![
            token_cfg("admin", OperatorRole::Admin, ADMIN_TOKEN),
            token_cfg("ops", OperatorRole::Operator, OPERATOR_TOKEN),
            token_cfg("ops-2", OperatorRole::Operator, OTHER_OPERATOR_TOKEN),
        ],
        ..OperatorListenerConfig::default()
    }
}

fn runtime_config(runtime_dir: &Path) -> RuntimeConfig {
    RuntimeConfig {
        runtime_dir: runtime_dir.to_path_buf(),
        listeners: ListenersConfig {
            operator: operator_listener(),
            ..ListenersConfig::default()
        },
        ..RuntimeConfig::default()
    }
}

fn echo_agent_yaml(image: &str) -> String {
    format!(
        r#"
schema_version: "v1"
name: echo
version: "1.0.0"
description: "Echo agent"
image: "{image}"
resources: {{ vcpus: 1, memory_mib: 512, scratch_disk_mib: 512 }}
timeout: "1m"
cli: {{ profile: claude, output_mode: file }}
input_schema:
  type: object
output_schema:
  type: object
  required: [ok]
  properties:
    ok: {{ type: boolean }}
prompt_template: "Echo."
"#
    )
}

const ECHO_FLOW_YAML: &str = r#"
schema_version: "v1"
name: echo-flow
steps:
  - id: step1
    kind: invocation
    agent: "echo@^1.0"
"#;

fn local_path_flow_yaml(host_dir: &Path) -> String {
    format!(
        r#"
schema_version: "v1"
name: local-flow
steps:
  - id: read
    kind: invocation
    agent: "echo@^1.0"
    workspace:
      source: local_path
      path: {:?}
      mode: read_only
"#,
        host_dir.display().to_string()
    )
}

fn pinned_image() -> String {
    format!("ghcr.io/acme/echo@sha256:{}", "b".repeat(64))
}

/// Loads a bundle from one agent and one flow YAML document through the real manifest loader.
fn bundle_from_yaml(agent_yaml: &str, flow_yaml: &str) -> ManifestBundle {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("agents")).unwrap();
    fs::create_dir_all(dir.path().join("flows")).unwrap();
    fs::write(dir.path().join("agents/echo.yaml"), agent_yaml).unwrap();
    fs::write(dir.path().join("flows/flow.yaml"), flow_yaml).unwrap();
    load_bundle_from_dir(dir.path()).unwrap()
}

fn echo_bundle(image: &str) -> ManifestBundle {
    bundle_from_yaml(&echo_agent_yaml(image), ECHO_FLOW_YAML)
}

fn local_path_bundle(host_dir: &Path) -> ManifestBundle {
    bundle_from_yaml(
        &echo_agent_yaml(&pinned_image()),
        &local_path_flow_yaml(host_dir),
    )
}

async fn publish(
    runtime_dir: &Path,
    bundle: &ManifestBundle,
    mode: ValidationMode,
) -> BundleDigest {
    let obj_store = LocalFsObjectStore::new(runtime_dir.join("objects")).unwrap();
    BundleStore::new(obj_store)
        .publish(bundle, mode, None)
        .await
        .unwrap()
}

fn fake_backend(exec_delay: Duration) -> Arc<FakeSandboxBackend> {
    Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(br#"{"ok":true}"#.to_vec()),
        exit_code: Some(0),
        exec_delay,
        ..FakeGuestScenario::default()
    }))
}

async fn start(cfg: RuntimeConfig, backend: Arc<FakeSandboxBackend>) -> (DaemonHandle, String) {
    let daemon = start_test_daemon(cfg, backend, &BTreeMap::new())
        .await
        .unwrap();
    let base = format!("http://{}", daemon.operator_http_addr().unwrap());
    (daemon, base)
}

fn count_files(dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .map(|e| {
            if e.path().is_dir() {
                count_files(&e.path())
            } else {
                1
            }
        })
        .sum()
}

// ---------------------------------------------------------------------------------------------
// local_path capability
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn local_path_flow_run_is_forbidden_outside_dev_runtime() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let host_dir = tmp.path().join("host");
    fs::create_dir_all(&host_dir).unwrap();
    fs::write(host_dir.join("id_rsa"), "PRIVATE KEY").unwrap();
    let bundle = local_path_bundle(&host_dir);
    publish(&runtime_dir, &bundle, ValidationMode::Dev).await;

    let (daemon, base) = start(runtime_config(&runtime_dir), fake_backend(Duration::ZERO)).await;
    let resp = reqwest::Client::new()
        .post(format!("{base}/api/v1/flows/local-flow/runs"))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({"input": {}}))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let prob: ProblemDetails = resp.json().await.unwrap();
    assert!(
        prob.detail.contains("micro-agents dev"),
        "detail should name the dev runtime: {}",
        prob.detail
    );
    assert_eq!(
        count_files(&runtime_dir.join("workspaces/ephemeral")),
        0,
        "no host snapshot may be staged"
    );
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn strict_http_publish_rejects_local_path_workspaces() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let bundle = local_path_bundle(tmp.path());

    let (daemon, base) = start(runtime_config(&runtime_dir), fake_backend(Duration::ZERO)).await;
    let resp = reqwest::Client::new()
        .post(format!("{base}/api/v1/bundles"))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({"bundle": bundle, "dev": false}))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body: Value = resp.json().await.unwrap();
    let codes: Vec<&str> = body["errors"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|issue| issue["code"].as_str())
        .collect();
    assert!(
        codes.contains(&"local_path_workspace_not_allowed"),
        "codes: {codes:?}"
    );
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn dev_mode_http_publish_requires_admin_role() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let bundle = echo_bundle("ghcr.io/acme/echo:latest");

    let (daemon, base) = start(runtime_config(&runtime_dir), fake_backend(Duration::ZERO)).await;
    let client = reqwest::Client::new();

    let as_operator = client
        .post(format!("{base}/api/v1/bundles"))
        .bearer_auth(OPERATOR_TOKEN)
        .json(&json!({"bundle": bundle, "dev": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(as_operator.status(), StatusCode::FORBIDDEN);

    let as_admin = client
        .post(format!("{base}/api/v1/bundles"))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({"bundle": bundle, "dev": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(as_admin.status(), StatusCode::CREATED);
    daemon.shutdown().await.unwrap();
}

// ---------------------------------------------------------------------------------------------
// Idempotency
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn duplicate_idempotent_post_while_first_is_in_flight_gets_409() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    publish(
        &runtime_dir,
        &echo_bundle(&pinned_image()),
        ValidationMode::Strict,
    )
    .await;
    let (daemon, base) = start(
        runtime_config(&runtime_dir),
        fake_backend(Duration::from_millis(1500)),
    )
    .await;
    let client = reqwest::Client::new();
    let url = format!("{base}/api/v1/flows/echo-flow/runs");

    let first = tokio::spawn({
        let client = client.clone();
        let url = url.clone();
        async move {
            client
                .post(url)
                .bearer_auth(OPERATOR_TOKEN)
                .header(IDEMPOTENCY_KEY_HEADER, "in-flight-1")
                .json(&json!({"input": {}}))
                .send()
                .await
                .unwrap()
        }
    });
    tokio::time::sleep(Duration::from_millis(400)).await;

    let duplicate = client
        .post(&url)
        .bearer_auth(OPERATOR_TOKEN)
        .header(IDEMPOTENCY_KEY_HEADER, "in-flight-1")
        .json(&json!({"input": {}}))
        .send()
        .await
        .unwrap();
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);

    let first = first.await.unwrap();
    assert_eq!(first.status(), StatusCode::CREATED);
    let first_json: Value = first.json().await.unwrap();

    let replay = client
        .post(&url)
        .bearer_auth(OPERATOR_TOKEN)
        .header(IDEMPOTENCY_KEY_HEADER, "in-flight-1")
        .json(&json!({"input": {}}))
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::CREATED);
    assert!(replay.headers().get(IDEMPOTENCY_REPLAYED_HEADER).is_some());
    let replay_json: Value = replay.json().await.unwrap();
    assert_eq!(replay_json["flow_run"]["id"], first_json["flow_run"]["id"]);
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn idempotency_keys_are_scoped_to_the_authenticated_principal() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    publish(
        &runtime_dir,
        &echo_bundle(&pinned_image()),
        ValidationMode::Strict,
    )
    .await;
    let (daemon, base) = start(runtime_config(&runtime_dir), fake_backend(Duration::ZERO)).await;
    let client = reqwest::Client::new();
    let url = format!("{base}/api/v1/flows/echo-flow/runs");

    let mut run_ids = Vec::new();
    for token in [OPERATOR_TOKEN, OTHER_OPERATOR_TOKEN] {
        let resp = client
            .post(&url)
            .bearer_auth(token)
            .header(IDEMPOTENCY_KEY_HEADER, "shared-key")
            .json(&json!({"input": {}}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert!(
            resp.headers().get(IDEMPOTENCY_REPLAYED_HEADER).is_none(),
            "a different principal must not receive another principal's cached response"
        );
        let body: Value = resp.json().await.unwrap();
        run_ids.push(body["flow_run"]["id"].as_str().unwrap().to_owned());
    }
    assert_ne!(run_ids[0], run_ids[1]);
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn oversized_response_passes_through_idempotency_middleware() {
    const BODY_LEN: usize = 5 * 1024 * 1024;
    let router = Router::new()
        .route(
            "/big",
            axum::routing::post(|| async { Bytes::from(vec![b'x'; BODY_LEN]) }),
        )
        .layer(axum::middleware::from_fn_with_state(
            ma_cli::server::auth::IdempotencyCache::new(),
            ma_cli::server::auth::idempotency_middleware,
        ));
    let (addr, shutdown, _task) = serve(router, ConnectionLimits::default(), None).await;

    let resp = reqwest::Client::new()
        .post(format!("http://{addr}/big"))
        .header(IDEMPOTENCY_KEY_HEADER, "big-1")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.bytes().await.unwrap().len(), BODY_LEN);
    shutdown.cancel();
}

// ---------------------------------------------------------------------------------------------
// Flow Run lifecycle
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn flow_run_completes_after_the_client_disconnects() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    publish(
        &runtime_dir,
        &echo_bundle(&pinned_image()),
        ValidationMode::Strict,
    )
    .await;
    let (daemon, base) = start(
        runtime_config(&runtime_dir),
        fake_backend(Duration::from_millis(1500)),
    )
    .await;

    let impatient = reqwest::Client::builder()
        .timeout(Duration::from_millis(300))
        .build()
        .unwrap();
    let err = impatient
        .post(format!("{base}/api/v1/flows/echo-flow/runs"))
        .bearer_auth(OPERATOR_TOKEN)
        .json(&json!({"input": {}}))
        .send()
        .await
        .unwrap_err();
    assert!(err.is_timeout(), "expected client timeout, got {err}");

    let client = reqwest::Client::new();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let page: Value = client
            .get(format!("{base}/api/v1/flow-runs?flow=echo-flow"))
            .bearer_auth(OPERATOR_TOKEN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let statuses: Vec<&str> = page["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|run| run["status"].as_str())
            .collect();
        if statuses == ["succeeded"] {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "flow run never finished after client disconnect: {statuses:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn openapi_documents_flow_run_creation_as_201() {
    let tmp = TempDir::new().unwrap();
    let (daemon, base) = start(
        runtime_config(&tmp.path().join("runtime")),
        fake_backend(Duration::ZERO),
    )
    .await;
    let spec: Value = reqwest::Client::new()
        .get(format!("{base}/api/v1/openapi.json"))
        .bearer_auth(OPERATOR_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let responses = &spec["paths"]["/api/v1/flows/{name}/runs"]["post"]["responses"];
    assert!(responses.get("201").is_some(), "responses: {responses}");
    assert!(responses.get("202").is_none(), "responses: {responses}");
    daemon.shutdown().await.unwrap();
}

// ---------------------------------------------------------------------------------------------
// Observability and artifacts
// ---------------------------------------------------------------------------------------------

fn queued_run(digest: &BundleDigest) -> FlowRunRecord {
    let now = Utc::now();
    FlowRunRecord {
        id: FlowRunId::new(),
        flow_name: "echo-flow".to_owned(),
        bundle_digest: digest.clone(),
        trigger_event_id: None,
        status: FlowRunStatus::Queued,
        concurrency_key: None,
        input_json: json!({}),
        output_json: None,
        failure_class: None,
        failure_code: None,
        error_message: None,
        trace_id: "0123456789abcdef0123456789abcdef".to_owned(),
        created_at: now,
        started_at: None,
        finished_at: None,
    }
}

#[tokio::test]
async fn live_snapshot_counts_every_queued_flow_run() {
    const QUEUED: usize = 250;
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let (daemon, base) = start(runtime_config(&runtime_dir), fake_backend(Duration::ZERO)).await;

    let state = SqliteStateStore::open(runtime_dir.join("state/runtime.db")).unwrap();
    let digest = BundleDigest::from_hex("a".repeat(64)).unwrap();
    for _ in 0..QUEUED {
        state.insert_flow_run(queued_run(&digest)).await.unwrap();
    }

    let live: Value = reqwest::Client::new()
        .get(format!("{base}/api/v1/observability/live"))
        .bearer_auth(OPERATOR_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(live["scheduler_queue_depth"], json!(QUEUED));
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn timeseries_reports_the_rollup_step_actually_used() {
    let tmp = TempDir::new().unwrap();
    let (daemon, base) = start(
        runtime_config(&tmp.path().join("runtime")),
        fake_backend(Duration::ZERO),
    )
    .await;
    let client = reqwest::Client::new();

    for (requested, effective) in [(17_u64, 60_u64), (60, 60), (3600, 3600), (7200, 3600)] {
        let body: Value = client
            .get(format!(
                "{base}/api/v1/observability/timeseries?metric=invocations_total&step={requested}"
            ))
            .bearer_auth(OPERATOR_TOKEN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            body["step_secs"],
            json!(effective),
            "requested step {requested}: {body}"
        );
    }
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn artifact_download_refuses_objects_above_the_download_cap() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let (daemon, base) = start(runtime_config(&runtime_dir), fake_backend(Duration::ZERO)).await;

    let state = SqliteStateStore::open(runtime_dir.join("state/runtime.db")).unwrap();
    let objects = LocalFsObjectStore::new(runtime_dir.join("objects")).unwrap();
    let digest = BundleDigest::from_hex("a".repeat(64)).unwrap();
    let mut run = queued_run(&digest);
    run.status = FlowRunStatus::Succeeded;
    let run_id = run.id.clone();
    state.insert_flow_run(run).await.unwrap();
    let inv_id = InvocationId::new();
    let now = Utc::now();
    state
        .upsert_invocation(InvocationRecord {
            id: inv_id.clone(),
            flow_run_id: run_id.clone(),
            parent_invocation_id: None,
            step_id: "step1".to_owned(),
            agent_name: "echo".to_owned(),
            agent_version: "1.0.0".to_owned(),
            sandbox_id: None,
            attempt: 1,
            status: InvocationStatus::Succeeded,
            input_json: json!({}),
            output_json: None,
            exit_code: Some(0),
            signal: None,
            failure_class: None,
            failure_code: None,
            error_message: None,
            phase_timings: PhaseTimings::default(),
            diagnostic_bundle_key: None,
            llm_usage: None,
            created_at: now,
            started_at: Some(now),
            finished_at: Some(now),
        })
        .await
        .unwrap();
    let key = ObjectKey::parse(format!("runs/{run_id}/{inv_id}/huge.bin")).unwrap();
    let meta = objects
        .put(&key, Bytes::from_static(b"tiny"))
        .await
        .unwrap();
    let art_id = ArtifactId::new();
    state
        .record_artifact(ArtifactRecord {
            id: art_id.clone(),
            flow_run_id: run_id,
            invocation_id: inv_id,
            path: "artifacts/huge.bin".to_owned(),
            object_key: key,
            content_type: "application/octet-stream".to_owned(),
            size_bytes: 65 * 1024 * 1024,
            sha256: meta.sha256,
            created_at: now,
        })
        .await
        .unwrap();

    let resp = reqwest::Client::new()
        .get(format!("{base}/api/v1/artifacts/{art_id}/content"))
        .bearer_auth(OPERATOR_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn webhook_ingress_hides_internal_error_details() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let digest = publish(
        &runtime_dir,
        &echo_bundle(&pinned_image()),
        ValidationMode::Strict,
    )
    .await;
    let bundle_path = runtime_dir
        .join("objects/manifests/bundles")
        .join(digest.hex())
        .join("bundle.json");
    assert!(bundle_path.exists(), "missing {}", bundle_path.display());
    fs::write(&bundle_path, "{ not json").unwrap();

    let mut cfg = runtime_config(&runtime_dir);
    cfg.listeners.webhooks = WebhookListenerConfig {
        http_bind: Some("127.0.0.1:0".to_owned()),
    };
    let daemon = start_test_daemon(cfg, fake_backend(Duration::ZERO), &BTreeMap::new())
        .await
        .unwrap();
    let wh = daemon.webhook_http_addr().unwrap();

    let resp = reqwest::Client::new()
        .post(format!("http://{wh}/webhooks/v1/github-pr"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let prob: ProblemDetails = resp.json().await.unwrap();
    assert_eq!(prob.detail, "internal error");
    daemon.shutdown().await.unwrap();
}

// ---------------------------------------------------------------------------------------------
// Startup configuration
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn startup_rejects_an_out_of_range_session_ttl() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = runtime_config(&tmp.path().join("runtime"));
    cfg.listeners.operator.session_ttl = Some(Duration::MAX);
    let err = start_test_daemon(cfg, fake_backend(Duration::ZERO), &BTreeMap::new())
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("session_ttl"),
        "unexpected error: {err:#}"
    );
}

fn encrypted_secrets_config(runtime_dir: &Path, master_key_file: Option<&Path>) -> RuntimeConfig {
    fs::create_dir_all(runtime_dir).unwrap();
    RuntimeConfig {
        runtime_dir: runtime_dir.to_path_buf(),
        secrets: SecretsConfig {
            provider: "encrypted_file".to_owned(),
            file: None,
            master_key_file: master_key_file.map(Path::to_path_buf),
        },
        ..RuntimeConfig::default()
    }
}

#[test]
fn secret_provider_refuses_a_configured_but_missing_master_key_file() {
    let tmp = TempDir::new().unwrap();
    let cfg = encrypted_secrets_config(
        &tmp.path().join("runtime"),
        Some(&tmp.path().join("missing.key")),
    );
    let result = open_secret_provider(&cfg, &BTreeMap::new());
    assert!(
        result.is_err(),
        "a configured master key must not be replaced by a generated one"
    );
}

#[test]
fn secret_provider_generates_a_key_when_none_is_configured() {
    let tmp = TempDir::new().unwrap();
    let cfg = encrypted_secrets_config(&tmp.path().join("runtime"), None);
    open_secret_provider(&cfg, &BTreeMap::new()).unwrap();
}

#[tokio::test]
async fn secret_reload_fails_when_the_configured_master_key_file_disappears() {
    let tmp = TempDir::new().unwrap();
    let key_path = tmp.path().join("master.key");
    fs::write(&key_path, MasterKey::generate().to_hex().as_str()).unwrap();
    let cfg = encrypted_secrets_config(&tmp.path().join("runtime"), Some(&key_path));
    let provider = open_secret_provider(&cfg, &BTreeMap::new()).unwrap();

    fs::remove_file(&key_path).unwrap();
    assert!(provider.reload().await.is_err());
}

// ---------------------------------------------------------------------------------------------
// Listener connection limits
// ---------------------------------------------------------------------------------------------

async fn serve(
    router: Router,
    limits: ConnectionLimits,
    tls: Option<Arc<ReloadableCertResolver>>,
) -> (
    std::net::SocketAddr,
    CancellationToken,
    tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    let task =
        spawn_bound_http_listener_with_limits(listener, router, tls, shutdown.clone(), limits)
            .unwrap();
    (addr, shutdown, task)
}

fn hello_router() -> Router {
    Router::new().route("/", get(|| async { "hello" }))
}

/// Reads until EOF or `wait` elapses; returns `true` when the server closed the connection.
async fn closed_within(stream: &mut TcpStream, wait: Duration) -> bool {
    let mut buf = [0_u8; 1024];
    let read = tokio::time::timeout(wait, async {
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    })
    .await;
    read.is_ok()
}

#[tokio::test]
async fn listener_closes_connections_that_stall_while_sending_headers() {
    let limits = ConnectionLimits {
        header_read_timeout: Duration::from_millis(200),
        ..ConnectionLimits::default()
    };
    let (addr, shutdown, _task) = serve(hello_router(), limits, None).await;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n")
        .await
        .unwrap();
    assert!(closed_within(&mut stream, Duration::from_secs(3)).await);
    shutdown.cancel();
}

#[tokio::test]
async fn listener_closes_connections_that_stall_the_tls_handshake() {
    let tmp = TempDir::new().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "stall");
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key_pair).unwrap();
    let cert_path = tmp.path().join("cert.pem");
    let key_path = tmp.path().join("key.pem");
    fs::write(&cert_path, cert.pem()).unwrap();
    fs::write(&key_path, key_pair.serialize_pem()).unwrap();
    let resolver =
        Arc::new(ReloadableCertResolver::load_from_files(&cert_path, &key_path).unwrap());

    let limits = ConnectionLimits {
        tls_handshake_timeout: Duration::from_millis(200),
        ..ConnectionLimits::default()
    };
    let (addr, shutdown, _task) = serve(hello_router(), limits, Some(resolver)).await;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    assert!(closed_within(&mut stream, Duration::from_secs(3)).await);
    shutdown.cancel();
}

#[tokio::test]
async fn listener_serves_at_most_max_connections_at_once() {
    let limits = ConnectionLimits {
        max_connections: 1,
        ..ConnectionLimits::default()
    };
    let (addr, shutdown, _task) = serve(hello_router(), limits, None).await;

    let holder = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut waiting = TcpStream::connect(addr).await.unwrap();
    waiting
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let early =
        tokio::time::timeout(Duration::from_millis(500), waiting.read_to_end(&mut buf)).await;
    assert!(
        early.is_err(),
        "second connection was served while the cap was reached"
    );

    drop(holder);
    tokio::time::timeout(Duration::from_secs(5), waiting.read_to_end(&mut buf))
        .await
        .expect("second connection must be served once the first closes")
        .unwrap();
    assert!(String::from_utf8_lossy(&buf).contains("hello"));
    shutdown.cancel();
}

#[tokio::test]
async fn listener_shutdown_waits_for_in_flight_requests() {
    let finished = Arc::new(AtomicBool::new(false));
    let router = Router::new().route(
        "/slow",
        get({
            let finished = Arc::clone(&finished);
            move || async move {
                tokio::time::sleep(Duration::from_millis(400)).await;
                finished.store(true, Ordering::SeqCst);
                "done"
            }
        }),
    );
    let (addr, shutdown, task) = serve(router, ConnectionLimits::default(), None).await;

    let request = tokio::spawn(async move {
        reqwest::get(format!("http://{addr}/slow"))
            .await
            .unwrap()
            .text()
            .await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    shutdown.cancel();
    task.await.unwrap().unwrap();

    assert!(
        finished.load(Ordering::SeqCst),
        "listener task returned before the in-flight request finished"
    );
    assert_eq!(request.await.unwrap().unwrap(), "done");
}

#[tokio::test]
async fn listener_shutdown_drain_is_bounded() {
    let router = Router::new().route(
        "/hang",
        get(|| async {
            tokio::time::sleep(Duration::from_secs(30)).await;
            "never"
        }),
    );
    let limits = ConnectionLimits {
        drain_timeout: Duration::from_millis(200),
        ..ConnectionLimits::default()
    };
    let (addr, shutdown, task) = serve(router, limits, None).await;

    let _request = tokio::spawn(async move { reqwest::get(format!("http://{addr}/hang")).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let started = Instant::now();
    shutdown.cancel();
    task.await.unwrap().unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "drain took {:?}",
        started.elapsed()
    );
}
