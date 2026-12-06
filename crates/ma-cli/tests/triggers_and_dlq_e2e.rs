use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use hmac::{Hmac, Mac};
use http::StatusCode;
use ma_cli::cli::{run_cli, run_cli_with_exit};
use ma_cli::server::auth::hash_bearer_token;
use ma_cli::server::start_daemon_with_env;
use ma_core::config::{
    CredentialProfile, ListenersConfig, OperatorListenerConfig, OperatorRole, OperatorTokenConfig,
    RuntimeConfig, SecretsConfig, WebhookListenerConfig,
};
use ma_core::domain::SecretBytes;
use ma_core::ids::SandboxId;
use ma_core::manifest::load_bundle_from_dir;
use ma_core::traits::{
    AsyncStream, SandboxBackend, SandboxHandle, SandboxSpec, SecretProvider, VmmError,
    VmmExitStatus,
};
use ma_core::validate::ValidationMode;
use ma_proto::{
    GuestControlMsg, HostControlMsg, MAX_CONTROL_FRAME_LEN, MAX_TRANSFER_FRAME_LEN, PORT_CONTROL,
    PORT_LOGS, PORT_TRANSFER, PROTOCOL_VERSION, TransferMsg, read_frame_limited_async,
    write_frame_limited_async,
};
use ma_secrets::{EncryptedFileSecretProvider, MasterKey};
use ma_store::{BundleStore, LocalFsObjectStore};
use ma_vmm::{FakeGuestScenario, FakeSandboxBackend};
use serde_json::{Value, json};
use sha2::Sha256;
use tempfile::TempDir;
use tokio::sync::{Notify, mpsc};

type HmacSha256 = Hmac<Sha256>;

fn sign_hmac(secret: &[u8], body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

fn token_cfg(name: &str, role: OperatorRole, raw: &str) -> OperatorTokenConfig {
    OperatorTokenConfig {
        name: name.to_owned(),
        role,
        token_sha256: Some(hash_bearer_token(raw)),
        secret: None,
    }
}

fn write_trigger_bundle(dir: &Path) {
    fs::create_dir_all(dir.join("triggers")).unwrap();
    fs::create_dir_all(dir.join("agents")).unwrap();
    fs::create_dir_all(dir.join("flows")).unwrap();

    let image = format!("ghcr.io/acme/echo@sha256:{}", "c".repeat(64));
    fs::write(
        dir.join("triggers/http-events.yaml"),
        r#"
schema_version: "v1"
name: http-events
connector: http
mode: push
webhook_credential: hook-hmac
events:
  - deploy.requested
"#,
    )
    .unwrap();
    fs::write(
        dir.join("agents/deployer.yaml"),
        format!(
            r#"
schema_version: "v1"
name: deployer
version: "1.0.0"
description: "Deployer agent"
image: "{image}"
resources: {{ vcpus: 1, memory_mib: 256, scratch_disk_mib: 256 }}
timeout: "1m"
cli: {{ profile: custom, output_mode: file, command: "deploy" }}
input_schema:
  type: object
output_schema:
  type: object
  required: [ok]
  properties:
    ok: {{ type: boolean }}
prompt_template: "Deploy {{{{ input.env }}}}"
"#
        ),
    )
    .unwrap();
    fs::write(
        dir.join("flows/deploy-flow.yaml"),
        r#"
schema_version: "v1"
name: deploy-flow
triggers:
  - ref: http-events
concurrency:
  group: 'event.concurrency_key'
  on_conflict: cancel_in_progress
fail_fast: true
steps:
  - id: deploy
    kind: invocation
    agent: "deployer@^1.0"
"#,
    )
    .unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end verification of webhook ingress, dedup, dead-letter queue, and CLI dlq list/replay"
)]
async fn webhook_ingress_enforces_hmac_size_cap_returns_202_deduplicates_and_dlq_replays_via_cli() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let manifest_dir = tmp.path().join("manifests");
    write_trigger_bundle(&manifest_dir);

    let bundle = load_bundle_from_dir(&manifest_dir).unwrap();
    let obj_store = LocalFsObjectStore::new(runtime_dir.join("objects")).unwrap();
    BundleStore::new(obj_store)
        .publish(&bundle, ValidationMode::Strict, None)
        .await
        .unwrap();

    // Configure secrets store with webhook HMAC key.
    let enc_path = runtime_dir.join("secrets.enc");
    let key_path = tmp.path().join("master.key");
    let master_key = MasterKey::generate();
    fs::write(&key_path, master_key.to_hex().as_str()).unwrap();
    let sec_provider = EncryptedFileSecretProvider::open_or_create(&enc_path, master_key).unwrap();
    sec_provider
        .set_secret(
            "hook_hmac_secret",
            SecretBytes::new(b"webhook-signing-secret".to_vec()),
        )
        .await
        .unwrap();

    let mut credentials = BTreeMap::new();
    credentials.insert(
        "hook-hmac".to_owned(),
        CredentialProfile::HmacSecret {
            algorithm: "sha256".to_owned(),
            secret: "hook_hmac_secret".to_owned(),
        },
    );

    let cfg = RuntimeConfig {
        runtime_dir: runtime_dir.clone(),
        secrets: SecretsConfig {
            provider: "encrypted_file".to_owned(),
            file: Some(enc_path),
            master_key_file: Some(key_path),
        },
        listeners: ListenersConfig {
            webhooks: WebhookListenerConfig {
                http_bind: Some("127.0.0.1:0".to_owned()),
            },
            ..ListenersConfig::default()
        },
        credentials,
        ..RuntimeConfig::default()
    };

    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(br#"{"ok":true}"#.to_vec()),
        exit_code: Some(0),
        ..FakeGuestScenario::default()
    }));

    let daemon = start_daemon_with_env(cfg, backend, false, &BTreeMap::new())
        .await
        .unwrap();
    let wh_addr = daemon.webhook_http_addr().unwrap();
    let sock_str = daemon.sock_path().to_str().unwrap().to_owned();
    let client = reqwest::Client::new();

    // 1. Unauthenticated webhook -> 401 Unauthorized
    let body = br#"{"type":"deploy.requested","idempotency_key":"wh-1","data":{"env":"prod"}}"#;
    let unauth = client
        .post(format!("http://{wh_addr}/webhooks/v1/http-events"))
        .body(body.as_slice())
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 2. Oversized webhook (>1 MiB default) -> 413 Payload Too Large
    let oversized = vec![b'x'; 1024 * 1024 + 128];
    let too_big = client
        .post(format!("http://{wh_addr}/webhooks/v1/http-events"))
        .header(
            "x-hub-signature-256",
            sign_hmac(b"webhook-signing-secret", &oversized),
        )
        .body(oversized)
        .send()
        .await
        .unwrap();
    assert_eq!(too_big.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 3. Valid signed webhook -> 202 Accepted promptly, creates 1 Flow Run
    let sig = sign_hmac(b"webhook-signing-secret", body);
    let accepted = client
        .post(format!("http://{wh_addr}/webhooks/v1/http-events"))
        .header("x-hub-signature-256", &sig)
        .header("x-delivery-id", "deliv-100")
        .body(body.as_slice())
        .send()
        .await
        .unwrap();
    assert_eq!(accepted.status(), StatusCode::ACCEPTED);
    let accepted_json: Value = accepted.json().await.unwrap();
    assert_eq!(accepted_json["status"], "accepted");
    assert_eq!(accepted_json["flow_run_ids"].as_array().unwrap().len(), 1);

    // 4. Duplicate delivery -> 202 Accepted with status=deduplicated (0 new Flow Runs)
    let dup = client
        .post(format!("http://{wh_addr}/webhooks/v1/http-events"))
        .header("x-hub-signature-256", &sig)
        .header("x-delivery-id", "deliv-100")
        .body(body.as_slice())
        .send()
        .await
        .unwrap();
    assert_eq!(dup.status(), StatusCode::ACCEPTED);
    let dup_json: Value = dup.json().await.unwrap();
    assert_eq!(dup_json["status"], "deduplicated");

    // 5. Authenticated corrupt JSON -> 202 Accepted with status=dead_lettered
    let corrupt = b"{not-json";
    let corrupt_sig = sign_hmac(b"webhook-signing-secret", corrupt);
    let dlq_resp = client
        .post(format!("http://{wh_addr}/webhooks/v1/http-events"))
        .header("x-hub-signature-256", &corrupt_sig)
        .body(corrupt.as_slice())
        .send()
        .await
        .unwrap();
    assert_eq!(dlq_resp.status(), StatusCode::ACCEPTED);
    let dlq_json: Value = dlq_resp.json().await.unwrap();
    assert_eq!(dlq_json["status"], "dead_lettered");
    let dlq_id = dlq_json["dead_letter_id"].as_str().unwrap().to_owned();

    // 6. Inspect via `micro-agents dlq list` and replay via `micro-agents dlq replay <id>`
    let list_out = run_cli([
        "micro-agents",
        "--json",
        "--socket",
        &sock_str,
        "dlq",
        "list",
    ])
    .await
    .unwrap();
    let list_json: Value = serde_json::from_str(&list_out).unwrap();
    assert_eq!(list_json["items"].as_array().unwrap().len(), 1);
    assert_eq!(list_json["items"][0]["id"], dlq_id);
    assert_eq!(list_json["items"][0]["replayed"], false);

    let replay_file = tmp.path().join("fixed-event.json");
    fs::write(
        &replay_file,
        r#"{"type":"deploy.requested","idempotency_key":"replayed-wh-2","data":{"env":"staging"}}"#,
    )
    .unwrap();
    let replay_payload_arg = format!("@{}", replay_file.display());
    let replay_out = run_cli([
        "micro-agents",
        "--json",
        "--socket",
        &sock_str,
        "dlq",
        "replay",
        &dlq_id,
        "--payload",
        &replay_payload_arg,
    ])
    .await
    .unwrap();
    let replay_json: Value = serde_json::from_str(&replay_out).unwrap();
    assert_eq!(replay_json["status"], "accepted");

    let list_after: Value = serde_json::from_str(
        &run_cli([
            "micro-agents",
            "--json",
            "--socket",
            &sock_str,
            "dlq",
            "list",
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(list_after["items"][0]["replayed"], true);

    // 7. Non-webhook routes on webhook listener still return 404
    let non_wh = client
        .get(format!("http://{wh_addr}/api/v1/dead-letters"))
        .send()
        .await
        .unwrap();
    assert_eq!(non_wh.status(), StatusCode::NOT_FOUND);

    daemon.shutdown().await.unwrap();
}

#[derive(Debug, Clone)]
struct PausingBackend {
    started: Arc<Notify>,
    cancel_received: Arc<AtomicBool>,
}

struct PausingHandle {
    id: SandboxId,
    ports: BTreeMap<u32, tokio::sync::Mutex<mpsc::UnboundedReceiver<Box<dyn AsyncStream>>>>,
    task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl std::fmt::Debug for PausingHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PausingHandle")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl SandboxHandle for PausingHandle {
    fn id(&self) -> &SandboxId {
        &self.id
    }
    fn pid(&self) -> Option<u32> {
        None
    }
    async fn accept_port(&self, port: u32) -> Result<Box<dyn AsyncStream>, VmmError> {
        self.ports
            .get(&port)
            .ok_or_else(|| VmmError::invalid_input("port"))?
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| VmmError::backend("closed"))
    }
    async fn stop(&self, grace: Duration) -> Result<VmmExitStatus, VmmError> {
        if let Some(t) = self.task.lock().await.take() {
            let _ = tokio::time::timeout(grace, t).await;
        }
        Ok(VmmExitStatus {
            exit_code: Some(0),
            signal: None,
            oom_killed: false,
        })
    }
    async fn destroy(&self) -> Result<(), VmmError> {
        if let Some(t) = self.task.lock().await.take() {
            t.abort();
        }
        Ok(())
    }
}

#[async_trait]
impl SandboxBackend for PausingBackend {
    fn name(&self) -> &'static str {
        "pausing-fake"
    }
    async fn spawn(&self, spec: SandboxSpec) -> Result<Box<dyn SandboxHandle>, VmmError> {
        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel::<Box<dyn AsyncStream>>();
        let (logs_tx, logs_rx) = mpsc::unbounded_channel::<Box<dyn AsyncStream>>();
        let (xfer_tx, xfer_rx) = mpsc::unbounded_channel::<Box<dyn AsyncStream>>();
        let mut ports = BTreeMap::new();
        ports.insert(PORT_CONTROL, tokio::sync::Mutex::new(ctrl_rx));
        ports.insert(PORT_LOGS, tokio::sync::Mutex::new(logs_rx));
        ports.insert(PORT_TRANSFER, tokio::sync::Mutex::new(xfer_rx));

        let me = self.clone();
        let task = tokio::spawn(async move {
            let (hc, mut gc) = tokio::io::duplex(64 * 1024);
            let _ = ctrl_tx.send(Box::new(hc));
            let _ = write_frame_limited_async(
                &mut gc,
                &GuestControlMsg::Ready {
                    protocol_version: PROTOCOL_VERSION,
                    uptime_ms: 1,
                },
                MAX_CONTROL_FRAME_LEN,
            )
            .await;
            while let Ok(msg) =
                read_frame_limited_async::<_, HostControlMsg>(&mut gc, MAX_CONTROL_FRAME_LEN).await
            {
                match msg {
                    HostControlMsg::Prepare { .. } => {
                        let _ = write_frame_limited_async(
                            &mut gc,
                            &GuestControlMsg::Prepared { proxy_port: None },
                            MAX_CONTROL_FRAME_LEN,
                        )
                        .await;
                    }
                    HostControlMsg::Stage { .. } => {
                        let (hx, mut gx) = tokio::io::duplex(64 * 1024);
                        let _ = xfer_tx.send(Box::new(hx));
                        while let Ok(t) = read_frame_limited_async::<_, TransferMsg>(
                            &mut gx,
                            MAX_TRANSFER_FRAME_LEN,
                        )
                        .await
                        {
                            if matches!(t, TransferMsg::TransferDone { .. }) {
                                break;
                            }
                        }
                        let _ = write_frame_limited_async(
                            &mut gc,
                            &GuestControlMsg::Staged,
                            MAX_CONTROL_FRAME_LEN,
                        )
                        .await;
                    }
                    HostControlMsg::Exec { .. } => {
                        let (hl, gl) = tokio::io::duplex(64 * 1024);
                        let _ = logs_tx.send(Box::new(hl));
                        me.started.notify_waiters();
                        if let Ok(HostControlMsg::Cancel { .. }) =
                            read_frame_limited_async::<_, HostControlMsg>(
                                &mut gc,
                                MAX_CONTROL_FRAME_LEN,
                            )
                            .await
                        {
                            me.cancel_received.store(true, Ordering::SeqCst);
                        }
                        drop(gl);
                        let _ = write_frame_limited_async(
                            &mut gc,
                            &GuestControlMsg::Exited {
                                exit_code: None,
                                signal: Some(15),
                            },
                            MAX_CONTROL_FRAME_LEN,
                        )
                        .await;
                        break;
                    }
                    HostControlMsg::Cancel { .. } => {
                        me.cancel_received.store(true, Ordering::SeqCst);
                        break;
                    }
                    HostControlMsg::Shutdown | HostControlMsg::Harvest { .. } => break,
                }
            }
        });
        Ok(Box::new(PausingHandle {
            id: spec.sandbox_id,
            ports,
            task: tokio::sync::Mutex::new(Some(task)),
        }))
    }
    async fn reap_orphans(&self, _runtime_dir: &Path) -> Result<u32, VmmError> {
        Ok(0)
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end verification of local trigger CLI, RBAC, and cancel CLI cascading to active Sandbox"
)]
async fn local_trigger_cli_and_rbac_dispatch_events_and_cancel_cli_cancels_active_sandbox() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let manifest_dir = tmp.path().join("manifests");
    write_trigger_bundle(&manifest_dir);

    let bundle = load_bundle_from_dir(&manifest_dir).unwrap();
    let obj_store = LocalFsObjectStore::new(runtime_dir.join("objects")).unwrap();
    BundleStore::new(obj_store)
        .publish(&bundle, ValidationMode::Strict, None)
        .await
        .unwrap();

    let cfg = RuntimeConfig {
        runtime_dir,
        listeners: ListenersConfig {
            operator: OperatorListenerConfig {
                http_bind: Some("127.0.0.1:0".to_owned()),
                tokens: vec![
                    token_cfg("ing", OperatorRole::Ingest, "tok-ingest"),
                    token_cfg("ro", OperatorRole::ReadOnly, "tok-readonly"),
                ],
                ..OperatorListenerConfig::default()
            },
            ..ListenersConfig::default()
        },
        ..RuntimeConfig::default()
    };

    let backend = Arc::new(PausingBackend {
        started: Arc::new(Notify::new()),
        cancel_received: Arc::new(AtomicBool::new(false)),
    });
    let daemon = start_daemon_with_env(
        cfg,
        Arc::clone(&backend) as Arc<dyn SandboxBackend>,
        false,
        &BTreeMap::new(),
    )
    .await
    .unwrap();
    let op_addr = daemon.operator_http_addr().unwrap();
    let sock_str = daemon.sock_path().to_str().unwrap().to_owned();
    let http_client = reqwest::Client::new();

    // 1. RBAC: read_only cannot POST /api/v1/triggers/{name}/events -> 403 Forbidden
    let ro_resp = http_client
        .post(format!(
            "http://{op_addr}/api/v1/triggers/http-events/events"
        ))
        .bearer_auth("tok-readonly")
        .json(
            &json!({"type": "deploy.requested", "idempotency_key": "ro-1", "data": {"env": "dev"}}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(ro_resp.status(), StatusCode::FORBIDDEN);

    // 2. RBAC: ingest role CAN POST /api/v1/triggers/{name}/events -> 202 Accepted
    let started_wait = backend.started.notified();
    let ing_resp = http_client
        .post(format!(
            "http://{op_addr}/api/v1/triggers/http-events/events"
        ))
        .bearer_auth("tok-ingest")
        .json(&json!({
            "type": "deploy.requested",
            "idempotency_key": "ing-1",
            "concurrency_key": "env:staging",
            "data": {"env": "staging"}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ing_resp.status(), StatusCode::ACCEPTED);
    let ing_json: Value = ing_resp.json().await.unwrap();
    let run_id = ing_json["flow_run_ids"][0].as_str().unwrap().to_owned();

    tokio::time::timeout(Duration::from_secs(3), started_wait)
        .await
        .expect("sandbox should reach Exec");

    // 3. Cancel active Flow Run via `micro-agents cancel <flow-run-id>`
    let cancel_out = run_cli([
        "micro-agents",
        "--json",
        "--socket",
        &sock_str,
        "cancel",
        &run_id,
    ])
    .await
    .unwrap();
    let cancel_json: Value = serde_json::from_str(&cancel_out).unwrap();
    assert_eq!(cancel_json["status"], "cancelled");
    assert_eq!(cancel_json["failure_code"], "user_cancelled");

    // Wait briefly for cancel signal propagation to active Sandbox.
    for _ in 0..30 {
        if backend.cancel_received.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        backend.cancel_received.load(Ordering::SeqCst),
        "micro-agents cancel must cascade cancellation to active Sandbox"
    );

    // 4. Local CLI `micro-agents trigger <name> --event @file`
    let event_file = tmp.path().join("local-event.json");
    fs::write(
        &event_file,
        r#"{"type":"deploy.requested","idempotency_key":"cli-ev-1","data":{"env":"local"}}"#,
    )
    .unwrap();
    let event_arg = format!("@{}", event_file.display());
    let trig_out = run_cli_with_exit([
        "micro-agents",
        "--json",
        "--socket",
        &sock_str,
        "trigger",
        "http-events",
        "--event",
        &event_arg,
    ])
    .await
    .unwrap();
    let trig_json: Value = serde_json::from_str(&trig_out).unwrap();
    assert_eq!(trig_json["status"], "accepted");
    let run_id_2 = trig_json["flow_run_ids"][0].as_str().unwrap().to_owned();

    // Cleanly cancel the second paused sandbox before shutdown.
    let _ = run_cli(["micro-agents", "--socket", &sock_str, "cancel", &run_id_2]).await;

    daemon.shutdown().await.unwrap();
}
