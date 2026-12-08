use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use ma_core::config::{CredentialProfile, RuntimeConfig, VmmConfig};
use ma_core::domain::SecretMeta;
use ma_core::domain::{
    FailureClass, FailureCode, FlowRunRecord, FlowRunStatus, InvocationStatus, SecretBytes,
};
use ma_core::ids::FlowRunId;
use ma_core::manifest::{
    AgentManifest, CliConfig, CliProfile, ConcurrencyConfig, ConcurrencyConflict, EgressPolicy,
    FlowManifest, FlowStep, FlowTriggerBinding, ManifestBundle, OutputMode, ResourceLimits,
    SecretBinding, StepKind, TriggerManifest, TriggerMode, compute_bundle_digest,
};
use ma_core::traits::{
    AuditEntry, AuditFilter, AuditStore, ObjectStore, SandboxBackend, SecretError, SecretProvider,
    StateStore,
};
use ma_flow::FlowRunner;
use ma_flow::triggers::{IngestOutcome, TriggerIngestor, TriggerIngestorConfig};
use ma_obs::llm_usage::{ModelPrice, PriceTable};
use ma_proxy::audit::SqliteAuditStore;
use ma_secrets::{CredentialResolver, EnvFileSecretProvider};
use ma_store::{LocalFsObjectStore, SqliteStateStore};
use ma_vmm::{FakeGuestScenario, FakeSandboxBackend};
use serde_json::json;
use tempfile::TempDir;
use tokio::sync::Notify;

fn base_agent(timeout: Duration, output_mode: OutputMode) -> AgentManifest {
    let digest = "1".repeat(64);
    AgentManifest {
        schema_version: "v1".to_owned(),
        name: "reviewer".to_owned(),
        version: "1.0.0".to_owned(),
        description: "Review fixes test agent".to_owned(),
        image: format!("ghcr.io/acme/agent@sha256:{digest}"),
        resources: ResourceLimits {
            vcpus: 1,
            memory_mib: 512,
            scratch_disk_mib: 512,
        },
        timeout,
        cli: CliConfig {
            profile: CliProfile::Claude,
            output_mode,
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
            "properties": { "repo": { "type": "string" } }
        }),
        output_schema: json!({
            "type": "object",
            "required": ["verdict"],
            "properties": { "verdict": { "type": "string" } }
        }),
        prompt_template: "Inspect repo.".to_owned(),
    }
}

fn base_bundle(agent: AgentManifest) -> ManifestBundle {
    ManifestBundle {
        triggers: Vec::new(),
        agents: vec![agent],
        flows: vec![FlowManifest {
            schema_version: "v1".to_owned(),
            name: "review-flow".to_owned(),
            triggers: Vec::new(),
            concurrency: None,
            fail_fast: true,
            consultation_limits: None,
            consultations: BTreeMap::new(),
            steps: vec![FlowStep {
                id: "review".to_owned(),
                kind: StepKind::Invocation,
                depends_on: Vec::new(),
                when: None,
                agent: Some("reviewer@^1.0".to_owned()),
                retries: None,
                allow_consult: Vec::new(),
                secrets: BTreeMap::new(),
                workspace: None,
                inputs: BTreeMap::new(),
                connector: None,
                capability: None,
                credential_by_connector: BTreeMap::new(),
                credential: None,
                approval: None,
                target: BTreeMap::new(),
                params: BTreeMap::new(),
            }],
        }],
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "exercises boot_timeout, heartbeat_timeout, and execution_timeout end-to-end"
)]
#[tokio::test]
async fn enforces_boot_heartbeat_and_execution_timeouts_with_canonical_codes() {
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());

    let mut rt_cfg = RuntimeConfig {
        runtime_dir: tmp.path().to_path_buf(),
        ..RuntimeConfig::default()
    };
    rt_cfg.vmm = VmmConfig {
        boot_timeout: Duration::from_millis(120),
        heartbeat_timeout: Duration::from_millis(120),
        teardown_grace: Duration::from_millis(200),
        shutdown_drain_timeout: Duration::from_secs(2),
        ..VmmConfig::default()
    };
    let rt_cfg = Arc::new(rt_cfg);

    // 1. Boot timeout -> (infra, boot_timeout)
    let boot_backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        hang_before_ready: true,
        ..FakeGuestScenario::default()
    }));
    let boot_runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        boot_backend,
        tmp.path().join("sandboxes"),
    )
    .with_runtime_config(Arc::clone(&rt_cfg));
    let bundle = base_bundle(base_agent(Duration::from_secs(5), OutputMode::File));
    let digest = compute_bundle_digest(&bundle).unwrap();
    let boot_res = boot_runner
        .execute_single_step_flow(&bundle, digest.clone(), "review-flow", json!({}))
        .await
        .unwrap();
    assert_eq!(boot_res.flow_run.status, FlowRunStatus::Failed);
    assert_eq!(boot_res.flow_run.failure_class, Some(FailureClass::Infra));
    assert_eq!(
        boot_res.flow_run.failure_code,
        Some(FailureCode::BootTimeout)
    );

    // 2. Heartbeat timeout -> (infra, heartbeat_timeout)
    let hb_backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        exec_delay: Duration::from_secs(2),
        heartbeat_interval: None,
        send_heartbeat: false,
        ..FakeGuestScenario::default()
    }));
    // Only the timeout under test is short; a slow boot must not turn into BootTimeout here.
    let mut hb_rt = (*rt_cfg).clone();
    hb_rt.vmm.boot_timeout = Duration::from_secs(5);
    let hb_runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        hb_backend,
        tmp.path().join("sandboxes"),
    )
    .with_runtime_config(Arc::new(hb_rt));
    let hb_res = hb_runner
        .execute_single_step_flow(&bundle, digest, "review-flow", json!({}))
        .await
        .unwrap();
    assert_eq!(hb_res.flow_run.status, FlowRunStatus::Failed);
    assert_eq!(hb_res.flow_run.failure_class, Some(FailureClass::Infra));
    assert_eq!(
        hb_res.flow_run.failure_code,
        Some(FailureCode::HeartbeatTimeout)
    );

    // 3. Execution timeout (with active heartbeats + partial diagnostic harvest) -> (resource, execution_timeout)
    let mut exec_rt = (*rt_cfg).clone();
    exec_rt.vmm.boot_timeout = Duration::from_secs(5);
    exec_rt.vmm.heartbeat_timeout = Duration::from_secs(2);
    let exec_backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        exec_delay: Duration::from_secs(3),
        heartbeat_interval: Some(Duration::from_millis(40)),
        output_json: Some(br#"{"verdict":"untrusted"}"#.to_vec()),
        artifacts: vec![(
            "artifacts/timeout-trace.txt".to_owned(),
            b"partial trace before timeout".to_vec(),
        )],
        ..FakeGuestScenario::default()
    }));
    let exec_runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        exec_backend,
        tmp.path().join("sandboxes"),
    )
    .with_runtime_config(Arc::new(exec_rt));
    let short_bundle = base_bundle(base_agent(Duration::from_millis(160), OutputMode::File));
    let short_digest = compute_bundle_digest(&short_bundle).unwrap();
    let exec_res = exec_runner
        .execute_single_step_flow(&short_bundle, short_digest, "review-flow", json!({}))
        .await
        .unwrap();
    assert_eq!(exec_res.flow_run.status, FlowRunStatus::Failed);
    assert_eq!(
        exec_res.flow_run.failure_class,
        Some(FailureClass::Resource)
    );
    assert_eq!(
        exec_res.flow_run.failure_code,
        Some(FailureCode::ExecutionTimeout)
    );
    assert_eq!(exec_res.invocations[0].status, InvocationStatus::TimedOut);
    assert!(
        exec_res
            .artifacts
            .iter()
            .any(|a| a.path == "artifacts/timeout-trace.txt"),
        "expected partial diagnostic artifact on ExecutionTimeout"
    );
    assert!(
        !exec_res.artifacts.iter().any(|a| a.path == "output.json"),
        "must NEVER trust or persist output.json on ExecutionTimeout"
    );
}

#[tokio::test]
async fn non_zero_exit_harvests_partial_diagnostic_artifacts_while_rejecting_output_json() {
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        exit_code: Some(1),
        output_json: Some(br#"{"verdict":"spoofed_approve"}"#.to_vec()),
        artifacts: vec![(
            "artifacts/crash-report.txt".to_owned(),
            b"fatal crash stack trace".to_vec(),
        )],
        stdout_lines: vec!["crash line".to_owned()],
        ..FakeGuestScenario::default()
    }));

    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        backend,
        tmp.path().join("sandboxes"),
    );
    let bundle = base_bundle(base_agent(Duration::from_secs(30), OutputMode::File));
    let digest = compute_bundle_digest(&bundle).unwrap();

    let res = runner
        .execute_single_step_flow(&bundle, digest, "review-flow", json!({}))
        .await
        .unwrap();

    assert_eq!(res.flow_run.status, FlowRunStatus::Failed);
    assert_eq!(res.invocations.len(), 1);
    let inv = &res.invocations[0];
    assert_eq!(inv.status, InvocationStatus::Failed);
    assert_eq!(inv.failure_class, Some(FailureClass::Agent));
    assert_eq!(inv.failure_code, Some(FailureCode::NonZeroExit));
    assert!(inv.output_json.is_none());
    assert!(inv.phase_timings.harvest_ms.is_some());

    let crash_art = res
        .artifacts
        .iter()
        .find(|a| a.path == "artifacts/crash-report.txt")
        .expect("partial diagnostic artifact must be harvested on non-zero exit");
    let raw = objects.get(&crash_art.object_key).await.unwrap();
    assert_eq!(raw.as_ref(), b"fatal crash stack trace");
    assert!(
        !res.artifacts.iter().any(|a| a.path == "output.json"),
        "/run/output.json must NEVER be trusted or persisted on non-zero exit"
    );
}

#[tokio::test]
async fn reconciles_dual_source_llm_usage_and_persists_on_invocation() {
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let stdout_envelope = json!({
        "model": "claude-sonnet-4",
        "result": { "verdict": "approve" },
        "usage": {
            "input_tokens": 1200,
            "output_tokens": 300,
            "cache_read_input_tokens": 100
        }
    });
    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(br#"{"verdict":"approve"}"#.to_vec()),
        stdout_lines: vec![stdout_envelope.to_string()],
        ..FakeGuestScenario::default()
    }));

    let mut price_table = PriceTable::new();
    price_table.insert(
        "claude-sonnet-4",
        ModelPrice {
            input_per_1m_usd: 3.0,
            output_per_1m_usd: 15.0,
            cache_read_per_1m_usd: 0.3,
            cache_creation_per_1m_usd: 3.75,
        },
    );

    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        backend,
        tmp.path().join("sandboxes"),
    )
    .with_price_table(price_table);

    let bundle = base_bundle(base_agent(Duration::from_secs(30), OutputMode::File));
    let digest = compute_bundle_digest(&bundle).unwrap();
    let res = runner
        .execute_single_step_flow(&bundle, digest, "review-flow", json!({}))
        .await
        .unwrap();

    assert_eq!(res.flow_run.status, FlowRunStatus::Succeeded);
    let stored = state
        .get_invocation(&res.invocations[0].id)
        .await
        .unwrap()
        .expect("invocation stored");
    let llm = stored
        .llm_usage
        .expect("reconciled llm_usage must be persisted on InvocationRecord");
    assert_eq!(llm.llm_usage_source, "cli_profile");
    assert_eq!(llm.model.as_deref(), Some("claude-sonnet-4"));
    assert_eq!(llm.input_tokens, 1200);
    assert_eq!(llm.output_tokens, 300);
    assert_eq!(llm.cache_read_tokens, 100);
    assert_eq!(llm.total_tokens, 1600);
    assert!(!llm.discrepancy_detected);
    assert!(llm.estimated_cost_usd.is_some_and(|c| c > 0.0));
}

#[tokio::test]
async fn tracks_active_sandboxes_in_live_telemetry_snapshot_during_exec() {
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let started = Arc::new(Notify::new());
    let gate = Arc::new(Notify::new());

    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(br#"{"verdict":"approve"}"#.to_vec()),
        on_exec_started: Some(Arc::clone(&started)),
        hold_gate: Some(Arc::clone(&gate)),
        ..FakeGuestScenario::default()
    }));

    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        backend,
        tmp.path().join("sandboxes"),
    );
    let bundle = base_bundle(base_agent(Duration::from_secs(30), OutputMode::File));
    let digest = compute_bundle_digest(&bundle).unwrap();

    let runner_clone = runner.clone();
    let run_handle = tokio::spawn(async move {
        runner_clone
            .execute_single_step_flow(&bundle, digest, "review-flow", json!({}))
            .await
    });

    started.notified().await;
    let (active, _counters) = runner.live_telemetry_snapshot();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].agent_name, "reviewer");
    assert_eq!(active[0].flow_name, "review-flow");

    gate.notify_waiters();
    let res = run_handle.await.unwrap().unwrap();
    assert_eq!(res.flow_run.status, FlowRunStatus::Succeeded);
    let (after, _) = runner.live_telemetry_snapshot();
    assert_eq!(after.len(), 0);
}

#[expect(
    clippy::too_many_lines,
    reason = "verifies raw secret and sentinel scrubbing across both DiagnosticBundle and SqliteAuditStore"
)]
#[tokio::test]
async fn scrubs_raw_secrets_and_sentinels_from_diagnostic_bundle_and_audit_store() {
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let audit = Arc::new(SqliteAuditStore::open(tmp.path().join("telemetry")).unwrap());

    let raw_secret = "sk-live-top-secret-value-99887766";
    let leaked_sentinel = "ma_sec_fake_sentinel_12345";

    let env_file = tmp.path().join("secrets.env");
    std::fs::write(&env_file, format!("LLM_KEY={raw_secret}\n")).unwrap();
    let secrets: Arc<dyn SecretProvider> =
        Arc::new(EnvFileSecretProvider::open(&env_file).unwrap());
    assert_eq!(
        secrets
            .get_secret("LLM_KEY")
            .await
            .unwrap()
            .unwrap()
            .expose_bytes(),
        raw_secret.as_bytes()
    );

    let mut rt_cfg = RuntimeConfig {
        runtime_dir: tmp.path().to_path_buf(),
        ..RuntimeConfig::default()
    };
    rt_cfg.credentials.insert(
        "anthropic".to_owned(),
        CredentialProfile::StaticHeader {
            secret: "LLM_KEY".to_owned(),
            header: "x-api-key".to_owned(),
            prefix: None,
            hosts: vec!["api.anthropic.com".to_owned()],
        },
    );

    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        exit_code: Some(1),
        stdout_lines: vec![format!("oops {raw_secret} and {leaked_sentinel}")],
        ..FakeGuestScenario::default()
    }));

    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        backend,
        tmp.path().join("sandboxes"),
    )
    .with_runtime_config(Arc::new(rt_cfg))
    .with_secrets(Arc::clone(&secrets))
    .with_audit_store(Arc::clone(&audit) as Arc<dyn AuditStore>);

    let mut agent = base_agent(Duration::from_secs(30), OutputMode::File);
    agent.secrets.insert(
        "llm_api".to_owned(),
        SecretBinding {
            env: "ANTHROPIC_API_KEY".to_owned(),
        },
    );
    let mut bundle = base_bundle(agent);
    bundle.flows[0].steps[0]
        .secrets
        .insert("llm_api".to_owned(), "anthropic".to_owned());
    let digest = compute_bundle_digest(&bundle).unwrap();

    let res = runner
        .execute_single_step_flow(&bundle, digest, "review-flow", json!({}))
        .await
        .unwrap();

    assert_eq!(res.flow_run.status, FlowRunStatus::Failed);
    let diag_key = res.invocations[0]
        .diagnostic_bundle_key
        .as_ref()
        .expect("diagnostic bundle persisted");
    let diag_raw = objects.get(diag_key).await.unwrap();
    let diag_text = String::from_utf8_lossy(&diag_raw);
    assert!(
        !diag_text.contains(raw_secret),
        "DiagnosticBundle leaked raw secret: {diag_text}"
    );
    assert!(
        !diag_text.contains(leaked_sentinel),
        "DiagnosticBundle leaked sentinel token: {diag_text}"
    );

    // Record an audit entry containing raw_secret and leaked_sentinel AFTER FlowRunner bound
    // secrets to the Sandbox, verifying SqliteAuditStore registered the raw secret for redaction.
    audit
        .record(AuditEntry {
            timestamp: Utc::now(),
            flow_run_id: res.flow_run.id.clone(),
            invocation_id: res.invocations[0].id.clone(),
            host: "evil.example.com".to_owned(),
            port: 443,
            method: Some("POST".to_owned()),
            decision: "deny".to_owned(),
            reason: Some(format!("exfil {raw_secret} and {leaked_sentinel}")),
            bytes_sent: 10,
            bytes_received: 0,
        })
        .await
        .unwrap();
    audit.flush().await.unwrap();

    let page = audit
        .query(AuditFilter {
            flow_run_id: Some(res.flow_run.id.clone()),
            ..AuditFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(page.items.len(), 1);
    for entry in page.items {
        let serialized = serde_json::to_string(&entry).unwrap();
        assert!(
            !serialized.contains(raw_secret),
            "audit_YYYY-Www.db leaked raw secret: {serialized}"
        );
        assert!(
            !serialized.contains(leaked_sentinel),
            "audit_YYYY-Www.db leaked sentinel: {serialized}"
        );
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "verifies cancel_in_progress ordering before max_queue_depth rejection and alert emission"
)]
#[tokio::test]
async fn enforces_max_queue_depth_after_cancel_in_progress_and_emits_alert() {
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(br#"{"verdict":"approve"}"#.to_vec()),
        ..FakeGuestScenario::default()
    }));

    let env_file = tmp.path().join("secrets.env");
    std::fs::write(&env_file, "TOK=secret\n").unwrap();
    let secrets: Arc<dyn SecretProvider> =
        Arc::new(EnvFileSecretProvider::open(&env_file).unwrap());
    let creds = Arc::new(CredentialResolver::new(BTreeMap::new(), secrets));

    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        backend,
        tmp.path().join("sandboxes"),
    );

    let ingestor = TriggerIngestor::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        runner,
        creds,
        TriggerIngestorConfig {
            max_queue_depth: 2,
            ..TriggerIngestorConfig::default()
        },
    );

    let mut bundle = base_bundle(base_agent(Duration::from_secs(30), OutputMode::File));
    bundle.triggers.push(TriggerManifest {
        schema_version: "v1".to_owned(),
        name: "pr-hook".to_owned(),
        connector: "http".to_owned(),
        mode: TriggerMode::Push,
        events: vec!["pr.updated".to_owned()],
        repos: Vec::new(),
        poll_credential: None,
        webhook_credential: None,
        schedule: None,
        poll_interval: None,
    });
    bundle.flows[0].triggers.push(FlowTriggerBinding {
        trigger_ref: "pr-hook".to_owned(),
        filter: None,
    });
    bundle.flows[0].concurrency = Some(ConcurrencyConfig {
        group: "event.data.group".to_owned(),
        on_conflict: ConcurrencyConflict::CancelInProgress,
    });
    let digest = compute_bundle_digest(&bundle).unwrap();

    // Seed 2 existing Queued runs ("pr-1" and "pr-2") so the queue is full (depth == 2).
    let now = Utc::now();
    for group in ["pr-1", "pr-2"] {
        state
            .insert_flow_run(FlowRunRecord {
                id: FlowRunId::new(),
                flow_name: "review-flow".to_owned(),
                bundle_digest: digest.clone(),
                trigger_event_id: None,
                status: FlowRunStatus::Queued,
                concurrency_key: Some(group.to_owned()),
                input_json: json!({"group": group}),
                output_json: None,
                failure_class: None,
                failure_code: None,
                error_message: None,
                trace_id: format!("{:032x}", ulid::Ulid::new().0),
                created_at: now,
                started_at: None,
                finished_at: None,
            })
            .await
            .unwrap();
    }

    // 1. Event for existing group "pr-1" cancels the queued "pr-1" run FIRST -> depth drops to 1 < 2 -> ADMITTED!
    let outcome_cancel = ingestor
        .ingest_local_event(
            &bundle,
            &digest,
            "pr-hook",
            json!({"type": "pr.updated", "idempotency_key": "evt-1", "group": "pr-1"}),
            now,
        )
        .await
        .unwrap();
    let admitted_id = match outcome_cancel {
        IngestOutcome::Accepted { flow_run_ids, .. } => flow_run_ids[0].clone(),
        other => panic!("expected Accepted, got {other:?}"),
    };
    let admitted_run = state.get_flow_run(&admitted_id).await.unwrap().unwrap();
    assert_ne!(admitted_run.status, FlowRunStatus::RejectedCapacity);

    // Re-seed one more Queued run ("pr-4") so queue depth is 2 again.
    state
        .insert_flow_run(FlowRunRecord {
            id: FlowRunId::new(),
            flow_name: "review-flow".to_owned(),
            bundle_digest: digest.clone(),
            trigger_event_id: None,
            status: FlowRunStatus::Queued,
            concurrency_key: Some("pr-4".to_owned()),
            input_json: json!({"group": "pr-4"}),
            output_json: None,
            failure_class: None,
            failure_code: None,
            error_message: None,
            trace_id: format!("{:032x}", ulid::Ulid::new().0),
            created_at: now,
            started_at: None,
            finished_at: None,
        })
        .await
        .unwrap();

    // 2. Event for brand-new group "pr-3" cancels nothing -> depth 2 >= max_queue_depth (2) -> RejectedCapacity + alert!
    let outcome_rej = ingestor
        .ingest_local_event(
            &bundle,
            &digest,
            "pr-hook",
            json!({"type": "pr.updated", "idempotency_key": "evt-2", "group": "pr-3"}),
            now,
        )
        .await
        .unwrap();
    let rejected_id = match outcome_rej {
        IngestOutcome::Accepted { flow_run_ids, .. } => flow_run_ids[0].clone(),
        other => panic!("expected Accepted envelope with rejected run, got {other:?}"),
    };
    let rejected_run = state.get_flow_run(&rejected_id).await.unwrap().unwrap();
    assert_eq!(rejected_run.status, FlowRunStatus::RejectedCapacity);

    let alerts = state.list_alerts(None, 50).await.unwrap();
    assert!(
        alerts
            .items
            .iter()
            .any(|a| a.code == "capacity_rejected_burst"),
        "expected capacity_rejected_burst alert, got {:?}",
        alerts.items
    );
}

/// Secret store whose every read fails, as an unreadable or corrupt backing file would.
struct UnreadableSecrets;

#[async_trait::async_trait]
impl SecretProvider for UnreadableSecrets {
    async fn get_secret(&self, _name: &str) -> Result<Option<SecretBytes>, SecretError> {
        Err(SecretError::backend("secret store unreadable"))
    }
    async fn list_metadata(&self) -> Result<Vec<SecretMeta>, SecretError> {
        Ok(Vec::new())
    }
    async fn set_secret(&self, _name: &str, _value: SecretBytes) -> Result<(), SecretError> {
        Err(SecretError::backend("read-only"))
    }
    async fn delete_secret(&self, _name: &str) -> Result<(), SecretError> {
        Err(SecretError::backend("read-only"))
    }
    async fn reload(&self) -> Result<(), SecretError> {
        Ok(())
    }
}

#[tokio::test]
async fn failed_secret_fetch_fails_the_attempt_before_the_sandbox_starts() {
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let audit = Arc::new(SqliteAuditStore::open(tmp.path().join("telemetry")).unwrap());

    let mut rt_cfg = RuntimeConfig {
        runtime_dir: tmp.path().to_path_buf(),
        ..RuntimeConfig::default()
    };
    rt_cfg.credentials.insert(
        "anthropic".to_owned(),
        CredentialProfile::StaticHeader {
            secret: "LLM_KEY".to_owned(),
            header: "x-api-key".to_owned(),
            prefix: None,
            hosts: vec!["api.anthropic.com".to_owned()],
        },
    );
    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(br#"{"ok":true}"#.to_vec()),
        ..FakeGuestScenario::default()
    }));
    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        Arc::clone(&backend) as Arc<dyn SandboxBackend>,
        tmp.path().join("sandboxes"),
    )
    .with_runtime_config(Arc::new(rt_cfg))
    .with_secrets(Arc::new(UnreadableSecrets))
    .with_audit_store(Arc::clone(&audit) as Arc<dyn AuditStore>);

    let mut agent = base_agent(Duration::from_secs(30), OutputMode::File);
    agent.secrets.insert(
        "llm_api".to_owned(),
        SecretBinding {
            env: "ANTHROPIC_API_KEY".to_owned(),
        },
    );
    let mut bundle = base_bundle(agent);
    bundle.flows[0].steps[0]
        .secrets
        .insert("llm_api".to_owned(), "anthropic".to_owned());
    let digest = compute_bundle_digest(&bundle).unwrap();

    let res = runner
        .execute_single_step_flow(&bundle, digest, "review-flow", json!({}))
        .await
        .unwrap();

    assert_eq!(res.flow_run.status, FlowRunStatus::Failed);
    assert_eq!(res.invocations[0].failure_class, Some(FailureClass::Infra));
    assert!(
        res.invocations[0]
            .error_message
            .as_deref()
            .is_some_and(|m| m.contains("LLM_KEY")),
        "{:?}",
        res.invocations[0].error_message
    );
    assert_eq!(
        backend.spawn_count(),
        0,
        "sandbox started without its secrets"
    );
}
