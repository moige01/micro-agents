use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use ma_core::config::VmmConfig;
use ma_core::domain::{
    DiagnosticBundle, FailureClass, FailureCode, FlowRunRecord, FlowRunStatus, InvocationStatus,
};
use ma_core::ids::{BundleDigest, FlowRunId, InvocationId};
use ma_core::manifest::OutputMode;
use ma_core::traits::{ObjectStore, ResourceProbe, SandboxBackend, StateStore};
use ma_proto::WorkspaceMode;
use ma_scheduler::budget::ResourceRequest;
use ma_scheduler::lifecycle::{
    CancelReason, CancelSignal, ExecutionRequest, LifecycleDeps, SandboxLifecycle,
};
use ma_store::{LocalFsObjectStore, SqliteStateStore};
use ma_vmm::{FakeGuestScenario, FakeResourceProbe, FakeSandboxBackend};
use serde_json::json;

async fn setup_flow_run(state: &SqliteStateStore) -> FlowRunId {
    let run_id = FlowRunId::new();
    let now = Utc::now();
    state
        .insert_flow_run(FlowRunRecord {
            id: run_id.clone(),
            flow_name: "pr-review".to_owned(),
            bundle_digest: BundleDigest::from_hex("a".repeat(64)).unwrap(),
            trigger_event_id: None,
            status: FlowRunStatus::Running,
            concurrency_key: None,
            input_json: json!({"pr_number": 1}),
            output_json: None,
            failure_class: None,
            failure_code: None,
            error_message: None,
            trace_id: "0123456789abcdef0123456789abcdef".to_owned(),
            created_at: now,
            started_at: Some(now),
            finished_at: None,
        })
        .await
        .unwrap();
    run_id
}

fn sample_request(flow_run_id: FlowRunId, execution_timeout: Duration) -> ExecutionRequest {
    ExecutionRequest {
        invocation_id: InvocationId::new(),
        flow_run_id,
        parent_invocation_id: None,
        step_id: "review".to_owned(),
        agent_name: "code-reviewer".to_owned(),
        agent_version: "1.0.0".to_owned(),
        image: "ghcr.io/acme/claude@sha256:1111".to_owned(),
        resources: ResourceRequest {
            vcpus: 1,
            memory_mib: 512,
            scratch_disk_mib: 512,
        },
        output_mode: OutputMode::File,
        output_schema: json!({
            "type": "object",
            "required": ["verdict"],
            "properties": { "verdict": { "type": "string" } }
        }),
        input_json: json!({"pr_number": 42}),
        rendered_prompt: "Review PR 42".to_owned(),
        command: "claude".to_owned(),
        args: vec!["--print".to_owned()],
        env: Vec::new(),
        workdir: "/workspace".to_owned(),
        execution_timeout,
        workspace_mode: WorkspaceMode::None,
        workspace_block_path: None,
        egress_enabled: false,
        attempt: 1,
        queue_wait_ms: 12,
        image_prep_ms: 7,
        workspace_prep_ms: 5,
    }
}

#[tokio::test]
async fn records_all_seven_phase_timings_and_unlinks_sandbox_dir_on_success() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let sandboxes_dir = tmp.path().join("sandboxes");
    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(br#"{"verdict":"approve"}"#.to_vec()),
        artifacts: vec![("artifacts/report.md".to_owned(), b"# Report".to_vec())],
        stdout_lines: vec!["review complete".to_owned()],
        ..FakeGuestScenario::default()
    }));
    let probe = Arc::new(FakeResourceProbe::with_capacity(4096, 4, 8192));

    let lifecycle = SandboxLifecycle::new(LifecycleDeps {
        vmm_config: VmmConfig::default(),
        sandboxes_dir: sandboxes_dir.clone(),
        backend,
        probe,
        state: Arc::clone(&state) as Arc<dyn StateStore>,
        objects,
    });

    let run_id = setup_flow_run(&state).await;
    let req = sample_request(run_id, Duration::from_secs(5));
    let res = lifecycle.execute(&req, CancelSignal::new()).await.unwrap();

    assert_eq!(res.invocation.status, InvocationStatus::Succeeded);
    assert_eq!(
        res.invocation.output_json,
        Some(json!({"verdict": "approve"}))
    );
    assert!(!res.vmm_boot_fault);
    assert!(!res.infra_retryable);
    assert!(res.diagnostic_bundle.is_none());

    // All 7 lifecycle phase timings must be recorded!
    let t = &res.invocation.phase_timings;
    assert_eq!(t.queue_wait_ms, Some(12));
    assert_eq!(t.image_prep_ms, Some(7));
    assert_eq!(t.workspace_prep_ms, Some(5));
    assert!(t.boot_ms.is_some());
    assert!(t.exec_ms.is_some());
    assert!(t.harvest_ms.is_some());
    assert!(t.teardown_ms.is_some());

    // Ephemeral sandbox dir must be unlinked before execute() returns.
    assert!(!sandboxes_dir.join(res.sandbox_id.as_str()).exists());
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies all four VMM/agent timeout classes and persisted Diagnostic Bundles"
)]
async fn enforces_all_four_timeout_classes_and_persists_diagnostic_bundles() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let sandboxes_dir = tmp.path().join("sandboxes");
    let probe = Arc::new(FakeResourceProbe::with_capacity(4096, 4, 8192));
    let run_id = setup_flow_run(&state).await;

    // Each section shrinks only the timeout under test; the others stay generous so a slow
    // boot or one late heartbeat on a loaded host cannot produce the wrong failure class.
    let fast_vmm = VmmConfig {
        boot_timeout: Duration::from_millis(60),
        heartbeat_interval: Duration::from_millis(20),
        heartbeat_timeout: Duration::from_millis(80),
        teardown_grace: Duration::from_millis(60),
        ..VmmConfig::default()
    };
    let relaxed_vmm = VmmConfig {
        boot_timeout: Duration::from_secs(5),
        heartbeat_timeout: Duration::from_secs(2),
        ..fast_vmm.clone()
    };

    // 1. boot_timeout
    let boot_backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        hang_before_ready: true,
        ..FakeGuestScenario::default()
    }));
    let lc_boot = SandboxLifecycle::new(LifecycleDeps {
        vmm_config: fast_vmm.clone(),
        sandboxes_dir: sandboxes_dir.clone(),
        backend: boot_backend,
        probe: Arc::clone(&probe) as Arc<dyn ResourceProbe>,
        state: Arc::clone(&state) as Arc<dyn StateStore>,
        objects: Arc::clone(&objects) as Arc<dyn ObjectStore>,
    });
    let res_boot = lc_boot
        .execute(
            &sample_request(run_id.clone(), Duration::from_secs(2)),
            CancelSignal::new(),
        )
        .await
        .unwrap();
    assert_eq!(res_boot.invocation.failure_class, Some(FailureClass::Infra));
    assert_eq!(
        res_boot.invocation.failure_code,
        Some(FailureCode::BootTimeout)
    );
    assert!(res_boot.vmm_boot_fault);
    assert!(res_boot.infra_retryable);
    assert!(!sandboxes_dir.join(res_boot.sandbox_id.as_str()).exists());
    let diag_key = res_boot.invocation.diagnostic_bundle_key.as_ref().unwrap();
    let diag: DiagnosticBundle =
        serde_json::from_slice(&objects.get(diag_key).await.unwrap()).unwrap();
    assert_eq!(diag.failure_code, FailureCode::BootTimeout);

    // 2. heartbeat_timeout (long exec with NO heartbeats)
    let hb_backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        exec_delay: Duration::from_secs(5),
        send_heartbeat: false,
        heartbeat_interval: None,
        ..FakeGuestScenario::default()
    }));
    let lc_hb = SandboxLifecycle::new(LifecycleDeps {
        vmm_config: VmmConfig {
            boot_timeout: Duration::from_secs(5),
            ..fast_vmm.clone()
        },
        sandboxes_dir: sandboxes_dir.clone(),
        backend: hb_backend,
        probe: Arc::clone(&probe) as Arc<dyn ResourceProbe>,
        state: Arc::clone(&state) as Arc<dyn StateStore>,
        objects: Arc::clone(&objects) as Arc<dyn ObjectStore>,
    });
    let res_hb = lc_hb
        .execute(
            &sample_request(run_id.clone(), Duration::from_secs(5)),
            CancelSignal::new(),
        )
        .await
        .unwrap();
    assert_eq!(res_hb.invocation.failure_class, Some(FailureClass::Infra));
    assert_eq!(
        res_hb.invocation.failure_code,
        Some(FailureCode::HeartbeatTimeout)
    );
    assert!(!res_hb.vmm_boot_fault);
    assert!(res_hb.infra_retryable);
    assert!(res_hb.invocation.diagnostic_bundle_key.is_some());

    // 3. execution_timeout (heartbeats healthy, but exceeds agent execution_timeout)
    let exec_backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        exec_delay: Duration::from_secs(5),
        heartbeat_interval: Some(Duration::from_millis(20)),
        artifacts: vec![("artifacts/partial.log".to_owned(), b"partial data".to_vec())],
        output_json: Some(br#"{"verdict":"should_not_pass_downstream"}"#.to_vec()),
        ..FakeGuestScenario::default()
    }));
    let lc_exec = SandboxLifecycle::new(LifecycleDeps {
        vmm_config: relaxed_vmm.clone(),
        sandboxes_dir: sandboxes_dir.clone(),
        backend: exec_backend,
        probe: Arc::clone(&probe) as Arc<dyn ResourceProbe>,
        state: Arc::clone(&state) as Arc<dyn StateStore>,
        objects: Arc::clone(&objects) as Arc<dyn ObjectStore>,
    });
    let res_exec = lc_exec
        .execute(
            &sample_request(run_id.clone(), Duration::from_millis(120)),
            CancelSignal::new(),
        )
        .await
        .unwrap();
    assert_eq!(res_exec.invocation.status, InvocationStatus::TimedOut);
    assert_eq!(
        res_exec.invocation.failure_class,
        Some(FailureClass::Resource)
    );
    assert_eq!(
        res_exec.invocation.failure_code,
        Some(FailureCode::ExecutionTimeout)
    );
    assert!(res_exec.invocation.output_json.is_none());
    assert!(!res_exec.vmm_boot_fault);
    assert!(!res_exec.infra_retryable);
    assert!(
        res_exec
            .artifacts
            .iter()
            .any(|a| a.path == "artifacts/partial.log")
    );
    assert!(res_exec.invocation.diagnostic_bundle_key.is_some());

    // 4. teardown_grace escalation when guest ignores Cancel
    let exec_started = Arc::new(tokio::sync::Notify::new());
    let hang_cancel_backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        exec_delay: Duration::from_secs(10),
        heartbeat_interval: Some(Duration::from_millis(20)),
        ignore_cancel_until_kill: true,
        on_exec_started: Some(Arc::clone(&exec_started)),
        ..FakeGuestScenario::default()
    }));
    let lc_cancel = SandboxLifecycle::new(LifecycleDeps {
        vmm_config: relaxed_vmm,
        sandboxes_dir: sandboxes_dir.clone(),
        backend: Arc::clone(&hang_cancel_backend) as Arc<dyn SandboxBackend>,
        probe,
        state,
        objects,
    });
    let cancel = CancelSignal::new();
    let cancel_trigger = cancel.clone();
    tokio::spawn(async move {
        exec_started.notified().await;
        cancel_trigger.cancel(CancelReason::UserCancelled);
    });
    let res_cancel = lc_cancel
        .execute(&sample_request(run_id, Duration::from_secs(5)), cancel)
        .await
        .unwrap();
    assert_eq!(res_cancel.invocation.status, InvocationStatus::Cancelled);
    assert_eq!(
        res_cancel.invocation.failure_class,
        Some(FailureClass::Cancelled)
    );
    assert_eq!(
        res_cancel.invocation.failure_code,
        Some(FailureCode::UserCancelled)
    );
    assert!(res_cancel.invocation.phase_timings.teardown_ms.unwrap_or(0) >= 40);
    assert_eq!(hang_cancel_backend.destroy_count(), 1);
    assert!(!sandboxes_dir.join(res_cancel.sandbox_id.as_str()).exists());
}

#[tokio::test]
async fn classifies_cgroup_oom_as_resource_oom_killed_with_peak_memory_and_no_infra_retry() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let sandboxes_dir = tmp.path().join("sandboxes");
    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        oom_during_exec: true,
        artifacts: vec![(
            "artifacts/should-be-skipped.txt".to_owned(),
            b"skip".to_vec(),
        )],
        ..FakeGuestScenario::default()
    }));
    let probe = Arc::new(FakeResourceProbe::with_capacity(4096, 4, 8192));
    probe.set_default_sandbox_snapshot(Some(ma_core::traits::SandboxResourceSnapshot {
        memory_current_bytes: 512 * 1024 * 1024,
        memory_peak_bytes: 512 * 1024 * 1024,
        cpu_time_ms: 100,
        oom_killed: true,
        scratch_bytes: 0,
    }));

    let lifecycle = SandboxLifecycle::new(LifecycleDeps {
        vmm_config: VmmConfig::default(),
        sandboxes_dir: sandboxes_dir.clone(),
        backend,
        probe,
        state: Arc::clone(&state) as Arc<dyn StateStore>,
        objects: Arc::clone(&objects) as Arc<dyn ObjectStore>,
    });

    let run_id = setup_flow_run(&state).await;
    let res = lifecycle
        .execute(
            &sample_request(run_id, Duration::from_secs(5)),
            CancelSignal::new(),
        )
        .await
        .unwrap();

    assert_eq!(res.invocation.status, InvocationStatus::Failed);
    assert_eq!(res.invocation.failure_class, Some(FailureClass::Resource));
    assert_eq!(res.invocation.failure_code, Some(FailureCode::OomKilled));
    assert!(!res.vmm_boot_fault);
    assert!(!res.infra_retryable);
    assert!(res.invocation.phase_timings.harvest_ms.is_none());
    assert!(
        !res.artifacts
            .iter()
            .any(|a| a.path == "artifacts/should-be-skipped.txt")
    );

    let diag_key = res.invocation.diagnostic_bundle_key.as_ref().unwrap();
    let diag: DiagnosticBundle =
        serde_json::from_slice(&objects.get(diag_key).await.unwrap()).unwrap();
    assert!(diag.oom_killed);
    assert_eq!(diag.cgroup_memory_peak_bytes, Some(512 * 1024 * 1024));
    assert!(!sandboxes_dir.join(res.sandbox_id.as_str()).exists());
}
