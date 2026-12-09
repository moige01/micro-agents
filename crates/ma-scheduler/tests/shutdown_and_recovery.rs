use std::fs;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use ma_core::config::{SchedulerConfig, VmmConfig};
use ma_core::domain::{FailureClass, FailureCode, FlowRunRecord, FlowRunStatus, InvocationStatus};
use ma_core::ids::{BundleDigest, FlowRunId, InvocationId, SandboxId};
use ma_core::manifest::{ConcurrencyConflict, OutputMode};
use ma_core::traits::{ObjectStore, ResourceProbe, StateStore};
use ma_proto::WorkspaceMode;
use ma_scheduler::budget::{PriorityTier, ResourceRequest};
use ma_scheduler::lifecycle::ExecutionRequest;
use ma_scheduler::prep::NoopPreparer;
use ma_scheduler::queue_store::{DurableLeaseRow, QueueItemStatus, SchedulerQueueStore};
use ma_scheduler::scheduler::{
    RecoveryPolicy, SandboxScheduler, ScheduledInvocationRequest, SchedulerDeps,
};
use ma_store::{LocalFsObjectStore, SqliteStateStore};
use ma_vmm::{FakeGuestScenario, FakeResourceProbe, FakeSandboxBackend};
use serde_json::json;
use tokio::sync::Notify;

async fn insert_run(state: &SqliteStateStore, flow_name: &str) -> FlowRunId {
    let run_id = FlowRunId::new();
    let now = Utc::now();
    state
        .insert_flow_run(FlowRunRecord {
            id: run_id.clone(),
            flow_name: flow_name.to_owned(),
            bundle_digest: BundleDigest::from_hex("c".repeat(64)).unwrap(),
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
        })
        .await
        .unwrap();
    run_id
}

fn make_work(flow_run_id: FlowRunId, agent_name: &str) -> ScheduledInvocationRequest {
    ScheduledInvocationRequest {
        execution: ExecutionRequest {
            invocation_id: InvocationId::new(),
            flow_run_id,
            parent_invocation_id: None,
            step_id: "step-1".to_owned(),
            agent_name: agent_name.to_owned(),
            agent_version: "1.0.0".to_owned(),
            image: "ghcr.io/acme/agent@sha256:1111".to_owned(),
            resources: ResourceRequest {
                vcpus: 1,
                memory_mib: 512,
                scratch_disk_mib: 256,
            },
            output_mode: OutputMode::File,
            output_schema: json!({"type": "object"}),
            input_json: json!({"ok": true}),
            rendered_prompt: "run".to_owned(),
            command: "claude".to_owned(),
            args: Vec::new(),
            env: Vec::new(),
            workdir: "/workspace".to_owned(),
            execution_timeout: Duration::from_secs(10),
            workspace_mode: WorkspaceMode::None,
            workspace_block_path: None,
            egress_enabled: false,
            attempt: 1,
            queue_wait_ms: 0,
            image_prep_ms: 0,
            workspace_prep_ms: 0,
        },
        flow_name: "shutdown-flow".to_owned(),
        priority: PriorityTier::Normal,
        concurrency_key: None,
        on_conflict: ConcurrencyConflict::Allow,
        workspace_spec: None,
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end graceful SIGTERM drain, survivor interruption, and SQLite restart recovery test"
)]
async fn graceful_sigterm_drain_marks_survivors_interrupted_and_restart_recovers_work() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("state/runtime.db");
    let state = Arc::new(SqliteStateStore::open(&db_path).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let probe = Arc::new(FakeResourceProbe::with_capacity(4096, 4, 8192));

    let fast_started = Arc::new(Notify::new());
    let fast_gate = Arc::new(Notify::new());
    let survivor_started = Arc::new(Notify::new());
    let survivor_gate = Arc::new(Notify::new());

    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(br#"{"ok":true}"#.to_vec()),
        ..FakeGuestScenario::default()
    }));
    backend.set_agent_scenario(
        "fast-agent",
        FakeGuestScenario {
            output_json: Some(br#"{"done":"fast"}"#.to_vec()),
            on_exec_started: Some(Arc::clone(&fast_started)),
            hold_gate: Some(Arc::clone(&fast_gate)),
            heartbeat_interval: Some(Duration::from_millis(25)),
            ..FakeGuestScenario::default()
        },
    );
    backend.set_agent_scenario(
        "long-agent",
        FakeGuestScenario {
            output_json: Some(br#"{"done":"long"}"#.to_vec()),
            on_exec_started: Some(Arc::clone(&survivor_started)),
            hold_gate: Some(Arc::clone(&survivor_gate)),
            heartbeat_interval: Some(Duration::from_millis(25)),
            ..FakeGuestScenario::default()
        },
    );

    // max_sandboxes = 3 with 20% consult reservation -> 2 normal slots active max!
    let scheduler = SandboxScheduler::start(SchedulerDeps {
        runtime_dir: tmp.path().to_path_buf(),
        state_db_path: db_path.clone(),
        scheduler_config: SchedulerConfig {
            max_sandboxes: 3,
            reserved_consult_ratio: 0.20,
            reserved_consult_min_memory_mib: 512,
            reserved_consult_min_vcpus: 1,
            ..SchedulerConfig::default()
        },
        vmm_config: VmmConfig {
            teardown_grace: Duration::from_millis(50),
            // The survivor is held for the whole window; the margin is for fast-agent's teardown.
            shutdown_drain_timeout: Duration::from_secs(3),
            ..VmmConfig::default()
        },
        backend,
        probe: Arc::clone(&probe) as Arc<dyn ResourceProbe>,
        state: Arc::clone(&state) as Arc<dyn StateStore>,
        objects: Arc::clone(&objects) as Arc<dyn ObjectStore>,
        preparer: Arc::new(NoopPreparer),
        breaker_cooldown: Duration::from_secs(5),
        dispatch_poll_interval: Duration::from_millis(15),
        max_sandboxes_per_flow: None,
    })
    .unwrap();

    let run_fast = insert_run(&state, "shutdown-flow").await;
    let run_survivor = insert_run(&state, "shutdown-flow").await;
    let run_queued = insert_run(&state, "shutdown-flow").await;

    let fast_wait = fast_started.notified();
    let fast_handle = scheduler
        .submit(make_work(run_fast.clone(), "fast-agent"))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), fast_wait)
        .await
        .unwrap();

    let surv_wait = survivor_started.notified();
    let surv_req = make_work(run_survivor.clone(), "long-agent");
    let surv_inv_id = surv_req.execution.invocation_id.clone();
    let surv_handle = scheduler.submit(surv_req).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), surv_wait)
        .await
        .unwrap();

    // 3rd normal invocation stays queued because 2 normal slots are occupied.
    let queued_req = make_work(run_queued.clone(), "fast-agent");
    let queued_inv_id = queued_req.execution.invocation_id.clone();
    let _queued_handle = scheduler.submit(queued_req).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(scheduler.snapshot().queued_count, 1);

    // Trigger graceful SIGTERM drain; release fast-agent once the drain has counted it as
    // active, so it is the one Sandbox that drains cleanly.
    let fast_gate_clone = Arc::clone(&fast_gate);
    let drain_probe = scheduler.clone();
    tokio::spawn(async move {
        while !drain_probe.snapshot().draining {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        fast_gate_clone.notify_waiters();
    });

    let report = scheduler.shutdown_handle().drain().await.unwrap();
    assert_eq!(report.drained_cleanly, 1);
    assert_eq!(report.interrupted_survivors, 1);
    assert_eq!(report.remaining_queued, 1);

    // New submissions must be rejected while shutting down.
    let late_run = insert_run(&state, "shutdown-flow").await;
    let late_err = scheduler
        .submit(make_work(late_run, "fast-agent"))
        .await
        .unwrap_err();
    assert!(late_err.is_shutting_down());

    // Fast finished cleanly; survivor was marked Interrupted (infra, daemon_interrupted)!
    let fast_res = fast_handle.wait().await.unwrap();
    assert_eq!(fast_res.invocation.status, InvocationStatus::Succeeded);

    let survivor_outcome = surv_handle.wait().await.unwrap();
    assert_eq!(
        survivor_outcome.invocation.status,
        InvocationStatus::Interrupted
    );
    assert_eq!(
        survivor_outcome.invocation.failure_class,
        Some(FailureClass::Infra)
    );
    assert_eq!(
        survivor_outcome.invocation.failure_code,
        Some(FailureCode::DaemonInterrupted)
    );
    assert!(
        !tmp.path()
            .join("sandboxes")
            .join(survivor_outcome.sandbox_id.as_str())
            .exists()
    );

    let surv_run = state.get_flow_run(&run_survivor).await.unwrap().unwrap();
    assert_eq!(surv_run.status, FlowRunStatus::Interrupted);
    assert_eq!(surv_run.failure_code, Some(FailureCode::DaemonInterrupted));

    // Simulate daemon restart: open a brand new SandboxScheduler over the same SQLite DB!
    let fresh_backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(br#"{"recovered":true}"#.to_vec()),
        ..FakeGuestScenario::default()
    }));
    let restarted = SandboxScheduler::start(SchedulerDeps {
        runtime_dir: tmp.path().to_path_buf(),
        state_db_path: db_path,
        scheduler_config: SchedulerConfig::default(),
        vmm_config: VmmConfig::default(),
        backend: fresh_backend,
        probe,
        state: Arc::clone(&state) as Arc<dyn StateStore>,
        objects,
        preparer: Arc::new(NoopPreparer),
        breaker_cooldown: Duration::from_secs(5),
        dispatch_poll_interval: Duration::from_millis(15),
        max_sandboxes_per_flow: None,
    })
    .unwrap();

    let recovery = restarted
        .recover_on_startup(RecoveryPolicy::RequeueQueuedAndInterrupted)
        .await
        .unwrap();
    assert_eq!(recovery.recovered_queued, 1);
    assert_eq!(recovery.recovered_interrupted, 1);

    // Wait for both recovered invocations to execute and succeed in StateStore!
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let s1 = state
            .get_invocation(&surv_inv_id)
            .await
            .unwrap()
            .map(|i| i.status);
        let s2 = state
            .get_invocation(&queued_inv_id)
            .await
            .unwrap()
            .map(|i| i.status);
        if s1 == Some(InvocationStatus::Succeeded) && s2 == Some(InvocationStatus::Succeeded) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "recovered invocations did not finish: surv={s1:?}, queued={s2:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    restarted.shutdown_handle().drain().await.unwrap();
}

#[tokio::test]
async fn startup_orphan_reaper_sweeps_leftover_dirs_and_stale_leases_and_emits_alert() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("state/runtime.db");
    let state = Arc::new(SqliteStateStore::open(&db_path).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let probe = Arc::new(FakeResourceProbe::with_capacity(4096, 4, 8192));

    // Seed leftover sandbox directory + stale SQLite lease + synthetic backend orphan.
    let stale_sbx = SandboxId::new();
    let stale_dir = tmp.path().join("sandboxes").join(stale_sbx.as_str());
    fs::create_dir_all(&stale_dir).unwrap();
    fs::write(stale_dir.join("scratch.ext4"), b"leftover").unwrap();

    let stray_dir = tmp.path().join("sandboxes").join("sbx_stray_leftover");
    fs::create_dir_all(&stray_dir).unwrap();

    let run_id = insert_run(&state, "crashed-flow").await;
    let inv_id = InvocationId::new();
    let queue_store = SchedulerQueueStore::open(&db_path).unwrap();
    queue_store
        .record_lease_acquired(&DurableLeaseRow {
            sandbox_id: stale_sbx.clone(),
            invocation_id: inv_id.clone(),
            flow_run_id: run_id.clone(),
            sandbox_dir: stale_dir.clone(),
            resources: ResourceRequest {
                vcpus: 1,
                memory_mib: 512,
                scratch_disk_mib: 512,
            },
            acquired_at: Utc::now(),
        })
        .unwrap();

    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario::default()));
    backend.set_reap_orphan_count(1);

    let scheduler = SandboxScheduler::start(SchedulerDeps {
        runtime_dir: tmp.path().to_path_buf(),
        state_db_path: db_path,
        scheduler_config: SchedulerConfig::default(),
        vmm_config: VmmConfig::default(),
        backend,
        probe,
        state: Arc::clone(&state) as Arc<dyn StateStore>,
        objects,
        preparer: Arc::new(NoopPreparer),
        breaker_cooldown: Duration::from_secs(5),
        dispatch_poll_interval: Duration::from_millis(20),
        max_sandboxes_per_flow: None,
    })
    .unwrap();

    let recovery = scheduler
        .recover_on_startup(RecoveryPolicy::FailInterrupted)
        .await
        .unwrap();
    assert!(recovery.reaped_orphans >= 3); // 1 backend + 1 stale lease + 1 stray dir
    assert!(!stale_dir.exists());
    assert!(!stray_dir.exists());
    assert!(queue_store.list_leases().unwrap().is_empty());

    let alerts = state.list_alerts(None, 50).await.unwrap().items;
    let orphan_alert = alerts
        .iter()
        .find(|a| a.code == "orphan_reaped")
        .expect("orphan_reaped alert must be emitted");
    assert!(
        orphan_alert.message.contains(stale_sbx.as_str()),
        "alert message '{}' must identify reaped lease sandbox '{}'",
        orphan_alert.message,
        stale_sbx
    );
    assert!(
        orphan_alert.message.contains("sbx_stray_leftover"),
        "alert message '{}' must identify reaped stray dir",
        orphan_alert.message
    );

    // Verify FailInterrupted policy marks interrupted queue rows failed without re-enqueueing.
    let queued_rows = queue_store
        .list_by_statuses(&[QueueItemStatus::Queued])
        .unwrap();
    assert!(queued_rows.is_empty());

    scheduler.shutdown_handle().drain().await.unwrap();
}

#[tokio::test]
async fn orphan_reaper_with_extra_active_spares_live_external_sandboxes() {
    use std::collections::BTreeSet;

    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("state/runtime.db");
    let state = Arc::new(SqliteStateStore::open(&db_path).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let probe = Arc::new(FakeResourceProbe::with_capacity(4096, 4, 8192));
    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario::default()));

    let scheduler = SandboxScheduler::start(SchedulerDeps {
        runtime_dir: tmp.path().to_path_buf(),
        state_db_path: db_path,
        scheduler_config: SchedulerConfig::default(),
        vmm_config: VmmConfig::default(),
        backend,
        probe,
        state: Arc::clone(&state) as Arc<dyn StateStore>,
        objects,
        preparer: Arc::new(NoopPreparer),
        breaker_cooldown: Duration::from_secs(5),
        dispatch_poll_interval: Duration::from_millis(20),
        max_sandboxes_per_flow: None,
    })
    .unwrap();

    let live_flow_sbx = SandboxId::new();
    let stale_sbx = SandboxId::new();
    let live_dir = tmp.path().join("sandboxes").join(live_flow_sbx.as_str());
    let stale_dir = tmp.path().join("sandboxes").join(stale_sbx.as_str());
    std::fs::create_dir_all(&live_dir).unwrap();
    std::fs::create_dir_all(&stale_dir).unwrap();

    let live_for_provider = live_flow_sbx.clone();
    let reaper = scheduler.orphan_reaper_with_active(Arc::new(move || {
        let mut ids = BTreeSet::new();
        ids.insert(live_for_provider.clone());
        ids
    }));

    let report = reaper.reap_once().await.unwrap();
    assert_eq!(report.dirs_removed, 1);
    assert_eq!(
        report.reaped_sandbox_ids,
        vec![stale_sbx.as_str().to_owned()]
    );
    assert!(
        live_dir.exists(),
        "live FlowRunner sandbox directory must be spared by periodic reaper"
    );
    assert!(
        !stale_dir.exists(),
        "stale sandbox directory must be reaped"
    );

    scheduler.shutdown_handle().drain().await.unwrap();
}
