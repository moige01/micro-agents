use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use ma_core::config::{SchedulerConfig, VmmConfig};
use ma_core::domain::{FailureClass, FailureCode, FlowRunRecord, FlowRunStatus, InvocationStatus};
use ma_core::ids::{BundleDigest, FlowRunId, InvocationId};
use ma_core::manifest::{ConcurrencyConflict, OutputMode};
use ma_core::traits::{ResourceProbe, SandboxBackend, StateStore};
use ma_proto::WorkspaceMode;
use ma_scheduler::breaker::BreakerState;
use ma_scheduler::budget::{PriorityTier, ResourceRequest};
use ma_scheduler::lifecycle::ExecutionRequest;
use ma_scheduler::prep::{
    NoopPreparer, PreReservationPreparer, PrepFailure, PrepInput, PreparedSandbox,
};
use ma_scheduler::scheduler::{SandboxScheduler, ScheduledInvocationRequest, SchedulerDeps};
use ma_store::{LocalFsObjectStore, SqliteStateStore};
use ma_vmm::{FakeGuestScenario, FakeResourceProbe, FakeSandboxBackend};
use serde_json::json;
use tokio::sync::Notify;

async fn insert_run(
    state: &SqliteStateStore,
    flow_name: &str,
    concurrency_key: Option<&str>,
) -> FlowRunId {
    let run_id = FlowRunId::new();
    let now = Utc::now();
    state
        .insert_flow_run(FlowRunRecord {
            id: run_id.clone(),
            flow_name: flow_name.to_owned(),
            bundle_digest: BundleDigest::from_hex("b".repeat(64)).unwrap(),
            trigger_event_id: None,
            status: FlowRunStatus::Queued,
            concurrency_key: concurrency_key.map(str::to_owned),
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

fn make_work(
    flow_run_id: FlowRunId,
    flow_name: &str,
    agent_name: &str,
    priority: PriorityTier,
    resources: ResourceRequest,
    concurrency_key: Option<&str>,
    on_conflict: ConcurrencyConflict,
) -> ScheduledInvocationRequest {
    ScheduledInvocationRequest {
        execution: ExecutionRequest {
            invocation_id: InvocationId::new(),
            flow_run_id,
            parent_invocation_id: None,
            step_id: "step-1".to_owned(),
            agent_name: agent_name.to_owned(),
            agent_version: "1.0.0".to_owned(),
            image: "ghcr.io/acme/agent@sha256:1111".to_owned(),
            resources,
            output_mode: OutputMode::File,
            output_schema: json!({"type": "object"}),
            input_json: json!({"ok": true}),
            rendered_prompt: "run".to_owned(),
            command: "claude".to_owned(),
            args: Vec::new(),
            env: Vec::new(),
            workdir: "/workspace".to_owned(),
            execution_timeout: Duration::from_secs(5),
            workspace_mode: WorkspaceMode::None,
            workspace_block_path: None,
            egress_enabled: false,
            attempt: 1,
            queue_wait_ms: 0,
            image_prep_ms: 0,
            workspace_prep_ms: 0,
        },
        flow_name: flow_name.to_owned(),
        priority,
        concurrency_key: concurrency_key.map(str::to_owned),
        on_conflict,
        workspace_spec: None,
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end saturation and consultation headroom zero-deadlock test"
)]
async fn consultation_admitted_under_full_normal_saturation_without_deadlock() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("state/runtime.db");
    let state = Arc::new(SqliteStateStore::open(&db_path).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());

    // Host: 2048 MiB RAM, 2 cores (= 4 vCPUs at 2.0x), 8192 MiB disk.
    // Consult floor: max(20% of 2048 = 410, 512) = 512 MiB RAM, 1 vCPU.
    // Normal ceiling: 1536 MiB RAM, 3 vCPUs.
    let probe = Arc::new(FakeResourceProbe::with_capacity(2048, 2, 8192));
    let parent_gate = Arc::new(Notify::new());
    let parent_started = Arc::new(Notify::new());

    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(br#"{"status":"ok"}"#.to_vec()),
        ..FakeGuestScenario::default()
    }));
    backend.set_agent_scenario(
        "code-reviewer",
        FakeGuestScenario {
            output_json: Some(br#"{"status":"reviewed"}"#.to_vec()),
            hold_gate: Some(Arc::clone(&parent_gate)),
            on_exec_started: Some(Arc::clone(&parent_started)),
            heartbeat_interval: Some(Duration::from_millis(30)),
            ..FakeGuestScenario::default()
        },
    );
    backend.set_agent_scenario(
        "sheriff",
        FakeGuestScenario {
            output_json: Some(br#"{"status":"approved"}"#.to_vec()),
            ..FakeGuestScenario::default()
        },
    );

    let scheduler = SandboxScheduler::start(SchedulerDeps {
        runtime_dir: tmp.path().to_path_buf(),
        state_db_path: db_path,
        scheduler_config: SchedulerConfig {
            vcpu_oversubscription: 2.0,
            reserved_consult_ratio: 0.20,
            reserved_consult_min_memory_mib: 512,
            reserved_consult_min_vcpus: 1,
            max_sandboxes: 4,
            ..SchedulerConfig::default()
        },
        vmm_config: VmmConfig::default(),
        backend,
        probe,
        state: Arc::clone(&state) as Arc<dyn StateStore>,
        objects,
        preparer: Arc::new(NoopPreparer),
        breaker_cooldown: Duration::from_millis(100),
        dispatch_poll_interval: Duration::from_millis(15),
        max_sandboxes_per_flow: None,
    })
    .unwrap();

    // Saturate 100% of normal RAM (1536 MiB) with one large parent invocation.
    let run_parent = insert_run(&state, "pr-review", None).await;
    let started_wait = parent_started.notified();
    let parent_handle = scheduler
        .submit(make_work(
            run_parent.clone(),
            "pr-review",
            "code-reviewer",
            PriorityTier::Normal,
            ResourceRequest {
                vcpus: 2,
                memory_mib: 1536,
                scratch_disk_mib: 512,
            },
            None,
            ConcurrencyConflict::Allow,
        ))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), started_wait)
        .await
        .unwrap();

    // Another normal invocation cannot fit while parent holds 1536 MiB.
    let run_blocked = insert_run(&state, "pr-review", None).await;
    let blocked_normal = scheduler
        .submit(make_work(
            run_blocked,
            "pr-review",
            "sheriff",
            PriorityTier::Normal,
            ResourceRequest {
                vcpus: 1,
                memory_mib: 512,
                scratch_disk_mib: 256,
            },
            None,
            ConcurrencyConflict::Allow,
        ))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(scheduler.snapshot().queued_count, 1);
    assert_eq!(scheduler.snapshot().active_sandboxes, 1);

    // Consultation invocation MUST bypass saturation using the 512 MiB reserved headroom floor!
    let consult_handle = scheduler
        .submit(make_work(
            run_parent,
            "pr-review",
            "sheriff",
            PriorityTier::Consult,
            ResourceRequest {
                vcpus: 1,
                memory_mib: 512,
                scratch_disk_mib: 256,
            },
            None,
            ConcurrencyConflict::Allow,
        ))
        .await
        .unwrap();
    let consult_res = tokio::time::timeout(Duration::from_secs(2), consult_handle.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(consult_res.invocation.status, InvocationStatus::Succeeded);

    // Release parent -> parent and previously queued normal invocation both complete cleanly.
    parent_gate.notify_waiters();
    let parent_res = tokio::time::timeout(Duration::from_secs(2), parent_handle.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(parent_res.invocation.status, InvocationStatus::Succeeded);

    let normal_res = tokio::time::timeout(Duration::from_secs(2), blocked_normal.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(normal_res.invocation.status, InvocationStatus::Succeeded);

    // Lease released only after teardown + sandbox_dir unlinked.
    assert_eq!(scheduler.snapshot().active_sandboxes, 0);
    assert_eq!(scheduler.snapshot().used_memory_mib, 0);
    assert!(
        !tmp.path()
            .join("sandboxes")
            .join(parent_res.sandbox_id.as_str())
            .exists()
    );

    scheduler.shutdown_handle().drain().await.unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end concurrency.group supersede-before-capacity and pressure brake test"
)]
async fn concurrency_cancel_in_progress_runs_before_max_queue_depth_and_excess_emits_alert() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("state/runtime.db");
    let state = Arc::new(SqliteStateStore::open(&db_path).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let probe = Arc::new(FakeResourceProbe::with_capacity(4096, 4, 8192));
    // Hold admissions via pressure brake so we can inspect queue depth deterministically.
    probe.set_pressure_brake(true);

    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(br#"{"ok":true}"#.to_vec()),
        ..FakeGuestScenario::default()
    }));

    let scheduler = SandboxScheduler::start(SchedulerDeps {
        runtime_dir: tmp.path().to_path_buf(),
        state_db_path: db_path,
        scheduler_config: SchedulerConfig {
            max_queue_depth: 2,
            ..SchedulerConfig::default()
        },
        vmm_config: VmmConfig::default(),
        backend,
        probe: Arc::clone(&probe) as Arc<dyn ResourceProbe>,
        state: Arc::clone(&state) as Arc<dyn StateStore>,
        objects,
        preparer: Arc::new(NoopPreparer),
        breaker_cooldown: Duration::from_millis(100),
        dispatch_poll_interval: Duration::from_millis(15),
        max_sandboxes_per_flow: None,
    })
    .unwrap();

    let small = ResourceRequest {
        vcpus: 1,
        memory_mib: 256,
        scratch_disk_mib: 256,
    };

    // Fill queue to max_queue_depth = 2 (pr-1 and pr-2).
    let r1 = insert_run(&state, "pr-review", Some("pr-1")).await;
    let h1 = scheduler
        .submit(make_work(
            r1.clone(),
            "pr-review",
            "agent",
            PriorityTier::Normal,
            small,
            Some("pr-1"),
            ConcurrencyConflict::CancelInProgress,
        ))
        .await
        .unwrap();

    let r2 = insert_run(&state, "pr-review", Some("pr-2")).await;
    let _h2 = scheduler
        .submit(make_work(
            r2,
            "pr-review",
            "agent",
            PriorityTier::Normal,
            small,
            Some("pr-2"),
            ConcurrencyConflict::CancelInProgress,
        ))
        .await
        .unwrap();

    assert_eq!(scheduler.snapshot().queued_count, 2);

    // Superseding push for pr-1 MUST cancel queued r1 BEFORE max_queue_depth check and replace in-place!
    let r1_new = insert_run(&state, "pr-review", Some("pr-1")).await;
    let h1_new = scheduler
        .submit(make_work(
            r1_new,
            "pr-review",
            "agent",
            PriorityTier::Normal,
            small,
            Some("pr-1"),
            ConcurrencyConflict::CancelInProgress,
        ))
        .await
        .unwrap();
    let r1_res = h1.wait().await.unwrap();
    assert_eq!(r1_res.invocation.status, InvocationStatus::Cancelled);
    assert_eq!(
        r1_res.invocation.failure_code,
        Some(FailureCode::Superseded)
    );
    assert_eq!(
        state.get_flow_run(&r1).await.unwrap().unwrap().status,
        FlowRunStatus::Cancelled
    );
    assert_eq!(scheduler.snapshot().queued_count, 2);

    // Now an unrelated pr-3 exceeds max_queue_depth -> rejected_capacity + capacity_rejected_burst alert!
    let r3 = insert_run(&state, "pr-review", Some("pr-3")).await;
    let err = scheduler
        .submit(make_work(
            r3.clone(),
            "pr-review",
            "agent",
            PriorityTier::Normal,
            small,
            Some("pr-3"),
            ConcurrencyConflict::CancelInProgress,
        ))
        .await
        .unwrap_err();
    assert!(err.is_capacity_rejected());
    assert_eq!(
        state.get_flow_run(&r3).await.unwrap().unwrap().status,
        FlowRunStatus::RejectedCapacity
    );

    let alerts = state.list_alerts(None, 50).await.unwrap().items;
    assert!(alerts.iter().any(|a| a.code == "capacity_rejected_burst"));
    assert!(
        alerts
            .iter()
            .any(|a| a.code == "host_pressure_brake_active")
    );

    // Release pressure brake -> superseding pr-1 finishes cleanly!
    probe.set_pressure_brake(false);
    let r1_new_res = tokio::time::timeout(Duration::from_secs(2), h1_new.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r1_new_res.invocation.status, InvocationStatus::Succeeded);

    scheduler.shutdown_handle().drain().await.unwrap();
}

#[tokio::test]
async fn oom_never_consumes_infra_retries_or_trips_spawn_breaker() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("state/runtime.db");
    let state = Arc::new(SqliteStateStore::open(&db_path).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let probe = Arc::new(FakeResourceProbe::with_capacity(4096, 4, 8192));

    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        oom_during_exec: true,
        ..FakeGuestScenario::default()
    }));

    let scheduler = SandboxScheduler::start(SchedulerDeps {
        runtime_dir: tmp.path().to_path_buf(),
        state_db_path: db_path,
        scheduler_config: SchedulerConfig {
            max_infra_retries: 3,
            spawn_breaker_threshold: 1,
            ..SchedulerConfig::default()
        },
        vmm_config: VmmConfig::default(),
        backend: Arc::clone(&backend) as Arc<dyn SandboxBackend>,
        probe,
        state: Arc::clone(&state) as Arc<dyn StateStore>,
        objects,
        preparer: Arc::new(NoopPreparer),
        breaker_cooldown: Duration::from_secs(5),
        dispatch_poll_interval: Duration::from_millis(15),
        max_sandboxes_per_flow: None,
    })
    .unwrap();

    let run_id = insert_run(&state, "oom-flow", None).await;
    let handle = scheduler
        .submit(make_work(
            run_id,
            "oom-flow",
            "leaky-agent",
            PriorityTier::Normal,
            ResourceRequest {
                vcpus: 1,
                memory_mib: 512,
                scratch_disk_mib: 256,
            },
            None,
            ConcurrencyConflict::Allow,
        ))
        .await
        .unwrap();

    let res = tokio::time::timeout(Duration::from_secs(2), handle.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(res.invocation.failure_class, Some(FailureClass::Resource));
    assert_eq!(res.invocation.failure_code, Some(FailureCode::OomKilled));
    // Must execute strictly ONCE (zero infra retries!) and never trip spawn_breaker.
    assert_eq!(backend.spawn_count(), 1);
    assert_eq!(
        scheduler.snapshot().spawn_breaker_state,
        BreakerState::Closed
    );

    let alerts = state.list_alerts(None, 50).await.unwrap().items;
    assert!(!alerts.iter().any(|a| a.code == "spawn_breaker_open"));

    scheduler.shutdown_handle().drain().await.unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end spawn_breaker trip, queue preservation, and cooldown recovery test"
)]
async fn consecutive_vmm_boot_faults_trip_spawn_breaker_without_shredding_queue() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("state/runtime.db");
    let state = Arc::new(SqliteStateStore::open(&db_path).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let probe = Arc::new(FakeResourceProbe::with_capacity(4096, 4, 8192));

    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        spawn_error: Some("kvm ioctl failed".to_owned()),
        ..FakeGuestScenario::default()
    }));

    let scheduler = SandboxScheduler::start(SchedulerDeps {
        runtime_dir: tmp.path().to_path_buf(),
        state_db_path: db_path,
        scheduler_config: SchedulerConfig {
            max_infra_retries: 0,
            spawn_breaker_threshold: 2,
            max_sandboxes: 2,
            ..SchedulerConfig::default()
        },
        vmm_config: VmmConfig::default(),
        backend: Arc::clone(&backend) as Arc<dyn SandboxBackend>,
        probe,
        state: Arc::clone(&state) as Arc<dyn StateStore>,
        objects,
        preparer: Arc::new(NoopPreparer),
        // Long enough that the open-breaker assertions below finish well before the half-open
        // probe, even on a loaded CI host.
        breaker_cooldown: Duration::from_millis(750),
        dispatch_poll_interval: Duration::from_millis(15),
        max_sandboxes_per_flow: None,
    })
    .unwrap();

    let small = ResourceRequest {
        vcpus: 1,
        memory_mib: 512,
        scratch_disk_mib: 256,
    };

    // 2 consecutive VMM spawn failures trip spawn_breaker!
    let r1 = insert_run(&state, "f", None).await;
    let h1 = scheduler
        .submit(make_work(
            r1,
            "f",
            "a",
            PriorityTier::Normal,
            small,
            None,
            ConcurrencyConflict::Allow,
        ))
        .await
        .unwrap();
    let res1 = tokio::time::timeout(Duration::from_secs(2), h1.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(res1.invocation.failure_code, Some(FailureCode::VmmCrashed));

    let r2 = insert_run(&state, "f", None).await;
    let h2 = scheduler
        .submit(make_work(
            r2,
            "f",
            "a",
            PriorityTier::Normal,
            small,
            None,
            ConcurrencyConflict::Allow,
        ))
        .await
        .unwrap();
    let res2 = tokio::time::timeout(Duration::from_secs(2), h2.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(res2.invocation.failure_code, Some(FailureCode::VmmCrashed));

    assert_eq!(scheduler.snapshot().spawn_breaker_state, BreakerState::Open);
    let alerts = state.list_alerts(None, 50).await.unwrap().items;
    assert!(alerts.iter().any(|a| a.code == "spawn_breaker_open"));

    // Enqueue r3 while breaker is OPEN: must NOT be shredded!
    let r3 = insert_run(&state, "f", None).await;
    let h3 = scheduler
        .submit(make_work(
            r3,
            "f",
            "a",
            PriorityTier::Normal,
            small,
            None,
            ConcurrencyConflict::Allow,
        ))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(backend.spawn_count(), 2);
    assert_eq!(scheduler.snapshot().queued_count, 1);

    // Fix backend -> once cooldown elapses, half-open probe admits r3 and closes breaker!
    backend.set_default_scenario(FakeGuestScenario {
        output_json: Some(br#"{"recovered":true}"#.to_vec()),
        ..FakeGuestScenario::default()
    });
    let res3 = tokio::time::timeout(Duration::from_secs(5), h3.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(res3.invocation.status, InvocationStatus::Succeeded);
    assert_eq!(
        scheduler.snapshot().spawn_breaker_state,
        BreakerState::Closed
    );

    scheduler.shutdown_handle().drain().await.unwrap();
}

struct FlakyPreparer {
    failures_remaining: AtomicU32,
}

#[async_trait]
impl PreReservationPreparer for FlakyPreparer {
    async fn prepare(&self, _input: &PrepInput) -> Result<PreparedSandbox, PrepFailure> {
        let prev = self.failures_remaining.load(Ordering::SeqCst);
        if prev > 0 {
            self.failures_remaining.fetch_sub(1, Ordering::SeqCst);
            return Err(PrepFailure::image_prep("transient OCI registry 503", 11));
        }
        Ok(PreparedSandbox {
            workspace_block_path: None,
            image_prep_ms: 9,
            workspace_prep_ms: 4,
        })
    }
}

#[tokio::test]
async fn pre_reservation_prep_faults_consume_infra_retries_without_tripping_spawn_breaker() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("state/runtime.db");
    let state = Arc::new(SqliteStateStore::open(&db_path).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let probe = Arc::new(FakeResourceProbe::with_capacity(4096, 4, 8192));
    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(br#"{"ok":true}"#.to_vec()),
        ..FakeGuestScenario::default()
    }));
    let preparer = Arc::new(FlakyPreparer {
        failures_remaining: AtomicU32::new(2),
    });

    let scheduler = SandboxScheduler::start(SchedulerDeps {
        runtime_dir: tmp.path().to_path_buf(),
        state_db_path: db_path,
        scheduler_config: SchedulerConfig {
            max_infra_retries: 2,
            spawn_breaker_threshold: 1,
            ..SchedulerConfig::default()
        },
        vmm_config: VmmConfig::default(),
        backend: Arc::clone(&backend) as Arc<dyn SandboxBackend>,
        probe,
        state: Arc::clone(&state) as Arc<dyn StateStore>,
        objects,
        preparer,
        breaker_cooldown: Duration::from_secs(5),
        dispatch_poll_interval: Duration::from_millis(15),
        max_sandboxes_per_flow: None,
    })
    .unwrap();

    let run_id = insert_run(&state, "prep-flow", None).await;
    let handle = scheduler
        .submit(make_work(
            run_id,
            "prep-flow",
            "agent",
            PriorityTier::Normal,
            ResourceRequest {
                vcpus: 1,
                memory_mib: 512,
                scratch_disk_mib: 256,
            },
            None,
            ConcurrencyConflict::Allow,
        ))
        .await
        .unwrap();

    let res = tokio::time::timeout(Duration::from_secs(2), handle.wait())
        .await
        .unwrap()
        .unwrap();
    // 2 prep failures consumed max_infra_retries=2, 3rd attempt succeeded with zero VMM breaker trips!
    assert_eq!(res.invocation.status, InvocationStatus::Succeeded);
    assert_eq!(res.invocation.attempt, 3);
    assert_eq!(res.invocation.phase_timings.image_prep_ms, Some(9));
    assert_eq!(res.invocation.phase_timings.workspace_prep_ms, Some(4));
    assert_eq!(backend.spawn_count(), 1);
    assert_eq!(
        scheduler.snapshot().spawn_breaker_state,
        BreakerState::Closed
    );

    let alerts = state.list_alerts(None, 50).await.unwrap().items;
    assert!(!alerts.iter().any(|a| a.code == "spawn_breaker_open"));

    scheduler.shutdown_handle().drain().await.unwrap();
}
