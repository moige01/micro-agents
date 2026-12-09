use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::Utc;
use ma_core::config::{SchedulerConfig, VmmConfig};
use ma_core::domain::{FlowRunRecord, FlowRunStatus, InvocationStatus};
use ma_core::ids::{BundleDigest, FlowRunId, InvocationId, SandboxId};
use ma_core::manifest::{ConcurrencyConflict, OutputMode};
use ma_core::traits::{
    HostResourceSnapshot, ObjectStore, SandboxBackend, SandboxHandle, SandboxSpec, StateStore,
    VmmError,
};
use ma_proto::WorkspaceMode;
use ma_scheduler::breaker::{BreakerState, SpawnBreaker};
use ma_scheduler::budget::{
    BudgetTracker, PriorityTier, QueuedCandidate, ResourceRequest, select_next_admissible,
};
use ma_scheduler::lifecycle::{CancelReason, ExecutionRequest};
use ma_scheduler::prep::{PreReservationPreparer, PrepFailure, PrepInput, PreparedSandbox};
use ma_scheduler::queue_store::{
    DurableLeaseRow, EnqueueParams, QueueItemStatus, SchedulerQueueStore,
};
use ma_scheduler::reaper::OrphanReaper;
use ma_scheduler::scheduler::{
    RecoveryPolicy, SandboxScheduler, ScheduledInvocationRequest, SchedulerDeps,
};
use ma_store::{LocalFsObjectStore, SqliteStateStore};
use ma_vmm::{FakeGuestScenario, FakeResourceProbe, FakeSandboxBackend};
use parking_lot::Mutex;
use serde_json::json;
use tokio::sync::Notify;

const RES: ResourceRequest = ResourceRequest {
    vcpus: 1,
    memory_mib: 256,
    scratch_disk_mib: 256,
};

#[test]
fn half_open_probe_slot_is_freed_when_probe_is_inconclusive() {
    let mut breaker = SpawnBreaker::new(1, Duration::ZERO);
    let now = Instant::now();
    assert!(breaker.record_vmm_boot_failure(now));
    assert!(breaker.allow_spawn(now));
    assert_eq!(breaker.state(), BreakerState::HalfOpen);
    assert!(!breaker.allow_spawn(now));

    breaker.record_probe_inconclusive();

    assert!(breaker.allow_spawn(now), "a new probe must be allowed");
    assert_eq!(breaker.state(), BreakerState::HalfOpen);
}

fn host() -> HostResourceSnapshot {
    HostResourceSnapshot {
        total_memory_bytes: 16 * 1024 * 1024 * 1024,
        available_memory_bytes: 16 * 1024 * 1024 * 1024,
        cpu_cores: 8,
        disk_free_bytes: 64 * 1024 * 1024 * 1024,
        pressure_brake_active: false,
    }
}

#[test]
fn starved_item_blocked_only_by_its_flow_cap_does_not_block_other_flows() {
    let config = SchedulerConfig {
        max_sandboxes: 8,
        ..SchedulerConfig::default()
    };
    let mut tracker = BudgetTracker::with_per_flow_cap(&config, Some(1));
    tracker.reserve("flow-a", RES);

    let now = Instant::now();
    let starved = QueuedCandidate {
        invocation_id: InvocationId::new(),
        flow_name: "flow-a".to_owned(),
        priority: PriorityTier::Normal,
        resources: RES,
        enqueued_at: now.checked_sub(Duration::from_secs(3600)).unwrap(),
    };
    let fresh = QueuedCandidate {
        invocation_id: InvocationId::new(),
        flow_name: "flow-b".to_owned(),
        priority: PriorityTier::Normal,
        resources: RES,
        enqueued_at: now,
    };
    let picked = select_next_admissible(
        &tracker,
        &host(),
        &[starved, fresh.clone()],
        None,
        now,
        Duration::from_secs(60),
    );
    assert_eq!(picked, Some(fresh.invocation_id));
}

struct RegisteringBackend {
    inner: FakeSandboxBackend,
    queue_store: SchedulerQueueStore,
    active: Arc<Mutex<BTreeSet<SandboxId>>>,
    late_lease: DurableLeaseRow,
}

#[async_trait]
impl SandboxBackend for RegisteringBackend {
    fn name(&self) -> &'static str {
        "registering"
    }

    async fn spawn(&self, spec: SandboxSpec) -> Result<Box<dyn SandboxHandle>, VmmError> {
        self.inner.spawn(spec).await
    }

    async fn reap_orphans(&self, runtime_dir: &Path) -> Result<u32, VmmError> {
        self.active
            .lock()
            .insert(self.late_lease.sandbox_id.clone());
        self.queue_store
            .record_lease_acquired(&self.late_lease)
            .unwrap();
        self.inner.reap_orphans(runtime_dir).await
    }
}

fn lease(sandbox_dir: &Path, invocation_id: InvocationId) -> DurableLeaseRow {
    let sandbox_id = SandboxId::new();
    DurableLeaseRow {
        sandbox_dir: sandbox_dir.join(sandbox_id.as_str()),
        sandbox_id,
        invocation_id,
        flow_run_id: FlowRunId::new(),
        resources: RES,
        acquired_at: Utc::now(),
    }
}

#[tokio::test]
async fn reaper_spares_lease_registered_while_sweep_runs() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("state/runtime.db");
    let state = Arc::new(SqliteStateStore::open(&db_path).unwrap());
    let queue_store = SchedulerQueueStore::open(&db_path).unwrap();
    let active = Arc::new(Mutex::new(BTreeSet::new()));
    let late_lease = lease(&tmp.path().join("sandboxes"), InvocationId::new());
    std::fs::create_dir_all(&late_lease.sandbox_dir).unwrap();

    let backend = Arc::new(RegisteringBackend {
        inner: FakeSandboxBackend::new(FakeGuestScenario::default()),
        queue_store: queue_store.clone(),
        active: Arc::clone(&active),
        late_lease: late_lease.clone(),
    });
    let provider_set = Arc::clone(&active);
    let reaper = OrphanReaper::new(
        tmp.path().to_path_buf(),
        backend,
        state as Arc<dyn StateStore>,
        queue_store.clone(),
        Arc::new(move || provider_set.lock().clone()),
    );

    let report = reaper.reap_once().await.unwrap();

    assert_eq!(report.stale_leases_cleared, 0);
    assert_eq!(report.dirs_removed, 0);
    assert_eq!(queue_store.list_leases().unwrap().len(), 1);
    assert!(late_lease.sandbox_dir.exists());
}

fn make_request(flow_run_id: FlowRunId, agent_name: &str) -> ScheduledInvocationRequest {
    ScheduledInvocationRequest {
        execution: ExecutionRequest {
            invocation_id: InvocationId::new(),
            flow_run_id,
            parent_invocation_id: None,
            step_id: "step-1".to_owned(),
            agent_name: agent_name.to_owned(),
            agent_version: "1.0.0".to_owned(),
            image: "ghcr.io/acme/agent@sha256:1111".to_owned(),
            resources: RES,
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
        flow_name: "review-flow".to_owned(),
        priority: PriorityTier::Normal,
        concurrency_key: None,
        on_conflict: ConcurrencyConflict::Allow,
        workspace_spec: None,
    }
}

fn enqueue_row(store: &SchedulerQueueStore, invocation_id: &InvocationId, payload: &str) {
    let flow_run_id = FlowRunId::new();
    store
        .enqueue(&EnqueueParams {
            invocation_id,
            flow_run_id: &flow_run_id,
            flow_name: "review-flow",
            priority: PriorityTier::Normal,
            concurrency_key: None,
            on_conflict: ConcurrencyConflict::Allow,
            resources: RES,
            max_queue_depth: 100,
            payload_json: payload,
        })
        .unwrap();
}

fn status_of(store: &SchedulerQueueStore, id: &InvocationId) -> (QueueItemStatus, u32) {
    let all = [
        QueueItemStatus::Queued,
        QueueItemStatus::Preparing,
        QueueItemStatus::Running,
        QueueItemStatus::Completed,
        QueueItemStatus::Failed,
        QueueItemStatus::Cancelled,
        QueueItemStatus::Interrupted,
        QueueItemStatus::RejectedCapacity,
    ];
    let row = store
        .list_by_statuses(&all)
        .unwrap()
        .into_iter()
        .find(|r| &r.invocation_id == id)
        .expect("queue row exists");
    (row.status, row.infra_retries_used)
}

#[tokio::test]
async fn reaper_keeps_retry_count_when_interrupting_stale_lease() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("state/runtime.db");
    let state = Arc::new(SqliteStateStore::open(&db_path).unwrap());
    let queue_store = SchedulerQueueStore::open(&db_path).unwrap();
    let inv_id = InvocationId::new();
    enqueue_row(&queue_store, &inv_id, "{}");
    queue_store
        .update_status(&inv_id, QueueItemStatus::Running, 2)
        .unwrap();
    queue_store
        .record_lease_acquired(&lease(&tmp.path().join("sandboxes"), inv_id.clone()))
        .unwrap();

    let reaper = OrphanReaper::new(
        tmp.path().to_path_buf(),
        Arc::new(FakeSandboxBackend::new(FakeGuestScenario::default())),
        state as Arc<dyn StateStore>,
        queue_store.clone(),
        Arc::new(BTreeSet::new),
    );
    let report = reaper.reap_once().await.unwrap();

    assert_eq!(report.stale_leases_cleared, 1);
    assert_eq!(
        status_of(&queue_store, &inv_id),
        (QueueItemStatus::Interrupted, 2)
    );
}

struct GatedPreparer {
    started: Arc<Notify>,
    gate: Arc<Notify>,
}

#[async_trait]
impl PreReservationPreparer for GatedPreparer {
    async fn prepare(&self, _input: &PrepInput) -> Result<PreparedSandbox, PrepFailure> {
        self.started.notify_one();
        self.gate.notified().await;
        Ok(PreparedSandbox::default())
    }
}

async fn insert_run(state: &SqliteStateStore) -> FlowRunId {
    let run_id = FlowRunId::new();
    state
        .insert_flow_run(FlowRunRecord {
            id: run_id.clone(),
            flow_name: "review-flow".to_owned(),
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
            created_at: Utc::now(),
            started_at: None,
            finished_at: None,
        })
        .await
        .unwrap();
    run_id
}

fn start_scheduler(
    root: &Path,
    state: &Arc<SqliteStateStore>,
    preparer: Arc<dyn PreReservationPreparer>,
) -> SandboxScheduler {
    SandboxScheduler::start(SchedulerDeps {
        runtime_dir: root.to_path_buf(),
        state_db_path: root.join("state/runtime.db"),
        scheduler_config: SchedulerConfig::default(),
        vmm_config: VmmConfig::default(),
        backend: Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
            output_json: Some(br#"{"ok":true}"#.to_vec()),
            ..FakeGuestScenario::default()
        })),
        probe: Arc::new(FakeResourceProbe::with_capacity(4096, 4, 8192)),
        state: Arc::clone(state) as Arc<dyn StateStore>,
        objects: Arc::new(LocalFsObjectStore::new(root.join("objects")).unwrap())
            as Arc<dyn ObjectStore>,
        preparer,
        breaker_cooldown: Duration::from_secs(5),
        dispatch_poll_interval: Duration::from_millis(20),
        max_sandboxes_per_flow: None,
    })
    .unwrap()
}

#[tokio::test]
async fn cancel_during_prep_replies_cancelled_and_persists_status() {
    let tmp = tempfile::tempdir().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let started = Arc::new(Notify::new());
    let gate = Arc::new(Notify::new());
    let scheduler = start_scheduler(
        tmp.path(),
        &state,
        Arc::new(GatedPreparer {
            started: Arc::clone(&started),
            gate: Arc::clone(&gate),
        }),
    );
    let run_id = insert_run(&state).await;
    let handle = scheduler
        .submit(make_request(run_id, "prep-agent"))
        .await
        .unwrap();
    let inv_id = handle.invocation_id().clone();

    tokio::time::timeout(Duration::from_secs(5), started.notified())
        .await
        .unwrap();
    handle.cancel(CancelReason::UserCancelled).await;
    gate.notify_one();

    let result = tokio::time::timeout(Duration::from_secs(5), handle.wait())
        .await
        .unwrap()
        .expect("cancelled prep must reply with a result");
    assert_eq!(result.invocation.status, InvocationStatus::Cancelled);

    let queue_store = SchedulerQueueStore::open(tmp.path().join("state/runtime.db")).unwrap();
    assert_eq!(
        status_of(&queue_store, &inv_id).0,
        QueueItemStatus::Cancelled
    );
    scheduler.shutdown_handle().drain().await.unwrap();
}

#[tokio::test]
async fn recovery_requeues_preparing_rows_and_fails_undecodable_rows() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("state/runtime.db");
    let state = Arc::new(SqliteStateStore::open(&db_path).unwrap());
    let queue_store = SchedulerQueueStore::open(&db_path).unwrap();

    let run_id = insert_run(&state).await;
    let req = make_request(run_id, "recover-agent");
    let preparing_id = req.execution.invocation_id.clone();
    enqueue_row(
        &queue_store,
        &preparing_id,
        &serde_json::to_string(&req).unwrap(),
    );
    queue_store
        .update_status(&preparing_id, QueueItemStatus::Preparing, 1)
        .unwrap();

    let broken_id = InvocationId::new();
    enqueue_row(&queue_store, &broken_id, "not json");

    let scheduler = start_scheduler(
        tmp.path(),
        &state,
        Arc::new(ma_scheduler::prep::NoopPreparer),
    );
    let report = scheduler
        .recover_on_startup(RecoveryPolicy::RequeueQueuedAndInterrupted)
        .await
        .unwrap();

    assert_eq!(report.recovered_queued, 1);
    assert_eq!(
        status_of(&queue_store, &broken_id).0,
        QueueItemStatus::Failed
    );
    // The requeued row is dispatched again right away, so it may pass through `Preparing` once
    // more; recovery worked when the row leaves that state for good and finishes.
    let deadline = Instant::now() + Duration::from_secs(10);
    let final_status = loop {
        let status = status_of(&queue_store, &preparing_id).0;
        if matches!(
            status,
            QueueItemStatus::Completed | QueueItemStatus::Failed | QueueItemStatus::Cancelled
        ) {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "recovered invocation stuck in {status:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(final_status, QueueItemStatus::Completed);
    scheduler.shutdown_handle().drain().await.unwrap();
}

/// On a single-threaded runtime, a `submit` waiting for a locked `state/runtime.db` must leave
/// the worker thread free, so the task holding the lock can still run and release it.
#[tokio::test(flavor = "current_thread")]
async fn submit_waiting_on_locked_queue_db_does_not_stall_the_runtime() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("state/runtime.db");
    let state = Arc::new(SqliteStateStore::open(&db_path).unwrap());
    let scheduler = start_scheduler(
        tmp.path(),
        &state,
        Arc::new(ma_scheduler::prep::NoopPreparer),
    );
    let run_id = insert_run(&state).await;

    let blocker = rusqlite::Connection::open(&db_path).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();

    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let submitter = tokio::spawn({
        let scheduler = scheduler.clone();
        async move {
            entered_tx.send(()).unwrap();
            scheduler.submit(make_request(run_id, "locked-agent")).await
        }
    });
    entered_rx.await.unwrap();
    // Reached while `submit` is in flight only if it yielded instead of blocking the worker.
    blocker.execute_batch("COMMIT").unwrap();

    let handle = submitter
        .await
        .unwrap()
        .expect("submit must wait out the lock rather than time out on a stalled worker");
    let result = tokio::time::timeout(Duration::from_secs(10), handle.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result.invocation.status, InvocationStatus::Succeeded);
    scheduler.shutdown_handle().drain().await.unwrap();
}
