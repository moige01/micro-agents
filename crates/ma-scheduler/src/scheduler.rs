//! Durable SQLite-backed burst [`SandboxScheduler`] with resource budgets, fairness,
//! circuit breaking, pressure brake, graceful `SIGTERM` drain, and crash recovery.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Debug, Display, Formatter};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use chrono::Utc;
use ma_core::config::{SchedulerConfig, VmmConfig};
use ma_core::domain::{
    AlertRecord, DiagnosticBundle, FailureClass, FailureCode, FlowRunStatus, InvocationRecord,
    InvocationStatus, PhaseTimings,
};
use ma_core::ids::{AlertId, FlowRunId, InvocationId, ObjectKey, SandboxId};
use ma_core::manifest::ConcurrencyConflict;
use ma_core::traits::{ObjectStore, ResourceProbe, SandboxBackend, StateStore};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, Semaphore, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::breaker::{BreakerState, SpawnBreaker};
use crate::budget::{BudgetTracker, PriorityTier, QueuedCandidate, select_next_admissible};
use crate::error::SchedulerError;
use crate::lifecycle::{
    CancelReason, CancelSignal, ExecutionRequest, LifecycleDeps, LifecycleResult, SandboxLifecycle,
    deadline_after,
};
use crate::prep::{PreReservationPreparer, PrepFailure, PrepInput, PreparedSandbox};
use crate::queue_store::{
    DurableLeaseRow, DurableQueueRow, EnqueueOutcome, EnqueueParams, QueueItemStatus,
    SchedulerQueueStore,
};
use crate::reaper::{ActiveSandboxProvider, OrphanReaper};

/// Image-pull permits used when `max_concurrent_image_pulls` does not fit in `usize`.
const FALLBACK_PREP_PERMITS: usize = 4;

/// Floor for the dispatch poll interval (`5ms`), so a zero interval cannot busy-spin the loop.
const MIN_DISPATCH_POLL_INTERVAL: Duration = Duration::from_millis(5);

/// Extra wait (`5s`) after `teardown_grace` for force-cancelled survivors to stop, reap, and
/// unlink their sandbox directory before drain gives up on them.
const SURVIVOR_TEARDOWN_SLACK: Duration = Duration::from_secs(5);

/// Logs a best-effort persistence write that failed but must not abort the scheduling path.
fn log_persist_err<T, E: Display>(operation: &'static str, res: Result<T, E>) {
    if let Err(err) = res {
        tracing::warn!(
            name: "scheduler.persist.failed",
            operation,
            error = %err,
            "scheduler persistence write failed"
        );
    }
}

/// Request submitted to [`SandboxScheduler::submit`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduledInvocationRequest {
    /// Underlying Sandbox execution parameters.
    pub execution: ExecutionRequest,
    /// Owning Flow name used for per-Flow round-robin fairness and per-Flow caps.
    pub flow_name: String,
    /// Admission priority tier (`Consult` accesses reserved consultation headroom).
    pub priority: PriorityTier,
    /// Optional concurrency group key evaluated before `max_queue_depth`.
    pub concurrency_key: Option<String>,
    /// Conflict resolution strategy for `concurrency_key`.
    pub on_conflict: ConcurrencyConflict,
    /// Optional Workspace specification forwarded to [`PreReservationPreparer`].
    pub workspace_spec: Option<serde_json::Value>,
}

/// Dependencies required to start a [`SandboxScheduler`].
pub struct SchedulerDeps {
    /// Root `<runtime_dir>` containing `sandboxes/` and `state/`.
    pub runtime_dir: PathBuf,
    /// Path to `state/runtime.db`.
    pub state_db_path: PathBuf,
    /// Burst scheduler budget, fairness, retry, and breaker configuration.
    pub scheduler_config: SchedulerConfig,
    /// VMM timeout and graceful drain configuration.
    pub vmm_config: VmmConfig,
    /// Underlying per-OS or fake [`SandboxBackend`].
    pub backend: Arc<dyn SandboxBackend>,
    /// OS or fake [`ResourceProbe`] driving budgets, pressure brake, and OOM detection.
    pub probe: Arc<dyn ResourceProbe>,
    /// Authoritative SQLite [`StateStore`].
    pub state: Arc<dyn StateStore>,
    /// Object Store for harvested Artifacts and Diagnostic Bundles.
    pub objects: Arc<dyn ObjectStore>,
    /// Pre-reservation OCI image and Workspace preparer.
    pub preparer: Arc<dyn PreReservationPreparer>,
    /// Cooldown duration before `spawn_breaker` transitions from `Open` to `HalfOpen`.
    pub breaker_cooldown: Duration,
    /// Dispatch loop polling interval for pressure/breaker/starvation re-evaluation.
    pub dispatch_poll_interval: Duration,
    /// Optional hierarchical per-Flow concurrent sandbox cap.
    pub max_sandboxes_per_flow: Option<u32>,
}

impl Debug for SchedulerDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SchedulerDeps")
            .field("runtime_dir", &self.runtime_dir)
            .field("state_db_path", &self.state_db_path)
            .field("backend", &self.backend.name())
            .finish_non_exhaustive()
    }
}

/// Point-in-time operational snapshot of [`SandboxScheduler`] budgets and health.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerSnapshot {
    /// Count of active Sandboxes currently holding resource leases.
    pub active_sandboxes: u32,
    /// Count of Invocations waiting in the durable queue.
    pub queued_count: usize,
    /// Currently leased RAM in MiB.
    pub used_memory_mib: u64,
    /// Currently leased vCPUs.
    pub used_vcpus: u32,
    /// Currently leased scratch disk in MiB.
    pub used_disk_mib: u64,
    /// Whether the host resource probe currently reports active pressure.
    pub pressure_brake_active: bool,
    /// Current state of the VMM `spawn_breaker` circuit breaker.
    pub spawn_breaker_state: BreakerState,
    /// Whether the scheduler has entered graceful shutdown drain.
    pub draining: bool,
}

/// Restart recovery policy controlling how durable `queued` and `interrupted` rows are handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryPolicy {
    /// Re-enqueue both `queued` and `interrupted` Invocations on daemon restart.
    RequeueQueuedAndInterrupted,
    /// Re-enqueue only `queued` Invocations; leave `interrupted` Invocations terminal.
    RequeueQueuedOnly,
    /// Re-enqueue `queued` Invocations and mark `interrupted` Invocations `failed`.
    FailInterrupted,
}

/// Summary returned by [`SandboxScheduler::recover_on_startup`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Total orphaned processes, leases, and sandbox directories reaped at startup.
    pub reaped_orphans: u32,
    /// Number of durable `queued` Invocations restored into the live queue.
    pub recovered_queued: usize,
    /// Number of durable `interrupted` Invocations re-enqueued per policy.
    pub recovered_interrupted: usize,
    /// Number of durable `interrupted` Invocations marked failed per policy.
    pub failed_interrupted: usize,
    /// Number of durable rows whose payload no longer decodes, marked failed.
    pub failed_undecodable: usize,
}

/// Summary returned after [`ShutdownHandle::drain`] completes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShutdownReport {
    /// Active Sandboxes that finished cleanly within `shutdown_drain_timeout`.
    pub drained_cleanly: usize,
    /// Surviving active Sandboxes torn down and marked `(infra, daemon_interrupted)`.
    pub interrupted_survivors: usize,
    /// Queued Invocations preserved durably in SQLite for restart recovery.
    pub remaining_queued: usize,
}

/// Handle returned by [`SandboxScheduler::submit`] for awaiting or cancelling a queued/running Invocation.
pub struct SubmissionHandle {
    invocation_id: InvocationId,
    cancel: CancelSignal,
    rx: oneshot::Receiver<Result<LifecycleResult, SchedulerError>>,
    scheduler: SandboxScheduler,
}

impl Debug for SubmissionHandle {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubmissionHandle")
            .field("invocation_id", &self.invocation_id)
            .finish_non_exhaustive()
    }
}

impl SubmissionHandle {
    /// Returns the submitted Invocation identifier.
    #[must_use]
    pub const fn invocation_id(&self) -> &InvocationId {
        &self.invocation_id
    }

    /// Cancels this Invocation cooperatively with `reason`.
    ///
    /// Resolves once a still-queued Invocation's `cancelled` status is persisted.
    pub async fn cancel(&self, reason: CancelReason) {
        self.cancel.cancel(reason);
        self.scheduler
            .cancel_invocation(&self.invocation_id, reason)
            .await;
    }

    /// Awaits completion of this Invocation.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if the scheduler terminated before producing an outcome.
    pub async fn wait(self) -> Result<LifecycleResult, SchedulerError> {
        self.rx
            .await
            .map_err(|_dropped| SchedulerError::shutting_down())?
    }
}

/// Handle controlling graceful `SIGTERM` drain of a running [`SandboxScheduler`].
#[derive(Clone)]
pub struct ShutdownHandle {
    scheduler: SandboxScheduler,
}

impl Debug for ShutdownHandle {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShutdownHandle").finish_non_exhaustive()
    }
}

impl ShutdownHandle {
    /// Stops new admissions, drains active Sandboxes up to `shutdown_drain_timeout`,
    /// tears down survivors marking them `(infra, daemon_interrupted)` in SQLite,
    /// and shuts down background loops cleanly.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if persisting interrupted state fails.
    pub async fn drain(self) -> Result<ShutdownReport, SchedulerError> {
        self.scheduler.drain_gracefully().await
    }
}

struct QueuedEntry {
    req: ScheduledInvocationRequest,
    enqueued_at: Instant,
    infra_retries_used: u32,
    prepared: Option<PreparedSandbox>,
    cancel: CancelSignal,
    reply: Option<oneshot::Sender<Result<LifecycleResult, SchedulerError>>>,
}

struct ActiveEntry {
    sandbox_id: SandboxId,
    flow_run_id: FlowRunId,
    cancel: CancelSignal,
}

struct SchedulerState {
    budget: BudgetTracker,
    breaker: SpawnBreaker,
    queued: BTreeMap<InvocationId, QueuedEntry>,
    preparing: BTreeMap<InvocationId, CancelSignal>,
    active: BTreeMap<InvocationId, ActiveEntry>,
    last_admitted_flow: Option<String>,
    pressure_alert_emitted: bool,
    draining: bool,
}

struct SchedulerInner {
    runtime_dir: PathBuf,
    scheduler_config: SchedulerConfig,
    vmm_config: VmmConfig,
    backend: Arc<dyn SandboxBackend>,
    probe: Arc<dyn ResourceProbe>,
    state_store: Arc<dyn StateStore>,
    objects: Arc<dyn ObjectStore>,
    preparer: Arc<dyn PreReservationPreparer>,
    lifecycle: SandboxLifecycle,
    queue_store: SchedulerQueueStore,
    prep_semaphore: Arc<Semaphore>,
    core: Mutex<SchedulerState>,
    dispatch_notify: Notify,
    active_drained_notify: Notify,
    stop_loop: CancellationToken,
    dispatch_task: Mutex<Option<JoinHandle<()>>>,
}

/// Durable SQLite-backed burst Sandbox Scheduler managing admission, budgets, retries, and lifecycle.
#[derive(Clone)]
pub struct SandboxScheduler {
    inner: Arc<SchedulerInner>,
}

impl Debug for SandboxScheduler {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxScheduler")
            .field("runtime_dir", &self.inner.runtime_dir)
            .field("backend", &self.inner.backend.name())
            .finish()
    }
}

impl SandboxScheduler {
    /// Opens durable queue storage in `state/runtime.db` and starts the scheduler dispatch loop.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if initializing SQLite queue tables fails.
    pub fn start(deps: SchedulerDeps) -> Result<Self, SchedulerError> {
        let queue_store = SchedulerQueueStore::open(&deps.state_db_path)?;
        let sandboxes_dir = deps.runtime_dir.join("sandboxes");
        let lifecycle = SandboxLifecycle::new(LifecycleDeps {
            vmm_config: deps.vmm_config.clone(),
            sandboxes_dir,
            backend: Arc::clone(&deps.backend),
            probe: Arc::clone(&deps.probe),
            state: Arc::clone(&deps.state),
            objects: Arc::clone(&deps.objects),
        });

        let budget =
            BudgetTracker::with_per_flow_cap(&deps.scheduler_config, deps.max_sandboxes_per_flow);
        let breaker = SpawnBreaker::new(
            deps.scheduler_config.spawn_breaker_threshold,
            deps.breaker_cooldown,
        );
        let prep_permits = usize::try_from(deps.scheduler_config.max_concurrent_image_pulls)
            .unwrap_or(FALLBACK_PREP_PERMITS)
            .max(1);

        let inner = Arc::new(SchedulerInner {
            runtime_dir: deps.runtime_dir,
            scheduler_config: deps.scheduler_config,
            vmm_config: deps.vmm_config,
            backend: deps.backend,
            probe: deps.probe,
            state_store: deps.state,
            objects: deps.objects,
            preparer: deps.preparer,
            lifecycle,
            queue_store,
            prep_semaphore: Arc::new(Semaphore::new(prep_permits)),
            core: Mutex::new(SchedulerState {
                budget,
                breaker,
                queued: BTreeMap::new(),
                preparing: BTreeMap::new(),
                active: BTreeMap::new(),
                last_admitted_flow: None,
                pressure_alert_emitted: false,
                draining: false,
            }),
            dispatch_notify: Notify::new(),
            active_drained_notify: Notify::new(),
            stop_loop: CancellationToken::new(),
            dispatch_task: Mutex::new(None),
        });

        let scheduler = Self { inner };
        let loop_sched = scheduler.clone();
        let poll_interval = deps.dispatch_poll_interval.max(MIN_DISPATCH_POLL_INTERVAL);
        let handle = tokio::spawn(async move {
            loop_sched.dispatch_loop(poll_interval).await;
        });
        *scheduler.inner.dispatch_task.lock() = Some(handle);

        Ok(scheduler)
    }

    /// Creates an [`OrphanReaper`] wired to this scheduler's active Sandbox registry.
    #[must_use]
    pub fn orphan_reaper(&self) -> OrphanReaper {
        self.orphan_reaper_with_active(Arc::new(BTreeSet::new))
    }

    /// Creates an [`OrphanReaper`] wired to the union of this scheduler's active Sandbox registry
    /// and an additional live-sandbox source (such as `FlowRunner::active_sandboxes`).
    #[must_use]
    pub fn orphan_reaper_with_active(&self, extra_active: ActiveSandboxProvider) -> OrphanReaper {
        let inner = Arc::clone(&self.inner);
        let provider = Arc::new(move || -> BTreeSet<SandboxId> {
            let mut ids: BTreeSet<SandboxId> = inner
                .core
                .lock()
                .active
                .values()
                .map(|a| a.sandbox_id.clone())
                .collect();
            ids.extend(extra_active());
            ids
        });
        OrphanReaper::new(
            self.inner.runtime_dir.clone(),
            Arc::clone(&self.inner.backend),
            Arc::clone(&self.inner.state_store),
            self.inner.queue_store.clone(),
            provider,
        )
    }

    /// Runs startup orphan reaping and recovers durable `queued` / `interrupted` Invocations per `policy`.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if reaping or reading durable queue state fails.
    pub async fn recover_on_startup(
        &self,
        policy: RecoveryPolicy,
    ) -> Result<RecoveryReport, SchedulerError> {
        let reap = self.orphan_reaper().reap_once().await?;
        let mut report = RecoveryReport {
            reaped_orphans: reap.total_reaped(),
            ..RecoveryReport::default()
        };

        let rows = self
            .inner
            .queue_store
            .run_blocking(|q| {
                q.list_by_statuses(&[
                    QueueItemStatus::Queued,
                    QueueItemStatus::Preparing,
                    QueueItemStatus::Interrupted,
                ])
            })
            .await?;

        for row in rows {
            let needs_payload = matches!(
                (row.status, policy),
                (QueueItemStatus::Queued | QueueItemStatus::Preparing, _)
                    | (
                        QueueItemStatus::Interrupted,
                        RecoveryPolicy::RequeueQueuedAndInterrupted
                    )
            );
            let decoded = if needs_payload {
                let Some(req) = self.decode_or_fail(&row).await? else {
                    report.failed_undecodable += 1;
                    continue;
                };
                Some(req)
            } else {
                None
            };

            match (row.status, decoded) {
                // In-flight preparation does not survive a restart: run it again from the queue.
                (QueueItemStatus::Queued | QueueItemStatus::Preparing, Some(req)) => {
                    if row.status == QueueItemStatus::Preparing {
                        self.update_queue_status(
                            &row.invocation_id,
                            QueueItemStatus::Queued,
                            row.infra_retries_used,
                        )
                        .await?;
                    }
                    self.restore_queued_entry(req, row.infra_retries_used);
                    report.recovered_queued += 1;
                }
                (QueueItemStatus::Interrupted, decoded) => match policy {
                    RecoveryPolicy::RequeueQueuedAndInterrupted => {
                        if let Some(mut req) = decoded {
                            req.execution.attempt = req.execution.attempt.saturating_add(1);
                            self.update_queue_status(
                                &row.invocation_id,
                                QueueItemStatus::Queued,
                                row.infra_retries_used,
                            )
                            .await?;
                            self.restore_queued_entry(req, row.infra_retries_used);
                            report.recovered_interrupted += 1;
                        }
                    }
                    RecoveryPolicy::RequeueQueuedOnly => {}
                    RecoveryPolicy::FailInterrupted => {
                        self.update_queue_status(
                            &row.invocation_id,
                            QueueItemStatus::Failed,
                            row.infra_retries_used,
                        )
                        .await?;
                        log_persist_err(
                            "state.update_flow_run_status",
                            self.inner
                                .state_store
                                .update_flow_run_status(
                                    &row.flow_run_id,
                                    FlowRunStatus::Failed,
                                    None,
                                    Some(FailureClass::Infra),
                                    Some(FailureCode::DaemonInterrupted),
                                    Some(
                                        "interrupted invocation marked failed on restart"
                                            .to_owned(),
                                    ),
                                )
                                .await,
                        );
                        report.failed_interrupted += 1;
                    }
                },
                _ => {}
            }
        }

        if report.recovered_queued > 0 || report.recovered_interrupted > 0 {
            self.inner.dispatch_notify.notify_one();
        }

        Ok(report)
    }

    /// Decodes a durable row's payload, marking the row failed when it no longer decodes.
    async fn decode_or_fail(
        &self,
        row: &DurableQueueRow,
    ) -> Result<Option<ScheduledInvocationRequest>, SchedulerError> {
        match serde_json::from_str::<ScheduledInvocationRequest>(&row.payload_json) {
            Ok(req) => Ok(Some(req)),
            Err(err) => {
                tracing::error!(
                    name: "scheduler.recovery.decode_failed",
                    invocation_id = %row.invocation_id,
                    status = row.status.as_str(),
                    error = %err,
                    "undecodable durable queue payload marked failed"
                );
                self.update_queue_status(
                    &row.invocation_id,
                    QueueItemStatus::Failed,
                    row.infra_retries_used,
                )
                .await?;
                Ok(None)
            }
        }
    }

    /// Writes a queue row's status and retry counter on the blocking pool.
    async fn update_queue_status(
        &self,
        invocation_id: &InvocationId,
        status: QueueItemStatus,
        infra_retries_used: u32,
    ) -> Result<(), SchedulerError> {
        let invocation_id = invocation_id.clone();
        self.inner
            .queue_store
            .run_blocking(move |q| q.update_status(&invocation_id, status, infra_retries_used))
            .await
    }

    async fn persist_status(
        &self,
        invocation_id: &InvocationId,
        status: QueueItemStatus,
        infra_retries_used: u32,
    ) {
        log_persist_err(
            "queue.update_status",
            self.update_queue_status(invocation_id, status, infra_retries_used)
                .await,
        );
    }

    fn restore_queued_entry(&self, req: ScheduledInvocationRequest, infra_retries_used: u32) {
        let inv_id = req.execution.invocation_id.clone();
        let mut core = self.inner.core.lock();
        if core.queued.contains_key(&inv_id) || core.active.contains_key(&inv_id) {
            return;
        }
        core.queued.insert(
            inv_id,
            QueuedEntry {
                req,
                enqueued_at: Instant::now(),
                infra_retries_used,
                prepared: None,
                cancel: CancelSignal::new(),
                reply: None,
            },
        );
    }

    /// Submits an Invocation durably into SQLite.
    ///
    /// Evaluates `concurrency.group` (`cancel_in_progress`) *before* `max_queue_depth` rejection.
    /// Excess load persists `rejected_capacity` and emits a `capacity_rejected_burst` alert.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if the scheduler is shutting down, capacity is exceeded,
    /// or SQLite persistence fails.
    pub async fn submit(
        &self,
        req: ScheduledInvocationRequest,
    ) -> Result<SubmissionHandle, SchedulerError> {
        if self.inner.core.lock().draining {
            return Err(SchedulerError::shutting_down());
        }

        let payload_json = serde_json::to_string(&req)
            .map_err(|err| SchedulerError::invalid_request(err.to_string()))?;

        let invocation_id = req.execution.invocation_id.clone();
        let flow_run_id = req.execution.flow_run_id.clone();
        let flow_name = req.flow_name.clone();
        let concurrency_key = req.concurrency_key.clone();
        let (priority, on_conflict, resources) =
            (req.priority, req.on_conflict, req.execution.resources);
        let max_queue_depth = self.inner.scheduler_config.max_queue_depth;
        let enqueue_res = self
            .inner
            .queue_store
            .run_blocking(move |q| {
                q.enqueue(&EnqueueParams {
                    invocation_id: &invocation_id,
                    flow_run_id: &flow_run_id,
                    flow_name: &flow_name,
                    priority,
                    concurrency_key: concurrency_key.as_deref(),
                    on_conflict,
                    resources,
                    max_queue_depth,
                    payload_json: &payload_json,
                })
            })
            .await?;

        match enqueue_res {
            EnqueueOutcome::RejectedCapacity { queued_depth } => {
                return Err(self.record_capacity_rejection(&req, queued_depth).await);
            }
            EnqueueOutcome::Queued { superseded } => {
                for entry in superseded {
                    self.apply_supersede_cancellation(&entry.invocation_id, &entry.flow_run_id)
                        .await;
                }
            }
        }

        let inv_id = req.execution.invocation_id.clone();
        tracing::debug!(
            name: "scheduler.submit.enqueued",
            invocation_id = %inv_id,
            flow = %req.flow_name,
            priority = ?req.priority,
            "scheduler enqueued invocation"
        );
        let cancel = CancelSignal::new();
        let (tx, rx) = oneshot::channel();

        {
            let mut core = self.inner.core.lock();
            core.queued.insert(
                inv_id.clone(),
                QueuedEntry {
                    req,
                    enqueued_at: Instant::now(),
                    infra_retries_used: 0,
                    prepared: None,
                    cancel: cancel.clone(),
                    reply: Some(tx),
                },
            )
        };

        self.inner.dispatch_notify.notify_one();

        Ok(SubmissionHandle {
            invocation_id: inv_id,
            cancel,
            rx,
            scheduler: self.clone(),
        })
    }

    /// Persists `rejected_capacity` on the Flow Run, raises a `capacity_rejected_burst` alert,
    /// and returns the error handed back to the submitter.
    async fn record_capacity_rejection(
        &self,
        req: &ScheduledInvocationRequest,
        queued_depth: u32,
    ) -> SchedulerError {
        tracing::warn!(
            name: "scheduler.submit.rejected_capacity",
            invocation_id = %req.execution.invocation_id,
            flow = %req.flow_name,
            queued_depth,
            "scheduler rejected invocation at capacity"
        );
        log_persist_err(
            "state.update_flow_run_status",
            self.inner
                .state_store
                .update_flow_run_status(
                    &req.execution.flow_run_id,
                    FlowRunStatus::RejectedCapacity,
                    None,
                    Some(FailureClass::Resource),
                    Some(FailureCode::InternalError),
                    Some(format!(
                        "queue depth {queued_depth} reached max_queue_depth {}",
                        self.inner.scheduler_config.max_queue_depth
                    )),
                )
                .await,
        );
        log_persist_err("state.insert_alert", self
                .inner
                .state_store
                .insert_alert(AlertRecord {
                    id: AlertId::new(),
                    code: "capacity_rejected_burst".to_owned(),
                    severity: "warning".to_owned(),
                    message: format!(
                        "rejected invocation '{}' for flow '{}': queue depth {} >= max_queue_depth {}",
                        req.execution.invocation_id,
                        req.flow_name,
                        queued_depth,
                        self.inner.scheduler_config.max_queue_depth
                    ),
                    acknowledged: false,
                    created_at: Utc::now(),
                })
                .await);
        SchedulerError::capacity_rejected(format!(
            "queue depth {queued_depth} reached max_queue_depth {}",
            self.inner.scheduler_config.max_queue_depth
        ))
    }

    async fn apply_supersede_cancellation(
        &self,
        invocation_id: &InvocationId,
        flow_run_id: &FlowRunId,
    ) {
        let removed_queued = {
            let mut core = self.inner.core.lock();
            if let Some(active) = core.active.get(invocation_id) {
                active.cancel.cancel(CancelReason::Superseded);
            }
            if let Some(prep_cancel) = core.preparing.get(invocation_id) {
                prep_cancel.cancel(CancelReason::Superseded);
            }
            core.queued.remove(invocation_id)
        };

        log_persist_err(
            "state.update_flow_run_status",
            self.inner
                .state_store
                .update_flow_run_status(
                    flow_run_id,
                    FlowRunStatus::Cancelled,
                    None,
                    Some(FailureClass::Cancelled),
                    Some(FailureCode::Superseded),
                    Some("superseded by newer event under cancel_in_progress".to_owned()),
                )
                .await,
        );

        if let Some(mut queued) = removed_queued {
            queued.cancel.cancel(CancelReason::Superseded);
            let now = Utc::now();
            let inv = InvocationRecord {
                id: queued.req.execution.invocation_id.clone(),
                flow_run_id: queued.req.execution.flow_run_id.clone(),
                parent_invocation_id: queued.req.execution.parent_invocation_id.clone(),
                step_id: queued.req.execution.step_id.clone(),
                agent_name: queued.req.execution.agent_name.clone(),
                agent_version: queued.req.execution.agent_version.clone(),
                sandbox_id: None,
                attempt: queued.req.execution.attempt,
                status: InvocationStatus::Cancelled,
                input_json: queued.req.execution.input_json.clone(),
                output_json: None,
                exit_code: None,
                signal: None,
                failure_class: Some(FailureClass::Cancelled),
                failure_code: Some(FailureCode::Superseded),
                error_message: Some("superseded while queued".to_owned()),
                phase_timings: PhaseTimings {
                    queue_wait_ms: Some(elapsed_ms(queued.enqueued_at)),
                    ..PhaseTimings::default()
                },
                diagnostic_bundle_key: None,
                llm_usage: None,
                created_at: now,
                started_at: None,
                finished_at: Some(now),
            };
            log_persist_err(
                "state.upsert_invocation",
                self.inner.state_store.upsert_invocation(inv.clone()).await,
            );
            if let Some(reply) = queued.reply.take() {
                let _ = reply.send(Ok(LifecycleResult {
                    invocation: inv,
                    sandbox_id: SandboxId::new(),
                    artifacts: Vec::new(),
                    diagnostic_bundle: None,
                    vmm_boot_fault: false,
                    infra_retryable: false,
                }));
            }
        }
    }

    /// Cancels a queued, preparing, or running Invocation cooperatively.
    ///
    /// Resolves once a still-queued Invocation's `cancelled` status is persisted.
    pub async fn cancel_invocation(&self, invocation_id: &InvocationId, reason: CancelReason) {
        let removed_queued = {
            let mut core = self.inner.core.lock();
            if let Some(active) = core.active.get(invocation_id) {
                active.cancel.cancel(reason);
            }
            if let Some(prep_cancel) = core.preparing.get(invocation_id) {
                prep_cancel.cancel(reason);
            }
            core.queued.remove(invocation_id)
        };

        if let Some(mut queued) = removed_queued {
            queued.cancel.cancel(reason);
            self.persist_status(
                invocation_id,
                QueueItemStatus::Cancelled,
                queued.infra_retries_used,
            )
            .await;
            let inv = cancelled_record(
                &queued,
                reason,
                format!("cancelled while queued: {reason:?}"),
            );
            if let Some(reply) = queued.reply.take() {
                let _ = reply.send(Ok(LifecycleResult {
                    invocation: inv,
                    sandbox_id: SandboxId::new(),
                    artifacts: Vec::new(),
                    diagnostic_bundle: None,
                    vmm_boot_fault: false,
                    infra_retryable: false,
                }));
            }
        }
    }

    /// Returns a point-in-time operational snapshot of budgets, queue depth, pressure, and breaker state.
    #[must_use]
    pub fn snapshot(&self) -> SchedulerSnapshot {
        let host = self.inner.probe.host_snapshot();
        let core = self.inner.core.lock();
        SchedulerSnapshot {
            active_sandboxes: core.budget.active_sandboxes(),
            queued_count: core.queued.len(),
            used_memory_mib: core.budget.used_memory_mib(),
            used_vcpus: core.budget.used_vcpus(),
            used_disk_mib: core.budget.used_disk_mib(),
            pressure_brake_active: host.pressure_brake_active,
            spawn_breaker_state: core.breaker.state(),
            draining: core.draining,
        }
    }

    /// Returns a [`ShutdownHandle`] for triggering graceful `SIGTERM` drain.
    #[must_use]
    pub fn shutdown_handle(&self) -> ShutdownHandle {
        ShutdownHandle {
            scheduler: self.clone(),
        }
    }

    async fn drain_gracefully(&self) -> Result<ShutdownReport, SchedulerError> {
        let initial_active = {
            let mut core = self.inner.core.lock();
            core.draining = true;
            core.active.len()
        };

        // Stop admitting new queued work immediately.
        self.inner.stop_loop.cancel();
        let dispatch_handle = self.inner.dispatch_task.lock().take();
        if let Some(handle) = dispatch_handle {
            let _ = handle.await;
        }

        // Wait up to shutdown_drain_timeout for active Sandboxes to finish cleanly.
        let deadline = deadline_after(self.inner.vmm_config.shutdown_drain_timeout);
        loop {
            // Create the waiter before checking, so a `notify_waiters` between the check and the
            // wait is not lost.
            let notified = self.inner.active_drained_notify.notified();
            if self.inner.core.lock().active.is_empty() {
                break;
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            let _ = tokio::time::timeout(deadline - now, notified).await;
        }

        // Force two-stage teardown on any survivors and mark them `(infra, daemon_interrupted)`.
        let survivors: Vec<(InvocationId, FlowRunId, CancelSignal)> = {
            let core = self.inner.core.lock();
            core.active
                .iter()
                .map(|(inv_id, active)| {
                    (
                        inv_id.clone(),
                        active.flow_run_id.clone(),
                        active.cancel.clone(),
                    )
                })
                .collect()
        };

        let interrupted_survivors = survivors.len();
        let drained_cleanly = initial_active.saturating_sub(interrupted_survivors);

        for (_, _, cancel) in &survivors {
            cancel.cancel(CancelReason::DaemonInterrupted);
        }

        // Wait until all survivors finish two-stage teardown, reap, and unlink sandbox_dir!
        let force_wait_deadline = deadline_after(
            self.inner
                .vmm_config
                .teardown_grace
                .saturating_add(SURVIVOR_TEARDOWN_SLACK),
        );
        loop {
            let notified = self.inner.active_drained_notify.notified();
            if self.inner.core.lock().active.is_empty() {
                break;
            }
            let now = tokio::time::Instant::now();
            if now >= force_wait_deadline {
                break;
            }
            let _ = tokio::time::timeout(force_wait_deadline - now, notified).await;
        }

        for (inv_id, run_id, _) in &survivors {
            let interrupted_id = inv_id.clone();
            log_persist_err(
                "queue.update_status",
                self.inner
                    .queue_store
                    .run_blocking(move |q| {
                        q.update_status_keep_retries(&interrupted_id, QueueItemStatus::Interrupted)
                    })
                    .await,
            );
            log_persist_err(
                "state.update_flow_run_status",
                self.inner
                    .state_store
                    .update_flow_run_status(
                        run_id,
                        FlowRunStatus::Interrupted,
                        None,
                        Some(FailureClass::Infra),
                        Some(FailureCode::DaemonInterrupted),
                        Some("daemon received SIGTERM during active execution".to_owned()),
                    )
                    .await,
            );
        }

        let remaining_queued = self.inner.core.lock().queued.len();

        Ok(ShutdownReport {
            drained_cleanly,
            interrupted_survivors,
            remaining_queued,
        })
    }

    async fn dispatch_loop(self, poll_interval: Duration) {
        let mut ticker = tokio::time::interval(poll_interval);
        loop {
            self.dispatch_tick().await;
            tokio::select! {
                () = self.inner.stop_loop.cancelled() => break,
                () = self.inner.dispatch_notify.notified() => {}
                _ = ticker.tick() => {}
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "atomic admission loop evaluating queue expiry, pressure brake, fairness, prep, and spawn breaker"
    )]
    async fn dispatch_tick(&self) {
        let host = self.inner.probe.host_snapshot();
        let now = Instant::now();

        let (emit_pressure_alert, expired_entries) = {
            let mut core = self.inner.core.lock();
            if core.draining {
                return;
            }

            let mut expired = Vec::new();
            let max_wait = self.inner.scheduler_config.max_queue_wait;
            let expired_ids: Vec<InvocationId> = core
                .queued
                .iter()
                .filter(|(_, e)| now.saturating_duration_since(e.enqueued_at) >= max_wait)
                .map(|(id, _)| id.clone())
                .collect();
            for id in expired_ids {
                if let Some(entry) = core.queued.remove(&id) {
                    expired.push(entry);
                }
            }

            let emit_alert = if host.pressure_brake_active {
                if core.pressure_alert_emitted {
                    false
                } else {
                    core.pressure_alert_emitted = true;
                    true
                }
            } else {
                core.pressure_alert_emitted = false;
                false
            };

            (emit_alert, expired)
        };

        for mut expired in expired_entries {
            self.persist_status(
                &expired.req.execution.invocation_id,
                QueueItemStatus::Failed,
                expired.infra_retries_used,
            )
            .await;
            if let Some(reply) = expired.reply.take() {
                let _ = reply.send(Err(SchedulerError::capacity_rejected(
                    "exceeded max_queue_wait",
                )));
            }
        }

        if emit_pressure_alert {
            log_persist_err(
                "state.insert_alert",
                self.inner
                    .state_store
                    .insert_alert(AlertRecord {
                        id: AlertId::new(),
                        code: "host_pressure_brake_active".to_owned(),
                        severity: "warning".to_owned(),
                        message:
                            "host resource pressure brake active; pausing new Sandbox admissions"
                                .to_owned(),
                        acknowledged: false,
                        created_at: Utc::now(),
                    })
                    .await,
            );
        }

        if host.pressure_brake_active {
            return;
        }

        // Admit as many eligible queued invocations as budgets and spawn_breaker permit.
        loop {
            let decision = {
                let mut core = self.inner.core.lock();
                if core.draining {
                    break;
                }
                let candidates: Vec<QueuedCandidate> = core
                    .queued
                    .values()
                    .map(|e| QueuedCandidate {
                        invocation_id: e.req.execution.invocation_id.clone(),
                        flow_name: e.req.flow_name.clone(),
                        priority: e.req.priority,
                        resources: e.req.execution.resources,
                        enqueued_at: e.enqueued_at,
                    })
                    .collect();

                let Some(next_id) = select_next_admissible(
                    &core.budget,
                    &host,
                    &candidates,
                    core.last_admitted_flow.as_deref(),
                    now,
                    self.inner.scheduler_config.starvation_threshold,
                ) else {
                    break;
                };

                // Check whether we need pre-reservation prep first or can reserve & spawn immediately.
                let needs_prep = core
                    .queued
                    .get(&next_id)
                    .is_some_and(|e| e.prepared.is_none());

                if needs_prep {
                    // Only start prep if spawn_breaker is not currently open in cooldown.
                    if core.breaker.is_open_at(now) {
                        break;
                    }
                    let entry = core
                        .queued
                        .remove(&next_id)
                        .expect("selected candidate exists in queued map");
                    core.preparing.insert(next_id.clone(), entry.cancel.clone());
                    DispatchAction::Prepare(entry)
                } else {
                    if !core.breaker.allow_spawn(now) {
                        break;
                    }
                    let entry = core
                        .queued
                        .remove(&next_id)
                        .expect("selected candidate exists in queued map");
                    let sandbox_id = SandboxId::new();
                    core.budget
                        .reserve(&entry.req.flow_name, entry.req.execution.resources);
                    core.last_admitted_flow = Some(entry.req.flow_name.clone());
                    core.active.insert(
                        next_id,
                        ActiveEntry {
                            sandbox_id: sandbox_id.clone(),
                            flow_run_id: entry.req.execution.flow_run_id.clone(),
                            cancel: entry.cancel.clone(),
                        },
                    );
                    DispatchAction::Launch(entry, sandbox_id)
                }
            };

            match decision {
                DispatchAction::Prepare(entry) => {
                    let sched = self.clone();
                    tokio::spawn(async move {
                        sched.run_pre_reservation_prep(entry).await;
                    });
                }
                DispatchAction::Launch(entry, sandbox_id) => {
                    let sched = self.clone();
                    tokio::spawn(async move {
                        sched.run_leased_sandbox(entry, sandbox_id).await;
                    });
                }
            }
        }
    }

    async fn run_pre_reservation_prep(self, mut entry: QueuedEntry) {
        let inv_id = entry.req.execution.invocation_id.clone();
        self.persist_status(
            &inv_id,
            QueueItemStatus::Preparing,
            entry.infra_retries_used,
        )
        .await;

        let prep_result = {
            let permit = tokio::select! {
                biased;
                () = entry.cancel.cancelled() => None,
                permit = self.inner.prep_semaphore.acquire() => permit.ok(),
            };
            let Some(_permit) = permit else {
                self.inner.core.lock().preparing.remove(&inv_id);
                self.finalize_cancelled(entry).await;
                return;
            };
            if entry.cancel.is_cancelled() {
                self.inner.core.lock().preparing.remove(&inv_id);
                self.finalize_cancelled(entry).await;
                return;
            }
            let input = PrepInput {
                image: entry.req.execution.image.clone(),
                workspace_spec: entry.req.workspace_spec.clone(),
            };
            self.inner.preparer.prepare(&input).await
        };

        self.inner.core.lock().preparing.remove(&inv_id);

        if entry.cancel.is_cancelled() {
            self.finalize_cancelled(entry).await;
            return;
        }

        match prep_result {
            Ok(prepared) => {
                entry.req.execution.image_prep_ms = prepared.image_prep_ms;
                entry.req.execution.workspace_prep_ms = prepared.workspace_prep_ms;
                entry
                    .req
                    .execution
                    .workspace_block_path
                    .clone_from(&prepared.workspace_block_path);
                entry.prepared = Some(prepared);

                self.persist_status(&inv_id, QueueItemStatus::Queued, entry.infra_retries_used)
                    .await;
                self.inner.core.lock().queued.insert(inv_id, entry);
                self.inner.dispatch_notify.notify_one();
            }
            Err(prep_fail) => {
                // Pre-reservation prep faults consume max_infra_retries and NEVER trip spawn_breaker!
                if prep_fail.is_transient()
                    && entry.infra_retries_used < self.inner.scheduler_config.max_infra_retries
                {
                    entry.infra_retries_used = entry.infra_retries_used.saturating_add(1);
                    entry.req.execution.attempt = entry.req.execution.attempt.saturating_add(1);
                    self.persist_status(&inv_id, QueueItemStatus::Queued, entry.infra_retries_used)
                        .await;
                    self.inner.core.lock().queued.insert(inv_id, entry);
                    self.inner.dispatch_notify.notify_one();
                } else {
                    self.finalize_prep_failure(entry, prep_fail).await;
                }
            }
        }
    }

    /// Settles an Invocation cancelled before it reached a Sandbox: persists its terminal queue
    /// status and Invocation record, then answers the submitter.
    async fn finalize_cancelled(&self, mut entry: QueuedEntry) {
        let reason = entry
            .cancel
            .reason()
            .unwrap_or(CancelReason::DaemonInterrupted);
        let queue_status = if reason.invocation_status() == InvocationStatus::Interrupted {
            QueueItemStatus::Interrupted
        } else {
            QueueItemStatus::Cancelled
        };
        self.persist_status(
            &entry.req.execution.invocation_id,
            queue_status,
            entry.infra_retries_used,
        )
        .await;
        let inv = cancelled_record(
            &entry,
            reason,
            format!("cancelled while preparing: {reason:?}"),
        );
        log_persist_err(
            "state.upsert_invocation",
            self.inner.state_store.upsert_invocation(inv.clone()).await,
        );
        if let Some(reply) = entry.reply.take() {
            let _ = reply.send(Ok(LifecycleResult {
                invocation: inv,
                sandbox_id: SandboxId::new(),
                artifacts: Vec::new(),
                diagnostic_bundle: None,
                vmm_boot_fault: false,
                infra_retryable: false,
            }));
        }
    }

    async fn finalize_prep_failure(&self, mut entry: QueuedEntry, prep_fail: PrepFailure) {
        let inv_id = entry.req.execution.invocation_id.clone();
        self.persist_status(&inv_id, QueueItemStatus::Failed, entry.infra_retries_used)
            .await;

        let now = Utc::now();
        let timings = PhaseTimings {
            queue_wait_ms: Some(elapsed_ms(entry.enqueued_at)),
            image_prep_ms: prep_fail.image_prep_ms(),
            workspace_prep_ms: prep_fail.workspace_prep_ms(),
            ..PhaseTimings::default()
        };
        let diag = DiagnosticBundle {
            invocation_id: inv_id.clone(),
            flow_run_id: entry.req.execution.flow_run_id.clone(),
            failure_class: prep_fail.failure_class(),
            failure_code: prep_fail.failure_code(),
            exit_code: None,
            signal: None,
            oom_killed: false,
            cgroup_memory_peak_bytes: None,
            vmm_console_tail: String::new(),
            log_tail: String::new(),
            recent_egress_denials: Vec::new(),
            phase_timings: timings.clone(),
            detail: prep_fail.detail().to_owned(),
            captured_at: now,
        };

        let mut diag_key_opt = None;
        if let Ok(key) = ObjectKey::parse(format!(
            "runs/{}/{}/diagnostic-bundle.json",
            entry.req.execution.flow_run_id, inv_id
        )) && let Ok(bytes) = serde_json::to_vec_pretty(&diag)
            && self
                .inner
                .objects
                .put(&key, Bytes::from(bytes))
                .await
                .is_ok()
        {
            diag_key_opt = Some(key);
        }

        let inv = InvocationRecord {
            id: inv_id,
            flow_run_id: entry.req.execution.flow_run_id.clone(),
            parent_invocation_id: entry.req.execution.parent_invocation_id.clone(),
            step_id: entry.req.execution.step_id.clone(),
            agent_name: entry.req.execution.agent_name.clone(),
            agent_version: entry.req.execution.agent_version.clone(),
            sandbox_id: None,
            attempt: entry.req.execution.attempt,
            status: InvocationStatus::Failed,
            input_json: entry.req.execution.input_json.clone(),
            output_json: None,
            exit_code: None,
            signal: None,
            failure_class: Some(prep_fail.failure_class()),
            failure_code: Some(prep_fail.failure_code()),
            error_message: Some(prep_fail.detail().to_owned()),
            phase_timings: timings,
            diagnostic_bundle_key: diag_key_opt,
            llm_usage: None,
            created_at: now,
            started_at: Some(now),
            finished_at: Some(now),
        };
        log_persist_err(
            "state.upsert_invocation",
            self.inner.state_store.upsert_invocation(inv.clone()).await,
        );

        if let Some(reply) = entry.reply.take() {
            let _ = reply.send(Ok(LifecycleResult {
                invocation: inv,
                sandbox_id: SandboxId::new(),
                artifacts: Vec::new(),
                diagnostic_bundle: Some(diag),
                vmm_boot_fault: false,
                infra_retryable: false,
            }));
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "owns the full lease-until-reaped execution, breaker accounting, and infra retry handoff"
    )]
    async fn run_leased_sandbox(self, mut entry: QueuedEntry, sandbox_id: SandboxId) {
        let inv_id = entry.req.execution.invocation_id.clone();
        let flow_name = entry.req.flow_name.clone();
        let resources = entry.req.execution.resources;
        let sandbox_dir = self
            .inner
            .runtime_dir
            .join("sandboxes")
            .join(sandbox_id.as_str());

        let lease = DurableLeaseRow {
            sandbox_id: sandbox_id.clone(),
            invocation_id: inv_id.clone(),
            flow_run_id: entry.req.execution.flow_run_id.clone(),
            sandbox_dir,
            resources,
            acquired_at: Utc::now(),
        };
        let lease_res = self
            .inner
            .queue_store
            .run_blocking(move |q| q.record_lease_acquired(&lease))
            .await;
        log_persist_err("queue.record_lease_acquired", lease_res);
        self.persist_status(&inv_id, QueueItemStatus::Running, entry.infra_retries_used)
            .await;

        entry.req.execution.queue_wait_ms = elapsed_ms(entry.enqueued_at);
        let outcome = self
            .inner
            .lifecycle
            .execute_with_sandbox_id(
                &entry.req.execution,
                sandbox_id.clone(),
                entry.cancel.clone(),
            )
            .await;

        // STRICT LEASE-UNTIL-REAPED INVARIANT:
        // Only delete SQLite lease row and release RAM/vCPU/disk budget AFTER execute_with_sandbox_id
        // has stopped, destroyed, and unlinked `<runtime_dir>/sandboxes/<sandbox_id>/`!
        let lease_id = sandbox_id.clone();
        let delete_res = self
            .inner
            .queue_store
            .run_blocking(move |q| {
                q.delete_lease(&lease_id).or_else(|first| {
                    tracing::warn!(
                        name: "scheduler.lease.delete_retry",
                        sandbox_id = %lease_id,
                        error = %first,
                        "lease delete failed; retrying once"
                    );
                    q.delete_lease(&lease_id)
                })
            })
            .await;
        log_persist_err("queue.delete_lease", delete_res);

        let (tripped_breaker, should_retry) = {
            let mut core = self.inner.core.lock();
            core.active.remove(&inv_id);
            core.budget.release(&flow_name, resources);

            let mut tripped = false;
            let mut retry = false;

            if outcome.is_err() {
                core.breaker.record_probe_inconclusive();
            }
            if let Ok(ref res) = outcome {
                if res.vmm_boot_fault {
                    tripped = core.breaker.record_vmm_boot_failure(Instant::now());
                } else if res.invocation.status == InvocationStatus::Succeeded
                    || res.invocation.phase_timings.exec_ms.is_some()
                {
                    core.breaker.record_vmm_boot_success();
                } else {
                    core.breaker.record_probe_inconclusive();
                }

                if res.infra_retryable
                    && entry.infra_retries_used < self.inner.scheduler_config.max_infra_retries
                    && !core.draining
                    && !entry.cancel.is_cancelled()
                {
                    retry = true;
                }
            }

            if core.active.is_empty() {
                self.inner.active_drained_notify.notify_waiters();
            }
            (tripped, retry)
        };

        if tripped_breaker {
            log_persist_err(
                "state.insert_alert",
                self.inner
                    .state_store
                    .insert_alert(AlertRecord {
                        id: AlertId::new(),
                        code: "spawn_breaker_open".to_owned(),
                        severity: "critical".to_owned(),
                        message: format!(
                            "VMM spawn_breaker opened after {} consecutive boot/spawn faults",
                            self.inner.scheduler_config.spawn_breaker_threshold
                        ),
                        acknowledged: false,
                        created_at: Utc::now(),
                    })
                    .await,
            );
        }

        if should_retry {
            entry.infra_retries_used = entry.infra_retries_used.saturating_add(1);
            entry.req.execution.attempt = entry.req.execution.attempt.saturating_add(1);
            self.persist_status(&inv_id, QueueItemStatus::Queued, entry.infra_retries_used)
                .await;
            self.inner.core.lock().queued.insert(inv_id, entry);
            self.inner.dispatch_notify.notify_one();
            return;
        }

        let terminal_queue_status = match &outcome {
            Ok(res) => match res.invocation.status {
                InvocationStatus::Succeeded => QueueItemStatus::Completed,
                InvocationStatus::Cancelled => QueueItemStatus::Cancelled,
                InvocationStatus::Interrupted => QueueItemStatus::Interrupted,
                _ => QueueItemStatus::Failed,
            },
            Err(_) => QueueItemStatus::Failed,
        };
        self.persist_status(&inv_id, terminal_queue_status, entry.infra_retries_used)
            .await;

        if let Some(reply) = entry.reply.take() {
            let _ = reply.send(outcome);
        }

        self.inner.dispatch_notify.notify_one();
    }
}

enum DispatchAction {
    Prepare(QueuedEntry),
    Launch(QueuedEntry, SandboxId),
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Builds the terminal [`InvocationRecord`] for an Invocation cancelled before it got a Sandbox.
fn cancelled_record(
    entry: &QueuedEntry,
    reason: CancelReason,
    message: String,
) -> InvocationRecord {
    let (class, code) = reason.taxonomy();
    let now = Utc::now();
    InvocationRecord {
        id: entry.req.execution.invocation_id.clone(),
        flow_run_id: entry.req.execution.flow_run_id.clone(),
        parent_invocation_id: entry.req.execution.parent_invocation_id.clone(),
        step_id: entry.req.execution.step_id.clone(),
        agent_name: entry.req.execution.agent_name.clone(),
        agent_version: entry.req.execution.agent_version.clone(),
        sandbox_id: None,
        attempt: entry.req.execution.attempt,
        status: reason.invocation_status(),
        input_json: entry.req.execution.input_json.clone(),
        output_json: None,
        exit_code: None,
        signal: None,
        failure_class: Some(class),
        failure_code: Some(code),
        error_message: Some(message),
        phase_timings: PhaseTimings {
            queue_wait_ms: Some(elapsed_ms(entry.enqueued_at)),
            ..PhaseTimings::default()
        },
        diagnostic_bundle_key: None,
        llm_usage: None,
        created_at: now,
        started_at: None,
        finished_at: Some(now),
    }
}
