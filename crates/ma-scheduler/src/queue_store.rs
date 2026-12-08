//! Durable SQLite WAL persistence for `scheduler_queue` and active `sandbox_leases`.

use std::fmt::{self, Debug, Formatter};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ma_core::ids::{FlowRunId, InvocationId, SandboxId};
use ma_core::manifest::ConcurrencyConflict;
use parking_lot::Mutex;
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::budget::{PriorityTier, ResourceRequest};
use crate::error::SchedulerError;

const QUEUE_SCHEMA_SQL: &str = r"
CREATE TABLE IF NOT EXISTS scheduler_queue (
    invocation_id TEXT PRIMARY KEY,
    flow_run_id TEXT NOT NULL,
    flow_name TEXT NOT NULL,
    priority TEXT NOT NULL,
    concurrency_key TEXT,
    on_conflict TEXT NOT NULL,
    vcpus INTEGER NOT NULL,
    memory_mib INTEGER NOT NULL,
    scratch_disk_mib INTEGER NOT NULL,
    status TEXT NOT NULL,
    infra_retries_used INTEGER NOT NULL DEFAULT 0,
    enqueued_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scheduler_queue_status
    ON scheduler_queue (status, enqueued_at ASC);
CREATE INDEX IF NOT EXISTS idx_scheduler_queue_concurrency
    ON scheduler_queue (concurrency_key, status);

CREATE TABLE IF NOT EXISTS sandbox_leases (
    sandbox_id TEXT PRIMARY KEY,
    invocation_id TEXT NOT NULL,
    flow_run_id TEXT NOT NULL,
    sandbox_dir TEXT NOT NULL,
    vcpus INTEGER NOT NULL,
    memory_mib INTEGER NOT NULL,
    scratch_disk_mib INTEGER NOT NULL,
    status TEXT NOT NULL,
    acquired_at TEXT NOT NULL
);
";

/// Durable status of a row in `scheduler_queue`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueueItemStatus {
    /// Waiting in the durable queue for admission.
    Queued,
    /// Running pre-reservation image/workspace preparation.
    Preparing,
    /// Actively holding a host Sandbox resource lease.
    Running,
    /// Finished successfully.
    Completed,
    /// Terminated with failure.
    Failed,
    /// Cancelled by user or superseded by `cancel_in_progress`.
    Cancelled,
    /// Rejected due to `max_queue_depth` capacity backpressure.
    RejectedCapacity,
    /// Interrupted by daemon `SIGTERM` shutdown and eligible for restart recovery.
    Interrupted,
}

impl QueueItemStatus {
    /// Returns the canonical SQLite text representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Preparing => "preparing",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::RejectedCapacity => "rejected_capacity",
            Self::Interrupted => "interrupted",
        }
    }

    /// Parses a [`QueueItemStatus`] from SQLite text.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "queued" => Some(Self::Queued),
            "preparing" => Some(Self::Preparing),
            "running" => Some(Self::Running),
            "completed" => Some(Self::Completed),
            "failed" => Some(Self::Failed),
            "cancelled" => Some(Self::Cancelled),
            "rejected_capacity" => Some(Self::RejectedCapacity),
            "interrupted" => Some(Self::Interrupted),
            _ => None,
        }
    }
}

/// Persisted row loaded from `scheduler_queue` during startup crash recovery.
#[derive(Debug, Clone)]
pub struct DurableQueueRow {
    /// Invocation identifier.
    pub invocation_id: InvocationId,
    /// Owning Flow Run identifier.
    pub flow_run_id: FlowRunId,
    /// Owning Flow name.
    pub flow_name: String,
    /// Admission priority tier.
    pub priority: PriorityTier,
    /// Optional concurrency group key.
    pub concurrency_key: Option<String>,
    /// Conflict resolution strategy.
    pub on_conflict: ConcurrencyConflict,
    /// Requested compute and scratch disk resources.
    pub resources: ResourceRequest,
    /// Persisted queue row status.
    pub status: QueueItemStatus,
    /// Infrastructure retries already consumed.
    pub infra_retries_used: u32,
    /// Original enqueue timestamp.
    pub enqueued_at: DateTime<Utc>,
    /// Serialized `ScheduledInvocationRequest` payload JSON.
    pub payload_json: String,
}

/// Persisted active Sandbox lease row in `sandbox_leases`.
#[derive(Debug, Clone)]
pub struct DurableLeaseRow {
    /// Active Sandbox identifier.
    pub sandbox_id: SandboxId,
    /// Owning Invocation identifier.
    pub invocation_id: InvocationId,
    /// Owning Flow Run identifier.
    pub flow_run_id: FlowRunId,
    /// Ephemeral sandbox directory path.
    pub sandbox_dir: PathBuf,
    /// Leased resources.
    pub resources: ResourceRequest,
    /// Lease acquisition timestamp.
    pub acquired_at: DateTime<Utc>,
}

/// Identification of an Invocation superseded by `cancel_in_progress`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupersededEntry {
    /// Superseded Invocation identifier.
    pub invocation_id: InvocationId,
    /// Superseded Flow Run identifier.
    pub flow_run_id: FlowRunId,
    /// Status the superseded item held prior to cancellation.
    pub prior_status: QueueItemStatus,
}

/// Outcome of transactional enqueue (`concurrency.group` runs before `max_queue_depth`).
#[derive(Debug, Clone)]
pub enum EnqueueOutcome {
    /// Enqueued durably as `queued`; lists any prior items superseded in the same transaction.
    Queued {
        /// Prior invocations cancelled in-place by `cancel_in_progress`.
        superseded: Vec<SupersededEntry>,
    },
    /// Rejected due to `max_queue_depth` and persisted as `rejected_capacity`.
    RejectedCapacity {
        /// Current queued depth that triggered rejection.
        queued_depth: u32,
    },
}

/// Parameters for durably enqueueing a new Invocation.
#[derive(Debug)]
pub struct EnqueueParams<'a> {
    /// Unique Invocation identifier.
    pub invocation_id: &'a InvocationId,
    /// Owning Flow Run identifier.
    pub flow_run_id: &'a FlowRunId,
    /// Owning Flow name.
    pub flow_name: &'a str,
    /// Priority tier (`Normal` or `Consult`).
    pub priority: PriorityTier,
    /// Optional concurrency group key.
    pub concurrency_key: Option<&'a str>,
    /// Concurrency conflict strategy.
    pub on_conflict: ConcurrencyConflict,
    /// Requested compute and scratch disk resources.
    pub resources: ResourceRequest,
    /// Maximum allowed queued depth before persisting `rejected_capacity`.
    pub max_queue_depth: u32,
    /// Serialized request payload JSON for crash recovery.
    pub payload_json: &'a str,
}

/// SQLite `busy_timeout` (`5s`) shared with the `StateStore` writers on `state/runtime.db`: long
/// enough to ride out a WAL checkpoint, short enough that a wedged writer surfaces as an error.
const QUEUE_DB_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// SQLite WAL repository storing `scheduler_queue` and `sandbox_leases` in `state/runtime.db`.
#[derive(Clone)]
pub struct SchedulerQueueStore {
    db_path: PathBuf,
    conn: Arc<Mutex<Connection>>,
}

impl Debug for SchedulerQueueStore {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SchedulerQueueStore")
            .field("db_path", &self.db_path)
            .finish_non_exhaustive()
    }
}

impl SchedulerQueueStore {
    /// Opens `state/runtime.db` in WAL mode and ensures scheduler tables exist.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if SQLite fails to open or apply the schema.
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self, SchedulerError> {
        let db_path = db_path.as_ref().to_path_buf();
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|err| SchedulerError::sqlite("failed opening queue db", err))?;

        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA foreign_keys=ON;",
        )
        .map_err(|err| SchedulerError::sqlite("failed configuring WAL", err))?;
        conn.busy_timeout(QUEUE_DB_BUSY_TIMEOUT)
            .map_err(|err| SchedulerError::sqlite("failed setting busy timeout", err))?;

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| SchedulerError::sqlite("BEGIN IMMEDIATE failed", err))?;
        tx.execute_batch(QUEUE_SCHEMA_SQL)
            .map_err(|err| SchedulerError::sqlite("schema migration failed", err))?;
        tx.commit()
            .map_err(|err| SchedulerError::sqlite("schema commit failed", err))?;

        Ok(Self {
            db_path,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Runs `op` against this store on tokio's blocking pool, so async callers never wait for
    /// SQLite (busy timeout, WAL checkpoint, slow disk) on a runtime worker thread.
    ///
    /// The connection mutex is taken only inside `op`, on the blocking thread. The operation runs
    /// to completion even if the returned future is dropped.
    ///
    /// # Errors
    ///
    /// Returns the error from `op`, or a shutting-down [`SchedulerError`] if the runtime cancelled
    /// the blocking task before it ran.
    ///
    /// # Panics
    ///
    /// Re-raises a panic from `op` on the calling task.
    pub(crate) async fn run_blocking<T, F>(&self, op: F) -> Result<T, SchedulerError>
    where
        F: FnOnce(&Self) -> Result<T, SchedulerError> + Send + 'static,
        T: Send + 'static,
    {
        let store = self.clone();
        match tokio::task::spawn_blocking(move || op(&store)).await {
            Ok(res) => res,
            Err(err) if err.is_panic() => std::panic::resume_unwind(err.into_panic()),
            Err(_cancelled) => Err(SchedulerError::shutting_down()),
        }
    }

    /// Atomically evaluates `concurrency.group` (`cancel_in_progress`) BEFORE checking
    /// `max_queue_depth`, persisting either `queued` or `rejected_capacity`.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if the SQLite transaction fails.
    pub fn enqueue(&self, params: &EnqueueParams<'_>) -> Result<EnqueueOutcome, SchedulerError> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;

        let now = Utc::now().to_rfc3339();
        let mut superseded = Vec::new();

        // 1. concurrency.group (`cancel_in_progress`) runs BEFORE `max_queue_depth` rejection!
        if params.on_conflict == ConcurrencyConflict::CancelInProgress
            && let Some(key) = params.concurrency_key
        {
            let mut stmt = tx
                .prepare(
                    "SELECT invocation_id, flow_run_id, status
                     FROM scheduler_queue
                     WHERE concurrency_key = ?1 AND status IN ('queued', 'preparing', 'running')",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![key], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })
                .map_err(db_err)?;

            for row in rows {
                let (inv_s, run_s, status_s) = row.map_err(db_err)?;
                let inv_id = inv_s
                    .parse::<InvocationId>()
                    .map_err(|e| SchedulerError::queue_db(e.to_string()))?;
                let run_id = run_s
                    .parse::<FlowRunId>()
                    .map_err(|e| SchedulerError::queue_db(e.to_string()))?;
                let prior_status =
                    QueueItemStatus::parse(&status_s).unwrap_or(QueueItemStatus::Queued);
                superseded.push(SupersededEntry {
                    invocation_id: inv_id,
                    flow_run_id: run_id,
                    prior_status,
                });
            }
            drop(stmt);

            if !superseded.is_empty() {
                tx.execute(
                    "UPDATE scheduler_queue
                     SET status = 'cancelled', updated_at = ?1
                     WHERE concurrency_key = ?2 AND status IN ('queued', 'preparing', 'running')",
                    params![now, key],
                )
                .map_err(db_err)?;
            }
        }

        // 2. Evaluate max_queue_depth against remaining `queued` entries.
        let queued_count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM scheduler_queue WHERE status = 'queued'",
                [],
                |row| row.get(0),
            )
            .map_err(db_err)?;
        let queued_u32 = u32::try_from(queued_count).unwrap_or(u32::MAX);

        let (status, outcome) = if queued_u32 >= params.max_queue_depth {
            (
                QueueItemStatus::RejectedCapacity,
                EnqueueOutcome::RejectedCapacity {
                    queued_depth: queued_u32,
                },
            )
        } else {
            (
                QueueItemStatus::Queued,
                EnqueueOutcome::Queued { superseded },
            )
        };

        let on_conflict_str = conflict_to_str(params.on_conflict);
        tx.execute(
            "INSERT INTO scheduler_queue (
                invocation_id, flow_run_id, flow_name, priority, concurrency_key,
                on_conflict, vcpus, memory_mib, scratch_disk_mib, status,
                infra_retries_used, enqueued_at, updated_at, payload_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0, ?11, ?11, ?12)",
            params![
                params.invocation_id.as_str(),
                params.flow_run_id.as_str(),
                params.flow_name,
                params.priority.as_str(),
                params.concurrency_key,
                on_conflict_str,
                params.resources.vcpus,
                i64::try_from(params.resources.memory_mib).unwrap_or(i64::MAX),
                i64::try_from(params.resources.scratch_disk_mib).unwrap_or(i64::MAX),
                status.as_str(),
                now,
                params.payload_json,
            ],
        )
        .map_err(db_err)?;

        tx.commit().map_err(db_err)?;
        Ok(outcome)
    }

    /// Updates a queue row's status and retry counter.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if SQLite update fails.
    pub fn update_status(
        &self,
        invocation_id: &InvocationId,
        status: QueueItemStatus,
        infra_retries_used: u32,
    ) -> Result<(), SchedulerError> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        let now = Utc::now().to_rfc3339();
        tx.execute(
            "UPDATE scheduler_queue
             SET status = ?1, infra_retries_used = ?2, updated_at = ?3
             WHERE invocation_id = ?4",
            params![
                status.as_str(),
                infra_retries_used,
                now,
                invocation_id.as_str(),
            ],
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Updates a queue row's status while keeping its stored `infra_retries_used` counter.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if SQLite update fails.
    pub fn update_status_keep_retries(
        &self,
        invocation_id: &InvocationId,
        status: QueueItemStatus,
    ) -> Result<(), SchedulerError> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE scheduler_queue SET status = ?1, updated_at = ?2 WHERE invocation_id = ?3",
            params![
                status.as_str(),
                Utc::now().to_rfc3339(),
                invocation_id.as_str()
            ],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Loads all `scheduler_queue` rows currently in any of `statuses`, ordered oldest first.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if querying SQLite fails.
    pub fn list_by_statuses(
        &self,
        statuses: &[QueueItemStatus],
    ) -> Result<Vec<DurableQueueRow>, SchedulerError> {
        if statuses.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT invocation_id, flow_run_id, flow_name, priority, concurrency_key,
                        on_conflict, vcpus, memory_mib, scratch_disk_mib, status,
                        infra_retries_used, enqueued_at, payload_json
                 FROM scheduler_queue
                 ORDER BY enqueued_at ASC, invocation_id ASC",
            )
            .map_err(db_err)?;

        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, u32>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, i64>(8)?,
                    row.get::<_, String>(9)?,
                    row.get::<_, u32>(10)?,
                    row.get::<_, String>(11)?,
                    row.get::<_, String>(12)?,
                ))
            })
            .map_err(db_err)?;

        let mut out = Vec::new();
        for row in rows {
            let (
                inv_s,
                run_s,
                flow_name,
                prio_s,
                concurrency_key,
                conflict_s,
                vcpus,
                mem,
                disk,
                raw_status,
                retries,
                enqueued_s,
                payload_json,
            ) = row.map_err(db_err)?;
            let status = QueueItemStatus::parse(&raw_status).ok_or_else(|| {
                SchedulerError::queue_db(format!("unknown status '{raw_status}'"))
            })?;
            if !statuses.contains(&status) {
                continue;
            }
            let enqueued_at = DateTime::parse_from_rfc3339(&enqueued_s)
                .map_err(|e| SchedulerError::queue_db(format!("invalid timestamp: {e}")))?
                .with_timezone(&Utc);
            out.push(DurableQueueRow {
                invocation_id: inv_s
                    .parse::<InvocationId>()
                    .map_err(|e| SchedulerError::queue_db(e.to_string()))?,
                flow_run_id: run_s
                    .parse::<FlowRunId>()
                    .map_err(|e| SchedulerError::queue_db(e.to_string()))?,
                flow_name,
                priority: PriorityTier::parse(&prio_s).unwrap_or(PriorityTier::Normal),
                concurrency_key,
                on_conflict: str_to_conflict(&conflict_s),
                resources: ResourceRequest {
                    vcpus,
                    memory_mib: u64::try_from(mem).unwrap_or(0),
                    scratch_disk_mib: u64::try_from(disk).unwrap_or(0),
                },
                status,
                infra_retries_used: retries,
                enqueued_at,
                payload_json,
            });
        }
        Ok(out)
    }

    /// Persists an active Sandbox lease row before spawning the VMM.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if inserting the lease fails.
    pub fn record_lease_acquired(&self, lease: &DurableLeaseRow) -> Result<(), SchedulerError> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        tx.execute(
            "INSERT OR REPLACE INTO sandbox_leases (
                sandbox_id, invocation_id, flow_run_id, sandbox_dir,
                vcpus, memory_mib, scratch_disk_mib, status, acquired_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'active', ?8)",
            params![
                lease.sandbox_id.as_str(),
                lease.invocation_id.as_str(),
                lease.flow_run_id.as_str(),
                lease.sandbox_dir.to_string_lossy().as_ref(),
                lease.resources.vcpus,
                i64::try_from(lease.resources.memory_mib).unwrap_or(i64::MAX),
                i64::try_from(lease.resources.scratch_disk_mib).unwrap_or(i64::MAX),
                lease.acquired_at.to_rfc3339(),
            ],
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Deletes a Sandbox lease row strictly after teardown and directory unlink complete.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if deleting the lease fails.
    pub fn delete_lease(&self, sandbox_id: &SandboxId) -> Result<(), SchedulerError> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        tx.execute(
            "DELETE FROM sandbox_leases WHERE sandbox_id = ?1",
            params![sandbox_id.as_str()],
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Lists all persisted active Sandbox leases (used by startup & periodic orphan reaping).
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if querying SQLite fails.
    pub fn list_leases(&self) -> Result<Vec<DurableLeaseRow>, SchedulerError> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT sandbox_id, invocation_id, flow_run_id, sandbox_dir,
                        vcpus, memory_mib, scratch_disk_mib, acquired_at
                 FROM sandbox_leases",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, u32>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, String>(7)?,
                ))
            })
            .map_err(db_err)?;

        let mut out = Vec::new();
        for row in rows {
            let (sbx_s, inv_s, run_s, dir_s, vcpus, mem, disk, acq_s) = row.map_err(db_err)?;
            let acquired_at = DateTime::parse_from_rfc3339(&acq_s)
                .map_err(|e| SchedulerError::queue_db(format!("invalid lease timestamp: {e}")))?
                .with_timezone(&Utc);
            out.push(DurableLeaseRow {
                sandbox_id: sbx_s
                    .parse::<SandboxId>()
                    .map_err(|e| SchedulerError::queue_db(e.to_string()))?,
                invocation_id: inv_s
                    .parse::<InvocationId>()
                    .map_err(|e| SchedulerError::queue_db(e.to_string()))?,
                flow_run_id: run_s
                    .parse::<FlowRunId>()
                    .map_err(|e| SchedulerError::queue_db(e.to_string()))?,
                sandbox_dir: PathBuf::from(dir_s),
                resources: ResourceRequest {
                    vcpus,
                    memory_mib: u64::try_from(mem).unwrap_or(0),
                    scratch_disk_mib: u64::try_from(disk).unwrap_or(0),
                },
                acquired_at,
            });
        }
        Ok(out)
    }
}

const fn conflict_to_str(conflict: ConcurrencyConflict) -> &'static str {
    match conflict {
        ConcurrencyConflict::CancelInProgress => "cancel_in_progress",
        ConcurrencyConflict::Queue => "queue",
        ConcurrencyConflict::Allow => "allow",
    }
}

fn str_to_conflict(raw: &str) -> ConcurrencyConflict {
    match raw {
        "cancel_in_progress" => ConcurrencyConflict::CancelInProgress,
        "queue" => ConcurrencyConflict::Queue,
        _ => ConcurrencyConflict::Allow,
    }
}

fn db_err(err: rusqlite::Error) -> SchedulerError {
    SchedulerError::sqlite("statement failed", err)
}
