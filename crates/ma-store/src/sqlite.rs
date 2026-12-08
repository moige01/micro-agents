//! SQLite WAL [`ma_core::traits::StateStore`] with a dedicated single-writer thread and read-only reader pool.

use std::fmt::{self, Debug, Formatter};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use ma_core::domain::{
    ActionListFilter, ActionRecord, ActionStatus, AlertRecord, ArtifactRecord, CursorRecord,
    DeadLetterRecord, FailureClass, FailureCode, FlowRunRecord, FlowRunStatus, InvocationLlmUsage,
    InvocationRecord, InvocationStatus, ListFilter, Page, PhaseTimings, TriggerEvent,
};
use ma_core::ids::{
    ActionId, AlertId, ArtifactId, BundleDigest, FlowRunId, InvocationId, ObjectKey, SandboxId,
    TriggerEventId,
};
use ma_core::traits::{StateStore, StoreError, SupersededGroup};
use parking_lot::Mutex;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};

/// Pending write commands buffered ahead of the single writer thread; when full, writers
/// wait asynchronously instead of growing memory without bound during a burst.
const WRITER_QUEUE_CAPACITY: usize = 1024;
/// Read-only connections served round-robin; WAL readers never block the writer, and four
/// covers the API, scheduler and flow engine reading concurrently.
const READER_POOL_SIZE: usize = 4;
/// Milliseconds a connection waits on a locked database before failing with `SQLITE_BUSY`;
/// covers WAL checkpoints and the migration transaction at startup.
const BUSY_TIMEOUT_MS: u32 = 5000;
const DEFAULT_PAGE_LIMIT: usize = 50;
const MAX_PAGE_LIMIT: usize = 200;

const SCHEMA_SQL: &str = r"
CREATE TABLE IF NOT EXISTS trigger_events (
    id TEXT PRIMARY KEY,
    trigger_name TEXT NOT NULL,
    connector TEXT NOT NULL,
    event_type TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    concurrency_key TEXT NOT NULL,
    provider_delivery_id TEXT UNIQUE,
    data_json TEXT NOT NULL,
    raw_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS flow_runs (
    id TEXT PRIMARY KEY,
    flow_name TEXT NOT NULL,
    bundle_digest TEXT NOT NULL,
    trigger_event_id TEXT,
    status TEXT NOT NULL,
    concurrency_key TEXT,
    input_json TEXT NOT NULL,
    output_json TEXT,
    failure_class TEXT,
    failure_code TEXT,
    error_message TEXT,
    trace_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_flow_runs_created ON flow_runs (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_flow_runs_concurrency ON flow_runs (concurrency_key, status);

CREATE TABLE IF NOT EXISTS invocations (
    id TEXT PRIMARY KEY,
    flow_run_id TEXT NOT NULL REFERENCES flow_runs(id),
    parent_invocation_id TEXT,
    step_id TEXT NOT NULL,
    agent_name TEXT NOT NULL,
    agent_version TEXT NOT NULL,
    sandbox_id TEXT,
    attempt INTEGER NOT NULL,
    status TEXT NOT NULL,
    input_json TEXT NOT NULL,
    output_json TEXT,
    exit_code INTEGER,
    signal INTEGER,
    failure_class TEXT,
    failure_code TEXT,
    error_message TEXT,
    phase_timings_json TEXT NOT NULL,
    diagnostic_bundle_key TEXT,
    llm_usage_json TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_invocations_flow_run ON invocations (flow_run_id, created_at ASC);

CREATE TABLE IF NOT EXISTS artifacts (
    id TEXT PRIMARY KEY,
    flow_run_id TEXT NOT NULL REFERENCES flow_runs(id),
    invocation_id TEXT NOT NULL REFERENCES invocations(id),
    path TEXT NOT NULL,
    object_key TEXT NOT NULL,
    content_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_artifacts_flow_run ON artifacts (flow_run_id, created_at ASC);

CREATE TABLE IF NOT EXISTS actions (
    id TEXT PRIMARY KEY,
    flow_run_id TEXT NOT NULL REFERENCES flow_runs(id),
    step_id TEXT NOT NULL,
    connector TEXT NOT NULL,
    capability TEXT NOT NULL,
    status TEXT NOT NULL,
    target_json TEXT NOT NULL,
    params_json TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    result_json TEXT,
    error_message TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_actions_created ON actions (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_actions_flow_run ON actions (flow_run_id, created_at ASC);

CREATE TABLE IF NOT EXISTS cursors (
    trigger_name TEXT NOT NULL,
    scope TEXT NOT NULL,
    cursor TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (trigger_name, scope)
);

CREATE TABLE IF NOT EXISTS dead_letters (
    id TEXT PRIMARY KEY,
    trigger_name TEXT NOT NULL,
    reason TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    replayed INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dead_letters_created ON dead_letters (created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    code TEXT NOT NULL,
    severity TEXT NOT NULL,
    message TEXT NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts (created_at DESC, id DESC);
";

#[derive(Debug, Serialize, Deserialize)]
struct PageCursor {
    created_at: String,
    id: String,
}

enum WriteCmd {
    InsertTriggerEventAndRuns {
        event: TriggerEvent,
        runs: Vec<FlowRunRecord>,
        supersede: Option<SupersededGroup>,
        reply: oneshot::Sender<Result<bool, StoreError>>,
    },
    InsertFlowRun {
        run: FlowRunRecord,
        reply: oneshot::Sender<Result<(), StoreError>>,
    },
    UpdateFlowRunStatus {
        id: FlowRunId,
        status: FlowRunStatus,
        output_json: Option<Value>,
        failure_class: Option<FailureClass>,
        failure_code: Option<FailureCode>,
        error_message: Option<String>,
        reply: oneshot::Sender<Result<(), StoreError>>,
    },
    UpsertInvocation {
        inv: Box<InvocationRecord>,
        reply: oneshot::Sender<Result<(), StoreError>>,
    },
    RecordArtifact {
        artifact: ArtifactRecord,
        reply: oneshot::Sender<Result<(), StoreError>>,
    },
    UpsertAction {
        action: ActionRecord,
        reply: oneshot::Sender<Result<(), StoreError>>,
    },
    TransitionAction {
        id: ActionId,
        expected: ActionStatus,
        next: ActionStatus,
        result_json: Option<Value>,
        error_message: Option<String>,
        reply: oneshot::Sender<Result<ActionRecord, StoreError>>,
    },
    CancelActionsForRun {
        flow_run_id: FlowRunId,
        reason: String,
        reply: oneshot::Sender<Result<u64, StoreError>>,
    },
    SetCursor {
        cursor: CursorRecord,
        reply: oneshot::Sender<Result<(), StoreError>>,
    },
    InsertDeadLetter {
        record: DeadLetterRecord,
        reply: oneshot::Sender<Result<(), StoreError>>,
    },
    MarkDeadLetterReplayed {
        id: String,
        reply: oneshot::Sender<Result<(), StoreError>>,
    },
    InsertAlert {
        alert: AlertRecord,
        reply: oneshot::Sender<Result<(), StoreError>>,
    },
    AckAlert {
        id: AlertId,
        reply: oneshot::Sender<Result<(), StoreError>>,
    },
}

struct Inner {
    db_path: PathBuf,
    writer_tx: mpsc::Sender<WriteCmd>,
    readers: Vec<Mutex<Connection>>,
    next_reader: AtomicUsize,
}

/// Authoritative SQLite WAL implementation of [`StateStore`].
#[derive(Clone)]
pub struct SqliteStateStore {
    inner: Arc<Inner>,
}

impl Debug for SqliteStateStore {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteStateStore")
            .field("db_path", &self.inner.db_path)
            .field("reader_pool_size", &self.inner.readers.len())
            .finish()
    }
}

impl SqliteStateStore {
    /// Opens or initializes `state/runtime.db` in WAL mode with a dedicated writer thread and
    /// read-only reader connection pool.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if directories cannot be created, SQLite fails to open, or schema
    /// migrations fail.
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let db_path = db_path.as_ref().to_path_buf();
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                StoreError::backend(format!(
                    "failed creating state directory '{}': {err}",
                    parent.display()
                ))
            })?;
        }

        let mut writer_conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|err| StoreError::backend(format!("failed opening SQLite writer: {err}")))?;

        writer_conn
            .execute_batch(
                "PRAGMA journal_mode=WAL;
                 PRAGMA synchronous=NORMAL;
                 PRAGMA foreign_keys=ON;",
            )
            .and_then(|()| writer_conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS.into())))
            .map_err(|err| StoreError::backend(format!("failed configuring SQLite WAL: {err}")))?;

        let tx = writer_conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| StoreError::backend(format!("failed migration transaction: {err}")))?;
        tx.execute_batch(SCHEMA_SQL)
            .map_err(|err| StoreError::backend(format!("failed applying SQLite schema: {err}")))?;
        // Idempotent migration for pre-existing databases lacking `llm_usage_json`.
        let has_llm_usage_col = tx
            .prepare("PRAGMA table_info(invocations)")
            .map_err(sql_err)?
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(sql_err)?
            .filter_map(Result::ok)
            .any(|name| name == "llm_usage_json");
        if !has_llm_usage_col {
            tx.execute_batch("ALTER TABLE invocations ADD COLUMN llm_usage_json TEXT;")
                .map_err(sql_err)?;
        }
        tx.commit().map_err(|err| {
            StoreError::backend(format!("failed committing SQLite schema: {err}"))
        })?;

        let mut readers = Vec::with_capacity(READER_POOL_SIZE);
        for _ in 0..READER_POOL_SIZE {
            let conn = Connection::open_with_flags(
                &db_path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(|err| StoreError::backend(format!("failed opening SQLite reader: {err}")))?;
            conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS.into()))
                .and_then(|()| conn.execute_batch("PRAGMA query_only=ON;"))
                .map_err(|err| {
                    StoreError::backend(format!("failed configuring SQLite reader: {err}"))
                })?;
            readers.push(Mutex::new(conn));
        }

        let (writer_tx, mut writer_rx) = mpsc::channel::<WriteCmd>(WRITER_QUEUE_CAPACITY);
        thread::Builder::new()
            .name("ma-sqlite-writer".to_owned())
            .spawn(move || writer_loop(&mut writer_conn, &mut writer_rx))
            .map_err(|err| StoreError::backend(format!("failed spawning writer thread: {err}")))?;

        Ok(Self {
            inner: Arc::new(Inner {
                db_path,
                writer_tx,
                readers,
                next_reader: AtomicUsize::new(0),
            }),
        })
    }

    /// Queries the active SQLite `journal_mode` pragma (expected `"wal"`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying SQLite fails.
    pub fn journal_mode(&self) -> Result<String, StoreError> {
        let idx = self.inner.next_reader.fetch_add(1, Ordering::Relaxed) % self.inner.readers.len();
        let conn = self.inner.readers[idx].lock();
        conn.query_row("PRAGMA journal_mode;", [], |row| row.get::<_, String>(0))
            .map_err(|err| StoreError::backend(format!("failed reading journal_mode: {err}")))
    }

    async fn run_read<T, F>(&self, op: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T, StoreError> + Send + 'static,
    {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || {
            let idx = inner.next_reader.fetch_add(1, Ordering::Relaxed) % inner.readers.len();
            let conn = inner.readers[idx].lock();
            op(&conn)
        })
        .await
        .map_err(|err| StoreError::backend(format!("reader blocking task failed: {err}")))?
    }

    async fn send_write<T>(
        &self,
        build: impl FnOnce(oneshot::Sender<Result<T, StoreError>>) -> WriteCmd,
    ) -> Result<T, StoreError> {
        let (tx, rx) = oneshot::channel();
        self.inner
            .writer_tx
            .send(build(tx))
            .await
            .map_err(|_closed| StoreError::backend("SQLite writer thread closed"))?;
        rx.await
            .map_err(|_dropped| StoreError::backend("SQLite writer dropped reply channel"))?
    }
}

#[async_trait]
impl StateStore for SqliteStateStore {
    async fn insert_trigger_event_and_runs(
        &self,
        event: TriggerEvent,
        runs: Vec<FlowRunRecord>,
        supersede: Option<SupersededGroup>,
    ) -> Result<bool, StoreError> {
        self.send_write(|reply| WriteCmd::InsertTriggerEventAndRuns {
            event,
            runs,
            supersede,
            reply,
        })
        .await
    }

    async fn insert_flow_run(&self, run: FlowRunRecord) -> Result<(), StoreError> {
        self.send_write(|reply| WriteCmd::InsertFlowRun { run, reply })
            .await
    }

    async fn get_flow_run(&self, id: &FlowRunId) -> Result<Option<FlowRunRecord>, StoreError> {
        let id_str = id.as_str().to_owned();
        self.run_read(move |conn| query_flow_run(conn, &id_str))
            .await
    }

    async fn list_flow_runs(&self, filter: ListFilter) -> Result<Page<FlowRunRecord>, StoreError> {
        self.run_read(move |conn| query_list_flow_runs(conn, &filter))
            .await
    }

    async fn update_flow_run_status(
        &self,
        id: &FlowRunId,
        status: FlowRunStatus,
        output_json: Option<Value>,
        failure_class: Option<FailureClass>,
        failure_code: Option<FailureCode>,
        error_message: Option<String>,
    ) -> Result<(), StoreError> {
        let id = id.clone();
        self.send_write(|reply| WriteCmd::UpdateFlowRunStatus {
            id,
            status,
            output_json,
            failure_class,
            failure_code,
            error_message,
            reply,
        })
        .await
    }

    async fn upsert_invocation(&self, inv: InvocationRecord) -> Result<(), StoreError> {
        self.send_write(|reply| WriteCmd::UpsertInvocation {
            inv: Box::new(inv),
            reply,
        })
        .await
    }

    async fn get_invocation(
        &self,
        id: &InvocationId,
    ) -> Result<Option<InvocationRecord>, StoreError> {
        let id_str = id.as_str().to_owned();
        self.run_read(move |conn| query_invocation(conn, &id_str))
            .await
    }

    async fn list_invocations_for_run(
        &self,
        flow_run_id: &FlowRunId,
    ) -> Result<Vec<InvocationRecord>, StoreError> {
        let run_id = flow_run_id.as_str().to_owned();
        self.run_read(move |conn| query_invocations_for_run(conn, &run_id))
            .await
    }

    async fn record_artifact(&self, artifact: ArtifactRecord) -> Result<(), StoreError> {
        self.send_write(|reply| WriteCmd::RecordArtifact { artifact, reply })
            .await
    }

    async fn get_artifact(&self, id: &ArtifactId) -> Result<Option<ArtifactRecord>, StoreError> {
        let id_str = id.as_str().to_owned();
        self.run_read(move |conn| query_artifact(conn, &id_str))
            .await
    }

    async fn list_artifacts_for_run(
        &self,
        flow_run_id: &FlowRunId,
    ) -> Result<Vec<ArtifactRecord>, StoreError> {
        let run_id = flow_run_id.as_str().to_owned();
        self.run_read(move |conn| query_artifacts_for_run(conn, &run_id))
            .await
    }

    async fn upsert_action(&self, action: ActionRecord) -> Result<(), StoreError> {
        self.send_write(|reply| WriteCmd::UpsertAction { action, reply })
            .await
    }

    async fn get_action(&self, id: &ActionId) -> Result<Option<ActionRecord>, StoreError> {
        let id_str = id.as_str().to_owned();
        self.run_read(move |conn| query_action(conn, &id_str)).await
    }

    async fn list_actions(
        &self,
        filter: ActionListFilter,
    ) -> Result<Page<ActionRecord>, StoreError> {
        self.run_read(move |conn| query_list_actions(conn, &filter))
            .await
    }

    async fn list_actions_for_run(
        &self,
        flow_run_id: &FlowRunId,
    ) -> Result<Vec<ActionRecord>, StoreError> {
        let run_id = flow_run_id.as_str().to_owned();
        self.run_read(move |conn| query_actions_for_run(conn, &run_id))
            .await
    }

    async fn transition_action(
        &self,
        id: &ActionId,
        expected: ActionStatus,
        next: ActionStatus,
        result_json: Option<Value>,
        error_message: Option<String>,
    ) -> Result<ActionRecord, StoreError> {
        let id = id.clone();
        self.send_write(|reply| WriteCmd::TransitionAction {
            id,
            expected,
            next,
            result_json,
            error_message,
            reply,
        })
        .await
    }

    async fn cancel_actions_for_run(
        &self,
        flow_run_id: &FlowRunId,
        reason: &str,
    ) -> Result<u64, StoreError> {
        let flow_run_id = flow_run_id.clone();
        let reason = reason.to_owned();
        self.send_write(|reply| WriteCmd::CancelActionsForRun {
            flow_run_id,
            reason,
            reply,
        })
        .await
    }

    async fn get_cursor(
        &self,
        trigger_name: &str,
        scope: &str,
    ) -> Result<Option<CursorRecord>, StoreError> {
        let t = trigger_name.to_owned();
        let s = scope.to_owned();
        self.run_read(move |conn| query_cursor(conn, &t, &s)).await
    }

    async fn set_cursor(&self, cursor: CursorRecord) -> Result<(), StoreError> {
        self.send_write(|reply| WriteCmd::SetCursor { cursor, reply })
            .await
    }

    async fn insert_dead_letter(&self, record: DeadLetterRecord) -> Result<(), StoreError> {
        self.send_write(|reply| WriteCmd::InsertDeadLetter { record, reply })
            .await
    }

    async fn list_dead_letters(
        &self,
        cursor: Option<String>,
        limit: usize,
    ) -> Result<Page<DeadLetterRecord>, StoreError> {
        self.run_read(move |conn| query_dead_letters(conn, cursor.as_deref(), limit))
            .await
    }

    async fn mark_dead_letter_replayed(&self, id: &str) -> Result<(), StoreError> {
        let id = id.to_owned();
        self.send_write(|reply| WriteCmd::MarkDeadLetterReplayed { id, reply })
            .await
    }

    async fn insert_alert(&self, alert: AlertRecord) -> Result<(), StoreError> {
        self.send_write(|reply| WriteCmd::InsertAlert { alert, reply })
            .await
    }

    async fn list_alerts(
        &self,
        cursor: Option<String>,
        limit: usize,
    ) -> Result<Page<AlertRecord>, StoreError> {
        self.run_read(move |conn| query_alerts(conn, cursor.as_deref(), limit))
            .await
    }

    async fn ack_alert(&self, id: &AlertId) -> Result<(), StoreError> {
        let id = id.clone();
        self.send_write(|reply| WriteCmd::AckAlert { id, reply })
            .await
    }

    async fn wal_size_bytes(&self) -> Result<u64, StoreError> {
        let mut wal_path = self.inner.db_path.as_os_str().to_os_string();
        wal_path.push("-wal");
        let path = PathBuf::from(wal_path);
        match fs::metadata(&path) {
            Ok(meta) => Ok(meta.len()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(err) => Err(StoreError::backend(format!(
                "failed reading WAL metadata: {err}"
            ))),
        }
    }
}

fn writer_loop(conn: &mut Connection, rx: &mut mpsc::Receiver<WriteCmd>) {
    while let Some(cmd) = rx.blocking_recv() {
        match cmd {
            WriteCmd::InsertTriggerEventAndRuns {
                event,
                runs,
                supersede,
                reply,
            } => {
                let res =
                    exec_insert_trigger_event_and_runs(conn, &event, &runs, supersede.as_ref());
                let _ = reply.send(res);
            }
            WriteCmd::InsertFlowRun { run, reply } => {
                let _ = reply.send(exec_insert_flow_run(conn, &run));
            }
            WriteCmd::UpdateFlowRunStatus {
                id,
                status,
                output_json,
                failure_class,
                failure_code,
                error_message,
                reply,
            } => {
                let res = exec_update_flow_run_status(
                    conn,
                    &id,
                    status,
                    output_json.as_ref(),
                    failure_class,
                    failure_code,
                    error_message.as_deref(),
                );
                let _ = reply.send(res);
            }
            WriteCmd::UpsertInvocation { inv, reply } => {
                let _ = reply.send(exec_upsert_invocation(conn, &inv));
            }
            WriteCmd::RecordArtifact { artifact, reply } => {
                let _ = reply.send(exec_record_artifact(conn, &artifact));
            }
            WriteCmd::UpsertAction { action, reply } => {
                let _ = reply.send(exec_upsert_action(conn, &action));
            }
            WriteCmd::TransitionAction {
                id,
                expected,
                next,
                result_json,
                error_message,
                reply,
            } => {
                let res = exec_transition_action(
                    conn,
                    &id,
                    expected,
                    next,
                    result_json.as_ref(),
                    error_message.as_deref(),
                );
                let _ = reply.send(res);
            }
            WriteCmd::CancelActionsForRun {
                flow_run_id,
                reason,
                reply,
            } => {
                let _ = reply.send(exec_cancel_actions_for_run(conn, &flow_run_id, &reason));
            }
            WriteCmd::SetCursor { cursor, reply } => {
                let _ = reply.send(exec_set_cursor(conn, &cursor));
            }
            WriteCmd::InsertDeadLetter { record, reply } => {
                let _ = reply.send(exec_insert_dead_letter(conn, &record));
            }
            WriteCmd::MarkDeadLetterReplayed { id, reply } => {
                let _ = reply.send(exec_mark_dead_letter_replayed(conn, &id));
            }
            WriteCmd::InsertAlert { alert, reply } => {
                let _ = reply.send(exec_insert_alert(conn, &alert));
            }
            WriteCmd::AckAlert { id, reply } => {
                let _ = reply.send(exec_ack_alert(conn, &id));
            }
        }
    }
}

fn with_immediate_tx<T>(
    conn: &mut Connection,
    op: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<T, StoreError>,
) -> Result<T, StoreError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|err| StoreError::backend(format!("BEGIN IMMEDIATE failed: {err}")))?;
    let result = op(&tx)?;
    tx.commit()
        .map_err(|err| StoreError::backend(format!("COMMIT failed: {err}")))?;
    Ok(result)
}

fn exec_insert_trigger_event_and_runs(
    conn: &mut Connection,
    event: &TriggerEvent,
    runs: &[FlowRunRecord],
    supersede: Option<&SupersededGroup>,
) -> Result<bool, StoreError> {
    with_immediate_tx(conn, |tx| {
        let dup_idem: Option<String> = tx
            .query_row(
                "SELECT id FROM trigger_events WHERE idempotency_key = ?1",
                params![event.idempotency_key],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_err)?;
        if dup_idem.is_some() {
            return Ok(false);
        }
        if let Some(delivery_id) = &event.provider_delivery_id {
            let dup_delivery: Option<String> = tx
                .query_row(
                    "SELECT id FROM trigger_events WHERE provider_delivery_id = ?1",
                    params![delivery_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql_err)?;
            if dup_delivery.is_some() {
                return Ok(false);
            }
        }

        tx.execute(
            "INSERT INTO trigger_events (
                id, trigger_name, connector, event_type, occurred_at,
                idempotency_key, concurrency_key, provider_delivery_id, data_json, raw_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                event.id.as_str(),
                event.trigger,
                event.connector,
                event.event_type,
                event.occurred_at.to_rfc3339(),
                event.idempotency_key,
                event.concurrency_key,
                event.provider_delivery_id,
                to_json_str(&event.data)?,
                to_json_str(&event.raw)?,
            ],
        )
        .map_err(sql_err)?;

        if let Some(group) = supersede {
            let now = Utc::now().to_rfc3339();
            tx.execute(
                "UPDATE actions
                 SET status = 'cancelled',
                     error_message = COALESCE(error_message, 'superseded by newer event in concurrency group'),
                     updated_at = ?1
                 WHERE flow_run_id IN (
                     SELECT id FROM flow_runs
                     WHERE concurrency_key = ?2
                       AND flow_name = ?3
                       AND status IN ('queued', 'running', 'waiting_approval')
                 )
                   AND status IN ('pending', 'waiting_approval')",
                params![now, group.concurrency_key, group.flow_name],
            )
            .map_err(sql_err)?;
            tx.execute(
                "UPDATE flow_runs
                 SET status = 'cancelled', failure_class = 'cancelled', failure_code = 'superseded',
                     finished_at = ?1
                 WHERE concurrency_key = ?2
                   AND flow_name = ?3
                   AND status IN ('queued', 'running', 'waiting_approval')",
                params![now, group.concurrency_key, group.flow_name],
            )
            .map_err(sql_err)?;
        }

        for run in runs {
            insert_flow_run_in_tx(tx, run)?;
        }

        Ok(true)
    })
}

fn exec_insert_flow_run(conn: &mut Connection, run: &FlowRunRecord) -> Result<(), StoreError> {
    with_immediate_tx(conn, |tx| insert_flow_run_in_tx(tx, run))
}

fn insert_flow_run_in_tx(
    tx: &rusqlite::Transaction<'_>,
    run: &FlowRunRecord,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO flow_runs (
            id, flow_name, bundle_digest, trigger_event_id, status, concurrency_key,
            input_json, output_json, failure_class, failure_code, error_message,
            trace_id, created_at, started_at, finished_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        params![
            run.id.as_str(),
            run.flow_name,
            run.bundle_digest.as_str(),
            run.trigger_event_id.as_ref().map(TriggerEventId::as_str),
            enum_to_str(run.status)?,
            run.concurrency_key,
            to_json_str(&run.input_json)?,
            run.output_json.as_ref().map(to_json_str).transpose()?,
            run.failure_class.map(enum_to_str).transpose()?,
            run.failure_code.map(enum_to_str).transpose()?,
            run.error_message,
            run.trace_id,
            run.created_at.to_rfc3339(),
            run.started_at.map(|t| t.to_rfc3339()),
            run.finished_at.map(|t| t.to_rfc3339()),
        ],
    )
    .map_err(sql_err)?;
    Ok(())
}

fn exec_update_flow_run_status(
    conn: &mut Connection,
    id: &FlowRunId,
    status: FlowRunStatus,
    output_json: Option<&Value>,
    failure_class: Option<FailureClass>,
    failure_code: Option<FailureCode>,
    error_message: Option<&str>,
) -> Result<(), StoreError> {
    with_immediate_tx(conn, |tx| {
        let now = Utc::now().to_rfc3339();
        let started = (status == FlowRunStatus::Running).then_some(now.as_str());
        let finished = status.is_terminal().then_some(now.as_str());
        let rows = tx
            .execute(
                "UPDATE flow_runs
                 SET status = ?1,
                     output_json = COALESCE(?2, output_json),
                     failure_class = COALESCE(?3, failure_class),
                     failure_code = COALESCE(?4, failure_code),
                     error_message = COALESCE(?5, error_message),
                     started_at = COALESCE(started_at, ?6),
                     finished_at = COALESCE(?7, finished_at)
                 WHERE id = ?8
                   AND (status = ?1
                        OR status NOT IN ('succeeded', 'failed', 'cancelled', 'rejected_capacity', 'interrupted')
                        OR (status = 'failed' AND ?1 = 'waiting_approval'))",
                params![
                    enum_to_str(status)?,
                    output_json.map(to_json_str).transpose()?,
                    failure_class.map(enum_to_str).transpose()?,
                    failure_code.map(enum_to_str).transpose()?,
                    error_message,
                    started,
                    finished,
                    id.as_str(),
                ],
            )
            .map_err(sql_err)?;
        if rows == 0 {
            let current: Option<String> = tx
                .query_row(
                    "SELECT status FROM flow_runs WHERE id = ?1",
                    params![id.as_str()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql_err)?;
            return match current {
                Some(current) => Err(StoreError::conflict(format!(
                    "flow run '{id}' is already terminal with status '{current}'; refusing transition to '{}'",
                    enum_to_str(status)?
                ))),
                None => Err(StoreError::not_found(format!("flow run '{id}'"))),
            };
        }
        if status == FlowRunStatus::Cancelled {
            let cancel_reason =
                error_message.unwrap_or("parent flow run was cancelled before action execution");
            tx.execute(
                "UPDATE actions
                 SET status = 'cancelled',
                     error_message = COALESCE(error_message, ?1),
                     updated_at = ?2
                 WHERE flow_run_id = ?3
                   AND status IN ('pending', 'waiting_approval')",
                params![cancel_reason, now, id.as_str()],
            )
            .map_err(sql_err)?;
        }
        Ok(())
    })
}

fn exec_upsert_invocation(conn: &mut Connection, inv: &InvocationRecord) -> Result<(), StoreError> {
    with_immediate_tx(conn, |tx| {
        tx.execute(
            "INSERT INTO invocations (
                id, flow_run_id, parent_invocation_id, step_id, agent_name, agent_version,
                sandbox_id, attempt, status, input_json, output_json, exit_code, signal,
                failure_class, failure_code, error_message, phase_timings_json,
                diagnostic_bundle_key, llm_usage_json, created_at, started_at, finished_at
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22
             )
             ON CONFLICT(id) DO UPDATE SET
                sandbox_id = excluded.sandbox_id,
                status = excluded.status,
                output_json = excluded.output_json,
                exit_code = excluded.exit_code,
                signal = excluded.signal,
                failure_class = excluded.failure_class,
                failure_code = excluded.failure_code,
                error_message = excluded.error_message,
                phase_timings_json = excluded.phase_timings_json,
                diagnostic_bundle_key = excluded.diagnostic_bundle_key,
                llm_usage_json = excluded.llm_usage_json,
                started_at = excluded.started_at,
                finished_at = excluded.finished_at",
            params![
                inv.id.as_str(),
                inv.flow_run_id.as_str(),
                inv.parent_invocation_id.as_ref().map(InvocationId::as_str),
                inv.step_id,
                inv.agent_name,
                inv.agent_version,
                inv.sandbox_id.as_ref().map(SandboxId::as_str),
                inv.attempt,
                enum_to_str(inv.status)?,
                to_json_str(&inv.input_json)?,
                inv.output_json.as_ref().map(to_json_str).transpose()?,
                inv.exit_code,
                inv.signal,
                inv.failure_class.map(enum_to_str).transpose()?,
                inv.failure_code.map(enum_to_str).transpose()?,
                inv.error_message,
                to_json_str(&inv.phase_timings)?,
                inv.diagnostic_bundle_key.as_ref().map(ObjectKey::as_str),
                inv.llm_usage.as_ref().map(to_json_str).transpose()?,
                inv.created_at.to_rfc3339(),
                inv.started_at.map(|t| t.to_rfc3339()),
                inv.finished_at.map(|t| t.to_rfc3339()),
            ],
        )
        .map_err(sql_err)?;
        Ok(())
    })
}

fn exec_record_artifact(
    conn: &mut Connection,
    artifact: &ArtifactRecord,
) -> Result<(), StoreError> {
    with_immediate_tx(conn, |tx| {
        let size_i64 = i64::try_from(artifact.size_bytes)
            .map_err(|_overflow| StoreError::invalid_input("artifact size exceeds i64"))?;
        tx.execute(
            "INSERT INTO artifacts (
                id, flow_run_id, invocation_id, path, object_key,
                content_type, size_bytes, sha256, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                artifact.id.as_str(),
                artifact.flow_run_id.as_str(),
                artifact.invocation_id.as_str(),
                artifact.path,
                artifact.object_key.as_str(),
                artifact.content_type,
                size_i64,
                artifact.sha256,
                artifact.created_at.to_rfc3339(),
            ],
        )
        .map_err(sql_err)?;
        Ok(())
    })
}

fn exec_upsert_action(conn: &mut Connection, action: &ActionRecord) -> Result<(), StoreError> {
    with_immediate_tx(conn, |tx| {
        tx.execute(
            "INSERT INTO actions (
                id, flow_run_id, step_id, connector, capability, status,
                target_json, params_json, idempotency_key, result_json,
                error_message, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(id) DO UPDATE SET
                status = excluded.status,
                result_json = excluded.result_json,
                error_message = excluded.error_message,
                updated_at = excluded.updated_at",
            params![
                action.id.as_str(),
                action.flow_run_id.as_str(),
                action.step_id,
                action.connector,
                action.capability,
                enum_to_str(action.status)?,
                to_json_str(&action.target_json)?,
                to_json_str(&action.params_json)?,
                action.idempotency_key,
                action.result_json.as_ref().map(to_json_str).transpose()?,
                action.error_message,
                action.created_at.to_rfc3339(),
                action.updated_at.to_rfc3339(),
            ],
        )
        .map_err(sql_err)?;
        Ok(())
    })
}

fn exec_transition_action(
    conn: &mut Connection,
    id: &ActionId,
    expected: ActionStatus,
    next: ActionStatus,
    result_json: Option<&Value>,
    error_message: Option<&str>,
) -> Result<ActionRecord, StoreError> {
    with_immediate_tx(conn, |tx| {
        let now = Utc::now().to_rfc3339();
        let rows = tx
            .execute(
                "UPDATE actions
                 SET status = ?1,
                     result_json = COALESCE(?2, result_json),
                     error_message = COALESCE(?3, error_message),
                     updated_at = ?4
                 WHERE id = ?5 AND status = ?6",
                params![
                    enum_to_str(next)?,
                    result_json.map(to_json_str).transpose()?,
                    error_message,
                    now,
                    id.as_str(),
                    enum_to_str(expected)?,
                ],
            )
            .map_err(sql_err)?;
        if rows == 0 {
            let exists: Option<String> = tx
                .query_row(
                    "SELECT status FROM actions WHERE id = ?1",
                    params![id.as_str()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql_err)?;
            return match exists {
                Some(current) => Err(StoreError::conflict(format!(
                    "action '{id}' is in status '{current}', expected '{}'",
                    enum_to_str(expected)?
                ))),
                None => Err(StoreError::not_found(format!("action '{id}'"))),
            };
        }

        tx.query_row(
            "SELECT id, flow_run_id, step_id, connector, capability, status,
                    target_json, params_json, idempotency_key, result_json,
                    error_message, created_at, updated_at
             FROM actions WHERE id = ?1",
            params![id.as_str()],
            parse_action_row,
        )
        .map_err(sql_err)?
    })
}

fn exec_cancel_actions_for_run(
    conn: &mut Connection,
    flow_run_id: &FlowRunId,
    reason: &str,
) -> Result<u64, StoreError> {
    with_immediate_tx(conn, |tx| {
        let now = Utc::now().to_rfc3339();
        let rows = tx
            .execute(
                "UPDATE actions
                 SET status = 'cancelled',
                     error_message = COALESCE(error_message, ?1),
                     updated_at = ?2
                 WHERE flow_run_id = ?3
                   AND status IN ('pending', 'waiting_approval')",
                params![reason, now, flow_run_id.as_str()],
            )
            .map_err(sql_err)?;
        Ok(u64::try_from(rows).unwrap_or(0))
    })
}

fn exec_set_cursor(conn: &mut Connection, cursor: &CursorRecord) -> Result<(), StoreError> {
    with_immediate_tx(conn, |tx| {
        tx.execute(
            "INSERT INTO cursors (trigger_name, scope, cursor, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(trigger_name, scope) DO UPDATE SET
                cursor = excluded.cursor,
                updated_at = excluded.updated_at",
            params![
                cursor.trigger_name,
                cursor.scope,
                cursor.cursor,
                cursor.updated_at.to_rfc3339(),
            ],
        )
        .map_err(sql_err)?;
        Ok(())
    })
}

fn exec_insert_dead_letter(
    conn: &mut Connection,
    record: &DeadLetterRecord,
) -> Result<(), StoreError> {
    with_immediate_tx(conn, |tx| {
        tx.execute(
            "INSERT INTO dead_letters (id, trigger_name, reason, payload_json, replayed, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                record.id,
                record.trigger_name,
                record.reason,
                to_json_str(&record.payload_json)?,
                i32::from(record.replayed),
                record.created_at.to_rfc3339(),
            ],
        )
        .map_err(sql_err)?;
        Ok(())
    })
}

fn exec_mark_dead_letter_replayed(conn: &mut Connection, id: &str) -> Result<(), StoreError> {
    with_immediate_tx(conn, |tx| {
        let rows = tx
            .execute(
                "UPDATE dead_letters SET replayed = 1 WHERE id = ?1",
                params![id],
            )
            .map_err(sql_err)?;
        if rows == 0 {
            return Err(StoreError::not_found(format!("dead letter '{id}'")));
        }
        Ok(())
    })
}

fn exec_insert_alert(conn: &mut Connection, alert: &AlertRecord) -> Result<(), StoreError> {
    with_immediate_tx(conn, |tx| {
        tx.execute(
            "INSERT INTO alerts (id, code, severity, message, acknowledged, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                alert.id.as_str(),
                alert.code,
                alert.severity,
                alert.message,
                i32::from(alert.acknowledged),
                alert.created_at.to_rfc3339(),
            ],
        )
        .map_err(sql_err)?;
        Ok(())
    })
}

fn exec_ack_alert(conn: &mut Connection, id: &AlertId) -> Result<(), StoreError> {
    with_immediate_tx(conn, |tx| {
        let rows = tx
            .execute(
                "UPDATE alerts SET acknowledged = 1 WHERE id = ?1",
                params![id.as_str()],
            )
            .map_err(sql_err)?;
        if rows == 0 {
            return Err(StoreError::not_found(format!("alert '{id}'")));
        }
        Ok(())
    })
}

fn query_flow_run(conn: &Connection, id: &str) -> Result<Option<FlowRunRecord>, StoreError> {
    conn.query_row(
        "SELECT id, flow_name, bundle_digest, trigger_event_id, status, concurrency_key,
                input_json, output_json, failure_class, failure_code, error_message,
                trace_id, created_at, started_at, finished_at
         FROM flow_runs WHERE id = ?1",
        params![id],
        parse_flow_run_row,
    )
    .optional()
    .map_err(sql_err)?
    .transpose()
}

fn query_list_flow_runs(
    conn: &Connection,
    filter: &ListFilter,
) -> Result<Page<FlowRunRecord>, StoreError> {
    let limit = clamp_limit(filter.limit);
    let fetch_limit = i64::try_from(limit + 1).unwrap_or(i64::MAX);
    let cursor = filter.cursor.as_deref().map(decode_cursor).transpose()?;
    let status_str = filter.status.map(enum_to_str).transpose()?;

    let mut stmt = conn
        .prepare(
            "SELECT id, flow_name, bundle_digest, trigger_event_id, status, concurrency_key,
                    input_json, output_json, failure_class, failure_code, error_message,
                    trace_id, created_at, started_at, finished_at
             FROM flow_runs
             WHERE (?1 IS NULL OR flow_name = ?1)
               AND (?2 IS NULL OR status = ?2)
               AND (?3 IS NULL OR (created_at < ?3 OR (created_at = ?3 AND id < ?4)))
             ORDER BY created_at DESC, id DESC
             LIMIT ?5",
        )
        .map_err(sql_err)?;

    let cursor_ts = cursor.as_ref().map(|c| c.created_at.as_str());
    let cursor_id = cursor.as_ref().map(|c| c.id.as_str());
    let rows = stmt
        .query_map(
            params![
                filter.flow_name.as_deref(),
                status_str.as_deref(),
                cursor_ts,
                cursor_id,
                fetch_limit,
            ],
            parse_flow_run_row,
        )
        .map_err(sql_err)?;

    let mut items = Vec::with_capacity(limit + 1);
    for row in rows {
        items.push(row.map_err(sql_err)??);
    }

    let next_cursor = if items.len() > limit {
        items.truncate(limit);
        items.last().map(|last| {
            encode_cursor(&PageCursor {
                created_at: last.created_at.to_rfc3339(),
                id: last.id.as_str().to_owned(),
            })
        })
    } else {
        None
    };

    Ok(Page { items, next_cursor })
}

fn query_invocation(conn: &Connection, id: &str) -> Result<Option<InvocationRecord>, StoreError> {
    conn.query_row(
        "SELECT id, flow_run_id, parent_invocation_id, step_id, agent_name, agent_version,
                sandbox_id, attempt, status, input_json, output_json, exit_code, signal,
                failure_class, failure_code, error_message, phase_timings_json,
                diagnostic_bundle_key, llm_usage_json, created_at, started_at, finished_at
         FROM invocations WHERE id = ?1",
        params![id],
        parse_invocation_row,
    )
    .optional()
    .map_err(sql_err)?
    .transpose()
}

fn query_invocations_for_run(
    conn: &Connection,
    flow_run_id: &str,
) -> Result<Vec<InvocationRecord>, StoreError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, flow_run_id, parent_invocation_id, step_id, agent_name, agent_version,
                    sandbox_id, attempt, status, input_json, output_json, exit_code, signal,
                    failure_class, failure_code, error_message, phase_timings_json,
                    diagnostic_bundle_key, llm_usage_json, created_at, started_at, finished_at
             FROM invocations WHERE flow_run_id = ?1 ORDER BY created_at ASC, id ASC",
        )
        .map_err(sql_err)?;
    let rows = stmt
        .query_map(params![flow_run_id], parse_invocation_row)
        .map_err(sql_err)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(sql_err)??);
    }
    Ok(out)
}

fn query_artifact(conn: &Connection, id: &str) -> Result<Option<ArtifactRecord>, StoreError> {
    conn.query_row(
        "SELECT id, flow_run_id, invocation_id, path, object_key,
                content_type, size_bytes, sha256, created_at
         FROM artifacts WHERE id = ?1",
        params![id],
        parse_artifact_row,
    )
    .optional()
    .map_err(sql_err)?
    .transpose()
}

fn query_artifacts_for_run(
    conn: &Connection,
    flow_run_id: &str,
) -> Result<Vec<ArtifactRecord>, StoreError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, flow_run_id, invocation_id, path, object_key,
                    content_type, size_bytes, sha256, created_at
             FROM artifacts WHERE flow_run_id = ?1 ORDER BY created_at ASC, id ASC",
        )
        .map_err(sql_err)?;
    let rows = stmt
        .query_map(params![flow_run_id], parse_artifact_row)
        .map_err(sql_err)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(sql_err)??);
    }
    Ok(out)
}

fn query_action(conn: &Connection, id: &str) -> Result<Option<ActionRecord>, StoreError> {
    conn.query_row(
        "SELECT id, flow_run_id, step_id, connector, capability, status,
                target_json, params_json, idempotency_key, result_json,
                error_message, created_at, updated_at
         FROM actions WHERE id = ?1",
        params![id],
        parse_action_row,
    )
    .optional()
    .map_err(sql_err)?
    .transpose()
}

fn query_list_actions(
    conn: &Connection,
    filter: &ActionListFilter,
) -> Result<Page<ActionRecord>, StoreError> {
    let limit = clamp_limit(filter.limit);
    let fetch_limit = i64::try_from(limit + 1).unwrap_or(i64::MAX);
    let cursor = filter.cursor.as_deref().map(decode_cursor).transpose()?;
    let status_str = filter.status.map(enum_to_str).transpose()?;
    let run_id_str = filter.flow_run_id.as_ref().map(FlowRunId::as_str);

    let mut stmt = conn
        .prepare(
            "SELECT id, flow_run_id, step_id, connector, capability, status,
                    target_json, params_json, idempotency_key, result_json,
                    error_message, created_at, updated_at
             FROM actions
             WHERE (?1 IS NULL OR status = ?1)
               AND (?2 IS NULL OR flow_run_id = ?2)
               AND (?3 IS NULL OR (created_at < ?3 OR (created_at = ?3 AND id < ?4)))
             ORDER BY created_at DESC, id DESC
             LIMIT ?5",
        )
        .map_err(sql_err)?;

    let cursor_ts = cursor.as_ref().map(|c| c.created_at.as_str());
    let cursor_id = cursor.as_ref().map(|c| c.id.as_str());
    let rows = stmt
        .query_map(
            params![
                status_str.as_deref(),
                run_id_str,
                cursor_ts,
                cursor_id,
                fetch_limit,
            ],
            parse_action_row,
        )
        .map_err(sql_err)?;

    let mut items = Vec::with_capacity(limit + 1);
    for row in rows {
        items.push(row.map_err(sql_err)??);
    }

    let next_cursor = if items.len() > limit {
        items.truncate(limit);
        items.last().map(|last| {
            encode_cursor(&PageCursor {
                created_at: last.created_at.to_rfc3339(),
                id: last.id.as_str().to_owned(),
            })
        })
    } else {
        None
    };

    Ok(Page { items, next_cursor })
}

fn query_actions_for_run(
    conn: &Connection,
    flow_run_id: &str,
) -> Result<Vec<ActionRecord>, StoreError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, flow_run_id, step_id, connector, capability, status,
                    target_json, params_json, idempotency_key, result_json,
                    error_message, created_at, updated_at
             FROM actions WHERE flow_run_id = ?1 ORDER BY created_at ASC, id ASC",
        )
        .map_err(sql_err)?;
    let rows = stmt
        .query_map(params![flow_run_id], parse_action_row)
        .map_err(sql_err)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(sql_err)??);
    }
    Ok(out)
}

fn query_cursor(
    conn: &Connection,
    trigger_name: &str,
    scope: &str,
) -> Result<Option<CursorRecord>, StoreError> {
    conn.query_row(
        "SELECT trigger_name, scope, cursor, updated_at
         FROM cursors WHERE trigger_name = ?1 AND scope = ?2",
        params![trigger_name, scope],
        |row| {
            let trigger_name: String = row.get(0)?;
            let scope: String = row.get(1)?;
            let cursor: String = row.get(2)?;
            let updated_at: String = row.get(3)?;
            Ok(parse_dt(&updated_at).map(|dt| CursorRecord {
                trigger_name,
                scope,
                cursor,
                updated_at: dt,
            }))
        },
    )
    .optional()
    .map_err(sql_err)?
    .transpose()
}

fn query_dead_letters(
    conn: &Connection,
    cursor_str: Option<&str>,
    limit: usize,
) -> Result<Page<DeadLetterRecord>, StoreError> {
    let limit = clamp_limit(limit);
    let fetch_limit = i64::try_from(limit + 1).unwrap_or(i64::MAX);
    let cursor = cursor_str.map(decode_cursor).transpose()?;
    let mut stmt = conn
        .prepare(
            "SELECT id, trigger_name, reason, payload_json, replayed, created_at
             FROM dead_letters
             WHERE (?1 IS NULL OR (created_at < ?1 OR (created_at = ?1 AND id < ?2)))
             ORDER BY created_at DESC, id DESC
             LIMIT ?3",
        )
        .map_err(sql_err)?;
    let rows = stmt
        .query_map(
            params![
                cursor.as_ref().map(|c| c.created_at.as_str()),
                cursor.as_ref().map(|c| c.id.as_str()),
                fetch_limit,
            ],
            |row| {
                let id: String = row.get(0)?;
                let trigger_name: String = row.get(1)?;
                let reason: String = row.get(2)?;
                let payload_str: String = row.get(3)?;
                let replayed: i32 = row.get(4)?;
                let created_str: String = row.get(5)?;
                Ok((|| -> Result<DeadLetterRecord, StoreError> {
                    Ok(DeadLetterRecord {
                        id,
                        trigger_name,
                        reason,
                        payload_json: from_json_str(&payload_str)?,
                        replayed: replayed != 0,
                        created_at: parse_dt(&created_str)?,
                    })
                })())
            },
        )
        .map_err(sql_err)?;
    let mut items = Vec::with_capacity(limit + 1);
    for row in rows {
        items.push(row.map_err(sql_err)??);
    }
    let next_cursor = if items.len() > limit {
        items.truncate(limit);
        items.last().map(|last| {
            encode_cursor(&PageCursor {
                created_at: last.created_at.to_rfc3339(),
                id: last.id.clone(),
            })
        })
    } else {
        None
    };
    Ok(Page { items, next_cursor })
}

fn query_alerts(
    conn: &Connection,
    cursor_str: Option<&str>,
    limit: usize,
) -> Result<Page<AlertRecord>, StoreError> {
    let limit = clamp_limit(limit);
    let fetch_limit = i64::try_from(limit + 1).unwrap_or(i64::MAX);
    let cursor = cursor_str.map(decode_cursor).transpose()?;
    let mut stmt = conn
        .prepare(
            "SELECT id, code, severity, message, acknowledged, created_at
             FROM alerts
             WHERE (?1 IS NULL OR (created_at < ?1 OR (created_at = ?1 AND id < ?2)))
             ORDER BY created_at DESC, id DESC
             LIMIT ?3",
        )
        .map_err(sql_err)?;
    let rows = stmt
        .query_map(
            params![
                cursor.as_ref().map(|c| c.created_at.as_str()),
                cursor.as_ref().map(|c| c.id.as_str()),
                fetch_limit,
            ],
            |row| {
                let id_str: String = row.get(0)?;
                let code: String = row.get(1)?;
                let severity: String = row.get(2)?;
                let message: String = row.get(3)?;
                let ack: i32 = row.get(4)?;
                let created_str: String = row.get(5)?;
                Ok((|| -> Result<AlertRecord, StoreError> {
                    Ok(AlertRecord {
                        id: parse_id(&id_str)?,
                        code,
                        severity,
                        message,
                        acknowledged: ack != 0,
                        created_at: parse_dt(&created_str)?,
                    })
                })())
            },
        )
        .map_err(sql_err)?;
    let mut items = Vec::with_capacity(limit + 1);
    for row in rows {
        items.push(row.map_err(sql_err)??);
    }
    let next_cursor = if items.len() > limit {
        items.truncate(limit);
        items.last().map(|last| {
            encode_cursor(&PageCursor {
                created_at: last.created_at.to_rfc3339(),
                id: last.id.as_str().to_owned(),
            })
        })
    } else {
        None
    };
    Ok(Page { items, next_cursor })
}

fn parse_flow_run_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<FlowRunRecord, StoreError>> {
    let id: String = row.get(0)?;
    let flow_name: String = row.get(1)?;
    let digest: String = row.get(2)?;
    let trigger_event_id: Option<String> = row.get(3)?;
    let status: String = row.get(4)?;
    let concurrency_key: Option<String> = row.get(5)?;
    let input_json: String = row.get(6)?;
    let output_json: Option<String> = row.get(7)?;
    let failure_class: Option<String> = row.get(8)?;
    let failure_code: Option<String> = row.get(9)?;
    let error_message: Option<String> = row.get(10)?;
    let trace_id: String = row.get(11)?;
    let created_at: String = row.get(12)?;
    let started_at: Option<String> = row.get(13)?;
    let finished_at: Option<String> = row.get(14)?;

    Ok((|| -> Result<FlowRunRecord, StoreError> {
        Ok(FlowRunRecord {
            id: parse_id(&id)?,
            flow_name,
            bundle_digest: parse_id::<BundleDigest>(&digest)?,
            trigger_event_id: trigger_event_id.as_deref().map(parse_id).transpose()?,
            status: str_to_enum(&status)?,
            concurrency_key,
            input_json: from_json_str(&input_json)?,
            output_json: output_json.as_deref().map(from_json_str).transpose()?,
            failure_class: failure_class.as_deref().map(str_to_enum).transpose()?,
            failure_code: failure_code.as_deref().map(str_to_enum).transpose()?,
            error_message,
            trace_id,
            created_at: parse_dt(&created_at)?,
            started_at: started_at.as_deref().map(parse_dt).transpose()?,
            finished_at: finished_at.as_deref().map(parse_dt).transpose()?,
        })
    })())
}

fn parse_invocation_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<InvocationRecord, StoreError>> {
    let id: String = row.get(0)?;
    let flow_run_id: String = row.get(1)?;
    let parent_id: Option<String> = row.get(2)?;
    let step_id: String = row.get(3)?;
    let agent_name: String = row.get(4)?;
    let agent_version: String = row.get(5)?;
    let sandbox_id: Option<String> = row.get(6)?;
    let attempt: u32 = row.get(7)?;
    let status: String = row.get(8)?;
    let input_json: String = row.get(9)?;
    let output_json: Option<String> = row.get(10)?;
    let exit_code: Option<i32> = row.get(11)?;
    let signal: Option<i32> = row.get(12)?;
    let failure_class: Option<String> = row.get(13)?;
    let failure_code: Option<String> = row.get(14)?;
    let error_message: Option<String> = row.get(15)?;
    let timings_json: String = row.get(16)?;
    let diag_key: Option<String> = row.get(17)?;
    let llm_usage_json: Option<String> = row.get(18)?;
    let created_at: String = row.get(19)?;
    let started_at: Option<String> = row.get(20)?;
    let finished_at: Option<String> = row.get(21)?;

    Ok((|| -> Result<InvocationRecord, StoreError> {
        Ok(InvocationRecord {
            id: parse_id(&id)?,
            flow_run_id: parse_id(&flow_run_id)?,
            parent_invocation_id: parent_id.as_deref().map(parse_id).transpose()?,
            step_id,
            agent_name,
            agent_version,
            sandbox_id: sandbox_id.as_deref().map(parse_id).transpose()?,
            attempt,
            status: str_to_enum::<InvocationStatus>(&status)?,
            input_json: from_json_str(&input_json)?,
            output_json: output_json.as_deref().map(from_json_str).transpose()?,
            exit_code,
            signal,
            failure_class: failure_class.as_deref().map(str_to_enum).transpose()?,
            failure_code: failure_code.as_deref().map(str_to_enum).transpose()?,
            error_message,
            phase_timings: from_json_str::<PhaseTimings>(&timings_json)?,
            diagnostic_bundle_key: diag_key.as_deref().map(parse_id).transpose()?,
            llm_usage: llm_usage_json
                .as_deref()
                .map(from_json_str::<InvocationLlmUsage>)
                .transpose()?,
            created_at: parse_dt(&created_at)?,
            started_at: started_at.as_deref().map(parse_dt).transpose()?,
            finished_at: finished_at.as_deref().map(parse_dt).transpose()?,
        })
    })())
}

fn parse_artifact_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<ArtifactRecord, StoreError>> {
    let id: String = row.get(0)?;
    let flow_run_id: String = row.get(1)?;
    let invocation_id: String = row.get(2)?;
    let path: String = row.get(3)?;
    let object_key: String = row.get(4)?;
    let content_type: String = row.get(5)?;
    let size_bytes: i64 = row.get(6)?;
    let sha256: String = row.get(7)?;
    let created_at: String = row.get(8)?;

    Ok((|| -> Result<ArtifactRecord, StoreError> {
        let size_u64 = u64::try_from(size_bytes)
            .map_err(|_neg| StoreError::backend("negative artifact size in SQLite"))?;
        Ok(ArtifactRecord {
            id: parse_id(&id)?,
            flow_run_id: parse_id(&flow_run_id)?,
            invocation_id: parse_id(&invocation_id)?,
            path,
            object_key: parse_id(&object_key)?,
            content_type,
            size_bytes: size_u64,
            sha256,
            created_at: parse_dt(&created_at)?,
        })
    })())
}

fn parse_action_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<ActionRecord, StoreError>> {
    let id: String = row.get(0)?;
    let flow_run_id: String = row.get(1)?;
    let step_id: String = row.get(2)?;
    let connector: String = row.get(3)?;
    let capability: String = row.get(4)?;
    let status: String = row.get(5)?;
    let target_json: String = row.get(6)?;
    let params_json: String = row.get(7)?;
    let idempotency_key: String = row.get(8)?;
    let result_json: Option<String> = row.get(9)?;
    let error_message: Option<String> = row.get(10)?;
    let created_at: String = row.get(11)?;
    let updated_at: String = row.get(12)?;

    Ok((|| -> Result<ActionRecord, StoreError> {
        Ok(ActionRecord {
            id: parse_id(&id)?,
            flow_run_id: parse_id(&flow_run_id)?,
            step_id,
            connector,
            capability,
            status: str_to_enum(&status)?,
            target_json: from_json_str(&target_json)?,
            params_json: from_json_str(&params_json)?,
            idempotency_key,
            result_json: result_json.as_deref().map(from_json_str).transpose()?,
            error_message,
            created_at: parse_dt(&created_at)?,
            updated_at: parse_dt(&updated_at)?,
        })
    })())
}

fn clamp_limit(limit: usize) -> usize {
    if limit == 0 {
        DEFAULT_PAGE_LIMIT
    } else {
        limit.min(MAX_PAGE_LIMIT)
    }
}

fn encode_cursor(cursor: &PageCursor) -> String {
    let json = serde_json::to_vec(cursor).unwrap_or_default();
    URL_SAFE_NO_PAD.encode(json)
}

fn decode_cursor(raw: &str) -> Result<PageCursor, StoreError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|err| StoreError::invalid_input(format!("invalid pagination cursor: {err}")))?;
    serde_json::from_slice(&bytes)
        .map_err(|err| StoreError::invalid_input(format!("malformed pagination cursor: {err}")))
}

fn sql_err(err: rusqlite::Error) -> StoreError {
    StoreError::backend(format!("SQLite error: {err}")).with_source(err)
}

fn to_json_str<T: Serialize>(value: &T) -> Result<String, StoreError> {
    serde_json::to_string(value)
        .map_err(|err| StoreError::backend(format!("JSON encode error: {err}")))
}

fn from_json_str<T: for<'de> Deserialize<'de>>(raw: &str) -> Result<T, StoreError> {
    serde_json::from_str(raw)
        .map_err(|err| StoreError::backend(format!("JSON decode error: {err}")))
}

fn enum_to_str<T: Serialize>(val: T) -> Result<String, StoreError> {
    let s = serde_json::to_value(val)
        .map_err(|err| StoreError::backend(format!("enum encode error: {err}")))?;
    s.as_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| StoreError::backend("expected string enum serialization"))
}

fn str_to_enum<T: for<'de> Deserialize<'de>>(raw: &str) -> Result<T, StoreError> {
    serde_json::from_value(Value::String(raw.to_owned()))
        .map_err(|err| StoreError::backend(format!("enum decode error for '{raw}': {err}")))
}

fn parse_dt(raw: &str) -> Result<DateTime<Utc>, StoreError> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|err| StoreError::backend(format!("invalid timestamp '{raw}': {err}")))
}

fn parse_id<T>(raw: &str) -> Result<T, StoreError>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    raw.parse::<T>()
        .map_err(|err| StoreError::backend(format!("corrupt identifier '{raw}': {err}")))
}
