//! Weekly SQLite WAL [`ma_core::traits::AuditStore`] (`telemetry/audit_YYYY-Www.db`),
//! secret/sentinel redaction, O(1) TTL shard expiry, and per-Invocation JSONL Artifact archiving.

use std::collections::HashMap;
use std::fmt::{self, Debug, Formatter};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use chrono::{DateTime, NaiveDate, TimeZone, Utc, Weekday};
use ma_core::domain::{Page, scrub_sentinel_tokens};
use ma_core::ids::{FlowRunId, InvocationId, ObjectKey};
use ma_core::traits::{AuditEntry, AuditError, AuditFilter, AuditStore, ObjectMeta, ObjectStore};
use parking_lot::{Mutex, RwLock};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;
use ulid::Ulid;

use crate::ProxyError;

/// Default retention TTL for weekly egress audit shards in days (`30d`).
pub const DEFAULT_AUDIT_TTL_DAYS: u32 = 30;

/// Maximum number of weekly SQLite shards queried via Rust fan-out per query (never `ATTACH`).
pub const MAX_QUERY_SHARDS: usize = 2;

/// Pending rows the writer thread accepts before `record` reports backpressure; a few seconds of
/// peak egress across all Sandboxes.
const WRITER_CHANNEL_CAPACITY: usize = 4096;
/// Rows committed per SQLite transaction; bounds how long the shard write lock is held.
const MAX_BATCH_ROWS: usize = 500;
/// Longest a recorded row waits before the writer commits a partial batch.
const BATCH_FLUSH_INTERVAL: Duration = Duration::from_millis(250);
/// Page size for audit queries that do not set `limit`.
const DEFAULT_PAGE_LIMIT: usize = 50;
/// Largest page an audit query may request, keeping one response bounded in memory.
const MAX_PAGE_LIMIT: usize = 200;
/// Routine (denied, non-exfiltration) entries kept per Invocation in the JSONL artifact buffer.
///
/// A Sandbox looping on denied hosts must not grow host memory without bound; entries past the
/// cap are counted and reported in the artifact's `truncated` trailer line.
const MAX_INVOCATION_AUDIT_ENTRIES: usize = 10_000;
/// Priority (allowed or `sentinel_exfiltration`) entries kept per Invocation, counted separately
/// so a denial flood cannot evict them.
const MAX_PRIORITY_AUDIT_ENTRIES: usize = 10_000;

const AUDIT_SCHEMA_SQL: &str = r"
CREATE TABLE IF NOT EXISTS egress_audit (
    id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    flow_run_id TEXT NOT NULL,
    invocation_id TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    method TEXT,
    decision TEXT NOT NULL,
    reason TEXT,
    bytes_sent INTEGER NOT NULL,
    bytes_received INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_egress_audit_ts ON egress_audit (timestamp DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_egress_audit_flow_run ON egress_audit (flow_run_id, timestamp DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_egress_audit_invocation ON egress_audit (invocation_id, timestamp DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_egress_audit_decision ON egress_audit (decision, timestamp DESC, id DESC);
";

/// Computes the canonical weekly SQLite shard filename (`audit_YYYY-Www.db`) for `ts`.
#[must_use]
pub fn weekly_shard_filename(ts: DateTime<Utc>) -> String {
    format!("audit_{}.db", ts.format("%G-W%V"))
}

/// Redacts all `ma_sec_*` Sentinel Tokens and any extra raw secret values from an [`AuditEntry`].
#[must_use]
pub fn redact_audit_entry(mut entry: AuditEntry, extra_secrets: &[String]) -> AuditEntry {
    entry.host = redact_text(&entry.host, extra_secrets);
    if let Some(method) = entry.method {
        entry.method = Some(redact_text(&method, extra_secrets));
    }
    if let Some(reason) = entry.reason {
        entry.reason = Some(redact_text(&reason, extra_secrets));
    }
    entry
}

fn redact_text(input: &str, extra_secrets: &[String]) -> String {
    let mut scrubbed = scrub_sentinel_tokens(input);
    for secret in extra_secrets {
        if !secret.is_empty() && scrubbed.contains(secret.as_str()) {
            scrubbed = scrubbed.replace(secret.as_str(), "[REDACTED_SECRET]");
        }
    }
    scrubbed
}

enum WriterCmd {
    Record(AuditEntry),
    Flush(oneshot::Sender<Result<(), AuditError>>),
    CloseShards {
        filenames: Vec<String>,
        reply: oneshot::Sender<()>,
    },
    Shutdown,
}

/// Weekly-sharded SQLite WAL [`AuditStore`] with a non-blocking bounded MPSC batch writer
/// and O(1) `unlink()` TTL shard expiry.
pub struct SqliteAuditStore {
    telemetry_dir: PathBuf,
    tx: SyncSender<WriterCmd>,
    redaction_secrets: Arc<RwLock<Vec<String>>>,
    dropped_entries: Arc<AtomicU64>,
    writer_handle: Mutex<Option<JoinHandle<()>>>,
}

impl Debug for SqliteAuditStore {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteAuditStore")
            .field("telemetry_dir", &self.telemetry_dir)
            .field(
                "dropped_entries",
                &self.dropped_entries.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl Drop for SqliteAuditStore {
    fn drop(&mut self) {
        let _ = self.tx.send(WriterCmd::Shutdown);
        if let Some(handle) = self.writer_handle.lock().take() {
            let _ = handle.join();
        }
    }
}

impl SqliteAuditStore {
    /// Opens or initializes a weekly-sharded [`SqliteAuditStore`] under `telemetry_dir`.
    ///
    /// # Errors
    ///
    /// Returns [`AuditError`] if `telemetry_dir` cannot be created or the writer thread fails to spawn.
    pub fn open(telemetry_dir: impl AsRef<Path>) -> Result<Self, AuditError> {
        let telemetry_dir = telemetry_dir.as_ref().to_path_buf();
        fs::create_dir_all(&telemetry_dir).map_err(|err| {
            AuditError::backend(format!(
                "failed creating telemetry directory '{}': {err}",
                telemetry_dir.display()
            ))
        })?;

        let (tx, rx) = mpsc::sync_channel::<WriterCmd>(WRITER_CHANNEL_CAPACITY);
        let dir_clone = telemetry_dir.clone();
        let handle = thread::Builder::new()
            .name("ma-audit-writer".to_owned())
            .spawn(move || writer_loop(&dir_clone, &rx))
            .map_err(|err| {
                AuditError::backend(format!("failed spawning egress audit writer thread: {err}"))
            })?;

        Ok(Self {
            telemetry_dir,
            tx,
            redaction_secrets: Arc::new(RwLock::new(Vec::new())),
            dropped_entries: Arc::new(AtomicU64::new(0)),
            writer_handle: Mutex::new(Some(handle)),
        })
    }

    /// Registers a raw secret string to be scrubbed before persisting audit records.
    pub fn register_secret_for_redaction(&self, secret: impl AsRef<str>) {
        let secret = secret.as_ref();
        if secret.is_empty() {
            return;
        }
        let mut guard = self.redaction_secrets.write();
        if !guard.iter().any(|s| s == secret) {
            guard.push(secret.to_owned());
        }
    }

    /// Flushes all previously enqueued audit entries to their weekly SQLite shards.
    ///
    /// # Errors
    ///
    /// Returns [`AuditError`] if the writer thread has exited or SQLite commit failed.
    pub async fn flush(&self) -> Result<(), AuditError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WriterCmd::Flush(reply_tx))
            .map_err(|_send_err| AuditError::backend("audit writer thread stopped"))?;
        reply_rx
            .await
            .map_err(|_recv_err| AuditError::backend("audit writer dropped flush reply"))?
    }

    /// Closes open writer handles for shards older than `ttl_days` relative to `now` and
    /// unlinks their `.db`, `-wal`, and `-shm` files in O(1) time.
    ///
    /// # Errors
    ///
    /// Returns [`AuditError`] if directory inspection or file removal fails.
    pub async fn expire_shards_before(
        &self,
        now: DateTime<Utc>,
        ttl_days: u32,
    ) -> Result<usize, AuditError> {
        let cutoff = now - chrono::Duration::days(i64::from(ttl_days));
        let shards = list_weekly_shards(&self.telemetry_dir)?;
        let expired: Vec<String> = shards
            .into_iter()
            .filter(|shard| shard.week_end < cutoff)
            .map(|shard| shard.filename)
            .collect();

        if expired.is_empty() {
            return Ok(0);
        }

        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WriterCmd::CloseShards {
                filenames: expired.clone(),
                reply: reply_tx,
            })
            .map_err(|_send_err| AuditError::backend("audit writer thread stopped"))?;
        let _ = reply_rx.await;

        let mut removed = 0;
        for filename in expired {
            let db_path = self.telemetry_dir.join(&filename);
            if db_path.exists() {
                fs::remove_file(&db_path).map_err(|err| {
                    AuditError::backend(format!(
                        "failed unlinking expired audit shard '{}': {err}",
                        db_path.display()
                    ))
                })?;
                removed += 1;
            }
            for suffix in ["-wal", "-shm"] {
                let sidecar = self.telemetry_dir.join(format!("{filename}{suffix}"));
                if sidecar.exists() {
                    let _ = fs::remove_file(&sidecar);
                }
            }
        }
        Ok(removed)
    }

    /// Returns the number of audit entries dropped due to bounded MPSC channel backpressure.
    #[must_use]
    pub fn dropped_entries(&self) -> u64 {
        self.dropped_entries.load(Ordering::Relaxed)
    }
}

#[async_trait]
impl AuditStore for SqliteAuditStore {
    async fn record(&self, entry: AuditEntry) -> Result<(), AuditError> {
        let secrets = self.redaction_secrets.read().clone();
        let redacted = redact_audit_entry(entry, &secrets);
        match self.tx.try_send(WriterCmd::Record(redacted)) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => {
                let dropped = self.dropped_entries.fetch_add(1, Ordering::Relaxed) + 1;
                tracing::warn!(dropped, "egress audit writer channel full; dropping entry");
                Ok(())
            }
            Err(TrySendError::Disconnected(_)) => {
                Err(AuditError::backend("audit writer thread disconnected"))
            }
        }
    }

    async fn query(&self, filter: AuditFilter) -> Result<Page<AuditEntry>, AuditError> {
        let dir = self.telemetry_dir.clone();
        tokio::task::spawn_blocking(move || query_shards_blocking(&dir, &filter))
            .await
            .map_err(|err| AuditError::backend(format!("audit query task failed: {err}")))?
    }

    fn register_redacted_secret(&self, secret: &[u8]) {
        if let Ok(text) = std::str::from_utf8(secret)
            && !text.is_empty()
        {
            self.register_secret_for_redaction(text);
        }
    }
}

fn writer_loop(telemetry_dir: &Path, rx: &mpsc::Receiver<WriterCmd>) {
    let mut conns: HashMap<String, Connection> = HashMap::new();
    let mut pending: Vec<AuditEntry> = Vec::with_capacity(MAX_BATCH_ROWS);

    loop {
        let cmd = if pending.is_empty() {
            match rx.recv() {
                Ok(cmd) => Some(cmd),
                Err(_) => break,
            }
        } else {
            match rx.recv_timeout(BATCH_FLUSH_INTERVAL) {
                Ok(cmd) => Some(cmd),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => break,
            }
        };

        match cmd {
            Some(WriterCmd::Record(entry)) => {
                pending.push(entry);
                while pending.len() < MAX_BATCH_ROWS {
                    match rx.try_recv() {
                        Ok(WriterCmd::Record(more)) => pending.push(more),
                        Ok(WriterCmd::Flush(reply)) => {
                            let res = flush_batch(telemetry_dir, &mut conns, &mut pending);
                            let _ = reply.send(res);
                            break;
                        }
                        Ok(WriterCmd::CloseShards { filenames, reply }) => {
                            let _ = flush_batch(telemetry_dir, &mut conns, &mut pending);
                            for name in filenames {
                                conns.remove(&name);
                            }
                            let _ = reply.send(());
                            break;
                        }
                        Ok(WriterCmd::Shutdown) => {
                            let _ = flush_batch(telemetry_dir, &mut conns, &mut pending);
                            return;
                        }
                        Err(_) => break,
                    }
                }
                if pending.len() >= MAX_BATCH_ROWS
                    && let Err(err) = flush_batch(telemetry_dir, &mut conns, &mut pending)
                {
                    tracing::error!(error = %err, "failed committing egress audit batch");
                }
            }
            Some(WriterCmd::Flush(reply)) => {
                let res = flush_batch(telemetry_dir, &mut conns, &mut pending);
                let _ = reply.send(res);
            }
            Some(WriterCmd::CloseShards { filenames, reply }) => {
                let _ = flush_batch(telemetry_dir, &mut conns, &mut pending);
                for name in filenames {
                    conns.remove(&name);
                }
                let _ = reply.send(());
            }
            Some(WriterCmd::Shutdown) => {
                let _ = flush_batch(telemetry_dir, &mut conns, &mut pending);
                return;
            }
            None => {
                if !pending.is_empty()
                    && let Err(err) = flush_batch(telemetry_dir, &mut conns, &mut pending)
                {
                    tracing::error!(error = %err, "failed committing egress audit batch");
                }
            }
        }
    }

    if !pending.is_empty() {
        let _ = flush_batch(telemetry_dir, &mut conns, &mut pending);
    }
}

fn flush_batch(
    telemetry_dir: &Path,
    conns: &mut HashMap<String, Connection>,
    pending: &mut Vec<AuditEntry>,
) -> Result<(), AuditError> {
    if pending.is_empty() {
        return Ok(());
    }

    let mut by_shard: HashMap<String, Vec<AuditEntry>> = HashMap::new();
    for entry in pending.drain(..) {
        let filename = weekly_shard_filename(entry.timestamp);
        by_shard.entry(filename).or_default().push(entry);
    }

    for (filename, entries) in by_shard {
        let conn = match conns.entry(filename.clone()) {
            std::collections::hash_map::Entry::Occupied(occ) => occ.into_mut(),
            std::collections::hash_map::Entry::Vacant(vac) => {
                let path = telemetry_dir.join(&filename);
                let opened = open_shard_rw(&path)?;
                vac.insert(opened)
            }
        };

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| {
                AuditError::backend(format!(
                    "failed starting BEGIN IMMEDIATE on '{filename}': {err}"
                ))
            })?;

        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO egress_audit \
                     (id, timestamp, flow_run_id, invocation_id, host, port, method, decision, reason, bytes_sent, bytes_received) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                )
                .map_err(|err| AuditError::backend(format!("failed preparing audit insert: {err}")))?;

            for entry in entries {
                let row_id = Ulid::new().to_string();
                stmt.execute(params![
                    row_id,
                    entry
                        .timestamp
                        .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
                    entry.flow_run_id.as_str(),
                    entry.invocation_id.as_str(),
                    entry.host,
                    i64::from(entry.port),
                    entry.method,
                    entry.decision,
                    entry.reason,
                    i64::try_from(entry.bytes_sent).unwrap_or(i64::MAX),
                    i64::try_from(entry.bytes_received).unwrap_or(i64::MAX),
                ])
                .map_err(|err| {
                    AuditError::backend(format!(
                        "failed inserting audit row into '{filename}': {err}"
                    ))
                })?;
            }
        }

        tx.commit().map_err(|err| {
            AuditError::backend(format!(
                "failed committing audit batch on '{filename}': {err}"
            ))
        })?;
    }

    Ok(())
}

/// How long a shard connection waits on a competing lock before failing with `SQLITE_BUSY`;
/// covers a full [`MAX_BATCH_ROWS`] commit by the writer thread with ample margin.
const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_millis(5000);

fn open_shard_rw(path: &Path) -> Result<Connection, AuditError> {
    if !path.exists() {
        initialize_shard_atomically(path)?;
    }

    let conn = Connection::open(path).map_err(|err| {
        AuditError::backend(format!(
            "failed opening audit shard '{}': {err}",
            path.display()
        ))
    })?;
    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")
        .map_err(|err| {
            AuditError::backend(format!("failed configuring audit shard pragmas: {err}"))
        })?;
    conn.busy_timeout(SQLITE_BUSY_TIMEOUT).map_err(|err| {
        AuditError::backend(format!(
            "failed configuring busy_timeout on audit shard '{}': {err}",
            path.display()
        ))
    })?;
    conn.execute_batch(AUDIT_SCHEMA_SQL)
        .map_err(|err| AuditError::backend(format!("failed initializing audit schema: {err}")))?;
    Ok(conn)
}

/// Creates a brand-new weekly shard in a hidden temp file, applies DDL, and renames it into place
/// so concurrent readers never observe an empty `audit_YYYY-Www.db` before `egress_audit` exists.
fn initialize_shard_atomically(path: &Path) -> Result<(), AuditError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_path = parent.join(format!(".tmp.{}.audit.db", Ulid::new()));

    let init_res = (|| -> Result<(), AuditError> {
        let conn = Connection::open(&tmp_path).map_err(|err| {
            AuditError::backend(format!(
                "failed creating temporary audit shard '{}': {err}",
                tmp_path.display()
            ))
        })?;
        conn.execute_batch(AUDIT_SCHEMA_SQL).map_err(|err| {
            AuditError::backend(format!(
                "failed initializing temporary audit shard schema: {err}"
            ))
        })?;
        drop(conn);

        if let Err(err) = fs::rename(&tmp_path, path) {
            if path.exists() {
                let _ = fs::remove_file(&tmp_path);
            } else {
                return Err(AuditError::backend(format!(
                    "failed publishing audit shard '{}': {err}",
                    path.display()
                )));
            }
        }
        Ok(())
    })();

    if init_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    init_res
}

#[derive(Debug, Clone)]
struct ShardInfo {
    filename: String,
    week_key: String,
    week_end: DateTime<Utc>,
}

fn list_weekly_shards(telemetry_dir: &Path) -> Result<Vec<ShardInfo>, AuditError> {
    if !telemetry_dir.exists() {
        return Ok(Vec::new());
    }
    let mut shards = Vec::new();
    let entries = fs::read_dir(telemetry_dir).map_err(|err| {
        AuditError::backend(format!(
            "failed reading telemetry directory '{}': {err}",
            telemetry_dir.display()
        ))
    })?;

    for entry_res in entries {
        let entry = entry_res.map_err(|err| {
            AuditError::backend(format!("failed reading telemetry dir entry: {err}"))
        })?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if let Some(info) = parse_shard_filename(&name) {
            shards.push(info);
        }
    }

    shards.sort_by(|a, b| b.week_key.cmp(&a.week_key));
    Ok(shards)
}

fn parse_shard_filename(name: &str) -> Option<ShardInfo> {
    let stem = name.strip_prefix("audit_")?.strip_suffix(".db")?;
    let (year_str, week_str) = stem.split_once("-W")?;
    let year: i32 = year_str.parse().ok()?;
    let week: u32 = week_str.parse().ok()?;
    let sunday = NaiveDate::from_isoywd_opt(year, week, Weekday::Sun)?;
    let end_naive = sunday.and_hms_opt(23, 59, 59)?;
    let week_end = Utc.from_utc_datetime(&end_naive);
    Some(ShardInfo {
        filename: name.to_owned(),
        week_key: stem.to_owned(),
        week_end,
    })
}

#[derive(Debug, Serialize, Deserialize)]
struct AuditCursor {
    timestamp: String,
    id: String,
}

fn encode_cursor(timestamp: &str, id: &str) -> Result<String, AuditError> {
    let raw = serde_json::to_vec(&AuditCursor {
        timestamp: timestamp.to_owned(),
        id: id.to_owned(),
    })
    .map_err(|err| AuditError::backend(format!("failed encoding audit cursor: {err}")))?;
    Ok(URL_SAFE_NO_PAD.encode(raw))
}

fn decode_cursor(cursor: &str) -> Result<AuditCursor, AuditError> {
    let raw = URL_SAFE_NO_PAD
        .decode(cursor)
        .map_err(|err| AuditError::invalid_input(format!("invalid audit cursor: {err}")))?;
    serde_json::from_slice(&raw)
        .map_err(|err| AuditError::invalid_input(format!("malformed audit cursor JSON: {err}")))
}

fn query_shards_blocking(
    telemetry_dir: &Path,
    filter: &AuditFilter,
) -> Result<Page<AuditEntry>, AuditError> {
    let limit = if filter.limit == 0 {
        DEFAULT_PAGE_LIMIT
    } else {
        filter.limit.clamp(1, MAX_PAGE_LIMIT)
    };
    let cursor = filter.cursor.as_deref().map(decode_cursor).transpose()?;

    let shards = list_weekly_shards(telemetry_dir)?;
    // Rust fan-out across at most MAX_QUERY_SHARDS (2) weekly shards — never SQLite ATTACH.
    let active_shards: Vec<ShardInfo> = if let Some(ref cur) = cursor {
        let cursor_week = DateTime::parse_from_rfc3339(&cur.timestamp)
            .ok()
            .map(|dt| dt.with_timezone(&Utc).format("%G-W%V").to_string());
        shards
            .into_iter()
            .filter(|s| cursor_week.as_ref().is_none_or(|cw| s.week_key <= *cw))
            .take(MAX_QUERY_SHARDS)
            .collect()
    } else {
        shards.into_iter().take(MAX_QUERY_SHARDS).collect()
    };

    let mut rows: Vec<(String, String, AuditEntry)> = Vec::new();
    let per_shard_limit = i64::try_from(limit + 1).unwrap_or(201);

    for shard in active_shards {
        let path = telemetry_dir.join(&shard.filename);
        query_single_shard(&path, filter, cursor.as_ref(), per_shard_limit, &mut rows)?;
    }

    rows.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

    let has_more = rows.len() > limit;
    rows.truncate(limit);

    let next_cursor = if has_more {
        rows.last()
            .map(|(ts_str, id, _)| encode_cursor(ts_str, id))
            .transpose()?
    } else {
        None
    };

    let items = rows.into_iter().map(|(_, _, entry)| entry).collect();
    Ok(Page { items, next_cursor })
}

fn query_single_shard(
    path: &Path,
    filter: &AuditFilter,
    cursor: Option<&AuditCursor>,
    per_shard_limit: i64,
    rows: &mut Vec<(String, String, AuditEntry)>,
) -> Result<(), AuditError> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|err| {
        AuditError::backend(format!(
            "failed opening audit shard '{}' read-only: {err}",
            path.display()
        ))
    })?;
    conn.busy_timeout(SQLITE_BUSY_TIMEOUT).map_err(|err| {
        AuditError::backend(format!(
            "failed configuring busy_timeout on audit shard '{}': {err}",
            path.display()
        ))
    })?;

    let mut sql = String::from(
        "SELECT id, timestamp, flow_run_id, invocation_id, host, port, method, decision, reason, bytes_sent, bytes_received \
         FROM egress_audit WHERE 1=1",
    );
    let mut params_vec: Vec<rusqlite::types::Value> = Vec::new();

    if let Some(ref flow_run_id) = filter.flow_run_id {
        sql.push_str(" AND flow_run_id = ?");
        params_vec.push(rusqlite::types::Value::Text(
            flow_run_id.as_str().to_owned(),
        ));
    }
    if let Some(ref invocation_id) = filter.invocation_id {
        sql.push_str(" AND invocation_id = ?");
        params_vec.push(rusqlite::types::Value::Text(
            invocation_id.as_str().to_owned(),
        ));
    }
    if let Some(ref decision) = filter.decision {
        sql.push_str(" AND decision = ?");
        params_vec.push(rusqlite::types::Value::Text(decision.clone()));
    }
    if let Some(cur) = cursor {
        sql.push_str(" AND (timestamp < ? OR (timestamp = ? AND id < ?))");
        params_vec.push(rusqlite::types::Value::Text(cur.timestamp.clone()));
        params_vec.push(rusqlite::types::Value::Text(cur.timestamp.clone()));
        params_vec.push(rusqlite::types::Value::Text(cur.id.clone()));
    }
    sql.push_str(" ORDER BY timestamp DESC, id DESC LIMIT ?");
    params_vec.push(rusqlite::types::Value::Integer(per_shard_limit));

    let mut stmt = match conn.prepare(&sql) {
        Ok(stmt) => stmt,
        Err(err) if err.to_string().contains("no such table: egress_audit") => return Ok(()),
        Err(err) => {
            return Err(AuditError::backend(format!(
                "failed preparing audit query: {err}"
            )));
        }
    };
    let mapped = stmt
        .query_map(
            rusqlite::params_from_iter(params_vec.iter()),
            parse_audit_row,
        )
        .map_err(|err| AuditError::backend(format!("failed executing audit query: {err}")))?;

    for row_res in mapped {
        let raw = row_res
            .map_err(|err| AuditError::backend(format!("failed reading audit row: {err}")))?;
        rows.push(raw.into_entry()?);
    }
    Ok(())
}

struct RawAuditRow {
    id: String,
    ts_str: String,
    flow_run_str: String,
    invocation_str: String,
    host: String,
    port: i64,
    method: Option<String>,
    decision: String,
    reason: Option<String>,
    bytes_sent: i64,
    bytes_received: i64,
}

fn parse_audit_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawAuditRow> {
    Ok(RawAuditRow {
        id: row.get(0)?,
        ts_str: row.get(1)?,
        flow_run_str: row.get(2)?,
        invocation_str: row.get(3)?,
        host: row.get(4)?,
        port: row.get(5)?,
        method: row.get(6)?,
        decision: row.get(7)?,
        reason: row.get(8)?,
        bytes_sent: row.get(9)?,
        bytes_received: row.get(10)?,
    })
}

impl RawAuditRow {
    fn into_entry(self) -> Result<(String, String, AuditEntry), AuditError> {
        let timestamp = DateTime::parse_from_rfc3339(&self.ts_str)
            .map_err(|err| AuditError::backend(format!("invalid audit timestamp: {err}")))?
            .with_timezone(&Utc);
        let flow_run_id: FlowRunId = self
            .flow_run_str
            .parse()
            .map_err(|err| AuditError::backend(format!("invalid audit flow_run_id: {err}")))?;
        let invocation_id: InvocationId = self
            .invocation_str
            .parse()
            .map_err(|err| AuditError::backend(format!("invalid audit invocation_id: {err}")))?;
        let entry = AuditEntry {
            timestamp,
            flow_run_id,
            invocation_id,
            host: self.host,
            port: u16::try_from(self.port).unwrap_or(0),
            method: self.method,
            decision: self.decision,
            reason: self.reason,
            bytes_sent: u64::try_from(self.bytes_sent).unwrap_or(0),
            bytes_received: u64::try_from(self.bytes_received).unwrap_or(0),
        };
        Ok((self.ts_str, self.id, entry))
    }
}

/// Per-Invocation egress audit recorder writing both to [`AuditStore`] and an archived JSONL
/// Artifact in [`ObjectStore`].
pub struct InvocationAuditLog {
    flow_run_id: FlowRunId,
    invocation_id: InvocationId,
    store: Arc<dyn AuditStore>,
    redaction_secrets: RwLock<Vec<String>>,
    entries: Mutex<BufferedEntries>,
    dropped_entries: AtomicU64,
}

/// Recorded entries in arrival order, with separate caps for routine and priority entries.
#[derive(Default)]
struct BufferedEntries {
    entries: Vec<AuditEntry>,
    routine: usize,
    priority: usize,
}

impl BufferedEntries {
    /// Appends `entry` unless its class is at capacity; returns `false` when it was dropped.
    fn push(&mut self, entry: AuditEntry) -> bool {
        let (count, cap) = if is_priority_entry(&entry) {
            (&mut self.priority, MAX_PRIORITY_AUDIT_ENTRIES)
        } else {
            (&mut self.routine, MAX_INVOCATION_AUDIT_ENTRIES)
        };
        if *count >= cap {
            return false;
        }
        *count += 1;
        self.entries.push(entry);
        true
    }
}

/// Allowed traffic and Sentinel Token exfiltration attempts are what investigations need most.
fn is_priority_entry(entry: &AuditEntry) -> bool {
    entry.decision == "allow" || entry.reason.as_deref() == Some("sentinel_exfiltration")
}

/// Last line of an egress audit JSONL artifact whose buffer dropped entries.
#[derive(Serialize)]
struct TruncationTrailer {
    #[serde(rename = "type")]
    kind: &'static str,
    dropped_entries: u64,
}

impl Debug for InvocationAuditLog {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("InvocationAuditLog")
            .field("flow_run_id", &self.flow_run_id)
            .field("invocation_id", &self.invocation_id)
            .field("buffered_entries", &self.entries.lock().entries.len())
            .field("dropped_entries", &self.dropped_entries())
            .finish_non_exhaustive()
    }
}

impl InvocationAuditLog {
    /// Creates a new [`InvocationAuditLog`] bound to a Flow Run, Invocation, and [`AuditStore`].
    #[must_use]
    pub fn new(
        flow_run_id: FlowRunId,
        invocation_id: InvocationId,
        store: Arc<dyn AuditStore>,
    ) -> Self {
        Self {
            flow_run_id,
            invocation_id,
            store,
            redaction_secrets: RwLock::new(Vec::new()),
            entries: Mutex::new(BufferedEntries::default()),
            dropped_entries: AtomicU64::new(0),
        }
    }

    /// Registers a raw secret string to scrub from recorded audit lines.
    pub fn register_secret(&self, secret: impl AsRef<str>) {
        let secret = secret.as_ref();
        if secret.is_empty() {
            return;
        }
        let mut guard = self.redaction_secrets.write();
        if !guard.iter().any(|s| s == secret) {
            guard.push(secret.to_owned());
        }
    }

    /// Redacts and records `entry` into both the JSONL buffer and the backing [`AuditStore`].
    ///
    /// The JSONL buffer keeps allowed and `sentinel_exfiltration` entries apart from routine
    /// denials, each with its own cap; entries past a cap are counted in
    /// [`dropped_entries`](Self::dropped_entries) but still reach the [`AuditStore`].
    pub async fn record(&self, entry: AuditEntry) {
        let secrets = self.redaction_secrets.read().clone();
        let redacted = redact_audit_entry(entry, &secrets);
        let kept = self.entries.lock().push(redacted.clone());
        if !kept {
            self.dropped_entries.fetch_add(1, Ordering::Relaxed);
        }
        if let Err(err) = self.store.record(redacted).await {
            tracing::warn!(error = %err, "failed recording egress audit entry");
        }
    }

    /// Returns a snapshot of recorded redacted entries for this Invocation (for diagnostic bundles).
    #[must_use]
    pub fn snapshot(&self) -> Vec<AuditEntry> {
        self.entries.lock().entries.clone()
    }

    /// Returns how many entries were left out of the JSONL buffer because their class was full.
    #[must_use]
    pub fn dropped_entries(&self) -> u64 {
        self.dropped_entries.load(Ordering::Relaxed)
    }

    /// Archives all recorded secret-redacted audit entries as a per-Invocation JSONL Artifact
    /// at `runs/<flow_run_id>/<invocation_id>/egress-audit.jsonl` in `object_store`.
    ///
    /// When entries were dropped, the last line is `{"type":"truncated","dropped_entries":N}`.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] if serialization or Object Store persistence fails.
    pub async fn archive_to_object_store(
        &self,
        object_store: &dyn ObjectStore,
    ) -> Result<ObjectMeta, ProxyError> {
        let entries = self.snapshot();
        let secrets = self.redaction_secrets.read().clone();
        let serialize_err = |err: serde_json::Error| {
            ProxyError::from(AuditError::backend(format!(
                "failed serializing egress audit JSONL line: {err}"
            )))
        };

        let mut jsonl = String::new();
        for entry in entries {
            let line = serde_json::to_string(&entry).map_err(serialize_err)?;
            jsonl.push_str(&redact_text(&line, &secrets));
            jsonl.push('\n');
        }
        let dropped_entries = self.dropped_entries();
        if dropped_entries > 0 {
            let trailer = TruncationTrailer {
                kind: "truncated",
                dropped_entries,
            };
            jsonl.push_str(&serde_json::to_string(&trailer).map_err(serialize_err)?);
            jsonl.push('\n');
        }

        let key_str = format!(
            "runs/{}/{}/egress-audit.jsonl",
            self.flow_run_id, self.invocation_id
        );
        let key = ObjectKey::parse(&key_str).map_err(|err| {
            ProxyError::from(AuditError::backend(format!(
                "invalid egress audit artifact object key '{key_str}': {err}"
            )))
        })?;
        let meta = object_store.put(&key, Bytes::from(jsonl)).await?;
        Ok(meta)
    }
}
