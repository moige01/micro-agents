//! Weekly `1m` (`telemetry_1m_YYYY-Www.db`) and `1h` (`telemetry_1h.db`) SQLite WAL rollups.
//!
//! Stores Prometheus-aligned fixed-bucket histograms for exact mergeable `p50`/`p95`/`p99`
//! quantiles, performs application-level Rust fan-out across weekly shards, expires old shards
//! via O(1) `unlink()`, and drops over-capacity writes without blocking Sandbox scheduling.

use std::collections::{BTreeMap, HashMap};
use std::fmt::{self, Debug, Formatter};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, TimeZone, Timelike, Utc, Weekday};
use ma_core::traits::{
    MetricSample, MetricsError, MetricsQuery, MetricsSink, TimeseriesPoint, TimeseriesQuery,
};
use parking_lot::Mutex;
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use crate::ObsError;

/// Default Prometheus-aligned duration histogram bucket upper bounds (seconds, `5ms` to `10m`).
///
/// Metrics whose name ends in [`MILLISECOND_METRIC_SUFFIX`] are bucketed with these bounds scaled
/// to milliseconds, so `*_ms` samples land in the same `5ms` to `10m` buckets.
pub const DEFAULT_HISTOGRAM_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0, 600.0,
];

/// Filename for the Tier 3 `90d` hourly rollup database under `<runtime_dir>/telemetry/`.
pub const HOURLY_ROLLUP_FILENAME: &str = "telemetry_1h.db";

/// Default retention TTL for weekly `1m` SQLite shards in days (`7d`).
pub const DEFAULT_1M_TTL_DAYS: u32 = 7;

/// Default retention TTL for `1h` rollups in days (`90d`).
pub const DEFAULT_1H_TTL_DAYS: u32 = 90;

/// Maximum weekly `1m` SQLite shards fanned out in Rust per query (never SQLite `ATTACH`).
pub const MAX_1M_QUERY_SHARDS: usize = 2;

/// Metric-name suffix marking samples recorded in milliseconds rather than seconds.
pub const MILLISECOND_METRIC_SUFFIX: &str = "_ms";

/// Factor converting the configured second-based histogram bounds to millisecond bounds.
const MILLIS_PER_SECOND: f64 = 1000.0;

/// Most queued samples the writer coalesces after one wake-up before re-checking its flush timer.
const MAX_SAMPLES_PER_WAKE: usize = 512;

/// Default bounded MPSC channel capacity for non-blocking metric writes.
const DEFAULT_CHANNEL_CAPACITY: usize = 4096;

/// Default async flush interval (`10s` per ADR-0008 `10–60s` batching window).
const DEFAULT_FLUSH_INTERVAL_MS: u64 = 10_000;

const ROLLUP_SCHEMA_SQL: &str = r"
CREATE TABLE IF NOT EXISTS metric_rollups (
    bucket_ts TEXT NOT NULL,
    metric TEXT NOT NULL,
    labels_json TEXT NOT NULL,
    count INTEGER NOT NULL,
    sum REAL NOT NULL,
    min REAL NOT NULL,
    max REAL NOT NULL,
    hist_bounds_json TEXT NOT NULL,
    hist_counts_json TEXT NOT NULL,
    PRIMARY KEY (bucket_ts, metric, labels_json)
);
CREATE INDEX IF NOT EXISTS idx_metric_rollups_lookup
    ON metric_rollups (metric, bucket_ts ASC);
";

/// Computes the canonical weekly `1m` SQLite shard filename (`telemetry_1m_YYYY-Www.db`) for `ts`.
#[must_use]
pub fn weekly_rollup_filename(ts: DateTime<Utc>) -> String {
    format!("telemetry_1m_{}.db", ts.format("%G-W%V"))
}

/// Prometheus-aligned fixed-bucket histogram supporting exact additive merges and `p50`/`p95`/`p99`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FixedHistogram {
    /// Strictly ascending finite upper bucket boundaries (`le`).
    bounds: Vec<f64>,
    /// Non-cumulative per-bucket counts (length is always `bounds.len() + 1`; final slot is `+Inf`).
    counts: Vec<u64>,
    /// Sum of all observed values.
    sum: f64,
    /// Total number of observations across all buckets.
    total_count: u64,
}

impl Default for FixedHistogram {
    fn default() -> Self {
        Self::with_bounds(DEFAULT_HISTOGRAM_BUCKETS.to_vec())
            .expect("default histogram bounds must be valid")
    }
}

impl FixedHistogram {
    /// Creates an empty [`FixedHistogram`] with strictly ascending finite `bounds`.
    ///
    /// # Errors
    ///
    /// Returns [`ObsError`] if `bounds` is empty, contains non-finite values, or is not strictly ascending.
    pub fn with_bounds(bounds: Vec<f64>) -> Result<Self, ObsError> {
        if bounds.is_empty() {
            return Err(ObsError::invalid_input(
                "histogram bounds must contain at least one boundary",
            ));
        }
        let mut prev: Option<f64> = None;
        for &b in &bounds {
            if !b.is_finite() {
                return Err(ObsError::invalid_input(
                    "histogram bounds must be finite numbers",
                ));
            }
            if let Some(p) = prev
                && b <= p
            {
                return Err(ObsError::invalid_input(
                    "histogram bounds must be strictly ascending",
                ));
            }
            prev = Some(b);
        }
        let counts = vec![0_u64; bounds.len() + 1];
        Ok(Self {
            bounds,
            counts,
            sum: 0.0,
            total_count: 0,
        })
    }

    /// Reconstructs a [`FixedHistogram`] from serialized bounds, per-bucket counts, and sum.
    ///
    /// # Errors
    ///
    /// Returns [`ObsError`] if bounds are invalid or `counts.len() != bounds.len() + 1`.
    pub fn from_parts(bounds: Vec<f64>, counts: Vec<u64>, sum: f64) -> Result<Self, ObsError> {
        let mut hist = Self::with_bounds(bounds)?;
        if counts.len() != hist.counts.len() {
            return Err(ObsError::invalid_input(format!(
                "histogram counts length {} does not match bounds length + 1 ({})",
                counts.len(),
                hist.counts.len()
            )));
        }
        hist.total_count = counts.iter().copied().sum();
        hist.counts = counts;
        hist.sum = sum;
        Ok(hist)
    }

    /// Records a single observation `value` into the matching fixed bucket.
    pub fn observe(&mut self, value: f64) {
        if !value.is_finite() {
            return;
        }
        let idx = self
            .bounds
            .iter()
            .position(|&bound| value <= bound)
            .unwrap_or(self.bounds.len());
        self.counts[idx] = self.counts[idx].saturating_add(1);
        self.sum += value;
        self.total_count = self.total_count.saturating_add(1);
    }

    /// Additively merges `other` into `self` when both share identical bucket boundaries.
    ///
    /// # Errors
    ///
    /// Returns [`ObsError`] if the two histograms have mismatched bucket boundaries.
    pub fn merge(&mut self, other: &Self) -> Result<(), ObsError> {
        if self.bounds != other.bounds {
            return Err(ObsError::invalid_input(
                "cannot merge histograms with mismatched bucket bounds",
            ));
        }
        for (dst, src) in self.counts.iter_mut().zip(&other.counts) {
            *dst = dst.saturating_add(*src);
        }
        self.sum += other.sum;
        self.total_count = self.total_count.saturating_add(other.total_count);
        Ok(())
    }

    /// Returns the finite upper bucket boundaries.
    #[must_use]
    pub fn bounds(&self) -> &[f64] {
        &self.bounds
    }

    /// Returns the non-cumulative per-bucket counts (length `bounds.len() + 1`).
    #[must_use]
    pub fn counts(&self) -> &[u64] {
        &self.counts
    }

    /// Returns cumulative Prometheus bucket pairs `(le, cumulative_count)` for all finite bounds.
    #[must_use]
    pub fn cumulative_buckets(&self) -> Vec<(f64, u64)> {
        let mut running = 0_u64;
        let mut out = Vec::with_capacity(self.bounds.len());
        for (&bound, &count) in self.bounds.iter().zip(&self.counts) {
            running = running.saturating_add(count);
            out.push((bound, running));
        }
        out
    }

    /// Returns the sum of all observed values.
    #[must_use]
    pub const fn sum(&self) -> f64 {
        self.sum
    }

    /// Returns the total observation count.
    #[must_use]
    pub const fn total_count(&self) -> u64 {
        self.total_count
    }

    /// Estimates the `q`-th quantile (`0.0 <= q <= 1.0`) using standard Prometheus linear
    /// interpolation over cumulative fixed buckets.
    #[must_use]
    pub fn quantile(&self, q: f64) -> Option<f64> {
        if self.total_count == 0 || !q.is_finite() {
            return None;
        }
        let q = q.clamp(0.0, 1.0);
        #[expect(
            clippy::cast_precision_loss,
            reason = "Prometheus histogram_quantile uses f64 rank interpolation"
        )]
        let rank = q * (self.total_count as f64);

        let mut cumulative = 0_u64;
        let mut lower_bound = 0.0_f64;

        for (&upper_bound, &bucket_count) in self.bounds.iter().zip(&self.counts) {
            let prev_cum = cumulative;
            cumulative = cumulative.saturating_add(bucket_count);
            #[expect(
                clippy::cast_precision_loss,
                reason = "Prometheus histogram_quantile compares cumulative count as f64"
            )]
            let cum_f64 = cumulative as f64;
            if cum_f64 >= rank {
                if bucket_count == 0 {
                    return Some(upper_bound);
                }
                #[expect(
                    clippy::cast_precision_loss,
                    reason = "Prometheus histogram_quantile interpolates inside bucket in f64"
                )]
                let fraction = (rank - (prev_cum as f64)) / (bucket_count as f64);
                return Some(lower_bound + (upper_bound - lower_bound) * fraction.clamp(0.0, 1.0));
            }
            lower_bound = upper_bound;
        }

        // Observation falls into the +Inf overflow bucket; return highest finite bound (Prometheus convention).
        self.bounds.last().copied()
    }

    /// Estimates the median (`p50`) quantile.
    #[must_use]
    pub fn p50(&self) -> Option<f64> {
        self.quantile(0.50)
    }

    /// Estimates the 95th percentile (`p95`) quantile.
    #[must_use]
    pub fn p95(&self) -> Option<f64> {
        self.quantile(0.95)
    }

    /// Estimates the 99th percentile (`p99`) quantile.
    #[must_use]
    pub fn p99(&self) -> Option<f64> {
        self.quantile(0.99)
    }
}

/// Configuration for [`SqliteMetricsStore`].
#[derive(Debug, Clone)]
pub struct RollupStoreConfig {
    /// Bounded MPSC channel capacity for non-blocking metric writes.
    pub channel_capacity: usize,
    /// Periodic async flush interval in milliseconds.
    pub flush_interval_ms: u64,
    /// Fixed Prometheus-aligned histogram boundaries stored per rollup bucket.
    pub histogram_bounds: Vec<f64>,
}

impl Default for RollupStoreConfig {
    fn default() -> Self {
        Self {
            channel_capacity: DEFAULT_CHANNEL_CAPACITY,
            flush_interval_ms: DEFAULT_FLUSH_INTERVAL_MS,
            histogram_bounds: DEFAULT_HISTOGRAM_BUCKETS.to_vec(),
        }
    }
}

/// Rich timeseries query returning merged fixed-bucket histograms and `p50`/`p95`/`p99` quantiles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuantileQuery {
    /// Metric name.
    pub metric: String,
    /// Inclusive window start.
    pub start: DateTime<Utc>,
    /// Inclusive window end.
    pub end: DateTime<Utc>,
    /// Granularity in seconds (`60` for `1m` weekly shards; `3600` for `1h` rollup DB).
    pub step_secs: u64,
    /// Exact label key-value pairs that returned series must match.
    pub labels_filter: BTreeMap<String, String>,
}

/// Aggregated rollup bucket returned by [`SqliteMetricsStore::query_quantiles`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuantilePoint {
    /// Bucket start timestamp in UTC.
    pub timestamp: DateTime<Utc>,
    /// Total observation count in this bucket.
    pub count: u64,
    /// Sum of observed values in this bucket.
    pub sum: f64,
    /// Arithmetic mean (`sum / count`).
    pub avg: f64,
    /// Minimum observed value.
    pub min: f64,
    /// Maximum observed value.
    pub max: f64,
    /// Estimated 50th percentile from merged fixed-bucket histogram.
    pub p50: Option<f64>,
    /// Estimated 95th percentile from merged fixed-bucket histogram.
    pub p95: Option<f64>,
    /// Estimated 99th percentile from merged fixed-bucket histogram.
    pub p99: Option<f64>,
    /// Exact mergeable fixed-bucket histogram for this bucket.
    pub histogram: FixedHistogram,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BucketKey {
    bucket_ts: DateTime<Utc>,
    metric: String,
    labels_json: String,
}

#[derive(Debug, Clone)]
struct BucketAccum {
    count: u64,
    sum: f64,
    min: f64,
    max: f64,
    histogram: FixedHistogram,
}

impl BucketAccum {
    fn new(bounds: &[f64]) -> Self {
        Self {
            count: 0,
            sum: 0.0,
            min: f64::INFINITY,
            max: f64::NEG_INFINITY,
            histogram: FixedHistogram::with_bounds(bounds.to_vec())
                .unwrap_or_else(|_| FixedHistogram::default()),
        }
    }

    fn observe(&mut self, value: f64) {
        if !value.is_finite() {
            return;
        }
        self.count = self.count.saturating_add(1);
        self.sum += value;
        self.min = self.min.min(value);
        self.max = self.max.max(value);
        self.histogram.observe(value);
    }

    fn merge(&mut self, other: &Self) {
        self.count = self.count.saturating_add(other.count);
        self.sum += other.sum;
        self.min = self.min.min(other.min);
        self.max = self.max.max(other.max);
        let _ = self.histogram.merge(&other.histogram);
    }
}

enum WriterCmd {
    Sample(MetricSample),
    Flush(oneshot::Sender<Result<(), MetricsError>>),
    CloseShards {
        filenames: Vec<String>,
        reply: oneshot::Sender<()>,
    },
    ExpireHourly {
        cutoff: DateTime<Utc>,
        reply: oneshot::Sender<Result<usize, MetricsError>>,
    },
    Shutdown,
}

struct StoreInner {
    telemetry_dir: PathBuf,
    tx: SyncSender<WriterCmd>,
    dropped_total: Arc<AtomicU64>,
    writer_handle: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for StoreInner {
    fn drop(&mut self) {
        let _ = self.tx.send(WriterCmd::Shutdown);
        if let Some(handle) = self.writer_handle.lock().take() {
            let _ = handle.join();
        }
    }
}

/// Time-partitioned `1m` weekly + `1h` SQLite WAL metrics engine implementing [`MetricsSink`] and [`MetricsQuery`].
#[derive(Clone)]
pub struct SqliteMetricsStore {
    inner: Arc<StoreInner>,
}

impl Debug for SqliteMetricsStore {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteMetricsStore")
            .field("telemetry_dir", &self.inner.telemetry_dir)
            .field("dropped_total", &self.dropped_total())
            .finish_non_exhaustive()
    }
}

impl SqliteMetricsStore {
    /// Opens or initializes the `1m` weekly and `1h` SQLite WAL rollup engine under `telemetry_dir`.
    ///
    /// # Errors
    ///
    /// Returns [`MetricsError`] if `telemetry_dir` cannot be created, `histogram_bounds` is
    /// invalid, or the async writer thread fails to spawn.
    pub fn open(
        telemetry_dir: impl AsRef<Path>,
        config: RollupStoreConfig,
    ) -> Result<Self, MetricsError> {
        let telemetry_dir = telemetry_dir.as_ref().to_path_buf();
        fs::create_dir_all(&telemetry_dir).map_err(|err| {
            MetricsError::backend(format!(
                "failed creating telemetry directory '{}': {err}",
                telemetry_dir.display()
            ))
        })?;

        FixedHistogram::with_bounds(config.histogram_bounds.clone())
            .map_err(|err| MetricsError::invalid_input(err.to_string()))?;

        let capacity = config.channel_capacity.max(1);
        let flush_interval = Duration::from_millis(config.flush_interval_ms.max(10));
        let bounds = config.histogram_bounds;
        let (tx, rx) = mpsc::sync_channel::<WriterCmd>(capacity);
        let dir_clone = telemetry_dir.clone();

        let handle = thread::Builder::new()
            .name("ma-rollup-writer".to_owned())
            .spawn(move || writer_loop(&dir_clone, &rx, flush_interval, &bounds))
            .map_err(|err| {
                MetricsError::backend(format!("failed spawning telemetry writer thread: {err}"))
            })?;

        Ok(Self {
            inner: Arc::new(StoreInner {
                telemetry_dir,
                tx,
                dropped_total: Arc::new(AtomicU64::new(0)),
                writer_handle: Mutex::new(Some(handle)),
            }),
        })
    }

    /// Non-blocking synchronous sample enqueue; increments `dropped_total` when the bounded MPSC
    /// channel is saturated rather than blocking Sandbox scheduling.
    pub fn try_record(&self, sample: MetricSample) {
        match self.inner.tx.try_send(WriterCmd::Sample(sample)) {
            Ok(()) => {}
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.inner.dropped_total.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Returns the cumulative number of metric samples dropped due to bounded channel overflow.
    #[must_use]
    pub fn dropped_total(&self) -> u64 {
        self.inner.dropped_total.load(Ordering::Relaxed)
    }

    /// Returns the combined `-wal` size in bytes across active telemetry SQLite databases.
    #[must_use]
    pub fn telemetry_wal_bytes(&self) -> u64 {
        let Ok(entries) = fs::read_dir(&self.inner.telemetry_dir) else {
            return 0;
        };
        let mut total = 0_u64;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.starts_with("telemetry_")
                && name_str.ends_with(".db-wal")
                && let Ok(meta) = entry.metadata()
            {
                total = total.saturating_add(meta.len());
            }
        }
        total
    }

    /// Flushes all buffered `1m` and `1h` rollup buckets to SQLite immediately.
    ///
    /// # Errors
    ///
    /// Returns [`MetricsError`] if the writer thread has stopped or SQLite commit failed.
    pub async fn flush(&self) -> Result<(), MetricsError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.send_cmd(WriterCmd::Flush(reply_tx)).await?;
        reply_rx
            .await
            .map_err(|_recv_err| MetricsError::backend("telemetry writer dropped flush reply"))?
    }

    /// Closes open writer handles for `telemetry_1m_YYYY-Www.db` shards older than `ttl_days`
    /// relative to `now` and unlinks `.db`, `-wal`, and `-shm` files in O(1) time (never `DELETE`/`VACUUM`).
    ///
    /// # Errors
    ///
    /// Returns [`MetricsError`] if reading `telemetry_dir` or unlinking an expired shard fails.
    pub async fn expire_1m_shards_before(
        &self,
        now: DateTime<Utc>,
        ttl_days: u32,
    ) -> Result<usize, MetricsError> {
        let cutoff = now - chrono::Duration::days(i64::from(ttl_days));
        let shards = list_weekly_1m_shards(&self.inner.telemetry_dir)?;
        let expired: Vec<String> = shards
            .into_iter()
            .filter(|s| s.week_end < cutoff)
            .map(|s| s.filename)
            .collect();

        if expired.is_empty() {
            return Ok(0);
        }

        let (reply_tx, reply_rx) = oneshot::channel();
        self.send_cmd(WriterCmd::CloseShards {
            filenames: expired.clone(),
            reply: reply_tx,
        })
        .await?;
        let _ = reply_rx.await;

        let dir = self.inner.telemetry_dir.clone();
        tokio::task::spawn_blocking(move || unlink_shards(&dir, &expired))
            .await
            .map_err(|err| MetricsError::backend(format!("rollup expiry task failed: {err}")))?
    }

    /// Deletes `1h` rollup rows in `telemetry_1h.db` whose hour starts more than `ttl_days`
    /// before `now`, returning how many rows were removed.
    ///
    /// Pass [`DEFAULT_1H_TTL_DAYS`] for the default `90d` retention.
    ///
    /// # Errors
    ///
    /// Returns [`MetricsError`] if the writer thread has stopped or the SQLite `DELETE` fails.
    pub async fn expire_1h_rollups_before(
        &self,
        now: DateTime<Utc>,
        ttl_days: u32,
    ) -> Result<usize, MetricsError> {
        let cutoff = truncate_to_hour(now - chrono::Duration::days(i64::from(ttl_days)));
        let (reply_tx, reply_rx) = oneshot::channel();
        self.send_cmd(WriterCmd::ExpireHourly {
            cutoff,
            reply: reply_tx,
        })
        .await?;
        reply_rx
            .await
            .map_err(|_recv_err| MetricsError::backend("telemetry writer dropped expiry reply"))?
    }

    /// Sends `cmd` to the writer thread off the async runtime, since a full channel blocks.
    async fn send_cmd(&self, cmd: WriterCmd) -> Result<(), MetricsError> {
        let tx = self.inner.tx.clone();
        tokio::task::spawn_blocking(move || tx.send(cmd))
            .await
            .map_err(|err| MetricsError::backend(format!("telemetry send task failed: {err}")))?
            .map_err(|_send_err| MetricsError::backend("telemetry writer thread stopped"))
    }

    /// Queries rolled-up buckets with exact merged fixed-bucket histograms and `p50`/`p95`/`p99`.
    ///
    /// For `step_secs < 3600`, performs application-level Rust fan-out across at most
    /// [`MAX_1M_QUERY_SHARDS`] (`2`) weekly `telemetry_1m_YYYY-Www.db` shards (never SQLite `ATTACH`).
    /// For `step_secs >= 3600`, queries `telemetry_1h.db`.
    ///
    /// # Errors
    ///
    /// Returns [`MetricsError`] if SQLite read queries or histogram decoding fail.
    pub async fn query_quantiles(
        &self,
        query: &QuantileQuery,
    ) -> Result<Vec<QuantilePoint>, MetricsError> {
        let dir = self.inner.telemetry_dir.clone();
        let query = query.clone();
        tokio::task::spawn_blocking(move || query_quantiles_blocking(&dir, &query))
            .await
            .map_err(|err| MetricsError::backend(format!("rollup query task failed: {err}")))?
    }
}

#[async_trait]
impl MetricsSink for SqliteMetricsStore {
    async fn record(&self, sample: MetricSample) -> Result<(), MetricsError> {
        match self.inner.tx.try_send(WriterCmd::Sample(sample)) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => {
                self.inner.dropped_total.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(TrySendError::Disconnected(_)) => {
                self.inner.dropped_total.fetch_add(1, Ordering::Relaxed);
                Err(MetricsError::backend(
                    "telemetry writer thread disconnected",
                ))
            }
        }
    }
}

#[async_trait]
impl MetricsQuery for SqliteMetricsStore {
    async fn query(&self, query: TimeseriesQuery) -> Result<Vec<TimeseriesPoint>, MetricsError> {
        let quantile_query = QuantileQuery {
            metric: query.metric,
            start: query.start,
            end: query.end,
            step_secs: query.step_secs,
            labels_filter: BTreeMap::new(),
        };
        let points = self.query_quantiles(&quantile_query).await?;
        Ok(points
            .into_iter()
            .map(|pt| TimeseriesPoint {
                timestamp: pt.timestamp,
                value: pt.avg,
            })
            .collect())
    }
}

fn unlink_shards(telemetry_dir: &Path, filenames: &[String]) -> Result<usize, MetricsError> {
    let mut removed = 0_usize;
    for filename in filenames {
        let db_path = telemetry_dir.join(filename);
        if db_path.exists() {
            fs::remove_file(&db_path).map_err(|err| {
                MetricsError::backend(format!(
                    "failed unlinking expired rollup shard '{}': {err}",
                    db_path.display()
                ))
            })?;
            removed += 1;
        }
        for suffix in ["-wal", "-shm"] {
            let sidecar = telemetry_dir.join(format!("{filename}{suffix}"));
            if sidecar.exists()
                && let Err(err) = fs::remove_file(&sidecar)
            {
                tracing::warn!(
                    name: "rollups.expire.sidecar_unlink_failed",
                    path = %sidecar.display(),
                    error = %err,
                    "failed unlinking expired rollup shard sidecar"
                );
            }
        }
    }
    Ok(removed)
}

fn expire_hourly_rows(
    telemetry_dir: &Path,
    conns: &mut HashMap<String, Connection>,
    cutoff: DateTime<Utc>,
) -> Result<usize, MetricsError> {
    let conn = match conns.entry(HOURLY_ROLLUP_FILENAME.to_owned()) {
        std::collections::hash_map::Entry::Occupied(occ) => occ.into_mut(),
        std::collections::hash_map::Entry::Vacant(vac) => {
            vac.insert(open_rollup_rw(&telemetry_dir.join(HOURLY_ROLLUP_FILENAME))?)
        }
    };
    conn.execute(
        "DELETE FROM metric_rollups WHERE bucket_ts < ?1",
        params![cutoff.to_rfc3339()],
    )
    .map_err(|err| MetricsError::backend(format!("1h rollup expiry failed: {err}")))
}

fn truncate_to_minute(ts: DateTime<Utc>) -> DateTime<Utc> {
    ts.with_second(0)
        .and_then(|t| t.with_nanosecond(0))
        .unwrap_or(ts)
}

fn truncate_to_hour(ts: DateTime<Utc>) -> DateTime<Utc> {
    ts.with_minute(0)
        .and_then(|t| t.with_second(0))
        .and_then(|t| t.with_nanosecond(0))
        .unwrap_or(ts)
}

struct WriterState<'a> {
    telemetry_dir: &'a Path,
    bounds: &'a [f64],
    ms_bounds: Vec<f64>,
    conns: HashMap<String, Connection>,
    minute_buckets: HashMap<BucketKey, BucketAccum>,
    hourly_buckets: HashMap<BucketKey, BucketAccum>,
}

impl WriterState<'_> {
    fn flush(&mut self) -> Result<(), MetricsError> {
        flush_all(
            self.telemetry_dir,
            &mut self.conns,
            &mut self.minute_buckets,
            &mut self.hourly_buckets,
        )
    }

    fn handle_cmd(&mut self, cmd: WriterCmd) -> bool {
        match cmd {
            WriterCmd::Sample(sample) => {
                let bounds = if sample.name.ends_with(MILLISECOND_METRIC_SUFFIX) {
                    self.ms_bounds.as_slice()
                } else {
                    self.bounds
                };
                coalesce_sample(
                    &mut self.minute_buckets,
                    &mut self.hourly_buckets,
                    &sample,
                    bounds,
                );
                false
            }
            WriterCmd::Flush(reply) => {
                let res = self.flush();
                let _ = reply.send(res);
                false
            }
            WriterCmd::CloseShards { filenames, reply } => {
                let _ = self.flush();
                for name in filenames {
                    self.conns.remove(&name);
                }
                let _ = reply.send(());
                false
            }
            WriterCmd::ExpireHourly { cutoff, reply } => {
                let res = self
                    .flush()
                    .and_then(|()| expire_hourly_rows(self.telemetry_dir, &mut self.conns, cutoff));
                let _ = reply.send(res);
                false
            }
            WriterCmd::Shutdown => {
                let _ = self.flush();
                true
            }
        }
    }
}

fn writer_loop(
    telemetry_dir: &Path,
    rx: &mpsc::Receiver<WriterCmd>,
    flush_interval: Duration,
    bounds: &[f64],
) {
    let mut state = WriterState {
        telemetry_dir,
        bounds,
        ms_bounds: bounds.iter().map(|b| b * MILLIS_PER_SECOND).collect(),
        conns: HashMap::new(),
        minute_buckets: HashMap::new(),
        hourly_buckets: HashMap::new(),
    };
    let mut window_start = Instant::now();

    loop {
        let cmd = if state.minute_buckets.is_empty() && state.hourly_buckets.is_empty() {
            let Ok(c) = rx.recv() else { break };
            window_start = Instant::now();
            Some(c)
        } else {
            let remaining = flush_interval.saturating_sub(window_start.elapsed());
            if remaining.is_zero() {
                None
            } else {
                match rx.recv_timeout(remaining) {
                    Ok(c) => Some(c),
                    Err(RecvTimeoutError::Timeout) => None,
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
        };

        let Some(cmd) = cmd else {
            if let Err(err) = state.flush() {
                tracing::error!(
                    name: "rollups.flush.failed",
                    error = %err,
                    "failed committing SQLite telemetry rollup batch"
                );
            }
            window_start = Instant::now();
            continue;
        };

        let is_sample = matches!(cmd, WriterCmd::Sample(_));
        if state.handle_cmd(cmd) {
            return;
        }
        if is_sample {
            for _ in 0..MAX_SAMPLES_PER_WAKE {
                match rx.try_recv() {
                    Ok(more) => {
                        let more_is_sample = matches!(more, WriterCmd::Sample(_));
                        if state.handle_cmd(more) {
                            return;
                        }
                        if !more_is_sample {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }

    if !state.minute_buckets.is_empty() || !state.hourly_buckets.is_empty() {
        let _ = state.flush();
    }
}

fn coalesce_sample(
    minute_buckets: &mut HashMap<BucketKey, BucketAccum>,
    hourly_buckets: &mut HashMap<BucketKey, BucketAccum>,
    sample: &MetricSample,
    bounds: &[f64],
) {
    let labels_json = serde_json::to_string(&sample.labels).unwrap_or_else(|_| "{}".to_owned());

    let minute_key = BucketKey {
        bucket_ts: truncate_to_minute(sample.timestamp),
        metric: sample.name.clone(),
        labels_json: labels_json.clone(),
    };
    minute_buckets
        .entry(minute_key)
        .or_insert_with(|| BucketAccum::new(bounds))
        .observe(sample.value);

    let hourly_key = BucketKey {
        bucket_ts: truncate_to_hour(sample.timestamp),
        metric: sample.name.clone(),
        labels_json,
    };
    hourly_buckets
        .entry(hourly_key)
        .or_insert_with(|| BucketAccum::new(bounds))
        .observe(sample.value);
}

fn flush_all(
    telemetry_dir: &Path,
    conns: &mut HashMap<String, Connection>,
    minute_buckets: &mut HashMap<BucketKey, BucketAccum>,
    hourly_buckets: &mut HashMap<BucketKey, BucketAccum>,
) -> Result<(), MetricsError> {
    if !minute_buckets.is_empty() {
        let mut by_shard: HashMap<String, Vec<(BucketKey, BucketAccum)>> = HashMap::new();
        for (key, acc) in minute_buckets.drain() {
            let filename = weekly_rollup_filename(key.bucket_ts);
            by_shard.entry(filename).or_default().push((key, acc));
        }
        for (filename, batch) in by_shard {
            flush_batch_to_db(telemetry_dir, conns, &filename, batch)?;
        }
    }

    if !hourly_buckets.is_empty() {
        let batch: Vec<(BucketKey, BucketAccum)> = hourly_buckets.drain().collect();
        flush_batch_to_db(telemetry_dir, conns, HOURLY_ROLLUP_FILENAME, batch)?;
    }

    Ok(())
}

fn flush_batch_to_db(
    telemetry_dir: &Path,
    conns: &mut HashMap<String, Connection>,
    filename: &str,
    batch: Vec<(BucketKey, BucketAccum)>,
) -> Result<(), MetricsError> {
    let conn = match conns.entry(filename.to_owned()) {
        std::collections::hash_map::Entry::Occupied(occ) => occ.into_mut(),
        std::collections::hash_map::Entry::Vacant(vac) => {
            let path = telemetry_dir.join(filename);
            let opened = open_rollup_rw(&path)?;
            vac.insert(opened)
        }
    };

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|err| {
            MetricsError::backend(format!(
                "failed starting BEGIN IMMEDIATE on '{filename}': {err}"
            ))
        })?;

    for (key, mut acc) in batch {
        let bucket_ts_str = key.bucket_ts.to_rfc3339();
        let existing: Option<(i64, f64, f64, f64, String, String)> = {
            let mut sel = tx
                .prepare_cached(
                    "SELECT count, sum, min, max, hist_bounds_json, hist_counts_json \
                     FROM metric_rollups WHERE bucket_ts = ?1 AND metric = ?2 AND labels_json = ?3",
                )
                .map_err(|err| MetricsError::backend(format!("rollup select failed: {err}")))?;
            let mut rows = sel
                .query(params![&bucket_ts_str, &key.metric, &key.labels_json])
                .map_err(|err| MetricsError::backend(format!("rollup query failed: {err}")))?;
            if let Some(row) = rows
                .next()
                .map_err(|err| MetricsError::backend(format!("rollup row read failed: {err}")))?
            {
                Some((
                    row.get(0).map_err(sql_err)?,
                    row.get(1).map_err(sql_err)?,
                    row.get(2).map_err(sql_err)?,
                    row.get(3).map_err(sql_err)?,
                    row.get(4).map_err(sql_err)?,
                    row.get(5).map_err(sql_err)?,
                ))
            } else {
                None
            }
        };

        if let Some((cnt, sum, min_v, max_v, bounds_json, counts_json)) = existing {
            let old_bounds: Vec<f64> = serde_json::from_str(&bounds_json).unwrap_or_default();
            let old_counts: Vec<u64> = serde_json::from_str(&counts_json).unwrap_or_default();
            if let Ok(old_hist) = FixedHistogram::from_parts(old_bounds, old_counts, sum) {
                let old_acc = BucketAccum {
                    count: u64::try_from(cnt).unwrap_or(0),
                    sum,
                    min: min_v,
                    max: max_v,
                    histogram: old_hist,
                };
                acc.merge(&old_acc);
            }
        }

        let bounds_json = serde_json::to_string(acc.histogram.bounds())
            .map_err(|err| MetricsError::backend(format!("bounds JSON encode failed: {err}")))?;
        let counts_json = serde_json::to_string(acc.histogram.counts())
            .map_err(|err| MetricsError::backend(format!("counts JSON encode failed: {err}")))?;

        let mut upsert = tx
            .prepare_cached(
                "INSERT INTO metric_rollups \
                 (bucket_ts, metric, labels_json, count, sum, min, max, hist_bounds_json, hist_counts_json) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
                 ON CONFLICT(bucket_ts, metric, labels_json) DO UPDATE SET \
                 count = excluded.count, sum = excluded.sum, min = excluded.min, max = excluded.max, \
                 hist_bounds_json = excluded.hist_bounds_json, hist_counts_json = excluded.hist_counts_json",
            )
            .map_err(|err| MetricsError::backend(format!("rollup upsert prepare failed: {err}")))?;
        upsert
            .execute(params![
                bucket_ts_str,
                key.metric,
                key.labels_json,
                i64::try_from(acc.count).unwrap_or(i64::MAX),
                acc.sum,
                acc.min,
                acc.max,
                bounds_json,
                counts_json,
            ])
            .map_err(|err| MetricsError::backend(format!("rollup upsert execute failed: {err}")))?;
    }

    tx.commit().map_err(|err| {
        MetricsError::backend(format!(
            "failed committing rollup batch on '{filename}': {err}"
        ))
    })?;
    Ok(())
}

fn open_rollup_rw(path: &Path) -> Result<Connection, MetricsError> {
    let conn = Connection::open(path).map_err(|err| {
        MetricsError::backend(format!(
            "failed opening telemetry db '{}': {err}",
            path.display()
        ))
    })?;
    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")
        .map_err(|err| {
            MetricsError::backend(format!("failed configuring telemetry pragmas: {err}"))
        })?;
    conn.busy_timeout(crate::SQLITE_BUSY_TIMEOUT)
        .map_err(|err| {
            MetricsError::backend(format!("failed setting telemetry busy timeout: {err}"))
        })?;
    conn.execute_batch(ROLLUP_SCHEMA_SQL).map_err(|err| {
        MetricsError::backend(format!("failed initializing rollup schema: {err}"))
    })?;
    Ok(conn)
}

#[derive(Debug, Clone)]
struct RollupShardInfo {
    filename: String,
    week_start: DateTime<Utc>,
    week_end: DateTime<Utc>,
}

fn list_weekly_1m_shards(telemetry_dir: &Path) -> Result<Vec<RollupShardInfo>, MetricsError> {
    if !telemetry_dir.exists() {
        return Ok(Vec::new());
    }
    let mut shards = Vec::new();
    let entries = fs::read_dir(telemetry_dir).map_err(|err| {
        MetricsError::backend(format!(
            "failed reading telemetry directory '{}': {err}",
            telemetry_dir.display()
        ))
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|err| {
            MetricsError::backend(format!("failed reading telemetry dir entry: {err}"))
        })?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if let Some(info) = parse_1m_shard_filename(&name) {
            shards.push(info);
        }
    }
    shards.sort_by_key(|s| s.week_start);
    Ok(shards)
}

fn parse_1m_shard_filename(name: &str) -> Option<RollupShardInfo> {
    let stem = name.strip_prefix("telemetry_1m_")?.strip_suffix(".db")?;
    let (year_str, week_str) = stem.split_once("-W")?;
    let year: i32 = year_str.parse().ok()?;
    let week: u32 = week_str.parse().ok()?;
    let monday = NaiveDate::from_isoywd_opt(year, week, Weekday::Mon)?;
    let sunday = NaiveDate::from_isoywd_opt(year, week, Weekday::Sun)?;
    let start_naive = monday.and_hms_opt(0, 0, 0)?;
    let end_naive = sunday.and_hms_opt(23, 59, 59)?;
    Some(RollupShardInfo {
        filename: name.to_owned(),
        week_start: Utc.from_utc_datetime(&start_naive),
        week_end: Utc.from_utc_datetime(&end_naive),
    })
}

fn query_quantiles_blocking(
    telemetry_dir: &Path,
    query: &QuantileQuery,
) -> Result<Vec<QuantilePoint>, MetricsError> {
    let db_paths: Vec<PathBuf> = if query.step_secs >= 3600 {
        let path = telemetry_dir.join(HOURLY_ROLLUP_FILENAME);
        if path.exists() {
            vec![path]
        } else {
            Vec::new()
        }
    } else {
        // Application-level Rust fan-out across at most MAX_1M_QUERY_SHARDS (2) overlapping weekly shards
        let shards = list_weekly_1m_shards(telemetry_dir)?;
        let matching: Vec<PathBuf> = shards
            .into_iter()
            .filter(|s| s.week_end >= query.start && s.week_start <= query.end)
            .rev()
            .take(MAX_1M_QUERY_SHARDS)
            .map(|s| telemetry_dir.join(s.filename))
            .collect();
        matching
    };

    let mut merged_by_ts: BTreeMap<DateTime<Utc>, BucketAccum> = BTreeMap::new();
    let start_str = query.start.to_rfc3339();
    let end_str = query.end.to_rfc3339();

    for path in db_paths {
        query_single_rollup_db(&path, query, &start_str, &end_str, &mut merged_by_ts)?;
    }

    let mut out = Vec::with_capacity(merged_by_ts.len());
    for (timestamp, acc) in merged_by_ts {
        #[expect(
            clippy::cast_precision_loss,
            reason = "arithmetic mean computed in f64"
        )]
        let avg = if acc.count > 0 {
            acc.sum / (acc.count as f64)
        } else {
            0.0
        };
        let p50 = acc.histogram.p50();
        let p95 = acc.histogram.p95();
        let p99 = acc.histogram.p99();
        out.push(QuantilePoint {
            timestamp,
            count: acc.count,
            sum: acc.sum,
            avg,
            min: acc.min,
            max: acc.max,
            p50,
            p95,
            p99,
            histogram: acc.histogram,
        });
    }
    Ok(out)
}

fn query_single_rollup_db(
    path: &Path,
    query: &QuantileQuery,
    start_str: &str,
    end_str: &str,
    merged: &mut BTreeMap<DateTime<Utc>, BucketAccum>,
) -> Result<(), MetricsError> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|err| {
        MetricsError::backend(format!(
            "failed opening telemetry db '{}' read-only: {err}",
            path.display()
        ))
    })?;

    // The writer creates a rollup file before its schema batch runs; until then it holds no rows.
    let has_rollup_table: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'metric_rollups')",
            [],
            |row| row.get(0),
        )
        .map_err(sql_err)?;
    if !has_rollup_table {
        return Ok(());
    }

    let mut stmt = conn
        .prepare(
            "SELECT bucket_ts, labels_json, count, sum, min, max, hist_bounds_json, hist_counts_json \
             FROM metric_rollups \
             WHERE metric = ?1 AND bucket_ts >= ?2 AND bucket_ts <= ?3 \
             ORDER BY bucket_ts ASC",
        )
        .map_err(sql_err)?;

    let rows = stmt
        .query_map(params![&query.metric, start_str, end_str], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, f64>(3)?,
                row.get::<_, f64>(4)?,
                row.get::<_, f64>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
            ))
        })
        .map_err(sql_err)?;

    for row_res in rows {
        let (ts_str, labels_json, cnt, sum, min_v, max_v, bounds_json, counts_json) =
            row_res.map_err(sql_err)?;

        if !query.labels_filter.is_empty() {
            let row_labels: BTreeMap<String, String> =
                serde_json::from_str(&labels_json).unwrap_or_default();
            let matches_all = query
                .labels_filter
                .iter()
                .all(|(k, v)| row_labels.get(k).is_some_and(|rv| rv == v));
            if !matches_all {
                continue;
            }
        }

        let ts = DateTime::parse_from_rfc3339(&ts_str)
            .map_err(|err| MetricsError::backend(format!("invalid bucket_ts '{ts_str}': {err}")))?
            .with_timezone(&Utc);
        let bounds: Vec<f64> = serde_json::from_str(&bounds_json)
            .map_err(|err| MetricsError::backend(format!("invalid hist_bounds_json: {err}")))?;
        let counts: Vec<u64> = serde_json::from_str(&counts_json)
            .map_err(|err| MetricsError::backend(format!("invalid hist_counts_json: {err}")))?;
        let hist = FixedHistogram::from_parts(bounds, counts, sum)
            .map_err(|err| MetricsError::backend(err.to_string()))?;

        let acc = BucketAccum {
            count: u64::try_from(cnt).unwrap_or(0),
            sum,
            min: min_v,
            max: max_v,
            histogram: hist,
        };

        merged
            .entry(ts)
            .and_modify(|existing| existing.merge(&acc))
            .or_insert(acc);
    }

    // Connection drops here immediately after materializing rows (WAL read discipline)
    Ok(())
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "used directly as map_err(sql_err) callback"
)]
fn sql_err(err: rusqlite::Error) -> MetricsError {
    MetricsError::backend(format!("SQLite telemetry error: {err}"))
}
