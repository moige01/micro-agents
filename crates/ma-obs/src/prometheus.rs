//! Low-cardinality Prometheus text-format exporter, banned-label cardinality guard,
//! `max_metric_series` overflow folding to `_other`, and SQLite WAL / telemetry-drop gauges.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Debug, Formatter, Write as _};
use std::sync::Arc;

use parking_lot::RwLock;

use crate::ObsError;
use crate::rollups::FixedHistogram;

/// Prometheus text exposition media type (`version=0.0.4`).
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Default maximum distinct labeled series allowed before folding overflow into `_other`.
pub const DEFAULT_MAX_METRIC_SERIES: usize = 2_000;

/// Sentinel label value substituted when distinct series exceed `max_metric_series`.
pub const OVERFLOW_LABEL_VALUE: &str = "_other";

/// High-cardinality label keys explicitly banned from Prometheus and rollup telemetry (ADR-0008).
pub const BANNED_PROMETHEUS_LABELS: &[&str] = &[
    "sandbox_id",
    "flow_run_id",
    "invocation_id",
    "repo",
    "repository",
    "pr_number",
    "mr_number",
    "host",
    "destination_host",
    "raw_host",
];

/// Configuration for [`PrometheusRegistry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrometheusConfig {
    /// Maximum number of distinct labeled series tracked before folding unseen combinations to `_other`.
    pub max_metric_series: usize,
}

impl Default for PrometheusConfig {
    fn default() -> Self {
        Self {
            max_metric_series: DEFAULT_MAX_METRIC_SERIES,
        }
    }
}

/// Live Runtime gauges injected into each `/metrics` render pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuntimeGaugeSnapshot {
    /// Combined SQLite `-wal` size in bytes (`runtime.db-wal` + telemetry shards).
    pub sqlite_wal_bytes: u64,
    /// Cumulative telemetry samples dropped due to bounded MPSC backpressure.
    pub telemetry_dropped_total: u64,
    /// Number of configured host secrets.
    pub secrets_count: usize,
    /// Number of currently active Sandboxes.
    pub active_sandboxes: usize,
}

type LabelSet = BTreeMap<String, String>;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SeriesKey {
    metric: String,
    labels: LabelSet,
}

#[derive(Debug)]
struct RegistryInner {
    max_metric_series: usize,
    tracked_series: BTreeSet<SeriesKey>,
    overflow_total: u64,
    counters: BTreeMap<String, BTreeMap<LabelSet, u64>>,
    gauges: BTreeMap<String, BTreeMap<LabelSet, f64>>,
    histograms: BTreeMap<String, BTreeMap<LabelSet, FixedHistogram>>,
}

/// Thread-safe low-cardinality Prometheus metric registry with strict label and series guards.
#[derive(Clone)]
pub struct PrometheusRegistry {
    inner: Arc<RwLock<RegistryInner>>,
}

impl Debug for PrometheusRegistry {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let guard = self.inner.read();
        f.debug_struct("PrometheusRegistry")
            .field("max_metric_series", &guard.max_metric_series)
            .field("active_series", &guard.tracked_series.len())
            .field("overflow_total", &guard.overflow_total)
            .finish()
    }
}

impl Default for PrometheusRegistry {
    fn default() -> Self {
        Self::new(PrometheusConfig::default())
    }
}

impl PrometheusRegistry {
    /// Creates a new [`PrometheusRegistry`] enforcing `config.max_metric_series`.
    #[must_use]
    pub fn new(config: PrometheusConfig) -> Self {
        Self {
            inner: Arc::new(RwLock::new(RegistryInner {
                max_metric_series: config.max_metric_series.max(1),
                tracked_series: BTreeSet::new(),
                overflow_total: 0,
                counters: BTreeMap::new(),
                gauges: BTreeMap::new(),
                histograms: BTreeMap::new(),
            })),
        }
    }

    /// Validates that `labels` contains no banned high-cardinality keys.
    ///
    /// # Errors
    ///
    /// Returns [`ObsError`] (`is_invalid_input() == true`) when any label key is banned or invalid.
    pub fn validate_labels(labels: &BTreeMap<String, String>) -> Result<(), ObsError> {
        for key in labels.keys() {
            if !is_valid_prometheus_ident(key) {
                return Err(ObsError::invalid_input(format!(
                    "invalid Prometheus label name '{key}'"
                )));
            }
            if is_banned_label(key) {
                return Err(ObsError::invalid_input(format!(
                    "high-cardinality Prometheus label '{key}' is banned"
                )));
            }
        }
        Ok(())
    }

    /// Increments a Prometheus counter by `delta`, folding unseen overflow series to `_other`.
    ///
    /// # Errors
    ///
    /// Returns [`ObsError`] if `metric` is an invalid identifier or `labels` includes a banned key.
    pub fn inc_counter(
        &self,
        metric: &str,
        labels: &BTreeMap<String, String>,
        delta: u64,
    ) -> Result<(), ObsError> {
        validate_metric_and_labels(metric, labels)?;
        let mut guard = self.inner.write();
        let effective = resolve_series_labels(&mut guard, metric, labels);
        let entry = guard
            .counters
            .entry(metric.to_owned())
            .or_default()
            .entry(effective)
            .or_insert(0);
        *entry = entry.saturating_add(delta);
        Ok(())
    }

    /// Sets a Prometheus gauge to `value`, folding unseen overflow series to `_other`.
    ///
    /// # Errors
    ///
    /// Returns [`ObsError`] if `metric` is invalid, `value` is non-finite, or `labels` includes a banned key.
    pub fn set_gauge(
        &self,
        metric: &str,
        labels: &BTreeMap<String, String>,
        value: f64,
    ) -> Result<(), ObsError> {
        if !value.is_finite() {
            return Err(ObsError::invalid_input("gauge value must be finite"));
        }
        validate_metric_and_labels(metric, labels)?;
        let mut guard = self.inner.write();
        let effective = resolve_series_labels(&mut guard, metric, labels);
        guard
            .gauges
            .entry(metric.to_owned())
            .or_default()
            .insert(effective, value);
        Ok(())
    }

    /// Observes a value into a Prometheus fixed-bucket histogram, folding overflow series to `_other`.
    ///
    /// # Errors
    ///
    /// Returns [`ObsError`] if `metric` is invalid, `value` is non-finite, or `labels` includes a banned key.
    pub fn observe_histogram(
        &self,
        metric: &str,
        labels: &BTreeMap<String, String>,
        value: f64,
    ) -> Result<(), ObsError> {
        if !value.is_finite() {
            return Err(ObsError::invalid_input("histogram value must be finite"));
        }
        validate_metric_and_labels(metric, labels)?;
        let mut guard = self.inner.write();
        let effective = resolve_series_labels(&mut guard, metric, labels);
        let hist = guard
            .histograms
            .entry(metric.to_owned())
            .or_default()
            .entry(effective)
            .or_default();
        hist.observe(value);
        Ok(())
    }

    /// Returns the number of distinct non-overflow metric series currently tracked.
    #[must_use]
    pub fn active_series_count(&self) -> usize {
        self.inner.read().tracked_series.len()
    }

    /// Returns the cumulative number of writes folded into `_other` due to `max_metric_series`.
    #[must_use]
    pub fn overflow_total(&self) -> u64 {
        self.inner.read().overflow_total
    }

    /// Renders all built-in Runtime gauges and registered low-cardinality metrics in Prometheus
    /// text exposition format (`0.0.4`).
    #[must_use]
    pub fn render_text(&self, runtime: &RuntimeGaugeSnapshot) -> String {
        let guard = self.inner.read();
        let mut out = String::with_capacity(2048);

        let _ = writeln!(
            out,
            "# HELP micro_agents_up Whether the Micro Agents runtime is running.\n\
             # TYPE micro_agents_up gauge\n\
             micro_agents_up 1\n\
             # HELP micro_agents_sqlite_wal_bytes Current SQLite WAL size in bytes.\n\
             # TYPE micro_agents_sqlite_wal_bytes gauge\n\
             micro_agents_sqlite_wal_bytes {}\n\
             # HELP micro_agents_telemetry_dropped_total Telemetry samples dropped due to bounded channel overflow.\n\
             # TYPE micro_agents_telemetry_dropped_total counter\n\
             micro_agents_telemetry_dropped_total {}\n\
             # HELP micro_agents_secrets_count Number of configured host secrets.\n\
             # TYPE micro_agents_secrets_count gauge\n\
             micro_agents_secrets_count {}\n\
             # HELP micro_agents_active_sandboxes Number of currently active Sandboxes.\n\
             # TYPE micro_agents_active_sandboxes gauge\n\
             micro_agents_active_sandboxes {}\n\
             # HELP micro_agents_metric_series_active Active distinct Prometheus label series tracked.\n\
             # TYPE micro_agents_metric_series_active gauge\n\
             micro_agents_metric_series_active {}\n\
             # HELP micro_agents_metric_series_overflow_total Observations folded into _other due to max_metric_series.\n\
             # TYPE micro_agents_metric_series_overflow_total counter\n\
             micro_agents_metric_series_overflow_total {}",
            runtime.sqlite_wal_bytes,
            runtime.telemetry_dropped_total,
            runtime.secrets_count,
            runtime.active_sandboxes,
            guard.tracked_series.len(),
            guard.overflow_total,
        );

        for (metric, series) in &guard.counters {
            let _ = writeln!(out, "# TYPE {metric} counter");
            for (labels, value) in series {
                let _ = writeln!(out, "{metric}{} {value}", format_labels(labels, None));
            }
        }

        for (metric, series) in &guard.gauges {
            let _ = writeln!(out, "# TYPE {metric} gauge");
            for (labels, value) in series {
                let _ = writeln!(
                    out,
                    "{metric}{} {}",
                    format_labels(labels, None),
                    format_f64(*value)
                );
            }
        }

        for (metric, series) in &guard.histograms {
            let _ = writeln!(out, "# TYPE {metric} histogram");
            for (labels, hist) in series {
                for (le, cum_count) in hist.cumulative_buckets() {
                    let le_str = format_f64(le);
                    let _ = writeln!(
                        out,
                        "{metric}_bucket{} {cum_count}",
                        format_labels(labels, Some(("le", &le_str)))
                    );
                }
                let _ = writeln!(
                    out,
                    "{metric}_bucket{} {}",
                    format_labels(labels, Some(("le", "+Inf"))),
                    hist.total_count()
                );
                let _ = writeln!(
                    out,
                    "{metric}_sum{} {}",
                    format_labels(labels, None),
                    format_f64(hist.sum())
                );
                let _ = writeln!(
                    out,
                    "{metric}_count{} {}",
                    format_labels(labels, None),
                    hist.total_count()
                );
            }
        }

        out
    }
}

fn validate_metric_and_labels(
    metric: &str,
    labels: &BTreeMap<String, String>,
) -> Result<(), ObsError> {
    if !is_valid_prometheus_ident(metric) {
        return Err(ObsError::invalid_input(format!(
            "invalid Prometheus metric name '{metric}'"
        )));
    }
    PrometheusRegistry::validate_labels(labels)
}

fn is_banned_label(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    BANNED_PROMETHEUS_LABELS.contains(&lower.as_str())
}

fn is_valid_prometheus_ident(ident: &str) -> bool {
    let mut chars = ident.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == ':') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
}

fn resolve_series_labels(
    inner: &mut RegistryInner,
    metric: &str,
    labels: &BTreeMap<String, String>,
) -> LabelSet {
    let key = SeriesKey {
        metric: metric.to_owned(),
        labels: labels.clone(),
    };
    if inner.tracked_series.contains(&key) {
        return key.labels;
    }
    if inner.tracked_series.len() < inner.max_metric_series {
        inner.tracked_series.insert(key.clone());
        return key.labels;
    }
    inner.overflow_total = inner.overflow_total.saturating_add(1);
    labels
        .keys()
        .map(|k| (k.clone(), OVERFLOW_LABEL_VALUE.to_owned()))
        .collect()
}

fn format_labels(labels: &BTreeMap<String, String>, extra: Option<(&str, &str)>) -> String {
    if labels.is_empty() && extra.is_none() {
        return String::new();
    }
    let mut buf = String::from("{");
    let mut first = true;
    for (k, v) in labels {
        if !first {
            buf.push(',');
        }
        first = false;
        buf.push_str(k);
        buf.push_str("=\"");
        push_escaped_label_value(&mut buf, v);
        buf.push('"');
    }
    if let Some((ek, ev)) = extra {
        if !first {
            buf.push(',');
        }
        buf.push_str(ek);
        buf.push_str("=\"");
        push_escaped_label_value(&mut buf, ev);
        buf.push('"');
    }
    buf.push('}');
    buf
}

fn push_escaped_label_value(buf: &mut String, value: &str) {
    for ch in value.chars() {
        match ch {
            '\\' => buf.push_str("\\\\"),
            '"' => buf.push_str("\\\""),
            '\n' => buf.push_str("\\n"),
            other => buf.push(other),
        }
    }
}

fn format_f64(value: f64) -> String {
    if value.fract() == 0.0 && value.abs() < 1e15 {
        format!("{value}")
    } else {
        // Trim floating-point representation noise (e.g. 0.2 + 1.5 = 1.7)
        let rounded = (value * 1_000_000_000.0).round() / 1_000_000_000.0;
        format!("{rounded}")
    }
}
