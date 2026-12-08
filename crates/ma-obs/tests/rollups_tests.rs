use std::collections::BTreeMap;

use chrono::{TimeZone, Utc};
use ma_core::ids::{InvocationId, SandboxId};
use ma_core::traits::{
    MetricSample, MetricsQuery, MetricsSink, SandboxResourceSnapshot, TimeseriesQuery,
};
use ma_obs::ring_buffer::{ActiveSandboxMeta, LiveRingBuffer, ProxyCountersSnapshot};
use ma_obs::rollups::{
    DEFAULT_HISTOGRAM_BUCKETS, FixedHistogram, HOURLY_ROLLUP_FILENAME, QuantileQuery,
    RollupStoreConfig, SqliteMetricsStore, weekly_rollup_filename,
};
use ma_vmm::probe::FakeResourceProbe;
use tempfile::TempDir;

#[test]
fn live_ring_buffer_samples_probe_and_enforces_byte_budget_without_disk_io() {
    let probe = FakeResourceProbe::with_capacity(8_192, 8, 50_000);
    let sbx_id = SandboxId::new();
    let inv_id = InvocationId::new();
    probe.set_sandbox_snapshot(
        sbx_id.clone(),
        SandboxResourceSnapshot {
            memory_current_bytes: 256 * 1024 * 1024,
            memory_peak_bytes: 512 * 1024 * 1024,
            cpu_time_ms: 1_250,
            oom_killed: false,
            scratch_bytes: 16 * 1024 * 1024,
        },
    );

    // Small 4 KiB budget forces eviction as samples accumulate
    let ring = LiveRingBuffer::new(4 * 1024);
    let active = vec![ActiveSandboxMeta {
        sandbox_id: sbx_id.clone(),
        invocation_id: inv_id.clone(),
        agent_name: "code-reviewer".to_owned(),
        flow_name: "pr-review".to_owned(),
        pid: Some(42),
        proxy: ProxyCountersSnapshot {
            active_connections: 2,
            requests_allowed: 15,
            requests_denied: 1,
            bytes_sent: 10_000,
            bytes_received: 50_000,
        },
    }];

    for i in 0..64 {
        let ts = Utc.with_ymd_and_hms(2026, 3, 1, 12, 0, 0).unwrap() + chrono::Duration::seconds(i);
        ring.sample_from_probe(
            &probe,
            &active,
            ProxyCountersSnapshot {
                active_connections: 2,
                requests_allowed: 15 + u64::try_from(i).unwrap(),
                requests_denied: 1,
                bytes_sent: 10_000,
                bytes_received: 50_000,
            },
            ts,
        );
    }

    assert!(
        ring.evicted_samples() > 0,
        "must evict oldest samples under cap"
    );
    assert!(ring.estimated_bytes() <= 4 * 1024);

    let snap = ring.snapshot().expect("latest live snapshot");
    assert_eq!(snap.active_sandboxes.len(), 1);
    assert_eq!(snap.active_sandboxes[0].sandbox_id, sbx_id);
    assert_eq!(
        snap.active_sandboxes[0].memory_current_bytes,
        256 * 1024 * 1024
    );
    assert_eq!(snap.proxy_totals.requests_allowed, 15 + 63);
}

#[test]
fn fixed_histogram_merges_additively_and_computes_exact_prometheus_quantiles() {
    let bounds = vec![1.0, 2.0, 5.0, 10.0];
    let mut h1 = FixedHistogram::with_bounds(bounds.clone()).unwrap();
    let mut h2 = FixedHistogram::with_bounds(bounds).unwrap();

    // 50 observations <= 1.0, 45 observations in (1.0, 2.0], 4 observations in (2.0, 5.0], 1 in (5.0, 10.0]
    for _ in 0..50 {
        h1.observe(0.5);
    }
    for _ in 0..45 {
        h2.observe(1.5);
    }
    for _ in 0..4 {
        h2.observe(3.0);
    }
    h2.observe(8.0);

    h1.merge(&h2).unwrap();
    assert_eq!(h1.total_count(), 100);

    // Worked-out Prometheus linear interpolation:
    // p50: rank = 50 -> end of bucket [0, 1.0] (count 50) -> 1.0
    // p95: rank = 95 -> end of bucket (1.0, 2.0] (cum 95) -> 2.0
    // p99: rank = 99 -> end of bucket (2.0, 5.0] (cum 99) -> 5.0
    let p50 = h1.p50().unwrap();
    let p95 = h1.p95().unwrap();
    let p99 = h1.p99().unwrap();
    assert!((p50 - 1.0).abs() < 1e-6, "expected p50=1.0, got {p50}");
    assert!((p95 - 2.0).abs() < 1e-6, "expected p95=2.0, got {p95}");
    assert!((p99 - 5.0).abs() < 1e-6, "expected p99=5.0, got {p99}");
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies 2-shard weekly fan-out, 1h rollups, exact merged quantiles, and O(1) unlink expiry"
)]
async fn weekly_1m_fanout_and_1h_rollups_merge_quantiles_and_expire_via_unlink() {
    let tmp = TempDir::new().unwrap();
    let telemetry_dir = tmp.path().join("telemetry");
    let store = SqliteMetricsStore::open(
        &telemetry_dir,
        RollupStoreConfig {
            channel_capacity: 1024,
            flush_interval_ms: 50,
            histogram_bounds: DEFAULT_HISTOGRAM_BUCKETS.to_vec(),
        },
    )
    .unwrap();

    // Span two consecutive ISO weeks:
    // 2026-03-08 (Sunday, 2026-W10) 23:59:00Z and 2026-03-09 (Monday, 2026-W11) 00:01:00Z
    let week_old = Utc.with_ymd_and_hms(2026, 2, 1, 12, 0, 0).unwrap(); // 2026-W05 (expired)
    let week_a = Utc.with_ymd_and_hms(2026, 3, 8, 23, 59, 10).unwrap(); // 2026-W10
    let week_b = Utc.with_ymd_and_hms(2026, 3, 9, 0, 1, 10).unwrap(); // 2026-W11

    let mut labels = BTreeMap::new();
    labels.insert("agent".to_owned(), "code-reviewer".to_owned());

    // Write an old shard entry to test O(1) unlink expiry
    store
        .record(MetricSample {
            name: "sandbox_exec_seconds".to_owned(),
            labels: labels.clone(),
            value: 1.0,
            timestamp: week_old,
        })
        .await
        .unwrap();

    // Week A: 50 fast observations (0.4s -> <= 0.5s bucket)
    for _ in 0..50 {
        store
            .record(MetricSample {
                name: "sandbox_exec_seconds".to_owned(),
                labels: labels.clone(),
                value: 0.4,
                timestamp: week_a,
            })
            .await
            .unwrap();
    }
    // Week B: 45 observations (0.8s -> <= 1.0s bucket) + 5 slow observations (4.0s -> <= 5.0s bucket)
    for _ in 0..45 {
        store
            .record(MetricSample {
                name: "sandbox_exec_seconds".to_owned(),
                labels: labels.clone(),
                value: 0.8,
                timestamp: week_b,
            })
            .await
            .unwrap();
    }
    for _ in 0..5 {
        store
            .record(MetricSample {
                name: "sandbox_exec_seconds".to_owned(),
                labels: labels.clone(),
                value: 4.0,
                timestamp: week_b,
            })
            .await
            .unwrap();
    }

    store.flush().await.unwrap();

    // Verify all 3 weekly shard files and hourly db exist on disk
    let old_file = telemetry_dir.join(weekly_rollup_filename(week_old));
    let first_week_file = telemetry_dir.join(weekly_rollup_filename(week_a));
    let second_week_file = telemetry_dir.join(weekly_rollup_filename(week_b));
    let hourly_file = telemetry_dir.join(HOURLY_ROLLUP_FILENAME);
    assert!(old_file.exists());
    assert!(first_week_file.exists());
    assert!(second_week_file.exists());
    assert!(hourly_file.exists());

    // Fan-out across week A and week B (2 weekly shards, no ATTACH)
    let start = Utc.with_ymd_and_hms(2026, 3, 8, 23, 0, 0).unwrap();
    let end = Utc.with_ymd_and_hms(2026, 3, 9, 1, 0, 0).unwrap();

    let points_1m = store
        .query_quantiles(&QuantileQuery {
            metric: "sandbox_exec_seconds".to_owned(),
            start,
            end,
            step_secs: 60,
            labels_filter: labels.clone(),
        })
        .await
        .unwrap();
    assert_eq!(
        points_1m.len(),
        2,
        "expected 2 1-minute buckets across 2 weekly shards"
    );

    // Merge the two 1m histograms to verify exact p50/p95/p99 across the window
    let mut merged = points_1m[0].histogram.clone();
    merged.merge(&points_1m[1].histogram).unwrap();
    assert_eq!(merged.total_count(), 100);
    assert!((merged.p50().unwrap() - 0.5).abs() < 1e-6);
    assert!((merged.p95().unwrap() - 1.0).abs() < 1e-6);
    assert!(merged.p99().unwrap() > 2.5 && merged.p99().unwrap() <= 5.0);

    // Query via standard MetricsQuery trait at 1h granularity
    let ts_1h = store
        .query(TimeseriesQuery {
            metric: "sandbox_exec_seconds".to_owned(),
            start,
            end,
            step_secs: 3600,
        })
        .await
        .unwrap();
    assert_eq!(ts_1h.len(), 2, "expected 2 hourly buckets");

    // O(1) unlink expiry: 7d TTL from 2026-03-10 unlinks 2026-W05 while keeping W10 and W11
    let now = Utc.with_ymd_and_hms(2026, 3, 10, 12, 0, 0).unwrap();
    let removed = store.expire_1m_shards_before(now, 7).await.unwrap();
    assert_eq!(removed, 1);
    assert!(!old_file.exists(), "expired weekly shard must be unlinked");
    assert!(first_week_file.exists(), "active W10 shard must remain");
    assert!(second_week_file.exists(), "active W11 shard must remain");
}

#[tokio::test]
async fn bounded_mpsc_drops_excess_writes_without_blocking_and_increments_drop_counter() {
    let tmp = TempDir::new().unwrap();
    // Tiny channel capacity = 1 so bursting while writer commits SQLite deterministically overflows
    let store = SqliteMetricsStore::open(
        tmp.path().join("telemetry"),
        RollupStoreConfig {
            channel_capacity: 1,
            flush_interval_ms: 10,
            histogram_bounds: DEFAULT_HISTOGRAM_BUCKETS.to_vec(),
        },
    )
    .unwrap();

    let now = Utc::now();
    // Seed 1 sample and trigger a flush concurrently so the writer is busy opening/creating SQLite DBs
    store.try_record(MetricSample {
        name: "burst_metric".to_owned(),
        labels: BTreeMap::new(),
        value: 1.0,
        timestamp: now,
    });
    let store_for_flush = store.clone();
    let flush_task = tokio::spawn(async move { store_for_flush.flush().await });
    for i in 0..20_000_u32 {
        store.try_record(MetricSample {
            name: "burst_metric".to_owned(),
            labels: BTreeMap::new(),
            value: f64::from(i),
            timestamp: now,
        });
    }
    flush_task.await.unwrap().unwrap();
    assert!(
        store.dropped_total() > 0,
        "overflowing bounded MPSC channel must increment telemetry_dropped_total without blocking"
    );
}

#[tokio::test]
async fn quantile_queries_treat_a_rollup_db_without_schema_as_empty() {
    let tmp = TempDir::new().unwrap();
    let telemetry_dir = tmp.path().join("telemetry");
    let store = SqliteMetricsStore::open(&telemetry_dir, RollupStoreConfig::default()).unwrap();

    // A writer that has just created the file has not run its schema batch yet.
    let now = Utc.with_ymd_and_hms(2026, 3, 9, 12, 0, 0).unwrap();
    std::fs::File::create(telemetry_dir.join(HOURLY_ROLLUP_FILENAME)).unwrap();
    std::fs::File::create(telemetry_dir.join(weekly_rollup_filename(now))).unwrap();

    for step_secs in [60, 3600] {
        let points = store
            .query_quantiles(&QuantileQuery {
                metric: "invocations_total".to_owned(),
                start: now - chrono::Duration::hours(2),
                end: now,
                step_secs,
                labels_filter: BTreeMap::new(),
            })
            .await
            .unwrap_or_else(|err| panic!("step {step_secs}: {err}"));
        assert!(points.is_empty(), "step {step_secs}: {points:?}");
    }
}
