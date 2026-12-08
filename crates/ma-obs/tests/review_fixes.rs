use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use chrono::{TimeZone, Utc};
use ma_core::ids::{FlowRunId, InvocationId, ObjectKey};
use ma_core::manifest::CliProfile;
use ma_core::traits::{
    MetricSample, MetricsSink, ObjectMeta, ObjectStore, ObjectStoreError, StoreError,
};
use ma_obs::ObsError;
use ma_obs::logs::{
    LogBus, LogBusConfig, LogIngestOptions, LogSpoolConfig, StreamRedactor, ingest_port_5004_stream,
};
use ma_obs::otlp::OtlpExporterConfig;
use ma_obs::rollups::{
    DEFAULT_HISTOGRAM_BUCKETS, QuantileQuery, RollupStoreConfig, SqliteMetricsStore,
};
use ma_obs::service::{
    EventBus, EventStreamItem, ObservabilityDeps, ObservabilityService, ObservabilityServiceConfig,
};
use ma_proto::{LogFrame, LogStreamKind, MAX_LOG_FRAME_LEN, write_frame_limited_async};
use ma_store::{LocalFsObjectStore, SqliteStateStore};
use ma_vmm::probe::FakeResourceProbe;
use tempfile::TempDir;
use tokio::io::AsyncRead;

fn redact_chunks(redactor: &mut StreamRedactor, chunks: &[&[u8]]) -> String {
    let mut out = String::new();
    for chunk in chunks {
        out.push_str(&redactor.push(chunk));
    }
    out.push_str(&redactor.finish());
    out
}

#[test]
fn stream_redactor_scrubs_sentinel_split_across_chunks() {
    let mut redactor = StreamRedactor::new(Vec::new());
    let out = redact_chunks(&mut redactor, &[b"key=ma_se", b"c_abc", b"123 done\n"]);
    assert_eq!(out, "key=[REDACTED_SENTINEL] done\n");
}

#[test]
fn stream_redactor_scrubs_extra_secret_split_across_chunks() {
    let mut redactor = StreamRedactor::new(vec!["raw-secret-999".to_owned()]);
    let out = redact_chunks(&mut redactor, &[b"x raw-sec", b"ret-", b"999 y"]);
    assert_eq!(out, "x [REDACTED_SECRET] y");
}

#[test]
fn stream_redactor_emits_complete_lines_without_holding_them_back() {
    let mut redactor = StreamRedactor::new(vec!["raw-secret-999".to_owned()]);
    assert_eq!(redactor.push(b"plain line\n"), "plain line\n");
}

#[test]
fn stream_redactor_keeps_multibyte_utf8_split_across_chunks() {
    let mut redactor = StreamRedactor::new(Vec::new());
    let out = redact_chunks(&mut redactor, &[&[b'a', 0xC3], &[0xA9, b'b']]);
    assert_eq!(out, "a\u{e9}b");
}

#[test]
fn stream_redactor_redacts_oversized_token_without_leaking_its_tail() {
    let mut redactor = StreamRedactor::new(Vec::new());
    let mut first = b"ma_sec_".to_vec();
    first.extend(std::iter::repeat_n(b'a', 4096));
    let out = redact_chunks(&mut redactor, &[&first, b"bbbb tail"]);
    assert_eq!(out, "[REDACTED_SENTINEL] tail");
}

#[test]
fn log_ingest_options_debug_hides_extra_secrets() {
    let opts = LogIngestOptions {
        cli_profile: CliProfile::Custom,
        extra_secrets: vec!["super-secret-value".to_owned()],
        spool: LogSpoolConfig::default(),
    };
    let rendered = format!("{opts:?}");
    assert!(!rendered.contains("super-secret-value"), "{rendered}");
}

#[test]
fn otlp_exporter_config_debug_hides_header_values() {
    let mut headers = BTreeMap::new();
    headers.insert("authorization".to_owned(), "Bearer tok-123456".to_owned());
    let config = OtlpExporterConfig {
        headers,
        ..OtlpExporterConfig::default()
    };
    let rendered = format!("{config:?}");
    assert!(!rendered.contains("tok-123456"), "{rendered}");
    assert!(rendered.contains("authorization"), "{rendered}");
}

#[test]
fn stream_redactor_debug_hides_secrets() {
    let redactor = StreamRedactor::new(vec!["hidden-value-1".to_owned()]);
    assert!(!format!("{redactor:?}").contains("hidden-value-1"));
}

#[test]
fn obs_error_from_store_error_keeps_the_source() {
    let err = ObsError::from(StoreError::backend("disk on fire"));
    assert!(err.is_storage());
    let source = err.source().expect("store error kept as source");
    assert!(source.to_string().contains("disk on fire"));
}

async fn write_frames<W>(mut tx: W, frames: Vec<LogFrame>)
where
    W: tokio::io::AsyncWrite + Unpin,
{
    for frame in frames {
        write_frame_limited_async(&mut tx, &frame, MAX_LOG_FRAME_LEN)
            .await
            .unwrap();
    }
}

fn frame(stream: LogStreamKind, seq: u64, data: &[u8]) -> LogFrame {
    LogFrame {
        stream,
        seq,
        ts_ms: 1_700_000_000_000 + seq,
        data: data.to_vec(),
    }
}

#[tokio::test]
async fn port_5004_ingest_redacts_secrets_split_across_frames() {
    let tmp = TempDir::new().unwrap();
    let store = LocalFsObjectStore::new(tmp.path().join("objects")).unwrap();
    let bus = LogBus::new(LogBusConfig::default());
    let invocation_id = InvocationId::new();
    let (guest_tx, host_rx) = tokio::io::duplex(64 * 1024);

    let writer = tokio::spawn(write_frames(
        guest_tx,
        vec![
            frame(LogStreamKind::Stderr, 1, b"token ma_sec_ab"),
            frame(LogStreamKind::Stdout, 2, b"raw-sec"),
            frame(LogStreamKind::Stderr, 3, b"cd1234 end\n"),
            frame(LogStreamKind::Stdout, 4, b"ret-1 ok"),
        ],
    ));

    let opts = LogIngestOptions {
        extra_secrets: vec!["raw-secret-1".to_owned()],
        ..LogIngestOptions::default()
    };
    let result = ingest_port_5004_stream(
        host_rx,
        &FlowRunId::new(),
        &invocation_id,
        &bus,
        &store,
        opts,
    )
    .await
    .unwrap();
    writer.await.unwrap();

    assert!(!result.log_tail.contains("abcd1234"), "{}", result.log_tail);
    assert!(!result.log_tail.contains("cd1234"), "{}", result.log_tail);
    assert!(!result.log_tail.contains("ret-1"), "{}", result.log_tail);
    assert!(result.log_tail.contains("[REDACTED_SENTINEL] end"));
    assert!(result.log_tail.contains("[REDACTED_SECRET] ok"));

    let replay = bus.snapshot_replay(&invocation_id).unwrap();
    let joined: String = replay.iter().map(|e| e.text.as_str()).collect();
    assert!(!joined.contains("cd1234"), "{joined}");
    assert!(!joined.contains("ret-1"), "{joined}");
}

#[tokio::test]
async fn port_5004_ingest_finishes_live_stream_when_cancelled() {
    let tmp = TempDir::new().unwrap();
    let store = LocalFsObjectStore::new(tmp.path().join("objects")).unwrap();
    let bus = LogBus::new(LogBusConfig::default());
    let invocation_id = InvocationId::new();
    let (_guest_tx, host_rx) = tokio::io::duplex(1024);

    let flow_run_id = FlowRunId::new();
    let ingest = ingest_port_5004_stream(
        host_rx,
        &flow_run_id,
        &invocation_id,
        &bus,
        &store,
        LogIngestOptions::default(),
    );
    let timed_out = tokio::time::timeout(Duration::from_millis(50), ingest).await;
    assert!(
        timed_out.is_err(),
        "ingest should still be waiting for frames"
    );
    assert!(!bus.is_live(&invocation_id));
}

fn sample(name: &str, value: f64, ts: chrono::DateTime<Utc>) -> MetricSample {
    MetricSample {
        name: name.to_owned(),
        value,
        timestamp: ts,
        labels: BTreeMap::new(),
    }
}

#[tokio::test]
async fn rollup_writer_flushes_on_interval_under_continuous_load() {
    let tmp = TempDir::new().unwrap();
    let store = SqliteMetricsStore::open(
        tmp.path().join("telemetry"),
        RollupStoreConfig {
            channel_capacity: 1024,
            flush_interval_ms: 100,
            histogram_bounds: DEFAULT_HISTOGRAM_BUCKETS.to_vec(),
        },
    )
    .unwrap();
    let ts = Utc.with_ymd_and_hms(2026, 3, 10, 12, 0, 0).unwrap();

    // Samples arrive every 10 ms, well inside the 100 ms flush interval, for the whole test: a
    // writer that restarted its window on each sample would never flush.
    let feeding = Arc::new(AtomicBool::new(true));
    let feeder_store = store.clone();
    let feeder_flag = Arc::clone(&feeding);
    let feeder = tokio::spawn(async move {
        while feeder_flag.load(Ordering::Relaxed) {
            feeder_store.try_record(sample("load_seconds", 1.0, ts));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });

    // Generous on purpose: the first flush creates the SQLite file, which is slow on CI disks.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut total = 0_u64;
    while total == 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let points = store
            .query_quantiles(&QuantileQuery {
                metric: "load_seconds".to_owned(),
                start: ts - chrono::Duration::minutes(1),
                end: ts + chrono::Duration::minutes(1),
                step_secs: 60,
                labels_filter: BTreeMap::new(),
            })
            .await
            .unwrap();
        total = points.iter().map(|p| p.count).sum();
    }
    feeding.store(false, Ordering::Relaxed);
    feeder.await.unwrap();
    assert!(
        total > 0,
        "no rollup flushed within 10s while samples kept arriving"
    );
}

#[tokio::test]
async fn millisecond_metrics_use_millisecond_histogram_bounds() {
    let tmp = TempDir::new().unwrap();
    let store =
        SqliteMetricsStore::open(tmp.path().join("telemetry"), RollupStoreConfig::default())
            .unwrap();
    let ts = Utc.with_ymd_and_hms(2026, 3, 10, 12, 0, 0).unwrap();
    for _ in 0..10 {
        store
            .record(sample("phase_exec_ms", 1500.0, ts))
            .await
            .unwrap();
    }
    store.flush().await.unwrap();

    let points = store
        .query_quantiles(&QuantileQuery {
            metric: "phase_exec_ms".to_owned(),
            start: ts - chrono::Duration::minutes(1),
            end: ts + chrono::Duration::minutes(1),
            step_secs: 60,
            labels_filter: BTreeMap::new(),
        })
        .await
        .unwrap();
    let point = points.first().expect("one rollup point");
    let max_bound = *point.histogram.bounds().last().unwrap();
    assert!((max_bound - 600_000.0).abs() < f64::EPSILON, "{max_bound}");
    let p50 = point.p50.unwrap();
    assert!((1000.0..=2500.0).contains(&p50), "p50 = {p50}");
}

#[tokio::test]
async fn hourly_rollups_older_than_ttl_are_expired() {
    let tmp = TempDir::new().unwrap();
    let store =
        SqliteMetricsStore::open(tmp.path().join("telemetry"), RollupStoreConfig::default())
            .unwrap();
    let now = Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap();
    let old = now - chrono::Duration::days(120);
    let recent = now - chrono::Duration::days(1);
    store.record(sample("q_seconds", 1.0, old)).await.unwrap();
    store
        .record(sample("q_seconds", 1.0, recent))
        .await
        .unwrap();
    store.flush().await.unwrap();

    let removed = store.expire_1h_rollups_before(now, 90).await.unwrap();
    assert_eq!(removed, 1);

    let points = store
        .query_quantiles(&QuantileQuery {
            metric: "q_seconds".to_owned(),
            start: old - chrono::Duration::hours(1),
            end: now,
            step_secs: 3600,
            labels_filter: BTreeMap::new(),
        })
        .await
        .unwrap();
    assert_eq!(points.len(), 1);
}

#[tokio::test]
async fn last_event_id_from_before_restart_still_receives_new_events() {
    let bus = EventBus::new(16, 16);
    let mut sub = bus.subscribe(Some(42));
    let published = bus.publish("flow_run.updated", serde_json::json!({}));

    let first = tokio::time::timeout(Duration::from_secs(1), sub.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first, EventStreamItem::Lagged { skipped: 0 });
    let second = tokio::time::timeout(Duration::from_secs(1), sub.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(second, EventStreamItem::Event(published));
}

#[derive(Debug)]
struct HeadOnlyStore {
    inner: LocalFsObjectStore,
}

#[async_trait::async_trait]
impl ObjectStore for HeadOnlyStore {
    async fn put(&self, key: &ObjectKey, data: Bytes) -> Result<ObjectMeta, ObjectStoreError> {
        self.inner.put(key, data).await
    }

    async fn put_stream(
        &self,
        key: &ObjectKey,
        reader: &mut (dyn AsyncRead + Unpin + Send),
        max_bytes: u64,
    ) -> Result<ObjectMeta, ObjectStoreError> {
        self.inner.put_stream(key, reader, max_bytes).await
    }

    async fn get(&self, key: &ObjectKey) -> Result<Bytes, ObjectStoreError> {
        self.inner.get(key).await
    }

    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, ObjectStoreError> {
        self.inner.head(key).await
    }

    async fn list_prefix(&self, _prefix: &str) -> Result<Vec<ObjectKey>, ObjectStoreError> {
        Err(ObjectStoreError::backend(
            "list_prefix must not back /readyz",
        ))
    }

    async fn delete(&self, key: &ObjectKey) -> Result<(), ObjectStoreError> {
        self.inner.delete(key).await
    }
}

fn build_service(tmp: &TempDir) -> ObservabilityService {
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(HeadOnlyStore {
        inner: LocalFsObjectStore::new(tmp.path().join("objects")).unwrap(),
    });
    let probe = Arc::new(FakeResourceProbe::with_capacity(8_192, 4, 20_000));
    let metrics =
        SqliteMetricsStore::open(tmp.path().join("telemetry"), RollupStoreConfig::default())
            .unwrap();
    ObservabilityService::builder(ObservabilityDeps {
        state,
        objects,
        probe,
        metrics,
    })
    .config(ObservabilityServiceConfig::default())
    .build()
}

#[tokio::test]
async fn readyz_probes_object_store_without_listing() {
    let tmp = TempDir::new().unwrap();
    let svc = build_service(&tmp);
    let report = svc.evaluate_readyz().await;
    assert!(report.object_store.ok, "{:?}", report.object_store);
}

#[tokio::test]
async fn health_signals_are_shared_with_clones() {
    let tmp = TempDir::new().unwrap();
    let original = build_service(&tmp);
    let clone = original.clone();
    clone.set_vmm_health(false, Some("vmm down".to_owned()));
    let report = original.evaluate_readyz().await;
    assert!(!report.vmm_backend.ok);
}
