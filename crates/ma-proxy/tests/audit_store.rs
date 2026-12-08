use std::sync::Arc;

use chrono::{TimeZone, Utc};
use ma_core::ids::{FlowRunId, InvocationId};
use ma_core::traits::{AuditEntry, AuditFilter, AuditStore, ObjectStore};
use ma_proxy::audit::{InvocationAuditLog, SqliteAuditStore, weekly_shard_filename};
use ma_store::LocalFsObjectStore;
use tempfile::TempDir;

fn sample_entry(
    timestamp: chrono::DateTime<Utc>,
    flow_run_id: &FlowRunId,
    invocation_id: &InvocationId,
    host: &str,
    decision: &str,
    reason: Option<&str>,
) -> AuditEntry {
    AuditEntry {
        timestamp,
        flow_run_id: flow_run_id.clone(),
        invocation_id: invocation_id.clone(),
        host: host.to_owned(),
        port: 443,
        method: Some("POST".to_owned()),
        decision: decision.to_owned(),
        reason: reason.map(str::to_owned),
        bytes_sent: 128,
        bytes_received: 512,
    }
}

#[tokio::test]
async fn weekly_sqlite_audit_store_shards_fans_out_paginates_redacts_and_expires_in_o1() {
    let tmp = TempDir::new().expect("tempdir");
    let telemetry_dir = tmp.path().join("telemetry");
    let store = Arc::new(SqliteAuditStore::open(&telemetry_dir).expect("open audit store"));
    store.register_secret_for_redaction("sk-ant-real-super-secret-value");

    let run_id = FlowRunId::new();
    let inv_id = InvocationId::new();

    let ts_old = Utc.with_ymd_and_hms(2026, 1, 10, 12, 0, 0).unwrap();
    let ts_week1 = Utc.with_ymd_and_hms(2026, 11, 20, 12, 0, 0).unwrap();
    let ts_week2 = Utc.with_ymd_and_hms(2026, 11, 27, 12, 0, 0).unwrap();
    let now = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();

    store
        .record(sample_entry(
            ts_old,
            &run_id,
            &inv_id,
            "old.example.com",
            "allow",
            None,
        ))
        .await
        .expect("record old");
    store
        .record(sample_entry(
            ts_week1,
            &run_id,
            &inv_id,
            "api.anthropic.com",
            "allow",
            Some("leaked ma_sec_1234567890abcdef1234 and sk-ant-real-super-secret-value"),
        ))
        .await
        .expect("record w1");
    store
        .record(sample_entry(
            ts_week2,
            &run_id,
            &inv_id,
            "evil.example.com",
            "deny",
            Some("sentinel_exfiltration"),
        ))
        .await
        .expect("record w2");
    store.flush().await.expect("flush");

    // Verify separate weekly shard files exist
    assert!(telemetry_dir.join(weekly_shard_filename(ts_old)).exists());
    assert!(telemetry_dir.join(weekly_shard_filename(ts_week1)).exists());
    assert!(telemetry_dir.join(weekly_shard_filename(ts_week2)).exists());

    // Fan-out across at most 2 newest shards (week2 + week1), newest-first, paginated limit=1
    let page1 = store
        .query(AuditFilter {
            flow_run_id: Some(run_id.clone()),
            invocation_id: Some(inv_id.clone()),
            decision: None,
            cursor: None,
            limit: 1,
        })
        .await
        .expect("query page 1");
    assert_eq!(page1.items.len(), 1);
    assert_eq!(page1.items[0].host, "evil.example.com");
    assert!(page1.next_cursor.is_some());

    let page2 = store
        .query(AuditFilter {
            flow_run_id: Some(run_id.clone()),
            invocation_id: Some(inv_id.clone()),
            decision: None,
            cursor: page1.next_cursor,
            limit: 10,
        })
        .await
        .expect("query page 2");
    assert_eq!(page2.items.len(), 1);
    assert_eq!(page2.items[0].host, "api.anthropic.com");
    let reason = page2.items[0].reason.as_deref().unwrap_or_default();
    assert!(!reason.contains("ma_sec_1234567890abcdef1234"));
    assert!(!reason.contains("sk-ant-real-super-secret-value"));
    assert!(reason.contains("[REDACTED_SENTINEL]"));
    assert!(reason.contains("[REDACTED_SECRET]"));

    // Decision filter returns only denials
    let denies = store
        .query(AuditFilter {
            decision: Some("deny".to_owned()),
            limit: 10,
            ..AuditFilter::default()
        })
        .await
        .expect("query denies");
    assert_eq!(denies.items.len(), 1);
    assert_eq!(denies.items[0].decision, "deny");

    // O(1) TTL shard expiry closes handles and unlinks expired shard (>30d) while keeping recent
    let expired = store
        .expire_shards_before(now, 30)
        .await
        .expect("expire shards");
    assert_eq!(expired, 1);
    assert!(!telemetry_dir.join(weekly_shard_filename(ts_old)).exists());
    assert!(telemetry_dir.join(weekly_shard_filename(ts_week1)).exists());
    assert!(telemetry_dir.join(weekly_shard_filename(ts_week2)).exists());
}

#[tokio::test]
async fn invocation_audit_log_archives_redacted_jsonl_artifact_to_object_store() {
    let tmp = TempDir::new().expect("tempdir");
    let store = Arc::new(SqliteAuditStore::open(tmp.path().join("telemetry")).expect("audit"));
    let obj_store = LocalFsObjectStore::new(tmp.path().join("objects")).expect("object store");

    let run_id = FlowRunId::new();
    let inv_id = InvocationId::new();
    let inv_log = InvocationAuditLog::new(run_id.clone(), inv_id.clone(), store);
    inv_log.register_secret("sk-ant-real-super-secret-value");

    inv_log
        .record(AuditEntry {
            timestamp: Utc.with_ymd_and_hms(2026, 11, 20, 12, 0, 0).unwrap(),
            flow_run_id: run_id.clone(),
            invocation_id: inv_id.clone(),
            host: "api.anthropic.com".to_owned(),
            port: 443,
            method: Some("POST".to_owned()),
            decision: "allow".to_owned(),
            reason: Some(
                "leaked ma_sec_1234567890abcdef1234 and sk-ant-real-super-secret-value".to_owned(),
            ),
            bytes_sent: 128,
            bytes_received: 512,
        })
        .await;
    inv_log
        .record(AuditEntry {
            timestamp: Utc.with_ymd_and_hms(2026, 11, 27, 12, 0, 0).unwrap(),
            flow_run_id: run_id,
            invocation_id: inv_id,
            host: "evil.example.com".to_owned(),
            port: 443,
            method: Some("POST".to_owned()),
            decision: "deny".to_owned(),
            reason: Some("sentinel_exfiltration".to_owned()),
            bytes_sent: 0,
            bytes_received: 0,
        })
        .await;

    let meta = inv_log
        .archive_to_object_store(&obj_store)
        .await
        .expect("archive jsonl");
    let raw = obj_store.get(&meta.key).await.expect("read artifact");
    let text = std::str::from_utf8(&raw).expect("utf-8 jsonl");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(!text.contains("ma_sec_1234567890abcdef1234"));
    assert!(!text.contains("sk-ant-real-super-secret-value"));
}

#[tokio::test]
async fn query_tolerates_uninitialized_shard_and_concurrent_first_flush() {
    let tmp = TempDir::new().expect("tempdir");
    let telemetry_dir = tmp.path().join("telemetry");
    let store = Arc::new(SqliteAuditStore::open(&telemetry_dir).expect("open audit store"));

    // Simulate a newly created empty shard file before DDL has committed.
    let ts_empty = Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap();
    let empty_shard = telemetry_dir.join(weekly_shard_filename(ts_empty));
    std::fs::File::create(&empty_shard).expect("create empty shard file");

    let page = store
        .query(AuditFilter::default())
        .await
        .expect("query must tolerate uninitialized shard without failing with no such table");
    assert_eq!(page.items, Vec::<AuditEntry>::new());

    // Now race concurrent queries against first-time creation and flush of multiple fresh shards.
    let run_id = FlowRunId::new();
    let inv_id = InvocationId::new();
    let reader_store = Arc::clone(&store);
    let reader_run = run_id.clone();
    let reader = tokio::spawn(async move {
        for _ in 0..50 {
            reader_store
                .query(AuditFilter {
                    flow_run_id: Some(reader_run.clone()),
                    limit: 50,
                    ..AuditFilter::default()
                })
                .await
                .expect("concurrent audit query must never fail during shard initialization");
        }
    });

    for week_offset in 0_i64..4 {
        let ts = Utc.with_ymd_and_hms(2026, 11, 1, 12, 0, 0).unwrap()
            + chrono::Duration::weeks(week_offset);
        store
            .record(sample_entry(
                ts,
                &run_id,
                &inv_id,
                "api.anthropic.com",
                "deny",
                Some("sentinel_exfiltration"),
            ))
            .await
            .expect("record entry");
        store.flush().await.expect("flush shard");
    }

    reader.await.expect("reader task finished cleanly");
    let final_page = store
        .query(AuditFilter {
            flow_run_id: Some(run_id),
            decision: Some("deny".to_owned()),
            limit: 50,
            ..AuditFilter::default()
        })
        .await
        .expect("final query");
    // Fan-out inspects the newest 2 shards: the empty 2026-W49 shard + 2026-W47 (1 row).
    assert_eq!(final_page.items.len(), 1);
}

struct NullAuditStore;

#[async_trait::async_trait]
impl AuditStore for NullAuditStore {
    async fn record(&self, _entry: AuditEntry) -> Result<(), ma_core::traits::AuditError> {
        Ok(())
    }

    async fn query(
        &self,
        _filter: AuditFilter,
    ) -> Result<ma_core::domain::Page<AuditEntry>, ma_core::traits::AuditError> {
        Ok(ma_core::domain::Page {
            items: Vec::new(),
            next_cursor: None,
        })
    }
}

#[tokio::test]
async fn invocation_audit_log_keeps_exfiltration_and_allowed_entries_after_denial_flood() {
    let tmp = TempDir::new().expect("tempdir");
    let objects = LocalFsObjectStore::new(tmp.path().join("objects")).expect("object store");
    let run_id = FlowRunId::new();
    let inv_id = InvocationId::new();
    let log = InvocationAuditLog::new(run_id.clone(), inv_id.clone(), Arc::new(NullAuditStore));
    let ts = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();

    for _ in 0..10_050 {
        log.record(sample_entry(
            ts,
            &run_id,
            &inv_id,
            "denied.example",
            "deny",
            Some("host_not_allowlisted"),
        ))
        .await;
    }
    log.record(sample_entry(
        ts,
        &run_id,
        &inv_id,
        "api.github.com",
        "allow",
        None,
    ))
    .await;
    log.record(sample_entry(
        ts,
        &run_id,
        &inv_id,
        "attacker.example",
        "deny",
        Some("sentinel_exfiltration"),
    ))
    .await;

    let snapshot = log.snapshot();
    assert!(
        snapshot
            .iter()
            .any(|e| e.reason.as_deref() == Some("sentinel_exfiltration")),
        "sentinel_exfiltration entry must survive a denial flood"
    );
    assert!(
        snapshot.iter().any(|e| e.decision == "allow"),
        "allowed entries must survive a denial flood"
    );
    assert!(log.dropped_entries() > 0);

    let meta = log
        .archive_to_object_store(&objects)
        .await
        .expect("archive");
    let bytes = objects.get(&meta.key).await.expect("read jsonl");
    let text = String::from_utf8(bytes.to_vec()).expect("utf8");
    let last_line = text.lines().last().expect("trailer line");
    let trailer: serde_json::Value = serde_json::from_str(last_line).expect("trailer JSON");
    assert_eq!(trailer["type"], "truncated");
    assert_eq!(
        trailer["dropped_entries"].as_u64(),
        Some(log.dropped_entries())
    );
}
