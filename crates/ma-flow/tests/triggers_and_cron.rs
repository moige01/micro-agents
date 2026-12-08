use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use chrono::{TimeZone, Utc};
use hmac::{Hmac, Mac};
use ma_core::config::CredentialProfile;
use ma_core::domain::{FlowRunRecord, FlowRunStatus, ListFilter, SecretBytes};
use ma_core::ids::FlowRunId;
use ma_core::manifest::{
    AgentManifest, CliConfig, CliProfile, ConcurrencyConfig, ConcurrencyConflict, EgressPolicy,
    FlowManifest, FlowStep, FlowTriggerBinding, ManifestBundle, OutputMode, ResourceLimits,
    StepKind, TriggerManifest, TriggerMode, compute_bundle_digest,
};
use ma_core::traits::{ObjectStore, SandboxBackend, SecretProvider, StateStore, WebhookRequest};
use ma_flow::FlowRunner;
use ma_flow::cron::{CronRunner, due_ticks};
use ma_flow::triggers::{IngestOutcome, TriggerIngestor, TriggerIngestorConfig};
use ma_secrets::{CredentialResolver, EncryptedFileSecretProvider, MasterKey};
use ma_store::{LocalFsObjectStore, SqliteStateStore};
use ma_vmm::{FakeGuestScenario, FakeSandboxBackend};
use serde_json::json;
use sha2::Sha256;
use tempfile::TempDir;

type HmacSha256 = Hmac<Sha256>;

fn sign_hmac_sha256(secret: &[u8], payload: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).unwrap();
    mac.update(payload);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

async fn setup_test_env(
    tmp: &TempDir,
    max_payload_bytes: usize,
) -> (
    Arc<SqliteStateStore>,
    Arc<LocalFsObjectStore>,
    FlowRunner,
    TriggerIngestor,
) {
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(br#"{"ok":true}"#.to_vec()),
        exit_code: Some(0),
        ..FakeGuestScenario::default()
    }));

    let secrets_path = tmp.path().join("secrets.enc");
    let secrets = Arc::new(
        EncryptedFileSecretProvider::open_or_create(&secrets_path, MasterKey::generate()).unwrap(),
    );
    secrets
        .set_secret(
            "hmac_key",
            SecretBytes::new(b"top-secret-hmac-key".to_vec()),
        )
        .await
        .unwrap();
    secrets
        .set_secret("tok_key", SecretBytes::new(b"static-shared-token".to_vec()))
        .await
        .unwrap();

    let mut profiles = BTreeMap::new();
    profiles.insert(
        "http-hmac".to_owned(),
        CredentialProfile::HmacSecret {
            algorithm: "sha256".to_owned(),
            secret: "hmac_key".to_owned(),
        },
    );
    profiles.insert(
        "http-token".to_owned(),
        CredentialProfile::StaticToken {
            secret: "tok_key".to_owned(),
        },
    );
    let credentials = Arc::new(CredentialResolver::new(profiles, secrets));

    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        Arc::clone(&backend) as Arc<dyn SandboxBackend>,
        tmp.path().join("sandboxes"),
    );

    let cfg = TriggerIngestorConfig {
        max_webhook_payload_bytes: max_payload_bytes,
        replay_window: Duration::from_secs(300),
        ..TriggerIngestorConfig::default()
    };
    let ingestor = TriggerIngestor::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        runner.clone(),
        credentials,
        cfg,
    );

    (state, objects, runner, ingestor)
}

#[expect(
    clippy::too_many_lines,
    reason = "test fixture declaring http-hmac, http-token, and cron triggers in one bundle"
)]
fn make_trigger_bundle(filter: Option<&str>) -> ManifestBundle {
    let digest = "4".repeat(64);
    ManifestBundle {
        triggers: vec![
            TriggerManifest {
                schema_version: "v1".to_owned(),
                name: "hmac-hook".to_owned(),
                connector: "http".to_owned(),
                mode: TriggerMode::Push,
                webhook_credential: Some("http-hmac".to_owned()),
                poll_credential: None,
                poll_interval: None,
                schedule: None,
                repos: Vec::new(),
                events: vec!["deploy.requested".to_owned()],
            },
            TriggerManifest {
                schema_version: "v1".to_owned(),
                name: "token-hook".to_owned(),
                connector: "http".to_owned(),
                mode: TriggerMode::Push,
                webhook_credential: Some("http-token".to_owned()),
                poll_credential: None,
                poll_interval: None,
                schedule: None,
                repos: Vec::new(),
                events: Vec::new(),
            },
            TriggerManifest {
                schema_version: "v1".to_owned(),
                name: "nightly-scan".to_owned(),
                connector: "cron".to_owned(),
                mode: TriggerMode::Poll,
                webhook_credential: None,
                poll_credential: None,
                poll_interval: None,
                schedule: Some("*/5 * * * *".to_owned()),
                repos: Vec::new(),
                events: vec!["cron.tick".to_owned()],
            },
        ],
        agents: vec![AgentManifest {
            schema_version: "v1".to_owned(),
            name: "echo".to_owned(),
            version: "1.0.0".to_owned(),
            description: "Echo".to_owned(),
            image: format!("ghcr.io/acme/echo@sha256:{digest}"),
            resources: ResourceLimits {
                vcpus: 1,
                memory_mib: 256,
                scratch_disk_mib: 256,
            },
            timeout: Duration::from_secs(60),
            cli: CliConfig {
                profile: CliProfile::Custom,
                output_mode: OutputMode::File,
                command: Some("echo".to_owned()),
                args: Vec::new(),
                workdir: None,
            },
            secrets: BTreeMap::new(),
            env: BTreeMap::new(),
            egress: EgressPolicy::default(),
            consults: Vec::new(),
            input_schema: json!({"type": "object"}),
            output_schema: json!({"type": "object", "required": ["ok"]}),
            prompt_template: "Echo".to_owned(),
        }],
        flows: vec![FlowManifest {
            schema_version: "v1".to_owned(),
            name: "triggered-flow".to_owned(),
            triggers: vec![
                FlowTriggerBinding {
                    trigger_ref: "hmac-hook".to_owned(),
                    filter: filter.map(ToOwned::to_owned),
                },
                FlowTriggerBinding {
                    trigger_ref: "token-hook".to_owned(),
                    filter: None,
                },
                FlowTriggerBinding {
                    trigger_ref: "nightly-scan".to_owned(),
                    filter: None,
                },
            ],
            concurrency: Some(ConcurrencyConfig {
                group: "event.concurrency_key".to_owned(),
                on_conflict: ConcurrencyConflict::Allow,
            }),
            fail_fast: true,
            consultation_limits: None,
            consultations: BTreeMap::new(),
            steps: vec![FlowStep {
                id: "run".to_owned(),
                kind: StepKind::Invocation,
                depends_on: Vec::new(),
                when: None,
                agent: Some("echo@^1.0".to_owned()),
                retries: None,
                allow_consult: Vec::new(),
                secrets: BTreeMap::new(),
                workspace: None,
                inputs: BTreeMap::new(),
                connector: None,
                capability: None,
                credential_by_connector: BTreeMap::new(),
                credential: None,
                approval: None,
                target: BTreeMap::new(),
                params: BTreeMap::new(),
            }],
        }],
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end verification of HMAC, static token, replay window, and payload cap"
)]
async fn generic_http_webhook_verifies_hmac_static_token_replay_window_and_payload_cap() {
    let tmp = TempDir::new().unwrap();
    let (_state, _objects, _runner, ingestor) = setup_test_env(&tmp, 512).await;
    let bundle = make_trigger_bundle(None);
    let digest = compute_bundle_digest(&bundle).unwrap();
    let now = Utc::now();

    let body = Bytes::from_static(
        br#"{"type":"deploy.requested","idempotency_key":"dep-1","data":{"env":"prod"}}"#,
    );

    // 1. Missing signature -> Unauthorized (NOT dead-lettered)
    let err = ingestor
        .ingest_http_webhook(
            &bundle,
            &digest,
            "hmac-hook",
            &WebhookRequest {
                headers: BTreeMap::new(),
                body: body.clone(),
            },
            now,
        )
        .await
        .unwrap_err();
    assert!(err.is_unauthorized());

    // 2. Tampered signature -> Unauthorized
    let err = ingestor
        .ingest_http_webhook(
            &bundle,
            &digest,
            "hmac-hook",
            &WebhookRequest {
                headers: BTreeMap::from([(
                    "x-hub-signature-256".to_owned(),
                    "sha256=0000000000000000000000000000000000000000000000000000000000000000"
                        .to_owned(),
                )]),
                body: body.clone(),
            },
            now,
        )
        .await
        .unwrap_err();
    assert!(err.is_unauthorized());

    // 3. Stale replay-window timestamp -> Unauthorized
    let stale_ts = (now.timestamp() - 600).to_string();
    let stale_sig = sign_hmac_sha256(b"top-secret-hmac-key", &body);
    let err = ingestor
        .ingest_http_webhook(
            &bundle,
            &digest,
            "hmac-hook",
            &WebhookRequest {
                headers: BTreeMap::from([
                    ("x-hub-signature-256".to_owned(), stale_sig),
                    ("x-webhook-timestamp".to_owned(), stale_ts),
                ]),
                body: body.clone(),
            },
            now,
        )
        .await
        .unwrap_err();
    assert!(err.is_unauthorized());

    // 4. Oversized payload -> PayloadTooLarge
    let huge = Bytes::from(vec![b'a'; 1024]);
    let err = ingestor
        .ingest_http_webhook(
            &bundle,
            &digest,
            "hmac-hook",
            &WebhookRequest {
                headers: BTreeMap::new(),
                body: huge,
            },
            now,
        )
        .await
        .unwrap_err();
    assert!(err.is_payload_too_large());

    // 5. Valid HMAC over `<timestamp>.<body>` + fresh timestamp -> Accepted
    let fresh_ts = now.timestamp().to_string();
    let valid_sig = sign_hmac_sha256(
        b"top-secret-hmac-key",
        format!("{fresh_ts}.{}", std::str::from_utf8(&body).unwrap()).as_bytes(),
    );
    let outcome = ingestor
        .ingest_http_webhook(
            &bundle,
            &digest,
            "hmac-hook",
            &WebhookRequest {
                headers: BTreeMap::from([
                    ("x-hub-signature-256".to_owned(), valid_sig),
                    ("x-webhook-timestamp".to_owned(), fresh_ts),
                ]),
                body,
            },
            now,
        )
        .await
        .unwrap();
    match outcome {
        IngestOutcome::Accepted { flow_run_ids, .. } => assert_eq!(flow_run_ids.len(), 1),
        other => panic!("expected Accepted, got {other:?}"),
    }

    // 6. Static token verification
    let tok_body = Bytes::from_static(br#"{"idempotency_key":"tok-1","data":{"x":1}}"#);
    let bad_tok = ingestor
        .ingest_http_webhook(
            &bundle,
            &digest,
            "token-hook",
            &WebhookRequest {
                headers: BTreeMap::from([("x-webhook-token".to_owned(), "wrong".to_owned())]),
                body: tok_body.clone(),
            },
            now,
        )
        .await
        .unwrap_err();
    assert!(bad_tok.is_unauthorized());

    let ok_tok = ingestor
        .ingest_http_webhook(
            &bundle,
            &digest,
            "token-hook",
            &WebhookRequest {
                headers: BTreeMap::from([(
                    "x-webhook-token".to_owned(),
                    "static-shared-token".to_owned(),
                )]),
                body: tok_body,
            },
            now,
        )
        .await
        .unwrap();
    assert!(matches!(ok_tok, IngestOutcome::Accepted { .. }));
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "runs concurrent bursts verifying dedup on both delivery_id and semantic idempotency_key"
)]
async fn concurrent_duplicate_webhooks_deduplicate_by_delivery_id_and_idempotency_key() {
    let tmp = TempDir::new().unwrap();
    let (state, _objects, _runner, ingestor) = setup_test_env(&tmp, 64 * 1024).await;
    let bundle = make_trigger_bundle(None);
    let digest = compute_bundle_digest(&bundle).unwrap();
    let now = Utc::now();

    // 1. 12 concurrent requests sharing the same provider_delivery_id (distinct semantic keys).
    let mut tasks = Vec::new();
    for i in 0..12 {
        let ing = ingestor.clone();
        let b = bundle.clone();
        let d = digest.clone();
        tasks.push(tokio::spawn(async move {
            let body = Bytes::from(
                json!({
                    "type": "deploy.requested",
                    "idempotency_key": format!("diff-idem-{i}"),
                    "data": {"i": i}
                })
                .to_string(),
            );
            let sig = sign_hmac_sha256(b"top-secret-hmac-key", &body);
            ing.ingest_http_webhook(
                &b,
                &d,
                "hmac-hook",
                &WebhookRequest {
                    headers: BTreeMap::from([
                        ("x-hub-signature-256".to_owned(), sig),
                        ("x-delivery-id".to_owned(), "shared-delivery-001".to_owned()),
                    ]),
                    body,
                },
                now,
            )
            .await
            .unwrap()
        }));
    }
    let mut accepted = 0;
    let mut deduped = 0;
    for t in tasks {
        match t.await.unwrap() {
            IngestOutcome::Accepted { .. } => accepted += 1,
            IngestOutcome::Deduplicated { .. } => deduped += 1,
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
    assert_eq!(accepted, 1);
    assert_eq!(deduped, 11);

    // 2. 12 concurrent requests with distinct delivery IDs sharing the same semantic idempotency_key.
    let mut tasks2 = Vec::new();
    for i in 0..12 {
        let ing = ingestor.clone();
        let b = bundle.clone();
        let d = digest.clone();
        tasks2.push(tokio::spawn(async move {
            let body = Bytes::from(
                json!({
                    "type": "deploy.requested",
                    "idempotency_key": "shared-semantic-key-999",
                    "data": {"i": i}
                })
                .to_string(),
            );
            let sig = sign_hmac_sha256(b"top-secret-hmac-key", &body);
            ing.ingest_http_webhook(
                &b,
                &d,
                "hmac-hook",
                &WebhookRequest {
                    headers: BTreeMap::from([
                        ("x-hub-signature-256".to_owned(), sig),
                        ("x-delivery-id".to_owned(), format!("unique-deliv-{i}")),
                    ]),
                    body,
                },
                now,
            )
            .await
            .unwrap()
        }));
    }
    let mut accepted2 = 0;
    let mut deduped2 = 0;
    for t in tasks2 {
        match t.await.unwrap() {
            IngestOutcome::Accepted { .. } => accepted2 += 1,
            IngestOutcome::Deduplicated { .. } => deduped2 += 1,
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
    assert_eq!(accepted2, 1);
    assert_eq!(deduped2, 11);

    // Exactly 2 total Flow Runs created in SQLite across all 24 concurrent webhooks!
    let runs = state
        .list_flow_runs(ListFilter {
            flow_name: Some("triggered-flow".to_owned()),
            status: None,
            cursor: None,
            limit: 50,
        })
        .await
        .unwrap();
    assert_eq!(runs.items.len(), 2);
}

#[tokio::test]
async fn unparseable_and_failing_events_persist_to_dead_letter_and_replay_cleanly() {
    let tmp = TempDir::new().unwrap();
    let (state, _objects, _runner, ingestor) = setup_test_env(&tmp, 64 * 1024).await;
    let bundle = make_trigger_bundle(Some("event.data.enabled == true"));
    let digest = compute_bundle_digest(&bundle).unwrap();
    let now = Utc::now();

    // 1. Authenticated webhook with corrupt JSON -> persisted to dead_letter
    let corrupt_body = Bytes::from_static(b"{not valid json");
    let sig = sign_hmac_sha256(b"top-secret-hmac-key", &corrupt_body);
    let dlq_res = ingestor
        .ingest_http_webhook(
            &bundle,
            &digest,
            "hmac-hook",
            &WebhookRequest {
                headers: BTreeMap::from([("x-hub-signature-256".to_owned(), sig)]),
                body: corrupt_body,
            },
            now,
        )
        .await
        .unwrap();
    let dlq_id = match dlq_res {
        IngestOutcome::DeadLettered { dead_letter_id, .. } => dead_letter_id,
        other => panic!("expected DeadLettered, got {other:?}"),
    };

    // 2. Subsequent valid webhook is NOT stalled
    let good_body = Bytes::from_static(
        br#"{"type":"deploy.requested","idempotency_key":"good-1","data":{"enabled":true}}"#,
    );
    let good_sig = sign_hmac_sha256(b"top-secret-hmac-key", &good_body);
    let ok_res = ingestor
        .ingest_http_webhook(
            &bundle,
            &digest,
            "hmac-hook",
            &WebhookRequest {
                headers: BTreeMap::from([("x-hub-signature-256".to_owned(), good_sig)]),
                body: good_body,
            },
            now,
        )
        .await
        .unwrap();
    assert!(matches!(ok_res, IngestOutcome::Accepted { .. }));

    // 3. Inspect dead_letters and replay with corrected payload
    let page = state.list_dead_letters(None, 20).await.unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].id, dlq_id);
    assert!(!page.items[0].replayed);

    let replayed = ingestor
        .replay_dead_letter(
            &bundle,
            &digest,
            &dlq_id,
            Some(json!({
                "type": "deploy.requested",
                "idempotency_key": "replayed-1",
                "data": {"enabled": true}
            })),
        )
        .await
        .unwrap();
    assert!(matches!(replayed, IngestOutcome::Accepted { .. }));

    let page_after = state.list_dead_letters(None, 20).await.unwrap();
    assert!(page_after.items[0].replayed);
}

#[tokio::test]
async fn cron_runner_emits_deterministic_idempotency_keys_and_deduplicates_repeated_ticks() {
    let tmp = TempDir::new().unwrap();
    let (state, _objects, _runner, ingestor) = setup_test_env(&tmp, 64 * 1024).await;
    let bundle = make_trigger_bundle(None);
    let digest = compute_bundle_digest(&bundle).unwrap();

    let t0 = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();
    let t1 = Utc.with_ymd_and_hms(2026, 12, 1, 12, 12, 0).unwrap();
    let ticks = due_ticks("*/5 * * * *", t0, t1).unwrap();
    assert_eq!(
        ticks,
        vec![
            Utc.with_ymd_and_hms(2026, 12, 1, 12, 5, 0).unwrap(),
            Utc.with_ymd_and_hms(2026, 12, 1, 12, 10, 0).unwrap(),
        ]
    );

    let cron = CronRunner::new(Arc::clone(&state) as Arc<dyn StateStore>, ingestor);
    // First poll initializes cursor at t0 (no historical backfill).
    let init_outcomes = cron.tick_once(&bundle, &digest, t0).await.unwrap();
    assert_eq!(init_outcomes, Vec::new());

    // Advance clock to t1 -> fires 2 deterministic ticks (12:05 and 12:10).
    let outcomes = cron.tick_once(&bundle, &digest, t1).await.unwrap();
    assert_eq!(outcomes.len(), 2);
    assert!(
        outcomes
            .iter()
            .all(|o| matches!(o, IngestOutcome::Accepted { .. }))
    );

    // Re-running at t1 produces 0 new ticks; even forcing the same window deduplicates cleanly.
    let repeat = cron.tick_once(&bundle, &digest, t1).await.unwrap();
    assert_eq!(repeat, Vec::new());

    let forced_dup = cron
        .dispatch_ticks_in_window(&bundle, &digest, "nightly-scan", t0, t1)
        .await
        .unwrap();
    assert_eq!(forced_dup.len(), 2);
    assert!(
        forced_dup
            .iter()
            .all(|o| matches!(o, IngestOutcome::Deduplicated { .. }))
    );
}

fn hmac_request(sig: String, extra: &[(&str, String)], body: &Bytes) -> WebhookRequest {
    let mut headers = BTreeMap::from([("x-hub-signature-256".to_owned(), sig)]);
    for (k, v) in extra {
        headers.insert((*k).to_owned(), v.clone());
    }
    WebhookRequest {
        headers,
        body: body.clone(),
    }
}

#[tokio::test]
async fn body_only_signature_cannot_be_replayed_with_fresh_unsigned_headers() {
    let tmp = TempDir::new().unwrap();
    let (state, _objects, _runner, ingestor) = setup_test_env(&tmp, 64 * 1024).await;
    let bundle = make_trigger_bundle(None);
    let digest = compute_bundle_digest(&bundle).unwrap();
    let now = Utc::now();
    let key = b"top-secret-hmac-key";

    // No idempotency_key in the body: dedupe must not depend on unsigned headers.
    let body = Bytes::from_static(br#"{"type":"deploy.requested","data":{"env":"prod"}}"#);
    let body_sig = sign_hmac_sha256(key, &body);

    // A body-only signature is not accepted together with an (unsigned) timestamp header.
    let err = ingestor
        .ingest_http_webhook(
            &bundle,
            &digest,
            "hmac-hook",
            &hmac_request(
                body_sig.clone(),
                &[("x-webhook-timestamp", now.timestamp().to_string())],
                &body,
            ),
            now,
        )
        .await
        .unwrap_err();
    assert!(err.is_unauthorized());

    let first = ingestor
        .ingest_http_webhook(
            &bundle,
            &digest,
            "hmac-hook",
            &hmac_request(
                body_sig.clone(),
                &[("x-delivery-id", "deliv-1".to_owned())],
                &body,
            ),
            now,
        )
        .await
        .unwrap();
    assert!(matches!(first, IngestOutcome::Accepted { .. }));

    // Replaying the captured body with new delivery and idempotency headers is deduplicated.
    let replay = ingestor
        .ingest_http_webhook(
            &bundle,
            &digest,
            "hmac-hook",
            &hmac_request(
                body_sig,
                &[
                    ("x-delivery-id", "deliv-2".to_owned()),
                    ("x-idempotency-key", "attacker-chosen".to_owned()),
                ],
                &body,
            ),
            now,
        )
        .await
        .unwrap();
    assert!(
        matches!(replay, IngestOutcome::Deduplicated { .. }),
        "replay must be deduplicated, got {replay:?}"
    );

    let runs = state
        .list_flow_runs(ListFilter {
            flow_name: Some("triggered-flow".to_owned()),
            status: None,
            cursor: None,
            limit: 50,
        })
        .await
        .unwrap();
    assert_eq!(runs.items.len(), 1);
}

#[tokio::test]
async fn invalid_cron_trigger_does_not_block_later_cron_triggers() {
    let tmp = TempDir::new().unwrap();
    let (state, _objects, _runner, ingestor) = setup_test_env(&tmp, 64 * 1024).await;
    let mut bundle = make_trigger_bundle(None);
    let mut broken = bundle
        .triggers
        .iter()
        .find(|t| t.name == "nightly-scan")
        .unwrap()
        .clone();
    broken.name = "broken-cron".to_owned();
    broken.schedule = Some("not a cron expression".to_owned());
    bundle.triggers.insert(0, broken);
    let digest = compute_bundle_digest(&bundle).unwrap();

    let t0 = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();
    let t1 = Utc.with_ymd_and_hms(2026, 12, 1, 12, 12, 0).unwrap();
    let cron = CronRunner::new(Arc::clone(&state) as Arc<dyn StateStore>, ingestor);
    cron.tick_once(&bundle, &digest, t0).await.unwrap();

    let err = cron.tick_once(&bundle, &digest, t1).await.unwrap_err();
    assert!(err.is_invalid_schedule(), "unexpected error: {err}");

    // The valid trigger after the broken one still fired and advanced its watermark.
    let cursor = state
        .get_cursor("nightly-scan", "cron")
        .await
        .unwrap()
        .expect("nightly-scan cursor");
    assert_eq!(
        cursor.cursor,
        Utc.with_ymd_and_hms(2026, 12, 1, 12, 10, 0)
            .unwrap()
            .to_rfc3339()
    );
}

#[tokio::test]
async fn secondary_flow_supersede_cancels_every_page_of_in_flight_runs() {
    let tmp = TempDir::new().unwrap();
    let (state, _objects, _runner, ingestor) = setup_test_env(&tmp, 64 * 1024).await;
    let mut bundle = make_trigger_bundle(None);
    bundle.flows[0].concurrency = Some(ConcurrencyConfig {
        group: "event.concurrency_key".to_owned(),
        on_conflict: ConcurrencyConflict::CancelInProgress,
    });
    let mut secondary = bundle.flows[0].clone();
    secondary.name = "secondary-flow".to_owned();
    bundle.flows.push(secondary);
    let digest = compute_bundle_digest(&bundle).unwrap();

    // More in-flight runs than one listing page holds.
    let seeded = 205;
    for _ in 0..seeded {
        state
            .insert_flow_run(FlowRunRecord {
                id: FlowRunId::new(),
                flow_name: "secondary-flow".to_owned(),
                bundle_digest: digest.clone(),
                trigger_event_id: None,
                status: FlowRunStatus::Queued,
                concurrency_key: Some("grp-1".to_owned()),
                input_json: json!({}),
                output_json: None,
                failure_class: None,
                failure_code: None,
                error_message: None,
                trace_id: "trace".to_owned(),
                created_at: Utc::now(),
                started_at: None,
                finished_at: None,
            })
            .await
            .unwrap();
    }

    let body = Bytes::from(
        json!({
            "type": "deploy.requested",
            "idempotency_key": "supersede-1",
            "concurrency_key": "grp-1",
        })
        .to_string(),
    );
    let sig = sign_hmac_sha256(b"top-secret-hmac-key", &body);
    let outcome = ingestor
        .ingest_http_webhook(
            &bundle,
            &digest,
            "hmac-hook",
            &hmac_request(sig, &[], &body),
            Utc::now(),
        )
        .await
        .unwrap();
    let IngestOutcome::Accepted { flow_run_ids, .. } = outcome else {
        panic!("unexpected outcome: {outcome:?}");
    };

    let mut still_queued = 0;
    let mut cursor = None;
    loop {
        let page = state
            .list_flow_runs(ListFilter {
                flow_name: Some("secondary-flow".to_owned()),
                status: Some(FlowRunStatus::Queued),
                cursor,
                limit: 200,
            })
            .await
            .unwrap();
        still_queued += page
            .items
            .iter()
            .filter(|r| !flow_run_ids.contains(&r.id))
            .count();
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(still_queued, 0, "seeded secondary runs left queued");
}
