use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use chrono::Utc;
use http::{StatusCode, header};
use ma_cli::problem::PROBLEM_JSON_CONTENT_TYPE;
use ma_cli::server::auth::hash_bearer_token;
use ma_cli::server::dashboard::{
    DASHBOARD_CSP, MAX_EMBEDDED_DASHBOARD_COMPRESSED_BYTES, embedded_asset_bytes,
    embedded_dashboard_stats,
};
use ma_cli::server::runs::ARTIFACT_CSP;
use ma_cli::server::{DaemonOptions, start_daemon_with_options};
use ma_core::config::{
    ListenersConfig, OperatorListenerConfig, OperatorRole, OperatorTokenConfig, RuntimeConfig,
};
use ma_core::domain::{
    ActionRecord, ActionStatus, ArtifactRecord, DeadLetterRecord, FlowRunRecord, FlowRunStatus,
    InvocationRecord, InvocationStatus, PhaseTimings,
};
use ma_core::ids::{ActionId, ArtifactId, FlowRunId, InvocationId, ObjectKey};
use ma_core::manifest::{
    AgentManifest, CliConfig, CliProfile, EgressPolicy, FlowManifest, FlowStep, FlowTriggerBinding,
    ManifestBundle, OutputMode, ResourceLimits, StepKind, TriggerManifest, TriggerMode,
};
use ma_core::traits::{AuditEntry, AuditStore, MetricSample, MetricsSink, ObjectStore, StateStore};
use ma_core::validate::ValidationMode;
use ma_obs::service::{
    ALERT_HOST_PRESSURE_BRAKE_ACTIVE, ALERT_SENTINEL_EXFILTRATION, ALERT_SPAWN_BREAKER_OPEN,
};
use ma_proxy::audit::SqliteAuditStore;
use ma_store::{BundleStore, LocalFsObjectStore, SqliteStateStore};
use ma_vmm::{FakeGuestScenario, FakeResourceProbe, FakeSandboxBackend};
use serde_json::{Value, json};
use tempfile::TempDir;

fn token_cfg(name: &str, role: OperatorRole, raw: &str) -> OperatorTokenConfig {
    OperatorTokenConfig {
        name: name.to_owned(),
        role,
        token_sha256: Some(hash_bearer_token(raw)),
        secret: None,
    }
}

fn minimal_replay_bundle() -> ManifestBundle {
    ManifestBundle {
        triggers: vec![TriggerManifest {
            schema_version: "v1".to_owned(),
            name: "http-events".to_owned(),
            connector: "http".to_owned(),
            mode: TriggerMode::Push,
            webhook_credential: None,
            poll_credential: None,
            poll_interval: None,
            schedule: None,
            repos: Vec::new(),
            events: vec!["deploy.requested".to_owned()],
        }],
        agents: vec![AgentManifest {
            schema_version: "v1".to_owned(),
            name: "deployer".to_owned(),
            version: "1.0.0".to_owned(),
            description: "Deployer agent".to_owned(),
            image: format!("ghcr.io/acme/deployer@sha256:{}", "d".repeat(64)),
            resources: ResourceLimits {
                vcpus: 1,
                memory_mib: 256,
                scratch_disk_mib: 256,
            },
            timeout: Duration::from_secs(30),
            cli: CliConfig {
                profile: CliProfile::Custom,
                output_mode: OutputMode::File,
                command: Some("deploy".to_owned()),
                args: Vec::new(),
                workdir: None,
            },
            secrets: BTreeMap::new(),
            env: BTreeMap::new(),
            egress: EgressPolicy::default(),
            consults: Vec::new(),
            input_schema: json!({ "type": "object" }),
            output_schema: json!({ "type": "object", "required": ["ok"] }),
            prompt_template: "Deploy".to_owned(),
        }],
        flows: vec![FlowManifest {
            schema_version: "v1".to_owned(),
            name: "deploy-flow".to_owned(),
            triggers: vec![FlowTriggerBinding {
                trigger_ref: "http-events".to_owned(),
                filter: None,
            }],
            concurrency: None,
            fail_fast: true,
            consultation_limits: None,
            consultations: BTreeMap::new(),
            steps: vec![FlowStep {
                id: "deploy".to_owned(),
                kind: StepKind::Invocation,
                depends_on: Vec::new(),
                when: None,
                agent: Some("deployer@^1.0".to_owned()),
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

#[cfg(feature = "embed-ui")]
#[test]
fn embedded_dashboard_bundle_contains_views_4_to_6_stays_under_3_mib_and_has_zero_external_urls() {
    let stats = embedded_dashboard_stats().expect("embed-ui feature enabled");
    assert!(stats.file_count >= 2);
    assert!(
        stats.gzip_compressed_bytes > 0
            && stats.gzip_compressed_bytes < MAX_EMBEDDED_DASHBOARD_COMPRESSED_BYTES,
        "gzip size {} exceeds 3 MiB budget ({})",
        stats.gzip_compressed_bytes,
        MAX_EMBEDDED_DASHBOARD_COMPRESSED_BYTES
    );

    let allowed_non_network_uris = [
        "http://www.w3.org/2000/svg",
        "http://www.w3.org/1998/Math/MathML",
        "http://www.w3.org/1999/xlink",
        "http://www.w3.org/XML/1998/namespace",
        "https://react.dev/errors/",
        "https://tailwindcss.com",
    ];

    let mut combined_js = String::new();
    for path in &stats.asset_paths {
        let bytes = embedded_asset_bytes(path).expect("asset bytes");
        let text = String::from_utf8_lossy(&bytes);
        if std::path::Path::new(path)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("js"))
        {
            combined_js.push_str(&text);
        }
        assert!(
            !text.contains("localStorage"),
            "embedded asset '{path}' must not touch localStorage"
        );
        assert!(
            !text.contains("sessionStorage"),
            "embedded asset '{path}' must not touch sessionStorage"
        );

        let mut stripped = text.into_owned();
        for allowed in allowed_non_network_uris {
            stripped = stripped.replace(allowed, "");
        }
        assert!(
            !stripped.contains("http://") && !stripped.contains("https://"),
            "embedded asset '{path}' contains unexpected external URL"
        );
    }

    assert!(
        combined_js.contains("Action Approval Inbox"),
        "View 4 must be compiled into embedded JS bundle"
    );
    assert!(
        combined_js.contains("Egress Audit, Alerts"),
        "View 5 must be compiled into embedded JS bundle"
    );
    assert!(
        combined_js.contains("Historical 1m / 1h Rollup Charts"),
        "View 6 must be compiled into embedded JS bundle"
    );
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end live-server verification of cookie auth, CSRF/Origin guards, all 6 SPA routes, Action 409/reject/resubmit, cursor-paginated audit, alerts, DLQ replay, and Artifact headers"
)]
async fn live_operator_http_verifies_cookie_auth_csrf_views_4_to_6_and_artifact_security_headers() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");

    // Pre-publish active manifest bundle so DLQ replay executes cleanly
    let obj_store = LocalFsObjectStore::new(runtime_dir.join("objects")).unwrap();
    let bundle_digest = BundleStore::new(obj_store)
        .publish(&minimal_replay_bundle(), ValidationMode::Strict, None)
        .await
        .unwrap();

    // Seed weekly egress audit shard (`audit_YYYY-Www.db`) with allow + deny entries
    let run_id = FlowRunId::new();
    let inv_id = InvocationId::new();
    let audit_store = SqliteAuditStore::open(runtime_dir.join("telemetry")).unwrap();
    audit_store
        .record(AuditEntry {
            timestamp: Utc::now() - chrono::Duration::seconds(10),
            flow_run_id: run_id.clone(),
            invocation_id: inv_id.clone(),
            host: "api.anthropic.com".to_owned(),
            port: 443,
            method: Some("POST".to_owned()),
            decision: "allow".to_owned(),
            reason: None,
            bytes_sent: 1024,
            bytes_received: 4096,
        })
        .await
        .unwrap();
    audit_store
        .record(AuditEntry {
            timestamp: Utc::now(),
            flow_run_id: run_id.clone(),
            invocation_id: inv_id.clone(),
            host: "evil.exfil.invalid".to_owned(),
            port: 443,
            method: Some("POST".to_owned()),
            decision: "deny".to_owned(),
            reason: Some("sentinel_exfiltration".to_owned()),
            bytes_sent: 0,
            bytes_received: 0,
        })
        .await
        .unwrap();
    audit_store.flush().await.unwrap();
    drop(audit_store);

    let cfg = RuntimeConfig {
        runtime_dir: runtime_dir.clone(),
        listeners: ListenersConfig {
            operator: OperatorListenerConfig {
                http_bind: Some("127.0.0.1:0".to_owned()),
                tokens: vec![token_cfg("ops-e2e", OperatorRole::Operator, "tok-ops-e2e")],
                ..OperatorListenerConfig::default()
            },
            ..ListenersConfig::default()
        },
        ..RuntimeConfig::default()
    };

    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(br#"{"ok":true}"#.to_vec()),
        exit_code: Some(0),
        ..FakeGuestScenario::default()
    }));

    let daemon = start_daemon_with_options(
        cfg,
        backend,
        false,
        &BTreeMap::new(),
        DaemonOptions {
            resource_probe: Some(Arc::new(FakeResourceProbe::with_capacity(
                16_384, 8, 100_000,
            ))),
            ..DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    let op_base = format!("http://{}", daemon.operator_http_addr().unwrap());
    let client = reqwest::Client::new();

    // Seed FlowRun, Invocation, Artifact, two Actions (waiting_approval + superseded cancelled), and DeadLetter
    let state = SqliteStateStore::open(runtime_dir.join("state/runtime.db")).unwrap();
    let objects = LocalFsObjectStore::new(runtime_dir.join("objects")).unwrap();
    let now = Utc::now();

    state
        .insert_flow_run(FlowRunRecord {
            id: run_id.clone(),
            flow_name: "deploy-flow".to_owned(),
            bundle_digest,
            trigger_event_id: None,
            status: FlowRunStatus::WaitingApproval,
            concurrency_key: Some("pr:acme/payments#42".to_owned()),
            input_json: json!({ "repo": "acme/payments", "pr_number": 42 }),
            output_json: None,
            failure_class: None,
            failure_code: None,
            error_message: None,
            trace_id: "0123456789abcdef0123456789abcdef".to_owned(),
            created_at: now,
            started_at: Some(now),
            finished_at: None,
        })
        .await
        .unwrap();

    state
        .upsert_invocation(InvocationRecord {
            id: inv_id.clone(),
            flow_run_id: run_id.clone(),
            parent_invocation_id: None,
            step_id: "deploy".to_owned(),
            agent_name: "deployer".to_owned(),
            agent_version: "1.0.0".to_owned(),
            sandbox_id: None,
            attempt: 1,
            status: InvocationStatus::Succeeded,
            input_json: json!({}),
            output_json: Some(json!({ "ok": true })),
            exit_code: Some(0),
            signal: None,
            failure_class: None,
            failure_code: None,
            error_message: None,
            phase_timings: PhaseTimings::default(),
            diagnostic_bundle_key: None,
            llm_usage: None,
            created_at: now,
            started_at: Some(now),
            finished_at: Some(now),
        })
        .await
        .unwrap();

    let art_id = ArtifactId::new();
    let art_key = ObjectKey::parse(format!("runs/{run_id}/{inv_id}/report.md")).unwrap();
    let art_meta = objects
        .put(
            &art_key,
            Bytes::from_static(b"# Deploy Summary\nAll good.\n"),
        )
        .await
        .unwrap();
    state
        .record_artifact(ArtifactRecord {
            id: art_id.clone(),
            flow_run_id: run_id.clone(),
            invocation_id: inv_id.clone(),
            path: "artifacts/report.md".to_owned(),
            object_key: art_key,
            content_type: "text/markdown".to_owned(),
            size_bytes: art_meta.size_bytes,
            sha256: art_meta.sha256,
            created_at: now,
        })
        .await
        .unwrap();

    let waiting_action_id = ActionId::new();
    state
        .upsert_action(ActionRecord {
            id: waiting_action_id.clone(),
            flow_run_id: run_id.clone(),
            step_id: "post-approval".to_owned(),
            connector: "github".to_owned(),
            capability: "vcs.pr.create_review".to_owned(),
            status: ActionStatus::WaitingApproval,
            target_json: json!({
                "repo": "acme/payments",
                "pr_number": 42,
                "commit_sha": "abcdef1234567890"
            }),
            params_json: json!({
                "verdict": "approve",
                "summary": "All checks passed."
            }),
            idempotency_key: format!("idem:{waiting_action_id}"),
            result_json: None,
            error_message: None,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

    let superseded_action_id = ActionId::new();
    state
        .upsert_action(ActionRecord {
            id: superseded_action_id.clone(),
            flow_run_id: run_id.clone(),
            step_id: "post-approval".to_owned(),
            connector: "github".to_owned(),
            capability: "vcs.pr.create_review".to_owned(),
            status: ActionStatus::Cancelled,
            target_json: json!({
                "repo": "acme/payments",
                "pr_number": 42,
                "commit_sha": "0000000000000000"
            }),
            params_json: json!({ "verdict": "approve" }),
            idempotency_key: format!("idem:{superseded_action_id}"),
            result_json: None,
            error_message: Some("superseded by cancel_in_progress".to_owned()),
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

    let dlq_id = "01JDLQE2E00000000000000001".to_owned();
    state
        .insert_dead_letter(DeadLetterRecord {
            id: dlq_id.clone(),
            trigger_name: "http-events".to_owned(),
            reason: "corrupt JSON body".to_owned(),
            payload_json: json!({ "raw": "{bad-json" }),
            replayed: false,
            created_at: now,
        })
        .await
        .unwrap();

    let alert_exfil = daemon
        .observability()
        .emit_alert(
            ALERT_SENTINEL_EXFILTRATION,
            "critical",
            "Sentinel exfiltration blocked",
        )
        .await
        .unwrap();
    let _alert_breaker = daemon
        .observability()
        .emit_alert(ALERT_SPAWN_BREAKER_OPEN, "high", "Spawn breaker tripped")
        .await
        .unwrap();
    let _alert_pressure = daemon
        .observability()
        .emit_alert(
            ALERT_HOST_PRESSURE_BRAKE_ACTIVE,
            "critical",
            "Host memory pressure brake engaged",
        )
        .await
        .unwrap();

    // 1. All 6 embedded SPA routes return 200 with hardened headers (CSP, nosniff, no-referrer)
    if cfg!(feature = "embed-ui") {
        for route in [
            "/fleet",
            "/runs",
            "/logs",
            "/approvals",
            "/audit",
            "/rollups",
        ] {
            let resp = client
                .get(format!("{op_base}{route}"))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "SPA route {route}");
            assert_eq!(
                resp.headers()
                    .get(header::CONTENT_SECURITY_POLICY)
                    .and_then(|v| v.to_str().ok()),
                Some(DASHBOARD_CSP)
            );
            assert_eq!(
                resp.headers()
                    .get(header::X_CONTENT_TYPE_OPTIONS)
                    .and_then(|v| v.to_str().ok()),
                Some("nosniff")
            );
            assert_eq!(
                resp.headers()
                    .get("referrer-policy")
                    .and_then(|v| v.to_str().ok()),
                Some("no-referrer")
            );
            let html = resp.text().await.unwrap();
            assert!(html.contains("<div id=\"root\"></div>"));
        }
    }

    // 2. Cookie authentication exchange (`POST /api/v1/auth/session`)
    let login = client
        .post(format!("{op_base}/api/v1/auth/session"))
        .header(header::ORIGIN, &op_base)
        .json(&json!({ "token": "tok-ops-e2e" }))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::OK);
    let set_cookie = login
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_owned();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    let cookie = set_cookie.split(';').next().unwrap().to_owned();

    // 3. Anti-CSRF / Origin guard: mismatched Origin AND missing Origin -> 403 Forbidden
    for path in [
        format!("/api/v1/actions/{waiting_action_id}/approve"),
        format!("/api/v1/alerts/{}/ack", alert_exfil.id),
        format!("/api/v1/dead-letters/{dlq_id}/replay"),
    ] {
        let bad_origin = client
            .post(format!("{op_base}{path}"))
            .header(header::COOKIE, &cookie)
            .header(header::ORIGIN, "https://evil.attacker.invalid")
            .send()
            .await
            .unwrap();
        assert_eq!(
            bad_origin.status(),
            StatusCode::FORBIDDEN,
            "mismatched Origin must be rejected for {path}"
        );

        let missing_origin = client
            .post(format!("{op_base}{path}"))
            .header(header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(
            missing_origin.status(),
            StatusCode::FORBIDDEN,
            "missing Origin must be rejected for cookie-auth POST {path}"
        );
    }

    // 4. View 4 APIs: 409 Conflict on approving a superseded Action + Reject with reason + Resubmit + SSE
    let conflict_resp = client
        .post(format!(
            "{op_base}/api/v1/actions/{superseded_action_id}/approve"
        ))
        .header(header::COOKIE, &cookie)
        .header(header::ORIGIN, &op_base)
        .send()
        .await
        .unwrap();
    assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);
    assert_eq!(
        conflict_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(PROBLEM_JSON_CONTENT_TYPE)
    );

    let reject_resp = client
        .post(format!(
            "{op_base}/api/v1/actions/{waiting_action_id}/reject"
        ))
        .header(header::COOKIE, &cookie)
        .header(header::ORIGIN, &op_base)
        .json(&json!({ "reason": "Needs additional unit test" }))
        .send()
        .await
        .unwrap();
    assert_eq!(reject_resp.status(), StatusCode::OK);
    let rejected_json: Value = reject_resp.json().await.unwrap();
    assert_eq!(rejected_json["status"], "rejected");

    let resubmit_resp = client
        .post(format!(
            "{op_base}/api/v1/actions/{waiting_action_id}/resubmit"
        ))
        .header(header::COOKIE, &cookie)
        .header(header::ORIGIN, &op_base)
        .send()
        .await
        .unwrap();
    assert_eq!(resubmit_resp.status(), StatusCode::OK);
    let resubmitted_json: Value = resubmit_resp.json().await.unwrap();
    assert_eq!(resubmitted_json["status"], "waiting_approval");

    // Verify `action.updated` SSE events were broadcast onto /api/v1/events/stream
    let sse_resp = client
        .get(format!("{op_base}/api/v1/events/stream?max_events=2"))
        .header(header::COOKIE, &cookie)
        .header("Last-Event-ID", "3")
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let sse_text = sse_resp.text().await.unwrap();
    assert!(sse_text.contains("event: action.updated"));
    assert!(sse_text.contains(waiting_action_id.as_str()));

    // 5. View 5 APIs: Cursor-paginated /api/v1/audit/egress, /api/v1/alerts/{id}/ack, /api/v1/dead-letters/{id}/replay
    let audit_p1 = client
        .get(format!(
            "{op_base}/api/v1/audit/egress?flow_run_id={run_id}&limit=1"
        ))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(audit_p1.status(), StatusCode::OK);
    let audit_p1_json: Value = audit_p1.json().await.unwrap();
    assert_eq!(audit_p1_json["items"].as_array().unwrap().len(), 1);
    assert_eq!(audit_p1_json["items"][0]["decision"], "deny");
    let next_cursor = audit_p1_json["next_cursor"]
        .as_str()
        .expect("cursor for page 2");

    let audit_p2 = client
        .get(format!(
            "{op_base}/api/v1/audit/egress?flow_run_id={run_id}&cursor={next_cursor}&limit=10"
        ))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(audit_p2.status(), StatusCode::OK);
    let audit_p2_json: Value = audit_p2.json().await.unwrap();
    assert_eq!(audit_p2_json["items"].as_array().unwrap().len(), 1);
    assert_eq!(audit_p2_json["items"][0]["host"], "api.anthropic.com");
    assert!(audit_p2_json["next_cursor"].is_null());

    let alerts_resp = client
        .get(format!("{op_base}/api/v1/alerts"))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(alerts_resp.status(), StatusCode::OK);
    let alerts_json: Value = alerts_resp.json().await.unwrap();
    assert_eq!(alerts_json["items"].as_array().unwrap().len(), 3);

    let ack_resp = client
        .post(format!("{op_base}/api/v1/alerts/{}/ack", alert_exfil.id))
        .header(header::COOKIE, &cookie)
        .header(header::ORIGIN, &op_base)
        .send()
        .await
        .unwrap();
    assert_eq!(ack_resp.status(), StatusCode::OK);
    let ack_json: Value = ack_resp.json().await.unwrap();
    assert_eq!(ack_json["acknowledged"], true);

    let dlq_list = client
        .get(format!("{op_base}/api/v1/dead-letters"))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(dlq_list.status(), StatusCode::OK);
    let dlq_list_json: Value = dlq_list.json().await.unwrap();
    assert_eq!(dlq_list_json["items"].as_array().unwrap().len(), 1);

    let replay_resp = client
        .post(format!("{op_base}/api/v1/dead-letters/{dlq_id}/replay"))
        .header(header::COOKIE, &cookie)
        .header(header::ORIGIN, &op_base)
        .json(&json!({
            "payload": {
                "type": "deploy.requested",
                "idempotency_key": "dlq-replay-e2e-1",
                "data": { "env": "staging" }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::ACCEPTED);
    let replay_json: Value = replay_resp.json().await.unwrap();
    assert_eq!(replay_json["status"], "accepted");
    assert_eq!(replay_json["flow_run_ids"].as_array().unwrap().len(), 1);

    // 6. Artifact security headers (`Content-Disposition: attachment`, `nosniff`, strict `ARTIFACT_CSP`)
    let art_resp = client
        .get(format!("{op_base}/api/v1/artifacts/{art_id}/content"))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(art_resp.status(), StatusCode::OK);
    assert_eq!(
        art_resp
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok()),
        Some("attachment")
    );
    assert_eq!(
        art_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        art_resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some(ARTIFACT_CSP)
    );

    daemon.shutdown().await.unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies 1m and 1h rollup quantiles, failure-class breakdown, and LLM trends persist cleanly across daemon restart"
)]
async fn historical_1m_and_1h_timeseries_rollups_persist_across_daemon_restart_without_prometheus()
{
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");

    let make_cfg = || RuntimeConfig {
        runtime_dir: runtime_dir.clone(),
        listeners: ListenersConfig {
            operator: OperatorListenerConfig {
                http_bind: Some("127.0.0.1:0".to_owned()),
                tokens: vec![token_cfg("sre", OperatorRole::Operator, "tok-rollups")],
                ..OperatorListenerConfig::default()
            },
            ..ListenersConfig::default()
        },
        ..RuntimeConfig::default()
    };

    // Boot #1: record lifecycle phase durations, failure-class counts, and LLM token/cost metrics
    let daemon1 = start_daemon_with_options(
        make_cfg(),
        Arc::new(FakeSandboxBackend::echo_default()),
        false,
        &BTreeMap::new(),
        DaemonOptions {
            resource_probe: Some(Arc::new(FakeResourceProbe::with_capacity(
                16_384, 8, 100_000,
            ))),
            ..DaemonOptions::default()
        },
    )
    .await
    .unwrap();

    let now = Utc::now();
    let base_labels = BTreeMap::from([
        ("agent".to_owned(), "code-reviewer".to_owned()),
        ("flow".to_owned(), "pr-review".to_owned()),
    ]);

    for duration_secs in [0.15, 0.35, 0.65, 1.4, 3.2] {
        daemon1
            .observability()
            .metrics_store()
            .record(MetricSample {
                name: "sandbox_exec_seconds".to_owned(),
                labels: base_labels.clone(),
                value: duration_secs,
                timestamp: now,
            })
            .await
            .unwrap();
    }

    let mut policy_labels = base_labels.clone();
    policy_labels.insert("failure_class".to_owned(), "policy".to_owned());
    daemon1
        .observability()
        .metrics_store()
        .record(MetricSample {
            name: "invocation_failures_total".to_owned(),
            labels: policy_labels,
            value: 2.0,
            timestamp: now,
        })
        .await
        .unwrap();

    let mut infra_labels = base_labels.clone();
    infra_labels.insert("failure_class".to_owned(), "infra".to_owned());
    daemon1
        .observability()
        .metrics_store()
        .record(MetricSample {
            name: "invocation_failures_total".to_owned(),
            labels: infra_labels,
            value: 1.0,
            timestamp: now,
        })
        .await
        .unwrap();

    for (name, value) in [
        ("llm_input_tokens_total", 14_500.0),
        ("llm_output_tokens_total", 3_200.0),
        ("llm_estimated_cost_usd_total", 0.54),
    ] {
        daemon1
            .observability()
            .metrics_store()
            .record(MetricSample {
                name: name.to_owned(),
                labels: base_labels.clone(),
                value,
                timestamp: now,
            })
            .await
            .unwrap();
    }

    daemon1
        .observability()
        .metrics_store()
        .flush()
        .await
        .unwrap();
    daemon1.shutdown().await.unwrap();

    // Boot #2: fresh daemon instance reading persisted weekly 1m & 1h SQLite shards
    let daemon2 = start_daemon_with_options(
        make_cfg(),
        Arc::new(FakeSandboxBackend::echo_default()),
        false,
        &BTreeMap::new(),
        DaemonOptions {
            resource_probe: Some(Arc::new(FakeResourceProbe::with_capacity(
                16_384, 8, 100_000,
            ))),
            ..DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    let op_base = format!("http://{}", daemon2.operator_http_addr().unwrap());
    let client = reqwest::Client::new();

    let login = client
        .post(format!("{op_base}/api/v1/auth/session"))
        .header(header::ORIGIN, &op_base)
        .json(&json!({ "token": "tok-rollups" }))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::OK);
    let cookie = login
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    // Query both 1m (`step=60`) and 1h (`step=3600`) persisted quantiles
    for step in [60_u64, 3600_u64] {
        let resp = client
            .get(format!(
                "{op_base}/api/v1/observability/timeseries?metric=sandbox_exec_seconds&step={step}&agent=code-reviewer&flow=pr-review"
            ))
            .header(header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json_body: Value = resp.json().await.unwrap();
        assert_eq!(json_body["step_secs"], step);
        let pts = json_body["points"].as_array().unwrap();
        assert_eq!(pts.len(), 1, "expected persisted point for step={step}");
        assert_eq!(pts[0]["count"], 5);
        let p50 = pts[0]["p50"].as_f64().unwrap();
        let p95 = pts[0]["p95"].as_f64().unwrap();
        let p99 = pts[0]["p99"].as_f64().unwrap();
        assert!(p50 <= p95 && p95 <= p99);
    }

    // Query failure_class=policy label filter
    let fail_resp = client
        .get(format!(
            "{op_base}/api/v1/observability/timeseries?metric=invocation_failures_total&step=3600&failure_class=policy"
        ))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(fail_resp.status(), StatusCode::OK);
    let fail_json: Value = fail_resp.json().await.unwrap();
    assert_eq!(fail_json["points"].as_array().unwrap().len(), 1);
    assert!((fail_json["points"][0]["sum"].as_f64().unwrap() - 2.0).abs() < f64::EPSILON);

    // Query persisted LLM token & cost trends
    let llm_resp = client
        .get(format!(
            "{op_base}/api/v1/observability/timeseries?metric=llm_estimated_cost_usd_total&step=3600"
        ))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(llm_resp.status(), StatusCode::OK);
    let llm_json: Value = llm_resp.json().await.unwrap();
    assert!((llm_json["points"][0]["sum"].as_f64().unwrap() - 0.54).abs() < 1e-6);

    daemon2.shutdown().await.unwrap();
}
