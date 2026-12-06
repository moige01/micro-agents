use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use chrono::Utc;
use http::{StatusCode, header};
use ma_cli::problem::PROBLEM_JSON_CONTENT_TYPE;
use ma_cli::server::auth::hash_bearer_token;
use ma_cli::server::dashboard::{
    DASHBOARD_CSP, MAX_EMBEDDED_DASHBOARD_COMPRESSED_BYTES, embedded_asset_bytes,
    embedded_dashboard_stats,
};
use ma_cli::server::runs::{ARTIFACT_CSP, MAX_ARTIFACT_PREVIEW_BYTES};
use ma_cli::server::start_daemon_with_env;
use ma_core::config::{
    ListenersConfig, ObservabilityListenerConfig, OperatorListenerConfig, OperatorRole,
    OperatorTokenConfig, RuntimeConfig, WebhookListenerConfig,
};
use ma_core::domain::{
    ArtifactRecord, DiagnosticBundle, FailureClass, FailureCode, FlowRunRecord, FlowRunStatus,
    InvocationRecord, InvocationStatus, PhaseTimings,
};
use ma_core::ids::{ArtifactId, BundleDigest, FlowRunId, InvocationId, ObjectKey};
use ma_core::traits::{ObjectStore, StateStore};
use ma_store::{LocalFsObjectStore, SqliteStateStore};
use ma_vmm::FakeSandboxBackend;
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

#[cfg(feature = "embed-ui")]
#[test]
fn embedded_dashboard_stays_under_3_mib_compressed_and_contains_zero_external_cdn_urls() {
    let stats = embedded_dashboard_stats().expect("embed-ui feature is enabled");
    assert!(
        stats.file_count >= 2,
        "expected index.html and compiled JS/CSS assets, got {}",
        stats.file_count
    );
    assert!(
        stats.asset_paths.iter().any(|p| p == "index.html"),
        "index.html must be embedded"
    );
    assert!(
        stats.gzip_compressed_bytes > 0
            && stats.gzip_compressed_bytes < MAX_EMBEDDED_DASHBOARD_COMPRESSED_BYTES,
        "embedded dashboard gzip size {} bytes must be under 3 MiB budget ({} bytes)",
        stats.gzip_compressed_bytes,
        MAX_EMBEDDED_DASHBOARD_COMPRESSED_BYTES
    );

    let forbidden_cdn_patterns = [
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        "cdn.jsdelivr.net",
        "unpkg.com",
        "cdnjs.cloudflare.com",
        "esm.sh",
        "skypack.dev",
    ];
    let allowed_non_network_uris = [
        "http://www.w3.org/2000/svg",
        "http://www.w3.org/1998/Math/MathML",
        "http://www.w3.org/1999/xlink",
        "http://www.w3.org/XML/1998/namespace",
        "https://react.dev/errors/",
        "https://tailwindcss.com",
    ];
    for asset_path in &stats.asset_paths {
        let bytes = embedded_asset_bytes(asset_path).expect("asset listed in stats must exist");
        let text = String::from_utf8_lossy(&bytes);
        for pat in forbidden_cdn_patterns {
            assert!(
                !text.contains(pat),
                "embedded dashboard asset '{asset_path}' must not reference external CDN '{pat}'"
            );
        }
        let mut stripped = text.into_owned();
        for allowed in allowed_non_network_uris {
            stripped = stripped.replace(allowed, "");
        }
        assert!(
            !stripped.contains("http://") && !stripped.contains("https://"),
            "embedded dashboard asset '{asset_path}' contains unexpected external URL"
        );
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies embedded SPA serving, strict CSP headers, cookie auth session exchange, and 3-listener isolation end-to-end"
)]
async fn operator_http_serves_embedded_spa_with_strict_headers_cookie_auth_and_three_listener_isolation()
 {
    let tmp = TempDir::new().unwrap();
    let cfg = RuntimeConfig {
        runtime_dir: tmp.path().join("runtime"),
        listeners: ListenersConfig {
            operator: OperatorListenerConfig {
                http_bind: Some("127.0.0.1:0".to_owned()),
                trust_proxy_tls: true,
                tokens: vec![token_cfg("ops-user", OperatorRole::Operator, "tok-dash-op")],
                ..OperatorListenerConfig::default()
            },
            webhooks: WebhookListenerConfig {
                http_bind: Some("127.0.0.1:0".to_owned()),
            },
            observability: ObservabilityListenerConfig {
                http_bind: Some("127.0.0.1:0".to_owned()),
            },
        },
        ..RuntimeConfig::default()
    };

    let daemon = start_daemon_with_env(
        cfg,
        Arc::new(FakeSandboxBackend::echo_default()),
        false,
        &BTreeMap::new(),
    )
    .await
    .unwrap();

    let op_addr = daemon.operator_http_addr().unwrap();
    let wh_addr = daemon.webhook_http_addr().unwrap();
    let obs_addr = daemon.observability_http_addr().unwrap();
    let op_base = format!("http://{op_addr}");
    let client = reqwest::Client::new();

    // 1. Operator HTTP listener serves embedded SPA & client-side routes with hardened security headers
    if cfg!(feature = "embed-ui") {
        for spa_path in [
            "/",
            "/fleet",
            "/runs/run_01TEST",
            "/logs/inv_01TEST",
            "/rollups",
        ] {
            let resp = client
                .get(format!("{op_base}{spa_path}"))
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "SPA path {spa_path} must return 200"
            );
            assert_eq!(
                resp.headers()
                    .get(header::CONTENT_SECURITY_POLICY)
                    .and_then(|v| v.to_str().ok()),
                Some(DASHBOARD_CSP)
            );
            assert!(
                !resp
                    .headers()
                    .get(header::CONTENT_SECURITY_POLICY)
                    .and_then(|v| v.to_str().ok())
                    .unwrap()
                    .contains("unsafe-inline")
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

        // Missing static asset under /assets/ returns 404 (not index.html)
        let missing_asset = client
            .get(format!("{op_base}/assets/does-not-exist.js"))
            .send()
            .await
            .unwrap();
        assert_eq!(missing_asset.status(), StatusCode::NOT_FOUND);
    }

    // DNS-rebinding Host check still protects GET / on Operator HTTP listener
    let bad_host = client
        .get(format!("{op_base}/"))
        .header(header::HOST, "evil.attacker.invalid")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_host.status(), StatusCode::FORBIDDEN);

    // 2. Three-listener isolation: Dashboard paths MUST return 404 on Webhook & Observability listeners
    for path in ["/", "/index.html", "/fleet", "/runs"] {
        assert_eq!(
            client
                .get(format!("http://{wh_addr}{path}"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND,
            "webhook listener must return 404 for dashboard path {path}"
        );
        assert_eq!(
            client
                .get(format!("http://{obs_addr}{path}"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND,
            "observability listener must return 404 for dashboard path {path}"
        );
    }

    // 3. Zero-trust cookie session exchange (GET unauth -> 401; POST token -> HttpOnly cookie; GET -> 200; live fleet -> 200; DELETE -> cleared)
    let unauth_session = client
        .get(format!("{op_base}/api/v1/auth/session"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_session.status(), StatusCode::UNAUTHORIZED);

    let login = client
        .post(format!("{op_base}/api/v1/auth/session"))
        .header(header::ORIGIN, &op_base)
        .json(&json!({ "token": "tok-dash-op" }))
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
    assert!(set_cookie.contains("ma_session="));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    let cookie_pair = set_cookie.split(';').next().unwrap().to_owned();

    let session_check = client
        .get(format!("{op_base}/api/v1/auth/session"))
        .header(header::COOKIE, &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(session_check.status(), StatusCode::OK);
    let session_json: Value = session_check.json().await.unwrap();
    assert_eq!(session_json["subject"], "ops-user");
    assert_eq!(session_json["role"], "operator");

    let live_resp = client
        .get(format!("{op_base}/api/v1/observability/live"))
        .header(header::COOKIE, &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(live_resp.status(), StatusCode::OK);
    let live_json: Value = live_resp.json().await.unwrap();
    assert_eq!(live_json["spawn_breaker_open"], false);
    assert!(live_json["max_queue_depth"].as_u64().unwrap() >= 1);
    assert!(live_json["consultation_headroom_ratio"].as_f64().unwrap() > 0.0);

    let logout = client
        .delete(format!("{op_base}/api/v1/auth/session"))
        .header(header::ORIGIN, &op_base)
        .header(header::COOKIE, &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);
    assert!(
        logout
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .contains("Max-Age=0")
    );

    daemon.shutdown().await.unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies hardened Artifact downloads, 1 MiB safe preview cap, HTML preview blocking, and Diagnostic Bundle inspection"
)]
async fn artifact_endpoints_enforce_attachment_csp_nosniff_1_mib_preview_cap_and_serve_diagnostic_bundles()
 {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");

    let cfg = RuntimeConfig {
        runtime_dir: runtime_dir.clone(),
        listeners: ListenersConfig {
            operator: OperatorListenerConfig {
                http_bind: Some("127.0.0.1:0".to_owned()),
                tokens: vec![token_cfg("ops", OperatorRole::Operator, "tok-art-op")],
                ..OperatorListenerConfig::default()
            },
            ..ListenersConfig::default()
        },
        ..RuntimeConfig::default()
    };

    let daemon = start_daemon_with_env(
        cfg,
        Arc::new(FakeSandboxBackend::echo_default()),
        false,
        &BTreeMap::new(),
    )
    .await
    .unwrap();
    let op_base = format!("http://{}", daemon.operator_http_addr().unwrap());

    // Seed a Flow Run, Invocation with DiagnosticBundle, and 3 Artifacts (safe MD, >1 MiB log, raw HTML)
    let state = SqliteStateStore::open(runtime_dir.join("state/runtime.db")).unwrap();
    let objects = LocalFsObjectStore::new(runtime_dir.join("objects")).unwrap();

    let run_id = FlowRunId::new();
    let inv_id = InvocationId::new();
    let now = Utc::now();
    let digest = BundleDigest::from_hex("a".repeat(64)).unwrap();

    state
        .insert_flow_run(FlowRunRecord {
            id: run_id.clone(),
            flow_name: "pr-review".to_owned(),
            bundle_digest: digest,
            trigger_event_id: None,
            status: FlowRunStatus::Failed,
            concurrency_key: None,
            input_json: json!({}),
            output_json: None,
            failure_class: Some(FailureClass::Resource),
            failure_code: Some(FailureCode::OomKilled),
            error_message: Some("OOM in sandbox".to_owned()),
            trace_id: "0123456789abcdef0123456789abcdef".to_owned(),
            created_at: now,
            started_at: Some(now),
            finished_at: Some(now),
        })
        .await
        .unwrap();

    let diag_key =
        ObjectKey::parse(format!("runs/{run_id}/{inv_id}/diagnostic-bundle.json")).unwrap();
    let diag_bundle = DiagnosticBundle {
        invocation_id: inv_id.clone(),
        flow_run_id: run_id.clone(),
        failure_class: FailureClass::Resource,
        failure_code: FailureCode::OomKilled,
        exit_code: Some(137),
        signal: Some(9),
        oom_killed: true,
        cgroup_memory_peak_bytes: Some(512 * 1024 * 1024),
        vmm_console_tail: "out of memory".to_owned(),
        log_tail: "killed".to_owned(),
        recent_egress_denials: vec!["DENY https://169.254.169.254".to_owned()],
        phase_timings: PhaseTimings::default(),
        detail: "cgroup OOM".to_owned(),
        captured_at: now,
    };
    objects
        .put(
            &diag_key,
            Bytes::from(serde_json::to_vec(&diag_bundle).unwrap()),
        )
        .await
        .unwrap();

    state
        .upsert_invocation(InvocationRecord {
            id: inv_id.clone(),
            flow_run_id: run_id.clone(),
            parent_invocation_id: None,
            step_id: "review".to_owned(),
            agent_name: "code-reviewer".to_owned(),
            agent_version: "1.0.0".to_owned(),
            sandbox_id: None,
            attempt: 1,
            status: InvocationStatus::Failed,
            input_json: json!({}),
            output_json: None,
            exit_code: Some(137),
            signal: Some(9),
            failure_class: Some(FailureClass::Resource),
            failure_code: Some(FailureCode::OomKilled),
            error_message: Some("cgroup OOM".to_owned()),
            phase_timings: PhaseTimings {
                queue_wait_ms: Some(10),
                image_prep_ms: Some(20),
                workspace_prep_ms: Some(30),
                boot_ms: Some(150),
                exec_ms: Some(1200),
                harvest_ms: None,
                teardown_ms: Some(25),
            },
            diagnostic_bundle_key: Some(diag_key),
            llm_usage: None,
            created_at: now,
            started_at: Some(now),
            finished_at: Some(now),
        })
        .await
        .unwrap();

    // Artifact 1: Safe Markdown (<= 1 MiB)
    let md_id = ArtifactId::new();
    let md_key = ObjectKey::parse(format!("runs/{run_id}/{inv_id}/review.md")).unwrap();
    let md_meta = objects
        .put(&md_key, Bytes::from_static(b"# Review\n\nLooks clean.\n"))
        .await
        .unwrap();
    state
        .record_artifact(ArtifactRecord {
            id: md_id.clone(),
            flow_run_id: run_id.clone(),
            invocation_id: inv_id.clone(),
            path: "artifacts/review.md".to_owned(),
            object_key: md_key,
            content_type: "text/markdown".to_owned(),
            size_bytes: md_meta.size_bytes,
            sha256: md_meta.sha256,
            created_at: now,
        })
        .await
        .unwrap();

    // Artifact 2: Oversized plain text (1 MiB + 1 byte)
    let huge_id = ArtifactId::new();
    let huge_key = ObjectKey::parse(format!("runs/{run_id}/{inv_id}/huge.log")).unwrap();
    let huge_bytes = vec![b'A'; MAX_ARTIFACT_PREVIEW_BYTES + 1];
    let huge_meta = objects
        .put(&huge_key, Bytes::from(huge_bytes))
        .await
        .unwrap();
    state
        .record_artifact(ArtifactRecord {
            id: huge_id.clone(),
            flow_run_id: run_id.clone(),
            invocation_id: inv_id.clone(),
            path: "artifacts/huge.log".to_owned(),
            object_key: huge_key,
            content_type: "text/plain".to_owned(),
            size_bytes: huge_meta.size_bytes,
            sha256: huge_meta.sha256,
            created_at: now,
        })
        .await
        .unwrap();

    // Artifact 3: Raw HTML (never allowed inline)
    let html_id = ArtifactId::new();
    let html_key = ObjectKey::parse(format!("runs/{run_id}/{inv_id}/evil.html")).unwrap();
    let html_meta = objects
        .put(
            &html_key,
            Bytes::from_static(b"<html><script>alert(1)</script></html>"),
        )
        .await
        .unwrap();
    state
        .record_artifact(ArtifactRecord {
            id: html_id.clone(),
            flow_run_id: run_id.clone(),
            invocation_id: inv_id.clone(),
            path: "artifacts/evil.html".to_owned(),
            object_key: html_key,
            content_type: "text/html".to_owned(),
            size_bytes: html_meta.size_bytes,
            sha256: html_meta.sha256,
            created_at: now,
        })
        .await
        .unwrap();

    let client = reqwest::Client::new();

    // Download mode: enforces attachment + nosniff + strict CSP without unsafe-inline
    let dl_resp = client
        .get(format!("{op_base}/api/v1/artifacts/{md_id}/content"))
        .bearer_auth("tok-art-op")
        .send()
        .await
        .unwrap();
    assert_eq!(dl_resp.status(), StatusCode::OK);
    let cd = dl_resp
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
        .unwrap();
    assert_eq!(cd, "attachment");
    assert_eq!(
        dl_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        dl_resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some(ARTIFACT_CSP)
    );
    assert!(!ARTIFACT_CSP.contains("unsafe-inline"));

    // Safe inline preview (<= 1 MiB Markdown): served as text/plain with strict CSP + nosniff
    let prev_ok = client
        .get(format!(
            "{op_base}/api/v1/artifacts/{md_id}/content?preview=1"
        ))
        .bearer_auth("tok-art-op")
        .send()
        .await
        .unwrap();
    assert_eq!(prev_ok.status(), StatusCode::OK);
    assert_eq!(
        prev_ok
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(
        prev_ok
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some(ARTIFACT_CSP)
    );
    assert_eq!(
        prev_ok
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(prev_ok.text().await.unwrap(), "# Review\n\nLooks clean.\n");

    // > 1 MiB artifact preview is rejected with 413 Payload Too Large (RFC 9457), while download succeeds
    let prev_too_large = client
        .get(format!(
            "{op_base}/api/v1/artifacts/{huge_id}/content?preview=1"
        ))
        .bearer_auth("tok-art-op")
        .send()
        .await
        .unwrap();
    assert_eq!(prev_too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        prev_too_large
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(PROBLEM_JSON_CONTENT_TYPE)
    );
    let dl_huge = client
        .get(format!("{op_base}/api/v1/artifacts/{huge_id}/content"))
        .bearer_auth("tok-art-op")
        .send()
        .await
        .unwrap();
    assert_eq!(dl_huge.status(), StatusCode::OK);
    assert!(
        dl_huge
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .starts_with("attachment")
    );

    // Raw HTML artifact preview is rejected with 415 Unsupported Media Type, while download succeeds as attachment
    let prev_html = client
        .get(format!(
            "{op_base}/api/v1/artifacts/{html_id}/content?preview=1"
        ))
        .bearer_auth("tok-art-op")
        .send()
        .await
        .unwrap();
    assert_eq!(prev_html.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(
        prev_html
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(PROBLEM_JSON_CONTENT_TYPE)
    );
    let dl_html = client
        .get(format!("{op_base}/api/v1/artifacts/{html_id}/content"))
        .bearer_auth("tok-art-op")
        .send()
        .await
        .unwrap();
    assert_eq!(dl_html.status(), StatusCode::OK);
    assert!(
        dl_html
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .starts_with("attachment")
    );
    assert_eq!(
        dl_html
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some(ARTIFACT_CSP)
    );

    // Diagnostic bundle endpoint returns structured DiagnosticBundle JSON
    let diag_resp = client
        .get(format!(
            "{op_base}/api/v1/invocations/{inv_id}/diagnostic-bundle"
        ))
        .bearer_auth("tok-art-op")
        .send()
        .await
        .unwrap();
    assert_eq!(diag_resp.status(), StatusCode::OK);
    let diag_json: Value = diag_resp.json().await.unwrap();
    assert_eq!(diag_json["oom_killed"], true);
    assert_eq!(diag_json["failure_class"], "resource");
    assert_eq!(diag_json["failure_code"], "oom_killed");
    assert_eq!(diag_json["detail"], "cgroup OOM");

    daemon.shutdown().await.unwrap();
}
