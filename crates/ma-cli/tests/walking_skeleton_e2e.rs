#[path = "common/daemon.rs"]
mod daemon;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use daemon::start_test_daemon;
use http::{Method, StatusCode, header};
use ma_cli::cli::run_cli;
use ma_cli::ipc::LocalIpcClient;
use ma_cli::problem::{PROBLEM_JSON_CONTENT_TYPE, ProblemDetails};
use ma_cli::server::start_daemon_with_wsl;
use ma_core::config::RuntimeConfig;
use ma_vmm::{FakeGuestScenario, FakeSandboxBackend};
use serde_json::{Value, json};
use tempfile::TempDir;

fn write_walking_skeleton_manifests(dir: &Path, agent_version: &str, pinned: bool) {
    fs::create_dir_all(dir.join("agents")).unwrap();
    fs::create_dir_all(dir.join("flows")).unwrap();

    let image = if pinned {
        format!("ghcr.io/acme/claude@sha256:{}", "a".repeat(64))
    } else {
        "ghcr.io/acme/claude:latest".to_owned()
    };

    let file_agent = format!(
        r#"
schema_version: "v1"
name: code-reviewer
version: "{agent_version}"
description: "File output reviewer"
image: "{image}"
resources:
  vcpus: 2
  memory_mib: 1024
  scratch_disk_mib: 1024
timeout: "5m"
cli:
  profile: claude
  output_mode: file
input_schema:
  type: object
  required: [repo, pr_number]
  properties:
    repo: {{ type: string }}
    pr_number: {{ type: integer, minimum: 1 }}
output_schema:
  type: object
  additionalProperties: false
  required: [verdict, summary]
  properties:
    verdict: {{ enum: [approve, comment, request_changes] }}
    summary: {{ type: string, minLength: 1 }}
prompt_template: "Review PR #{{{{ input.pr_number }}}} in {{{{ input.repo }}}}."
"#
    );

    let stdout_agent = format!(
        r#"
schema_version: "v1"
name: sheriff
version: "{agent_version}"
description: "Stdout JSON security auditor"
image: "{image}"
resources:
  vcpus: 1
  memory_mib: 512
  scratch_disk_mib: 512
timeout: "3m"
cli:
  profile: claude
  output_mode: stdout_json
input_schema:
  type: object
  required: [concern]
  properties:
    concern: {{ type: string }}
output_schema:
  type: object
  additionalProperties: false
  required: [severity, blocking]
  properties:
    severity: {{ enum: [none, low, medium, high, critical] }}
    blocking: {{ type: boolean }}
prompt_template: "Audit concern: {{{{ input.concern }}}}"
"#
    );

    let review_flow = r#"
schema_version: "v1"
name: pr-review
fail_fast: true
steps:
  - id: review
    kind: invocation
    agent: "code-reviewer@^1.0"
"#;

    let audit_flow = r#"
schema_version: "v1"
name: security-audit
fail_fast: true
steps:
  - id: audit
    kind: invocation
    agent: "sheriff@^1.0"
"#;

    fs::write(dir.join("agents/code-reviewer.yaml"), file_agent).unwrap();
    fs::write(dir.join("agents/sheriff.yaml"), stdout_agent).unwrap();
    fs::write(dir.join("flows/pr-review.yaml"), review_flow).unwrap();
    fs::write(dir.join("flows/security-audit.yaml"), audit_flow).unwrap();
}

#[tokio::test]
async fn daemon_refuses_wsl2_drvfs_runtime_dir_fast() {
    let cfg = RuntimeConfig {
        runtime_dir: "/mnt/c/Users/dev/micro-agents".into(),
        ..RuntimeConfig::default()
    };
    let backend = Arc::new(FakeSandboxBackend::echo_default());
    let err = start_daemon_with_wsl(cfg, backend, true).await.unwrap_err();
    assert!(
        err.to_string().contains("DrvFs"),
        "expected actionable DrvFs error, got: {err}"
    );
}

#[tokio::test]
async fn cli_validate_config_and_export_schemas_work() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("runtime.toml");
    fs::write(
        &cfg_path,
        "schema_version = \"v1\"\nruntime_dir = \"/var/lib/micro-agents\"\n[vmm]\nbackend = \"fake\"\n",
    )
    .unwrap();

    let out = run_cli([
        "micro-agents",
        "validate",
        "--config",
        cfg_path.to_str().unwrap(),
        tmp.path().to_str().unwrap(),
    ])
    .await
    .unwrap();
    assert!(out.contains("Configuration valid"));

    let schema_dir = tmp.path().join("schemas");
    run_cli([
        "micro-agents",
        "validate",
        "--export-schemas",
        schema_dir.to_str().unwrap(),
    ])
    .await
    .unwrap();
    for name in [
        "trigger.schema.json",
        "agent.schema.json",
        "flow.schema.json",
        "runtime-config.schema.json",
    ] {
        let raw = fs::read_to_string(schema_dir.join(name)).unwrap();
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        assert!(parsed.is_object());
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end walking skeleton CLI and Operator API verification"
)]
async fn end_to_end_validate_publish_run_inspect_and_problem_json() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let manifests_v1 = tmp.path().join("manifests-v1");
    let manifests_v2 = tmp.path().join("manifests-v2");
    let manifests_bad = tmp.path().join("manifests-bad");

    write_walking_skeleton_manifests(&manifests_v1, "1.0.0", true);
    write_walking_skeleton_manifests(&manifests_v2, "1.1.0", true);
    write_walking_skeleton_manifests(&manifests_bad, "1.2.0", false);

    // 1. Validate manifests via CLI
    run_cli(["micro-agents", "validate", manifests_v1.to_str().unwrap()])
        .await
        .unwrap();
    run_cli(["micro-agents", "validate", manifests_bad.to_str().unwrap()])
        .await
        .unwrap_err();

    // 2. Publish v1, then v2, then fail on invalid bundle (v2 stays active), then roll back to v1
    let pub_v1: Value = serde_json::from_str(
        &run_cli([
            "micro-agents",
            "--json",
            "--runtime-dir",
            runtime_dir.to_str().unwrap(),
            "publish",
            manifests_v1.to_str().unwrap(),
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    let d1 = pub_v1["digest"].as_str().unwrap().to_owned();

    let pub_v2: Value = serde_json::from_str(
        &run_cli([
            "micro-agents",
            "--json",
            "--runtime-dir",
            runtime_dir.to_str().unwrap(),
            "publish",
            manifests_v2.to_str().unwrap(),
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    let d2 = pub_v2["digest"].as_str().unwrap().to_owned();
    assert_ne!(d1, d2);

    // Invalid publish fails and leaves d2 active
    run_cli([
        "micro-agents",
        "--runtime-dir",
        runtime_dir.to_str().unwrap(),
        "publish",
        manifests_bad.to_str().unwrap(),
    ])
    .await
    .unwrap_err();

    let listed: Value = serde_json::from_str(
        &run_cli([
            "micro-agents",
            "--json",
            "--runtime-dir",
            runtime_dir.to_str().unwrap(),
            "bundles",
            "list",
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(listed["active_digest"].as_str(), Some(d2.as_str()));

    // Roll back to d1 via `bundles activate`
    run_cli([
        "micro-agents",
        "--runtime-dir",
        runtime_dir.to_str().unwrap(),
        "bundles",
        "activate",
        &d1,
    ])
    .await
    .unwrap();

    // 3. Start local daemon backed by FakeSandboxBackend covering both file & stdout_json modes
    let fake = Arc::new(FakeSandboxBackend::new(FakeGuestScenario::default()));
    fake.set_agent_scenario(
        "code-reviewer",
        FakeGuestScenario {
            output_json: Some(
                br#"{"verdict":"comment","summary":"Checked PR diff cleanly"}"#.to_vec(),
            ),
            artifacts: vec![(
                "artifacts/review-report.md".to_owned(),
                b"# Review Report\nClean.\n".to_vec(),
            )],
            stdout_lines: vec!["review completed".to_owned()],
            exit_code: Some(0),
            ..FakeGuestScenario::default()
        },
    );
    fake.set_agent_scenario(
        "sheriff",
        FakeGuestScenario {
            output_json: None,
            stdout_lines: vec![
                r#"{"type":"result","structured_output":{"severity":"low","blocking":false}}"#
                    .to_owned(),
            ],
            exit_code: Some(0),
            ..FakeGuestScenario::default()
        },
    );

    let cfg = RuntimeConfig {
        runtime_dir: runtime_dir.clone(),
        ..RuntimeConfig::default()
    };
    let daemon = start_test_daemon(cfg, Arc::clone(&fake) as Arc<_>, &BTreeMap::new())
        .await
        .unwrap();
    let sock_str = daemon.sock_path().to_str().unwrap().to_owned();

    // 4. Verify Operator API status, bundles, flows, agents
    let client = LocalIpcClient::new(daemon.sock_path());
    let status_resp = client
        .request(Method::GET, "/api/v1/status", None)
        .await
        .unwrap();
    assert_eq!(status_resp.status, StatusCode::OK);
    let status_json: Value = serde_json::from_slice(&status_resp.body).unwrap();
    assert_eq!(
        status_json["active_bundle_digest"].as_str(),
        Some(d1.as_str())
    );

    let flows_resp = client
        .request(Method::GET, "/api/v1/flows", None)
        .await
        .unwrap();
    assert_eq!(flows_resp.status, StatusCode::OK);
    let agents_resp = client
        .request(Method::GET, "/api/v1/agents", None)
        .await
        .unwrap();
    assert_eq!(agents_resp.status, StatusCode::OK);

    // 5. Run single-step Flow (`output_mode: file`) via CLI `--input @file --follow` & `inspect`
    let input_file = tmp.path().join("pr-input.json");
    fs::write(
        &input_file,
        serde_json::to_vec(&json!({"repo": "acme/payments", "pr_number": 42})).unwrap(),
    )
    .unwrap();
    let input_arg = format!("@{}", input_file.display());

    let run_file_out: Value = serde_json::from_str(
        &run_cli([
            "micro-agents",
            "--json",
            "--socket",
            &sock_str,
            "run",
            "pr-review",
            "--input",
            &input_arg,
            "--follow",
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(run_file_out["flow_run"]["status"], "succeeded");
    assert_eq!(run_file_out["flow_run"]["bundle_digest"], d1);
    assert_eq!(
        run_file_out["flow_run"]["output_json"]["verdict"],
        "comment"
    );
    let run_id = run_file_out["flow_run"]["id"].as_str().unwrap();
    let inv_id = run_file_out["invocations"][0]["id"].as_str().unwrap();
    let report_art_id = run_file_out["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["path"] == "artifacts/review-report.md")
        .unwrap()["id"]
        .as_str()
        .unwrap();

    // Inspect Flow Run, Invocation, and Artifact via CLI
    let inspected_run: Value = serde_json::from_str(
        &run_cli([
            "micro-agents",
            "--json",
            "--socket",
            &sock_str,
            "inspect",
            run_id,
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(inspected_run["flow_run"]["id"], run_id);

    let inspected_inv: Value = serde_json::from_str(
        &run_cli([
            "micro-agents",
            "--json",
            "--socket",
            &sock_str,
            "inspect",
            inv_id,
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(inspected_inv["id"], inv_id);

    let inspected_art: Value = serde_json::from_str(
        &run_cli([
            "micro-agents",
            "--json",
            "--socket",
            &sock_str,
            "inspect",
            report_art_id,
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(inspected_art["path"], "artifacts/review-report.md");

    // Verify Artifact content download headers (`Content-Disposition: attachment` + `nosniff`)
    let dl_resp = client
        .request(
            Method::GET,
            &format!("/api/v1/artifacts/{report_art_id}/content"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(dl_resp.status, StatusCode::OK);
    assert_eq!(
        dl_resp
            .headers
            .get(header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok()),
        Some("attachment")
    );
    assert_eq!(
        dl_resp
            .headers
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(dl_resp.body.as_ref(), b"# Review Report\nClean.\n");

    // 6. Run single-step Flow (`output_mode: stdout_json`) via CLI
    let run_stdout_out: Value = serde_json::from_str(
        &run_cli([
            "micro-agents",
            "--json",
            "--socket",
            &sock_str,
            "run",
            "security-audit",
            "--input",
            r#"{"concern":"check webhook hmac"}"#,
            "--follow",
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(run_stdout_out["flow_run"]["status"], "succeeded");
    assert_eq!(run_stdout_out["flow_run"]["output_json"]["severity"], "low");
    assert_eq!(run_stdout_out["flow_run"]["output_json"]["blocking"], false);

    // 7. Reject missing/invalid `/run/output.json` as `(agent, invalid_output)`
    fake.set_agent_scenario(
        "code-reviewer",
        FakeGuestScenario {
            output_json: None,
            exit_code: Some(0),
            ..FakeGuestScenario::default()
        },
    );
    let bad_run: Value = serde_json::from_str(
        &run_cli([
            "micro-agents",
            "--json",
            "--socket",
            &sock_str,
            "run",
            "pr-review",
            "--input",
            &input_arg,
            "--follow",
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(bad_run["flow_run"]["status"], "failed");
    assert_eq!(bad_run["flow_run"]["failure_class"], "agent");
    assert_eq!(bad_run["flow_run"]["failure_code"], "invalid_output");

    // 8. API errors return RFC 9457 `application/problem+json`
    let missing_resp = client
        .request(
            Method::GET,
            "/api/v1/flow-runs/run_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            None,
        )
        .await
        .unwrap();
    assert_eq!(missing_resp.status, StatusCode::NOT_FOUND);
    assert_eq!(
        missing_resp
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(PROBLEM_JSON_CONTENT_TYPE)
    );
    let problem: ProblemDetails = serde_json::from_slice(&missing_resp.body).unwrap();
    assert_eq!(problem.status, 404);

    // 9. Cursor pagination on /api/v1/flow-runs
    let page1_resp = client
        .request(Method::GET, "/api/v1/flow-runs?limit=2", None)
        .await
        .unwrap();
    assert_eq!(page1_resp.status, StatusCode::OK);
    let page1: Value = serde_json::from_slice(&page1_resp.body).unwrap();
    assert_eq!(page1["items"].as_array().unwrap().len(), 2);
    let next_cursor = page1["next_cursor"].as_str().unwrap();

    let page2_resp = client
        .request(
            Method::GET,
            &format!("/api/v1/flow-runs?limit=2&cursor={next_cursor}"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(page2_resp.status, StatusCode::OK);
    let page2: Value = serde_json::from_slice(&page2_resp.body).unwrap();
    assert_eq!(page2["items"].as_array().unwrap().len(), 1);
    assert!(page2["next_cursor"].is_null());

    daemon.shutdown().await.unwrap();
}
