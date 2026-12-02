use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use ma_core::domain::{FailureClass, FailureCode, FlowRunStatus, InvocationStatus};
use ma_core::manifest::{
    AgentManifest, CliConfig, CliProfile, EgressPolicy, FlowManifest, FlowStep, ManifestBundle,
    OutputMode, ResourceLimits, StepKind, compute_bundle_digest,
};
use ma_core::traits::{ObjectStore, StateStore};
use ma_flow::FlowRunner;
use ma_store::{LocalFsObjectStore, SqliteStateStore};
use ma_vmm::{FakeGuestScenario, FakeSandboxBackend};
use serde_json::json;
use tempfile::TempDir;

fn make_bundle(output_mode: OutputMode) -> ManifestBundle {
    let digest = "1".repeat(64);
    ManifestBundle {
        triggers: Vec::new(),
        agents: vec![AgentManifest {
            schema_version: "v1".to_owned(),
            name: "reviewer".to_owned(),
            version: "1.0.0".to_owned(),
            description: "Single step test agent".to_owned(),
            image: format!("ghcr.io/acme/agent@sha256:{digest}"),
            resources: ResourceLimits {
                vcpus: 1,
                memory_mib: 512,
                scratch_disk_mib: 512,
            },
            timeout: Duration::from_secs(60),
            cli: CliConfig {
                profile: CliProfile::Claude,
                output_mode,
                command: None,
                args: Vec::new(),
                workdir: None,
            },
            secrets: BTreeMap::new(),
            env: BTreeMap::new(),
            egress: EgressPolicy::default(),
            consults: Vec::new(),
            input_schema: json!({
                "type": "object",
                "required": ["repo", "pr_number"],
                "properties": {
                    "repo": { "type": "string" },
                    "pr_number": { "type": "integer", "minimum": 1 }
                }
            }),
            output_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["verdict", "summary"],
                "properties": {
                    "verdict": { "enum": ["approve", "comment", "request_changes"] },
                    "summary": { "type": "string", "minLength": 1 }
                }
            }),
            prompt_template: "Review PR #{{ input.pr_number }} in {{ input.repo }}.".to_owned(),
        }],
        flows: vec![FlowManifest {
            schema_version: "v1".to_owned(),
            name: "review-flow".to_owned(),
            triggers: Vec::new(),
            concurrency: None,
            fail_fast: true,
            consultation_limits: None,
            consultations: BTreeMap::new(),
            steps: vec![FlowStep {
                id: "review".to_owned(),
                kind: StepKind::Invocation,
                depends_on: Vec::new(),
                when: None,
                agent: Some("reviewer@^1.0".to_owned()),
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
async fn runs_single_step_flow_in_file_output_mode_with_artifacts_and_scrubbing() {
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(
            br#"{"verdict":"comment","summary":"Found token ma_sec_secretToken123 in diff"}"#
                .to_vec(),
        ),
        artifacts: vec![(
            "artifacts/review-report.md".to_owned(),
            b"# Detailed Report\nOK\n".to_vec(),
        )],
        stdout_lines: vec!["leaked ma_sec_stdoutToken999".to_owned()],
        exit_code: Some(0),
        ..FakeGuestScenario::default()
    }));

    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        Arc::clone(&backend) as Arc<dyn ma_core::traits::SandboxBackend>,
        tmp.path().join("sandboxes"),
    );

    let bundle = make_bundle(OutputMode::File);
    let digest = compute_bundle_digest(&bundle).unwrap();
    let result = runner
        .execute_single_step_flow(
            &bundle,
            digest.clone(),
            "review-flow",
            json!({"repo": "acme/payments", "pr_number": 42}),
        )
        .await
        .unwrap();

    assert_eq!(result.flow_run.status, FlowRunStatus::Succeeded);
    assert_eq!(result.flow_run.bundle_digest, digest);
    let out = result.flow_run.output_json.as_ref().unwrap();
    assert_eq!(out["verdict"], "comment");
    let summary = out["summary"].as_str().unwrap();
    assert!(!summary.contains("ma_sec_secretToken123"));
    assert!(summary.contains("[REDACTED_SENTINEL]"));

    // Verify staged /run/prompt.md was rendered with MiniJinja
    let inv = &result.invocations[0];
    let sbx_id = inv.sandbox_id.as_ref().unwrap();
    let staged = backend.staged_files_for(sbx_id).unwrap();
    let prompt = std::str::from_utf8(staged.get("prompt.md").unwrap()).unwrap();
    assert_eq!(prompt, "Review PR #42 in acme/payments.");
    assert!(staged.contains_key("input.json"));
    assert!(staged.contains_key("runtime/output-schema.json"));

    // Verify output.json, report artifact, and scrubbed logs were persisted
    let report = result
        .artifacts
        .iter()
        .find(|a| a.path == "artifacts/review-report.md")
        .expect("report artifact persisted");
    assert_eq!(
        objects.get(&report.object_key).await.unwrap().as_ref(),
        b"# Detailed Report\nOK\n"
    );
    let log_art = result
        .artifacts
        .iter()
        .find(|a| a.path == "logs.txt")
        .expect("logs artifact persisted");
    let log_bytes = objects.get(&log_art.object_key).await.unwrap();
    let log_text = std::str::from_utf8(&log_bytes).unwrap();
    assert!(!log_text.contains("ma_sec_stdoutToken999"));
}

#[tokio::test]
async fn runs_single_step_flow_in_stdout_json_mode_with_claude_wrapper() {
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: None, // Not written to /run/output.json in stdout_json mode
        stdout_lines: vec![
            r#"{"type":"result","structured_output":{"verdict":"approve","summary":"Ship it"}}"#
                .to_owned(),
        ],
        exit_code: Some(0),
        ..FakeGuestScenario::default()
    }));

    let runner = FlowRunner::new(
        state,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        backend,
        tmp.path().join("sandboxes"),
    );

    let bundle = make_bundle(OutputMode::StdoutJson);
    let digest = compute_bundle_digest(&bundle).unwrap();
    let result = runner
        .execute_single_step_flow(
            &bundle,
            digest,
            "review-flow",
            json!({"repo": "acme/payments", "pr_number": 7}),
        )
        .await
        .unwrap();

    assert_eq!(result.flow_run.status, FlowRunStatus::Succeeded);
    assert_eq!(
        result.flow_run.output_json.unwrap(),
        json!({"verdict": "approve", "summary": "Ship it"})
    );
    let out_art = result
        .artifacts
        .iter()
        .find(|a| a.path == "output.json")
        .expect("output.json materialized in ObjectStore");
    let persisted: serde_json::Value =
        serde_json::from_slice(&objects.get(&out_art.object_key).await.unwrap()).unwrap();
    assert_eq!(persisted["verdict"], "approve");
}

#[tokio::test]
async fn rejects_missing_or_schema_invalid_output_as_agent_invalid_output() {
    for scenario in [
        FakeGuestScenario {
            output_json: None,
            exit_code: Some(0),
            ..FakeGuestScenario::default()
        },
        FakeGuestScenario {
            output_json: Some(br#"{"verdict":"not_in_enum","summary":"bad"}"#.to_vec()),
            exit_code: Some(0),
            ..FakeGuestScenario::default()
        },
    ] {
        let tmp = TempDir::new().unwrap();
        let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
        let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
        let backend = Arc::new(FakeSandboxBackend::new(scenario));

        let runner = FlowRunner::new(state, objects, backend, tmp.path().join("sandboxes"));
        let bundle = make_bundle(OutputMode::File);
        let digest = compute_bundle_digest(&bundle).unwrap();
        let result = runner
            .execute_single_step_flow(
                &bundle,
                digest,
                "review-flow",
                json!({"repo": "acme/payments", "pr_number": 9}),
            )
            .await
            .unwrap();

        assert_eq!(result.flow_run.status, FlowRunStatus::Failed);
        assert_eq!(result.flow_run.failure_class, Some(FailureClass::Agent));
        assert_eq!(
            result.flow_run.failure_code,
            Some(FailureCode::InvalidOutput)
        );
        assert_eq!(result.invocations[0].status, InvocationStatus::Failed);
        assert!(result.invocations[0].diagnostic_bundle_key.is_some());
    }
}
