use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;
use std::time::Duration;

use ma_core::config::WorkspacesConfig;
use ma_core::domain::{FailureCode, FlowRunStatus};
use ma_core::manifest::{
    AgentManifest, CliConfig, CliProfile, EgressPolicy, FlowManifest, FlowStep, ManifestBundle,
    OutputMode, ResourceLimits, StepKind, WorkspaceSource, WorkspaceSpec, compute_bundle_digest,
};
use ma_core::traits::{ObjectStore, SandboxBackend, StateStore};
use ma_flow::FlowRunner;
use ma_store::{LocalFsObjectStore, SqliteStateStore};
use ma_vmm::{FakeGuestScenario, FakeSandboxBackend};
use ma_workspace::workspace::{WorkspaceCache, WorkspaceCacheConfig};
use serde_json::json;
use tempfile::TempDir;

fn local_path_bundle(host_dir: &std::path::Path) -> ManifestBundle {
    ManifestBundle {
        triggers: Vec::new(),
        agents: vec![AgentManifest {
            schema_version: "v1".to_owned(),
            name: "reader".to_owned(),
            version: "1.0.0".to_owned(),
            description: "Reads a local directory".to_owned(),
            image: format!("ghcr.io/acme/agent@sha256:{}", "1".repeat(64)),
            resources: ResourceLimits {
                vcpus: 1,
                memory_mib: 512,
                scratch_disk_mib: 512,
            },
            timeout: Duration::from_secs(60),
            cli: CliConfig {
                profile: CliProfile::Claude,
                output_mode: OutputMode::File,
                command: None,
                args: Vec::new(),
                workdir: None,
            },
            secrets: BTreeMap::new(),
            env: BTreeMap::new(),
            egress: EgressPolicy::default(),
            consults: Vec::new(),
            input_schema: json!({"type": "object"}),
            output_schema: json!({
                "type": "object",
                "required": ["ok"],
                "properties": { "ok": { "type": "boolean" } }
            }),
            prompt_template: "Read the workspace.".to_owned(),
        }],
        flows: vec![FlowManifest {
            schema_version: "v1".to_owned(),
            name: "local-flow".to_owned(),
            triggers: Vec::new(),
            concurrency: None,
            fail_fast: true,
            consultation_limits: None,
            consultations: BTreeMap::new(),
            steps: vec![FlowStep {
                id: "read".to_owned(),
                kind: StepKind::Invocation,
                depends_on: Vec::new(),
                when: None,
                agent: Some("reader@^1.0".to_owned()),
                retries: None,
                allow_consult: Vec::new(),
                secrets: BTreeMap::new(),
                workspace: Some(WorkspaceSpec {
                    source: WorkspaceSource::LocalPath,
                    connector: None,
                    credential_by_connector: BTreeMap::new(),
                    credential: None,
                    repo: None,
                    clone_url: None,
                    head_sha: None,
                    base_sha: None,
                    path: Some(host_dir.display().to_string()),
                    mode: "read_only".to_owned(),
                    depth: None,
                    submodules: None,
                    lfs: None,
                    sparse_paths: Vec::new(),
                }),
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

struct Fixture {
    _tmp: TempDir,
    runner: FlowRunner,
    bundle: ManifestBundle,
    ephemeral_dir: std::path::PathBuf,
}

fn fixture() -> Fixture {
    let tmp = TempDir::new().unwrap();
    let host_dir = tmp.path().join("host-secrets");
    fs::create_dir_all(&host_dir).unwrap();
    fs::write(host_dir.join("id_rsa"), "PRIVATE KEY").unwrap();

    let state = Arc::new(SqliteStateStore::open(tmp.path().join("state/runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(tmp.path().join("objects")).unwrap());
    let backend = Arc::new(FakeSandboxBackend::new(FakeGuestScenario {
        output_json: Some(br#"{"ok":true}"#.to_vec()),
        exit_code: Some(0),
        ..FakeGuestScenario::default()
    }));
    let workspaces_dir = tmp.path().join("workspaces");
    let workspaces = WorkspaceCache::new(WorkspaceCacheConfig::from_runtime_config(
        &workspaces_dir,
        &WorkspacesConfig::default(),
    ))
    .unwrap();
    let runner = FlowRunner::new(
        Arc::clone(&state) as Arc<dyn StateStore>,
        Arc::clone(&objects) as Arc<dyn ObjectStore>,
        backend as Arc<dyn SandboxBackend>,
        tmp.path().join("sandboxes"),
    )
    .with_workspaces(workspaces);
    let bundle = local_path_bundle(&host_dir);
    Fixture {
        _tmp: tmp,
        runner,
        bundle,
        ephemeral_dir: workspaces_dir.join("ephemeral"),
    }
}

fn ephemeral_entries(dir: &std::path::Path) -> usize {
    walkdir_count(dir)
}

fn walkdir_count(dir: &std::path::Path) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .map(|e| {
            if e.path().is_dir() {
                walkdir_count(&e.path())
            } else {
                1
            }
        })
        .sum()
}

#[tokio::test]
async fn local_path_workspace_is_refused_unless_runner_allows_it() {
    let fx = fixture();
    let digest = compute_bundle_digest(&fx.bundle).unwrap();

    let result = fx
        .runner
        .execute_flow(&fx.bundle, digest, "local-flow", json!({}), None)
        .await
        .unwrap();

    assert_eq!(result.flow_run.status, FlowRunStatus::Failed);
    assert_eq!(
        result.flow_run.failure_code,
        Some(FailureCode::WorkspacePrepFailed)
    );
    let message = result.flow_run.error_message.clone().unwrap_or_default();
    let inv_message = result
        .invocations
        .iter()
        .filter_map(|inv| inv.error_message.clone())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        message.contains("micro-agents dev") || inv_message.contains("micro-agents dev"),
        "failure must explain that local_path is dev-only, got run='{message}' invocations='{inv_message}'"
    );
    assert_eq!(
        ephemeral_entries(&fx.ephemeral_dir),
        0,
        "no host directory snapshot may be staged when local_path is refused"
    );
}

#[tokio::test]
async fn local_path_workspace_runs_when_runner_allows_it() {
    let fx = fixture();
    let runner = fx.runner.clone().with_local_path_workspaces(true);
    let digest = compute_bundle_digest(&fx.bundle).unwrap();

    let result = runner
        .execute_flow(&fx.bundle, digest, "local-flow", json!({}), None)
        .await
        .unwrap();

    assert_eq!(
        result.flow_run.status,
        FlowRunStatus::Succeeded,
        "error: {:?}",
        result.flow_run.error_message
    );
}
