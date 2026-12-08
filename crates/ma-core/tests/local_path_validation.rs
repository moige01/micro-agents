use ma_core::manifest::{AgentManifest, FlowManifest, ManifestBundle};
use ma_core::validate::{ValidationMode, validate_bundle};

const READER_YAML: &str = r#"
schema_version: "v1"
name: reader
version: "1.0.0"
description: "Reads a local directory."
image: "ghcr.io/acme/reader@sha256:1111111111111111111111111111111111111111111111111111111111111111"
resources:
  vcpus: 1
  memory_mib: 512
  scratch_disk_mib: 512
timeout: "1m"
cli:
  profile: claude
  output_mode: file
input_schema:
  type: object
output_schema:
  type: object
prompt_template: "Read the workspace."
"#;

const LOCAL_FLOW_YAML: &str = r#"
schema_version: "v1"
name: local-flow
steps:
  - id: read
    kind: invocation
    agent: "reader@^1.0"
    workspace:
      source: local_path
      path: "/home/dev/project"
      mode: read_only
"#;

fn local_path_bundle() -> ManifestBundle {
    ManifestBundle {
        triggers: Vec::new(),
        agents: vec![serde_yaml::from_str::<AgentManifest>(READER_YAML).unwrap()],
        flows: vec![serde_yaml::from_str::<FlowManifest>(LOCAL_FLOW_YAML).unwrap()],
    }
}

#[test]
fn strict_validation_rejects_local_path_workspaces() {
    let report = validate_bundle(&local_path_bundle(), ValidationMode::Strict, None);

    let issue = report
        .issues
        .iter()
        .find(|issue| issue.code == "local_path_workspace_not_allowed")
        .unwrap_or_else(|| panic!("expected a local_path rejection, got {:?}", report.issues));
    assert_eq!(issue.path, "flows.local-flow.steps.read.workspace.source");
}

#[test]
fn dev_validation_accepts_local_path_workspaces() {
    let report = validate_bundle(&local_path_bundle(), ValidationMode::Dev, None);

    assert!(report.is_valid(), "unexpected issues: {:?}", report.issues);
}
