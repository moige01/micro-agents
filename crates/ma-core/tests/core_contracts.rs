use std::collections::BTreeMap;
use std::path::Path;

use ma_core::config::{ConfigOverrides, load_runtime_config, validate_runtime_dir_not_drvfs};
use ma_core::domain::{SecretBytes, scrub_sentinel_tokens};
use ma_core::ids::{
    ActionId, AlertId, ArtifactId, BundleDigest, FlowRunId, InvocationId, ObjectKey, SandboxId,
    TriggerEventId,
};
use ma_core::manifest::{
    AgentManifest, FlowManifest, ManifestBundle, TriggerManifest, compute_bundle_digest,
};
use ma_core::validate::{ValidationMode, export_manifest_schemas, validate_bundle};

const REFERENCE_RUNTIME_TOML: &str = r#"
schema_version = "v1"
runtime_dir = "/var/lib/micro-agents"

[vmm]
backend = "firecracker"
isolation_mode = "direct"
boot_timeout = "10s"
heartbeat_interval = "5s"
heartbeat_timeout = "15s"
teardown_grace = "5s"
shutdown_drain_timeout = "30s"

[listeners.operator]
uds_path = "/run/micro-agents/runtime.sock"
http_bind = "127.0.0.1:8080"

[listeners.webhooks]
http_bind = "0.0.0.0:8081"

[listeners.observability]
http_bind = "127.0.0.1:9090"

[object_store]
url = "file:///var/lib/micro-agents/objects"

[secrets]
provider = "encrypted_file"
file = "/var/lib/micro-agents/secrets.enc"
master_key_file = "/run/credentials/micro-agents.service/master.key"

[scheduler]
vcpu_oversubscription = 2.0
reserved_consult_ratio = 0.20
reserved_consult_min_memory_mib = 512
reserved_consult_min_vcpus = 1
max_sandboxes = 16
max_queue_depth = 200
max_queue_wait = "10m"
starvation_threshold = "30s"
max_concurrent_image_pulls = 4
max_infra_retries = 1
spawn_breaker_threshold = 5

[workspaces]
max_concurrent_workspace_preps = 4
workspace_prep_timeout = "120s"
max_workspace_size_mib = 2048
max_mirror_cache_gib = 10
max_snapshot_cache_gib = 10
snapshot_idle_ttl = "24h"

[egress.ceiling]
deny_domains = ["*.internal", "metadata.google.internal"]
sentinel_exfiltration_mode = "block_and_flag"

[credentials.anthropic-prod]
type = "static_header"
secret = "anthropic_api_key"
hosts = ["api.anthropic.com"]
header = "x-api-key"

[credentials.github-webhook]
type = "hmac_secret"
algorithm = "sha256"
secret = "github_pr_webhook_hmac"

[credentials.github-read]
type = "github_app"
app_id = 123456
installation_id = 98765432
private_key_secret = "github_app_private_key"
permissions = { contents = "read", pull_requests = "read" }

[credentials.github-write]
type = "github_app"
app_id = 123456
installation_id = 98765432
private_key_secret = "github_app_private_key"
permissions = { pull_requests = "write" }

[credentials.gitlab-webhook]
type = "static_token"
secret = "gitlab_mr_webhook_token"

[credentials.gitlab-read]
type = "gitlab_token"
secret = "gitlab_read_pat"
host = "gitlab.com"

[credentials.gitlab-write]
type = "gitlab_token"
secret = "gitlab_write_pat"
host = "gitlab.com"
"#;

const GITHUB_TRIGGER_YAML: &str = r#"
schema_version: "v1"
name: github-pr
connector: github
mode: push_or_poll
webhook_credential: github-webhook
poll_credential: github-read
poll_interval: "60s"
repos:
  - "acme/payments"
  - "acme/core-*"
events:
  - vcs.pr.opened
  - vcs.pr.synchronized
"#;

const GITLAB_TRIGGER_YAML: &str = r#"
schema_version: "v1"
name: gitlab-mr
connector: gitlab
mode: push_or_poll
webhook_credential: gitlab-webhook
poll_credential: gitlab-read
poll_interval: "60s"
repos:
  - "acme/payments"
events:
  - vcs.pr.opened
  - vcs.pr.synchronized
"#;

const CODE_REVIEWER_YAML: &str = r#"
schema_version: "v1"
name: code-reviewer
version: "1.0.0"
description: "Reviews a pull request diff."
image: "ghcr.io/acme/micro-agents-claude@sha256:1111111111111111111111111111111111111111111111111111111111111111"
resources:
  vcpus: 2
  memory_mib: 1024
  scratch_disk_mib: 1024
timeout: "10m"
cli:
  profile: claude
  output_mode: file
secrets:
  llm_api_key:
    env: ANTHROPIC_API_KEY
egress:
  allow: []
consults:
  - agent: "sheriff@^1.0"
    modes: [sync]
input_schema:
  type: object
  additionalProperties: false
  required: [repo, pr_number, title, head_sha, base_sha]
  properties:
    repo: { type: string }
    pr_number: { type: integer, minimum: 1 }
    title: { type: string }
    head_sha: { type: string }
    base_sha: { type: string }
output_schema:
  type: object
  additionalProperties: false
  required: [verdict, summary, comments]
  properties:
    verdict: { enum: [approve, request_changes, comment] }
    summary: { type: string, minLength: 1 }
    comments:
      type: array
      items:
        type: object
        additionalProperties: false
        required: [path, line, body]
        properties:
          path: { type: string, minLength: 1 }
          line: { type: integer, minimum: 1 }
          side: { enum: [LEFT, RIGHT], default: RIGHT }
          body: { type: string, minLength: 1 }
    consultation_warnings:
      type: array
      items: { type: string }
prompt_template: |
  Review PR #{{ input.pr_number }} in {{ input.repo }}.
"#;

const SHERIFF_YAML: &str = r#"
schema_version: "v1"
name: sheriff
version: "1.0.0"
description: "Security auditor."
image: "ghcr.io/acme/micro-agents-claude@sha256:1111111111111111111111111111111111111111111111111111111111111111"
resources:
  vcpus: 1
  memory_mib: 512
  scratch_disk_mib: 512
timeout: "3m"
cli:
  profile: claude
  output_mode: stdout_json
secrets:
  llm_api_key:
    env: ANTHROPIC_API_KEY
egress:
  allow: []
input_schema:
  type: object
  additionalProperties: false
  required: [suspect_paths, concern]
  properties:
    suspect_paths:
      type: array
      minItems: 1
      items: { type: string }
    concern: { type: string, minLength: 1 }
output_schema:
  type: object
  additionalProperties: false
  required: [severity, blocking, findings]
  properties:
    severity: { enum: [none, low, medium, high, critical] }
    blocking: { type: boolean }
    findings:
      type: array
      items:
        type: object
        additionalProperties: false
        required: [path, line, rule, explanation]
        properties:
          path: { type: string }
          line: { type: integer, minimum: 1 }
          rule: { type: string }
          explanation: { type: string }
prompt_template: |
  Audit {% for p in input.suspect_paths %}{{ p }}{% endfor %} for {{ input.concern }}.
"#;

const PR_REVIEW_FLOW_YAML: &str = r#"
schema_version: "v1"
name: pr-review
triggers:
  - ref: github-pr
    filter: '!event.data.is_draft'
  - ref: gitlab-mr
    filter: '!event.data.is_draft'
concurrency:
  group: 'event.concurrency_key'
  on_conflict: cancel_in_progress
fail_fast: true
consultation_limits:
  max_depth: 2
  max_per_invocation: 10
  max_concurrent_per_invocation: 4
  max_per_flow_run: 25
consultations:
  sheriff:
    agent: "sheriff@^1.0"
    modes: [sync]
    inherit_workspace: read_only_base
    timeout: "3m"
    retries: 0
    secrets:
      llm_api_key: anthropic-prod
steps:
  - id: review
    kind: invocation
    agent: "code-reviewer@^1.0"
    retries: { max: 2, backoff: exponential }
    allow_consult: [sheriff]
    secrets:
      llm_api_key: anthropic-prod
    workspace:
      source: git
      connector: 'event.connector'
      credential_by_connector:
        github: github-read
        gitlab: gitlab-read
      repo: 'event.data.repo'
      clone_url: 'event.data.clone_url'
      head_sha: 'event.data.head_sha'
      base_sha: 'event.data.base_sha'
      mode: read_only
      depth: 50
      submodules: none
      lfs: false
    inputs:
      repo: 'event.data.repo'
      pr_number: 'event.data.pr_number'
      title: 'event.data.title'
      head_sha: 'event.data.head_sha'
      base_sha: 'event.data.base_sha'
  - id: post-review
    kind: action
    depends_on: [review]
    when: 'steps.review.output.verdict != "approve"'
    connector: 'event.connector'
    capability: vcs.pr.create_review
    credential_by_connector:
      github: github-write
      gitlab: gitlab-write
    approval: auto
    target:
      repo: 'event.data.repo'
      pr_number: 'event.data.pr_number'
      commit_sha: 'event.data.head_sha'
    params:
      verdict: 'steps.review.output.verdict'
      summary: 'steps.review.output.summary'
      comments: 'steps.review.output.comments'
      warnings: 'has(steps.review.output.consultation_warnings) ? steps.review.output.consultation_warnings : []'
  - id: post-approval
    kind: action
    depends_on: [review]
    when: 'steps.review.output.verdict == "approve"'
    connector: 'event.connector'
    capability: vcs.pr.create_review
    credential_by_connector:
      github: github-write
      gitlab: gitlab-write
    approval: require_human
    target:
      repo: 'event.data.repo'
      pr_number: 'event.data.pr_number'
      commit_sha: 'event.data.head_sha'
    params:
      verdict: '"approve"'
      summary: 'steps.review.output.summary'
      comments: 'steps.review.output.comments'
"#;

fn reference_bundle() -> ManifestBundle {
    ManifestBundle {
        triggers: vec![
            serde_yaml::from_str::<TriggerManifest>(GITHUB_TRIGGER_YAML).unwrap(),
            serde_yaml::from_str::<TriggerManifest>(GITLAB_TRIGGER_YAML).unwrap(),
        ],
        agents: vec![
            serde_yaml::from_str::<AgentManifest>(CODE_REVIEWER_YAML).unwrap(),
            serde_yaml::from_str::<AgentManifest>(SHERIFF_YAML).unwrap(),
        ],
        flows: vec![serde_yaml::from_str::<FlowManifest>(PR_REVIEW_FLOW_YAML).unwrap()],
    }
}

#[test]
fn strong_ids_generate_prefixed_ulids_and_validate_parsing() {
    let evt = TriggerEventId::new();
    let run = FlowRunId::new();
    let inv = InvocationId::new();
    let sbx = SandboxId::new();
    let act = ActionId::new();
    let art = ArtifactId::new();
    let alt = AlertId::new();

    assert!(evt.as_str().starts_with("evt_"));
    assert!(run.as_str().starts_with("run_"));
    assert!(inv.as_str().starts_with("inv_"));
    assert!(sbx.as_str().starts_with("sbx_"));
    assert!(act.as_str().starts_with("act_"));
    assert!(art.as_str().starts_with("art_"));
    assert!(alt.as_str().starts_with("alt_"));

    assert_eq!(run.to_string().parse::<FlowRunId>().unwrap(), run);
    "bad_01ARZ3NDEKTSV4RRFFQ69G5FAV"
        .parse::<FlowRunId>()
        .unwrap_err();

    let digest: BundleDigest = format!("sha256:{}", "a".repeat(64)).parse().unwrap();
    assert_eq!(digest.hex(), "a".repeat(64));
    "sha256:tooshort".parse::<BundleDigest>().unwrap_err();

    ObjectKey::parse("manifests/active.json").unwrap();
    ObjectKey::parse("../escape").unwrap_err();
    ObjectKey::parse("/absolute").unwrap_err();
    ObjectKey::parse("win\\slash").unwrap_err();
}

#[test]
fn secret_bytes_redacts_debug_and_sentinel_scrubber_strips_tokens() {
    let secret = SecretBytes::new(b"sk-live-super-secret".to_vec());
    let dbg = format!("{secret:?}");
    assert!(!dbg.contains("sk-live-super-secret"));
    assert!(dbg.contains("REDACTED"));

    let scrubbed = scrub_sentinel_tokens("key=ma_sec_abc123XYZ_99 and ok=hello");
    assert!(!scrubbed.contains("ma_sec_abc123XYZ_99"));
    assert!(scrubbed.contains("ok=hello"));
}

#[test]
fn runtime_config_enforces_precedence_and_drvfs_guard() {
    let mut env = BTreeMap::new();
    env.insert(
        "MICRO_AGENTS__RUNTIME_DIR".to_owned(),
        "/srv/from-env".to_owned(),
    );
    env.insert("MICRO_AGENTS__VMM__BACKEND".to_owned(), "fake".to_owned());

    let overrides = ConfigOverrides {
        runtime_dir: Some("/srv/from-cli".into()),
        vmm_backend: None,
        operator_uds_path: None,
    };

    let cfg = load_runtime_config(Some(REFERENCE_RUNTIME_TOML), &env, &overrides).unwrap();
    assert_eq!(cfg.runtime_dir.to_string_lossy(), "/srv/from-cli");
    assert_eq!(cfg.vmm.backend, "fake");
    assert_eq!(cfg.scheduler.max_sandboxes, 16);
    assert!(cfg.credentials.contains_key("anthropic-prod"));

    // Unknown fields in runtime.toml are rejected.
    let bad_toml = format!("{REFERENCE_RUNTIME_TOML}\nextra_unknown_field = true\n");
    load_runtime_config(
        Some(&bad_toml),
        &BTreeMap::new(),
        &ConfigOverrides::default(),
    )
    .unwrap_err();

    // WSL 2 DrvFs guard refuses /mnt/c/... paths.
    validate_runtime_dir_not_drvfs(Path::new("/mnt/c/Users/dev/ma"), true).unwrap_err();
    validate_runtime_dir_not_drvfs(Path::new("/mnt/d/work"), true).unwrap_err();
    validate_runtime_dir_not_drvfs(Path::new("/var/lib/micro-agents"), true).unwrap();
    validate_runtime_dir_not_drvfs(Path::new("/mnt/c/Users/dev/ma"), false).unwrap();
}

#[test]
fn validates_v1_reference_bundle_and_computes_deterministic_digest() {
    let bundle = reference_bundle();
    let report = validate_bundle(&bundle, ValidationMode::Strict, None);
    assert!(
        report.is_valid(),
        "expected reference bundle valid, got: {:?}",
        report.issues
    );

    let d1 = compute_bundle_digest(&bundle).unwrap();
    let d2 = compute_bundle_digest(&bundle).unwrap();
    assert_eq!(d1, d2);
}

#[test]
fn rejects_unknown_fields_and_invalid_manifest_rules() {
    // 1. Unknown field rejected on YAML deserialize
    let bad_yaml = format!("{SHERIFF_YAML}\nunknown_extra_key: 42\n");
    serde_yaml::from_str::<AgentManifest>(&bad_yaml).unwrap_err();

    // 2. Invalid semver constraint
    let mut b = reference_bundle();
    b.flows[0].steps[0].agent = Some("code-reviewer@^9.0".to_owned());
    assert_issue(&b, "unresolved_agent_ref");

    // 3. Cyclic DAG
    let mut b = reference_bundle();
    b.flows[0].steps[0].depends_on = vec!["post-review".to_owned()];
    assert_issue(&b, "cyclic_flow_dag");

    // 4. Static consultation cycle
    let mut b = reference_bundle();
    b.agents[1].consults = vec![ma_core::manifest::AgentConsultDecl {
        agent: "code-reviewer@^1.0".to_owned(),
        modes: vec!["sync".to_owned()],
    }];
    assert_issue(&b, "cyclic_consultation_graph");

    // 5. Invalid CEL expression
    let mut b = reference_bundle();
    b.flows[0].triggers[0].filter = Some("event.data..invalid(".to_owned());
    assert_issue(&b, "invalid_cel");

    // 6. Invalid MiniJinja template
    let mut b = reference_bundle();
    b.agents[0].prompt_template = "{% if input.repo %} unclosed".to_owned();
    assert_issue(&b, "invalid_prompt_template");

    // 7. Invalid JSON Schema
    let mut b = reference_bundle();
    b.agents[0].output_schema = serde_json::json!({ "type": 12345 });
    assert_issue(&b, "invalid_json_schema");

    // 8. Unpinned OCI tag rejected in Strict, allowed in Dev
    let mut b = reference_bundle();
    b.agents[0].image = "ghcr.io/acme/micro-agents-claude:latest".to_owned();
    assert_issue(&b, "unpinned_oci_image");
    assert!(validate_bundle(&b, ValidationMode::Dev, None).is_valid());

    // 9. Incomplete credential_by_connector coverage
    let mut b = reference_bundle();
    b.flows[0].steps[1].credential_by_connector.remove("gitlab");
    assert_issue(&b, "incomplete_credential_by_connector");
}

#[test]
fn exports_valid_json_schemas_for_all_manifests_and_config() {
    let schemas = export_manifest_schemas();
    for key in ["trigger", "agent", "flow", "runtime-config"] {
        let schema = schemas.get(key).expect("schema key present");
        jsonschema::draft202012::options()
            .build(schema)
            .expect("exported schema must compile as valid JSON Schema");
    }
}

#[test]
fn parses_operator_listener_tokens_and_allowed_hosts_in_runtime_toml() {
    let toml_text = r#"
schema_version = "v1"
runtime_dir = "/var/lib/micro-agents"

[listeners.operator]
http_bind = "0.0.0.0:8443"
trust_proxy_tls = true
allowed_hosts = ["agents.example.com"]
session_ttl = "8h"

[[listeners.operator.tokens]]
name = "ci-operator"
role = "operator"
token_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

[[listeners.operator.tokens]]
name = "dashboard-viewer"
role = "read_only"
secret = "viewer_token"
"#;

    let cfg = load_runtime_config(
        Some(toml_text),
        &BTreeMap::new(),
        &ConfigOverrides::default(),
    )
    .unwrap();
    assert!(cfg.listeners.operator.trust_proxy_tls);
    assert_eq!(
        cfg.listeners.operator.allowed_hosts,
        vec!["agents.example.com"]
    );
    assert_eq!(cfg.listeners.operator.tokens.len(), 2);
    assert_eq!(
        cfg.listeners.operator.tokens[0].role,
        ma_core::config::OperatorRole::Operator
    );
    assert_eq!(
        cfg.listeners.operator.tokens[1].role,
        ma_core::config::OperatorRole::ReadOnly
    );
    assert_eq!(
        cfg.listeners.operator.session_ttl,
        Some(std::time::Duration::from_secs(8 * 3600))
    );
}

/// Asserts that strict validation of `bundle` reports an issue with `code`.
fn assert_issue(bundle: &ManifestBundle, code: &str) {
    let report = validate_bundle(bundle, ValidationMode::Strict, None);
    assert!(
        report.issues.iter().any(|issue| issue.code == code),
        "expected validation issue `{code}`, got {:?}",
        report.issues
    );
}

fn issue_codes(bundle: &ManifestBundle) -> Vec<String> {
    validate_bundle(bundle, ValidationMode::Strict, None)
        .issues
        .into_iter()
        .map(|i| i.code)
        .collect()
}

#[test]
fn rejects_cron_triggers_with_missing_or_unparseable_schedules() {
    let cron_yaml = r#"
schema_version: v1
name: nightly
connector: cron
mode: poll
schedule: "*/5 * * * *"
"#;
    let mut b = reference_bundle();
    b.triggers
        .push(serde_yaml::from_str::<TriggerManifest>(cron_yaml).unwrap());
    assert!(!issue_codes(&b).contains(&"invalid_cron_schedule".to_owned()));

    b.triggers.last_mut().unwrap().schedule = Some("every tuesday".to_owned());
    assert!(issue_codes(&b).contains(&"invalid_cron_schedule".to_owned()));

    b.triggers.last_mut().unwrap().schedule = None;
    assert!(issue_codes(&b).contains(&"invalid_cron_schedule".to_owned()));
}

#[test]
fn rejects_agent_timeouts_and_step_retries_beyond_their_limits() {
    let mut b = reference_bundle();
    b.agents[0].timeout = std::time::Duration::from_secs(u64::MAX / 2);
    assert!(issue_codes(&b).contains(&"invalid_timeout".to_owned()));

    let mut b = reference_bundle();
    b.agents[0].timeout = std::time::Duration::ZERO;
    assert!(issue_codes(&b).contains(&"invalid_timeout".to_owned()));

    let mut b = reference_bundle();
    b.flows[0].steps[0].retries = Some(ma_core::manifest::RetryPolicy {
        max: u32::MAX,
        backoff: ma_core::manifest::BackoffKind::Exponential,
    });
    assert!(issue_codes(&b).contains(&"invalid_retries".to_owned()));
}
