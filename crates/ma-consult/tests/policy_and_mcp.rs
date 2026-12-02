use std::collections::BTreeMap;
use std::time::Duration;

use ma_consult::mcp_config::{
    GUEST_CONSULT_BIN_PATH, GUEST_MCP_CONFIG_PATH, build_mcp_runtime_config,
};
use ma_consult::policy::{ConsultMode, EffectiveConsultationPolicy};
use ma_core::manifest::{
    AgentConsultDecl, AgentManifest, CliConfig, CliProfile, ConsultationLimits, EgressPolicy,
    FlowConsultationBinding, FlowManifest, FlowStep, InheritWorkspace, MANIFEST_SCHEMA_VERSION,
    ManifestBundle, OutputMode, ResourceLimits, StepKind,
};
use serde_json::json;

fn sheriff_agent() -> AgentManifest {
    AgentManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_owned(),
        name: "sheriff".to_owned(),
        version: "1.0.0".to_owned(),
        description: "Performs focused security audits.".to_owned(),
        image: format!("ghcr.io/acme/claude@sha256:{}", "1".repeat(64)),
        resources: ResourceLimits {
            vcpus: 1,
            memory_mib: 512,
            scratch_disk_mib: 512,
        },
        timeout: Duration::from_secs(180),
        cli: CliConfig {
            profile: CliProfile::Claude,
            output_mode: OutputMode::StdoutJson,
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
            "additionalProperties": false,
            "required": ["suspect_paths", "concern"],
            "properties": {
                "suspect_paths": {
                    "type": "array",
                    "minItems": 1,
                    "items": { "type": "string" }
                },
                "concern": { "type": "string", "minLength": 1 }
            }
        }),
        output_schema: json!({
            "type": "object",
            "required": ["severity"],
            "properties": {
                "severity": { "type": "string" }
            }
        }),
        prompt_template: "Audit {{ input.concern }}".to_owned(),
    }
}

fn reviewer_agent(consults: Vec<AgentConsultDecl>) -> AgentManifest {
    AgentManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_owned(),
        name: "code-reviewer".to_owned(),
        version: "1.0.0".to_owned(),
        description: "Reviews PR diffs.".to_owned(),
        image: format!("ghcr.io/acme/claude@sha256:{}", "1".repeat(64)),
        resources: ResourceLimits {
            vcpus: 2,
            memory_mib: 1024,
            scratch_disk_mib: 1024,
        },
        timeout: Duration::from_secs(600),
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
        consults,
        input_schema: json!({ "type": "object" }),
        output_schema: json!({ "type": "object" }),
        prompt_template: "Review".to_owned(),
    }
}

fn sample_flow(
    allow_consult: Vec<String>,
    binding_modes: Vec<String>,
    binding_timeout: Option<Duration>,
) -> FlowManifest {
    let mut consultations = BTreeMap::new();
    let mut secrets = BTreeMap::new();
    secrets.insert("llm_api_key".to_owned(), "anthropic-prod".to_owned());
    consultations.insert(
        "sheriff".to_owned(),
        FlowConsultationBinding {
            agent: "sheriff@^1.0".to_owned(),
            modes: binding_modes,
            inherit_workspace: InheritWorkspace::ReadOnlyBase,
            timeout: binding_timeout,
            retries: 1,
            secrets,
            egress: Some(EgressPolicy {
                allow: vec!["api.anthropic.com".to_owned()],
            }),
        },
    );

    FlowManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_owned(),
        name: "pr-review".to_owned(),
        triggers: Vec::new(),
        concurrency: None,
        fail_fast: true,
        consultation_limits: Some(ConsultationLimits {
            max_depth: 2,
            max_per_invocation: 10,
            max_concurrent_per_invocation: 4,
            max_per_flow_run: 25,
        }),
        consultations,
        steps: vec![FlowStep {
            id: "review".to_owned(),
            kind: StepKind::Invocation,
            depends_on: Vec::new(),
            when: None,
            agent: Some("code-reviewer@^1.0".to_owned()),
            retries: None,
            allow_consult,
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
    }
}

#[test]
fn computes_two_layer_intersection_and_binds_callee_settings() {
    let reviewer = reviewer_agent(vec![AgentConsultDecl {
        agent: "sheriff@^1.0".to_owned(),
        modes: vec!["sync".to_owned(), "async".to_owned()],
    }]);
    let sheriff = sheriff_agent();
    let flow = sample_flow(
        vec!["sheriff".to_owned()],
        vec!["sync".to_owned()],
        Some(Duration::from_secs(120)),
    );
    let bundle = ManifestBundle {
        triggers: Vec::new(),
        agents: vec![reviewer, sheriff],
        flows: vec![flow.clone()],
    };

    let policy =
        EffectiveConsultationPolicy::resolve_for_step(&bundle, &flow, &flow.steps[0]).unwrap();
    assert!(!policy.is_empty());

    let target = policy
        .target("sheriff")
        .expect("sheriff must be authorized");
    assert_eq!(target.binding_name, "sheriff");
    assert_eq!(target.callee.name, "sheriff");
    assert_eq!(target.callee.version, "1.0.0");
    assert_eq!(target.modes, vec![ConsultMode::Sync]);
    assert_eq!(target.inherit_workspace, InheritWorkspace::ReadOnlyBase);
    assert_eq!(target.timeout, Duration::from_secs(120));
    assert_eq!(target.retries, 1);
    assert_eq!(
        target.secrets.get("llm_api_key").map(String::as_str),
        Some("anthropic-prod")
    );
    assert_eq!(target.egress.allow, vec!["api.anthropic.com".to_owned()]);

    let wire = policy.wire_targets();
    assert_eq!(wire.len(), 1);
    assert_eq!(wire[0].name, "sheriff");
    assert_eq!(wire[0].modes, vec!["sync".to_owned()]);
    let parsed_schema: serde_json::Value =
        serde_json::from_str(&wire[0].input_schema_json).unwrap();
    assert_eq!(
        parsed_schema["required"],
        json!(["suspect_paths", "concern"])
    );
}

#[test]
fn enforces_default_deny_when_either_layer_omits_target_or_modes_disjoint() {
    let sheriff = sheriff_agent();

    // Case 1: Flow allows sheriff, but caller agent does NOT declare it.
    let reviewer_no_consults = reviewer_agent(Vec::new());
    let flow_allows = sample_flow(vec!["sheriff".to_owned()], vec!["sync".to_owned()], None);
    let bundle1 = ManifestBundle {
        triggers: Vec::new(),
        agents: vec![reviewer_no_consults, sheriff.clone()],
        flows: vec![flow_allows.clone()],
    };
    let policy1 = EffectiveConsultationPolicy::resolve_for_step(
        &bundle1,
        &flow_allows,
        &flow_allows.steps[0],
    )
    .unwrap();
    assert!(policy1.is_empty());

    // Case 2: Caller declares sheriff, but step allow_consult is empty.
    let reviewer_declares = reviewer_agent(vec![AgentConsultDecl {
        agent: "sheriff@^1.0".to_owned(),
        modes: vec!["sync".to_owned()],
    }]);
    let flow_denies = sample_flow(Vec::new(), vec!["sync".to_owned()], None);
    let bundle2 = ManifestBundle {
        triggers: Vec::new(),
        agents: vec![reviewer_declares.clone(), sheriff.clone()],
        flows: vec![flow_denies.clone()],
    };
    let policy2 = EffectiveConsultationPolicy::resolve_for_step(
        &bundle2,
        &flow_denies,
        &flow_denies.steps[0],
    )
    .unwrap();
    assert!(policy2.is_empty());

    // Case 3: Disjoint modes (caller wants sync, flow only allows async).
    let flow_async_only = sample_flow(vec!["sheriff".to_owned()], vec!["async".to_owned()], None);
    let bundle3 = ManifestBundle {
        triggers: Vec::new(),
        agents: vec![reviewer_declares, sheriff],
        flows: vec![flow_async_only.clone()],
    };
    let policy3 = EffectiveConsultationPolicy::resolve_for_step(
        &bundle3,
        &flow_async_only,
        &flow_async_only.steps[0],
    )
    .unwrap();
    assert!(policy3.is_empty());
}

#[test]
fn validates_callee_input_schema_and_clamps_timeouts() {
    let reviewer = reviewer_agent(vec![AgentConsultDecl {
        agent: "sheriff@^1.0".to_owned(),
        modes: vec!["sync".to_owned()],
    }]);
    let sheriff = sheriff_agent(); // callee timeout = 180s
    let flow = sample_flow(
        vec!["sheriff".to_owned()],
        vec!["sync".to_owned()],
        Some(Duration::from_secs(120)), // binding timeout = 120s
    );
    let bundle = ManifestBundle {
        triggers: Vec::new(),
        agents: vec![reviewer, sheriff],
        flows: vec![flow.clone()],
    };

    let policy =
        EffectiveConsultationPolicy::resolve_for_step(&bundle, &flow, &flow.steps[0]).unwrap();
    let target = policy.target("sheriff").unwrap();

    // Valid input passes Draft 2020-12 validation.
    let valid_input = json!({
        "suspect_paths": ["src/auth.rs"],
        "concern": "Missing HMAC verification"
    });
    policy.validate_input(target, &valid_input).unwrap();

    // Missing required field fails.
    let missing_field = json!({ "suspect_paths": ["src/auth.rs"] });
    let err = policy.validate_input(target, &missing_field).unwrap_err();
    assert!(err.is_invalid_input());

    // Extra field disallowed by additionalProperties: false fails.
    let extra_field = json!({
        "suspect_paths": ["src/auth.rs"],
        "concern": "jwt",
        "unexpected": true
    });
    let err = policy.validate_input(target, &extra_field).unwrap_err();
    assert!(err.is_invalid_input());

    // Timeout clamping: min(caller_hint, callee=180s, flow_binding=120s, parent_remaining).
    assert_eq!(
        policy.compute_effective_timeout(target, Some(45_000), Duration::from_secs(300)),
        Some(Duration::from_secs(45))
    );
    assert_eq!(
        policy.compute_effective_timeout(target, Some(500_000), Duration::from_secs(300)),
        Some(Duration::from_secs(120))
    );
    assert_eq!(
        policy.compute_effective_timeout(target, None, Duration::from_secs(20)),
        Some(Duration::from_secs(20))
    );
    assert_eq!(
        policy.compute_effective_timeout(target, None, Duration::ZERO),
        None
    );
    assert_eq!(
        policy.compute_effective_timeout(target, Some(0), Duration::from_secs(60)),
        None
    );
}

#[test]
fn mcp_config_builder_omits_when_zero_targets_and_emits_for_each_cli_profile() {
    let empty_policy = EffectiveConsultationPolicy::empty();
    for profile in [
        CliProfile::Claude,
        CliProfile::Codex,
        CliProfile::Opencode,
        CliProfile::Custom,
    ] {
        assert!(build_mcp_runtime_config(profile, &empty_policy).is_none());
    }

    let reviewer = reviewer_agent(vec![AgentConsultDecl {
        agent: "sheriff@^1.0".to_owned(),
        modes: vec!["sync".to_owned()],
    }]);
    let sheriff = sheriff_agent();
    let flow = sample_flow(vec!["sheriff".to_owned()], vec!["sync".to_owned()], None);
    let bundle = ManifestBundle {
        triggers: Vec::new(),
        agents: vec![reviewer, sheriff],
        flows: vec![flow.clone()],
    };
    let policy =
        EffectiveConsultationPolicy::resolve_for_step(&bundle, &flow, &flow.steps[0]).unwrap();

    for profile in [
        CliProfile::Claude,
        CliProfile::Codex,
        CliProfile::Opencode,
        CliProfile::Custom,
    ] {
        let cfg = build_mcp_runtime_config(profile, &policy)
            .expect("must emit MCP config when >= 1 target authorized");
        assert_eq!(cfg.relative_path, GUEST_MCP_CONFIG_PATH);
        let parsed: serde_json::Value = serde_json::from_str(&cfg.content_json).unwrap();
        let serialized = parsed.to_string();
        assert!(serialized.contains(GUEST_CONSULT_BIN_PATH));
        assert!(serialized.contains("\"mcp\""));
    }

    let claude = build_mcp_runtime_config(CliProfile::Claude, &policy).unwrap();
    assert!(claude.cli_args.contains(&"--mcp-config".to_owned()));
    assert!(
        claude
            .cli_args
            .contains(&"/run/runtime/mcp-config.json".to_owned())
    );
}
