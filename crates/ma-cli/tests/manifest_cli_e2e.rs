use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use ma_cli::cli::context::CliExitCode;
use ma_cli::cli::manifest::{
    ManifestArgs, ManifestEnvironment, ManifestRunOptions, ManifestSlot, execute_with_env,
    load_session_bundle, probe_runtime_context, save_session_bundle, serialize_agent_yaml,
    serialize_flow_yaml, serialize_trigger_yaml, starter_agent, starter_flow, starter_trigger,
    validate_new_manifest_dir, validate_safe_slug, validate_session_bundle,
};
use ma_cli::cli::run_cli_with_exit;
use ma_core::manifest::{
    CliProfile, FlowStep, FlowTriggerBinding, OutputMode, StepKind, TriggerMode, WorkspaceSource,
    WorkspaceSpec, compute_bundle_digest, load_bundle_from_dir,
};
use ma_core::validate::{ValidationMode, validate_bundle};
use tempfile::TempDir;

#[derive(Debug, Clone, Default)]
struct FakeManifestEnv {
    is_tty: bool,
    env_vars: BTreeMap<String, String>,
}

impl ManifestEnvironment for FakeManifestEnv {
    fn is_tty(&self) -> bool {
        self.is_tty
    }

    fn env_vars(&self) -> BTreeMap<String, String> {
        self.env_vars.clone()
    }
}

#[test]
fn non_tty_json_and_context_fail_with_exit_2() {
    let tmp = TempDir::new().unwrap();
    let args = ManifestArgs {
        dir: tmp.path().to_path_buf(),
        dev: false,
        new: false,
        force: false,
    };

    let non_tty = FakeManifestEnv {
        is_tty: false,
        env_vars: BTreeMap::new(),
    };
    let opts = ManifestRunOptions {
        config_path: None,
        runtime_dir_override: Some(tmp.path()),
        context_override: None,
        json_output: false,
    };
    let err = execute_with_env(&args, &opts, &non_tty).unwrap_err();
    assert_eq!(err.exit_code(), CliExitCode::Validation);
    assert!(err.to_string().to_lowercase().contains("terminal"), "{err}");

    let tty_env = FakeManifestEnv {
        is_tty: true,
        env_vars: BTreeMap::new(),
    };
    let json_opts = ManifestRunOptions {
        json_output: true,
        ..opts
    };
    let err = execute_with_env(&args, &json_opts, &tty_env).unwrap_err();
    assert_eq!(err.exit_code(), CliExitCode::Validation);
    assert!(err.to_string().contains("--json"), "{err}");

    let ctx_opts = ManifestRunOptions {
        context_override: Some("prod"),
        ..opts
    };
    let err = execute_with_env(&args, &ctx_opts, &tty_env).unwrap_err();
    assert_eq!(err.exit_code(), CliExitCode::Validation);
    assert!(err.to_string().contains("--context"), "{err}");
}

#[tokio::test]
async fn cli_dispatch_rejects_json_and_context_for_manifest() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().to_string_lossy().into_owned();

    let err = run_cli_with_exit(["micro-agents", "--json", "manifest", &dir])
        .await
        .unwrap_err();
    assert_eq!(err.exit_code(), CliExitCode::Validation);

    let err = run_cli_with_exit(["micro-agents", "--context", "prod", "manifest", &dir])
        .await
        .unwrap_err();
    assert_eq!(err.exit_code(), CliExitCode::Validation);
}

#[test]
fn runtime_probe_warns_when_absent_fails_when_malformed_and_discovers_assets() {
    let tmp = TempDir::new().unwrap();
    let rt_dir = tmp.path().join("rt");
    fs::create_dir_all(rt_dir.join("images")).unwrap();

    // Missing runtime.toml when --config omitted -> Ok with missing_config_path set
    let probe = probe_runtime_context(None, Some(&rt_dir), &BTreeMap::new()).unwrap();
    assert!(probe.runtime_config.is_none());
    assert!(probe.missing_config_path.is_some());

    // Explicit missing --config -> validation error
    let explicit_missing = rt_dir.join("explicit.toml");
    let err = probe_runtime_context(Some(&explicit_missing), None, &BTreeMap::new()).unwrap_err();
    assert_eq!(err.exit_code(), CliExitCode::Validation);

    // Malformed runtime.toml -> validation error
    let cfg_path = rt_dir.join("runtime.toml");
    fs::write(&cfg_path, "this is = [not valid toml").unwrap();
    let err = probe_runtime_context(None, Some(&rt_dir), &BTreeMap::new()).unwrap_err();
    assert_eq!(err.exit_code(), CliExitCode::Validation);

    // Valid runtime.toml + ext4 image -> discovers credentials & image digest
    let digest = "a".repeat(64);
    fs::write(
        rt_dir.join("images").join(format!("{digest}.ext4")),
        b"ext4",
    )
    .unwrap();
    fs::write(rt_dir.join("images").join("not-a-digest.ext4"), b"ignore").unwrap();
    fs::write(
        &cfg_path,
        format!(
            "schema_version = \"v1\"\nruntime_dir = \"{}\"\n\n[credentials.anthropic]\ntype = \"static_header\"\nsecret = \"anthropic_key\"\nhosts = [\"api.anthropic.com\"]\nheader = \"x-api-key\"\n",
            rt_dir.display()
        ),
    )
    .unwrap();

    let probe = probe_runtime_context(None, Some(&rt_dir), &BTreeMap::new()).unwrap();
    assert!(probe.runtime_config.is_some());
    assert!(probe.missing_config_path.is_none());
    assert_eq!(probe.credential_profiles, vec!["anthropic".to_owned()]);
    assert!(probe.image_digests.contains(&digest));
    assert_eq!(probe.image_digests.len(), 1);
}

#[test]
fn safe_slug_rejects_traversal_and_accepts_valid_names() {
    for bad in [
        "", " ", ".", "..", "a/b", "a\\b", ".hidden", "foo..bar", "a b",
    ] {
        assert!(
            validate_safe_slug(bad, "name").is_err(),
            "expected err for {bad:?}"
        );
    }
    for good in ["github-pr", "code_reviewer", "step-1", "v1.0"] {
        assert!(
            validate_safe_slug(good, "name").is_ok(),
            "expected ok for {good:?}"
        );
    }
}

#[test]
fn load_session_bundle_handles_missing_dirs_and_broken_yaml() {
    let tmp = TempDir::new().unwrap();
    let empty = load_session_bundle(tmp.path()).unwrap();
    assert_eq!(empty.triggers.len(), 0);
    assert_eq!(empty.agents.len(), 0);
    assert_eq!(empty.flows.len(), 0);

    fs::create_dir_all(tmp.path().join("triggers")).unwrap();
    fs::create_dir_all(tmp.path().join("agents")).unwrap();
    fs::write(
        tmp.path().join("triggers/broken.yaml"),
        "schema_version: v1\nunknown_field: true\n",
    )
    .unwrap();
    let valid_trigger = starter_trigger("gh", "github", TriggerMode::Push);
    fs::write(
        tmp.path().join("triggers/gh.yaml"),
        serialize_trigger_yaml(&valid_trigger).unwrap(),
    )
    .unwrap();

    let loaded = load_session_bundle(tmp.path()).unwrap();
    assert_eq!(loaded.triggers.len(), 2);
    assert!(
        loaded
            .triggers
            .iter()
            .any(|s| matches!(s, ManifestSlot::Broken(_)))
    );
    assert!(
        loaded
            .triggers
            .iter()
            .any(|s| matches!(s, ManifestSlot::Valid(_)))
    );
}

fn build_sample_validation_session(root: &std::path::Path) -> ma_cli::cli::manifest::SessionBundle {
    let mut session = load_session_bundle(root).unwrap();
    let unused_trigger = starter_trigger("unused-trig", "http", TriggerMode::Push);
    let mut dev_agent = starter_agent(
        "helper",
        "1.0.0",
        CliProfile::Claude,
        OutputMode::File,
        "local/helper:dev",
    );
    "Just run the task without mentioning output path.".clone_into(&mut dev_agent.prompt_template);

    let mut pinned_agent = starter_agent(
        "pinned-worker",
        "1.0.0",
        CliProfile::Claude,
        OutputMode::StdoutJson,
        format!("ghcr.io/acme/worker@sha256:{}", "b".repeat(64)),
    );
    "Work on {{ input | tojson }}".clone_into(&mut pinned_agent.prompt_template);

    let mut flow = starter_flow("main-flow");
    flow.triggers.push(FlowTriggerBinding {
        trigger_ref: "unused-trig".to_owned(),
        filter: None,
    });
    flow.steps = vec![FlowStep {
        id: "run".to_owned(),
        kind: StepKind::Invocation,
        depends_on: Vec::new(),
        when: None,
        agent: Some("pinned-worker@^1.0".to_owned()),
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
            path: Some(".".to_owned()),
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
    }];

    session
        .triggers
        .push(ManifestSlot::Valid(ma_cli::cli::manifest::ValidManifest {
            manifest: unused_trigger,
            source_path: None,
            original: None,
        }));
    session
        .agents
        .push(ManifestSlot::Valid(ma_cli::cli::manifest::ValidManifest {
            manifest: dev_agent,
            source_path: None,
            original: None,
        }));
    session
        .agents
        .push(ManifestSlot::Valid(ma_cli::cli::manifest::ValidManifest {
            manifest: pinned_agent,
            source_path: None,
            original: None,
        }));
    session
        .flows
        .push(ManifestSlot::Valid(ma_cli::cli::manifest::ValidManifest {
            manifest: flow,
            source_path: None,
            original: None,
        }));
    session
}

#[test]
fn live_validation_reports_warnings_and_errors_accurately() {
    let tmp = TempDir::new().unwrap();
    let rt_dir = tmp.path().join("rt");
    fs::create_dir_all(rt_dir.join("images")).unwrap();
    let probe = probe_runtime_context(None, Some(&rt_dir), &BTreeMap::new()).unwrap();
    let session = build_sample_validation_session(tmp.path());

    // Strict mode: unpinned_oci_image + local_path_workspace_not_allowed are errors
    let strict_report = validate_session_bundle(&session, ValidationMode::Strict, &probe);
    assert!(
        strict_report
            .errors
            .iter()
            .any(|d| d.code == "unpinned_oci_image"),
        "{strict_report:?}"
    );
    assert!(
        strict_report
            .errors
            .iter()
            .any(|d| d.code == "local_path_workspace_not_allowed"),
        "{strict_report:?}"
    );

    // Dev mode: zero blocking errors, plus expected advisory warnings
    let dev_report = validate_session_bundle(&session, ValidationMode::Dev, &probe);
    assert!(dev_report.errors.is_empty(), "{dev_report:?}");
    let warn_codes: Vec<&str> = dev_report
        .warnings
        .iter()
        .map(|w| w.code.as_str())
        .collect();
    assert!(
        warn_codes.contains(&"missing_runtime_config"),
        "{warn_codes:?}"
    );
    assert!(warn_codes.contains(&"orphaned_agent"), "{warn_codes:?}");
    assert!(warn_codes.contains(&"dev_unpinned_image"), "{warn_codes:?}");
    assert!(
        warn_codes.contains(&"dev_local_path_workspace"),
        "{warn_codes:?}"
    );
    assert!(
        warn_codes.contains(&"missing_local_rootfs_image"),
        "{warn_codes:?}"
    );
    assert!(
        warn_codes.contains(&"missing_output_file_mention"),
        "{warn_codes:?}"
    );
}

fn build_roundtrip_session(bundle_dir: &std::path::Path) -> ma_cli::cli::manifest::SessionBundle {
    let trigger = starter_trigger("manual-http", "http", TriggerMode::Push);
    let trig_yaml = serialize_trigger_yaml(&trigger).unwrap();
    assert!(!trig_yaml.contains("null"), "{trig_yaml}");
    assert!(!trig_yaml.contains("repos: []"), "{trig_yaml}");
    assert!(!trig_yaml.contains("\r\n"), "{trig_yaml}");

    let digest = "c".repeat(64);
    let agent_v1 = starter_agent(
        "reviewer",
        "1.0.0",
        CliProfile::Claude,
        OutputMode::File,
        format!("ghcr.io/acme/rev@sha256:{digest}"),
    );
    let agent_v2 = starter_agent(
        "reviewer",
        "2.0.0",
        CliProfile::Codex,
        OutputMode::StdoutJson,
        format!("ghcr.io/acme/rev@sha256:{digest}"),
    );
    let agent_yaml = serialize_agent_yaml(&agent_v1).unwrap();
    assert!(!agent_yaml.contains("null"), "{agent_yaml}");
    assert!(!agent_yaml.contains("consults: []"), "{agent_yaml}");

    let mut flow = starter_flow("review-flow");
    flow.triggers.push(FlowTriggerBinding {
        trigger_ref: "manual-http".to_owned(),
        filter: None,
    });
    flow.steps = vec![FlowStep {
        id: "review".to_owned(),
        kind: StepKind::Invocation,
        depends_on: Vec::new(),
        when: None,
        agent: Some("reviewer@^2.0".to_owned()),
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
    }];
    let flow_yaml = serialize_flow_yaml(&flow).unwrap();
    assert!(!flow_yaml.contains("null"), "{flow_yaml}");

    let mut session = load_session_bundle(bundle_dir).unwrap();
    session
        .triggers
        .push(ManifestSlot::Valid(ma_cli::cli::manifest::ValidManifest {
            manifest: trigger,
            source_path: None,
            original: None,
        }));
    for agent in [agent_v1, agent_v2] {
        session
            .agents
            .push(ManifestSlot::Valid(ma_cli::cli::manifest::ValidManifest {
                manifest: agent,
                source_path: None,
                original: None,
            }));
    }
    session
        .flows
        .push(ManifestSlot::Valid(ma_cli::cli::manifest::ValidManifest {
            manifest: flow,
            source_path: None,
            original: None,
        }));
    session
}

#[test]
fn clean_yaml_and_atomic_save_roundtrip_and_disambiguate_multiversion_agents() {
    let tmp = TempDir::new().unwrap();
    let bundle_dir = tmp.path().join("bundle");
    let mut session = build_roundtrip_session(&bundle_dir);

    let written = save_session_bundle(&mut session).unwrap();
    assert_eq!(written.len(), 4);
    assert!(bundle_dir.join("triggers/manual-http.yaml").exists());
    assert!(bundle_dir.join("agents/reviewer-1.0.0.yaml").exists());
    assert!(bundle_dir.join("agents/reviewer-2.0.0.yaml").exists());
    assert!(bundle_dir.join("flows/review-flow.yaml").exists());

    // Round-trip via ma_core::manifest & validate_bundle
    let disk_bundle = load_bundle_from_dir(&bundle_dir).unwrap();
    let report = validate_bundle(&disk_bundle, ValidationMode::Strict, None);
    assert!(report.is_valid(), "{report:?}");

    let digest_before = compute_bundle_digest(&disk_bundle).unwrap();
    let reloaded_session = load_session_bundle(&bundle_dir).unwrap();
    let mut reloaded_copy = reloaded_session;
    // Save again after modifying nothing -> writes 0 dirty files, digest unchanged
    let written_noop = save_session_bundle(&mut reloaded_copy).unwrap();
    assert_eq!(written_noop.len(), 0);
    let disk_bundle_after = load_bundle_from_dir(&bundle_dir).unwrap();
    assert_eq!(
        digest_before,
        compute_bundle_digest(&disk_bundle_after).unwrap()
    );

    // Rename trigger and verify old file removed
    if let ManifestSlot::Valid(entry) = &mut reloaded_copy.triggers[0] {
        entry.manifest.name = "renamed-http".to_owned();
    }
    let _ = save_session_bundle(&mut reloaded_copy).unwrap();
    assert!(!bundle_dir.join("triggers/manual-http.yaml").exists());
    assert!(bundle_dir.join("triggers/renamed-http.yaml").exists());
    let _ = PathBuf::from(&bundle_dir);
}

#[test]
fn new_flag_rejects_non_empty_dir_without_force_with_exit_2() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("project");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("README.md"), "existing content\n").unwrap();

    let err = validate_new_manifest_dir(&dir, false).unwrap_err();
    assert_eq!(err.exit_code(), CliExitCode::Validation);
    assert!(err.to_string().contains("--force"), "{err}");

    let args = ManifestArgs {
        dir: dir.clone(),
        dev: false,
        new: true,
        force: false,
    };
    let tty_env = FakeManifestEnv {
        is_tty: true,
        env_vars: BTreeMap::new(),
    };
    let opts = ManifestRunOptions {
        config_path: None,
        runtime_dir_override: Some(tmp.path()),
        context_override: None,
        json_output: false,
    };
    let err = execute_with_env(&args, &opts, &tty_env).unwrap_err();
    assert_eq!(err.exit_code(), CliExitCode::Validation);
    assert!(err.to_string().contains("--force"), "{err}");

    // Also rejects when target path is a regular file
    let file_path = tmp.path().join("not-a-dir");
    fs::write(&file_path, "file").unwrap();
    let err = validate_new_manifest_dir(&file_path, false).unwrap_err();
    assert_eq!(err.exit_code(), CliExitCode::Validation);
}

#[test]
fn new_flag_allows_absent_empty_and_benign_dotfiles_without_force() {
    let tmp = TempDir::new().unwrap();

    let absent = tmp.path().join("brand-new");
    validate_new_manifest_dir(&absent, false).unwrap();

    let empty = tmp.path().join("empty");
    fs::create_dir_all(&empty).unwrap();
    validate_new_manifest_dir(&empty, false).unwrap();

    let benign = tmp.path().join("git-repo");
    fs::create_dir_all(benign.join(".git")).unwrap();
    fs::write(benign.join(".DS_Store"), b"mac").unwrap();
    validate_new_manifest_dir(&benign, false).unwrap();

    // Passing `--new` on benign dir passes the directory guard (reaches TTY check cleanly).
    let args = ManifestArgs {
        dir: benign,
        dev: false,
        new: true,
        force: false,
    };
    let non_tty = FakeManifestEnv::default();
    let opts = ManifestRunOptions {
        config_path: None,
        runtime_dir_override: Some(tmp.path()),
        context_override: None,
        json_output: false,
    };
    let err = execute_with_env(&args, &opts, &non_tty).unwrap_err();
    assert_eq!(err.exit_code(), CliExitCode::Validation);
    assert!(err.to_string().to_lowercase().contains("terminal"), "{err}");
}

#[tokio::test]
async fn force_without_new_is_rejected_and_new_force_preserves_files() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("existing");
    fs::create_dir_all(dir.join("triggers")).unwrap();
    fs::write(dir.join("README.md"), "keep me\n").unwrap();
    let trig = starter_trigger("existing-trig", "http", TriggerMode::Push);
    fs::write(
        dir.join("triggers/existing-trig.yaml"),
        serialize_trigger_yaml(&trig).unwrap(),
    )
    .unwrap();

    let dir_str = dir.to_string_lossy().into_owned();
    let err = run_cli_with_exit(["micro-agents", "manifest", &dir_str, "--force"])
        .await
        .unwrap_err();
    assert_eq!(err.exit_code(), CliExitCode::Validation);

    // Direct execute_with_env also rejects `--force` without `--new`
    let bad_args = ManifestArgs {
        dir: dir.clone(),
        dev: false,
        new: false,
        force: true,
    };
    let tty_env = FakeManifestEnv {
        is_tty: true,
        env_vars: BTreeMap::new(),
    };
    let opts = ManifestRunOptions {
        config_path: None,
        runtime_dir_override: Some(tmp.path()),
        context_override: None,
        json_output: false,
    };
    let err = execute_with_env(&bad_args, &opts, &tty_env).unwrap_err();
    assert_eq!(err.exit_code(), CliExitCode::Validation);
    assert!(err.to_string().contains("--new"), "{err}");

    // `--new` without `--force` fails on non-empty dir via CLI dispatch
    let err = run_cli_with_exit(["micro-agents", "manifest", &dir_str, "--new"])
        .await
        .unwrap_err();
    assert_eq!(err.exit_code(), CliExitCode::Validation);
    assert!(err.to_string().contains("--force"), "{err}");

    // `--new --force` passes directory guard, loads existing manifests, leaves unrelated files untouched
    validate_new_manifest_dir(&dir, true).unwrap();
    let session = load_session_bundle(&dir).unwrap();
    assert_eq!(session.triggers.len(), 1);
    assert_eq!(
        fs::read_to_string(dir.join("README.md")).unwrap(),
        "keep me\n"
    );
    assert!(dir.join("triggers/existing-trig.yaml").exists());
}
