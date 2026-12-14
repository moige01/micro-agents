use std::collections::BTreeMap;
use std::path::PathBuf;

use ma_core::config::{
    ConfigOverrides, RuntimeConfig, load_runtime_config, lookup_config_field, resolve_runtime_dir,
    runtime_dir_from_env,
};
use ma_core::domain::scrub_sentinel_tokens_in_json;
use ma_core::ids::FlowRunId;
use ma_core::manifest::{ManifestBundle, StepKind, load_bundle_from_dir};
use ma_core::traits::{SecretError, StoreError};
use ma_core::validate::{ValidationMode, ValidationReport, validate_bundle};
use serde_json::json;

const MINIMAL_TOML: &str = "schema_version = \"v1\"\nruntime_dir = \"/var/lib/micro-agents\"\n";

fn reference_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/v1-reference-scenario")
}

fn reference_bundle_and_config() -> (ManifestBundle, RuntimeConfig) {
    let dir = reference_dir();
    let bundle = load_bundle_from_dir(&dir).unwrap();
    let toml = std::fs::read_to_string(dir.join("runtime.toml")).unwrap();
    let cfg =
        load_runtime_config(Some(&toml), &BTreeMap::new(), &ConfigOverrides::default()).unwrap();
    (bundle, cfg)
}

fn load(toml: &str) -> Result<RuntimeConfig, ma_core::config::ConfigError> {
    load_runtime_config(Some(toml), &BTreeMap::new(), &ConfigOverrides::default())
}

fn issue_paths(report: &ValidationReport, code: &str) -> Vec<String> {
    report
        .issues
        .iter()
        .filter(|i| i.code == code)
        .map(|i| i.path.clone())
        .collect()
}

#[test]
fn prefixed_ids_parse_to_one_canonical_form_regardless_of_case() {
    let id = FlowRunId::new();
    let upper = id.as_str().to_owned();
    let lower = format!("run_{}", upper.trim_start_matches("run_").to_lowercase());

    let parsed: FlowRunId = lower.parse().unwrap();
    assert_eq!(parsed.as_str(), upper);
    assert_eq!(parsed, id);
}

#[test]
fn runtime_config_rejects_unknown_mode_strings() {
    for (snippet, key) in [
        ("[vmm]\nbackend = \"firecrakcer\"\n", "vmm.backend"),
        ("[vmm]\nisolation_mode = \"jail\"\n", "vmm.isolation_mode"),
        ("[secrets]\nprovider = \"encrypted\"\n", "secrets.provider"),
        (
            "[egress.ceiling]\nsentinel_exfiltration_mode = \"block\"\n",
            "egress.ceiling.sentinel_exfiltration_mode",
        ),
        (
            "[credentials.hook]\ntype = \"hmac_secret\"\nalgorithm = \"md5\"\nsecret = \"s\"\n",
            "credentials.hook.algorithm",
        ),
    ] {
        let err = load(&format!("{MINIMAL_TOML}{snippet}")).unwrap_err();
        assert!(err.is_invalid_setting(), "{key}: {err}");
        assert!(err.to_string().contains(key), "{key}: {err}");
    }

    let cfg = load(&format!(
        "{MINIMAL_TOML}[vmm]\nbackend = \"vz\"\nisolation_mode = \"jailer\"\n[secrets]\nprovider = \"env_file\"\n[egress.ceiling]\nsentinel_exfiltration_mode = \"terminate_sandbox\"\n[credentials.hook]\ntype = \"hmac_secret\"\nalgorithm = \"SHA512\"\nsecret = \"s\"\n"
    ))
    .unwrap();
    assert_eq!(cfg.vmm.backend, "vz");

    let mut env = BTreeMap::new();
    env.insert("MICRO_AGENTS__VMM__BACKEND".to_owned(), "qemu".to_owned());
    let err =
        load_runtime_config(Some(MINIMAL_TOML), &env, &ConfigOverrides::default()).unwrap_err();
    assert!(err.is_invalid_setting());
}

#[test]
fn runtime_config_rejects_object_store_urls_other_than_local_files() {
    let err = load(&format!(
        "{MINIMAL_TOML}[object_store]\nurl = \"s3://bucket/prefix\"\n"
    ))
    .unwrap_err();
    assert!(err.is_invalid_setting());
    assert!(err.to_string().contains("object_store.url"));

    let cfg = load(&format!(
        "{MINIMAL_TOML}[object_store]\nurl = \"file:///srv/objects\"\n"
    ))
    .unwrap();
    assert_eq!(cfg.object_store_local_root(), PathBuf::from("/srv/objects"));
    let cfg = load(&format!(
        "{MINIMAL_TOML}[object_store]\nurl = \"/srv/plain\"\n"
    ))
    .unwrap();
    assert_eq!(cfg.object_store_local_root(), PathBuf::from("/srv/plain"));
}

#[test]
fn canonical_errors_expose_kind_predicates_and_their_cause() {
    use std::error::Error as _;

    let io = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied by test");
    let err = StoreError::backend("write failed").with_source(io);
    assert!(err.is_backend());
    assert!(!err.is_unsupported());
    let cause = err.source().expect("backend error keeps its cause");
    assert_eq!(cause.to_string(), "denied by test");

    let unsupported = SecretError::unsupported("read-only provider");
    assert!(unsupported.is_unsupported());
    assert!(unsupported.source().is_none());
}

#[test]
fn sentinel_scrub_redacts_tokens_in_json_object_keys() {
    let mut value = json!({
        "ma_sec_abcdefghijklmnop1234": 1,
        "nested": [{"key ma_sec_ZYXWVUTSRQPONMLK9876": "ma_sec_valuevaluevalue0000"}],
        "plain": "ok",
    });
    scrub_sentinel_tokens_in_json(&mut value);
    let text = value.to_string();
    assert!(!text.contains("ma_sec_"), "{text}");
    assert_eq!(value["plain"], "ok");
}

#[test]
fn reference_bundle_is_valid_against_its_runtime_config() {
    let (bundle, cfg) = reference_bundle_and_config();
    let report = validate_bundle(&bundle, ValidationMode::Strict, Some(&cfg));
    assert!(report.is_valid(), "{:?}", report.issues);
}

#[test]
fn validation_flags_unknown_profiles_in_every_step_and_consultation_reference() {
    let (mut bundle, cfg) = reference_bundle_and_config();
    let flow = &mut bundle.flows[0];
    let flow_name = flow.name.clone();
    let consult_name = flow.consultations.keys().next().unwrap().clone();
    flow.consultations
        .get_mut(&consult_name)
        .unwrap()
        .secrets
        .insert(
            "llm_api_key".to_owned(),
            "missing-consult-profile".to_owned(),
        );

    let invocation = flow
        .steps
        .iter_mut()
        .find(|s| s.kind == StepKind::Invocation)
        .unwrap();
    let inv_id = invocation.id.clone();
    invocation
        .secrets
        .insert("llm_api_key".to_owned(), "missing-step-profile".to_owned());
    let ws = invocation.workspace.as_mut().unwrap();
    ws.credential = Some("missing-workspace-profile".to_owned());

    let action = flow
        .steps
        .iter_mut()
        .find(|s| s.kind == StepKind::Action)
        .unwrap();
    let act_id = action.id.clone();
    action.connector = Some("github".to_owned());
    action.credential_by_connector =
        BTreeMap::from([("github".to_owned(), "missing-static-profile".to_owned())]);
    action.credential = Some("missing-action-profile".to_owned());

    let report = validate_bundle(&bundle, ValidationMode::Strict, Some(&cfg));
    let paths = issue_paths(&report, "unknown_credential_profile");
    for expected in [
        format!("flows.{flow_name}.consultations.{consult_name}.secrets.llm_api_key"),
        format!("flows.{flow_name}.steps.{inv_id}.secrets.llm_api_key"),
        format!("flows.{flow_name}.steps.{inv_id}.workspace.credential"),
        format!("flows.{flow_name}.steps.{act_id}.credential_by_connector.github"),
        format!("flows.{flow_name}.steps.{act_id}.credential"),
    ] {
        assert!(paths.contains(&expected), "missing {expected} in {paths:?}");
    }

    let unvalidated = validate_bundle(&bundle, ValidationMode::Strict, None);
    assert_eq!(
        issue_paths(&unvalidated, "unknown_credential_profile"),
        Vec::<String>::new()
    );
}

#[test]
fn validation_flags_secret_slots_the_agent_does_not_declare() {
    let (mut bundle, cfg) = reference_bundle_and_config();
    let flow = &mut bundle.flows[0];
    let flow_name = flow.name.clone();
    let consult_name = flow.consultations.keys().next().unwrap().clone();
    flow.consultations
        .get_mut(&consult_name)
        .unwrap()
        .secrets
        .insert("not_a_slot".to_owned(), "anthropic-prod".to_owned());
    let invocation = flow
        .steps
        .iter_mut()
        .find(|s| s.kind == StepKind::Invocation)
        .unwrap();
    let inv_id = invocation.id.clone();
    invocation
        .secrets
        .insert("typo_slot".to_owned(), "anthropic-prod".to_owned());

    let report = validate_bundle(&bundle, ValidationMode::Strict, Some(&cfg));
    let paths = issue_paths(&report, "unknown_secret_slot");
    assert!(
        paths.contains(&format!(
            "flows.{flow_name}.steps.{inv_id}.secrets.typo_slot"
        )),
        "{paths:?}"
    );
    assert!(
        paths.contains(&format!(
            "flows.{flow_name}.consultations.{consult_name}.secrets.not_a_slot"
        )),
        "{paths:?}"
    );
}

#[test]
fn vmm_jailer_config_uses_defaults_and_applies_env_overrides() {
    let default_cfg = load(MINIMAL_TOML).unwrap();
    assert_eq!(default_cfg.vmm.jailer.daemon_user, "micro-agents");
    assert_eq!(default_cfg.vmm.jailer.daemon_group, "micro-agents");
    assert_eq!(default_cfg.vmm.jailer.uid_range_start, 60_000);
    assert_eq!(default_cfg.vmm.jailer.uid_range_end, 64_999);
    assert_eq!(
        default_cfg.vmm.jailer.chroot_base_dir,
        PathBuf::from("/srv/jailer")
    );
    assert_eq!(default_cfg.vmm.jailer.parent_cgroup, None);
    assert_eq!(default_cfg.vmm.jailer.numa_node, None);

    let toml = format!(
        "{MINIMAL_TOML}[vmm]\nisolation_mode = \"jailer\"\n[vmm.jailer]\n\
         daemon_user = \"ma-svc\"\n\
         daemon_group = \"ma-grp\"\n\
         uid_range_start = 61000\n\
         uid_range_end = 61999\n\
         chroot_base_dir = \"/var/jailer\"\n\
         parent_cgroup = \"ma.slice\"\n\
         numa_node = 1\n"
    );
    let mut env = BTreeMap::new();
    env.insert(
        "MICRO_AGENTS__VMM__JAILER__UID_RANGE_END".to_owned(),
        "62500".to_owned(),
    );
    env.insert(
        "MICRO_AGENTS__VMM__JAILER__DAEMON_USER".to_owned(),
        "ma-override".to_owned(),
    );
    let cfg = load_runtime_config(Some(&toml), &env, &ConfigOverrides::default()).unwrap();
    assert_eq!(cfg.vmm.jailer.daemon_user, "ma-override");
    assert_eq!(cfg.vmm.jailer.daemon_group, "ma-grp");
    assert_eq!(cfg.vmm.jailer.uid_range_start, 61_000);
    assert_eq!(cfg.vmm.jailer.uid_range_end, 62_500);
    assert_eq!(cfg.vmm.jailer.chroot_base_dir, PathBuf::from("/var/jailer"));
    assert_eq!(cfg.vmm.jailer.parent_cgroup.as_deref(), Some("ma.slice"));
    assert_eq!(cfg.vmm.jailer.numa_node, Some(1));
}

#[test]
fn vmm_jailer_config_rejects_unknown_and_invalid_settings() {
    let unknown = format!("{MINIMAL_TOML}[vmm.jailer]\nbogus_field = 1\n");
    assert!(load(&unknown).unwrap_err().is_parse());

    for (snippet, expected_key) in [
        (
            "[vmm.jailer]\nuid_range_start = 0\n",
            "vmm.jailer.uid_range_start",
        ),
        (
            "[vmm.jailer]\nuid_range_start = 60010\nuid_range_end = 60005\n",
            "vmm.jailer.uid_range_end",
        ),
        (
            "[vmm.jailer]\ndaemon_user = \"\"\n",
            "vmm.jailer.daemon_user",
        ),
        (
            "[vmm.jailer]\ndaemon_user = \"root\"\n",
            "vmm.jailer.daemon_user",
        ),
        (
            "[vmm.jailer]\ndaemon_group = \"\"\n",
            "vmm.jailer.daemon_group",
        ),
        (
            "[vmm.jailer]\nchroot_base_dir = \"\"\n",
            "vmm.jailer.chroot_base_dir",
        ),
        (
            "[vmm]\nisolation_mode = \"jailer\"\n[vmm.jailer]\nuid_range_start = 60000\nuid_range_end = 60003\n[scheduler]\nmax_sandboxes = 8\n",
            "vmm.jailer.uid_range_end",
        ),
    ] {
        let err = load(&format!("{MINIMAL_TOML}{snippet}")).unwrap_err();
        assert!(err.is_invalid_setting(), "{expected_key}: {err}");
        assert!(
            err.to_string().contains(expected_key),
            "{expected_key}: {err}"
        );
    }
}

#[test]
fn vmm_jailer_config_rejects_daemon_uid_colliding_with_uid_range() {
    let cfg = load(&format!(
        "{MINIMAL_TOML}[vmm]\nisolation_mode = \"jailer\"\n[vmm.jailer]\nuid_range_start = 60000\nuid_range_end = 60099\n"
    ))
    .unwrap();
    ma_core::config::validate_jailer_daemon_uid(&cfg.vmm.jailer, 999).unwrap();

    let err_zero = ma_core::config::validate_jailer_daemon_uid(&cfg.vmm.jailer, 0).unwrap_err();
    assert!(err_zero.is_invalid_setting());

    let err_overlap =
        ma_core::config::validate_jailer_daemon_uid(&cfg.vmm.jailer, 60_050).unwrap_err();
    assert!(err_overlap.is_invalid_setting());
}

#[test]
fn default_runtime_dir_resolves_home_env_and_respects_overrides() {
    let mut env_with_home = BTreeMap::new();
    env_with_home.insert("HOME".to_owned(), "/home/alice".to_owned());
    assert_eq!(
        runtime_dir_from_env(&env_with_home),
        PathBuf::from("/home/alice/.micro-agents")
    );

    let mut env_empty_home = BTreeMap::new();
    env_empty_home.insert("HOME".to_owned(), String::new());
    assert_eq!(
        runtime_dir_from_env(&env_empty_home),
        PathBuf::from(".micro-agents")
    );
    assert_eq!(
        runtime_dir_from_env(&BTreeMap::new()),
        PathBuf::from(".micro-agents")
    );

    let cfg_none = load_runtime_config(None, &env_with_home, &ConfigOverrides::default()).unwrap();
    assert_eq!(
        cfg_none.runtime_dir,
        PathBuf::from("/home/alice/.micro-agents")
    );

    let cfg_toml_omitted = load_runtime_config(
        Some("schema_version = \"v1\"\n"),
        &env_with_home,
        &ConfigOverrides::default(),
    )
    .unwrap();
    assert_eq!(
        cfg_toml_omitted.runtime_dir,
        PathBuf::from("/home/alice/.micro-agents")
    );

    assert_eq!(
        resolve_runtime_dir(None, &env_with_home),
        PathBuf::from("/home/alice/.micro-agents")
    );

    let mut env_override = env_with_home.clone();
    env_override.insert(
        "MICRO_AGENTS__RUNTIME_DIR".to_owned(),
        "/srv/from-env".to_owned(),
    );
    assert_eq!(
        resolve_runtime_dir(None, &env_override),
        PathBuf::from("/srv/from-env")
    );
    assert_eq!(
        resolve_runtime_dir(Some(std::path::Path::new("/srv/from-flag")), &env_override),
        PathBuf::from("/srv/from-flag")
    );

    let meta = lookup_config_field("runtime_dir").expect("runtime_dir metadata exists");
    assert_eq!(meta.default_value, Some("$HOME/.micro-agents"));
}
