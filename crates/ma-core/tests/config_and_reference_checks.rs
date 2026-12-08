use std::collections::BTreeMap;
use std::path::PathBuf;

use ma_core::config::{ConfigOverrides, RuntimeConfig, load_runtime_config};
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
