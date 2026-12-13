use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use ma_cli::cli::config::{
    ConfigAction, ConfigArgs, ConfigEnvironment, ConfigRunOptions, execute_with_env,
};
use ma_cli::cli::context::{CliError, CliExitCode, OutputStyle};
use ma_cli::cli::init::TargetPlatform;
use ma_cli::cli::run_cli_with_exit;
use ma_core::config::runtime_config_metadata;
use serde_json::Value;
use tempfile::TempDir;

#[derive(Debug, Clone)]
struct FakeConfigEnv {
    platform: TargetPlatform,
    is_wsl: bool,
    is_tty: bool,
    env_vars: BTreeMap<String, String>,
    users: BTreeMap<String, u32>,
}

impl Default for FakeConfigEnv {
    fn default() -> Self {
        Self {
            platform: TargetPlatform::Linux,
            is_wsl: false,
            is_tty: false,
            env_vars: BTreeMap::new(),
            users: BTreeMap::new(),
        }
    }
}

impl ConfigEnvironment for FakeConfigEnv {
    fn platform(&self) -> TargetPlatform {
        self.platform
    }

    fn is_wsl(&self) -> bool {
        self.is_wsl
    }

    fn is_tty(&self) -> bool {
        self.is_tty
    }

    fn env_vars(&self) -> BTreeMap<String, String> {
        self.env_vars.clone()
    }

    fn lookup_user_uid(&self, username: &str) -> Option<u32> {
        self.users.get(username).copied()
    }
}

const SAMPLE_TOML: &str = r#"# Top-level comment preserved
schema_version = "v1"
runtime_dir = "/tmp/ma-runtime"

[vmm]
# Backend comment preserved
backend = "firecracker"
isolation_mode = "direct"

[scheduler]
max_sandboxes = 16

[credentials.anthropic]
type = "static_header"
secret = "anthropic_api_key"
hosts = ["api.anthropic.com"]
header = "x-api-key"
"#;

fn run_cfg(
    action: Option<ConfigAction>,
    config_path: Option<&Path>,
    runtime_dir_override: Option<&Path>,
    socket_override: Option<&Path>,
    json_output: bool,
    env: &FakeConfigEnv,
) -> (Result<String, CliError>, String) {
    let args = ConfigArgs { action };
    let opts = ConfigRunOptions {
        config_path,
        runtime_dir_override,
        socket_override,
        json_output,
        style: OutputStyle::detect(false, None, json_output),
    };
    let mut stderr = Vec::new();
    let res = execute_with_env(&args, &opts, env, &mut stderr);
    (res, String::from_utf8_lossy(&stderr).into_owned())
}

#[test]
fn missing_runtime_toml_fails_with_exit_2_and_init_guidance() {
    let tmp = TempDir::new().unwrap();
    let missing_explicit = tmp.path().join("nope.toml");
    let env = FakeConfigEnv::default();

    let (res, _) = run_cfg(
        Some(ConfigAction::List),
        Some(&missing_explicit),
        None,
        None,
        false,
        &env,
    );
    let err = res.unwrap_err();
    assert_eq!(err.exit_code(), CliExitCode::Validation);
    assert!(err.to_string().contains("micro-agents init"), "{err}");

    let missing_rt = tmp.path().join("rt");
    let (res, _) = run_cfg(
        Some(ConfigAction::List),
        None,
        Some(&missing_rt),
        None,
        false,
        &env,
    );
    let err = res.unwrap_err();
    assert_eq!(err.exit_code(), CliExitCode::Validation);
    assert!(err.to_string().contains("micro-agents init"), "{err}");
}

#[test]
fn config_edit_without_tty_exits_2() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("runtime.toml");
    fs::write(&cfg_path, SAMPLE_TOML).unwrap();
    let env = FakeConfigEnv {
        is_tty: false,
        ..FakeConfigEnv::default()
    };

    for action in [None, Some(ConfigAction::Edit)] {
        let (res, _) = run_cfg(action, Some(&cfg_path), None, None, false, &env);
        let err = res.unwrap_err();
        assert_eq!(err.exit_code(), CliExitCode::Validation);
    }
}

#[test]
fn config_list_and_get_report_configured_effective_source_and_metadata() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("runtime.toml");
    fs::write(&cfg_path, SAMPLE_TOML).unwrap();

    let mut env = FakeConfigEnv::default();
    env.env_vars
        .insert("MICRO_AGENTS__VMM__BACKEND".to_owned(), "fake".to_owned());
    let cli_rt = tmp.path().join("cli-rt");

    let (res, _) = run_cfg(
        Some(ConfigAction::List),
        Some(&cfg_path),
        Some(&cli_rt),
        None,
        true,
        &env,
    );
    let json: Value = serde_json::from_str(&res.unwrap()).unwrap();
    let items = json["items"].as_array().unwrap();
    let keys: BTreeSet<&str> = items
        .iter()
        .map(|item| item["key"].as_str().unwrap())
        .collect();
    for meta in runtime_config_metadata() {
        assert!(keys.contains(meta.key), "missing key {} in list", meta.key);
    }

    let find = |k: &str| items.iter().find(|i| i["key"] == k).unwrap();
    assert_eq!(find("vmm.backend")["configured"], "firecracker");
    assert_eq!(find("vmm.backend")["effective"], "fake");
    assert_eq!(find("vmm.backend")["source"], "env");

    assert_eq!(find("runtime_dir")["configured"], "/tmp/ma-runtime");
    assert_eq!(
        find("runtime_dir")["effective"],
        cli_rt.to_string_lossy().as_ref()
    );
    assert_eq!(find("runtime_dir")["source"], "cli");

    assert_eq!(find("scheduler.max_sandboxes")["configured"], 16);
    assert_eq!(find("scheduler.max_sandboxes")["effective"], 16);
    assert_eq!(find("scheduler.max_sandboxes")["source"], "file");

    assert!(find("scheduler.max_queue_depth")["configured"].is_null());
    assert_eq!(find("scheduler.max_queue_depth")["effective"], 200);
    assert_eq!(find("scheduler.max_queue_depth")["source"], "default");

    // `get` on canonical key, credential entry, and credential subfield
    let (res, _) = run_cfg(
        Some(ConfigAction::Get {
            key: "vmm.backend".to_owned(),
        }),
        Some(&cfg_path),
        None,
        None,
        true,
        &env,
    );
    let backend: Value = serde_json::from_str(&res.unwrap()).unwrap();
    assert_eq!(backend["restart_required"], true);
    assert_eq!(
        backend["allowed_values"],
        serde_json::json!(["firecracker", "vz", "fake"])
    );
    assert_eq!(backend["env_var"], "MICRO_AGENTS__VMM__BACKEND");

    let (res, _) = run_cfg(
        Some(ConfigAction::Get {
            key: "credentials.anthropic.header".to_owned(),
        }),
        Some(&cfg_path),
        None,
        None,
        true,
        &env,
    );
    let cred_field: Value = serde_json::from_str(&res.unwrap()).unwrap();
    assert_eq!(cred_field["effective"], "x-api-key");

    // Unknown keys exit 2
    for bad in [
        "does.not.exist",
        "credentials.missing",
        "credentials.anthropic.nope",
    ] {
        let (res, _) = run_cfg(
            Some(ConfigAction::Get {
                key: bad.to_owned(),
            }),
            Some(&cfg_path),
            None,
            None,
            false,
            &env,
        );
        assert_eq!(
            res.unwrap_err().exit_code(),
            CliExitCode::Validation,
            "{bad}"
        );
    }
}

#[test]
fn config_set_and_unset_preserve_comments_and_support_all_types() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("runtime.toml");
    fs::write(&cfg_path, SAMPLE_TOML).unwrap();
    let env = FakeConfigEnv::default();

    // Scalar integer, duration, bool, float
    for (k, v) in [
        ("scheduler.max_sandboxes", "32"),
        ("vmm.boot_timeout", "20s"),
        ("listeners.operator.trust_proxy_tls", "true"),
        ("scheduler.vcpu_oversubscription", "2.5"),
        (
            "egress.ceiling.deny_domains",
            r#"["*.internal", "bad.example"]"#,
        ),
        ("listeners.operator.allowed_hosts", "a.example, b.example"),
        (
            "credentials.openai",
            r#"{"type":"static_header","secret":"openai_key","hosts":["api.openai.com"],"header":"authorization","prefix":"Bearer "}"#,
        ),
        ("credentials.openai.header", "x-openai-key"),
        (
            "listeners.operator.tokens",
            r#"[{"name":"ops","role":"admin","secret":"ops_tok"}]"#,
        ),
    ] {
        let (res, _) = run_cfg(
            Some(ConfigAction::Set {
                key: k.to_owned(),
                value: v.to_owned(),
                dry_run: false,
            }),
            Some(&cfg_path),
            None,
            None,
            true,
            &env,
        );
        let out: Value = serde_json::from_str(&res.unwrap()).unwrap();
        assert_eq!(out["written"], true, "{k}");
    }

    let updated = fs::read_to_string(&cfg_path).unwrap();
    assert!(
        updated.contains("# Top-level comment preserved"),
        "{updated}"
    );
    assert!(updated.contains("# Backend comment preserved"), "{updated}");

    // Verify updated effective values via `get`
    let (res, _) = run_cfg(
        Some(ConfigAction::Get {
            key: "credentials.openai.header".to_owned(),
        }),
        Some(&cfg_path),
        None,
        None,
        true,
        &env,
    );
    let header_json: Value = serde_json::from_str(&res.unwrap()).unwrap();
    assert_eq!(header_json["effective"], "x-openai-key");

    // Unset scalar and named credential profile
    let (res, _) = run_cfg(
        Some(ConfigAction::Unset {
            key: "scheduler.max_sandboxes".to_owned(),
            dry_run: false,
        }),
        Some(&cfg_path),
        None,
        None,
        true,
        &env,
    );
    let _ = res.unwrap();

    let (res, _) = run_cfg(
        Some(ConfigAction::Unset {
            key: "credentials.openai".to_owned(),
            dry_run: false,
        }),
        Some(&cfg_path),
        None,
        None,
        true,
        &env,
    );
    let _ = res.unwrap();

    let (res, _) = run_cfg(
        Some(ConfigAction::Get {
            key: "scheduler.max_sandboxes".to_owned(),
        }),
        Some(&cfg_path),
        None,
        None,
        true,
        &env,
    );
    let max_sb: Value = serde_json::from_str(&res.unwrap()).unwrap();
    assert!(max_sb["configured"].is_null());
    assert_eq!(max_sb["effective"], 16);
    assert_eq!(max_sb["source"], "default");
}

#[test]
fn config_set_dry_run_does_not_write_file() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("runtime.toml");
    fs::write(&cfg_path, SAMPLE_TOML).unwrap();
    let env = FakeConfigEnv::default();

    let (res, _) = run_cfg(
        Some(ConfigAction::Set {
            key: "scheduler.max_sandboxes".to_owned(),
            value: "64".to_owned(),
            dry_run: true,
        }),
        Some(&cfg_path),
        None,
        None,
        true,
        &env,
    );
    let out: Value = serde_json::from_str(&res.unwrap()).unwrap();
    assert_eq!(out["dry_run"], true);
    assert_eq!(out["written"], false);
    assert_eq!(out["effective"], 64);
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), SAMPLE_TOML);
}

#[test]
fn config_set_blocks_invalid_values_and_cross_field_violations_with_exit_2() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("runtime.toml");
    fs::write(&cfg_path, SAMPLE_TOML).unwrap();
    let mut env = FakeConfigEnv::default();
    env.users.insert("micro-agents".to_owned(), 60_010);

    for (k, v) in [
        ("unknown.key", "x"),
        ("vmm.backend", "qemu"),
        ("schema_version", "v2"),
        ("object_store.url", "s3://bucket/prefix"),
        ("vmm.jailer.uid_range_end", "59999"),
        ("listeners.operator.tls_cert_file", "/tmp/cert.pem"),
        ("listeners.operator.http_bind", "0.0.0.0:8080"),
        ("vmm.isolation_mode", "jailer"), // collides with users["micro-agents"] == 60_010
    ] {
        let (res, _) = run_cfg(
            Some(ConfigAction::Set {
                key: k.to_owned(),
                value: v.to_owned(),
                dry_run: false,
            }),
            Some(&cfg_path),
            None,
            None,
            false,
            &env,
        );
        let err = res.unwrap_err();
        assert_eq!(err.exit_code(), CliExitCode::Validation, "{k}={v}: {err}");
        assert_eq!(
            fs::read_to_string(&cfg_path).unwrap(),
            SAMPLE_TOML,
            "file modified on invalid {k}={v}"
        );
    }
}

#[test]
fn config_set_emits_destructive_and_host_warnings_without_blocking() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("runtime.toml");
    fs::write(&cfg_path, SAMPLE_TOML).unwrap();

    let mut env = FakeConfigEnv {
        platform: TargetPlatform::Linux,
        is_wsl: true,
        is_tty: false,
        env_vars: BTreeMap::new(),
        users: BTreeMap::new(),
    };
    env.env_vars
        .insert("MICRO_AGENTS__VMM__BACKEND".to_owned(), "fake".to_owned());

    // Destructive + DrvFs + env-shadow warnings
    let (res, stderr) = run_cfg(
        Some(ConfigAction::Set {
            key: "runtime_dir".to_owned(),
            value: "/mnt/c/micro-agents".to_owned(),
            dry_run: false,
        }),
        Some(&cfg_path),
        None,
        None,
        false,
        &env,
    );
    assert!(res.is_ok(), "{res:?}");
    assert!(
        stderr.contains("destructive") || stderr.contains("runtime_dir"),
        "{stderr}"
    );
    assert!(stderr.contains("DrvFs"), "{stderr}");

    // Env shadow warning when MICRO_AGENTS__VMM__BACKEND is set
    let (res, stderr_json) = run_cfg(
        Some(ConfigAction::Set {
            key: "vmm.backend".to_owned(),
            value: "vz".to_owned(),
            dry_run: false,
        }),
        Some(&cfg_path),
        None,
        None,
        true,
        &env,
    );
    assert_eq!(stderr_json, "");
    let json: Value = serde_json::from_str(&res.unwrap()).unwrap();
    let warnings = json["warnings"].as_array().unwrap();
    assert!(
        warnings.iter().any(|w| w["code"] == "env_override_shadow"
            && w["message"]
                .as_str()
                .unwrap()
                .contains("MICRO_AGENTS__VMM__BACKEND")),
        "{warnings:?}"
    );

    // OS mismatch warning when env override is cleared and effective backend is `vz` on Linux
    env.env_vars.clear();
    let (res, _) = run_cfg(
        Some(ConfigAction::Set {
            key: "vmm.backend".to_owned(),
            value: "vz".to_owned(),
            dry_run: false,
        }),
        Some(&cfg_path),
        None,
        None,
        true,
        &env,
    );
    let json: Value = serde_json::from_str(&res.unwrap()).unwrap();
    let warnings = json["warnings"].as_array().unwrap();
    assert!(
        warnings.iter().any(|w| w["code"] == "backend_os_mismatch"),
        "{warnings:?}"
    );

    // Jailer privilege/Jail Broker reminder warning
    let (res, _) = run_cfg(
        Some(ConfigAction::Set {
            key: "vmm.isolation_mode".to_owned(),
            value: "jailer".to_owned(),
            dry_run: false,
        }),
        Some(&cfg_path),
        None,
        None,
        true,
        &env,
    );
    let json: Value = serde_json::from_str(&res.unwrap()).unwrap();
    let warnings = json["warnings"].as_array().unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w["code"] == "jailer_privilege_reminder"),
        "{warnings:?}"
    );
}

#[test]
fn config_unset_destructive_key_and_env_runtime_dir_resolution_work() {
    let tmp = TempDir::new().unwrap();
    let rt_dir = tmp.path().join("env-rt");
    fs::create_dir_all(&rt_dir).unwrap();
    let cfg_path = rt_dir.join("runtime.toml");
    fs::write(
        &cfg_path,
        format!(
            "schema_version = \"v1\"\nruntime_dir = {:?}\n\n[secrets]\nprovider = \"encrypted_file\"\nfile = {:?}\n",
            rt_dir.display().to_string(),
            rt_dir.join("custom.enc").display().to_string(),
        ),
    )
    .unwrap();

    let mut env = FakeConfigEnv::default();
    env.env_vars.insert(
        "MICRO_AGENTS__RUNTIME_DIR".to_owned(),
        rt_dir.display().to_string(),
    );

    // Human `list` and `get` without `--config` resolves via MICRO_AGENTS__RUNTIME_DIR
    let (res, _) = run_cfg(Some(ConfigAction::List), None, None, None, false, &env);
    let list_text = res.unwrap();
    assert!(list_text.contains("vmm.backend"), "{list_text}");
    assert!(list_text.contains("default="), "{list_text}");
    assert!(list_text.contains("Virtual machine backend"), "{list_text}");

    let (res, _) = run_cfg(
        Some(ConfigAction::Get {
            key: "secrets.file".to_owned(),
        }),
        None,
        None,
        None,
        false,
        &env,
    );
    let get_text = res.unwrap();
    assert!(get_text.contains("custom.enc"), "{get_text}");

    // `unset` destructive key emits destructive warning
    let (res, stderr) = run_cfg(
        Some(ConfigAction::Unset {
            key: "secrets.file".to_owned(),
            dry_run: false,
        }),
        None,
        None,
        None,
        false,
        &env,
    );
    let _ = res.unwrap();
    assert!(stderr.contains("secrets.file"), "{stderr}");

    // Quoted string literal unquoting + env override cannot mask invalid file edits
    let (res, _) = run_cfg(
        Some(ConfigAction::Set {
            key: "vmm.backend".to_owned(),
            value: "\"vz\"".to_owned(),
            dry_run: true,
        }),
        Some(&cfg_path),
        None,
        None,
        true,
        &env,
    );
    let quoted_out: Value = serde_json::from_str(&res.unwrap()).unwrap();
    assert_eq!(quoted_out["configured"], "vz");

    let mut env_masking = FakeConfigEnv::default();
    env_masking
        .env_vars
        .insert("MICRO_AGENTS__VMM__BACKEND".to_owned(), "fake".to_owned());
    let (res, _) = run_cfg(
        Some(ConfigAction::Set {
            key: "vmm.backend".to_owned(),
            value: "bogus".to_owned(),
            dry_run: false,
        }),
        Some(&cfg_path),
        None,
        None,
        false,
        &env_masking,
    );
    assert_eq!(res.unwrap_err().exit_code(), CliExitCode::Validation);
}

#[tokio::test]
async fn config_rejects_remote_context_flag_with_exit_2() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("runtime.toml");
    fs::write(&cfg_path, SAMPLE_TOML).unwrap();

    let err = run_cli_with_exit([
        "micro-agents",
        "--config",
        cfg_path.to_str().unwrap(),
        "--context",
        "prod",
        "config",
        "list",
    ])
    .await
    .unwrap_err();
    assert_eq!(err.exit_code(), CliExitCode::Validation);
    assert!(err.to_string().contains("--context"), "{err}");
}

#[test]
fn config_set_io_failure_returns_exit_1_without_corrupting_file() {
    let tmp = TempDir::new().unwrap();
    let ro_dir = tmp.path().join("ro");
    fs::create_dir_all(&ro_dir).unwrap();
    let cfg_path = ro_dir.join("runtime.toml");
    fs::write(&cfg_path, SAMPLE_TOML).unwrap();

    // Make parent directory read-only so staging temp file fails atomically.
    fs::set_permissions(&ro_dir, PermissionsExt::from_mode(0o555)).unwrap();
    let probe_blocked = fs::write(ro_dir.join(".probe"), b"").is_err();
    let env = FakeConfigEnv::default();
    let (res, _) = run_cfg(
        Some(ConfigAction::Set {
            key: "scheduler.max_sandboxes".to_owned(),
            value: "32".to_owned(),
            dry_run: false,
        }),
        Some(&cfg_path),
        None,
        None,
        false,
        &env,
    );
    // Restore permissions so TempDir cleanup succeeds.
    fs::set_permissions(&ro_dir, PermissionsExt::from_mode(0o755)).unwrap();

    if probe_blocked {
        let err = res.unwrap_err();
        assert_eq!(err.exit_code(), CliExitCode::Operational);
        assert_eq!(fs::read_to_string(&cfg_path).unwrap(), SAMPLE_TOML);
    }
}
