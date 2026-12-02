use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;

use ma_cli::cli::context::OutputStyle;
use ma_cli::server::auth::hash_bearer_token;
use ma_cli::server::start_daemon_with_env;
use ma_core::config::{
    ListenersConfig, OperatorListenerConfig, OperatorRole, OperatorTokenConfig, RuntimeConfig,
    SecretsConfig,
};
use ma_secrets::MasterKey;
use ma_vmm::FakeSandboxBackend;
use serde_json::Value;
use tempfile::TempDir;
use tokio::process::Command;

const MICRO_AGENTS_BIN: &str = env!("CARGO_BIN_EXE_micro-agents");

async fn run_bin(args: &[&str], envs: &[(&str, &str)]) -> (i32, String, String) {
    let mut cmd = Command::new(MICRO_AGENTS_BIN);
    cmd.args(args);
    // Clear inherited env vars that could interfere with context resolution
    cmd.env_remove("MICRO_AGENTS_CONTEXT");
    cmd.env_remove("MICRO_AGENTS_CLI_CONFIG");
    cmd.env_remove("MICRO_AGENTS_MASTER_KEY");
    cmd.env_remove("MICRO_AGENTS_MASTER_KEY_FILE");
    cmd.env_remove("CREDENTIALS_DIRECTORY");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let output = cmd
        .output()
        .await
        .expect("failed spawning micro-agents binary");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    (code, stdout, stderr)
}

#[test]
fn output_style_respects_tty_no_color_and_json() {
    assert!(OutputStyle::detect(true, None, false).use_color());
    assert!(OutputStyle::detect(true, Some(""), false).use_color());
    assert!(!OutputStyle::detect(true, Some("1"), false).use_color());
    assert!(!OutputStyle::detect(false, None, false).use_color());
    assert!(!OutputStyle::detect(true, None, true).use_color());

    let colored = OutputStyle::detect(true, None, false).ok("ok");
    assert!(colored.contains("\x1b[32m"));
    let plain = OutputStyle::detect(true, Some("1"), false).ok("ok");
    assert_eq!(plain, "ok");
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end CLI binary verification of secrets set, list, rotate-key, delete, and live daemon reload"
)]
async fn secrets_cli_set_list_delete_rotate_key_and_live_reload_into_daemon() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let enc_path = runtime_dir.join("secrets.enc");
    let key_path = tmp.path().join("master.key");
    let cfg_path = tmp.path().join("runtime.toml");

    let initial_key = MasterKey::generate();
    fs::write(&key_path, initial_key.to_hex().as_str()).unwrap();

    let cfg = RuntimeConfig {
        runtime_dir: runtime_dir.clone(),
        secrets: SecretsConfig {
            provider: "encrypted_file".to_owned(),
            file: Some(enc_path.clone()),
            master_key_file: Some(key_path.clone()),
        },
        listeners: ListenersConfig {
            operator: OperatorListenerConfig {
                http_bind: Some("127.0.0.1:0".to_owned()),
                tokens: vec![OperatorTokenConfig {
                    name: "admin".to_owned(),
                    role: OperatorRole::Admin,
                    token_sha256: Some(hash_bearer_token("admin-cli-secret")),
                    secret: None,
                }],
                ..OperatorListenerConfig::default()
            },
            ..ListenersConfig::default()
        },
        ..RuntimeConfig::default()
    };

    // Write matching runtime.toml for the CLI binary
    fs::write(
        &cfg_path,
        format!(
            "schema_version = \"v1\"\nruntime_dir = {:?}\n\n[secrets]\nprovider = \"encrypted_file\"\nfile = {:?}\nmaster_key_file = {:?}\n",
            runtime_dir.display().to_string(),
            enc_path.display().to_string(),
            key_path.display().to_string(),
        ),
    )
    .unwrap();

    let daemon = start_daemon_with_env(
        cfg,
        Arc::new(FakeSandboxBackend::echo_default()),
        false,
        &BTreeMap::new(),
    )
    .await
    .unwrap();
    let op_addr = daemon.operator_http_addr().unwrap();
    let http = reqwest::Client::new();

    // 1. `micro-agents secrets set` encrypts secrets.enc and live-reloads running daemon over UDS
    let (code, stdout, stderr) = run_bin(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
            "secrets",
            "set",
            "anthropic_api_key",
            "--value",
            "sk-ant-cli-live-secret",
        ],
        &[],
    )
    .await;
    assert_eq!(code, 0, "stderr: {stderr}");
    let set_json: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(set_json["name"], "anthropic_api_key");
    assert_eq!(set_json["daemon_reloaded"], true);

    // Ciphertext on disk must not expose plaintext
    let raw_enc = fs::read_to_string(&enc_path).unwrap();
    assert!(!raw_enc.contains("sk-ant-cli-live-secret"));

    // Running daemon immediately sees the secret metadata via HTTP (zero raw secret value)
    let api_sec: Value = http
        .get(format!("http://{op_addr}/api/v1/secrets"))
        .bearer_auth("admin-cli-secret")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(api_sec["items"].as_array().unwrap().len(), 1);
    assert_eq!(api_sec["items"][0]["name"], "anthropic_api_key");

    // 2. `micro-agents secrets list --json` returns metadata only
    let (code, stdout, stderr) = run_bin(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
            "secrets",
            "list",
        ],
        &[],
    )
    .await;
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(!stdout.contains("sk-ant-cli-live-secret"));
    let list_json: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(list_json["items"][0]["name"], "anthropic_api_key");

    // 3. `micro-agents secrets rotate-key` re-encrypts secrets.enc, updates master.key, and live-reloads daemon
    let old_key_hex = fs::read_to_string(&key_path).unwrap();
    let (code, stdout, stderr) = run_bin(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
            "secrets",
            "rotate-key",
        ],
        &[],
    )
    .await;
    assert_eq!(code, 0, "stderr: {stderr}");
    let rot_json: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rot_json["status"], "rotated");
    assert_eq!(rot_json["daemon_reloaded"], true);
    let new_key_hex = fs::read_to_string(&key_path).unwrap();
    assert_ne!(old_key_hex, new_key_hex);

    // Daemon still serves secret metadata after key rotation reload
    let api_after_rot: Value = http
        .get(format!("http://{op_addr}/api/v1/secrets"))
        .bearer_auth("admin-cli-secret")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(api_after_rot["items"][0]["name"], "anthropic_api_key");

    // 4. `micro-agents secrets delete` removes secret and live-reloads daemon
    let (code, stdout, stderr) = run_bin(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
            "secrets",
            "delete",
            "anthropic_api_key",
        ],
        &[],
    )
    .await;
    assert_eq!(code, 0, "stderr: {stderr}");
    let del_json: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(del_json["status"], "deleted");
    assert_eq!(del_json["daemon_reloaded"], true);

    let api_after_del: Value = http
        .get(format!("http://{op_addr}/api/v1/secrets"))
        .bearer_auth("admin-cli-secret")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(api_after_del["items"].as_array().unwrap().len(), 0);

    daemon.shutdown().await.unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end CLI binary verification of --context, --json, NO_COLOR, and exit codes 0-4"
)]
async fn cli_context_json_no_color_and_semantic_exit_codes_over_uds_and_authenticated_http() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");

    let cfg = RuntimeConfig {
        runtime_dir: runtime_dir.clone(),
        listeners: ListenersConfig {
            operator: OperatorListenerConfig {
                http_bind: Some("127.0.0.1:0".to_owned()),
                tokens: vec![
                    OperatorTokenConfig {
                        name: "admin-cli".to_owned(),
                        role: OperatorRole::Admin,
                        token_sha256: Some(hash_bearer_token("valid-admin-token")),
                        secret: None,
                    },
                    OperatorTokenConfig {
                        name: "ro-cli".to_owned(),
                        role: OperatorRole::ReadOnly,
                        token_sha256: Some(hash_bearer_token("valid-ro-token")),
                        secret: None,
                    },
                ],
                ..OperatorListenerConfig::default()
            },
            ..ListenersConfig::default()
        },
        ..RuntimeConfig::default()
    };

    let daemon = start_daemon_with_env(
        cfg,
        Arc::new(FakeSandboxBackend::echo_default()),
        false,
        &BTreeMap::new(),
    )
    .await
    .unwrap();
    let op_addr = daemon.operator_http_addr().unwrap();
    let sock_path = daemon.sock_path().to_path_buf();

    let cli_toml_path = tmp.path().join("cli.toml");
    fs::write(
        &cli_toml_path,
        format!(
            r#"
current_context = "local-uds"

[contexts.local-uds]
socket = {:?}

[contexts.remote-ok]
url = "http://{op_addr}"
token_env = "MA_TEST_BEARER_TOKEN"

[contexts.remote-bad-tok]
url = "http://{op_addr}"
token = "wrong-token"

[contexts.remote-readonly]
url = "http://{op_addr}"
token = "valid-ro-token"

[contexts.remote-dead]
url = "http://127.0.0.1:1"
"#,
            sock_path.display().to_string(),
        ),
    )
    .unwrap();
    let cli_cfg_str = cli_toml_path.to_str().unwrap();

    // Exit 0: default current_context (local UDS) with --json
    let (code, stdout, stderr) =
        run_bin(&["--cli-config", cli_cfg_str, "--json", "status"], &[]).await;
    assert_eq!(code, 0, "stderr: {stderr}");
    let uds_status: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(uds_status["status"], "ok");

    // Exit 0: named remote HTTP --context with token_env and --json
    let (code, stdout, stderr) = run_bin(
        &[
            "--cli-config",
            cli_cfg_str,
            "--context",
            "remote-ok",
            "--json",
            "status",
        ],
        &[("MA_TEST_BEARER_TOKEN", "valid-admin-token")],
    )
    .await;
    assert_eq!(code, 0, "stderr: {stderr}");
    let http_status: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(http_status["status"], "ok");

    // Exit 0: NO_COLOR disables ANSI escape codes in human output
    let (code, stdout, stderr) = run_bin(
        &[
            "--cli-config",
            cli_cfg_str,
            "--context",
            "remote-ok",
            "status",
        ],
        &[
            ("MA_TEST_BEARER_TOKEN", "valid-admin-token"),
            ("NO_COLOR", "1"),
        ],
    )
    .await;
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(!stdout.contains('\x1b'));
    assert!(stdout.contains("ok"));

    // Exit 2: validation / usage error (unrecognized ID prefix)
    let (code, _stdout, stderr) = run_bin(
        &[
            "--cli-config",
            cli_cfg_str,
            "--context",
            "local-uds",
            "inspect",
            "bad_prefix_999",
        ],
        &[],
    )
    .await;
    assert_eq!(
        code, 2,
        "expected exit 2 validation error, stderr: {stderr}"
    );

    // Exit 2: invalid CLI subcommand/arguments
    let (code, _stdout, _stderr) = run_bin(&["--definitely-unknown-flag"], &[]).await;
    assert_eq!(code, 2);

    // Exit 3: unreachable daemon (missing UDS socket & dead remote HTTP endpoint)
    let missing_sock = tmp.path().join("does-not-exist.sock");
    let (code, _stdout, stderr) =
        run_bin(&["--socket", missing_sock.to_str().unwrap(), "status"], &[]).await;
    assert_eq!(code, 3, "expected exit 3 unreachable UDS, stderr: {stderr}");

    let (code, _stdout, stderr) = run_bin(
        &[
            "--cli-config",
            cli_cfg_str,
            "--context",
            "remote-dead",
            "status",
        ],
        &[],
    )
    .await;
    assert_eq!(
        code, 3,
        "expected exit 3 unreachable HTTP, stderr: {stderr}"
    );

    // Exit 4: HTTP 401 Unauthorized (bad bearer token)
    let (code, _stdout, stderr) = run_bin(
        &[
            "--cli-config",
            cli_cfg_str,
            "--context",
            "remote-bad-tok",
            "status",
        ],
        &[],
    )
    .await;
    assert_eq!(code, 4, "expected exit 4 unauthorized, stderr: {stderr}");

    // Exit 4: HTTP 403 Forbidden (read_only token attempting mutating POST)
    let (code, _stdout, stderr) = run_bin(
        &[
            "--cli-config",
            cli_cfg_str,
            "--context",
            "remote-readonly",
            "run",
            "pr-review",
        ],
        &[],
    )
    .await;
    assert_eq!(code, 4, "expected exit 4 forbidden, stderr: {stderr}");

    // Exit 4: policy refusal when attempting `secrets set` against a remote HTTP context
    let (code, _stdout, stderr) = run_bin(
        &[
            "--cli-config",
            cli_cfg_str,
            "--context",
            "remote-ok",
            "secrets",
            "set",
            "api_key",
            "--value",
            "nope",
        ],
        &[("MA_TEST_BEARER_TOKEN", "valid-admin-token")],
    )
    .await;
    assert_eq!(
        code, 4,
        "expected exit 4 remote secrets refusal, stderr: {stderr}"
    );
    assert!(stderr.contains("strictly local"));

    daemon.shutdown().await.unwrap();
}
