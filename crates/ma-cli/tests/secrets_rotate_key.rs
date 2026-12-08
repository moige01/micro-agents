mod common;

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use ma_secrets::MasterKey;
use serde_json::Value;
use tempfile::TempDir;

struct Fixture {
    _tmp: TempDir,
    cfg_path: PathBuf,
    key_path: PathBuf,
}

/// Writes a `runtime.toml` using `encrypted_file` secrets, optionally pinned to a key file.
fn fixture(with_key_file: bool) -> Fixture {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let enc_path = runtime_dir.join("secrets.enc");
    let key_path = tmp.path().join("master.key");
    let cfg_path = tmp.path().join("runtime.toml");
    fs::create_dir_all(&runtime_dir).unwrap();

    let mut toml = format!(
        "schema_version = \"v1\"\nruntime_dir = {:?}\n\n[secrets]\nprovider = \"encrypted_file\"\nfile = {:?}\n",
        runtime_dir.display().to_string(),
        enc_path.display().to_string(),
    );
    if with_key_file {
        fs::write(&key_path, MasterKey::generate().to_hex().as_str()).unwrap();
        writeln!(
            toml,
            "master_key_file = {:?}",
            key_path.display().to_string()
        )
        .unwrap();
    }
    fs::write(&cfg_path, toml).unwrap();
    Fixture {
        _tmp: tmp,
        cfg_path,
        key_path,
    }
}

async fn run_bin(cfg: &Path, args: &[&str], envs: &[(&str, &str)]) -> (i32, String, String) {
    let mut cmd = common::micro_agents_command();
    cmd.arg("--config").arg(cfg).args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let output = cmd
        .output()
        .await
        .expect("failed spawning micro-agents binary");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn staged_key_path(key_path: &Path) -> PathBuf {
    let mut name = key_path.as_os_str().to_owned();
    name.push(".new");
    PathBuf::from(name)
}

#[tokio::test]
async fn rotate_key_refuses_to_generate_a_key_it_could_not_persist() {
    let fx = fixture(false);
    let old_key = MasterKey::generate().to_hex();
    let env = [("MICRO_AGENTS_MASTER_KEY", old_key.as_str())];

    let (code, _, stderr) = run_bin(
        &fx.cfg_path,
        &["secrets", "set", "api_key", "--value", "v1"],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {stderr}");

    let (code, _, stderr) = run_bin(&fx.cfg_path, &["secrets", "rotate-key"], &env).await;
    assert_eq!(code, 2, "stderr: {stderr}");
    assert!(stderr.contains("--new-key-file"), "stderr: {stderr}");

    let (code, stdout, stderr) = run_bin(&fx.cfg_path, &["--json", "secrets", "list"], &env).await;
    assert_eq!(
        code, 0,
        "old key must still decrypt secrets.enc; stderr: {stderr}"
    );
    let listed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(listed["items"][0]["name"], "api_key");
}

#[tokio::test]
async fn rotate_key_replaces_the_key_file_with_one_that_decrypts_secrets() {
    let fx = fixture(true);
    let (code, _, stderr) = run_bin(
        &fx.cfg_path,
        &["secrets", "set", "api_key", "--value", "v1"],
        &[],
    )
    .await;
    assert_eq!(code, 0, "stderr: {stderr}");
    let old_key = fs::read_to_string(&fx.key_path).unwrap();

    let (code, stdout, stderr) =
        run_bin(&fx.cfg_path, &["--json", "secrets", "rotate-key"], &[]).await;
    assert_eq!(code, 0, "stderr: {stderr}");
    let rotated: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rotated["status"], "rotated");

    assert_ne!(fs::read_to_string(&fx.key_path).unwrap(), old_key);
    assert!(
        !staged_key_path(&fx.key_path).exists(),
        "staged key file is renamed into place"
    );
    let (code, stdout, stderr) = run_bin(&fx.cfg_path, &["--json", "secrets", "list"], &[]).await;
    assert_eq!(code, 0, "stderr: {stderr}");
    let listed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(listed["items"][0]["name"], "api_key");
}

#[tokio::test]
async fn rotate_key_reads_an_explicit_key_from_the_named_environment_variable() {
    let fx = fixture(false);
    let old_key = MasterKey::generate().to_hex();
    let new_key = MasterKey::generate().to_hex();
    let (code, _, stderr) = run_bin(
        &fx.cfg_path,
        &["secrets", "set", "api_key", "--value", "v1"],
        &[("MICRO_AGENTS_MASTER_KEY", old_key.as_str())],
    )
    .await;
    assert_eq!(code, 0, "stderr: {stderr}");

    let (code, stdout, stderr) = run_bin(
        &fx.cfg_path,
        &[
            "secrets",
            "rotate-key",
            "--new-key-from-env",
            "NEXT_MASTER_KEY",
        ],
        &[
            ("MICRO_AGENTS_MASTER_KEY", old_key.as_str()),
            ("NEXT_MASTER_KEY", new_key.as_str()),
        ],
    )
    .await;
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(!stdout.contains(new_key.as_str()), "key must not be echoed");

    let (code, _, stderr) = run_bin(
        &fx.cfg_path,
        &["secrets", "list"],
        &[("MICRO_AGENTS_MASTER_KEY", new_key.as_str())],
    )
    .await;
    assert_eq!(code, 0, "new key decrypts secrets.enc; stderr: {stderr}");
}

#[tokio::test]
async fn rotate_key_no_longer_accepts_a_key_on_the_command_line() {
    let fx = fixture(true);
    let key = MasterKey::generate().to_hex();
    let (code, _, stderr) = run_bin(
        &fx.cfg_path,
        &["secrets", "rotate-key", "--new-key-hex", key.as_str()],
        &[],
    )
    .await;
    assert_eq!(code, 2, "stderr: {stderr}");
}
