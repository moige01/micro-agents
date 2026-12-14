mod common;

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

async fn run_bin_in(cwd: &Path, args: &[&str]) -> (i32, String, String) {
    let output = common::micro_agents_command()
        .current_dir(cwd)
        .env_remove("MICRO_AGENTS__RUNTIME_DIR")
        .args(args)
        .output()
        .await
        .expect("failed spawning micro-agents binary");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[tokio::test]
async fn init_against_an_existing_config_provisions_that_configs_runtime_dir() {
    let tmp = TempDir::new().unwrap();
    let configured = tmp.path().join("configured-runtime");
    let cfg_path = tmp.path().join("runtime.toml");
    fs::write(
        &cfg_path,
        format!(
            "schema_version = \"v1\"\nruntime_dir = {:?}\n",
            configured.display().to_string()
        ),
    )
    .unwrap();
    let before = fs::read_to_string(&cfg_path).unwrap();

    let (code, stdout, stderr) = run_bin_in(
        tmp.path(),
        &["--config", cfg_path.to_str().unwrap(), "--json", "init"],
    )
    .await;
    assert_eq!(code, 0, "stderr: {stderr}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["runtime_toml_written"], false);
    assert_eq!(
        PathBuf::from(report["runtime_dir"].as_str().unwrap()),
        configured
    );
    assert!(configured.join("state").is_dir());
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), before);
}

#[tokio::test]
async fn init_with_a_relative_runtime_dir_records_absolute_paths() {
    let tmp = TempDir::new().unwrap();
    let (code, stdout, stderr) = run_bin_in(
        tmp.path(),
        &[
            "--runtime-dir",
            "rt",
            "--json",
            "init",
            "--service",
            "--platform",
            "linux",
        ],
    )
    .await;
    assert_eq!(code, 0, "stderr: {stderr}");
    let report: Value = serde_json::from_str(&stdout).unwrap();

    let runtime_dir = PathBuf::from(report["runtime_dir"].as_str().unwrap());
    let toml_path = PathBuf::from(report["runtime_toml_path"].as_str().unwrap());
    assert!(runtime_dir.is_absolute(), "{}", runtime_dir.display());
    assert!(toml_path.is_absolute(), "{}", toml_path.display());
    assert!(runtime_dir.ends_with("rt"));

    let starter = fs::read_to_string(&toml_path).unwrap();
    let parsed: toml::Value = toml::from_str(&starter).unwrap();
    assert!(Path::new(parsed["runtime_dir"].as_str().unwrap()).is_absolute());

    let unit_path = PathBuf::from(report["service_files"][0].as_str().unwrap());
    let unit = fs::read_to_string(unit_path).unwrap();
    assert!(
        unit.contains(&format!("ReadWritePaths={}", runtime_dir.display())),
        "{unit}"
    );
}

#[tokio::test]
async fn failed_asset_commit_leaves_no_staged_files_behind() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("rt");
    let src = tmp.path().join("src");
    fs::create_dir_all(&src).unwrap();
    let mut assets = Vec::new();
    for name in ["a-kernel", "b-blocked", "c-rootfs"] {
        let bytes = format!("{name} bytes");
        fs::write(src.join(name), &bytes).unwrap();
        assets.push(serde_json::json!({
            "name": name,
            "sha256": hex_sha256(bytes.as_bytes()),
            "url": name,
        }));
    }
    let manifest = src.join("assets.json");
    fs::write(
        &manifest,
        serde_json::to_vec(&serde_json::json!({ "version": "t1", "assets": assets })).unwrap(),
    )
    .unwrap();

    // A non-empty directory where an asset file should go makes its rename fail.
    let blocker = runtime_dir.join("assets").join("b-blocked");
    fs::create_dir_all(&blocker).unwrap();
    fs::write(blocker.join("keep"), b"x").unwrap();

    let (code, _, stderr) = run_bin_in(
        tmp.path(),
        &[
            "--runtime-dir",
            runtime_dir.to_str().unwrap(),
            "init",
            "--platform",
            "linux",
            "--assets-manifest",
            manifest.to_str().unwrap(),
        ],
    )
    .await;
    assert_ne!(code, 0, "init must fail when an asset cannot be committed");
    let leftovers: Vec<String> = fs::read_dir(runtime_dir.join("assets"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(".tmp."))
        .collect();
    assert!(
        leftovers.is_empty(),
        "staged files left: {leftovers:?}; stderr: {stderr}"
    );
}

async fn run_bin_in_with_home(
    cwd: &Path,
    home: Option<&Path>,
    args: &[&str],
) -> (i32, String, String) {
    let mut cmd = common::micro_agents_command();
    cmd.current_dir(cwd)
        .env_remove("MICRO_AGENTS__RUNTIME_DIR")
        .args(args);
    match home {
        Some(dir) => {
            cmd.env("HOME", dir);
        }
        None => {
            cmd.env_remove("HOME");
        }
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

#[tokio::test]
async fn cli_defaults_runtime_dir_to_home_dot_micro_agents_regardless_of_cwd() {
    let tmp = TempDir::new().unwrap();
    let cwd = tmp.path().join("invocation-cwd");
    let home = tmp.path().join("user-home");
    fs::create_dir_all(&cwd).unwrap();
    fs::create_dir_all(&home).unwrap();
    let expected_rt = home.join(".micro-agents");
    let expected_toml = expected_rt.join("runtime.toml");

    // 1. `doctor` without --runtime-dir or --config resolves $HOME/.micro-agents, not cwd/.micro-agents.
    let (code, stdout, stderr) =
        run_bin_in_with_home(&cwd, Some(&home), &["--json", "doctor"]).await;
    assert!(
        code == 0 || code == 1,
        "unexpected exit {code}; stderr: {stderr}"
    );
    let doctor: Value = serde_json::from_str(&stdout).unwrap();
    let checks = doctor["checks"].as_array().unwrap();
    let cfg_summary = checks
        .iter()
        .find(|c| c["id"] == "runtime_config")
        .and_then(|c| c["summary"].as_str())
        .unwrap();
    assert!(
        cfg_summary.contains(expected_toml.to_str().unwrap()),
        "expected doctor runtime_config summary to reference '{}', got: {cfg_summary}",
        expected_toml.display()
    );

    // 2. `config get` before `init` reports missing $HOME/.micro-agents/runtime.toml.
    let (code, _stdout, stderr) = run_bin_in_with_home(
        &cwd,
        Some(&home),
        &["--json", "config", "get", "runtime_dir"],
    )
    .await;
    assert_eq!(code, 2);
    assert!(
        stderr.contains(expected_toml.to_str().unwrap()),
        "expected config error to reference '{}', got: {stderr}",
        expected_toml.display()
    );

    // 3. `init` without --runtime-dir initializes $HOME/.micro-agents and leaves cwd untouched.
    let (code, stdout, stderr) = run_bin_in_with_home(&cwd, Some(&home), &["--json", "init"]).await;
    assert_eq!(code, 0, "stderr: {stderr}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        PathBuf::from(report["runtime_dir"].as_str().unwrap()),
        expected_rt
    );
    assert_eq!(
        PathBuf::from(report["runtime_toml_path"].as_str().unwrap()),
        expected_toml
    );
    assert!(expected_toml.is_file());
    assert!(!cwd.join(".micro-agents").exists());

    // 4. `config get runtime_dir` from another cwd reads $HOME/.micro-agents/runtime.toml.
    let (code, stdout, stderr) = run_bin_in_with_home(
        &cwd,
        Some(&home),
        &["--json", "config", "get", "runtime_dir"],
    )
    .await;
    assert_eq!(code, 0, "stderr: {stderr}");
    let entry: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        PathBuf::from(entry["effective"].as_str().unwrap()),
        expected_rt
    );
    assert_eq!(entry["default"], "$HOME/.micro-agents");

    // 5. `doctor` with `HOME` unset falls back to relative `.micro-agents`.
    let (code, stdout, stderr) = run_bin_in_with_home(&cwd, None, &["--json", "doctor"]).await;
    assert!(
        code == 0 || code == 1,
        "unexpected exit {code}; stderr: {stderr}"
    );
    let unset_doctor: Value = serde_json::from_str(&stdout).unwrap();
    let unset_summary = unset_doctor["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "runtime_config")
        .and_then(|c| c["summary"].as_str())
        .unwrap();
    assert!(
        unset_summary.contains("at '.micro-agents/runtime.toml'"),
        "expected relative fallback \"at '.micro-agents/runtime.toml'\", got: {unset_summary}"
    );
}

fn hex_sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
