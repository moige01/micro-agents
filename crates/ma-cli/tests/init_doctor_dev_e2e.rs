mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::Router;
use axum::routing::get;
use clap::Parser;
use ma_cli::cli::Cli;
use ma_cli::cli::Command as CliCommand;
use ma_cli::cli::context::{CliExitCode, OutputStyle};
use ma_cli::cli::dev::{
    DEFAULT_DEV_LOG_FILE_NAME, DevArgs, DevManifestReloader, EphemeralDevToken, ReloadOutcome,
    build_dev_log_subscriber, cleanup_local_workspaces, dev_log_filter_directive,
    open_dev_log_file, resolve_dev_log_path, stage_local_workspaces_for_flow, start_dev_runtime,
    validate_dev_manifests_dir,
};
use ma_cli::cli::doctor::{
    CheckStatus, DoctorEnvironment, DoctorReport, KvmProbeResult, format_doctor_report, run_doctor,
};
use ma_cli::cli::init::{
    ASSET_CHECKSUMS_FILENAME, AssetChecksumsFile, AssetManifest, AssetSpec,
    CANONICAL_RUNTIME_SUBDIRS, InitReport, RecordedAssetChecksum, TargetPlatform,
};
use ma_cli::cli::run_cli_with_exit;
use ma_core::config::{ConfigOverrides, RuntimeConfig, load_runtime_config};
use ma_core::ids::FlowRunId;
use ma_core::manifest::load_bundle_from_dir;
use ma_core::validate::{ValidationMode, validate_bundle};
use ma_store::{BundleStore, LocalFsObjectStore};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;
use url::Url;

#[tokio::test]
async fn init_creates_canonical_runtime_layout_and_starter_config_without_overwriting_existing() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");

    let out = run_cli_with_exit([
        "micro-agents",
        "--runtime-dir",
        runtime_dir.to_str().unwrap(),
        "--json",
        "init",
    ])
    .await
    .expect("first init should succeed");

    let report: InitReport =
        serde_json::from_str(&out).expect("init --json must return InitReport");
    assert_eq!(report.runtime_dir, runtime_dir);
    assert!(report.runtime_toml_written);
    for sub in CANONICAL_RUNTIME_SUBDIRS {
        assert!(
            runtime_dir.join(sub).is_dir(),
            "expected canonical subdir '{sub}' to exist"
        );
    }

    // Starter runtime.toml must strictly validate against RuntimeConfig (deny_unknown_fields).
    let starter_toml = fs::read_to_string(&report.runtime_toml_path).unwrap();
    let parsed = load_runtime_config(
        Some(&starter_toml),
        &BTreeMap::new(),
        &ConfigOverrides::default(),
    )
    .expect("starter runtime.toml must parse cleanly");
    assert_eq!(parsed.runtime_dir, runtime_dir);

    // Custom edit must NOT be overwritten on a subsequent `init` without `--force`.
    let custom_toml = format!(
        "schema_version = \"v1\"\nruntime_dir = {:?}\n\n[vmm]\nbackend = \"fake\"\n",
        runtime_dir.display().to_string()
    );
    fs::write(&report.runtime_toml_path, &custom_toml).unwrap();

    let out_second = run_cli_with_exit([
        "micro-agents",
        "--runtime-dir",
        runtime_dir.to_str().unwrap(),
        "--json",
        "init",
    ])
    .await
    .expect("second init should succeed");
    let report_second: InitReport = serde_json::from_str(&out_second).unwrap();
    assert!(!report_second.runtime_toml_written);
    assert_eq!(
        fs::read_to_string(&report.runtime_toml_path).unwrap(),
        custom_toml
    );

    // `--force` overwrites existing runtime.toml.
    let out_force = run_cli_with_exit([
        "micro-agents",
        "--runtime-dir",
        runtime_dir.to_str().unwrap(),
        "--json",
        "init",
        "--force",
    ])
    .await
    .expect("init --force should succeed");
    let report_force: InitReport = serde_json::from_str(&out_force).unwrap();
    assert!(report_force.runtime_toml_written);
    assert_ne!(
        fs::read_to_string(&report.runtime_toml_path).unwrap(),
        custom_toml
    );
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end verification of local file://, HTTP asset installs, platform filtering, checksums.json, and SHA-256 tamper rejection"
)]
async fn init_installs_checksum_verified_assets_from_local_and_http_and_rejects_tampered_sha256() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let src_dir = tmp.path().join("asset-sources");
    fs::create_dir_all(&src_dir).unwrap();

    let vmlinux_bytes = b"fake-vmlinux-kernel-image-v1";
    let initramfs_bytes = b"fake-initramfs-with-guest-supervisor-and-ma-consult";
    let firecracker_bytes = b"#!/bin/sh\necho firecracker\n";
    let vz_helper_bytes = b"macos-vz-helper-binary";

    let vmlinux_src = src_dir.join("vmlinux");
    fs::write(&vmlinux_src, vmlinux_bytes).unwrap();
    let vmlinux_url = Url::from_file_path(&vmlinux_src).unwrap().to_string();

    // Serve initramfs and firecracker over a local HTTP server to test HTTP asset download.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = Router::new()
        .route("/initramfs", get(|| async { initramfs_bytes.as_slice() }))
        .route(
            "/firecracker",
            get(|| async { firecracker_bytes.as_slice() }),
        )
        .route(
            "/tampered",
            get(|| async { b"corrupted-payload-bytes".as_slice() }),
        );
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    // Valid Linux asset manifest (also includes a macOS-only asset that should be skipped on Linux).
    let manifest = AssetManifest {
        version: "0.1.0-test".to_owned(),
        assets: vec![
            AssetSpec {
                name: "vmlinux".to_owned(),
                sha256: sha256_hex(vmlinux_bytes),
                url: vmlinux_url,
                platform: None,
                executable: false,
            },
            AssetSpec {
                name: "initramfs".to_owned(),
                sha256: sha256_hex(initramfs_bytes),
                url: "initramfs".to_owned(),
                platform: None,
                executable: false,
            },
            AssetSpec {
                name: "firecracker".to_owned(),
                sha256: sha256_hex(firecracker_bytes),
                url: format!("http://{addr}/firecracker"),
                platform: Some(TargetPlatform::Linux),
                executable: true,
            },
            AssetSpec {
                name: "micro-agents-vz-helper".to_owned(),
                sha256: sha256_hex(vz_helper_bytes),
                url: format!("http://{addr}/does-not-exist"),
                platform: Some(TargetPlatform::Macos),
                executable: true,
            },
        ],
    };
    let manifest_path = tmp.path().join("assets.json");
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let out = run_cli_with_exit([
        "micro-agents",
        "--runtime-dir",
        runtime_dir.to_str().unwrap(),
        "--json",
        "init",
        "--platform",
        "linux",
        "--assets-manifest",
        manifest_path.to_str().unwrap(),
        "--assets-base-url",
        &format!("http://{addr}"),
    ])
    .await
    .expect("valid asset manifest installation should succeed");

    let report: InitReport = serde_json::from_str(&out).unwrap();
    assert_eq!(
        report.installed_assets,
        vec!["vmlinux", "initramfs", "firecracker"]
    );
    assert_eq!(
        fs::read(runtime_dir.join("assets").join("vmlinux")).unwrap(),
        vmlinux_bytes
    );
    assert_eq!(
        fs::read(runtime_dir.join("assets").join("initramfs")).unwrap(),
        initramfs_bytes
    );
    assert_eq!(
        fs::read(runtime_dir.join("assets").join("firecracker")).unwrap(),
        firecracker_bytes
    );
    assert!(
        !runtime_dir
            .join("assets")
            .join("micro-agents-vz-helper")
            .exists(),
        "macOS asset must not be installed when targeting Linux"
    );

    let checksums_path = runtime_dir.join("assets").join(ASSET_CHECKSUMS_FILENAME);
    assert_eq!(
        report.checksums_path.as_deref(),
        Some(checksums_path.as_path())
    );
    let recorded: AssetChecksumsFile =
        serde_json::from_slice(&fs::read(&checksums_path).unwrap()).unwrap();
    assert_eq!(recorded.version, "0.1.0-test");
    assert_eq!(recorded.assets.len(), 3);
    assert_eq!(recorded.assets["vmlinux"].sha256, sha256_hex(vmlinux_bytes));

    // Tampered checksum MUST fail cleanly and leave no tampered file or leftover temp file!
    let bad_runtime = tmp.path().join("runtime-bad");
    let bad_manifest = AssetManifest {
        version: "0.1.0-bad".to_owned(),
        assets: vec![AssetSpec {
            name: "jailer".to_owned(),
            sha256: sha256_hex(b"expected-genuine-jailer"),
            url: format!("http://{addr}/tampered"),
            platform: Some(TargetPlatform::Linux),
            executable: true,
        }],
    };
    let bad_manifest_path = tmp.path().join("bad-assets.json");
    fs::write(
        &bad_manifest_path,
        serde_json::to_vec_pretty(&bad_manifest).unwrap(),
    )
    .unwrap();

    let err = run_cli_with_exit([
        "micro-agents",
        "--runtime-dir",
        bad_runtime.to_str().unwrap(),
        "init",
        "--platform",
        "linux",
        "--assets-manifest",
        bad_manifest_path.to_str().unwrap(),
    ])
    .await
    .expect_err("SHA-256 mismatch must fail init");
    assert!(
        err.to_string().contains("checksum") || err.to_string().contains("SHA-256"),
        "unexpected error: {err}"
    );
    assert!(
        !bad_runtime.join("assets").join("jailer").exists(),
        "tampered asset file must never be persisted"
    );
    let leftover_entries: Vec<_> = fs::read_dir(bad_runtime.join("assets")).unwrap().collect();
    assert!(
        leftover_entries.is_empty(),
        "assets dir must contain no leftover .tmp or checksums.json on checksum failure"
    );

    server.abort();
}

#[tokio::test]
async fn init_service_generates_hardened_systemd_unit_and_macos_launchd_plist() {
    let tmp = TempDir::new().unwrap();
    let linux_runtime = tmp.path().join("linux-runtime");
    let linux_svc_dir = tmp.path().join("systemd-out");

    let out_linux = run_cli_with_exit([
        "micro-agents",
        "--runtime-dir",
        linux_runtime.to_str().unwrap(),
        "--json",
        "init",
        "--service",
        "--platform",
        "linux",
        "--output-service-dir",
        linux_svc_dir.to_str().unwrap(),
    ])
    .await
    .expect("linux init --service should succeed");

    let linux_report: InitReport = serde_json::from_str(&out_linux).unwrap();
    assert_eq!(linux_report.service_files.len(), 1);
    let unit_path = linux_svc_dir.join("micro-agents.service");
    assert_eq!(linux_report.service_files[0], unit_path);
    let unit = fs::read_to_string(&unit_path).unwrap();

    // ADR-0009 hardened systemd settings and graceful drain timeout (> 30s).
    for expected in [
        "User=micro-agents",
        "Group=micro-agents",
        "SupplementaryGroups=kvm",
        "Delegate=yes",
        "DelegateSubgroup=daemon",
        "LoadCredential=master.key:",
        "ProtectSystem=strict",
        "ReadWritePaths=",
        "RuntimeDirectory=micro-agents",
        "TimeoutStopSec=45s",
        "ExecReload=/bin/kill -HUP $MAINPID",
        "daemon",
    ] {
        assert!(
            unit.contains(expected),
            "systemd unit missing expected directive '{expected}':\n{unit}"
        );
    }

    // macOS user launchd plist targeting ~/Library/LaunchAgents/io.micro-agents.daemon.plist.
    let macos_runtime = tmp.path().join("macos-runtime");
    let macos_svc_dir = tmp.path().join("launchd-out");

    let out_macos = run_cli_with_exit([
        "micro-agents",
        "--runtime-dir",
        macos_runtime.to_str().unwrap(),
        "--json",
        "init",
        "--service",
        "--platform",
        "macos",
        "--output-service-dir",
        macos_svc_dir.to_str().unwrap(),
    ])
    .await
    .expect("macos init --service should succeed");

    let macos_report: InitReport = serde_json::from_str(&out_macos).unwrap();
    assert_eq!(macos_report.service_files.len(), 1);
    let plist_path = macos_svc_dir.join("io.micro-agents.daemon.plist");
    assert_eq!(macos_report.service_files[0], plist_path);
    let plist = fs::read_to_string(&plist_path).unwrap();

    for expected in [
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
        "<!DOCTYPE plist",
        "<key>Label</key>",
        "<string>io.micro-agents.daemon</string>",
        "<key>ProgramArguments</key>",
        "<string>daemon</string>",
        "<key>RunAtLoad</key>",
        "<key>KeepAlive</key>",
        "<key>ExitTimeOut</key>",
        "<integer>45</integer>",
        "Library/LaunchAgents",
    ] {
        assert!(
            plist.contains(expected),
            "launchd plist missing expected fragment '{expected}':\n{plist}"
        );
    }
}

struct FakeDoctorEnv {
    platform: TargetPlatform,
    is_wsl: bool,
    kvm: KvmProbeResult,
    binaries: BTreeSet<String>,
    cgroup_root: Option<PathBuf>,
    users: BTreeMap<String, u32>,
    groups: BTreeMap<String, u32>,
    executables: BTreeSet<PathBuf>,
    dirs: BTreeSet<PathBuf>,
}

impl FakeDoctorEnv {
    fn healthy_linux() -> Self {
        Self {
            platform: TargetPlatform::Linux,
            is_wsl: false,
            kvm: KvmProbeResult::Available,
            binaries: ["git", "git-lfs", "mke2fs"]
                .into_iter()
                .map(ToOwned::to_owned)
                .collect(),
            cgroup_root: Some(PathBuf::from("/sys/fs/cgroup/micro-agents.service")),
            users: BTreeMap::from([("micro-agents".to_owned(), 999)]),
            groups: BTreeMap::from([("micro-agents".to_owned(), 999)]),
            executables: BTreeSet::new(),
            dirs: BTreeSet::from([PathBuf::from("/srv/jailer")]),
        }
    }
}

impl DoctorEnvironment for FakeDoctorEnv {
    fn platform(&self) -> TargetPlatform {
        self.platform
    }

    fn is_wsl(&self) -> bool {
        self.is_wsl
    }

    fn probe_kvm(&self, _kvm_path: &Path) -> KvmProbeResult {
        self.kvm.clone()
    }

    fn find_binary(&self, name: &str) -> Option<PathBuf> {
        self.binaries
            .contains(name)
            .then(|| PathBuf::from(format!("/usr/bin/{name}")))
    }

    fn delegated_cgroup_root(&self) -> Option<PathBuf> {
        self.cgroup_root.clone()
    }

    fn lookup_user_uid(&self, username: &str) -> Option<u32> {
        self.users.get(username).copied()
    }

    fn lookup_group_gid(&self, groupname: &str) -> Option<u32> {
        self.groups.get(groupname).copied()
    }

    fn file_is_executable(&self, path: &Path) -> bool {
        self.executables.contains(path)
    }

    fn dir_exists(&self, path: &Path) -> bool {
        self.dirs.contains(path)
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "comprehensive verification of all doctor diagnostic checks and semantic exit codes"
)]
fn doctor_reports_healthy_host_and_catches_kvm_drvfs_tools_tampered_assets_and_insecure_bind() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    fs::create_dir_all(runtime_dir.join("assets")).unwrap();

    // Seed a valid asset + checksums.json + valid runtime.toml.
    let kernel_bytes = b"verified-kernel-bytes";
    fs::write(runtime_dir.join("assets").join("vmlinux"), kernel_bytes).unwrap();
    let mut assets = BTreeMap::new();
    assets.insert(
        "vmlinux".to_owned(),
        RecordedAssetChecksum {
            sha256: sha256_hex(kernel_bytes),
            size_bytes: kernel_bytes.len() as u64,
            platform: Some(TargetPlatform::Linux),
            executable: false,
        },
    );
    let checksums = AssetChecksumsFile {
        version: "0.1.0".to_owned(),
        assets,
    };
    fs::write(
        runtime_dir.join("assets").join(ASSET_CHECKSUMS_FILENAME),
        serde_json::to_vec_pretty(&checksums).unwrap(),
    )
    .unwrap();

    let cfg_path = runtime_dir.join("runtime.toml");
    fs::write(
        &cfg_path,
        format!(
            "schema_version = \"v1\"\nruntime_dir = {:?}\n",
            runtime_dir.display().to_string()
        ),
    )
    .unwrap();

    // 1. Healthy host -> exit_code 0, healthy == true, JSON round-trips cleanly.
    let healthy_env = FakeDoctorEnv::healthy_linux();
    let report = run_doctor(&healthy_env, Some(&cfg_path), None, None);
    assert!(report.healthy, "expected healthy report: {report:?}");
    assert_eq!(report.exit_code, 0);
    assert_eq!(report.check("kvm").unwrap().status, CheckStatus::Pass);
    assert_eq!(
        report.check("assets.checksums").unwrap().status,
        CheckStatus::Pass
    );
    assert_eq!(
        report.check("operator_http_bind").unwrap().status,
        CheckStatus::Pass
    );
    let json_text = format_doctor_report(&report, true, OutputStyle::detect(false, None, true))
        .expect("json formatting");
    let decoded: DoctorReport = serde_json::from_str(&json_text).unwrap();
    assert_eq!(decoded, report);

    // 2. WSL 2 missing /dev/kvm + DrvFs runtime_dir + missing git/mke2fs/git-lfs.
    let wsl_broken_env = FakeDoctorEnv {
        platform: TargetPlatform::Linux,
        is_wsl: true,
        kvm: KvmProbeResult::NotFound("No such file or directory".to_owned()),
        binaries: BTreeSet::new(),
        cgroup_root: None,
        users: BTreeMap::new(),
        groups: BTreeMap::new(),
        executables: BTreeSet::new(),
        dirs: BTreeSet::new(),
    };
    let drvfs_path = PathBuf::from("/mnt/c/micro-agents");
    let broken_report = run_doctor(&wsl_broken_env, Some(&cfg_path), Some(&drvfs_path), None);
    assert!(!broken_report.healthy);
    assert_eq!(broken_report.exit_code, 1);

    let kvm_check = broken_report.check("kvm").unwrap();
    assert_eq!(kvm_check.status, CheckStatus::Fail);
    let kvm_remediation = kvm_check.remediation.as_deref().unwrap_or("");
    assert!(
        kvm_remediation.contains("modprobe kvm_amd")
            && kvm_remediation.contains("modprobe kvm_intel"),
        "expected WSL 2 modprobe remediation: {kvm_remediation}"
    );

    let drvfs_check = broken_report.check("runtime_dir_drvfs").unwrap();
    assert_eq!(drvfs_check.status, CheckStatus::Fail);
    let cgroup_check = broken_report.check("cgroup_v2").unwrap();
    assert_eq!(cgroup_check.status, CheckStatus::Warn);
    let cgroup_remediation = cgroup_check.remediation.as_deref().unwrap_or("");
    assert!(
        cgroup_remediation.contains("DelegateSubgroup=daemon")
            && cgroup_remediation.contains("systemd-run --user --scope"),
        "expected systemd service and user-scope cgroup remediation: {cgroup_remediation}"
    );
    assert_eq!(
        broken_report.check("tools.git").unwrap().status,
        CheckStatus::Fail
    );
    assert_eq!(
        broken_report.check("tools.mke2fs").unwrap().status,
        CheckStatus::Fail
    );
    assert_eq!(
        broken_report.check("tools.git_lfs").unwrap().status,
        CheckStatus::Warn
    );

    // 3. Tampered asset file detected against assets/checksums.json.
    fs::write(
        runtime_dir.join("assets").join("vmlinux"),
        b"tampered-kernel-bytes",
    )
    .unwrap();
    let tampered_report = run_doctor(&healthy_env, Some(&cfg_path), None, None);
    assert!(!tampered_report.healthy);
    assert_eq!(tampered_report.exit_code, 1);
    let asset_check = tampered_report.check("assets.checksums").unwrap();
    assert_eq!(asset_check.status, CheckStatus::Fail);
    assert!(
        asset_check.summary.contains("vmlinux")
            || asset_check
                .remediation
                .as_deref()
                .unwrap_or("")
                .contains("vmlinux"),
        "expected tampered asset name in diagnostic: {asset_check:?}"
    );
    // Restore valid asset bytes for next sub-check.
    fs::write(runtime_dir.join("assets").join("vmlinux"), kernel_bytes).unwrap();

    // 4. Insecure non-loopback Operator HTTP bind without tokens/TLS -> Fail + exit_code 2.
    let insecure_cfg_path = tmp.path().join("insecure.toml");
    fs::write(
        &insecure_cfg_path,
        format!(
            "schema_version = \"v1\"\nruntime_dir = {:?}\n\n[listeners.operator]\nhttp_bind = \"0.0.0.0:8080\"\n",
            runtime_dir.display().to_string()
        ),
    )
    .unwrap();
    let insecure_report = run_doctor(&healthy_env, Some(&insecure_cfg_path), None, None);
    assert!(!insecure_report.healthy);
    assert_eq!(insecure_report.exit_code, 2);
    assert_eq!(
        insecure_report.check("operator_http_bind").unwrap().status,
        CheckStatus::Fail
    );

    // 5. Invalid runtime.toml (unknown field) -> Fail + exit_code 2.
    let invalid_cfg_path = tmp.path().join("invalid.toml");
    fs::write(
        &invalid_cfg_path,
        "schema_version = \"v1\"\nunknown_bogus_field = true\n",
    )
    .unwrap();
    let invalid_report = run_doctor(&healthy_env, Some(&invalid_cfg_path), None, None);
    assert!(!invalid_report.healthy);
    assert_eq!(invalid_report.exit_code, 2);
    assert_eq!(
        invalid_report.check("runtime_config").unwrap().status,
        CheckStatus::Fail
    );

    // 6. KVM permission denied -> actionable `kvm` group remediation.
    let perm_denied_env = FakeDoctorEnv {
        kvm: KvmProbeResult::PermissionDenied("Permission denied".to_owned()),
        ..FakeDoctorEnv::healthy_linux()
    };
    let perm_report = run_doctor(&perm_denied_env, Some(&cfg_path), None, None);
    assert!(!perm_report.healthy);
    assert_eq!(perm_report.exit_code, 1);
    let perm_rem = perm_report
        .check("kvm")
        .unwrap()
        .remediation
        .as_deref()
        .unwrap_or("");
    assert!(
        perm_rem.contains("usermod -aG kvm"),
        "expected kvm group remediation: {perm_rem}"
    );

    // 7. macOS host without mke2fs still passes doctor (mke2fs is optional on macOS).
    let macos_env = FakeDoctorEnv {
        platform: TargetPlatform::Macos,
        is_wsl: false,
        kvm: KvmProbeResult::NotApplicable("macOS uses vz".to_owned()),
        binaries: ["git"].into_iter().map(ToOwned::to_owned).collect(),
        cgroup_root: None,
        users: BTreeMap::new(),
        groups: BTreeMap::new(),
        executables: BTreeSet::new(),
        dirs: BTreeSet::new(),
    };
    let macos_report = run_doctor(&macos_env, Some(&cfg_path), None, None);
    assert!(
        macos_report.healthy,
        "macOS doctor report should pass: {macos_report:?}"
    );
    assert_eq!(macos_report.exit_code, 0);
    assert_eq!(
        macos_report.check("tools.mke2fs").unwrap().status,
        CheckStatus::Warn
    );
}

#[tokio::test]
async fn init_service_emits_confined_unit_for_jailer_via_flag_and_runtime_toml() {
    let tmp = TempDir::new().unwrap();

    // 1. Explicit `--isolation-mode jailer`
    let rt1 = tmp.path().join("rt1");
    let svc1 = tmp.path().join("svc1");
    run_cli_with_exit([
        "micro-agents",
        "--runtime-dir",
        rt1.to_str().unwrap(),
        "init",
        "--service",
        "--platform",
        "linux",
        "--isolation-mode",
        "jailer",
        "--output-service-dir",
        svc1.to_str().unwrap(),
    ])
    .await
    .expect("init --service --isolation-mode jailer should succeed");
    let unit1 = fs::read_to_string(svc1.join("micro-agents.service")).unwrap();
    assert!(
        !unit1.contains("User="),
        "jailer unit must omit User=:\n{unit1}"
    );
    assert!(
        !unit1.contains("NoNewPrivileges="),
        "jailer unit must omit NoNewPrivileges=yes:\n{unit1}"
    );
    for expected in [
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "ReadWritePaths=",
        "/srv/jailer",
        "/sys/fs/cgroup/firecracker",
        "CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SYS_CHROOT CAP_MKNOD CAP_SETUID CAP_SETGID CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_KILL",
        "KillMode=mixed",
    ] {
        assert!(
            unit1.contains(expected),
            "missing '{expected}' in:\n{unit1}"
        );
    }

    // 2. Auto-detected from existing runtime.toml with custom chroot_base_dir and parent_cgroup
    let rt2 = tmp.path().join("rt2");
    let svc2 = tmp.path().join("svc2");
    let cfg2 = tmp.path().join("custom.toml");
    fs::write(
        &cfg2,
        format!(
            "schema_version = \"v1\"\nruntime_dir = {:?}\n\n[vmm]\nisolation_mode = \"jailer\"\n[vmm.jailer]\nchroot_base_dir = \"/var/jailer\"\nparent_cgroup = \"ma.slice\"\n",
            rt2.display().to_string()
        ),
    )
    .unwrap();
    run_cli_with_exit([
        "micro-agents",
        "--config",
        cfg2.to_str().unwrap(),
        "init",
        "--service",
        "--platform",
        "linux",
        "--output-service-dir",
        svc2.to_str().unwrap(),
    ])
    .await
    .expect("init --service with jailer runtime.toml should succeed");
    let unit2 = fs::read_to_string(svc2.join("micro-agents.service")).unwrap();
    assert!(!unit2.contains("User="));
    assert!(unit2.contains("/var/jailer"));
    assert!(unit2.contains("/sys/fs/cgroup/ma.slice"));
}

#[test]
fn doctor_validates_jailer_binary_daemon_user_uid_range_and_chroot_dir() {
    let tmp = TempDir::new().unwrap();
    let rt = tmp.path().join("rt");
    fs::create_dir_all(rt.join("assets")).unwrap();
    let jailer_bin = rt.join("assets").join("jailer");
    fs::write(&jailer_bin, b"jailer").unwrap();

    let cfg_path = rt.join("runtime.toml");
    fs::write(
        &cfg_path,
        format!(
            "schema_version = \"v1\"\nruntime_dir = {:?}\n\n[vmm]\nbackend = \"firecracker\"\nisolation_mode = \"jailer\"\n",
            rt.display().to_string()
        ),
    )
    .unwrap();

    let mut env = FakeDoctorEnv::healthy_linux();
    env.executables.insert(jailer_bin.clone());
    let ok_report = run_doctor(&env, Some(&cfg_path), None, None);
    assert!(ok_report.healthy, "{ok_report:?}");
    assert_eq!(
        ok_report.check("jailer.binary").unwrap().status,
        CheckStatus::Pass
    );
    assert_eq!(
        ok_report.check("jailer.daemon_user").unwrap().status,
        CheckStatus::Pass
    );
    assert_eq!(
        ok_report.check("jailer.uid_range").unwrap().status,
        CheckStatus::Pass
    );
    assert_eq!(
        ok_report.check("jailer.chroot_base_dir").unwrap().status,
        CheckStatus::Pass
    );

    // Missing jailer binary and missing daemon_user must fail doctor.
    let mut bad_env = FakeDoctorEnv::healthy_linux();
    bad_env.users.clear();
    let bad_report = run_doctor(&bad_env, Some(&cfg_path), None, None);
    assert!(!bad_report.healthy);
    assert_eq!(
        bad_report.check("jailer.binary").unwrap().status,
        CheckStatus::Fail
    );
    assert_eq!(
        bad_report.check("jailer.daemon_user").unwrap().status,
        CheckStatus::Fail
    );
}

#[tokio::test]
async fn doctor_cli_binary_emits_json_and_semantic_exit_code_on_failure() {
    let tmp = TempDir::new().unwrap();
    let bad_cfg = tmp.path().join("bad-runtime.toml");
    fs::write(&bad_cfg, "schema_version = \"v1\"\nbogus_key = 123\n").unwrap();

    let output = common::micro_agents_command()
        .args(["--config", bad_cfg.to_str().unwrap(), "--json", "doctor"])
        .output()
        .await
        .expect("spawn micro-agents binary");

    let code = output.status.code().unwrap_or(-1);
    assert!(
        code == 1 || code == 2,
        "expected semantic non-zero exit code 1 or 2, got {code}; stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let report: DoctorReport =
        serde_json::from_str(&stdout).expect("doctor --json must emit valid JSON on stdout");
    assert!(!report.healthy);
    assert_eq!(
        report.check("runtime_config").unwrap().status,
        CheckStatus::Fail
    );
}

fn write_dev_manifest_bundle(
    dir: &Path,
    image_ref: &str,
    prompt_body: &str,
    local_ws: Option<&Path>,
) {
    fs::create_dir_all(dir.join("triggers")).unwrap();
    fs::create_dir_all(dir.join("agents")).unwrap();
    fs::create_dir_all(dir.join("flows")).unwrap();

    fs::write(
        dir.join("triggers").join("local.yaml"),
        r"schema_version: v1
name: local-trigger
connector: http
mode: push
",
    )
    .unwrap();

    fs::write(
        dir.join("agents").join("reviewer.yaml"),
        format!(
            r#"schema_version: v1
name: reviewer
version: 1.0.0
description: Local dev reviewer
image: {image_ref}
resources:
  vcpus: 1
  memory_mib: 512
  scratch_disk_mib: 512
timeout: 2m
cli:
  profile: custom
  output_mode: file
  command: /bin/true
input_schema:
  type: object
output_schema:
  type: object
prompt_template: "{prompt_body}"
"#
        ),
    )
    .unwrap();

    let workspace_yaml = match local_ws {
        Some(path) => format!(
            "    workspace:\n      source: local_path\n      path: {:?}\n      mode: read_only\n",
            path.display().to_string()
        ),
        None => String::new(),
    };

    fs::write(
        dir.join("flows").join("dev-flow.yaml"),
        format!(
            r"schema_version: v1
name: dev-flow
triggers:
  - ref: local-trigger
steps:
  - id: review
    kind: invocation
    agent: reviewer@^1.0
{workspace_yaml}"
        ),
    )
    .unwrap();
}

#[tokio::test]
async fn dev_manifest_reloader_allows_mutable_oci_tags_and_preserves_last_good_bundle_on_invalid_yaml()
 {
    let tmp = TempDir::new().unwrap();
    let manifests_dir = tmp.path().join("manifests");
    let objects_dir = tmp.path().join("objects");

    // Mutable OCI tag (`:latest` without `@sha256:...`): MUST fail in Strict mode, succeed in Dev mode!
    write_dev_manifest_bundle(
        &manifests_dir,
        "ghcr.io/acme/reviewer:latest",
        "Review v1",
        None,
    );
    let loaded = load_bundle_from_dir(&manifests_dir).unwrap();
    assert!(
        !validate_bundle(&loaded, ValidationMode::Strict, None).is_valid(),
        "mutable OCI tag must be rejected in production Strict mode"
    );

    let store = BundleStore::new(LocalFsObjectStore::new(&objects_dir).unwrap());
    let reloader = DevManifestReloader::new(&manifests_dir, store.clone(), None);

    // 1. Initial publish succeeds in dev mode with mutable OCI tag.
    let first = reloader
        .reload_once()
        .await
        .expect("dev reloader must accept mutable OCI tags");
    let first_digest = match first {
        ReloadOutcome::Published { digest } => digest,
        ReloadOutcome::Unchanged { .. } => panic!("expected first publish"),
    };
    assert_eq!(
        store.active_digest().await.unwrap(),
        Some(first_digest.clone())
    );

    // 2. Re-running with no changes reports Unchanged.
    let same = reloader.reload_once().await.unwrap();
    assert_eq!(
        same,
        ReloadOutcome::Unchanged {
            digest: first_digest.clone()
        }
    );

    // 3. Invalid YAML edit MUST fail reload while keeping `first_digest` active!
    fs::write(
        manifests_dir.join("agents").join("reviewer.yaml"),
        "schema_version: v1\nnot_valid_yaml: [unterminated\n",
    )
    .unwrap();
    let err = reloader
        .reload_once()
        .await
        .expect_err("invalid YAML must fail reload");
    assert_eq!(err.retained_digest, Some(first_digest.clone()));
    assert_eq!(
        store.active_digest().await.unwrap(),
        Some(first_digest.clone()),
        "last-known-good bundle must stay active after invalid YAML edit"
    );

    // 4. Subsequent valid edit atomically publishes a new digest!
    write_dev_manifest_bundle(
        &manifests_dir,
        "ghcr.io/acme/reviewer:dev-v2",
        "Review v2",
        None,
    );
    let second = reloader
        .reload_once()
        .await
        .expect("valid edit should atomically publish");
    let second_digest = match second {
        ReloadOutcome::Published { digest } => digest,
        ReloadOutcome::Unchanged { .. } => panic!("expected new bundle digest"),
    };
    assert_ne!(second_digest, first_digest);
    assert_eq!(store.active_digest().await.unwrap(), Some(second_digest));
}

#[test]
fn ephemeral_dev_token_redacts_debug_output() {
    let tok = EphemeralDevToken::generate();
    assert!(tok.expose().starts_with("ma_dev_"));
    assert!(tok.expose().len() >= 39);
    let debug_str = format!("{tok:?}");
    assert!(
        !debug_str.contains(tok.expose()),
        "Debug output must never expose raw dev token: {debug_str}"
    );
    assert!(debug_str.contains("REDACTED"));
}

fn dir_contains_token_anywhere(root: &Path, needle: &str) -> bool {
    let Ok(entries) = fs::read_dir(root) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if dir_contains_token_anywhere(&path, needle) {
                return true;
            }
        } else if let Ok(bytes) = fs::read(&path)
            && String::from_utf8_lossy(&bytes).contains(needle)
        {
            return true;
        }
    }
    false
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end dev runtime verification of auth token, dashboard, live notify watch, and local_path workspace cleanup"
)]
async fn dev_runtime_serves_authenticated_loopback_http_watches_manifests_and_cleans_up_local_workspaces()
 {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let manifests_dir = tmp.path().join("manifests");
    let local_repo = tmp.path().join("my-local-repo");
    fs::create_dir_all(&local_repo).unwrap();
    fs::write(local_repo.join("README.md"), "# Local Dev Workspace\n").unwrap();

    write_dev_manifest_bundle(
        &manifests_dir,
        "ghcr.io/acme/reviewer:dev",
        "Initial dev prompt",
        Some(&local_repo),
    );

    let args = DevArgs {
        manifests: manifests_dir.clone(),
        http_bind: "127.0.0.1:0".to_owned(),
        backend: ma_cli::cli::daemon::BackendKind::Fake,
        debounce_ms: 50,
        verbose: 0,
        log_file: None,
    };
    let cfg = RuntimeConfig {
        runtime_dir: runtime_dir.clone(),
        ..RuntimeConfig::default()
    };

    let handle = start_dev_runtime(&args, cfg, Duration::from_millis(50))
        .await
        .expect("dev runtime should start");

    let addr = handle.http_addr();
    let token = handle.dev_token().to_owned();
    assert!(addr.ip().is_loopback());
    assert!(handle.startup_banner().contains(&token));
    assert!(handle.startup_banner().contains(&format!("http://{addr}")));

    // Ephemeral dev token MUST NEVER be persisted to disk under runtime_dir!
    assert!(
        !dir_contains_token_anywhere(&runtime_dir, &token),
        "ephemeral dev bearer token must never be persisted to disk"
    );

    let http = reqwest::Client::new();

    // Unauthenticated API call must be rejected with 401.
    let unauth = http
        .get(format!("http://{addr}/api/v1/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Authenticated API call with the ephemeral dev token succeeds and shows initial active bundle.
    let status_resp: Value = http
        .get(format!("http://{addr}/api/v1/status"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let initial_digest = status_resp["active_bundle_digest"]
        .as_str()
        .expect("initial dev bundle must be active")
        .to_owned();

    // Embedded Web Dashboard is served on loopback with strict CSP header.
    let dash_resp = http.get(format!("http://{addr}/")).send().await.unwrap();
    assert_eq!(dash_resp.status(), reqwest::StatusCode::OK);
    assert!(dash_resp.headers().contains_key("content-security-policy"));

    // Live `notify` file watch: valid YAML edit atomically updates active_bundle_digest!
    write_dev_manifest_bundle(
        &manifests_dir,
        "ghcr.io/acme/reviewer:dev-v2",
        "Updated dev prompt v2",
        Some(&local_repo),
    );
    let mut updated_digest = initial_digest.clone();
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let status: Value = http
            .get(format!("http://{addr}/api/v1/status"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if let Some(d) = status["active_bundle_digest"].as_str()
            && d != initial_digest
        {
            updated_digest = d.to_owned();
            break;
        }
    }
    assert_ne!(
        updated_digest, initial_digest,
        "manifest file watcher should atomically publish valid YAML edit"
    );

    // Live `notify` file watch: invalid YAML edit keeps `updated_digest` active!
    let reloads_before = handle.reloader().reload_count();
    fs::write(
        manifests_dir.join("agents").join("reviewer.yaml"),
        "schema_version: v1\nbroken: [yaml\n",
    )
    .unwrap();
    // Wait until the watcher actually attempted a reload of the broken file.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while handle.reloader().reload_count() == reloads_before {
        assert!(
            tokio::time::Instant::now() < deadline,
            "file watcher never attempted a reload after the invalid YAML edit"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let status_after_bad: Value = http
        .get(format!("http://{addr}/api/v1/status"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        status_after_bad["active_bundle_digest"].as_str(),
        Some(updated_digest.as_str()),
        "invalid YAML edit must keep previous last-known-good bundle active"
    );

    // Direct staging + cleanup seam for ephemeral `local_path` workspaces:
    let bundle = load_bundle_from_dir({
        // Restore valid YAML first so load_bundle_from_dir succeeds cleanly.
        write_dev_manifest_bundle(
            &manifests_dir,
            "ghcr.io/acme/reviewer:dev-v2",
            "Updated dev prompt v2",
            Some(&local_repo),
        );
        &manifests_dir
    })
    .unwrap();
    let flow = bundle.find_flow("dev-flow").unwrap();
    let manual_run_id = FlowRunId::new();
    let leases = stage_local_workspaces_for_flow(handle.workspace_cache(), flow, &manual_run_id)
        .await
        .expect("local_path workspace staging should succeed");
    assert_eq!(leases.len(), 1);
    let staged_img_path = leases[0].image_path().to_path_buf();
    assert!(
        staged_img_path.exists(),
        "ephemeral image should exist while leased"
    );
    drop(leases);
    let cleaned = cleanup_local_workspaces(handle.workspace_cache(), &manual_run_id)
        .expect("cleanup should succeed");
    assert_eq!(cleaned, 1);
    assert!(
        !staged_img_path.exists(),
        "ephemeral local_path snapshot must be unlinked on cleanup"
    );

    // End-to-end HTTP Flow Run with `source: local_path` stages AND cleans up ephemeral snapshot on completion!
    let run_resp = http
        .post(format!("http://{addr}/api/v1/flows/dev-flow/runs"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "input": {} }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        run_resp.status(),
        reqwest::StatusCode::CREATED,
        "body: {}",
        run_resp.text().await.unwrap()
    );
    // `<workspaces>/ephemeral/<flow_run_id>/<snapshot>.ext4`: derive the root from a real snapshot.
    let ephemeral_dir = staged_img_path
        .parent()
        .and_then(Path::parent)
        .expect("ephemeral snapshot root")
        .to_path_buf();
    assert!(
        ephemeral_dir.is_dir(),
        "ephemeral root {} must exist",
        ephemeral_dir.display()
    );
    let remaining_ephemeral: Vec<_> = fs::read_dir(&ephemeral_dir)
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert!(
        remaining_ephemeral.is_empty(),
        "all ephemeral local_path snapshots must be cleaned up on Flow Run completion, found: {remaining_ephemeral:?}"
    );

    handle.shutdown().await.expect("dev runtime shutdown");
}

#[tokio::test]
async fn dev_rejects_unusable_manifest_directories_before_starting_runtime() {
    let tmp = TempDir::new().unwrap();

    // 1. Non-existent directory.
    let missing = tmp.path().join("does-not-exist");
    let err = validate_dev_manifests_dir(&missing).unwrap_err();
    assert!(err.is_not_found());

    // 2. Empty workspace directory (missing both agents/ and flows/).
    let workspace_like = tmp.path().join("workspaces-dummy");
    fs::create_dir_all(&workspace_like).unwrap();
    fs::write(workspace_like.join("README.md"), "# workspace\n").unwrap();
    let err = validate_dev_manifests_dir(&workspace_like).unwrap_err();
    assert!(err.is_missing_agents());
    assert!(err.is_missing_flows());

    // 3. Subdirectories exist but contain only non-YAML files.
    let no_yaml = tmp.path().join("no-yaml");
    fs::create_dir_all(no_yaml.join("agents")).unwrap();
    fs::create_dir_all(no_yaml.join("flows")).unwrap();
    fs::write(no_yaml.join("agents/README.md"), "no yaml").unwrap();
    fs::write(no_yaml.join("flows/notes.txt"), "no yaml").unwrap();
    let err = validate_dev_manifests_dir(&no_yaml).unwrap_err();
    assert!(err.is_missing_agents());
    assert!(err.is_missing_flows());

    // 4. Only agents/ populated -> missing flows/.
    let agents_only = tmp.path().join("agents-only");
    fs::create_dir_all(agents_only.join("agents")).unwrap();
    fs::write(
        agents_only.join("agents/dummy.yaml"),
        "schema_version: v1\n",
    )
    .unwrap();
    let err = validate_dev_manifests_dir(&agents_only).unwrap_err();
    assert!(!err.is_missing_agents());
    assert!(err.is_missing_flows());

    // 5. Only flows/ populated -> missing agents/.
    let flows_only = tmp.path().join("flows-only");
    fs::create_dir_all(flows_only.join("flows")).unwrap();
    fs::write(flows_only.join("flows/echo.yml"), "schema_version: v1\n").unwrap();
    let err = validate_dev_manifests_dir(&flows_only).unwrap_err();
    assert!(err.is_missing_agents());
    assert!(!err.is_missing_flows());

    // 6. Both agents/ and flows/ contain at least one .yaml/.yml file (triggers/ optional) -> Ok.
    let minimal_ok = tmp.path().join("minimal-ok");
    fs::create_dir_all(minimal_ok.join("agents")).unwrap();
    fs::create_dir_all(minimal_ok.join("flows")).unwrap();
    fs::write(minimal_ok.join("agents/dummy.yml"), "schema_version: v1\n").unwrap();
    fs::write(minimal_ok.join("flows/echo.yaml"), "schema_version: v1\n").unwrap();
    validate_dev_manifests_dir(&minimal_ok).expect("agents/*.yml + flows/*.yaml must be accepted");

    // 7. `start_dev_runtime` fails fast BEFORE creating runtime.sock.
    let runtime_dir = tmp.path().join("runtime");
    let args = DevArgs {
        manifests: workspace_like.clone(),
        http_bind: "127.0.0.1:0".to_owned(),
        backend: ma_cli::cli::daemon::BackendKind::Fake,
        debounce_ms: 50,
        verbose: 0,
        log_file: None,
    };
    let cfg = RuntimeConfig {
        runtime_dir: runtime_dir.clone(),
        ..RuntimeConfig::default()
    };
    let start_err = start_dev_runtime(&args, cfg, Duration::from_millis(50))
        .await
        .expect_err("dev runtime must reject unusable manifests directory");
    assert!(start_err.to_string().contains("agents/"));
    assert!(start_err.to_string().contains("flows/"));
    assert!(
        !runtime_dir.join("run/runtime.sock").exists(),
        "runtime.sock must not be created when manifest directory preflight fails"
    );

    // 8. CLI invocation returns semantic exit code 2 (Validation).
    let cli_err = run_cli_with_exit([
        "micro-agents",
        "--runtime-dir",
        runtime_dir.to_str().unwrap(),
        "dev",
        "--manifests",
        workspace_like.to_str().unwrap(),
    ])
    .await
    .expect_err("CLI dev should fail with validation error");
    assert_eq!(cli_err.exit_code(), CliExitCode::Validation);
}

#[tokio::test]
async fn dev_reloader_rejects_emptied_manifests_and_preserves_last_good_bundle() {
    let tmp = TempDir::new().unwrap();
    let manifests_dir = tmp.path().join("manifests");
    let objects_dir = tmp.path().join("objects");
    write_dev_manifest_bundle(&manifests_dir, "ghcr.io/acme/reviewer:dev", "Prompt", None);

    let store = BundleStore::new(LocalFsObjectStore::new(&objects_dir).unwrap());
    let reloader = DevManifestReloader::new(&manifests_dir, store.clone(), None);

    let first_digest = match reloader.reload_once().await.unwrap() {
        ReloadOutcome::Published { digest } => digest,
        ReloadOutcome::Unchanged { .. } => panic!("expected first publish"),
    };

    // Removing all flows YAML files must fail reload and retain the last-known-good bundle.
    fs::remove_dir_all(manifests_dir.join("flows")).unwrap();
    let err = reloader
        .reload_once()
        .await
        .expect_err("emptying flows/ must fail dev reload");
    assert_eq!(err.retained_digest, Some(first_digest.clone()));
    assert_eq!(store.active_digest().await.unwrap(), Some(first_digest));
}

#[test]
fn dev_verbose_flag_counts_repetitions_and_maps_to_progressive_log_filters() {
    let parse_verbose = |args: &[&str]| -> u8 {
        let cli = Cli::try_parse_from(args).expect("dev CLI args should parse");
        match cli.command {
            CliCommand::Dev(dev) => dev.verbose,
            other => panic!("expected Command::Dev, got {other:?}"),
        }
    };

    assert_eq!(parse_verbose(&["micro-agents", "dev"]), 0);
    assert_eq!(parse_verbose(&["micro-agents", "dev", "-v"]), 1);
    assert_eq!(parse_verbose(&["micro-agents", "dev", "--verbose"]), 1);
    assert_eq!(parse_verbose(&["micro-agents", "dev", "-vv"]), 2);
    assert_eq!(parse_verbose(&["micro-agents", "dev", "-vvv"]), 3);
    assert_eq!(parse_verbose(&["micro-agents", "dev", "-vvvv"]), 4);
    assert_eq!(
        parse_verbose(&["micro-agents", "dev", "-v", "--verbose", "-v"]),
        3
    );

    assert_eq!(dev_log_filter_directive(0, None), "warn");
    assert_eq!(dev_log_filter_directive(0, Some("  ")), "warn");
    assert_eq!(
        dev_log_filter_directive(0, Some("ma_vmm=debug")),
        "ma_vmm=debug"
    );
    assert_eq!(dev_log_filter_directive(1, Some("error")), "info");

    let vv = dev_log_filter_directive(2, None);
    assert!(vv.starts_with("warn,"), "unexpected -vv filter: {vv}");
    for crate_name in [
        "ma_cli",
        "ma_vmm",
        "ma_flow",
        "ma_scheduler",
        "ma_workspace",
    ] {
        assert!(
            vv.contains(&format!("{crate_name}=debug")),
            "-vv filter missing {crate_name}=debug: {vv}"
        );
    }

    let vvv = dev_log_filter_directive(3, None);
    assert!(vvv.starts_with("info,"), "unexpected -vvv filter: {vvv}");
    for crate_name in [
        "ma_cli",
        "ma_vmm",
        "ma_flow",
        "ma_scheduler",
        "ma_workspace",
    ] {
        assert!(
            vvv.contains(&format!("{crate_name}=trace")),
            "-vvv filter missing {crate_name}=trace: {vvv}"
        );
    }

    assert_eq!(dev_log_filter_directive(4, None), "trace");
    assert_eq!(dev_log_filter_directive(7, None), "trace");

    for level in 0..=5 {
        let directive = dev_log_filter_directive(level, None);
        tracing_subscriber::EnvFilter::try_new(&directive)
            .unwrap_or_else(|e| panic!("invalid EnvFilter for level {level} ('{directive}'): {e}"));
    }
}

#[tokio::test]
async fn dev_runtime_watcher_does_not_reload_on_idle_or_manifest_reads() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let manifests_dir = tmp.path().join("manifests");

    write_dev_manifest_bundle(
        &manifests_dir,
        "ghcr.io/acme/reviewer:dev",
        "Idle watch prompt",
        None,
    );

    let args = DevArgs {
        manifests: manifests_dir.clone(),
        http_bind: "127.0.0.1:0".to_owned(),
        backend: ma_cli::cli::daemon::BackendKind::Fake,
        debounce_ms: 40,
        verbose: 0,
        log_file: None,
    };
    let cfg = RuntimeConfig {
        runtime_dir,
        ..RuntimeConfig::default()
    };

    let handle = start_dev_runtime(&args, cfg, Duration::from_millis(40))
        .await
        .expect("dev runtime should start");
    assert_eq!(
        handle.reloader().reload_count(),
        1,
        "initial startup should load manifests exactly once"
    );

    // Reading directories and YAML files must not trigger a watcher feedback loop (especially
    // under Linux inotify, which emits OPEN / CLOSE_NOWRITE events on reads).
    let _ = fs::read_dir(&manifests_dir).unwrap().count();
    let _ = fs::read_to_string(manifests_dir.join("agents").join("reviewer.yaml")).unwrap();
    let _ = fs::read_to_string(manifests_dir.join("flows").join("dev-flow.yaml")).unwrap();

    // Wait across several debounce intervals and confirm zero spurious reloads occurred.
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        handle.reloader().reload_count(),
        1,
        "watcher must not reload without manifest mutations"
    );

    // Confirm real edits still trigger hot-reload.
    write_dev_manifest_bundle(
        &manifests_dir,
        "ghcr.io/acme/reviewer:dev-v2",
        "Updated watch prompt",
        None,
    );
    for _ in 0..40 {
        if handle.reloader().reload_count() > 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let count_after_edit = handle.reloader().reload_count();
    assert!(
        count_after_edit >= 2,
        "watcher should still reload after a genuine YAML edit"
    );

    // Wait again after the genuine reload to verify it does not re-trigger itself.
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        handle.reloader().reload_count(),
        count_after_edit,
        "watcher must settle after a real reload instead of looping"
    );

    handle.shutdown().await.expect("clean shutdown");
}

#[derive(Clone, Default)]
struct SharedLogBuffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl SharedLogBuffer {
    fn contents(&self) -> String {
        let bytes = self.0.lock().unwrap().clone();
        String::from_utf8(bytes).expect("log output should be valid UTF-8")
    }
}

struct SharedLogGuard(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for SharedLogGuard {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedLogBuffer {
    type Writer = SharedLogGuard;

    fn make_writer(&'a self) -> Self::Writer {
        SharedLogGuard(std::sync::Arc::clone(&self.0))
    }
}

#[test]
fn dev_log_file_resolves_default_appends_and_tees_plain_text_alongside_stderr() {
    let parse_log_file = |args: &[&str]| -> Option<PathBuf> {
        let cli = Cli::try_parse_from(args).expect("dev CLI args should parse");
        match cli.command {
            CliCommand::Dev(dev) => dev.log_file,
            other => panic!("expected Command::Dev, got {other:?}"),
        }
    };

    assert_eq!(parse_log_file(&["micro-agents", "dev"]), None);
    assert_eq!(
        parse_log_file(&["micro-agents", "dev", "--log-file", "local/dev.log"]),
        Some(PathBuf::from("local/dev.log"))
    );

    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    assert_eq!(
        resolve_dev_log_path(None, &runtime_dir),
        runtime_dir.join(DEFAULT_DEV_LOG_FILE_NAME)
    );
    let custom_log = tmp.path().join("nested").join("logs").join("custom.log");
    assert_eq!(
        resolve_dev_log_path(Some(&custom_log), &runtime_dir),
        custom_log
    );

    // `open_dev_log_file` creates missing parent directories and appends instead of truncating.
    let mut first = open_dev_log_file(&custom_log).expect("first open should create file");
    std::io::Write::write_all(&mut first, b"previous run marker\n").unwrap();
    drop(first);
    let second = open_dev_log_file(&custom_log).expect("second open should append");

    let stderr_buf = SharedLogBuffer::default();
    let subscriber = build_dev_log_subscriber(
        "info",
        stderr_buf.clone(),
        Some(std::sync::Mutex::new(second)),
    );
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(backend = "firecracker", "dev tee smoke line");
        tracing::debug!("filtered debug line");
    });

    let stderr_out = stderr_buf.contents();
    assert!(
        stderr_out.contains("dev tee smoke line"),
        "stderr sink must receive info log: {stderr_out}"
    );
    assert!(
        !stderr_out.contains("filtered debug line"),
        "stderr sink must respect EnvFilter: {stderr_out}"
    );

    let file_out = fs::read_to_string(&custom_log).expect("log file should be readable");
    assert!(
        file_out.contains("previous run marker"),
        "log file must preserve prior contents in append mode: {file_out}"
    );
    assert!(
        file_out.contains("dev tee smoke line") && file_out.contains("firecracker"),
        "file sink must receive structured log fields: {file_out}"
    );
    assert!(
        !file_out.contains("filtered debug line"),
        "file sink must respect EnvFilter: {file_out}"
    );
    assert!(
        !file_out.contains('\u{1b}'),
        "file sink must not include ANSI escape sequences: {file_out:?}"
    );
}

#[tokio::test]
async fn init_rejects_empty_and_relative_override_paths_with_validation_exit_code() {
    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("rt");

    for (flag, bad_value) in [
        ("--service-binary", ""),
        ("--service-binary", "bin/micro-agents"),
        ("--jailer-chroot-base-dir", ""),
        ("--jailer-chroot-base-dir", "./jailer"),
        ("--master-key-file", ""),
        ("--master-key-file", "master.key"),
    ] {
        let err = run_cli_with_exit([
            "micro-agents",
            "--runtime-dir",
            runtime_dir.to_str().unwrap(),
            "init",
            flag,
            bad_value,
        ])
        .await
        .expect_err("empty or relative override path must fail validation");
        assert_eq!(
            err.exit_code(),
            CliExitCode::Validation,
            "expected exit code 2 for {flag}={bad_value:?}, got {err:?}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains(flag)
                && (msg.contains("a value is required")
                    || msg.contains("empty")
                    || msg.contains("absolute")),
            "expected validation message for {flag}={bad_value:?}, got: {msg}"
        );
    }

    // Direct `InitArgs` validation also rejects empty `PathBuf` values.
    let empty_bin = ma_cli::cli::init::InitArgs {
        service_binary: Some(PathBuf::new()),
        ..Default::default()
    };
    let direct_err = ma_cli::cli::init::validate_init_args(&empty_bin)
        .expect_err("empty PathBuf must fail validate_init_args");
    assert!(
        direct_err.to_string().contains("--service-binary")
            && direct_err.to_string().contains("empty"),
        "unexpected error: {direct_err}"
    );

    // Non-existent absolute paths are accepted even when `--service` is omitted.
    let out = run_cli_with_exit([
        "micro-agents",
        "--runtime-dir",
        runtime_dir.to_str().unwrap(),
        "--json",
        "init",
        "--service-binary",
        "/opt/nonexistent/bin/micro-agents",
        "--jailer-chroot-base-dir",
        "/opt/nonexistent/jailer",
        "--master-key-file",
        "/opt/nonexistent/master.key",
    ])
    .await
    .expect("valid non-existent absolute paths must be accepted");
    let report: InitReport = serde_json::from_str(&out).unwrap();
    assert_eq!(report.runtime_dir, runtime_dir);
}

#[tokio::test]
async fn init_service_binary_overrides_systemd_units_and_tracks_report_field() {
    let tmp = TempDir::new().unwrap();

    // 1. Linux direct with custom `--service-binary`.
    let rt_direct = tmp.path().join("rt-direct");
    let svc_direct = tmp.path().join("svc-direct");
    let out_direct = run_cli_with_exit([
        "micro-agents",
        "--runtime-dir",
        rt_direct.to_str().unwrap(),
        "--json",
        "init",
        "--service",
        "--platform",
        "linux",
        "--service-binary",
        "/opt/ma/bin/micro-agents",
        "--output-service-dir",
        svc_direct.to_str().unwrap(),
    ])
    .await
    .expect("linux direct init --service-binary should succeed");
    let report_direct: InitReport = serde_json::from_str(&out_direct).unwrap();
    assert_eq!(
        report_direct.isolation_mode,
        Some(ma_cli::cli::init::ServiceIsolationMode::Direct)
    );
    assert_eq!(
        report_direct.service_binary.as_deref(),
        Some(Path::new("/opt/ma/bin/micro-agents"))
    );
    let unit_direct = fs::read_to_string(svc_direct.join("micro-agents.service")).unwrap();
    assert!(
        unit_direct.contains(&format!(
            "ExecStart=/opt/ma/bin/micro-agents --config {} daemon",
            rt_direct.join("runtime.toml").display()
        )),
        "unexpected ExecStart in direct unit:\n{unit_direct}"
    );

    // 2. Linux jailer with custom `--service-binary`.
    let rt_jailer = tmp.path().join("rt-jailer");
    let svc_jailer = tmp.path().join("svc-jailer");
    let out_jailer = run_cli_with_exit([
        "micro-agents",
        "--runtime-dir",
        rt_jailer.to_str().unwrap(),
        "--json",
        "init",
        "--service",
        "--platform",
        "linux",
        "--isolation-mode",
        "jailer",
        "--service-binary",
        "/opt/jail/micro-agents",
        "--output-service-dir",
        svc_jailer.to_str().unwrap(),
    ])
    .await
    .expect("linux jailer init --service-binary should succeed");
    let report_jailer: InitReport = serde_json::from_str(&out_jailer).unwrap();
    assert_eq!(
        report_jailer.isolation_mode,
        Some(ma_cli::cli::init::ServiceIsolationMode::Jailer)
    );
    assert_eq!(
        report_jailer.service_binary.as_deref(),
        Some(Path::new("/opt/jail/micro-agents"))
    );
    let unit_jailer = fs::read_to_string(svc_jailer.join("micro-agents.service")).unwrap();
    assert!(
        unit_jailer.contains(&format!(
            "ExecStart=/opt/jail/micro-agents --config {} daemon",
            rt_jailer.join("runtime.toml").display()
        )),
        "unexpected ExecStart in jailer unit:\n{unit_jailer}"
    );
}

#[tokio::test]
async fn init_service_binary_xml_escapes_macos_plist_and_omits_when_no_service() {
    let tmp = TempDir::new().unwrap();

    let rt_macos = tmp.path().join("rt-macos");
    let svc_macos = tmp.path().join("svc-macos");
    let out_macos = run_cli_with_exit([
        "micro-agents",
        "--runtime-dir",
        rt_macos.to_str().unwrap(),
        "--json",
        "init",
        "--service",
        "--platform",
        "macos",
        "--service-binary",
        "/opt/R&D/<bin>/micro-agents",
        "--output-service-dir",
        svc_macos.to_str().unwrap(),
    ])
    .await
    .expect("macos init --service-binary should succeed");
    let report_macos: InitReport = serde_json::from_str(&out_macos).unwrap();
    assert_eq!(report_macos.isolation_mode, None);
    assert_eq!(
        report_macos.service_binary.as_deref(),
        Some(Path::new("/opt/R&D/<bin>/micro-agents"))
    );
    let plist = fs::read_to_string(svc_macos.join("io.micro-agents.daemon.plist")).unwrap();
    assert!(
        plist.contains("<string>/opt/R&amp;D/&lt;bin&gt;/micro-agents</string>"),
        "expected XML-escaped service binary in plist:\n{plist}"
    );

    // Without `--service`, `service_binary` is omitted from InitReport.
    let rt_nosvc = tmp.path().join("rt-nosvc");
    let out_nosvc = run_cli_with_exit([
        "micro-agents",
        "--runtime-dir",
        rt_nosvc.to_str().unwrap(),
        "--json",
        "init",
        "--platform",
        "linux",
        "--service-binary",
        "/opt/ma/bin/micro-agents",
    ])
    .await
    .expect("init without --service should accept --service-binary");
    let report_nosvc: InitReport = serde_json::from_str(&out_nosvc).unwrap();
    assert_eq!(report_nosvc.service_binary, None);
    assert_eq!(report_nosvc.service_files, Vec::<PathBuf>::new());
}

fn parse_runtime_config(path: &Path) -> RuntimeConfig {
    let raw = fs::read_to_string(path).unwrap();
    load_runtime_config(Some(&raw), &BTreeMap::new(), &ConfigOverrides::default())
        .expect("generated runtime.toml must parse")
}

#[tokio::test]
async fn init_jailer_chroot_base_dir_writes_new_and_forced_config_and_unit() {
    let tmp = TempDir::new().unwrap();
    let rt1 = tmp.path().join("rt1");
    let svc1 = tmp.path().join("svc1");
    let out1 = run_cli_with_exit([
        "micro-agents",
        "--runtime-dir",
        rt1.to_str().unwrap(),
        "--json",
        "init",
        "--service",
        "--platform",
        "linux",
        "--isolation-mode",
        "jailer",
        "--jailer-chroot-base-dir",
        "/var/lib/ma-jailer",
        "--output-service-dir",
        svc1.to_str().unwrap(),
    ])
    .await
    .expect("jailer init with --jailer-chroot-base-dir should succeed");
    let report1: InitReport = serde_json::from_str(&out1).unwrap();
    assert!(report1.runtime_toml_written);
    assert_eq!(
        report1.jailer_chroot_base_dir.as_deref(),
        Some(Path::new("/var/lib/ma-jailer"))
    );

    let cfg1 = parse_runtime_config(&report1.runtime_toml_path);
    assert_eq!(
        cfg1.vmm.jailer.chroot_base_dir,
        PathBuf::from("/var/lib/ma-jailer")
    );
    let unit1 = fs::read_to_string(svc1.join("micro-agents.service")).unwrap();
    assert!(
        unit1.contains("-/var/lib/ma-jailer"),
        "expected custom chroot_base_dir in jailer unit:\n{unit1}"
    );

    // `--force` overwrites existing `runtime.toml` with the new `--jailer-chroot-base-dir`.
    let out3 = run_cli_with_exit([
        "micro-agents",
        "--config",
        report1.runtime_toml_path.to_str().unwrap(),
        "--runtime-dir",
        rt1.to_str().unwrap(),
        "--json",
        "init",
        "--platform",
        "linux",
        "--isolation-mode",
        "jailer",
        "--jailer-chroot-base-dir",
        "/var/lib/forced-jailer",
        "--force",
    ])
    .await
    .expect("init --force should overwrite runtime.toml");
    let report3: InitReport = serde_json::from_str(&out3).unwrap();
    assert!(report3.runtime_toml_written);
    let cfg3 = parse_runtime_config(&report1.runtime_toml_path);
    assert_eq!(
        cfg3.vmm.jailer.chroot_base_dir,
        PathBuf::from("/var/lib/forced-jailer")
    );
}

#[tokio::test]
async fn init_jailer_chroot_base_dir_preserves_existing_config_without_force() {
    let tmp = TempDir::new().unwrap();
    let rt1 = tmp.path().join("rt1");
    let cfg_path = tmp.path().join("runtime.toml");
    let custom_toml = format!(
        "schema_version = \"v1\"\nruntime_dir = {:?}\n\n[vmm]\nisolation_mode = \"jailer\"\n[vmm.jailer]\nchroot_base_dir = \"/srv/original-jailer\"\n",
        rt1.display().to_string()
    );
    fs::write(&cfg_path, &custom_toml).unwrap();

    let svc2 = tmp.path().join("svc2");
    let out2 = run_cli_with_exit([
        "micro-agents",
        "--config",
        cfg_path.to_str().unwrap(),
        "--json",
        "init",
        "--service",
        "--platform",
        "linux",
        "--jailer-chroot-base-dir",
        "/var/lib/override-jailer",
        "--output-service-dir",
        svc2.to_str().unwrap(),
    ])
    .await
    .expect("init without --force should preserve existing config and update unit");
    let report2: InitReport = serde_json::from_str(&out2).unwrap();
    assert!(!report2.runtime_toml_written);
    assert_eq!(
        fs::read_to_string(&cfg_path).unwrap(),
        custom_toml,
        "existing runtime.toml must remain untouched without --force"
    );
    assert_eq!(
        report2.jailer_chroot_base_dir.as_deref(),
        Some(Path::new("/var/lib/override-jailer"))
    );
    let unit2 = fs::read_to_string(svc2.join("micro-agents.service")).unwrap();
    assert!(
        unit2.contains("-/var/lib/override-jailer"),
        "expected override chroot_base_dir in unit:\n{unit2}"
    );
    assert!(
        report2
            .next_steps
            .iter()
            .any(|step| step.contains("preserved") && step.contains("chroot_base_dir")),
        "expected preservation note in next_steps: {:?}",
        report2.next_steps
    );
}

#[tokio::test]
async fn init_master_key_file_sets_load_credential_in_direct_service_and_config_without_service() {
    let tmp = TempDir::new().unwrap();

    // 1. Linux `direct` + `--service`: `LoadCredential=`, `secrets.master_key_file` unset.
    let rt_direct_svc = tmp.path().join("rt-direct-svc");
    let svc_direct = tmp.path().join("svc-direct");
    let out_direct_svc = run_cli_with_exit([
        "micro-agents",
        "--runtime-dir",
        rt_direct_svc.to_str().unwrap(),
        "--json",
        "init",
        "--service",
        "--platform",
        "linux",
        "--master-key-file",
        "/etc/ma/direct.key",
        "--output-service-dir",
        svc_direct.to_str().unwrap(),
    ])
    .await
    .expect("direct --service --master-key-file should succeed");
    let rep_direct_svc: InitReport = serde_json::from_str(&out_direct_svc).unwrap();
    let cfg_direct_svc = parse_runtime_config(&rep_direct_svc.runtime_toml_path);
    assert_eq!(cfg_direct_svc.secrets.master_key_file, None);
    let unit_direct = fs::read_to_string(svc_direct.join("micro-agents.service")).unwrap();
    assert!(
        unit_direct.contains("LoadCredential=master.key:/etc/ma/direct.key"),
        "expected custom LoadCredential= in direct unit:\n{unit_direct}"
    );

    // 2. Linux `direct` without `--service`: writes `secrets.master_key_file`.
    let rt_direct_nosvc = tmp.path().join("rt-direct-nosvc");
    let out_direct_nosvc = run_cli_with_exit([
        "micro-agents",
        "--runtime-dir",
        rt_direct_nosvc.to_str().unwrap(),
        "--json",
        "init",
        "--platform",
        "linux",
        "--master-key-file",
        "/etc/ma/nosvc.key",
    ])
    .await
    .expect("direct without --service --master-key-file should succeed");
    let rep_direct_nosvc: InitReport = serde_json::from_str(&out_direct_nosvc).unwrap();
    let cfg_direct_nosvc = parse_runtime_config(&rep_direct_nosvc.runtime_toml_path);
    assert_eq!(
        cfg_direct_nosvc.secrets.master_key_file,
        Some(PathBuf::from("/etc/ma/nosvc.key"))
    );
}

#[tokio::test]
async fn init_master_key_file_writes_config_for_jailer_and_macos_and_preserves_existing() {
    let tmp = TempDir::new().unwrap();

    // 1. Linux `jailer` + `--service`: sets `secrets.master_key_file`, omits `LoadCredential=`.
    let rt_jailer = tmp.path().join("rt-jailer");
    let svc_jailer = tmp.path().join("svc-jailer");
    let out_jailer = run_cli_with_exit([
        "micro-agents",
        "--runtime-dir",
        rt_jailer.to_str().unwrap(),
        "--json",
        "init",
        "--service",
        "--platform",
        "linux",
        "--isolation-mode",
        "jailer",
        "--master-key-file",
        "/etc/ma/jailer.key",
        "--output-service-dir",
        svc_jailer.to_str().unwrap(),
    ])
    .await
    .expect("jailer --service --master-key-file should succeed");
    let rep_jailer: InitReport = serde_json::from_str(&out_jailer).unwrap();
    let cfg_jailer = parse_runtime_config(&rep_jailer.runtime_toml_path);
    assert_eq!(
        cfg_jailer.secrets.master_key_file,
        Some(PathBuf::from("/etc/ma/jailer.key"))
    );
    let unit_jailer = fs::read_to_string(svc_jailer.join("micro-agents.service")).unwrap();
    assert!(!unit_jailer.contains("LoadCredential="));

    // 2. macOS + `--master-key-file`: sets `secrets.master_key_file`.
    let rt_macos = tmp.path().join("rt-macos");
    let out_macos = run_cli_with_exit([
        "micro-agents",
        "--runtime-dir",
        rt_macos.to_str().unwrap(),
        "--json",
        "init",
        "--service",
        "--platform",
        "macos",
        "--master-key-file",
        "/Users/test/.config/micro-agents/master.key",
    ])
    .await
    .expect("macos --master-key-file should succeed");
    let rep_macos: InitReport = serde_json::from_str(&out_macos).unwrap();
    let cfg_macos = parse_runtime_config(&rep_macos.runtime_toml_path);
    assert_eq!(
        cfg_macos.secrets.master_key_file,
        Some(PathBuf::from("/Users/test/.config/micro-agents/master.key"))
    );

    // 3. Existing `runtime.toml` without `--force` preserves config and emits preservation note.
    let before_jailer = fs::read_to_string(&rep_jailer.runtime_toml_path).unwrap();
    let out_preserved = run_cli_with_exit([
        "micro-agents",
        "--config",
        rep_jailer.runtime_toml_path.to_str().unwrap(),
        "--json",
        "init",
        "--platform",
        "linux",
        "--master-key-file",
        "/etc/ma/new-ignored.key",
    ])
    .await
    .expect("existing config without --force must succeed");
    let rep_preserved: InitReport = serde_json::from_str(&out_preserved).unwrap();
    assert!(!rep_preserved.runtime_toml_written);
    assert_eq!(
        fs::read_to_string(&rep_jailer.runtime_toml_path).unwrap(),
        before_jailer
    );
    assert!(
        rep_preserved
            .next_steps
            .iter()
            .any(|step| step.contains("preserved") && step.contains("master_key_file")),
        "expected preservation note for master_key_file: {:?}",
        rep_preserved.next_steps
    );
}

#[derive(Default)]
struct FakeInitProbe {
    users: BTreeSet<String>,
    dirs: BTreeSet<PathBuf>,
    files: BTreeSet<PathBuf>,
    has_delegated_cgroup: bool,
}

impl ma_cli::cli::init::InitHostProbe for FakeInitProbe {
    fn user_exists(&self, username: &str) -> bool {
        self.users.contains(username)
    }

    fn dir_exists(&self, path: &Path) -> bool {
        self.dirs.contains(path)
    }

    fn file_exists(&self, path: &Path) -> bool {
        self.files.contains(path)
    }

    fn has_delegated_cgroup_root(&self) -> bool {
        self.has_delegated_cgroup
    }
}

#[tokio::test]
async fn init_emits_tailored_post_init_steps_for_linux_direct() {
    use ma_cli::cli::init::{
        InitArgs, ServiceIsolationMode, format_init_report, initialize_host_with_probe,
    };

    let tmp = TempDir::new().unwrap();
    let rt_direct = tmp.path().join("rt-direct");
    let svc_direct = tmp.path().join("svc-direct");
    let empty_probe = FakeInitProbe::default();
    let direct_args = InitArgs {
        service: true,
        platform: Some(TargetPlatform::Linux),
        isolation_mode: Some(ServiceIsolationMode::Direct),
        master_key_file: Some(PathBuf::from("/etc/micro-agents/direct.key")),
        output_service_dir: Some(svc_direct),
        ..Default::default()
    };
    let rep_direct = initialize_host_with_probe(&direct_args, None, Some(&rt_direct), &empty_probe)
        .await
        .unwrap();
    let direct_joined = rep_direct.next_steps.join("\n");
    assert!(
        direct_joined.contains(
            "sudo useradd --system --no-create-home --shell /usr/sbin/nologin -G kvm micro-agents"
        ),
        "missing useradd step:\n{direct_joined}"
    );
    assert!(
        direct_joined.contains("openssl rand -hex 32")
            && direct_joined.contains("/etc/micro-agents/direct.key")
            && direct_joined.contains("0400")
            && direct_joined.contains("root:root"),
        "missing LoadCredential master key step:\n{direct_joined}"
    );
    assert!(
        direct_joined.contains("/etc/systemd/system/micro-agents.service")
            && direct_joined.contains("sudo systemctl daemon-reload")
            && direct_joined.contains("sudo systemctl enable --now micro-agents.service"),
        "missing systemd install/start step:\n{direct_joined}"
    );
    let human_direct = format_init_report(&rep_direct);
    assert!(human_direct.contains("Next steps:\n  1. "));

    // When user and LoadCredential key exist on host, `useradd` and key generation are skipped.
    let mut ready_direct_probe = FakeInitProbe::default();
    ready_direct_probe.users.insert("micro-agents".to_owned());
    ready_direct_probe
        .files
        .insert(PathBuf::from("/etc/micro-agents/direct.key"));
    let rep_direct_ready =
        initialize_host_with_probe(&direct_args, None, Some(&rt_direct), &ready_direct_probe)
            .await
            .unwrap();
    let direct_ready_joined = rep_direct_ready.next_steps.join("\n");
    assert!(!direct_ready_joined.contains("useradd"));
    assert!(!direct_ready_joined.contains("openssl rand"));
    assert!(direct_ready_joined.contains("systemctl enable --now"));
}

#[tokio::test]
async fn init_emits_tailored_post_init_steps_for_linux_jailer() {
    use ma_cli::cli::init::{InitArgs, ServiceIsolationMode, initialize_host_with_probe};

    let tmp = TempDir::new().unwrap();
    let rt_jailer = tmp.path().join("rt-jailer");
    let svc_jailer = tmp.path().join("svc-jailer");
    let empty_probe = FakeInitProbe::default();
    let jailer_args = InitArgs {
        service: true,
        platform: Some(TargetPlatform::Linux),
        isolation_mode: Some(ServiceIsolationMode::Jailer),
        jailer_chroot_base_dir: Some(PathBuf::from("/srv/custom-jailer")),
        master_key_file: Some(PathBuf::from("/home/ops/master.key")),
        output_service_dir: Some(svc_jailer),
        ..Default::default()
    };
    let rep_jailer = initialize_host_with_probe(&jailer_args, None, Some(&rt_jailer), &empty_probe)
        .await
        .unwrap();
    let jailer_joined = rep_jailer.next_steps.join("\n");
    assert!(
        jailer_joined.contains(
            "sudo useradd --system --no-create-home --shell /usr/sbin/nologin -G kvm micro-agents"
        ),
        "missing jailer daemon_user useradd:\n{jailer_joined}"
    );
    assert!(
        jailer_joined
            .contains("sudo mkdir -p /srv/custom-jailer && sudo chmod 0755 /srv/custom-jailer"),
        "missing chroot_base_dir mkdir/chmod:\n{jailer_joined}"
    );
    assert!(
        jailer_joined.contains("ProtectHome=yes")
            && jailer_joined.contains("/home/ops/master.key")
            && jailer_joined.contains("0400")
            && jailer_joined.contains("micro-agents"),
        "missing jailer master key / ProtectHome warning:\n{jailer_joined}"
    );
    assert!(jailer_joined.contains("sudo systemctl enable --now micro-agents.service"));

    // Jailer without --master-key-file suggests /etc/micro-agents/master.key + config set.
    let rt_jailer_nokey = tmp.path().join("rt-jailer-nokey");
    let jailer_nokey_args = InitArgs {
        service: false,
        platform: Some(TargetPlatform::Linux),
        isolation_mode: Some(ServiceIsolationMode::Jailer),
        ..Default::default()
    };
    let mut partial_jailer_probe = FakeInitProbe::default();
    partial_jailer_probe.users.insert("micro-agents".to_owned());
    partial_jailer_probe
        .dirs
        .insert(PathBuf::from("/srv/jailer"));
    let rep_jailer_nokey = initialize_host_with_probe(
        &jailer_nokey_args,
        None,
        Some(&rt_jailer_nokey),
        &partial_jailer_probe,
    )
    .await
    .unwrap();
    let nokey_joined = rep_jailer_nokey.next_steps.join("\n");
    assert!(!nokey_joined.contains("useradd"));
    assert!(!nokey_joined.contains("mkdir -p /srv/jailer"));
    assert!(
        nokey_joined.contains("/etc/micro-agents/master.key")
            && nokey_joined.contains("config set secrets.master_key_file")
            && nokey_joined.contains("ProtectHome=yes"),
        "expected unset master key suggestion for jailer:\n{nokey_joined}"
    );
}

#[tokio::test]
async fn init_emits_tailored_post_init_steps_for_macos_and_parses_legacy_report_json() {
    use ma_cli::cli::init::{InitArgs, initialize_host_with_probe};

    let tmp = TempDir::new().unwrap();
    let rt_macos = tmp.path().join("rt-macos");
    let svc_macos = tmp.path().join("svc-macos");
    let empty_probe = FakeInitProbe::default();
    let macos_args = InitArgs {
        service: true,
        platform: Some(TargetPlatform::Macos),
        output_service_dir: Some(svc_macos),
        ..Default::default()
    };
    let rep_macos = initialize_host_with_probe(&macos_args, None, Some(&rt_macos), &empty_probe)
        .await
        .unwrap();
    let macos_joined = rep_macos.next_steps.join("\n");
    assert!(!macos_joined.contains("useradd"));
    assert!(!macos_joined.contains("chroot"));
    assert!(
        macos_joined.contains("MICRO_AGENTS_MASTER_KEY")
            && macos_joined.contains("secrets.master_key_file"),
        "expected macOS master key guidance:\n{macos_joined}"
    );
    assert!(
        macos_joined.contains("~/Library/LaunchAgents/io.micro-agents.daemon.plist")
            && macos_joined.contains("launchctl bootstrap gui/$(id -u)"),
        "expected macOS launchctl bootstrap step:\n{macos_joined}"
    );

    // Legacy InitReport JSON without new fields still deserializes cleanly.
    let legacy_json = serde_json::json!({
        "runtime_dir": "/tmp/rt",
        "platform": "linux",
        "created_dirs": ["state"],
        "runtime_toml_path": "/tmp/rt/runtime.toml",
        "runtime_toml_written": true,
        "installed_assets": [],
        "service_files": []
    });
    let decoded: InitReport = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(decoded.isolation_mode, None);
    assert_eq!(decoded.service_binary, None);
    assert_eq!(decoded.jailer_chroot_base_dir, None);
    assert_eq!(decoded.next_steps, Vec::<String>::new());
}

#[tokio::test]
async fn init_direct_without_service_emits_cgroup_guidance_when_undelegated() {
    use ma_cli::cli::init::{InitArgs, ServiceIsolationMode, initialize_host_with_probe};

    let tmp = TempDir::new().unwrap();
    let rt = tmp.path().join("rt-direct-cgroup");
    let args = InitArgs {
        service: false,
        platform: Some(TargetPlatform::Linux),
        isolation_mode: Some(ServiceIsolationMode::Direct),
        ..Default::default()
    };

    let undelegated = FakeInitProbe::default();
    let rep_undelegated = initialize_host_with_probe(&args, None, Some(&rt), &undelegated)
        .await
        .unwrap();
    let joined_undelegated = rep_undelegated.next_steps.join("\n");
    assert!(
        joined_undelegated.contains("systemd-run --user --scope")
            && joined_undelegated.contains("user@.service")
            && joined_undelegated.contains("Delegate=yes"),
        "expected delegated cgroup v2 guidance:\n{joined_undelegated}"
    );

    let delegated = FakeInitProbe {
        has_delegated_cgroup: true,
        ..Default::default()
    };
    let rep_delegated = initialize_host_with_probe(&args, None, Some(&rt), &delegated)
        .await
        .unwrap();
    let joined_delegated = rep_delegated.next_steps.join("\n");
    assert!(
        !joined_delegated.contains("systemd-run --user --scope"),
        "cgroup guidance should be omitted when delegated root exists:\n{joined_delegated}"
    );
}
