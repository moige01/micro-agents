//! `micro-agents doctor` pre-flight host diagnostics, WSL 2 KVM/DrvFs checks, asset checksum
//! verification, and actionable remediation reporting.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use clap::Args;
use ma_core::config::{
    ConfigOverrides, RuntimeConfig, load_runtime_config, validate_jailer_daemon_uid,
    validate_runtime_dir_not_drvfs,
};
use ma_vmm::firecracker::isolation::{DEFAULT_KVM_DEVICE_PATH, format_kvm_error_message};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cli::context::{CliError, OutputStyle};
use crate::cli::init::{ASSET_CHECKSUMS_FILENAME, AssetChecksumsFile, TargetPlatform};
use crate::server::listeners::validate_operator_http_bind;

/// Arguments for `micro-agents doctor`.
#[derive(Debug, Clone, Args)]
pub struct DoctorArgs {
    /// Override target platform (`linux` or `macos`; defaults to host OS).
    #[arg(long, value_enum)]
    pub platform: Option<TargetPlatform>,
    /// Override path to the KVM device checked on Linux/WSL 2 (defaults to `/dev/kvm`).
    #[arg(long)]
    pub kvm_device: Option<PathBuf>,
}

/// Outcome of probing `/dev/kvm` on the target host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KvmProbeResult {
    /// `/dev/kvm` exists and is readable/writable by the current user.
    Available,
    /// `/dev/kvm` does not exist.
    NotFound(String),
    /// `/dev/kvm` exists but lacks read/write permissions for the current user.
    PermissionDenied(String),
    /// Another I/O or platform error occurred while probing KVM.
    Error(String),
    /// Host OS does not use `/dev/kvm` (for example macOS Virtualization.framework).
    NotApplicable(String),
}

/// Injectable host-environment seam enabling deterministic cross-platform `doctor` tests.
pub trait DoctorEnvironment: Send + Sync {
    /// Target host operating system.
    fn platform(&self) -> TargetPlatform;
    /// Returns `true` when running inside Windows Subsystem for Linux (WSL 2).
    fn is_wsl(&self) -> bool;
    /// Probes `/dev/kvm` (or `kvm_path`) availability and read/write permissions.
    fn probe_kvm(&self, kvm_path: &Path) -> KvmProbeResult;
    /// Searches `PATH` for a required or optional binary (`git`, `git-lfs`, `mke2fs`).
    fn find_binary(&self, name: &str) -> Option<PathBuf>;
    /// Detects a writable delegated `cgroup v2` root directory on Linux.
    fn delegated_cgroup_root(&self) -> Option<PathBuf>;
    /// Environment variables applied to `runtime.toml` as `MICRO_AGENTS__*` overrides, as the
    /// daemon applies them; defaults to the process environment.
    fn config_env_vars(&self) -> BTreeMap<String, String> {
        std::env::vars().collect()
    }
    /// Resolves an OS user name to its numeric UID on Linux.
    fn lookup_user_uid(&self, _username: &str) -> Option<u32> {
        None
    }
    /// Resolves an OS group name to its numeric GID on Linux.
    fn lookup_group_gid(&self, _groupname: &str) -> Option<u32> {
        None
    }
    /// Returns `true` when `path` exists as an executable regular file.
    fn file_is_executable(&self, path: &Path) -> bool {
        path.is_file()
    }
    /// Returns `true` when `path` exists as a directory.
    fn dir_exists(&self, path: &Path) -> bool {
        path.is_dir()
    }
}

/// Real host [`DoctorEnvironment`] backed by `ma_vmm`, `ma_core`, and `which`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemDoctorEnvironment {
    platform_override: Option<TargetPlatform>,
}

impl SystemDoctorEnvironment {
    /// Creates a [`SystemDoctorEnvironment`] with an optional platform override.
    #[must_use]
    pub const fn new(platform_override: Option<TargetPlatform>) -> Self {
        Self { platform_override }
    }
}

impl DoctorEnvironment for SystemDoctorEnvironment {
    fn platform(&self) -> TargetPlatform {
        self.platform_override
            .unwrap_or_else(TargetPlatform::host_default)
    }

    fn is_wsl(&self) -> bool {
        ma_core::config::detect_wsl()
    }

    fn probe_kvm(&self, kvm_path: &Path) -> KvmProbeResult {
        if self.platform() == TargetPlatform::Macos {
            return KvmProbeResult::NotApplicable(
                "macOS uses Virtualization.framework (vz) instead of /dev/kvm".to_owned(),
            );
        }
        #[cfg(target_os = "linux")]
        {
            use std::fs::OpenOptions;
            match OpenOptions::new().read(true).write(true).open(kvm_path) {
                Ok(_) => KvmProbeResult::Available,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    KvmProbeResult::NotFound(err.to_string())
                }
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                    KvmProbeResult::PermissionDenied(err.to_string())
                }
                Err(err) => KvmProbeResult::Error(err.to_string()),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            match ma_vmm::firecracker::isolation::check_kvm_device(kvm_path) {
                Ok(()) => KvmProbeResult::Available,
                Err(err) => KvmProbeResult::NotApplicable(err.to_string()),
            }
        }
    }

    fn find_binary(&self, name: &str) -> Option<PathBuf> {
        which::which(name).ok()
    }

    fn delegated_cgroup_root(&self) -> Option<PathBuf> {
        ma_vmm::firecracker::cgroup::detect_delegated_cgroup_root()
    }

    fn lookup_user_uid(&self, username: &str) -> Option<u32> {
        #[cfg(target_os = "linux")]
        {
            crate::cli::privilege::lookup_user_uid(username)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = username;
            None
        }
    }

    fn lookup_group_gid(&self, groupname: &str) -> Option<u32> {
        #[cfg(target_os = "linux")]
        {
            crate::cli::privilege::lookup_group_gid(groupname)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = groupname;
            None
        }
    }

    fn file_is_executable(&self, path: &Path) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            path.is_file() && fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
        }
        #[cfg(not(unix))]
        {
            path.is_file()
        }
    }
}

/// Severity outcome of an individual pre-flight diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// Check passed with no issues.
    Pass,
    /// Non-fatal warning or optional tool missing.
    Warn,
    /// Fatal pre-flight failure requiring operator action.
    Fail,
}

/// Single diagnostic check item within [`DoctorReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    /// Stable machine-readable check identifier (for example `kvm`, `runtime_dir_drvfs`).
    pub id: String,
    /// Check outcome (`pass`, `warn`, or `fail`).
    pub status: CheckStatus,
    /// Concise human-readable status summary.
    pub summary: String,
    /// Optional actionable remediation instructions when `status` is `warn` or `fail`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Full structured diagnostic report emitted by `micro-agents doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    /// `true` when zero checks failed (`exit_code == 0`).
    pub healthy: bool,
    /// Semantic process exit code (`0` healthy, `1` host/asset failure, `2` config/policy error).
    pub exit_code: u8,
    /// Evaluated target platform.
    pub platform: TargetPlatform,
    /// Whether WSL 2 mode was detected.
    pub is_wsl: bool,
    /// Ordered list of pre-flight check outcomes.
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    /// Looks up a check by its stable identifier.
    #[must_use]
    pub fn check(&self, id: &str) -> Option<&DoctorCheck> {
        self.checks.iter().find(|c| c.id == id)
    }
}

/// Runs all `micro-agents doctor` pre-flight checks against `env` and returns a [`DoctorReport`].
#[must_use]
pub fn run_doctor(
    env: &dyn DoctorEnvironment,
    config_path: Option<&Path>,
    runtime_dir_override: Option<&Path>,
    kvm_device_override: Option<&Path>,
) -> DoctorReport {
    let platform = env.platform();
    let is_wsl = env.is_wsl();
    let mut checks = Vec::with_capacity(8);

    let (config, config_check) =
        check_runtime_config(config_path, runtime_dir_override, &env.config_env_vars());
    checks.push(config_check);

    checks.push(check_drvfs(&config.runtime_dir, is_wsl));

    let kvm_path = kvm_device_override.unwrap_or_else(|| Path::new(DEFAULT_KVM_DEVICE_PATH));
    checks.push(check_kvm(
        env,
        &config.vmm.backend,
        kvm_path,
        platform,
        is_wsl,
    ));
    checks.push(check_cgroup_v2(env, platform));
    checks.push(check_git_tool(env));
    checks.push(check_git_lfs_tool(env));
    checks.push(check_mke2fs_tool(env, platform));
    checks.push(check_asset_checksums(&config.runtime_dir));
    checks.push(check_operator_http_bind(&config));
    if platform == TargetPlatform::Linux
        && config.vmm.backend == "firecracker"
        && config.vmm.isolation_mode.eq_ignore_ascii_case("jailer")
    {
        checks.push(check_jailer_binary(env, &config.runtime_dir));
        checks.push(check_jailer_daemon_user(env, &config));
        checks.push(check_jailer_uid_range(&config));
        checks.push(check_jailer_chroot_base_dir(env, &config));
    }

    let has_operational_fail = checks.iter().any(|c| {
        c.status == CheckStatus::Fail
            && !matches!(
                c.id.as_str(),
                "runtime_config" | "runtime_dir_drvfs" | "operator_http_bind" | "jailer.uid_range"
            )
    });
    let has_config_fail = checks.iter().any(|c| {
        c.status == CheckStatus::Fail
            && matches!(
                c.id.as_str(),
                "runtime_config" | "runtime_dir_drvfs" | "operator_http_bind" | "jailer.uid_range"
            )
    });

    let (healthy, exit_code) = if has_operational_fail {
        (false, 1)
    } else if has_config_fail {
        (false, 2)
    } else {
        (true, 0)
    };

    DoctorReport {
        healthy,
        exit_code,
        platform,
        is_wsl,
        checks,
    }
}

fn check_runtime_config(
    config_path: Option<&Path>,
    runtime_dir_override: Option<&Path>,
    env_vars: &BTreeMap<String, String>,
) -> (RuntimeConfig, DoctorCheck) {
    let default_runtime_dir = runtime_dir_override
        .map_or_else(|| RuntimeConfig::default().runtime_dir, Path::to_path_buf);
    let candidate = config_path.map_or_else(
        || default_runtime_dir.join("runtime.toml"),
        Path::to_path_buf,
    );

    let overrides = ConfigOverrides {
        runtime_dir: runtime_dir_override.map(Path::to_path_buf),
        ..ConfigOverrides::default()
    };

    if !candidate.exists() {
        let mut fallback = RuntimeConfig {
            runtime_dir: default_runtime_dir,
            ..RuntimeConfig::default()
        };
        if let Some(rt) = runtime_dir_override {
            fallback.runtime_dir = rt.to_path_buf();
        }
        if config_path.is_some() {
            return (
                fallback,
                DoctorCheck {
                    id: "runtime_config".to_owned(),
                    status: CheckStatus::Fail,
                    summary: format!("config file '{}' does not exist", candidate.display()),
                    remediation: Some(
                        "Run `micro-agents init` or pass a valid `--config <path>` file."
                            .to_owned(),
                    ),
                },
            );
        }
        return (
            fallback,
            DoctorCheck {
                id: "runtime_config".to_owned(),
                status: CheckStatus::Warn,
                summary: format!(
                    "no runtime.toml found at '{}'; evaluated defaults",
                    candidate.display()
                ),
                remediation: Some(
                    "Run `micro-agents init` to create a starter runtime.toml.".to_owned(),
                ),
            },
        );
    }

    let raw = match fs::read_to_string(&candidate) {
        Ok(content) => content,
        Err(err) => {
            let fallback = RuntimeConfig {
                runtime_dir: default_runtime_dir,
                ..RuntimeConfig::default()
            };
            return (
                fallback,
                DoctorCheck {
                    id: "runtime_config".to_owned(),
                    status: CheckStatus::Fail,
                    summary: format!("failed reading '{}': {err}", candidate.display()),
                    remediation: Some("Verify file permissions on runtime.toml.".to_owned()),
                },
            );
        }
    };

    match load_runtime_config(Some(&raw), env_vars, &overrides) {
        Ok(cfg) => (
            cfg,
            DoctorCheck {
                id: "runtime_config".to_owned(),
                status: CheckStatus::Pass,
                summary: format!("runtime.toml '{}' is valid", candidate.display()),
                remediation: None,
            },
        ),
        Err(err) => {
            let fallback = RuntimeConfig {
                runtime_dir: default_runtime_dir,
                ..RuntimeConfig::default()
            };
            (
                fallback,
                DoctorCheck {
                    id: "runtime_config".to_owned(),
                    status: CheckStatus::Fail,
                    summary: err.to_string(),
                    remediation: Some(
                        "Fix invalid or unknown fields in runtime.toml (validate via `micro-agents validate --config <file>`)."
                            .to_owned(),
                    ),
                },
            )
        }
    }
}

fn check_drvfs(runtime_dir: &Path, is_wsl: bool) -> DoctorCheck {
    match validate_runtime_dir_not_drvfs(runtime_dir, is_wsl) {
        Ok(()) => DoctorCheck {
            id: "runtime_dir_drvfs".to_owned(),
            status: CheckStatus::Pass,
            summary: format!(
                "runtime_dir '{}' is not on a WSL 2 Windows DrvFs mount",
                runtime_dir.display()
            ),
            remediation: None,
        },
        Err(err) => DoctorCheck {
            id: "runtime_dir_drvfs".to_owned(),
            status: CheckStatus::Fail,
            summary: err.to_string(),
            remediation: Some(
                "Move runtime_dir to a native Linux ext4 filesystem such as /var/lib/micro-agents or ~/.local/share/micro-agents."
                    .to_owned(),
            ),
        },
    }
}

fn check_kvm(
    env: &dyn DoctorEnvironment,
    backend: &str,
    kvm_path: &Path,
    platform: TargetPlatform,
    is_wsl: bool,
) -> DoctorCheck {
    if backend == "fake" {
        return DoctorCheck {
            id: "kvm".to_owned(),
            status: CheckStatus::Pass,
            summary: "fake VMM backend configured; /dev/kvm not required".to_owned(),
            remediation: None,
        };
    }
    if platform == TargetPlatform::Macos {
        return DoctorCheck {
            id: "kvm".to_owned(),
            status: CheckStatus::Pass,
            summary: "macOS uses Virtualization.framework (vz); /dev/kvm not applicable".to_owned(),
            remediation: None,
        };
    }

    match env.probe_kvm(kvm_path) {
        KvmProbeResult::Available => DoctorCheck {
            id: "kvm".to_owned(),
            status: CheckStatus::Pass,
            summary: format!("{} is available and readable/writable", kvm_path.display()),
            remediation: None,
        },
        KvmProbeResult::NotFound(detail) => {
            let io_err = io::Error::new(io::ErrorKind::NotFound, detail);
            let msg = format_kvm_error_message(kvm_path, &io_err, is_wsl);
            DoctorCheck {
                id: "kvm".to_owned(),
                status: CheckStatus::Fail,
                summary: format!("{} not found", kvm_path.display()),
                remediation: Some(msg),
            }
        }
        KvmProbeResult::PermissionDenied(detail) => {
            let io_err = io::Error::new(io::ErrorKind::PermissionDenied, detail);
            let msg = format_kvm_error_message(kvm_path, &io_err, is_wsl);
            DoctorCheck {
                id: "kvm".to_owned(),
                status: CheckStatus::Fail,
                summary: format!("{} permission denied", kvm_path.display()),
                remediation: Some(msg),
            }
        }
        KvmProbeResult::Error(detail) => {
            let io_err = io::Error::other(detail);
            let msg = format_kvm_error_message(kvm_path, &io_err, is_wsl);
            DoctorCheck {
                id: "kvm".to_owned(),
                status: CheckStatus::Fail,
                summary: format!("failed opening {}", kvm_path.display()),
                remediation: Some(msg),
            }
        }
        KvmProbeResult::NotApplicable(detail) => DoctorCheck {
            id: "kvm".to_owned(),
            status: CheckStatus::Warn,
            summary: detail,
            remediation: Some(
                "Run on Linux/WSL 2 for Firecracker or use `--backend fake` for local development."
                    .to_owned(),
            ),
        },
    }
}

fn check_cgroup_v2(env: &dyn DoctorEnvironment, platform: TargetPlatform) -> DoctorCheck {
    if platform == TargetPlatform::Macos {
        return DoctorCheck {
            id: "cgroup_v2".to_owned(),
            status: CheckStatus::Pass,
            summary: "cgroup v2 not applicable on macOS".to_owned(),
            remediation: None,
        };
    }
    match env.delegated_cgroup_root() {
        Some(root) => DoctorCheck {
            id: "cgroup_v2".to_owned(),
            status: CheckStatus::Pass,
            summary: format!("delegated cgroup v2 root writable at '{}'", root.display()),
            remediation: None,
        },
        None => DoctorCheck {
            id: "cgroup_v2".to_owned(),
            status: CheckStatus::Warn,
            summary: "no writable delegated cgroup v2 root detected".to_owned(),
            remediation: Some(
                "Run under a delegated systemd unit (`Delegate=yes` and `DelegateSubgroup=daemon` via `micro-agents init --service`), or launch interactive/dev sessions inside `systemd-run --user --scope -- micro-agents ...` with user@.service delegation."
                    .to_owned(),
            ),
        },
    }
}

fn check_git_tool(env: &dyn DoctorEnvironment) -> DoctorCheck {
    match env.find_binary("git") {
        Some(path) => DoctorCheck {
            id: "tools.git".to_owned(),
            status: CheckStatus::Pass,
            summary: format!("git found at '{}'", path.display()),
            remediation: None,
        },
        None => DoctorCheck {
            id: "tools.git".to_owned(),
            status: CheckStatus::Fail,
            summary: "required `git` binary not found in PATH".to_owned(),
            remediation: Some(
                "Install Git (for example `sudo apt install git` or `brew install git`)."
                    .to_owned(),
            ),
        },
    }
}

fn check_git_lfs_tool(env: &dyn DoctorEnvironment) -> DoctorCheck {
    match env.find_binary("git-lfs") {
        Some(path) => DoctorCheck {
            id: "tools.git_lfs".to_owned(),
            status: CheckStatus::Pass,
            summary: format!("optional git-lfs found at '{}'", path.display()),
            remediation: None,
        },
        None => DoctorCheck {
            id: "tools.git_lfs".to_owned(),
            status: CheckStatus::Warn,
            summary: "optional `git-lfs` binary not found in PATH".to_owned(),
            remediation: Some(
                "Install `git-lfs` only if Flows use Workspaces with `lfs: true`.".to_owned(),
            ),
        },
    }
}

fn check_mke2fs_tool(env: &dyn DoctorEnvironment, platform: TargetPlatform) -> DoctorCheck {
    match env.find_binary("mke2fs") {
        Some(path) => DoctorCheck {
            id: "tools.mke2fs".to_owned(),
            status: CheckStatus::Pass,
            summary: format!("mke2fs found at '{}'", path.display()),
            remediation: None,
        },
        None if platform == TargetPlatform::Linux => DoctorCheck {
            id: "tools.mke2fs".to_owned(),
            status: CheckStatus::Fail,
            summary: "required `mke2fs` binary not found in PATH".to_owned(),
            remediation: Some(
                "Install `e2fsprogs` (for example `sudo apt install e2fsprogs`) so host-staged ext4 Workspace and OCI rootfs images can be built."
                    .to_owned(),
            ),
        },
        None => DoctorCheck {
            id: "tools.mke2fs".to_owned(),
            status: CheckStatus::Warn,
            summary: "optional `mke2fs` binary not found in PATH; bundled archive builder will be used where applicable".to_owned(),
            remediation: Some(
                "Install `e2fsprogs` via Homebrew if ext4 block image creation is needed."
                    .to_owned(),
            ),
        },
    }
}

fn check_asset_checksums(runtime_dir: &Path) -> DoctorCheck {
    let assets_dir = runtime_dir.join("assets");
    let checksums_path = assets_dir.join(ASSET_CHECKSUMS_FILENAME);
    if !checksums_path.exists() {
        return DoctorCheck {
            id: "assets.checksums".to_owned(),
            status: CheckStatus::Warn,
            summary: format!(
                "no asset checksum manifest found at '{}'",
                checksums_path.display()
            ),
            remediation: Some(
                "Run `micro-agents init --assets-manifest <file>` to install and verify pinned guest/VMM assets."
                    .to_owned(),
            ),
        };
    }

    let raw = match fs::read_to_string(&checksums_path) {
        Ok(text) => text,
        Err(err) => {
            return DoctorCheck {
                id: "assets.checksums".to_owned(),
                status: CheckStatus::Fail,
                summary: format!("failed reading '{}': {err}", checksums_path.display()),
                remediation: Some(
                    "Verify permissions or re-run `micro-agents init --assets-manifest <file>`."
                        .to_owned(),
                ),
            };
        }
    };

    let manifest: AssetChecksumsFile = match serde_json::from_str(&raw) {
        Ok(parsed) => parsed,
        Err(err) => {
            return DoctorCheck {
                id: "assets.checksums".to_owned(),
                status: CheckStatus::Fail,
                summary: format!(
                    "malformed asset checksums manifest '{}': {err}",
                    checksums_path.display()
                ),
                remediation: Some(
                    "Re-run `micro-agents init --assets-manifest <file>` to regenerate checksums.json."
                        .to_owned(),
                ),
            };
        }
    };

    let mut problems = Vec::new();
    for (name, recorded) in &manifest.assets {
        let asset_path = assets_dir.join(name);
        match fs::read(&asset_path) {
            Ok(bytes) => {
                let actual = hex::encode(Sha256::digest(&bytes));
                let expected = recorded.sha256.to_ascii_lowercase();
                if actual != expected {
                    problems.push(format!(
                        "{name}: SHA-256 mismatch (expected {expected}, got {actual})"
                    ));
                }
            }
            Err(err) => {
                problems.push(format!("{name}: missing or unreadable ({err})"));
            }
        }
    }

    if !problems.is_empty() {
        return DoctorCheck {
            id: "assets.checksums".to_owned(),
            status: CheckStatus::Fail,
            summary: format!(
                "{} guest/VMM asset(s) failed SHA-256 verification: {}",
                problems.len(),
                problems.join("; ")
            ),
            remediation: Some(
                "Re-install verified guest/VMM assets via `micro-agents init --assets-manifest <file>`."
                    .to_owned(),
            ),
        };
    }

    DoctorCheck {
        id: "assets.checksums".to_owned(),
        status: CheckStatus::Pass,
        summary: format!(
            "verified {} pinned guest/VMM asset(s) against {}",
            manifest.assets.len(),
            checksums_path.display()
        ),
        remediation: None,
    }
}

fn check_operator_http_bind(config: &RuntimeConfig) -> DoctorCheck {
    match validate_operator_http_bind(&config.listeners.operator) {
        Ok(()) => DoctorCheck {
            id: "operator_http_bind".to_owned(),
            status: CheckStatus::Pass,
            summary: config
                .listeners
                .operator
                .http_bind
                .as_deref()
                .map_or_else(
                    || "Operator HTTP listener disabled (local UDS only)".to_owned(),
                    |bind| format!("Operator HTTP bind '{bind}' satisfies auth/TLS guards"),
                ),
            remediation: None,
        },
        Err(err) => DoctorCheck {
            id: "operator_http_bind".to_owned(),
            status: CheckStatus::Fail,
            summary: err.to_string(),
            remediation: Some(
                "Bind Operator HTTP to loopback (127.0.0.1) or configure `listeners.operator.tokens` plus TLS (`tls_cert_file` + `tls_key_file`) or `trust_proxy_tls = true`."
                    .to_owned(),
            ),
        },
    }
}

fn check_jailer_binary(env: &dyn DoctorEnvironment, runtime_dir: &Path) -> DoctorCheck {
    let jailer_path = runtime_dir.join("assets").join("jailer");
    if env.file_is_executable(&jailer_path) {
        DoctorCheck {
            id: "jailer.binary".to_owned(),
            status: CheckStatus::Pass,
            summary: format!(
                "executable jailer binary found at '{}'",
                jailer_path.display()
            ),
            remediation: None,
        }
    } else {
        DoctorCheck {
            id: "jailer.binary".to_owned(),
            status: CheckStatus::Fail,
            summary: format!(
                "executable jailer binary missing at '{}'",
                jailer_path.display()
            ),
            remediation: Some(
                "Install verified Firecracker `jailer` into `<runtime_dir>/assets/jailer` via `micro-agents assets init --jailer <path>` + `micro-agents init --assets-manifest assets.json`."
                    .to_owned(),
            ),
        }
    }
}

fn check_jailer_daemon_user(env: &dyn DoctorEnvironment, config: &RuntimeConfig) -> DoctorCheck {
    let user = &config.vmm.jailer.daemon_user;
    let group = &config.vmm.jailer.daemon_group;
    let Some(uid) = env.lookup_user_uid(user) else {
        return DoctorCheck {
            id: "jailer.daemon_user".to_owned(),
            status: CheckStatus::Fail,
            summary: format!("jailer daemon_user '{user}' does not exist on this host"),
            remediation: Some(format!(
                "Create the unprivileged service account: `sudo useradd --system --no-create-home --shell /usr/sbin/nologin -G kvm {user}`."
            )),
        };
    };
    let Some(gid) = env.lookup_group_gid(group) else {
        return DoctorCheck {
            id: "jailer.daemon_user".to_owned(),
            status: CheckStatus::Fail,
            summary: format!("jailer daemon_group '{group}' does not exist on this host"),
            remediation: Some(format!(
                "Create the service group `{group}` or set `[vmm.jailer].daemon_group` to an existing group."
            )),
        };
    };
    if let Err(err) = validate_jailer_daemon_uid(&config.vmm.jailer, uid) {
        return DoctorCheck {
            id: "jailer.daemon_user".to_owned(),
            status: CheckStatus::Fail,
            summary: err.to_string(),
            remediation: Some(
                "Adjust `[vmm.jailer].uid_range_start`/`uid_range_end` so `daemon_user` UID is outside the per-Sandbox UID pool."
                    .to_owned(),
            ),
        };
    }
    DoctorCheck {
        id: "jailer.daemon_user".to_owned(),
        status: CheckStatus::Pass,
        summary: format!(
            "jailer daemon_user '{user}' (uid={uid}) and group '{group}' (gid={gid}) exist and do not collide with UID pool"
        ),
        remediation: None,
    }
}

fn check_jailer_uid_range(config: &RuntimeConfig) -> DoctorCheck {
    let j = &config.vmm.jailer;
    let pool_size = u64::from(j.uid_range_end.saturating_sub(j.uid_range_start)) + 1;
    let required = u64::from(config.scheduler.max_sandboxes);
    if j.uid_range_start == 0 || j.uid_range_start > j.uid_range_end || pool_size < required {
        DoctorCheck {
            id: "jailer.uid_range".to_owned(),
            status: CheckStatus::Fail,
            summary: format!(
                "invalid jailer UID range {}..={} for max_sandboxes={required}",
                j.uid_range_start, j.uid_range_end
            ),
            remediation: Some(
                "Set `[vmm.jailer].uid_range_start` (>= 1) and `uid_range_end` to cover at least `scheduler.max_sandboxes`."
                    .to_owned(),
            ),
        }
    } else {
        DoctorCheck {
            id: "jailer.uid_range".to_owned(),
            status: CheckStatus::Pass,
            summary: format!(
                "jailer UID pool {}..={} ({pool_size} UIDs for max_sandboxes={required})",
                j.uid_range_start, j.uid_range_end
            ),
            remediation: None,
        }
    }
}

fn check_jailer_chroot_base_dir(
    env: &dyn DoctorEnvironment,
    config: &RuntimeConfig,
) -> DoctorCheck {
    let chroot = &config.vmm.jailer.chroot_base_dir;
    if env.dir_exists(chroot) {
        DoctorCheck {
            id: "jailer.chroot_base_dir".to_owned(),
            status: CheckStatus::Pass,
            summary: format!("jailer chroot_base_dir '{}' exists", chroot.display()),
            remediation: None,
        }
    } else {
        DoctorCheck {
            id: "jailer.chroot_base_dir".to_owned(),
            status: CheckStatus::Warn,
            summary: format!(
                "jailer chroot_base_dir '{}' does not exist yet",
                chroot.display()
            ),
            remediation: Some(format!(
                "Create '{}' before enabling the systemd unit (`sudo mkdir -p '{}' && sudo chmod 0755 '{}'`).",
                chroot.display(),
                chroot.display(),
                chroot.display()
            )),
        }
    }
}

/// Formats [`DoctorReport`] as human-readable text or pretty JSON.
///
/// # Errors
///
/// Returns an error only if JSON serialization fails.
pub fn format_doctor_report(
    report: &DoctorReport,
    json_output: bool,
    style: OutputStyle,
) -> anyhow::Result<String> {
    if json_output {
        return Ok(serde_json::to_string_pretty(report)?);
    }

    let mut out = String::new();
    let header = if report.healthy {
        style.ok("micro-agents doctor: ALL CHECKS PASSED")
    } else {
        style.bold("micro-agents doctor: ISSUES DETECTED")
    };
    let _ = writeln!(
        out,
        "{header} (platform={:?}, wsl={})",
        report.platform, report.is_wsl
    );
    for check in &report.checks {
        let badge = match check.status {
            CheckStatus::Pass => style.ok("[PASS]"),
            CheckStatus::Warn => "[WARN]".to_owned(),
            CheckStatus::Fail => "[FAIL]".to_owned(),
        };
        let _ = writeln!(out, "  {badge} {}: {}", check.id, check.summary);
        if let Some(rem) = &check.remediation {
            let _ = writeln!(out, "         remediation: {rem}");
        }
    }
    Ok(out.trim_end().to_owned())
}

/// Executes `micro-agents doctor` against the real host environment and returns output or a
/// semantic [`CliError`] carrying the formatted diagnostic payload on stdout.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `1` or `2` (and `.stdout()` populated) when any check fails.
pub fn execute(
    args: &DoctorArgs,
    config_path: Option<&Path>,
    runtime_dir_override: Option<&Path>,
    json_output: bool,
    style: OutputStyle,
) -> Result<String, CliError> {
    let env = SystemDoctorEnvironment::new(args.platform);
    let report = run_doctor(
        &env,
        config_path,
        runtime_dir_override,
        args.kvm_device.as_deref(),
    );
    let formatted = format_doctor_report(&report, json_output, style)
        .map_err(|err| CliError::operational(err.to_string()))?;

    if report.healthy {
        Ok(formatted)
    } else if report.exit_code == 2 {
        Err(
            CliError::validation("micro-agents doctor found configuration/policy errors")
                .with_stdout(formatted),
        )
    } else {
        Err(
            CliError::operational("micro-agents doctor found failing host checks")
                .with_stdout(formatted),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;

    use super::{CheckStatus, check_runtime_config};

    #[test]
    fn config_check_applies_environment_overrides_like_the_daemon() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cfg_path = tmp.path().join("runtime.toml");
        fs::write(
            &cfg_path,
            format!(
                "schema_version = \"v1\"\nruntime_dir = {:?}\n",
                tmp.path().join("from-file").display().to_string()
            ),
        )
        .unwrap();
        let from_env = tmp.path().join("from-env");
        let env: BTreeMap<String, String> = [(
            "MICRO_AGENTS__RUNTIME_DIR".to_owned(),
            from_env.display().to_string(),
        )]
        .into();

        let (config, check) = check_runtime_config(Some(&cfg_path), None, &env);
        assert_eq!(check.status, CheckStatus::Pass, "{}", check.summary);
        assert_eq!(config.runtime_dir, PathBuf::from(&from_env));
    }

    #[test]
    fn config_check_fails_on_an_environment_override_the_daemon_would_reject() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cfg_path = tmp.path().join("runtime.toml");
        fs::write(&cfg_path, "schema_version = \"v1\"\n").unwrap();
        let env: BTreeMap<String, String> = [(
            "MICRO_AGENTS__VMM__BOOT_TIMEOUT".to_owned(),
            "not-a-duration".to_owned(),
        )]
        .into();

        let (_, check) = check_runtime_config(Some(&cfg_path), None, &env);
        assert_eq!(check.status, CheckStatus::Fail, "{}", check.summary);
    }
}
