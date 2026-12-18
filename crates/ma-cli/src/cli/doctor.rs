//! `micro-agents doctor` pre-flight host diagnostics, WSL 2 KVM/DrvFs checks, asset checksum
//! verification, and actionable remediation reporting.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use clap::Args;
use ma_core::config::{
    ConfigOverrides, RuntimeConfig, load_runtime_config, resolve_runtime_dir,
    validate_jailer_daemon_uid, validate_runtime_dir_not_drvfs,
};
use ma_secrets::master_key::{
    ENV_CREDENTIALS_DIRECTORY, ENV_MASTER_KEY, ENV_MASTER_KEY_FILE, SYSTEMD_MASTER_KEY_CREDENTIAL,
};
use ma_vmm::firecracker::isolation::{DEFAULT_KVM_DEVICE_PATH, format_kvm_error_message};
use ma_workspace::block_builder::{find_e2fsck_binary, find_mke2fs_binary};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cli::context::{CliError, OutputStyle};
use crate::cli::init::{
    ASSET_CHECKSUMS_FILENAME, AssetChecksumsFile, LAUNCHD_PLIST_FILENAME, SYSTEMD_UNIT_FILENAME,
    TargetPlatform,
};
use crate::server::listeners::validate_operator_http_bind;

/// Canonical Linux `systemd` unit installation path.
const LINUX_SYSTEMD_UNIT_PATH: &str = "/etc/systemd/system";

/// Writable canonical subdirectories under `<runtime_dir>` checked for service-user ownership.
/// `assets/` is intentionally excluded because it holds pinned read-only guest/VMM binaries.
const WRITABLE_RUNTIME_SUBDIRS: &[&str] = &[
    "state",
    "telemetry",
    "objects",
    "images",
    "workspaces",
    "sandboxes",
    "run",
];

/// Recommended host-side master key location outside `/home`, `/root`, and `chroot_base_dir`.
const DEFAULT_MASTER_KEY_PATH: &str = "/etc/micro-agents/master.key";

/// Maximum number of checks emitted in a single Linux `jailer` `doctor` run
/// (config, drvfs, kvm, cgroup, 5 tools, assets, bind, service, 4 jailer, `runtime_dir`, `master_key`).
const MAX_DOCTOR_CHECKS: usize = 18;

/// Unix permission bits mask (excludes file type bits such as `S_IFREG` / `S_IFDIR`).
const MODE_PERM_BITS: u32 = 0o7777;

/// Group- and world-writable permission bits forbidden on `jailer.chroot_base_dir` (ADR-0011).
const MODE_GROUP_WORLD_WRITE: u32 = 0o022;

/// Group and world permission bits forbidden on the host-side master key file.
const MODE_GROUP_WORLD_ALL: u32 = 0o077;

/// Any execute bit (user, group, or other) required on an explicit `CONTAINER_CLI` executable.
const MODE_ANY_EXEC: u32 = 0o111;

/// Outcome of reading a host service unit or plist file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileReadResult {
    /// File was read successfully.
    Found {
        /// Canonical path inspected.
        path: PathBuf,
        /// UTF-8 file contents.
        contents: String,
    },
    /// File does not exist.
    NotFound(PathBuf),
    /// Current user lacked permission to read the file or a parent directory.
    PermissionDenied(PathBuf, String),
    /// Another I/O error occurred while reading the file.
    Error(PathBuf, String),
}

/// Unix filesystem metadata inspected without reading file contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathMetadata {
    /// `true` when the path is a directory.
    pub is_dir: bool,
    /// `true` when the path is a regular file.
    pub is_file: bool,
    /// Numeric owner UID.
    pub uid: u32,
    /// Numeric owner GID.
    pub gid: u32,
    /// Raw Unix mode bits (permission checks mask `0o7777` / `0o077` / `0o022`).
    pub mode: u32,
}

/// Outcome of probing path metadata without opening or reading file bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetadataProbeResult {
    /// Path exists and metadata was retrieved.
    Found(PathMetadata),
    /// Path does not exist.
    NotFound,
    /// Current user lacked permission to stat the path or a parent directory.
    PermissionDenied(String),
    /// Another I/O error occurred while probing metadata.
    Error(String),
}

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
    /// Resolves the canonical OS service unit path (`systemd` on Linux, `launchd` on macOS).
    fn service_unit_path(&self) -> Option<PathBuf> {
        match self.platform() {
            TargetPlatform::Linux => {
                Some(PathBuf::from(LINUX_SYSTEMD_UNIT_PATH).join(SYSTEMD_UNIT_FILENAME))
            }
            TargetPlatform::Macos => dirs::home_dir().map(|home| {
                home.join("Library")
                    .join("LaunchAgents")
                    .join(LAUNCHD_PLIST_FILENAME)
            }),
        }
    }
    /// Reads the OS service unit file at `path` without shelling out to `systemctl` or `launchctl`.
    fn read_service_unit(&self, path: &Path) -> FileReadResult {
        FileReadResult::NotFound(path.to_path_buf())
    }
    /// Inspects filesystem metadata (`uid`, `gid`, `mode`) for `path` without reading file bytes.
    fn stat_path(&self, _path: &Path) -> MetadataProbeResult {
        MetadataProbeResult::NotFound
    }
    /// Locates `mke2fs` using `PATH` and platform `e2fsprogs` fallback directories.
    fn find_mke2fs(&self) -> Option<PathBuf> {
        self.find_binary("mke2fs")
    }
    /// Locates `e2fsck` using `PATH` and platform `e2fsprogs` fallback directories.
    fn find_e2fsck(&self) -> Option<PathBuf> {
        self.find_binary("e2fsck")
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
        use std::os::unix::fs::PermissionsExt;
        path.is_file() && fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
    }

    fn read_service_unit(&self, path: &Path) -> FileReadResult {
        match fs::read_to_string(path) {
            Ok(contents) => FileReadResult::Found {
                path: path.to_path_buf(),
                contents,
            },
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                FileReadResult::NotFound(path.to_path_buf())
            }
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                FileReadResult::PermissionDenied(path.to_path_buf(), err.to_string())
            }
            Err(err) => FileReadResult::Error(path.to_path_buf(), err.to_string()),
        }
    }

    fn stat_path(&self, path: &Path) -> MetadataProbeResult {
        use std::os::unix::fs::MetadataExt;
        match fs::metadata(path) {
            Ok(meta) => MetadataProbeResult::Found(PathMetadata {
                is_dir: meta.is_dir(),
                is_file: meta.is_file(),
                uid: meta.uid(),
                gid: meta.gid(),
                mode: meta.mode(),
            }),
            Err(err) if err.kind() == io::ErrorKind::NotFound => MetadataProbeResult::NotFound,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                MetadataProbeResult::PermissionDenied(err.to_string())
            }
            Err(err) => MetadataProbeResult::Error(err.to_string()),
        }
    }

    fn find_mke2fs(&self) -> Option<PathBuf> {
        find_mke2fs_binary()
    }

    fn find_e2fsck(&self) -> Option<PathBuf> {
        find_e2fsck_binary()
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
    let env_vars = env.config_env_vars();
    let mut checks = Vec::with_capacity(MAX_DOCTOR_CHECKS);

    let (config, config_check) = check_runtime_config(config_path, runtime_dir_override, &env_vars);
    checks.push(config_check);

    checks.push(check_drvfs(&config.runtime_dir, is_wsl));

    let probe_ctx = DoctorProbeContext {
        config_path,
        runtime_dir_override,
        platform,
    };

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
    checks.push(check_e2fsck_tool(env, platform));
    checks.push(check_container_cli_tool(env, &env_vars, &probe_ctx));
    checks.push(check_asset_checksums(&config.runtime_dir));
    checks.push(check_operator_http_bind(&config));

    let (service_state, service_check) = check_service_unit(env, &config, &probe_ctx);
    checks.push(service_check);

    let is_jailer_mode = platform == TargetPlatform::Linux
        && config.vmm.backend == "firecracker"
        && config.vmm.isolation_mode.eq_ignore_ascii_case("jailer");
    let has_jailer_service = matches!(
        &service_state,
        ServiceState::Systemd(unit) if unit.mode() == Some(ServiceIsolationKind::Jailer)
    );
    let has_systemd_service = matches!(service_state, ServiceState::Systemd(_));

    if is_jailer_mode {
        checks.push(check_jailer_binary(env, &config.runtime_dir));
        checks.push(check_jailer_daemon_user(env, &config));
        checks.push(check_jailer_uid_range(&config));
        checks.push(check_jailer_chroot_base_dir(
            env,
            &config,
            has_jailer_service,
            &probe_ctx,
        ));
    }

    if platform == TargetPlatform::Linux && (has_systemd_service || is_jailer_mode) {
        checks.push(check_runtime_dir_permissions(
            env,
            &config,
            &service_state,
            is_jailer_mode,
            &probe_ctx,
        ));
    }

    checks.push(check_secrets_master_key(
        env,
        &config,
        &env_vars,
        &service_state,
        is_jailer_mode,
        &probe_ctx,
    ));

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
    let default_runtime_dir = resolve_runtime_dir(runtime_dir_override, env_vars);
    let candidate = config_path.map_or_else(
        || default_runtime_dir.join("runtime.toml"),
        Path::to_path_buf,
    );

    let overrides = ConfigOverrides {
        runtime_dir: runtime_dir_override.map(Path::to_path_buf),
        ..ConfigOverrides::default()
    };

    if !candidate.exists() {
        let fallback = RuntimeConfig {
            runtime_dir: default_runtime_dir,
            ..RuntimeConfig::default()
        };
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

fn e2fsprogs_install_cmd(platform: TargetPlatform) -> &'static str {
    match platform {
        TargetPlatform::Linux => "sudo apt install e2fsprogs",
        TargetPlatform::Macos => "brew install e2fsprogs",
    }
}

fn container_cli_install_cmd(platform: TargetPlatform) -> &'static str {
    match platform {
        TargetPlatform::Linux => "sudo apt install podman",
        TargetPlatform::Macos => "brew install podman",
    }
}

fn check_mke2fs_tool(env: &dyn DoctorEnvironment, platform: TargetPlatform) -> DoctorCheck {
    match env.find_mke2fs() {
        Some(path) => DoctorCheck {
            id: "tools.mke2fs".to_owned(),
            status: CheckStatus::Pass,
            summary: format!("mke2fs found at '{}'", path.display()),
            remediation: None,
        },
        None if platform == TargetPlatform::Linux => DoctorCheck {
            id: "tools.mke2fs".to_owned(),
            status: CheckStatus::Fail,
            summary: "required `mke2fs` binary not found in PATH or standard e2fsprogs directories"
                .to_owned(),
            remediation: Some(format!(
                "Install `e2fsprogs` (`{}`) so host-staged ext4 Workspace and OCI rootfs images can be built.",
                e2fsprogs_install_cmd(platform)
            )),
        },
        None => DoctorCheck {
            id: "tools.mke2fs".to_owned(),
            status: CheckStatus::Warn,
            summary: "optional `mke2fs` binary not found in PATH or Homebrew e2fsprogs paths; bundled archive builder will be used where applicable".to_owned(),
            remediation: Some(format!(
                "Install `e2fsprogs` (`{}`) if ext4 block image creation is needed.",
                e2fsprogs_install_cmd(platform)
            )),
        },
    }
}

fn check_e2fsck_tool(env: &dyn DoctorEnvironment, platform: TargetPlatform) -> DoctorCheck {
    match env.find_e2fsck() {
        Some(path) => DoctorCheck {
            id: "tools.e2fsck".to_owned(),
            status: CheckStatus::Pass,
            summary: format!("e2fsck found at '{}'", path.display()),
            remediation: None,
        },
        None => DoctorCheck {
            id: "tools.e2fsck".to_owned(),
            status: CheckStatus::Warn,
            summary: "optional `e2fsck` binary not found in PATH or standard e2fsprogs directories; `micro-agents image convert` skips ext4 verification (`E2fsckStatus::Skipped`)"
                .to_owned(),
            remediation: Some(format!(
                "Install `e2fsprogs` (`{}`) to enable `e2fsck -fn` verification after `image convert`.",
                e2fsprogs_install_cmd(platform)
            )),
        },
    }
}

fn container_cli_check(
    status: CheckStatus,
    summary: String,
    remediation: Option<String>,
) -> DoctorCheck {
    DoctorCheck {
        id: "tools.container_cli".to_owned(),
        status,
        summary,
        remediation,
    }
}

fn wsl_interop_note(path: &Path) -> &'static str {
    if path.starts_with("/mnt/") {
        " (WSL /mnt/* Windows interop binary)"
    } else {
        ""
    }
}

fn check_explicit_container_cli(
    env: &dyn DoctorEnvironment,
    trimmed: &str,
    probe_ctx: &DoctorProbeContext<'_>,
) -> DoctorCheck {
    let install_cmd = container_cli_install_cmd(probe_ctx.platform);
    let archive_note = "OCI/Docker archive conversion works without a container CLI.";
    let invalid_remediation = format!(
        "Unset `CONTAINER_CLI`, point it to a valid `docker`/`podman` executable, or run `{install_cmd}`."
    );
    let candidate = Path::new(trimmed);
    if candidate.components().count() > 1 {
        return match env.stat_path(candidate) {
            MetadataProbeResult::Found(meta) if meta.is_file && meta.mode & MODE_ANY_EXEC != 0 => {
                container_cli_check(
                    CheckStatus::Pass,
                    format!(
                        "CONTAINER_CLI='{trimmed}' found{}",
                        wsl_interop_note(candidate)
                    ),
                    None,
                )
            }
            MetadataProbeResult::Found(meta) if meta.is_file => container_cli_check(
                CheckStatus::Warn,
                format!("CONTAINER_CLI='{trimmed}' is not executable; {archive_note}"),
                Some(invalid_remediation),
            ),
            MetadataProbeResult::PermissionDenied(detail) => container_cli_check(
                CheckStatus::Warn,
                format!("permission denied inspecting CONTAINER_CLI='{trimmed}': {detail}"),
                Some(format!(
                    "Re-run `{}` or verify permissions on {}.",
                    probe_ctx.sudo_doctor_cmd(),
                    shell_quote(trimmed)
                )),
            ),
            MetadataProbeResult::Found(_) => container_cli_check(
                CheckStatus::Warn,
                format!("CONTAINER_CLI='{trimmed}' is not a regular file; {archive_note}"),
                Some(invalid_remediation),
            ),
            MetadataProbeResult::NotFound => container_cli_check(
                CheckStatus::Warn,
                format!("CONTAINER_CLI='{trimmed}' does not exist; {archive_note}"),
                Some(invalid_remediation),
            ),
            MetadataProbeResult::Error(detail) => container_cli_check(
                CheckStatus::Warn,
                format!("failed inspecting CONTAINER_CLI='{trimmed}': {detail}"),
                Some(invalid_remediation),
            ),
        };
    }

    let resolved_name = if trimmed.contains("podman") {
        Some("podman")
    } else if trimmed.contains("docker") {
        Some("docker")
    } else {
        None
    };
    if let Some(engine) = resolved_name
        && let Some(path) = env.find_binary(engine)
    {
        return container_cli_check(
            CheckStatus::Pass,
            format!(
                "{engine} (from CONTAINER_CLI='{trimmed}') found at '{}'{}",
                path.display(),
                wsl_interop_note(&path)
            ),
            None,
        );
    }

    container_cli_check(
        CheckStatus::Warn,
        format!(
            "CONTAINER_CLI='{trimmed}' did not resolve to an available `docker` or `podman` binary; {archive_note}"
        ),
        Some(format!(
            "Unset `CONTAINER_CLI` or install a container CLI (`{install_cmd}` or Docker)."
        )),
    )
}

fn check_container_cli_tool(
    env: &dyn DoctorEnvironment,
    env_vars: &BTreeMap<String, String>,
    probe_ctx: &DoctorProbeContext<'_>,
) -> DoctorCheck {
    if let Some(raw_cli) = env_vars.get("CONTAINER_CLI") {
        let trimmed = raw_cli.trim();
        if !trimmed.is_empty() {
            return check_explicit_container_cli(env, trimmed, probe_ctx);
        }
    }

    let install_cmd = container_cli_install_cmd(probe_ctx.platform);
    let archive_note = "OCI/Docker archive conversion works without a container CLI.";
    let docker = env.find_binary("docker");
    let podman = env.find_binary("podman");

    if let Some(docker_path) = &docker
        && !docker_path.starts_with("/mnt/")
    {
        return container_cli_check(
            CheckStatus::Pass,
            format!("docker found at '{}'", docker_path.display()),
            None,
        );
    }
    if let Some(podman_path) = podman {
        return container_cli_check(
            CheckStatus::Pass,
            format!("podman found at '{}'", podman_path.display()),
            None,
        );
    }
    if let Some(docker_path) = docker {
        return container_cli_check(
            CheckStatus::Pass,
            format!(
                "docker found at '{}'{}; native Linux docker or podman recommended",
                docker_path.display(),
                wsl_interop_note(&docker_path)
            ),
            None,
        );
    }

    container_cli_check(
        CheckStatus::Warn,
        format!(
            "neither `docker` nor `podman` found in PATH (needed for Dockerfile/image-ref conversion; {archive_note})"
        ),
        Some(format!(
            "Install a container CLI (`{install_cmd}` or Docker) if converting Dockerfiles or container image refs."
        )),
    )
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
    let required = config.scheduler.max_sandboxes;
    if let Err(err) = ma_core::config::validate_jailer_uid_range(j, Some(required)) {
        DoctorCheck {
            id: "jailer.uid_range".to_owned(),
            status: CheckStatus::Fail,
            summary: format!("invalid jailer UID range ({err})"),
            remediation: Some(
                "Set `[vmm.jailer].uid_range_start` (>= 1) and `uid_range_end` to cover at least `scheduler.max_sandboxes`."
                    .to_owned(),
            ),
        }
    } else {
        let pool_size = u64::from(j.uid_range_end - j.uid_range_start) + 1;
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
    has_jailer_service: bool,
    probe_ctx: &DoctorProbeContext<'_>,
) -> DoctorCheck {
    let chroot = &config.vmm.jailer.chroot_base_dir;
    let chroot_display = chroot.display();
    let chroot_q = shell_quote(&chroot_display.to_string());
    let fix_perms_cmd = format!("sudo chown root:root {chroot_q} && sudo chmod 0755 {chroot_q}");
    let create_cmd = format!("sudo mkdir -p {chroot_q} && {fix_perms_cmd}");

    match env.stat_path(chroot) {
        MetadataProbeResult::NotFound => {
            let status = if has_jailer_service {
                CheckStatus::Fail
            } else {
                CheckStatus::Warn
            };
            DoctorCheck {
                id: "jailer.chroot_base_dir".to_owned(),
                status,
                summary: if has_jailer_service {
                    format!(
                        "jailer chroot_base_dir '{chroot_display}' does not exist (required by installed jailer systemd service)"
                    )
                } else {
                    format!("jailer chroot_base_dir '{chroot_display}' does not exist yet")
                },
                remediation: Some(format!(
                    "Create '{chroot_display}' with root ownership: `{create_cmd}`."
                )),
            }
        }
        MetadataProbeResult::PermissionDenied(detail) => DoctorCheck {
            id: "jailer.chroot_base_dir".to_owned(),
            status: CheckStatus::Warn,
            summary: format!(
                "permission denied inspecting chroot_base_dir '{chroot_display}': {detail}"
            ),
            remediation: Some(format!(
                "Re-run `{}` to inspect ownership and mode on '{chroot_display}'.",
                probe_ctx.sudo_doctor_cmd()
            )),
        },
        MetadataProbeResult::Error(detail) => DoctorCheck {
            id: "jailer.chroot_base_dir".to_owned(),
            status: CheckStatus::Fail,
            summary: format!("failed inspecting chroot_base_dir '{chroot_display}': {detail}"),
            remediation: Some(format!(
                "Verify '{chroot_display}' and run `{fix_perms_cmd}`."
            )),
        },
        MetadataProbeResult::Found(meta) => {
            if !meta.is_dir {
                return DoctorCheck {
                    id: "jailer.chroot_base_dir".to_owned(),
                    status: CheckStatus::Fail,
                    summary: format!(
                        "jailer chroot_base_dir '{chroot_display}' exists but is not a directory"
                    ),
                    remediation: Some(format!(
                        "Replace '{chroot_display}' with a root-owned directory: `{create_cmd}`."
                    )),
                };
            }
            let perm_bits = meta.mode & MODE_PERM_BITS;
            let mut problems = Vec::new();
            if meta.uid != 0 {
                problems.push(format!(
                    "owned by uid={} (must be root uid=0 per ADR-0011)",
                    meta.uid
                ));
            }
            if meta.mode & MODE_GROUP_WORLD_WRITE != 0 {
                problems.push(format!(
                    "mode {perm_bits:04o} is group/world-writable (must satisfy mode & 0o022 == 0)"
                ));
            }
            if problems.is_empty() {
                DoctorCheck {
                    id: "jailer.chroot_base_dir".to_owned(),
                    status: CheckStatus::Pass,
                    summary: format!(
                        "jailer chroot_base_dir '{chroot_display}' is owned by root (uid=0) with mode {perm_bits:04o}"
                    ),
                    remediation: None,
                }
            } else {
                DoctorCheck {
                    id: "jailer.chroot_base_dir".to_owned(),
                    status: CheckStatus::Fail,
                    summary: format!(
                        "jailer chroot_base_dir '{chroot_display}' has unsafe ownership/permissions: {}",
                        problems.join("; ")
                    ),
                    remediation: Some(format!("Fix ownership and permissions: `{fix_perms_cmd}`.")),
                }
            }
        }
    }
}

struct DoctorProbeContext<'a> {
    config_path: Option<&'a Path>,
    runtime_dir_override: Option<&'a Path>,
    platform: TargetPlatform,
}

impl DoctorProbeContext<'_> {
    fn sudo_doctor_cmd(&self) -> String {
        format_sudo_doctor_cmd(self.config_path, self.runtime_dir_override)
    }

    fn expected_config_path(&self, runtime_dir: &Path) -> PathBuf {
        self.config_path
            .map_or_else(|| runtime_dir.join("runtime.toml"), Path::to_path_buf)
    }
}

fn shell_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

fn format_sudo_doctor_cmd(
    config_path: Option<&Path>,
    runtime_dir_override: Option<&Path>,
) -> String {
    let mut cmd = "sudo micro-agents".to_owned();
    if let Some(cfg) = config_path {
        let _ = write!(cmd, " --config {}", shell_quote(&cfg.display().to_string()));
    }
    if let Some(rt) = runtime_dir_override {
        let _ = write!(
            cmd,
            " --runtime-dir {}",
            shell_quote(&rt.display().to_string())
        );
    }
    cmd.push_str(" doctor");
    cmd
}

#[derive(Debug, Clone)]
enum ServiceState {
    NotInstalled,
    Unreadable,
    Systemd(SystemdUnit),
    Launchd(LaunchdPlist),
}

impl ServiceState {
    const fn is_installed(&self) -> bool {
        matches!(self, Self::Systemd(_) | Self::Launchd(_))
    }
}

fn check_service_unit(
    env: &dyn DoctorEnvironment,
    config: &RuntimeConfig,
    probe_ctx: &DoctorProbeContext<'_>,
) -> (ServiceState, DoctorCheck) {
    let Some(unit_path) = env.service_unit_path() else {
        return (
            ServiceState::NotInstalled,
            DoctorCheck {
                id: "service.unit".to_owned(),
                status: CheckStatus::Pass,
                summary: "no canonical OS service unit path resolved for this environment"
                    .to_owned(),
                remediation: None,
            },
        );
    };

    match env.read_service_unit(&unit_path) {
        FileReadResult::NotFound(path) => (
            ServiceState::NotInstalled,
            DoctorCheck {
                id: "service.unit".to_owned(),
                status: CheckStatus::Pass,
                summary: format!("no OS service unit installed at '{}'", path.display()),
                remediation: None,
            },
        ),
        FileReadResult::PermissionDenied(path, detail) => (
            ServiceState::Unreadable,
            DoctorCheck {
                id: "service.unit".to_owned(),
                status: CheckStatus::Warn,
                summary: format!(
                    "permission denied reading OS service unit '{}': {detail}",
                    path.display()
                ),
                remediation: Some(format!(
                    "Re-run `{}` to inspect '{}'.",
                    probe_ctx.sudo_doctor_cmd(),
                    path.display()
                )),
            },
        ),
        FileReadResult::Error(path, detail) => (
            ServiceState::Unreadable,
            DoctorCheck {
                id: "service.unit".to_owned(),
                status: CheckStatus::Warn,
                summary: format!(
                    "failed reading OS service unit '{}': {detail}",
                    path.display()
                ),
                remediation: Some(format!(
                    "Verify the unit file exists, is readable, and contains valid UTF-8 at '{}'.",
                    path.display()
                )),
            },
        ),
        FileReadResult::Found { path, contents } => match probe_ctx.platform {
            TargetPlatform::Linux => {
                let unit = parse_systemd_unit(&contents);
                let check = validate_systemd_unit(&path, &unit, config);
                (ServiceState::Systemd(unit), check)
            }
            TargetPlatform::Macos => {
                let plist = parse_launchd_plist(&contents);
                let check = validate_launchd_plist(&path, &plist, config, probe_ctx);
                (ServiceState::Launchd(plist), check)
            }
        },
    }
}

fn validate_systemd_unit(path: &Path, unit: &SystemdUnit, config: &RuntimeConfig) -> DoctorCheck {
    let expected_mode = if config.vmm.isolation_mode.eq_ignore_ascii_case("jailer") {
        ServiceIsolationKind::Jailer
    } else {
        ServiceIsolationKind::Direct
    };
    let regen_cmd = format!(
        "micro-agents init --service --platform linux --isolation-mode {} && sudo cp '<runtime_dir>/service/{SYSTEMD_UNIT_FILENAME}' '{}' && sudo systemctl daemon-reload",
        expected_mode.as_str(),
        path.display()
    );

    let mut problems = Vec::new();
    match unit.mode() {
        Some(actual) if actual != expected_mode => {
            problems.push(format!(
                "unit mode is '{}' but runtime.toml sets vmm.isolation_mode = '{}'",
                actual.as_str(),
                expected_mode.as_str()
            ));
        }
        None => {
            problems.push(
                "unit defines neither `User=` (direct) nor `CapabilityBoundingSet=` (jailer)"
                    .to_owned(),
            );
        }
        Some(_) => {}
    }

    let mut missing_rw = Vec::new();
    if !path_covered_by(&config.runtime_dir, &unit.read_write_paths) {
        missing_rw.push(config.runtime_dir.display().to_string());
    }
    if expected_mode == ServiceIsolationKind::Jailer
        && !path_covered_by(&config.vmm.jailer.chroot_base_dir, &unit.read_write_paths)
    {
        missing_rw.push(config.vmm.jailer.chroot_base_dir.display().to_string());
    }
    if !missing_rw.is_empty() {
        problems.push(format!(
            "ReadWritePaths= does not cover {}",
            missing_rw.join(", ")
        ));
    }

    if problems.is_empty() {
        DoctorCheck {
            id: "service.unit".to_owned(),
            status: CheckStatus::Pass,
            summary: format!(
                "systemd unit '{}' matches runtime.toml (mode={}, ReadWritePaths OK)",
                path.display(),
                expected_mode.as_str()
            ),
            remediation: None,
        }
    } else {
        DoctorCheck {
            id: "service.unit".to_owned(),
            status: CheckStatus::Fail,
            summary: format!(
                "systemd unit '{}' drifted from runtime.toml: {}",
                path.display(),
                problems.join("; ")
            ),
            remediation: Some(format!("Regenerate and reinstall the unit: `{regen_cmd}`.")),
        }
    }
}

fn validate_launchd_plist(
    path: &Path,
    plist: &LaunchdPlist,
    config: &RuntimeConfig,
    probe_ctx: &DoctorProbeContext<'_>,
) -> DoctorCheck {
    let expected_cfg = normalize_lexical(&probe_ctx.expected_config_path(&config.runtime_dir));
    let expected_rt = normalize_lexical(&config.runtime_dir);
    let path_q = shell_quote(&path.display().to_string());
    let regen_cmd = format!(
        "micro-agents init --service --platform macos && cp '<runtime_dir>/service/{LAUNCHD_PLIST_FILENAME}' {path_q} && (launchctl bootout gui/$(id -u)/io.micro-agents.daemon 2>/dev/null || true) && launchctl bootstrap gui/$(id -u) {path_q}"
    );

    let mut problems = Vec::new();
    match plist.working_directory.as_deref() {
        Some(wd) if normalize_lexical(wd) == expected_rt => {}
        Some(wd) => problems.push(format!(
            "WorkingDirectory '{}' does not match runtime_dir '{}'",
            wd.display(),
            config.runtime_dir.display()
        )),
        None => problems.push(format!(
            "WorkingDirectory is missing (expected '{}')",
            config.runtime_dir.display()
        )),
    }

    if !plist.program_arguments.iter().any(|arg| arg == "daemon") {
        problems.push("ProgramArguments does not include `daemon`".to_owned());
    }
    let config_arg = plist
        .program_arguments
        .iter()
        .enumerate()
        .find_map(|(i, arg)| {
            if arg == "--config" {
                Some(plist.program_arguments.get(i + 1).map(String::as_str))
            } else {
                arg.strip_prefix("--config=").map(Some)
            }
        });
    match config_arg {
        Some(Some(cfg_arg)) if normalize_lexical(Path::new(cfg_arg)) == expected_cfg => {}
        Some(Some(cfg_arg)) => problems.push(format!(
            "ProgramArguments --config '{cfg_arg}' does not match '{}'",
            expected_cfg.display()
        )),
        Some(None) => {
            problems.push("ProgramArguments `--config` is missing its path argument".to_owned());
        }
        None => {
            problems.push(format!(
                "ProgramArguments does not pass `--config '{}'`",
                expected_cfg.display()
            ));
        }
    }

    if problems.is_empty() {
        DoctorCheck {
            id: "service.unit".to_owned(),
            status: CheckStatus::Pass,
            summary: format!(
                "launchd plist '{}' matches runtime.toml and runtime_dir '{}'",
                path.display(),
                config.runtime_dir.display()
            ),
            remediation: None,
        }
    } else {
        DoctorCheck {
            id: "service.unit".to_owned(),
            status: CheckStatus::Fail,
            summary: format!(
                "launchd plist '{}' drifted from runtime configuration: {}",
                path.display(),
                problems.join("; ")
            ),
            remediation: Some(format!("Regenerate and reload the plist: `{regen_cmd}`.")),
        }
    }
}

fn path_covered_by(target: &Path, allowed_paths: &[PathBuf]) -> bool {
    let normalized_target = normalize_lexical(target);
    allowed_paths
        .iter()
        .any(|allowed| normalized_target.starts_with(normalize_lexical(allowed)))
}

fn resolve_runtime_dir_service_account<'a>(
    config: &'a RuntimeConfig,
    service_state: &'a ServiceState,
    is_jailer_mode: bool,
) -> Result<(&'a str, &'a str), DoctorCheck> {
    if is_jailer_mode {
        return Ok((
            config.vmm.jailer.daemon_user.as_str(),
            config.vmm.jailer.daemon_group.as_str(),
        ));
    }
    if let ServiceState::Systemd(unit) = service_state {
        if let Some(user) = unit.user.as_deref() {
            return Ok((user, unit.effective_group().unwrap_or(user)));
        }
        return Err(DoctorCheck {
            id: "runtime_dir.permissions".to_owned(),
            status: CheckStatus::Warn,
            summary: "cannot determine Runtime service account because systemd unit omits `User=`"
                .to_owned(),
            remediation: Some(
                "Regenerate the unit via `micro-agents init --service --platform linux --isolation-mode direct`."
                    .to_owned(),
            ),
        });
    }
    Err(DoctorCheck {
        id: "runtime_dir.permissions".to_owned(),
        status: CheckStatus::Pass,
        summary: "runtime_dir service ownership check not applicable".to_owned(),
        remediation: None,
    })
}

fn check_runtime_dir_permissions(
    env: &dyn DoctorEnvironment,
    config: &RuntimeConfig,
    service_state: &ServiceState,
    is_jailer_mode: bool,
    probe_ctx: &DoctorProbeContext<'_>,
) -> DoctorCheck {
    let (target_user, target_group) =
        match resolve_runtime_dir_service_account(config, service_state, is_jailer_mode) {
            Ok(pair) => pair,
            Err(check) => return check,
        };

    let rt = &config.runtime_dir;
    let rt_display = rt.display();
    let rt_q = shell_quote(&rt_display.to_string());
    let chown_cmd = format!("sudo chown -R {target_user}:{target_group} {rt_q}");

    let Some(expected_uid) = env.lookup_user_uid(target_user) else {
        return DoctorCheck {
            id: "runtime_dir.permissions".to_owned(),
            status: CheckStatus::Fail,
            summary: format!(
                "cannot verify runtime_dir ownership because service user '{target_user}' does not exist"
            ),
            remediation: Some(format!(
                "Create the service user: `sudo useradd --system --no-create-home --shell /usr/sbin/nologin -G kvm {target_user}`."
            )),
        };
    };

    match env.stat_path(rt) {
        MetadataProbeResult::NotFound => DoctorCheck {
            id: "runtime_dir.permissions".to_owned(),
            status: CheckStatus::Warn,
            summary: format!("runtime_dir '{rt_display}' does not exist yet"),
            remediation: Some(format!(
                "Create and assign ownership: `sudo mkdir -p '{rt_display}' && {chown_cmd}`."
            )),
        },
        MetadataProbeResult::PermissionDenied(detail) => DoctorCheck {
            id: "runtime_dir.permissions".to_owned(),
            status: CheckStatus::Warn,
            summary: format!("permission denied inspecting runtime_dir '{rt_display}': {detail}"),
            remediation: Some(format!(
                "Re-run `{}` to verify ownership on '{rt_display}'.",
                probe_ctx.sudo_doctor_cmd()
            )),
        },
        MetadataProbeResult::Error(detail) => DoctorCheck {
            id: "runtime_dir.permissions".to_owned(),
            status: CheckStatus::Warn,
            summary: format!("failed inspecting runtime_dir '{rt_display}': {detail}"),
            remediation: Some(format!(
                "Check filesystem health and path validity for '{rt_display}'."
            )),
        },
        MetadataProbeResult::Found(meta) => evaluate_runtime_dir_tree(
            env,
            rt,
            meta,
            target_user,
            expected_uid,
            &chown_cmd,
            probe_ctx,
        ),
    }
}

fn evaluate_runtime_dir_tree(
    env: &dyn DoctorEnvironment,
    rt: &Path,
    root_meta: PathMetadata,
    target_user: &str,
    expected_uid: u32,
    chown_cmd: &str,
    probe_ctx: &DoctorProbeContext<'_>,
) -> DoctorCheck {
    let rt_display = rt.display();
    if !root_meta.is_dir {
        return DoctorCheck {
            id: "runtime_dir.permissions".to_owned(),
            status: CheckStatus::Fail,
            summary: format!("runtime_dir '{rt_display}' exists but is not a directory"),
            remediation: Some(format!(
                "Create a directory at '{rt_display}': `sudo mkdir -p '{rt_display}' && {chown_cmd}`."
            )),
        };
    }

    let mut mismatches = Vec::new();
    let mut perm_denied = Vec::new();
    let mut errors = Vec::new();
    if root_meta.uid != expected_uid {
        mismatches.push(format!(
            "'{rt_display}' owned by uid={} (expected {target_user} uid={expected_uid})",
            root_meta.uid
        ));
    }
    for sub in WRITABLE_RUNTIME_SUBDIRS {
        match env.stat_path(&rt.join(sub)) {
            MetadataProbeResult::NotFound => {}
            MetadataProbeResult::PermissionDenied(detail) => {
                perm_denied.push(format!("{sub} ({detail})"));
            }
            MetadataProbeResult::Error(detail) => {
                errors.push(format!("{sub} ({detail})"));
            }
            MetadataProbeResult::Found(sub_meta) => {
                if sub_meta.uid != expected_uid {
                    mismatches.push(format!(
                        "'{sub}' owned by uid={} (expected {target_user} uid={expected_uid})",
                        sub_meta.uid
                    ));
                }
            }
        }
    }

    if !mismatches.is_empty() {
        DoctorCheck {
            id: "runtime_dir.permissions".to_owned(),
            status: CheckStatus::Fail,
            summary: format!(
                "runtime_dir ownership mismatch for service user '{target_user}': {}",
                mismatches.join("; ")
            ),
            remediation: Some(format!("Fix ownership: `{chown_cmd}`.")),
        }
    } else if !perm_denied.is_empty() {
        DoctorCheck {
            id: "runtime_dir.permissions".to_owned(),
            status: CheckStatus::Warn,
            summary: format!(
                "permission denied inspecting runtime_dir subdirectories: {}",
                perm_denied.join("; ")
            ),
            remediation: Some(format!(
                "Re-run `{}` to inspect all runtime_dir subdirectories.",
                probe_ctx.sudo_doctor_cmd()
            )),
        }
    } else if !errors.is_empty() {
        DoctorCheck {
            id: "runtime_dir.permissions".to_owned(),
            status: CheckStatus::Warn,
            summary: format!(
                "failed inspecting runtime_dir subdirectories: {}",
                errors.join("; ")
            ),
            remediation: Some(format!(
                "Check filesystem health and path validity under '{rt_display}'."
            )),
        }
    } else {
        DoctorCheck {
            id: "runtime_dir.permissions".to_owned(),
            status: CheckStatus::Pass,
            summary: format!(
                "runtime_dir '{rt_display}' and existing writable subdirectories are owned by '{target_user}' (uid={expected_uid})"
            ),
            remediation: None,
        }
    }
}

enum MasterKeySource {
    ConfigFile(PathBuf),
    SystemdLoadCredential(PathBuf),
    ServiceEnvFile(PathBuf),
    ServiceEnvInline,
    CredentialsDirFile(PathBuf),
    ShellEnvFile(PathBuf),
    ShellEnvInline,
}

impl MasterKeySource {
    fn file_path_and_label(&self) -> Result<(&Path, &'static str), &'static str> {
        match self {
            Self::ServiceEnvInline => Err(
                "master key configured via service environment variable MICRO_AGENTS_MASTER_KEY",
            ),
            Self::ShellEnvInline => Err("master key configured via MICRO_AGENTS_MASTER_KEY"),
            Self::ConfigFile(p) => Ok((p.as_path(), "secrets.master_key_file")),
            Self::SystemdLoadCredential(p) => {
                Ok((p.as_path(), "systemd LoadCredential=master.key"))
            }
            Self::ServiceEnvFile(p) => Ok((p.as_path(), "service MICRO_AGENTS_MASTER_KEY_FILE")),
            Self::CredentialsDirFile(p) => Ok((p.as_path(), "CREDENTIALS_DIRECTORY/master.key")),
            Self::ShellEnvFile(p) => Ok((p.as_path(), "MICRO_AGENTS_MASTER_KEY_FILE")),
        }
    }
}

fn env_map_master_key_source(
    map: &BTreeMap<String, String>,
    file_ctor: fn(PathBuf) -> MasterKeySource,
    inline_source: MasterKeySource,
) -> Option<MasterKeySource> {
    if let Some(file_env) = map.get(ENV_MASTER_KEY_FILE)
        && !file_env.trim().is_empty()
    {
        return Some(file_ctor(PathBuf::from(file_env.trim())));
    }
    if let Some(key_env) = map.get(ENV_MASTER_KEY)
        && !key_env.trim().is_empty()
    {
        return Some(inline_source);
    }
    None
}

fn resolve_master_key_source(
    env: &dyn DoctorEnvironment,
    config: &RuntimeConfig,
    env_vars: &BTreeMap<String, String>,
    service_state: &ServiceState,
) -> (Option<MasterKeySource>, Option<String>) {
    let mut divergence_warn = None;
    let toml_file = config.secrets.master_key_file.as_deref();

    if let ServiceState::Systemd(unit) = service_state {
        let cred_key = if unit.mode() == Some(ServiceIsolationKind::Direct) {
            unit.load_credential_master_key.as_deref()
        } else {
            None
        };
        if let (Some(t), Some(c)) = (toml_file, cred_key)
            && normalize_lexical(t) != normalize_lexical(c)
        {
            divergence_warn = Some(format!(
                "secrets.master_key_file ('{}') diverges from systemd LoadCredential=master.key ('{}'); validating winning secrets.master_key_file",
                t.display(),
                c.display()
            ));
        }
    }

    if service_state.is_installed() {
        if let Some(path) = toml_file {
            return (
                Some(MasterKeySource::ConfigFile(path.to_path_buf())),
                divergence_warn,
            );
        }
        let source = match service_state {
            ServiceState::Systemd(unit) => {
                if unit.mode() == Some(ServiceIsolationKind::Direct)
                    && let Some(cred_path) = &unit.load_credential_master_key
                {
                    Some(MasterKeySource::SystemdLoadCredential(cred_path.clone()))
                } else {
                    env_map_master_key_source(
                        &unit.environment,
                        MasterKeySource::ServiceEnvFile,
                        MasterKeySource::ServiceEnvInline,
                    )
                }
            }
            ServiceState::Launchd(plist) => env_map_master_key_source(
                &plist.environment_variables,
                MasterKeySource::ServiceEnvFile,
                MasterKeySource::ServiceEnvInline,
            ),
            ServiceState::NotInstalled | ServiceState::Unreadable => None,
        };
        return (source, divergence_warn);
    }

    if matches!(service_state, ServiceState::Unreadable) {
        return (
            toml_file.map(|path| MasterKeySource::ConfigFile(path.to_path_buf())),
            None,
        );
    }

    // No OS service installed: honor all MasterKey::load_from_sources sources.
    if let Some(path) = toml_file {
        return (Some(MasterKeySource::ConfigFile(path.to_path_buf())), None);
    }
    if let Some(cred_dir) = env_vars.get(ENV_CREDENTIALS_DIRECTORY)
        && !cred_dir.trim().is_empty()
    {
        let candidate = PathBuf::from(cred_dir.trim()).join(SYSTEMD_MASTER_KEY_CREDENTIAL);
        if !matches!(env.stat_path(&candidate), MetadataProbeResult::NotFound) {
            return (Some(MasterKeySource::CredentialsDirFile(candidate)), None);
        }
    }
    let source = env_map_master_key_source(
        env_vars,
        MasterKeySource::ShellEnvFile,
        MasterKeySource::ShellEnvInline,
    );
    (source, None)
}

fn master_key_gen_cmd(
    path: &Path,
    owner: Option<(&str, &str)>,
    platform: TargetPlatform,
) -> String {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("/"));
    let parent_q = shell_quote(&parent.display().to_string());
    let path_q = shell_quote(&path.display().to_string());
    match (platform, owner) {
        (TargetPlatform::Linux, Some((user, group))) => format!(
            "sudo mkdir -p {parent_q} && (umask 077 && openssl rand -hex 32 | sudo tee {path_q} >/dev/null) && sudo chown {user}:{group} {path_q} && sudo chmod 0400 {path_q}"
        ),
        (TargetPlatform::Linux, None) => format!(
            "sudo mkdir -p {parent_q} && (umask 077 && openssl rand -hex 32 | sudo tee {path_q} >/dev/null) && sudo chmod 0400 {path_q}"
        ),
        (TargetPlatform::Macos, _) => format!(
            "mkdir -p {parent_q} && (umask 077 && openssl rand -hex 32 > {path_q}) && chmod 0400 {path_q}"
        ),
    }
}

fn is_under_protected_home(path: &Path) -> bool {
    let normalized = normalize_lexical(path);
    normalized.starts_with("/home") || normalized.starts_with("/root")
}

fn expected_master_key_owner(
    source: &MasterKeySource,
    config: &RuntimeConfig,
    service_state: &ServiceState,
    is_jailer_mode: bool,
    platform: TargetPlatform,
) -> Option<(String, String, Option<u32>)> {
    if platform != TargetPlatform::Linux {
        return None;
    }
    match source {
        MasterKeySource::SystemdLoadCredential(_) => {
            Some(("root".to_owned(), "root".to_owned(), Some(0)))
        }
        MasterKeySource::ConfigFile(_)
        | MasterKeySource::ServiceEnvFile(_)
        | MasterKeySource::ShellEnvFile(_)
        | MasterKeySource::CredentialsDirFile(_) => {
            if is_jailer_mode && !matches!(source, MasterKeySource::CredentialsDirFile(_)) {
                let u = config.vmm.jailer.daemon_user.clone();
                let g = config.vmm.jailer.daemon_group.clone();
                Some((u, g, None))
            } else if let ServiceState::Systemd(unit) = service_state
                && unit.mode() == Some(ServiceIsolationKind::Direct)
                && !matches!(source, MasterKeySource::CredentialsDirFile(_))
                && let Some(user) = unit.user.as_deref()
            {
                let group = unit.effective_group().unwrap_or(user);
                Some((user.to_owned(), group.to_owned(), None))
            } else {
                None
            }
        }
        MasterKeySource::ServiceEnvInline | MasterKeySource::ShellEnvInline => None,
    }
}

fn missing_master_key_check(
    config: &RuntimeConfig,
    service_state: &ServiceState,
    is_jailer_mode: bool,
    probe_ctx: &DoctorProbeContext<'_>,
) -> DoctorCheck {
    let platform = probe_ctx.platform;
    let default_key = Path::new(DEFAULT_MASTER_KEY_PATH);

    if matches!(service_state, ServiceState::Unreadable) {
        return DoctorCheck {
            id: "secrets.master_key".to_owned(),
            status: CheckStatus::Warn,
            summary: "cannot verify master key source because the OS service unit is unreadable"
                .to_owned(),
            remediation: Some(format!(
                "Re-run `{}` so service-visible master key sources can be inspected.",
                probe_ctx.sudo_doctor_cmd()
            )),
        };
    }

    if let ServiceState::Systemd(unit) = service_state
        && !unit.environment_files.is_empty()
    {
        let files: Vec<String> = unit
            .environment_files
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        return DoctorCheck {
            id: "secrets.master_key".to_owned(),
            status: CheckStatus::Warn,
            summary: format!(
                "no master key in runtime.toml or unit Environment=; EnvironmentFile={} is configured but not read by `doctor`",
                files.join(", ")
            ),
            remediation: Some(format!(
                "Ensure {ENV_MASTER_KEY} or {ENV_MASTER_KEY_FILE} is set in {} (or configure `secrets.master_key_file = \"{DEFAULT_MASTER_KEY_PATH}\"`).",
                files.join(", ")
            )),
        };
    }

    if service_state.is_installed() {
        let remediation = if platform == TargetPlatform::Linux && is_jailer_mode {
            let owner = (
                config.vmm.jailer.daemon_user.as_str(),
                config.vmm.jailer.daemon_group.as_str(),
            );
            let gen_cmd = master_key_gen_cmd(default_key, Some(owner), platform);
            format!(
                "Generate a key (`{gen_cmd}`) and set `secrets.master_key_file = \"{DEFAULT_MASTER_KEY_PATH}\"`."
            )
        } else if let ServiceState::Systemd(unit) = service_state {
            let gen_cmd = master_key_gen_cmd(default_key, Some(("root", "root")), platform);
            let user_hint = unit.user.as_deref().map_or_else(
                || "the unit's `User=`".to_owned(),
                |u| format!("{u}:{}", unit.effective_group().unwrap_or(u)),
            );
            format!(
                "Generate a key (`{gen_cmd}`) and add `LoadCredential=master.key:{DEFAULT_MASTER_KEY_PATH}` to the systemd unit (if using `secrets.master_key_file` instead, chown it to {user_hint})."
            )
        } else {
            let gen_cmd = master_key_gen_cmd(default_key, None, platform);
            format!(
                "Generate a key (`{gen_cmd}`) and set `secrets.master_key_file = \"{DEFAULT_MASTER_KEY_PATH}\"`."
            )
        };
        DoctorCheck {
            id: "secrets.master_key".to_owned(),
            status: CheckStatus::Fail,
            summary: "no master key source visible to the installed OS service (caller shell MICRO_AGENTS_MASTER_KEY* env vars are ignored)"
                .to_owned(),
            remediation: Some(remediation),
        }
    } else {
        let owner = (platform == TargetPlatform::Linux && is_jailer_mode).then_some((
            config.vmm.jailer.daemon_user.as_str(),
            config.vmm.jailer.daemon_group.as_str(),
        ));
        let gen_cmd = master_key_gen_cmd(default_key, owner, platform);
        DoctorCheck {
            id: "secrets.master_key".to_owned(),
            status: CheckStatus::Warn,
            summary: "no master key configured (ephemeral key is used in dev mode only)".to_owned(),
            remediation: Some(format!(
                "Generate a key (`{gen_cmd}`) and run `micro-agents config set secrets.master_key_file {DEFAULT_MASTER_KEY_PATH}`, or export `MICRO_AGENTS_MASTER_KEY`."
            )),
        }
    }
}

fn evaluate_master_key_metadata(
    env: &dyn DoctorEnvironment,
    key_path: &Path,
    source_label: &str,
    meta: PathMetadata,
    expected_owner: Option<(String, String, Option<u32>)>,
    warns: &[(String, String)],
    platform: TargetPlatform,
) -> DoctorCheck {
    let key_display = key_path.display();
    let key_q = shell_quote(&key_display.to_string());
    if !meta.is_file {
        return DoctorCheck {
            id: "secrets.master_key".to_owned(),
            status: CheckStatus::Fail,
            summary: format!(
                "master key path '{key_display}' ({source_label}) is not a regular file"
            ),
            remediation: Some(format!(
                "Point {source_label} to a regular 0400 file containing the 256-bit key."
            )),
        };
    }

    let mut fail_summaries = Vec::new();
    let mut fail_rems = Vec::new();
    let perm_bits = meta.mode & MODE_PERM_BITS;
    if meta.mode & MODE_GROUP_WORLD_ALL != 0 {
        fail_summaries.push(format!(
            "mode {perm_bits:04o} grants group/world access (must be owner-only, e.g. 0400 or 0600)"
        ));
        fail_rems.push(match platform {
            TargetPlatform::Linux => format!("sudo chmod 0400 {key_q}"),
            TargetPlatform::Macos => format!("chmod 0400 {key_q}"),
        });
    }

    if let Some((user, group, fixed_uid)) = expected_owner {
        match fixed_uid.or_else(|| env.lookup_user_uid(&user)) {
            Some(expected_uid) if meta.uid != expected_uid => {
                fail_summaries.push(format!(
                    "owned by uid={} (expected '{user}' uid={expected_uid})",
                    meta.uid
                ));
                fail_rems.push(format!("sudo chown {user}:{group} {key_q}"));
            }
            None => {
                fail_summaries.push(format!(
                    "expected owner user '{user}' does not exist on this host"
                ));
                fail_rems.push(format!(
                    "sudo useradd --system --no-create-home --shell /usr/sbin/nologin -G kvm {user}"
                ));
            }
            Some(_) => {}
        }
    }

    if !fail_summaries.is_empty() {
        DoctorCheck {
            id: "secrets.master_key".to_owned(),
            status: CheckStatus::Fail,
            summary: format!(
                "master key file '{key_display}' ({source_label}) failed checks: {}",
                fail_summaries.join("; ")
            ),
            remediation: Some(fail_rems.join(" && ")),
        }
    } else if !warns.is_empty() {
        let summaries: Vec<&str> = warns.iter().map(|(s, _)| s.as_str()).collect();
        let rems: Vec<&str> = warns.iter().map(|(_, r)| r.as_str()).collect();
        DoctorCheck {
            id: "secrets.master_key".to_owned(),
            status: CheckStatus::Warn,
            summary: summaries.join("; "),
            remediation: Some(rems.join(" ")),
        }
    } else {
        DoctorCheck {
            id: "secrets.master_key".to_owned(),
            status: CheckStatus::Pass,
            summary: format!(
                "master key file '{key_display}' ({source_label}) exists with owner-only mode {perm_bits:04o}"
            ),
            remediation: None,
        }
    }
}

fn validate_master_key_placement(
    key_path: &Path,
    source_label: &str,
    config: &RuntimeConfig,
    service_state: &ServiceState,
    is_jailer_mode: bool,
    platform: TargetPlatform,
) -> Result<Option<(String, String)>, DoctorCheck> {
    if platform != TargetPlatform::Linux {
        return Ok(None);
    }
    let key_display = key_path.display();
    let key_q = shell_quote(&key_display.to_string());
    let default_q = shell_quote(DEFAULT_MASTER_KEY_PATH);
    let chroot = &config.vmm.jailer.chroot_base_dir;
    if normalize_lexical(key_path).starts_with(normalize_lexical(chroot)) {
        return Err(DoctorCheck {
            id: "secrets.master_key".to_owned(),
            status: CheckStatus::Fail,
            summary: format!(
                "master key '{key_display}' ({source_label}) must never be placed inside jailer chroot_base_dir '{}' (ADR-0006/ADR-0011)",
                chroot.display()
            ),
            remediation: Some(format!(
                "Move '{key_display}' outside '{}' (for example `{DEFAULT_MASTER_KEY_PATH}`) and update `secrets.master_key_file` or `LoadCredential=master.key:`.",
                chroot.display()
            )),
        });
    }
    if is_under_protected_home(key_path) {
        if let ServiceState::Systemd(unit) = service_state
            && unit.protect_home.blocks_home_read()
        {
            return Err(DoctorCheck {
                id: "secrets.master_key".to_owned(),
                status: CheckStatus::Fail,
                summary: format!(
                    "master key '{key_display}' ({source_label}) is under /home or /root while systemd ProtectHome blocks access"
                ),
                remediation: Some(format!(
                    "Move '{key_display}' to `{DEFAULT_MASTER_KEY_PATH}` (`sudo mv {key_q} {default_q} && sudo chmod 0400 {default_q}`) and update `secrets.master_key_file` or `LoadCredential=`."
                )),
            });
        }
        if is_jailer_mode && !service_state.is_installed() {
            return Ok(Some((
                format!(
                    "master key '{key_display}' ({source_label}) is under /home or /root; generated systemd units set ProtectHome=yes"
                ),
                format!(
                    "Move '{key_display}' to `{DEFAULT_MASTER_KEY_PATH}` before installing the systemd service and update `secrets.master_key_file`."
                ),
            )));
        }
    }
    Ok(None)
}

fn check_secrets_master_key(
    env: &dyn DoctorEnvironment,
    config: &RuntimeConfig,
    env_vars: &BTreeMap<String, String>,
    service_state: &ServiceState,
    is_jailer_mode: bool,
    probe_ctx: &DoctorProbeContext<'_>,
) -> DoctorCheck {
    let (source, divergence_warn) = resolve_master_key_source(env, config, env_vars, service_state);
    let Some(source) = source else {
        return missing_master_key_check(config, service_state, is_jailer_mode, probe_ctx);
    };

    let (key_path, source_label) = match source.file_path_and_label() {
        Ok(pair) => pair,
        Err(summary) => {
            return DoctorCheck {
                id: "secrets.master_key".to_owned(),
                status: CheckStatus::Pass,
                summary: summary.to_owned(),
                remediation: None,
            };
        }
    };

    let mut warns = Vec::new();
    if let Some(div) = divergence_warn {
        warns.push((
            div,
            "Remove the redundant `secrets.master_key_file` setting or align `LoadCredential=master.key:` in the systemd unit."
                .to_owned(),
        ));
    }
    match validate_master_key_placement(
        key_path,
        source_label,
        config,
        service_state,
        is_jailer_mode,
        probe_ctx.platform,
    ) {
        Ok(Some(warn)) => warns.push(warn),
        Ok(None) => {}
        Err(fail_check) => return fail_check,
    }

    let key_display = key_path.display();
    let expected_owner = expected_master_key_owner(
        &source,
        config,
        service_state,
        is_jailer_mode,
        probe_ctx.platform,
    );
    match env.stat_path(key_path) {
        MetadataProbeResult::NotFound => {
            let owner_pair = expected_owner
                .as_ref()
                .map(|(u, g, _)| (u.as_str(), g.as_str()));
            let gen_cmd = master_key_gen_cmd(key_path, owner_pair, probe_ctx.platform);
            DoctorCheck {
                id: "secrets.master_key".to_owned(),
                status: CheckStatus::Fail,
                summary: format!("master key file '{key_display}' ({source_label}) does not exist"),
                remediation: Some(format!("Create the master key file: `{gen_cmd}`.")),
            }
        }
        MetadataProbeResult::PermissionDenied(detail) => DoctorCheck {
            id: "secrets.master_key".to_owned(),
            status: CheckStatus::Warn,
            summary: format!(
                "permission denied inspecting master key file '{key_display}' ({source_label}): {detail}"
            ),
            remediation: Some(format!(
                "Re-run `{}` to verify ownership and permissions on '{key_display}'.",
                probe_ctx.sudo_doctor_cmd()
            )),
        },
        MetadataProbeResult::Error(detail) => DoctorCheck {
            id: "secrets.master_key".to_owned(),
            status: CheckStatus::Fail,
            summary: format!(
                "failed inspecting master key file '{key_display}' ({source_label}): {detail}"
            ),
            remediation: Some(format!("Verify path and permissions on '{key_display}'.")),
        },
        MetadataProbeResult::Found(meta) => evaluate_master_key_metadata(
            env,
            key_path,
            source_label,
            meta,
            expected_owner,
            &warns,
            probe_ctx.platform,
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServiceIsolationKind {
    Direct,
    Jailer,
}

impl ServiceIsolationKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Jailer => "jailer",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum ProtectHome {
    #[default]
    No,
    Yes,
    ReadOnly,
    Tmpfs,
}

impl ProtectHome {
    fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "yes" | "true" | "1" => Self::Yes,
            "read-only" => Self::ReadOnly,
            "tmpfs" => Self::Tmpfs,
            _ => Self::No,
        }
    }

    const fn blocks_home_read(self) -> bool {
        matches!(self, Self::Yes | Self::Tmpfs)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SystemdUnit {
    user: Option<String>,
    group: Option<String>,
    capability_bounding_set_present: bool,
    load_credential_master_key: Option<PathBuf>,
    protect_home: ProtectHome,
    read_write_paths: Vec<PathBuf>,
    environment: BTreeMap<String, String>,
    environment_files: Vec<PathBuf>,
}

impl SystemdUnit {
    const fn mode(&self) -> Option<ServiceIsolationKind> {
        if self.user.is_some() {
            Some(ServiceIsolationKind::Direct)
        } else if self.capability_bounding_set_present {
            Some(ServiceIsolationKind::Jailer)
        } else {
            None
        }
    }

    fn effective_group(&self) -> Option<&str> {
        self.group.as_deref().or(self.user.as_deref())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct LaunchdPlist {
    program_arguments: Vec<String>,
    working_directory: Option<PathBuf>,
    environment_variables: BTreeMap<String, String>,
}

fn parse_systemd_unit(contents: &str) -> SystemdUnit {
    let mut unit = SystemdUnit::default();
    let mut in_service_section = false;

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_service_section = line == "[Service]";
            continue;
        }
        if !in_service_section {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "User" => {
                unit.user = (!value.is_empty()).then(|| value.to_owned());
            }
            "Group" => {
                unit.group = (!value.is_empty()).then(|| value.to_owned());
            }
            "CapabilityBoundingSet" => {
                unit.capability_bounding_set_present = !value.is_empty();
            }
            "ProtectHome" => {
                unit.protect_home = ProtectHome::parse(value);
            }
            "LoadCredential" => {
                if value.is_empty() {
                    unit.load_credential_master_key = None;
                } else if let Some(cred_path) = value.strip_prefix("master.key:") {
                    let trimmed = cred_path.trim();
                    if !trimmed.is_empty() {
                        unit.load_credential_master_key = Some(PathBuf::from(trimmed));
                    }
                }
            }
            "ReadWritePaths" => {
                if value.is_empty() {
                    unit.read_write_paths.clear();
                } else {
                    for token in split_systemd_tokens(value) {
                        let stripped = token.strip_prefix('-').unwrap_or(&token);
                        if !stripped.is_empty() {
                            unit.read_write_paths.push(PathBuf::from(stripped));
                        }
                    }
                }
            }
            "Environment" => {
                if value.is_empty() {
                    unit.environment.clear();
                } else {
                    for token in split_systemd_tokens(value) {
                        if let Some((env_k, env_v)) = token.split_once('=') {
                            unit.environment.insert(env_k.to_owned(), env_v.to_owned());
                        }
                    }
                }
            }
            "EnvironmentFile" => {
                if value.is_empty() {
                    unit.environment_files.clear();
                } else {
                    let stripped = value.strip_prefix('-').unwrap_or(value).trim();
                    let unquoted = stripped
                        .strip_prefix('"')
                        .and_then(|s| s.strip_suffix('"'))
                        .unwrap_or(stripped);
                    if !unquoted.is_empty() {
                        unit.environment_files.push(PathBuf::from(unquoted));
                    }
                }
            }
            _ => {}
        }
    }

    unit
}

fn split_systemd_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
            }
            '\\' if in_quotes => {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn xml_unescape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after_amp = &rest[amp_idx + 1..];
        if let Some(semi_idx) = after_amp.find(';') {
            let entity = &after_amp[..semi_idx];
            match entity {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                _ => {
                    out.push('&');
                    out.push_str(entity);
                    out.push(';');
                }
            }
            rest = &after_amp[semi_idx + 1..];
        } else {
            out.push('&');
            rest = after_amp;
        }
    }
    out.push_str(rest);
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum XmlToken {
    Open(String),
    Close(String),
    SelfClose(String),
    Text(String),
}

fn tokenize_plist_xml(input: &str) -> Vec<XmlToken> {
    let mut tokens = Vec::new();
    let mut rest = input;

    while !rest.is_empty() {
        let Some(lt) = rest.find('<') else {
            let text = rest;
            if !text.is_empty() {
                tokens.push(XmlToken::Text(xml_unescape(text)));
            }
            break;
        };
        if lt > 0 {
            tokens.push(XmlToken::Text(xml_unescape(&rest[..lt])));
        }
        let after_lt = &rest[lt + 1..];
        if let Some(comment_rest) = after_lt.strip_prefix("!--") {
            let Some(end) = comment_rest.find("-->") else {
                break;
            };
            rest = &comment_rest[end + 3..];
            continue;
        }
        if after_lt.starts_with('?') {
            let Some(end) = after_lt.find("?>") else {
                break;
            };
            rest = &after_lt[end + 2..];
            continue;
        }
        if after_lt.starts_with('!') {
            let Some(end) = after_lt.find('>') else {
                break;
            };
            rest = &after_lt[end + 1..];
            continue;
        }
        let Some(gt) = after_lt.find('>') else {
            break;
        };
        let inner = after_lt[..gt].trim();
        rest = &after_lt[gt + 1..];
        if let Some(name) = inner.strip_prefix('/') {
            tokens.push(XmlToken::Close(name.trim().to_owned()));
        } else if let Some(name) = inner.strip_suffix('/') {
            let tag = name.split_whitespace().next().unwrap_or("");
            if !tag.is_empty() {
                tokens.push(XmlToken::SelfClose(tag.to_owned()));
            }
        } else {
            let tag = inner.split_whitespace().next().unwrap_or("");
            if !tag.is_empty() {
                tokens.push(XmlToken::Open(tag.to_owned()));
            }
        }
    }

    tokens
}

fn read_xml_string_element(
    tokens: &[XmlToken],
    idx: &mut usize,
    expected_tag: &str,
) -> Option<String> {
    let mut text = String::new();
    while *idx < tokens.len() {
        match &tokens[*idx] {
            XmlToken::Text(s) => {
                text.push_str(s);
                *idx += 1;
            }
            XmlToken::Close(name) if name == expected_tag => {
                *idx += 1;
                return Some(text);
            }
            _ => {
                return None;
            }
        }
    }
    None
}

fn skip_xml_element(tokens: &[XmlToken], idx: &mut usize, tag: &str) {
    let mut depth = 1_usize;
    while *idx < tokens.len() && depth > 0 {
        match &tokens[*idx] {
            XmlToken::Open(name) if name == tag => depth += 1,
            XmlToken::Close(name) if name == tag => depth -= 1,
            _ => {}
        }
        *idx += 1;
    }
}

fn parse_plist_string_array(tokens: &[XmlToken], idx: &mut usize) -> Vec<String> {
    let mut items = Vec::new();
    while *idx < tokens.len() {
        match &tokens[*idx] {
            XmlToken::Open(name) if name == "string" => {
                *idx += 1;
                if let Some(s) = read_xml_string_element(tokens, idx, "string") {
                    items.push(s);
                }
            }
            XmlToken::Open(name) => {
                let tag = name.clone();
                *idx += 1;
                skip_xml_element(tokens, idx, &tag);
            }
            XmlToken::Close(name) if name == "array" => {
                *idx += 1;
                break;
            }
            _ => {
                *idx += 1;
            }
        }
    }
    items
}

fn parse_plist_string_dict(tokens: &[XmlToken], idx: &mut usize) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut current_key: Option<String> = None;
    while *idx < tokens.len() {
        match &tokens[*idx] {
            XmlToken::Open(name) if name == "key" => {
                *idx += 1;
                current_key = read_xml_string_element(tokens, idx, "key");
            }
            XmlToken::Open(name) if name == "string" => {
                *idx += 1;
                if let Some(val) = read_xml_string_element(tokens, idx, "string")
                    && let Some(key) = current_key.take()
                {
                    map.insert(key, val);
                }
            }
            XmlToken::Open(name) => {
                let tag = name.clone();
                *idx += 1;
                current_key = None;
                skip_xml_element(tokens, idx, &tag);
            }
            XmlToken::SelfClose(_) => {
                current_key = None;
                *idx += 1;
            }
            XmlToken::Close(name) if name == "dict" => {
                *idx += 1;
                break;
            }
            _ => {
                *idx += 1;
            }
        }
    }
    map
}

fn parse_launchd_plist(contents: &str) -> LaunchdPlist {
    let tokens = tokenize_plist_xml(contents);
    let mut plist = LaunchdPlist::default();
    let mut idx = 0_usize;

    while idx < tokens.len() {
        if matches!(&tokens[idx], XmlToken::Open(name) if name == "dict") {
            idx += 1;
            break;
        }
        idx += 1;
    }

    let mut current_key: Option<String> = None;
    while idx < tokens.len() {
        match &tokens[idx] {
            XmlToken::Open(name) if name == "key" => {
                idx += 1;
                current_key = read_xml_string_element(&tokens, &mut idx, "key");
            }
            XmlToken::Open(name) if name == "array" => {
                idx += 1;
                if current_key.as_deref() == Some("ProgramArguments") {
                    plist.program_arguments = parse_plist_string_array(&tokens, &mut idx);
                } else {
                    skip_xml_element(&tokens, &mut idx, "array");
                }
                current_key = None;
            }
            XmlToken::Open(name) if name == "string" => {
                idx += 1;
                if let Some(val) = read_xml_string_element(&tokens, &mut idx, "string")
                    && current_key.as_deref() == Some("WorkingDirectory")
                {
                    plist.working_directory = Some(PathBuf::from(val));
                }
                current_key = None;
            }
            XmlToken::Open(name) if name == "dict" => {
                idx += 1;
                if current_key.as_deref() == Some("EnvironmentVariables") {
                    plist.environment_variables = parse_plist_string_dict(&tokens, &mut idx);
                } else {
                    skip_xml_element(&tokens, &mut idx, "dict");
                }
                current_key = None;
            }
            XmlToken::Open(name) => {
                let tag = name.clone();
                idx += 1;
                skip_xml_element(&tokens, &mut idx, &tag);
                current_key = None;
            }
            XmlToken::SelfClose(_) => {
                current_key = None;
                idx += 1;
            }
            XmlToken::Close(name) if name == "dict" => {
                break;
            }
            _ => {
                idx += 1;
            }
        }
    }

    plist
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

    use super::{
        CheckStatus, ProtectHome, ServiceIsolationKind, check_runtime_config, parse_launchd_plist,
        parse_systemd_unit,
    };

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

    #[test]
    fn parses_direct_systemd_unit_fields() {
        let unit = "\
# comment
[Unit]
Description=Micro Agents

[Service]
User=micro-agents
LoadCredential=master.key:/etc/micro-agents/master.key
ProtectHome=yes
ReadWritePaths=/var/lib/micro-agents
ReadWritePaths=\"/var/cache/micro agents\" -/opt/extra
Environment=\"FOO=bar baz\" MICRO_AGENTS_MASTER_KEY_FILE=/etc/micro-agents/env.key
EnvironmentFile=-/etc/micro-agents/daemon.env
ExecStart=/usr/local/bin/micro-agents --config /var/lib/micro-agents/runtime.toml daemon
";
        let parsed = parse_systemd_unit(unit);
        assert_eq!(parsed.mode(), Some(ServiceIsolationKind::Direct));
        assert_eq!(parsed.user.as_deref(), Some("micro-agents"));
        assert_eq!(parsed.effective_group(), Some("micro-agents"));
        assert_eq!(
            parsed.load_credential_master_key,
            Some(PathBuf::from("/etc/micro-agents/master.key"))
        );
        assert_eq!(parsed.protect_home, ProtectHome::Yes);
        assert_eq!(
            parsed.read_write_paths,
            vec![
                PathBuf::from("/var/lib/micro-agents"),
                PathBuf::from("/var/cache/micro agents"),
                PathBuf::from("/opt/extra"),
            ]
        );
        assert_eq!(
            parsed
                .environment
                .get("MICRO_AGENTS_MASTER_KEY_FILE")
                .map(String::as_str),
            Some("/etc/micro-agents/env.key")
        );
        assert_eq!(
            parsed.environment.get("FOO").map(String::as_str),
            Some("bar baz")
        );
        assert_eq!(
            parsed.environment_files,
            vec![PathBuf::from("/etc/micro-agents/daemon.env")]
        );
    }

    #[test]
    fn parses_jailer_systemd_unit_fields() {
        let unit = "\
[Service]
SupplementaryGroups=kvm
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=/var/lib/micro-agents -/srv/jailer -/sys/fs/cgroup/firecracker
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SYS_CHROOT
";
        let parsed = parse_systemd_unit(unit);
        assert_eq!(parsed.mode(), Some(ServiceIsolationKind::Jailer));
        assert_eq!(parsed.user, None);
        assert_eq!(parsed.effective_group(), None);
        assert_eq!(parsed.protect_home, ProtectHome::ReadOnly);
        assert_eq!(
            parsed.read_write_paths,
            vec![
                PathBuf::from("/var/lib/micro-agents"),
                PathBuf::from("/srv/jailer"),
                PathBuf::from("/sys/fs/cgroup/firecracker"),
            ]
        );
    }

    #[test]
    fn parses_macos_launchd_plist_fields() {
        let plist = "\
<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<!-- comment -->
<plist version=\"1.0\">
<dict>
    <key>Label</key>
    <string>io.micro-agents.daemon</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/micro-agents</string>
        <string>--config</string>
        <string>/Users/dev/a&amp;b/runtime.toml</string>
        <string>daemon</string>
    </array>
    <key>WorkingDirectory</key>
    <string>/Users/dev/a&amp;b</string>
    <key>KeepAlive</key>
    <dict>
        <key>WorkingDirectory</key>
        <string>/should/be/ignored</string>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>EnvironmentVariables</key>
    <dict>
        <key>MICRO_AGENTS__RUNTIME_DIR</key>
        <string>/Users/dev/a&amp;b</string>
        <key>MICRO_AGENTS_MASTER_KEY_FILE</key>
        <string>/Users/dev/secret&apos;s.key</string>
    </dict>
</dict>
</plist>
";
        let parsed = parse_launchd_plist(plist);
        assert_eq!(
            parsed.program_arguments,
            vec![
                "/usr/local/bin/micro-agents",
                "--config",
                "/Users/dev/a&b/runtime.toml",
                "daemon",
            ]
        );
        assert_eq!(
            parsed.working_directory,
            Some(PathBuf::from("/Users/dev/a&b"))
        );
        assert_eq!(
            parsed
                .environment_variables
                .get("MICRO_AGENTS__RUNTIME_DIR")
                .map(String::as_str),
            Some("/Users/dev/a&b")
        );
        assert_eq!(
            parsed
                .environment_variables
                .get("MICRO_AGENTS_MASTER_KEY_FILE")
                .map(String::as_str),
            Some("/Users/dev/secret's.key")
        );
    }
}
