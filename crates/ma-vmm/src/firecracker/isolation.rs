//! Firecracker child isolation modes (`direct` rootless default with built-in strict seccomp and
//! `PR_SET_PDEATHSIG(SIGKILL)`, plus opt-in `jailer`) and `/dev/kvm` preflight checks.

use std::io;
use std::path::{Path, PathBuf};

use ma_core::ids::SandboxId;
use ma_core::traits::VmmError;

use crate::firecracker::cgroup::CGROUP_V2_ROOT;

/// Canonical Linux KVM device path.
pub const DEFAULT_KVM_DEVICE_PATH: &str = "/dev/kvm";
/// Pinned Firecracker release version targeted by launch flags and API calls.
///
/// Firecracker `v1.10.1` enables strict seccomp filtering by default and removed the legacy
/// `--seccomp-level` CLI flag. Upgrades must be performed manually after reviewing Firecracker
/// CLI deprecations and behavior changes.
pub const PINNED_FIRECRACKER_VERSION: &str = "v1.10.1";
/// Maximum Firecracker jailer `--id` length enforced by Firecracker upstream.
pub const MAX_JAILER_ID_LEN: usize = 64;
/// Default wait (in seconds) for Firecracker to create its API socket.
pub const DEFAULT_API_SOCKET_TIMEOUT_SECS: u64 = 5;
/// Default inclusive start of the per-Sandbox `jailer` UID/GID pool.
pub const DEFAULT_JAILER_UID_RANGE_START: u32 = 60_000;
/// Default inclusive end of the per-Sandbox `jailer` UID/GID pool.
pub const DEFAULT_JAILER_UID_RANGE_END: u32 = 64_999;

/// Isolation strategy for launching each Firecracker child process.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum IsolationMode {
    /// Rootless default: spawns `firecracker` directly with default strict seccomp filtering and
    /// `PR_SET_PDEATHSIG(SIGKILL)` inside a delegated `cgroup v2` leaf.
    #[default]
    Direct,
    /// Hardened Linux VPS mode: launches Firecracker through `jailer` with chroot/UID drop.
    Jailer(JailerConfig),
}

/// Configuration for opt-in Firecracker `jailer` isolation mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JailerConfig {
    /// Path to the `jailer` binary.
    pub jailer_binary: PathBuf,
    /// Base directory where `jailer` constructs per-VM chroot jails (for example `/srv/jailer`).
    pub chroot_base_dir: PathBuf,
    /// Inclusive start of the per-Sandbox numeric UID/GID pool (`>= 1`).
    pub uid_range_start: u32,
    /// Inclusive end of the per-Sandbox numeric UID/GID pool (`>= uid_range_start`).
    pub uid_range_end: u32,
    /// Optional NUMA node pinning.
    pub numa_node: Option<u32>,
    /// Optional parent cgroup path passed to `--parent-cgroup`.
    pub parent_cgroup: Option<String>,
    /// Cgroup hierarchy version passed to `--cgroup-version` (`2` for unified `cgroup v2`).
    pub cgroup_version: u8,
    /// `cgroup v2` mount point where `jailer` places per-VM cgroups (defaults to `/sys/fs/cgroup`).
    pub cgroup_v2_mount: PathBuf,
}

impl Default for JailerConfig {
    fn default() -> Self {
        Self {
            jailer_binary: PathBuf::from("jailer"),
            chroot_base_dir: PathBuf::from("/srv/jailer"),
            uid_range_start: DEFAULT_JAILER_UID_RANGE_START,
            uid_range_end: DEFAULT_JAILER_UID_RANGE_END,
            numa_node: None,
            parent_cgroup: None,
            cgroup_version: 2,
            cgroup_v2_mount: PathBuf::from(CGROUP_V2_ROOT),
        }
    }
}

/// Resolved command-line invocation for launching Firecracker directly or through `jailer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchSpec {
    /// Executable binary path (`firecracker` or `jailer`).
    pub program: PathBuf,
    /// Ordered CLI arguments.
    pub args: Vec<String>,
    /// Effective host path to the Firecracker Unix API socket.
    pub effective_api_sock: PathBuf,
    /// Optional jailer chroot root directory (`<chroot_base>/firecracker/<id>/root`).
    pub chroot_root: Option<PathBuf>,
}

/// Sanitizes and validates a Firecracker/jailer instance ID (`[A-Za-z0-9-]{1,64}`).
///
/// Replaces underscores (such as `sbx_...`) with hyphens so ULID-backed [`SandboxId`] values
/// always satisfy Firecracker `jailer`'s strict alphanumeric-and-hyphen `--id` constraint.
///
/// # Errors
///
/// Returns [`VmmError`] if the normalized ID is empty, exceeds [`MAX_JAILER_ID_LEN`], or
/// contains unsupported characters.
pub fn sanitize_jailer_id(sandbox_id: &SandboxId) -> Result<String, VmmError> {
    let normalized: String = sandbox_id
        .as_str()
        .chars()
        .map(|c| if c == '_' { '-' } else { c })
        .collect();
    if normalized.is_empty() || normalized.len() > MAX_JAILER_ID_LEN {
        return Err(VmmError::invalid_input(format!(
            "Firecracker instance id '{normalized}' length must be in 1..={MAX_JAILER_ID_LEN}"
        )));
    }
    if !normalized
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err(VmmError::invalid_input(format!(
            "Firecracker instance id '{normalized}' must contain only [A-Za-z0-9-]"
        )));
    }
    Ok(normalized)
}

/// Builds the rootless `direct` Firecracker launch specification for [`PINNED_FIRECRACKER_VERSION`].
///
/// Strict seccomp filtering is enabled by default in Firecracker `v1.10.1`, so neither
/// `--no-seccomp` nor the removed `--seccomp-level` flag is passed.
#[must_use]
pub fn build_direct_launch_spec(
    firecracker_binary: &Path,
    sandbox_id: &SandboxId,
    api_sock: &Path,
) -> LaunchSpec {
    let id = sanitize_jailer_id(sandbox_id).unwrap_or_else(|_| "ma-sandbox".to_owned());
    let args = vec![
        "--api-sock".to_owned(),
        api_sock.to_string_lossy().into_owned(),
        "--id".to_owned(),
        id,
    ];
    LaunchSpec {
        program: firecracker_binary.to_path_buf(),
        args,
        effective_api_sock: api_sock.to_path_buf(),
        chroot_root: None,
    }
}

/// Builds the opt-in `jailer` launch specification targeting `cgroup v2` and [`PINNED_FIRECRACKER_VERSION`]
/// with an allocated per-Sandbox non-zero `uid`/`gid`.
///
/// # Errors
///
/// Returns [`VmmError`] if `sandbox_id` cannot form a valid jailer ID, `uid`/`gid` is `0`, or
/// `cgroup_version` is invalid.
pub fn build_jailer_launch_spec(
    firecracker_binary: &Path,
    sandbox_id: &SandboxId,
    jailer: &JailerConfig,
    uid: u32,
    gid: u32,
) -> Result<LaunchSpec, VmmError> {
    if uid == 0 || gid == 0 {
        return Err(VmmError::invalid_input(format!(
            "jailed Firecracker uid ({uid}) and gid ({gid}) must both be non-zero"
        )));
    }
    if jailer.cgroup_version != 1 && jailer.cgroup_version != 2 {
        return Err(VmmError::invalid_input(format!(
            "invalid jailer cgroup_version {} (expected 1 or 2)",
            jailer.cgroup_version
        )));
    }
    let id = sanitize_jailer_id(sandbox_id)?;
    let chroot_root = jail_exec_dir(firecracker_binary, jailer)
        .join(&id)
        .join("root");
    let effective_api_sock = chroot_root.join("run").join("firecracker.socket");

    let mut args = vec![
        "--id".to_owned(),
        id,
        "--exec-file".to_owned(),
        firecracker_binary.to_string_lossy().into_owned(),
        "--uid".to_owned(),
        uid.to_string(),
        "--gid".to_owned(),
        gid.to_string(),
        "--chroot-base-dir".to_owned(),
        jailer.chroot_base_dir.to_string_lossy().into_owned(),
        "--cgroup-version".to_owned(),
        jailer.cgroup_version.to_string(),
    ];

    if let Some(numa) = jailer.numa_node {
        args.push("--numa-node".to_owned());
        args.push(numa.to_string());
    }
    if let Some(parent_cg) = &jailer.parent_cgroup {
        args.push("--parent-cgroup".to_owned());
        args.push(parent_cg.clone());
    }

    Ok(LaunchSpec {
        program: jailer.jailer_binary.clone(),
        args,
        effective_api_sock,
        chroot_root: Some(chroot_root),
    })
}

/// Directory under which `jailer` creates one `<id>/root` chroot per instance
/// (`<chroot_base>/<exec file name>`).
#[must_use]
pub fn jail_exec_dir(firecracker_binary: &Path, jailer: &JailerConfig) -> PathBuf {
    jailer
        .chroot_base_dir
        .join(exec_file_name(firecracker_binary))
}

/// Returns the parent `cgroup v2` directory used by `jailer` for per-instance cgroups.
///
/// Resolves to `<cgroup_v2_mount>/<parent_cgroup or exec file name>`, or `None` when
/// `cgroup_version != 2`.
#[must_use]
pub fn jailer_cgroup_parent_dir(
    firecracker_binary: &Path,
    jailer: &JailerConfig,
) -> Option<PathBuf> {
    if jailer.cgroup_version != 2 {
        return None;
    }
    let parent = jailer
        .parent_cgroup
        .as_deref()
        .map(|p| p.trim_start_matches('/'))
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| exec_file_name(firecracker_binary));
    Some(jailer.cgroup_v2_mount.join(parent))
}

/// `cgroup v2` directory `jailer` creates for one instance
/// (`<cgroup_v2_mount>/<parent_cgroup or exec file name>/<id>`); `None` for `cgroup v1`.
///
/// # Errors
///
/// Returns [`VmmError`] if `sandbox_id` cannot form a valid jailer ID.
pub fn jailer_cgroup_dir(
    firecracker_binary: &Path,
    sandbox_id: &SandboxId,
    jailer: &JailerConfig,
) -> Result<Option<PathBuf>, VmmError> {
    let Some(parent_dir) = jailer_cgroup_parent_dir(firecracker_binary, jailer) else {
        return Ok(None);
    };
    let id = sanitize_jailer_id(sandbox_id)?;
    Ok(Some(parent_dir.join(id)))
}

fn exec_file_name(firecracker_binary: &Path) -> &str {
    firecracker_binary
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("firecracker")
}

/// Formats an actionable `/dev/kvm` failure message tailored for Linux and WSL 2 hosts.
#[must_use]
pub fn format_kvm_error_message(kvm_path: &Path, io_err: &io::Error, is_wsl: bool) -> String {
    let display = kvm_path.display();
    match (io_err.kind(), is_wsl) {
        (io::ErrorKind::NotFound, true) => format!(
            "KVM device '{display}' not found under WSL 2 ({io_err}). \
             Enable `nestedVirtualization=true` in %USERPROFILE%\\.wslconfig, restart WSL (`wsl --shutdown`), \
             and load `sudo modprobe kvm_amd` (AMD) or `sudo modprobe kvm_intel` (Intel); \
             Micro Agents requires hardware MicroVM isolation and never falls back to containers"
        ),
        (io::ErrorKind::PermissionDenied, true) => format!(
            "KVM device '{display}' is not readable/writable under WSL 2 ({io_err}). \
             Add your user to the `kvm` group (`sudo usermod -aG kvm $USER`) and ensure `/dev/kvm` has `0660` root:kvm permissions"
        ),
        (io::ErrorKind::NotFound, false) => format!(
            "KVM device '{display}' not found ({io_err}). \
             Verify CPU virtualization (VT-x/AMD-V or nested KVM on VPS) is enabled and load `modprobe kvm_intel` or `modprobe kvm_amd`"
        ),
        (io::ErrorKind::PermissionDenied, false) => format!(
            "KVM device '{display}' permission denied ({io_err}). \
             Grant access via `sudo usermod -aG kvm $USER` (or `SupplementaryGroups=kvm` in systemd)"
        ),
        (_, true) => format!(
            "failed opening KVM device '{display}' under WSL 2 ({io_err}); \
             verify nestedVirtualization=true, `kvm_amd`/`kvm_intel` module, and `kvm` group access"
        ),
        (_, false) => format!(
            "failed opening KVM device '{display}' ({io_err}); verify host KVM support and `kvm` group permissions"
        ),
    }
}

/// Verifies `/dev/kvm` exists and is readable/writable on Linux, failing fast with actionable advice.
///
/// # Errors
///
/// Returns [`VmmError`] when `/dev/kvm` is missing, inaccessible, or on a non-Linux platform.
pub fn check_kvm_device(kvm_path: &Path) -> Result<(), VmmError> {
    #[cfg(target_os = "linux")]
    {
        use std::fs::OpenOptions;
        let is_wsl = ma_core::config::detect_wsl();
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(kvm_path)
            .map(|_file| ())
            .map_err(|err| VmmError::backend(format_kvm_error_message(kvm_path, &err, is_wsl)))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = kvm_path;
        Err(VmmError::unsupported(
            "Firecracker /dev/kvm virtualization requires a Linux or WSL 2 host",
        ))
    }
}

/// Registers `PR_SET_PDEATHSIG(SIGKILL)` on a newly forked Firecracker child process so any
/// abrupt termination of the Runtime daemon immediately kills all Sandbox VMM children.
///
/// Meant for `CommandExt::pre_exec`: it makes only async-signal-safe calls (`prctl`, `getppid`,
/// `_exit`) and never allocates. If the process is no longer a child of `parent_pid` (the
/// parent died before `prctl` ran), it exits immediately with status 1.
///
/// The kernel clears the parent-death signal when the process changes credentials, so it does
/// not survive `jailer`'s uid/gid drop; jailed launches also use
/// [`crate::firecracker::watchdog::ParentDeathWatchdog`].
///
/// # Errors
///
/// Returns an I/O error if `prctl(PR_SET_PDEATHSIG, SIGKILL)` fails.
#[cfg(target_os = "linux")]
pub fn pre_exec_set_pdeathsig_sigkill(parent_pid: libc::pid_t) -> io::Result<()> {
    let signal = libc::c_ulong::from(libc::SIGKILL.unsigned_abs());
    // SAFETY: `prctl(PR_SET_PDEATHSIG, sig)` takes plain integers; `prctl` is variadic, so the
    // argument is passed as the `unsigned long` the kernel reads.
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, signal) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `getppid` has no preconditions.
    if unsafe { libc::getppid() } != parent_pid {
        // SAFETY: `_exit` takes a plain status and terminates the process without unwinding.
        unsafe { libc::_exit(1) };
    }
    Ok(())
}
