//! Closed, `SandboxId`-validated wire protocol and startup-pinned configuration for the
//! privilege-separated Firecracker **Jail Broker**.

use std::path::{Path, PathBuf};
use std::time::Duration;

use ma_core::config::RuntimeConfig;
use ma_core::ids::SandboxId;
use ma_core::traits::VmmError;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::firecracker::backend::ALL_VSOCK_PORTS;
use crate::firecracker::cgroup::CGROUP_V2_ROOT;
use crate::firecracker::isolation::{DEFAULT_API_SOCKET_TIMEOUT_SECS, sanitize_jailer_id};

/// Maximum serialized JSON payload size accepted on the Jail Broker socketpair (`64 KiB`).
pub const MAX_BROKER_FRAME_LEN: usize = 64 * 1024;

/// Startup-pinned host configuration owned exclusively by the privileged **Jail Broker**.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerConfig {
    /// Path to the host `firecracker` binary passed to `jailer --exec-file`.
    pub firecracker_binary: PathBuf,
    /// Path to the host `jailer` binary.
    pub jailer_binary: PathBuf,
    /// Base directory where `jailer` creates per-VM chroot jails (for example `/srv/jailer`).
    pub chroot_base_dir: PathBuf,
    /// Unified `cgroup v2` mount point (defaults to `/sys/fs/cgroup`).
    pub cgroup_v2_mount: PathBuf,
    /// Optional parent `cgroup v2` path passed to `jailer --parent-cgroup`.
    pub parent_cgroup: Option<String>,
    /// Cgroup hierarchy version passed to `jailer --cgroup-version`.
    pub cgroup_version: u8,
    /// Optional NUMA node pinning passed to `jailer --numa-node`.
    pub numa_node: Option<u32>,
    /// Inclusive start of the per-Sandbox UID/GID pool (`>= 1`).
    pub uid_range_start: u32,
    /// Inclusive end of the per-Sandbox UID/GID pool.
    pub uid_range_end: u32,
    /// Numeric UID of the unprivileged Runtime `daemon_user` (never allocated to a Sandbox).
    pub daemon_uid: u32,
    /// Maximum wait for Firecracker to create its API socket inside the jail.
    pub api_socket_timeout: Duration,
    /// Startup-pinned host source directories permitted for read-only staging into jails.
    pub allowed_source_dirs: Vec<PathBuf>,
}

/// Resolves a configured host path against `current_dir` when relative so startup-pinned
/// directory checks succeed even when `runtime_dir` is configured as a relative path such as `.micro-agents`.
#[must_use]
pub(crate) fn absolutize_host_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path))
    }
}

impl BrokerConfig {
    /// Builds a [`BrokerConfig`] from [`RuntimeConfig`] and the resolved `daemon_uid`.
    #[must_use]
    pub fn from_runtime_config(config: &RuntimeConfig, daemon_uid: u32) -> Self {
        let runtime_dir = absolutize_host_path(&config.runtime_dir);
        let assets_dir = runtime_dir.join("assets");
        Self {
            firecracker_binary: assets_dir.join("firecracker"),
            jailer_binary: assets_dir.join("jailer"),
            chroot_base_dir: absolutize_host_path(&config.vmm.jailer.chroot_base_dir),
            cgroup_v2_mount: PathBuf::from(CGROUP_V2_ROOT),
            parent_cgroup: config.vmm.jailer.parent_cgroup.clone(),
            cgroup_version: 2,
            numa_node: config.vmm.jailer.numa_node,
            uid_range_start: config.vmm.jailer.uid_range_start,
            uid_range_end: config.vmm.jailer.uid_range_end,
            daemon_uid,
            api_socket_timeout: Duration::from_secs(DEFAULT_API_SOCKET_TIMEOUT_SECS),
            allowed_source_dirs: vec![
                assets_dir,
                runtime_dir.join("images"),
                runtime_dir.join("workspaces"),
                runtime_dir.join("sandboxes"),
            ],
        }
    }
}

/// Typed request sent from the unprivileged Runtime to the **Jail Broker**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum BrokerWireRequest {
    /// Prepare a jailed chroot, stage inputs, pre-bind 5 vsock listeners, and spawn `jailer`.
    ///
    /// Must carry exactly 2 `SCM_RIGHTS` descriptors: `[scratch_fd, console_fd]`.
    Spawn {
        /// Canonical `SandboxId` (`sbx_<ULID>`).
        sandbox_id: String,
        /// Host path to `vmlinux` (must reside under a pinned source directory).
        kernel_image_path: PathBuf,
        /// Host path to `initramfs` (must reside under a pinned source directory).
        initramfs_path: PathBuf,
        /// Host path to read-only OCI rootfs image (must reside under a pinned source directory).
        rootfs_path: PathBuf,
        /// Optional host path to read-only Workspace image (must reside under a pinned source directory).
        workspace_path: Option<PathBuf>,
    },
    /// Open a connected Firecracker API `UnixStream` inside the jail and return it via `SCM_RIGHTS`.
    ConnectApi {
        /// Canonical `SandboxId` (`sbx_<ULID>`).
        sandbox_id: String,
    },
    /// Wait for or terminate a tracked jailed VMM process (`SIGTERM` -> `SIGKILL`).
    Stop {
        /// Canonical `SandboxId` (`sbx_<ULID>`).
        sandbox_id: String,
        /// Graceful wait window in milliseconds before `SIGTERM`/`SIGKILL` escalation.
        grace_ms: u64,
    },
    /// Kill any survivor, remove the jailed chroot and cgroup, and release the Sandbox UID/GID.
    Destroy {
        /// Canonical `SandboxId` (`sbx_<ULID>`).
        sandbox_id: String,
    },
    /// Sweep stale `sbx-*` jails and `jailer` cgroups that belong to no live broker-tracked Sandbox.
    ReapOrphans,
}

impl BrokerWireRequest {
    /// Returns the exact number of `SCM_RIGHTS` file descriptors this request must carry.
    #[must_use]
    pub const fn expected_fd_count(&self) -> usize {
        match self {
            Self::Spawn { .. } => 2,
            Self::ConnectApi { .. }
            | Self::Stop { .. }
            | Self::Destroy { .. }
            | Self::ReapOrphans => 0,
        }
    }
}

/// Error category returned by the **Jail Broker** and mapped back into [`VmmError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrokerErrorKind {
    /// Invalid `SandboxId`, path outside pinned directories, symlink violation, or malformed frame.
    InvalidInput,
    /// Requested resource or asset does not exist.
    NotFound,
    /// Privileged OS operation failed due to permissions.
    PermissionDenied,
    /// Per-Sandbox UID pool exhausted.
    Exhausted,
    /// General VMM, cgroup, or process management error.
    Backend,
}

impl BrokerErrorKind {
    /// Converts a broker error kind and message into a [`VmmError`].
    #[must_use]
    pub fn into_vmm_error(self, message: String) -> VmmError {
        match self {
            Self::InvalidInput | Self::PermissionDenied => VmmError::invalid_input(message),
            Self::NotFound => VmmError::not_found(message),
            Self::Exhausted | Self::Backend => VmmError::backend(message),
        }
    }
}

/// Typed response returned by the **Jail Broker** to the Runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BrokerWireResponse {
    /// Jailed VMM spawned and API socket is ready; carries 5 pre-bound vsock listener FDs.
    Spawned {
        /// Host PID of the spawned `jailer`/Firecracker process.
        pid: u32,
        /// Allocated jailed host UID.
        uid: u32,
        /// Allocated jailed host GID.
        gid: u32,
        /// `cgroup v2` directory created by `jailer` for this instance, if `cgroup_version == 2`.
        jailer_cgroup: Option<PathBuf>,
    },
    /// Connected to the jailed Firecracker API socket; carries 1 `UnixStream` FD.
    ApiConnected,
    /// Tracked jailed VMM stopped and reaped.
    Stopped {
        /// Exit code if the VMM exited normally.
        exit_code: Option<i32>,
        /// Terminating signal if the VMM exited due to a signal.
        signal: Option<i32>,
        /// Whether the `jailer` cgroup recorded an OOM kill.
        oom_killed: bool,
    },
    /// Jailed chroot, cgroup, and UID/GID allocation removed.
    Destroyed,
    /// Orphan sweep finished.
    Reaped {
        /// Number of stale jails and cgroups removed.
        count: u32,
    },
    /// Broker rejected or failed the operation.
    Error {
        /// Machine-readable error category.
        kind: BrokerErrorKind,
        /// Human-readable diagnostic message.
        message: String,
    },
}

impl BrokerWireResponse {
    /// Returns the exact number of `SCM_RIGHTS` file descriptors this response carries.
    #[must_use]
    pub const fn expected_fd_count(&self) -> usize {
        match self {
            Self::Spawned { .. } => ALL_VSOCK_PORTS.len(),
            Self::ApiConnected => 1,
            Self::Stopped { .. } | Self::Destroyed | Self::Reaped { .. } | Self::Error { .. } => 0,
        }
    }
}

/// Encodes a broker protocol message with a 4-byte big-endian length prefix.
///
/// # Errors
///
/// Returns [`VmmError`] if JSON serialization fails or the payload exceeds [`MAX_BROKER_FRAME_LEN`].
pub fn encode_broker_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, VmmError> {
    let body = serde_json::to_vec(msg)
        .map_err(|err| VmmError::backend(format!("failed serializing broker frame: {err}")))?;
    if body.len() > MAX_BROKER_FRAME_LEN {
        return Err(VmmError::invalid_input(format!(
            "broker frame length {} exceeds cap {MAX_BROKER_FRAME_LEN}",
            body.len()
        )));
    }
    let len_u32 = u32::try_from(body.len())
        .map_err(|_overflow| VmmError::invalid_input("broker frame length overflows u32"))?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decodes a JSON broker protocol payload (excluding its 4-byte length prefix).
///
/// # Errors
///
/// Returns [`VmmError`] if the payload exceeds [`MAX_BROKER_FRAME_LEN`] or is invalid JSON.
pub fn decode_broker_frame<T: DeserializeOwned>(payload: &[u8]) -> Result<T, VmmError> {
    if payload.len() > MAX_BROKER_FRAME_LEN {
        return Err(VmmError::invalid_input(format!(
            "broker frame length {} exceeds cap {MAX_BROKER_FRAME_LEN}",
            payload.len()
        )));
    }
    serde_json::from_slice(payload)
        .map_err(|err| VmmError::invalid_input(format!("invalid broker frame JSON: {err}")))
}

/// Strictly validates a raw `SandboxId` string from the Runtime and returns `(SandboxId, jailer_id)`.
///
/// Requires canonical `sbx_<ULID>` formatting (rejecting lowercase, whitespace, slashes, or
/// traversal segments) and a valid Firecracker `jailer` `--id` (`sbx-[A-Za-z0-9-]+`).
///
/// # Errors
///
/// Returns [`VmmError`] if `raw` is not a canonical `SandboxId` or cannot form a safe jailer ID.
pub fn validate_broker_sandbox_id(raw: &str) -> Result<(SandboxId, String), VmmError> {
    let parsed: SandboxId = raw.parse().map_err(|err| {
        VmmError::invalid_input(format!(
            "invalid sandbox_id '{raw}' in broker request: {err}"
        ))
    })?;
    if parsed.as_str() != raw {
        return Err(VmmError::invalid_input(format!(
            "non-canonical sandbox_id '{raw}' (expected '{}')",
            parsed.as_str()
        )));
    }
    let jailer_id = sanitize_jailer_id(&parsed)?;
    Ok((parsed, jailer_id))
}
