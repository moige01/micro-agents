//! Linux `JailBroker` client seam, `socketpair` + `SCM_RIGHTS` RPC client, and privileged
//! synchronous broker server loop.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener as StdUnixListener, UnixStream as StdUnixStream};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ma_core::ids::SandboxId;
use ma_core::traits::{VmmError, VmmExitStatus};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex as AsyncMutex;

use super::pinning::{copy_sparse_fd_to_jail, maybe_chown, stage_pinned_input_into_jail};
use super::protocol::{
    BrokerConfig, BrokerErrorKind, BrokerWireRequest, BrokerWireResponse, decode_broker_frame,
    encode_broker_frame, validate_broker_sandbox_id,
};
use super::transport::{recv_msg_with_fds, send_msg_with_fds};
use super::uid_pool::UidPool;
use crate::firecracker::api::VmPlanInput;
use crate::firecracker::backend::{
    ALL_VSOCK_PORTS, reap_stale_jailer_cgroups, reap_stale_jails, vsock_port_socket_path,
};
use crate::firecracker::cgroup::{CgroupLeaf, kill_and_remove_cgroup_dir};
use crate::firecracker::isolation::{
    JailerConfig, LaunchSpec, build_jailer_launch_spec, jail_exec_dir, jailer_cgroup_dir,
    jailer_cgroup_parent_dir,
};
use crate::firecracker::jail::JailLayout;

/// Interval between probes waiting for Firecracker to bind `run/firecracker.socket` inside the jail.
const API_POLL_INTERVAL: Duration = Duration::from_millis(10);
/// Grace window after `SIGTERM` before escalating to `SIGKILL` during synchronous shutdown/cleanup.
const SIGTERM_GRACE: Duration = Duration::from_millis(250);
/// Mode for `jailer` exec base directory (`<chroot>/<exec_file>`): broker-only traversal.
const JAIL_EXEC_DIR_MODE: u32 = 0o700;
/// Mode for per-instance jail directory (`<chroot>/<exec_file>/<id>`): inaccessible to unprivileged Runtime.
const JAIL_INSTANCE_DIR_MODE: u32 = 0o700;
/// Mode for Firecracker chroot root (`.../root`), pre-created before `jailer` drops privileges.
const JAIL_ROOT_MODE: u32 = 0o700;
/// Mode for copied per-Sandbox images (`vmlinux`, `initramfs`, `rootfs`, `workspace`) inside the jail.
const JAIL_PRIVATE_FILE_MODE: u32 = 0o600;

/// Inputs sent by the unprivileged Runtime to spawn one jailed Firecracker microVM.
#[derive(Debug)]
pub struct JailedSpawnRequest {
    /// Canonical `SandboxId` (`sbx_<ULID>`).
    pub sandbox_id: SandboxId,
    /// Host path to `vmlinux` kernel image (must reside in a startup-pinned directory).
    pub kernel_image_path: PathBuf,
    /// Host path to Guest Supervisor `initramfs` (must reside in a startup-pinned directory).
    pub initramfs_path: PathBuf,
    /// Host path to read-only OCI rootfs image (must reside in a startup-pinned directory).
    pub rootfs_path: PathBuf,
    /// Optional host path to read-only Workspace image (must reside in a startup-pinned directory).
    pub workspace_path: Option<PathBuf>,
    /// Unprivileged-created `scratch.ext4` file passed to the broker via `SCM_RIGHTS`.
    pub scratch_file: File,
    /// Unprivileged-created `console.log` file passed to the broker via `SCM_RIGHTS`.
    pub console_file: File,
}

/// Result returned by [`JailBroker::spawn_jailed`].
#[derive(Debug)]
pub struct JailedSpawnResponse {
    /// Host PID of the spawned `jailer`/Firecracker process.
    pub pid: u32,
    /// Distinct host UID allocated for this Sandbox.
    pub uid: u32,
    /// Distinct host GID allocated for this Sandbox.
    pub gid: u32,
    /// `cgroup v2` directory `jailer` created for this instance, if `cgroup_version == 2`.
    pub jailer_cgroup: Option<PathBuf>,
    /// Pre-bound Guest-to-Host `virtio-vsock` listeners received via `SCM_RIGHTS`.
    pub listeners: BTreeMap<u32, Arc<UnixListener>>,
}

/// Privilege-separation seam between the unprivileged Runtime and the privileged **Jail Broker**.
#[async_trait]
pub trait JailBroker: Send + Sync + std::fmt::Debug {
    /// Prepares the jail, stages inputs, binds 5 vsock listeners, and spawns `jailer`.
    ///
    /// # Errors
    ///
    /// Returns [`VmmError`] if validation, pinning, jail staging, socket passing, or `jailer`
    /// startup fails.
    async fn spawn_jailed(&self, req: JailedSpawnRequest) -> Result<JailedSpawnResponse, VmmError>;

    /// Opens a Firecracker API `UnixStream` inside the inaccessible chroot for `sandbox_id`.
    ///
    /// # Errors
    ///
    /// Returns [`VmmError`] if `sandbox_id` is invalid, not live, or the API socket connect fails.
    async fn connect_api(&self, sandbox_id: &SandboxId) -> Result<UnixStream, VmmError>;

    /// Waits for or escalates termination (`SIGTERM` -> `SIGKILL`) of a tracked jailed VMM.
    ///
    /// # Errors
    ///
    /// Returns [`VmmError`] if `sandbox_id` is invalid, not live, or broker IPC fails.
    async fn stop_jailed(
        &self,
        sandbox_id: &SandboxId,
        grace: Duration,
    ) -> Result<VmmExitStatus, VmmError>;

    /// Ensures the jailed VMM is dead, deletes its jail dir and cgroup, and releases its UID/GID.
    ///
    /// # Errors
    ///
    /// Returns [`VmmError`] if `sandbox_id` is invalid or broker IPC fails.
    async fn destroy_jailed(&self, sandbox_id: &SandboxId) -> Result<(), VmmError>;

    /// Reaps orphaned `sbx-*` jails and `jailer` cgroups belonging to no live broker Sandbox.
    ///
    /// # Errors
    ///
    /// Returns [`VmmError`] if broker IPC fails.
    async fn reap_orphans(&self) -> Result<u32, VmmError>;
}

/// Real Runtime-side [`JailBroker`] client communicating over a private `socketpair` with
/// `SCM_RIGHTS` descriptor passing.
#[derive(Debug)]
pub struct SocketJailBrokerClient {
    sock: Arc<AsyncMutex<OwnedFd>>,
}

impl SocketJailBrokerClient {
    /// Wraps the Runtime end of the broker `socketpair`, ensuring blocking mode for serialized RPCs.
    #[must_use]
    pub fn from_fd(fd: OwnedFd) -> Self {
        let _ = set_nonblocking(fd.as_raw_fd(), false);
        Self {
            sock: Arc::new(AsyncMutex::new(fd)),
        }
    }

    async fn rpc(
        &self,
        request: BrokerWireRequest,
        send_fds: Vec<OwnedFd>,
    ) -> Result<(BrokerWireResponse, Vec<OwnedFd>), VmmError> {
        let expected_send = request.expected_fd_count();
        if send_fds.len() != expected_send {
            return Err(VmmError::invalid_input(format!(
                "broker client expected {expected_send} FDs to send, got {}",
                send_fds.len()
            )));
        }
        let frame = encode_broker_frame(&request)?;
        let sock = Arc::clone(&self.sock);
        let guard = sock.lock_owned().await;

        tokio::task::spawn_blocking(move || {
            let raw_fd = guard.as_raw_fd();
            let raw_send: Vec<RawFd> = send_fds.iter().map(AsRawFd::as_raw_fd).collect();
            send_msg_with_fds(raw_fd, &frame, &raw_send).map_err(|err| {
                VmmError::backend(format!("failed sending request to Jail Broker: {err}"))
            })?;
            // Close our copies of sent FDs promptly after handing them to the broker.
            drop(send_fds);

            let Some((payload, recv_fds)) = recv_msg_with_fds(raw_fd, ALL_VSOCK_PORTS.len())
                .map_err(|err| {
                    VmmError::backend(format!("failed receiving reply from Jail Broker: {err}"))
                })?
            else {
                return Err(VmmError::backend(
                    "Jail Broker closed socketpair unexpectedly (EOF)",
                ));
            };

            let response: BrokerWireResponse = decode_broker_frame(&payload)?;
            let expected_recv = response.expected_fd_count();
            if recv_fds.len() != expected_recv {
                return Err(VmmError::backend(format!(
                    "Jail Broker returned {} descriptors, expected {expected_recv}",
                    recv_fds.len()
                )));
            }
            drop(guard);
            Ok((response, recv_fds))
        })
        .await
        .map_err(|err| VmmError::backend(format!("Jail Broker RPC task failed: {err}")))?
    }
}

#[async_trait]
impl JailBroker for SocketJailBrokerClient {
    async fn spawn_jailed(&self, req: JailedSpawnRequest) -> Result<JailedSpawnResponse, VmmError> {
        let wire = BrokerWireRequest::Spawn {
            sandbox_id: req.sandbox_id.as_str().to_owned(),
            kernel_image_path: req.kernel_image_path,
            initramfs_path: req.initramfs_path,
            rootfs_path: req.rootfs_path,
            workspace_path: req.workspace_path,
        };
        let send_fds = vec![
            OwnedFd::from(req.scratch_file),
            OwnedFd::from(req.console_file),
        ];
        let (resp, recv_fds) = self.rpc(wire, send_fds).await?;
        match resp {
            BrokerWireResponse::Spawned {
                pid,
                uid,
                gid,
                jailer_cgroup,
            } => {
                let mut listeners = BTreeMap::new();
                for (port, fd) in ALL_VSOCK_PORTS.into_iter().zip(recv_fds) {
                    let std_listener = StdUnixListener::from(fd);
                    std_listener.set_nonblocking(true).map_err(|err| {
                        VmmError::backend(format!(
                            "failed configuring nonblocking vsock listener fd for port {port}: {err}"
                        ))
                    })?;
                    let listener = UnixListener::from_std(std_listener).map_err(|err| {
                        VmmError::backend(format!(
                            "failed adopting vsock listener fd for port {port}: {err}"
                        ))
                    })?;
                    listeners.insert(port, Arc::new(listener));
                }
                Ok(JailedSpawnResponse {
                    pid,
                    uid,
                    gid,
                    jailer_cgroup,
                    listeners,
                })
            }
            BrokerWireResponse::Error { kind, message } => Err(kind.into_vmm_error(message)),
            other => Err(VmmError::backend(format!(
                "unexpected Jail Broker response to Spawn: {other:?}"
            ))),
        }
    }

    async fn connect_api(&self, sandbox_id: &SandboxId) -> Result<UnixStream, VmmError> {
        let (resp, mut recv_fds) = self
            .rpc(
                BrokerWireRequest::ConnectApi {
                    sandbox_id: sandbox_id.as_str().to_owned(),
                },
                Vec::new(),
            )
            .await?;
        match resp {
            BrokerWireResponse::ApiConnected => {
                let fd = recv_fds.pop().ok_or_else(|| {
                    VmmError::backend("Jail Broker ApiConnected omitted stream descriptor")
                })?;
                let std_stream = StdUnixStream::from(fd);
                std_stream.set_nonblocking(true).map_err(|err| {
                    VmmError::backend(format!(
                        "failed configuring nonblocking Firecracker API stream: {err}"
                    ))
                })?;
                UnixStream::from_std(std_stream).map_err(|err| {
                    VmmError::backend(format!("failed adopting Firecracker API stream fd: {err}"))
                })
            }
            BrokerWireResponse::Error { kind, message } => Err(kind.into_vmm_error(message)),
            other => Err(VmmError::backend(format!(
                "unexpected Jail Broker response to ConnectApi: {other:?}"
            ))),
        }
    }

    async fn stop_jailed(
        &self,
        sandbox_id: &SandboxId,
        grace: Duration,
    ) -> Result<VmmExitStatus, VmmError> {
        let grace_ms = u64::try_from(grace.as_millis()).unwrap_or(u64::MAX);
        let (resp, _) = self
            .rpc(
                BrokerWireRequest::Stop {
                    sandbox_id: sandbox_id.as_str().to_owned(),
                    grace_ms,
                },
                Vec::new(),
            )
            .await?;
        match resp {
            BrokerWireResponse::Stopped {
                exit_code,
                signal,
                oom_killed,
            } => Ok(VmmExitStatus {
                exit_code,
                signal,
                oom_killed,
            }),
            BrokerWireResponse::Error { kind, message } => Err(kind.into_vmm_error(message)),
            other => Err(VmmError::backend(format!(
                "unexpected Jail Broker response to Stop: {other:?}"
            ))),
        }
    }

    async fn destroy_jailed(&self, sandbox_id: &SandboxId) -> Result<(), VmmError> {
        let (resp, _) = self
            .rpc(
                BrokerWireRequest::Destroy {
                    sandbox_id: sandbox_id.as_str().to_owned(),
                },
                Vec::new(),
            )
            .await?;
        match resp {
            BrokerWireResponse::Destroyed => Ok(()),
            BrokerWireResponse::Error { kind, message } => Err(kind.into_vmm_error(message)),
            other => Err(VmmError::backend(format!(
                "unexpected Jail Broker response to Destroy: {other:?}"
            ))),
        }
    }

    async fn reap_orphans(&self) -> Result<u32, VmmError> {
        let (resp, _) = self.rpc(BrokerWireRequest::ReapOrphans, Vec::new()).await?;
        match resp {
            BrokerWireResponse::Reaped { count } => Ok(count),
            BrokerWireResponse::Error { kind, message } => Err(kind.into_vmm_error(message)),
            other => Err(VmmError::backend(format!(
                "unexpected Jail Broker response to ReapOrphans: {other:?}"
            ))),
        }
    }
}

struct TrackedJailedSandbox {
    jailer_id: String,
    child: Child,
    instance_dir: PathBuf,
    api_sock: PathBuf,
    jailer_cgroup: Option<PathBuf>,
}

/// Stateful, single-threaded **Jail Broker** server owning all privileged chroot, `jailer`,
/// signaling, and cgroup cleanup operations.
pub struct JailBrokerServer {
    config: BrokerConfig,
    jailer_template: JailerConfig,
    uid_pool: UidPool,
    live: BTreeMap<SandboxId, TrackedJailedSandbox>,
    use_chown: bool,
}

impl std::fmt::Debug for JailBrokerServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JailBrokerServer")
            .field("chroot_base_dir", &self.config.chroot_base_dir)
            .field("live_count", &self.live.len())
            .field("use_chown", &self.use_chown)
            .finish_non_exhaustive()
    }
}

impl JailBrokerServer {
    /// Creates a production [`JailBrokerServer`] from validated [`BrokerConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`VmmError`] if the UID pool configuration is invalid.
    pub fn new(config: BrokerConfig) -> Result<Self, VmmError> {
        // SAFETY: `geteuid` has no preconditions.
        let use_chown = unsafe { libc::geteuid() } == 0;
        Self::with_chown(config, use_chown)
    }

    /// Creates an unprivileged [`JailBrokerServer`] for tests without `root`/`chown`.
    ///
    /// # Panics
    ///
    /// Panics if `config` has an invalid UID range.
    #[cfg(feature = "test-util")]
    #[must_use]
    pub fn new_unprivileged_for_test(config: BrokerConfig) -> Self {
        Self::with_chown(config, false).expect("test BrokerConfig must have valid UID pool")
    }

    fn with_chown(config: BrokerConfig, use_chown: bool) -> Result<Self, VmmError> {
        let uid_pool = UidPool::new(
            config.uid_range_start,
            config.uid_range_end,
            config.daemon_uid,
        )?;
        let jailer_template = JailerConfig {
            jailer_binary: config.jailer_binary.clone(),
            chroot_base_dir: config.chroot_base_dir.clone(),
            uid_range_start: config.uid_range_start,
            uid_range_end: config.uid_range_end,
            numa_node: config.numa_node,
            parent_cgroup: config.parent_cgroup.clone(),
            cgroup_version: config.cgroup_version,
            cgroup_v2_mount: config.cgroup_v2_mount.clone(),
        };
        Ok(Self {
            config,
            jailer_template,
            uid_pool,
            live: BTreeMap::new(),
            use_chown,
        })
    }

    /// Kills every tracked VMM child, removes its jail and cgroup, and releases its UID.
    pub fn cleanup_all_live(&mut self) {
        let entries = std::mem::take(&mut self.live);
        for (sandbox_id, mut entry) in entries {
            kill_and_wait_child(&mut entry.child, entry.jailer_cgroup.as_deref());
            if let Some(cg) = &entry.jailer_cgroup {
                let _ = kill_and_remove_cgroup_dir(cg);
            }
            let _ = remove_jail_instance_dir(&entry.instance_dir);
            let _ = self.uid_pool.release(&sandbox_id);
        }
    }

    fn handle_request<F>(
        &mut self,
        sock_fd: RawFd,
        req: BrokerWireRequest,
        fds: Vec<OwnedFd>,
        spawner: &mut F,
    ) -> (BrokerWireResponse, Vec<OwnedFd>)
    where
        F: FnMut(&LaunchSpec, File, File) -> Result<Child, VmmError>,
    {
        let expected = req.expected_fd_count();
        if fds.len() != expected {
            return (
                err_resp(
                    BrokerErrorKind::InvalidInput,
                    format!(
                        "expected {expected} SCM_RIGHTS descriptor(s), got {}",
                        fds.len()
                    ),
                ),
                Vec::new(),
            );
        }

        match req {
            BrokerWireRequest::Spawn {
                sandbox_id,
                kernel_image_path,
                initramfs_path,
                rootfs_path,
                workspace_path,
            } => self.handle_spawn(
                sock_fd,
                &sandbox_id,
                &kernel_image_path,
                &initramfs_path,
                &rootfs_path,
                workspace_path.as_deref(),
                fds,
                spawner,
            ),
            BrokerWireRequest::ConnectApi { sandbox_id } => self.handle_connect_api(&sandbox_id),
            BrokerWireRequest::Stop {
                sandbox_id,
                grace_ms,
            } => self.handle_stop(sock_fd, &sandbox_id, Duration::from_millis(grace_ms)),
            BrokerWireRequest::Destroy { sandbox_id } => self.handle_destroy(&sandbox_id),
            BrokerWireRequest::ReapOrphans => (self.handle_reap_orphans(), Vec::new()),
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal broker Spawn handler maps wire fields and passed FDs into a jailed VMM"
    )]
    fn handle_spawn<F>(
        &mut self,
        sock_fd: RawFd,
        raw_sandbox_id: &str,
        kernel_image_path: &Path,
        initramfs_path: &Path,
        rootfs_path: &Path,
        workspace_path: Option<&Path>,
        mut fds: Vec<OwnedFd>,
        spawner: &mut F,
    ) -> (BrokerWireResponse, Vec<OwnedFd>)
    where
        F: FnMut(&LaunchSpec, File, File) -> Result<Child, VmmError>,
    {
        let (sandbox_id, jailer_id) = match validate_broker_sandbox_id(raw_sandbox_id) {
            Ok(pair) => pair,
            Err(err) => {
                return (
                    err_resp(BrokerErrorKind::InvalidInput, err.to_string()),
                    Vec::new(),
                );
            }
        };

        let (Some(console_fd), Some(scratch_fd)) = (fds.pop(), fds.pop()) else {
            return (
                err_resp(
                    BrokerErrorKind::InvalidInput,
                    "Spawn request requires exactly 2 FDs (scratch.ext4, console.log)".to_owned(),
                ),
                Vec::new(),
            );
        };
        let mut scratch_file = File::from(scratch_fd);
        let console_stdout = File::from(console_fd);
        let console_stderr = match console_stdout.try_clone() {
            Ok(dup) => dup,
            Err(err) => {
                return (
                    err_resp(
                        BrokerErrorKind::Backend,
                        format!("failed duplicating console.log fd: {err}"),
                    ),
                    Vec::new(),
                );
            }
        };

        if let Err(err) = validate_console_fd(&console_stdout) {
            return (err_resp(BrokerErrorKind::InvalidInput, err), Vec::new());
        }

        let uid = match self.uid_pool.allocate(&sandbox_id) {
            Ok(uid) => uid,
            Err(err) => {
                let kind = if err.is_invalid_input() {
                    BrokerErrorKind::InvalidInput
                } else {
                    BrokerErrorKind::Exhausted
                };
                return (err_resp(kind, err.to_string()), Vec::new());
            }
        };
        let gid = uid;

        let attempt = self.prepare_and_spawn_inner(
            sock_fd,
            &sandbox_id,
            &jailer_id,
            uid,
            gid,
            kernel_image_path,
            initramfs_path,
            rootfs_path,
            workspace_path,
            &mut scratch_file,
            console_stdout,
            console_stderr,
            spawner,
        );

        match attempt {
            Ok((resp, listener_fds)) => (resp, listener_fds),
            Err((kind, msg, instance_dir, jailer_cgroup)) => {
                if let Some(cg) = jailer_cgroup {
                    let _ = kill_and_remove_cgroup_dir(&cg);
                }
                if let Some(dir) = instance_dir {
                    let _ = remove_jail_instance_dir(&dir);
                }
                let _ = self.uid_pool.release(&sandbox_id);
                (err_resp(kind, msg), Vec::new())
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal helper separating rollback cleanup from spawn steps"
    )]
    #[expect(
        clippy::type_complexity,
        reason = "private rollback tuple carries optional cleanup paths on spawn failure"
    )]
    fn prepare_and_spawn_inner<F>(
        &mut self,
        sock_fd: RawFd,
        sandbox_id: &SandboxId,
        jailer_id: &str,
        uid: u32,
        gid: u32,
        kernel_image_path: &Path,
        initramfs_path: &Path,
        rootfs_path: &Path,
        workspace_path: Option<&Path>,
        scratch_file: &mut File,
        console_stdout: File,
        console_stderr: File,
        spawner: &mut F,
    ) -> Result<
        (BrokerWireResponse, Vec<OwnedFd>),
        (BrokerErrorKind, String, Option<PathBuf>, Option<PathBuf>),
    >
    where
        F: FnMut(&LaunchSpec, File, File) -> Result<Child, VmmError>,
    {
        let (launch, layout, instance_dir, jailer_cgroup) =
            self.build_spawn_paths(sandbox_id, uid, gid)?;
        let chroot_root = launch.chroot_root.clone().ok_or_else(|| {
            (
                BrokerErrorKind::Backend,
                "jailer launch spec missing chroot_root".to_owned(),
                None,
                None,
            )
        })?;

        let exec_dir = jail_exec_dir(&self.config.firecracker_binary, &self.jailer_template);
        prepare_jail_directories(
            &exec_dir,
            &instance_dir,
            &chroot_root,
            &layout.run_dir_host_path(),
            uid,
            gid,
            self.use_chown,
        )
        .map_err(|msg| {
            (
                BrokerErrorKind::Backend,
                msg,
                Some(instance_dir.clone()),
                jailer_cgroup.clone(),
            )
        })?;

        let listener_fds = self
            .stage_jail_inputs_and_vsock(
                &layout,
                uid,
                gid,
                kernel_image_path,
                initramfs_path,
                rootfs_path,
                workspace_path,
                scratch_file,
            )
            .map_err(|(kind, msg)| {
                (kind, msg, Some(instance_dir.clone()), jailer_cgroup.clone())
            })?;

        let mut child = spawner(&launch, console_stdout, console_stderr).map_err(|err| {
            (
                BrokerErrorKind::Backend,
                err.to_string(),
                Some(instance_dir.clone()),
                jailer_cgroup.clone(),
            )
        })?;
        let pid = child.id();

        if let Err(err) = wait_for_api_socket_sync(
            sock_fd,
            &launch.effective_api_sock,
            &mut child,
            self.config.api_socket_timeout,
        ) {
            kill_and_wait_child(&mut child, jailer_cgroup.as_deref());
            return Err((
                BrokerErrorKind::Backend,
                err.to_string(),
                Some(instance_dir),
                jailer_cgroup,
            ));
        }

        self.live.insert(
            sandbox_id.clone(),
            TrackedJailedSandbox {
                jailer_id: jailer_id.to_owned(),
                child,
                instance_dir,
                api_sock: launch.effective_api_sock,
                jailer_cgroup: jailer_cgroup.clone(),
            },
        );

        Ok((
            BrokerWireResponse::Spawned {
                pid,
                uid,
                gid,
                jailer_cgroup,
            },
            listener_fds,
        ))
    }

    #[expect(
        clippy::type_complexity,
        reason = "private helper returning spawn paths or rollback error tuple"
    )]
    fn build_spawn_paths(
        &self,
        sandbox_id: &SandboxId,
        uid: u32,
        gid: u32,
    ) -> Result<
        (LaunchSpec, JailLayout, PathBuf, Option<PathBuf>),
        (BrokerErrorKind, String, Option<PathBuf>, Option<PathBuf>),
    > {
        let launch = build_jailer_launch_spec(
            &self.config.firecracker_binary,
            sandbox_id,
            &self.jailer_template,
            uid,
            gid,
        )
        .map_err(|err| (BrokerErrorKind::InvalidInput, err.to_string(), None, None))?;
        let chroot_root = launch.chroot_root.as_deref().ok_or_else(|| {
            (
                BrokerErrorKind::Backend,
                "jailer launch spec missing chroot_root".to_owned(),
                None,
                None,
            )
        })?;
        let layout = JailLayout::new(chroot_root);
        let instance_dir = layout
            .instance_dir()
            .map(Path::to_path_buf)
            .ok_or_else(|| {
                (
                    BrokerErrorKind::Backend,
                    "jail layout missing instance_dir".to_owned(),
                    None,
                    None,
                )
            })?;
        let jailer_cgroup = jailer_cgroup_dir(
            &self.config.firecracker_binary,
            sandbox_id,
            &self.jailer_template,
        )
        .map_err(|err| (BrokerErrorKind::InvalidInput, err.to_string(), None, None))?;
        Ok((launch, layout, instance_dir, jailer_cgroup))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal helper staging pinned inputs, scratch FD, and 5 pre-bound vsock listeners"
    )]
    fn stage_jail_inputs_and_vsock(
        &self,
        layout: &JailLayout,
        uid: u32,
        gid: u32,
        kernel_image_path: &Path,
        initramfs_path: &Path,
        rootfs_path: &Path,
        workspace_path: Option<&Path>,
        scratch_file: &mut File,
    ) -> Result<Vec<OwnedFd>, (BrokerErrorKind, String)> {
        copy_sparse_fd_to_jail(
            scratch_file,
            &layout.scratch_host_path(),
            uid,
            gid,
            self.use_chown,
        )
        .map_err(|err| {
            (
                map_io_kind(err.kind()),
                format!("failed staging scratch.ext4 into jail: {err}"),
            )
        })?;

        let dummy_plan = VmPlanInput {
            vcpus: 1,
            memory_mib: 128,
            kernel_image_path: kernel_image_path.to_path_buf(),
            initramfs_path: initramfs_path.to_path_buf(),
            boot_args: String::new(),
            rootfs_path: rootfs_path.to_path_buf(),
            scratch_path: layout.scratch_host_path(),
            workspace_path: workspace_path.map(Path::to_path_buf),
            vsock_uds_path: layout.vsock_host_path(),
            guest_cid: 3,
        };
        for input in layout.read_only_inputs(&dummy_plan) {
            stage_pinned_input_into_jail(
                &self.config.allowed_source_dirs,
                &input.source,
                &input.destination,
                uid,
                gid,
                self.use_chown,
            )
            .map_err(|err| {
                (
                    map_io_kind(err.kind()),
                    format!(
                        "failed staging '{}' into jail: {err}",
                        input.source.display()
                    ),
                )
            })?;
        }

        let vsock_base = layout.vsock_host_path();
        let mut listener_fds = Vec::with_capacity(ALL_VSOCK_PORTS.len());
        for port in ALL_VSOCK_PORTS {
            let sock_path = vsock_port_socket_path(&vsock_base, port);
            let _ = fs::remove_file(&sock_path);
            let listener = StdUnixListener::bind(&sock_path).map_err(|err| {
                (
                    BrokerErrorKind::Backend,
                    format!(
                        "failed binding jail vsock listener '{}': {err}",
                        sock_path.display()
                    ),
                )
            })?;
            maybe_chown(&sock_path, uid, gid, self.use_chown).map_err(|err| {
                (
                    BrokerErrorKind::Backend,
                    format!(
                        "failed chowning jail vsock listener '{}': {err}",
                        sock_path.display()
                    ),
                )
            })?;
            let _ = fs::set_permissions(
                &sock_path,
                fs::Permissions::from_mode(JAIL_PRIVATE_FILE_MODE),
            );
            listener_fds.push(OwnedFd::from(listener));
        }
        Ok(listener_fds)
    }

    fn handle_connect_api(&self, raw_sandbox_id: &str) -> (BrokerWireResponse, Vec<OwnedFd>) {
        let (sandbox_id, _) = match validate_broker_sandbox_id(raw_sandbox_id) {
            Ok(pair) => pair,
            Err(err) => {
                return (
                    err_resp(BrokerErrorKind::InvalidInput, err.to_string()),
                    Vec::new(),
                );
            }
        };
        let Some(entry) = self.live.get(&sandbox_id) else {
            return (
                err_resp(
                    BrokerErrorKind::NotFound,
                    format!("sandbox '{sandbox_id}' is not tracked by Jail Broker"),
                ),
                Vec::new(),
            );
        };
        match StdUnixStream::connect(&entry.api_sock) {
            Ok(stream) => (
                BrokerWireResponse::ApiConnected,
                vec![OwnedFd::from(stream)],
            ),
            Err(err) => (
                err_resp(
                    BrokerErrorKind::Backend,
                    format!(
                        "failed connecting to jailed Firecracker API '{}': {err}",
                        entry.api_sock.display()
                    ),
                ),
                Vec::new(),
            ),
        }
    }

    fn handle_stop(
        &mut self,
        sock_fd: RawFd,
        raw_sandbox_id: &str,
        grace: Duration,
    ) -> (BrokerWireResponse, Vec<OwnedFd>) {
        let (sandbox_id, _) = match validate_broker_sandbox_id(raw_sandbox_id) {
            Ok(pair) => pair,
            Err(err) => {
                return (
                    err_resp(BrokerErrorKind::InvalidInput, err.to_string()),
                    Vec::new(),
                );
            }
        };
        let Some(entry) = self.live.get_mut(&sandbox_id) else {
            return (
                err_resp(
                    BrokerErrorKind::NotFound,
                    format!("sandbox '{sandbox_id}' is not tracked by Jail Broker"),
                ),
                Vec::new(),
            );
        };

        let status = stop_child_with_escalation(
            sock_fd,
            &mut entry.child,
            entry.jailer_cgroup.as_deref(),
            grace,
        );
        let oom_killed = entry
            .jailer_cgroup
            .as_ref()
            .and_then(|cg| CgroupLeaf::from_existing(cg.clone(), sandbox_id).read_snapshot(0))
            .is_some_and(|s| s.oom_killed);

        (
            BrokerWireResponse::Stopped {
                exit_code: status.as_ref().and_then(std::process::ExitStatus::code),
                signal: status.as_ref().and_then(ExitStatusExt::signal),
                oom_killed,
            },
            Vec::new(),
        )
    }

    fn handle_destroy(&mut self, raw_sandbox_id: &str) -> (BrokerWireResponse, Vec<OwnedFd>) {
        let (sandbox_id, jailer_id) = match validate_broker_sandbox_id(raw_sandbox_id) {
            Ok(pair) => pair,
            Err(err) => {
                return (
                    err_resp(BrokerErrorKind::InvalidInput, err.to_string()),
                    Vec::new(),
                );
            }
        };

        if let Some(mut entry) = self.live.remove(&sandbox_id) {
            kill_and_wait_child(&mut entry.child, entry.jailer_cgroup.as_deref());
            if let Some(cg) = &entry.jailer_cgroup {
                let _ = kill_and_remove_cgroup_dir(cg);
            }
            if let Err(err) = remove_jail_instance_dir(&entry.instance_dir) {
                let _ = self.uid_pool.release(&sandbox_id);
                return (
                    err_resp(
                        BrokerErrorKind::Backend,
                        format!(
                            "failed removing jail dir '{}': {err}",
                            entry.instance_dir.display()
                        ),
                    ),
                    Vec::new(),
                );
            }
        } else {
            // Idempotent cleanup strictly confined to `<chroot_base>/<exec>/<jailer_id>`.
            if let Ok(Some(cg)) = jailer_cgroup_dir(
                &self.config.firecracker_binary,
                &sandbox_id,
                &self.jailer_template,
            ) {
                let _ = kill_and_remove_cgroup_dir(&cg);
            }
            let instance_dir =
                jail_exec_dir(&self.config.firecracker_binary, &self.jailer_template)
                    .join(&jailer_id);
            if let Err(err) = remove_jail_instance_dir(&instance_dir) {
                let _ = self.uid_pool.release(&sandbox_id);
                return (
                    err_resp(
                        BrokerErrorKind::Backend,
                        format!(
                            "failed removing jail dir '{}': {err}",
                            instance_dir.display()
                        ),
                    ),
                    Vec::new(),
                );
            }
        }

        let _ = self.uid_pool.release(&sandbox_id);
        (BrokerWireResponse::Destroyed, Vec::new())
    }

    fn handle_reap_orphans(&self) -> BrokerWireResponse {
        let live_ids: BTreeSet<String> = self
            .live
            .values()
            .map(|entry| entry.jailer_id.clone())
            .collect();
        let mut count = 0_u32;
        count = count.saturating_add(reap_stale_jailer_cgroups(
            jailer_cgroup_parent_dir(&self.config.firecracker_binary, &self.jailer_template)
                .as_deref(),
            &live_ids,
        ));
        count = count.saturating_add(reap_stale_jails(
            &jail_exec_dir(&self.config.firecracker_binary, &self.jailer_template),
            &live_ids,
        ));
        BrokerWireResponse::Reaped { count }
    }
}

/// Runs the production **Jail Broker** loop on `sock_fd` until `socketpair` EOF, then cleans up
/// every live jailed VMM and jail before returning.
pub fn run_broker_loop(server: &mut JailBrokerServer, sock_fd: OwnedFd) {
    let mut spawner = spawn_jailer_process;
    run_broker_loop_inner(server, sock_fd, &mut spawner);
}

/// Variant of [`run_broker_loop`] accepting a custom child spawner for non-root/non-KVM tests.
#[cfg(feature = "test-util")]
pub fn run_broker_loop_with_spawner<F>(
    server: &mut JailBrokerServer,
    sock_fd: OwnedFd,
    mut spawner: F,
) where
    F: FnMut(&LaunchSpec, File, File) -> Result<Child, VmmError>,
{
    run_broker_loop_inner(server, sock_fd, &mut spawner);
}

fn run_broker_loop_inner<F>(server: &mut JailBrokerServer, sock_fd: OwnedFd, spawner: &mut F)
where
    F: FnMut(&LaunchSpec, File, File) -> Result<Child, VmmError>,
{
    let raw_fd = sock_fd.as_raw_fd();
    let _ = set_nonblocking(raw_fd, false);

    while let Ok(Some((payload, fds))) = recv_msg_with_fds(raw_fd, 2) {
        let (resp, reply_fds) = match decode_broker_frame::<BrokerWireRequest>(&payload) {
            Ok(req) => server.handle_request(raw_fd, req, fds, spawner),
            Err(err) => (
                err_resp(BrokerErrorKind::InvalidInput, err.to_string()),
                Vec::new(),
            ),
        };

        let Ok(encoded) = encode_broker_frame(&resp) else {
            break;
        };
        let raw_reply_fds: Vec<RawFd> = reply_fds.iter().map(AsRawFd::as_raw_fd).collect();
        if send_msg_with_fds(raw_fd, &encoded, &raw_reply_fds).is_err() {
            break;
        }
        drop(reply_fds);
    }

    server.cleanup_all_live();
    drop(sock_fd);
}

fn prepare_jail_directories(
    exec_dir: &Path,
    instance_dir: &Path,
    chroot_root: &Path,
    run_dir: &Path,
    uid: u32,
    gid: u32,
    use_chown: bool,
) -> Result<(), String> {
    fs::create_dir_all(exec_dir).map_err(|err| {
        format!(
            "failed creating jail exec dir '{}': {err}",
            exec_dir.display()
        )
    })?;
    let _ = fs::set_permissions(exec_dir, fs::Permissions::from_mode(JAIL_EXEC_DIR_MODE));

    fs::create_dir_all(run_dir).map_err(|err| {
        format!(
            "failed creating jail run dir '{}': {err}",
            run_dir.display()
        )
    })?;
    let _ = fs::set_permissions(
        instance_dir,
        fs::Permissions::from_mode(JAIL_INSTANCE_DIR_MODE),
    );
    maybe_chown(chroot_root, uid, gid, use_chown).map_err(|err| {
        format!(
            "failed chowning chroot root '{}': {err}",
            chroot_root.display()
        )
    })?;
    let _ = fs::set_permissions(chroot_root, fs::Permissions::from_mode(JAIL_ROOT_MODE));
    maybe_chown(run_dir, uid, gid, use_chown).map_err(|err| {
        format!(
            "failed chowning jail run dir '{}': {err}",
            run_dir.display()
        )
    })?;
    let _ = fs::set_permissions(run_dir, fs::Permissions::from_mode(JAIL_ROOT_MODE));
    Ok(())
}

fn spawn_jailer_process(
    launch: &LaunchSpec,
    console_stdout: File,
    console_stderr: File,
) -> Result<Child, VmmError> {
    Command::new(&launch.program)
        .args(&launch.args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(console_stdout))
        .stderr(Stdio::from(console_stderr))
        .spawn()
        .map_err(|err| {
            VmmError::backend(format!(
                "failed spawning jailer '{}': {err}",
                launch.program.display()
            ))
        })
}

fn wait_for_api_socket_sync(
    sock_fd: RawFd,
    api_sock: &Path,
    child: &mut Child,
    timeout: Duration,
) -> Result<(), VmmError> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if api_sock.exists() {
            return Ok(());
        }
        if let Ok(Some(status)) = child.try_wait() {
            return Err(VmmError::backend(format!(
                "jailer/Firecracker exited prematurely before creating API socket '{}' (status={status})",
                api_sock.display()
            )));
        }
        if peer_hung_up(sock_fd) {
            return Err(VmmError::backend(
                "Runtime closed broker socketpair during jailer startup",
            ));
        }
        std::thread::sleep(API_POLL_INTERVAL);
    }
    Err(VmmError::backend(format!(
        "timed out waiting for jailed Firecracker API socket '{}'",
        api_sock.display()
    )))
}

fn stop_child_with_escalation(
    sock_fd: RawFd,
    child: &mut Child,
    jailer_cgroup: Option<&Path>,
    grace: Duration,
) -> Option<std::process::ExitStatus> {
    if let Ok(Some(status)) = child.try_wait() {
        return Some(status);
    }

    if let Some(status) = wait_child_polling(sock_fd, child, grace) {
        return Some(status);
    }

    if let Ok(pid_t) = libc::pid_t::try_from(child.id()) {
        // SAFETY: signaling our owned `jailer`/Firecracker child process.
        unsafe {
            libc::kill(pid_t, libc::SIGTERM);
        }
    }
    if let Some(status) = wait_child_polling(sock_fd, child, SIGTERM_GRACE) {
        return Some(status);
    }

    kill_and_wait_child(child, jailer_cgroup)
}

fn wait_child_polling(
    sock_fd: RawFd,
    child: &mut Child,
    budget: Duration,
) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + budget;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        if Instant::now() >= deadline || peer_hung_up(sock_fd) {
            return None;
        }
        std::thread::sleep(API_POLL_INTERVAL);
    }
}

fn kill_and_wait_child(
    child: &mut Child,
    jailer_cgroup: Option<&Path>,
) -> Option<std::process::ExitStatus> {
    if let Ok(Some(status)) = child.try_wait() {
        return Some(status);
    }
    if let Some(cg) = jailer_cgroup {
        let _ = kill_and_remove_cgroup_dir(cg);
    }
    let _ = child.kill();
    child.wait().ok()
}

fn remove_jail_instance_dir(instance_dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(instance_dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
        Ok(meta) if meta.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to remove symlink at jail path '{}'",
                instance_dir.display()
            ),
        )),
        Ok(meta) if !meta.is_dir() => fs::remove_file(instance_dir),
        Ok(_) => fs::remove_dir_all(instance_dir),
    }
}

fn validate_console_fd(file: &File) -> Result<(), String> {
    use std::os::unix::fs::FileTypeExt;
    let meta = file
        .metadata()
        .map_err(|err| format!("failed inspecting console.log descriptor: {err}"))?;
    let ft = meta.file_type();
    if ft.is_file() || ft.is_fifo() || ft.is_char_device() {
        Ok(())
    } else {
        Err("console.log descriptor must be a regular file, pipe, or character device".to_owned())
    }
}

fn peer_hung_up(sock_fd: RawFd) -> bool {
    let mut pfd = libc::pollfd {
        fd: sock_fd,
        events: libc::POLLRDHUP,
        revents: 0,
    };
    // SAFETY: `pfd` points to one valid `pollfd` struct with timeout 0.
    let rc = unsafe { libc::poll(&raw mut pfd, 1, 0) };
    rc > 0
        && (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLRDHUP | libc::POLLNVAL)) != 0
}

fn set_nonblocking(fd: RawFd, nonblocking: bool) -> io::Result<()> {
    // SAFETY: `fcntl(F_GETFL)` on an open descriptor takes no extra pointers.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let new_flags = if nonblocking {
        flags | libc::O_NONBLOCK
    } else {
        flags & !libc::O_NONBLOCK
    };
    // SAFETY: `fd` is open and `new_flags` updates only `O_NONBLOCK`.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, new_flags) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

const fn map_io_kind(kind: io::ErrorKind) -> BrokerErrorKind {
    match kind {
        io::ErrorKind::NotFound => BrokerErrorKind::NotFound,
        io::ErrorKind::PermissionDenied => BrokerErrorKind::PermissionDenied,
        io::ErrorKind::InvalidInput => BrokerErrorKind::InvalidInput,
        _ => BrokerErrorKind::Backend,
    }
}

const fn err_resp(kind: BrokerErrorKind, message: String) -> BrokerWireResponse {
    BrokerWireResponse::Error { kind, message }
}
