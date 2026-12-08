//! Tier 2 macOS `Virtualization.framework` [`VzBackend`] implementing [`ma_core::traits::SandboxBackend`].

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ma_core::config::RuntimeConfig;
use ma_core::ids::SandboxId;
use ma_core::traits::{SandboxBackend, SandboxHandle, SandboxSpec, VmmError};
use ma_vz_helper::{ALL_VSOCK_PORTS, DEFAULT_VZ_BOOT_ARGS, VsockEndpoint, VzHelperSpec};
use parking_lot::Mutex as SyncMutex;

use crate::firecracker::backend::vsock_port_socket_path;

/// Name of the helper specification JSON file persisted inside `<sandbox_dir>`.
pub const VZ_SPEC_FILE_NAME: &str = "vz-spec.json";
/// Name of the recorded child PID file inside `<sandbox_dir>`.
pub const VZ_PID_FILE_NAME: &str = "vmm.pid";
/// Name of the guest serial console log file inside `<sandbox_dir>`.
pub const VZ_CONSOLE_LOG_NAME: &str = "console.log";

/// Operational configuration for the Tier 2 macOS [`VzBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VzConfig {
    /// Path to the entitlement-signed `micro-agents-vz-helper` binary.
    pub helper_binary: PathBuf,
    /// Path to uncompressed Linux kernel image (`vmlinux` / `Image`).
    pub kernel_image_path: PathBuf,
    /// Path to `initramfs` carrying the static musl PID 1 Guest Supervisor.
    pub initramfs_path: PathBuf,
    /// Directory containing digest-cached read-only OCI rootfs `ext4` images (`<hex>.ext4`).
    pub images_dir: PathBuf,
    /// Linux kernel command-line arguments.
    pub boot_args: String,
    /// Maximum wait for helper startup before aborting.
    pub helper_ready_timeout: Duration,
    /// Whether to verify `com.apple.security.virtualization` via `codesign` before spawning.
    pub verify_entitlements: bool,
}

impl VzConfig {
    /// Derives default macOS `Virtualization.framework` asset paths from [`RuntimeConfig`].
    #[must_use]
    pub fn from_runtime_config(config: &RuntimeConfig) -> Self {
        let assets = config.runtime_dir.join("assets");
        let helper_binary = resolve_default_helper_binary(&assets);
        Self {
            helper_binary,
            kernel_image_path: assets.join("vmlinux"),
            initramfs_path: assets.join("initramfs.cpio.gz"),
            images_dir: config.runtime_dir.join("images"),
            boot_args: DEFAULT_VZ_BOOT_ARGS.to_owned(),
            helper_ready_timeout: Duration::from_secs(5),
            verify_entitlements: true,
        }
    }
}

fn resolve_default_helper_binary(assets_dir: &Path) -> PathBuf {
    let assets_helper = assets_dir.join("micro-agents-vz-helper");
    if assets_helper.is_file() {
        return assets_helper;
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("micro-agents-vz-helper");
        if sibling.is_file() {
            return sibling;
        }
    }
    assets_helper
}

/// Resolved command-line and specification plan for launching `micro-agents-vz-helper`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VzLaunchPlan {
    /// Executable binary path (`micro-agents-vz-helper`).
    pub program: PathBuf,
    /// Ordered CLI arguments passed to the helper process.
    pub args: Vec<String>,
    /// Path where the helper JSON specification is written (`<sandbox_dir>/vz-spec.json`).
    pub spec_path: PathBuf,
    /// Path where the helper OS PID is recorded (`<sandbox_dir>/vmm.pid`).
    pub pid_path: PathBuf,
    /// Path where guest serial console output is captured (`<sandbox_dir>/console.log`).
    pub console_log_path: PathBuf,
    /// Validated helper specification with zero `virtio-net` interfaces.
    pub helper_spec: VzHelperSpec,
}

/// Builds default pre-bound Unix socket endpoints (`vsock.sock_5001`..`vsock.sock_5005`) under `sandbox_dir`.
#[must_use]
pub fn build_default_unix_vsock_endpoints(sandbox_dir: &Path) -> BTreeMap<u32, VsockEndpoint> {
    let vsock_base = sandbox_dir.join("vsock.sock");
    let mut map = BTreeMap::new();
    for port in ALL_VSOCK_PORTS {
        map.insert(
            port,
            VsockEndpoint::UnixSocket {
                path: vsock_port_socket_path(&vsock_base, port),
            },
        );
    }
    map
}

/// Builds and validates a complete [`VzLaunchPlan`] for spawning `micro-agents-vz-helper`.
///
/// # Errors
///
/// Returns [`VmmError`] if any required input or [`VzHelperSpec`] invariant is invalid.
pub fn build_vz_launch_plan(
    config: &VzConfig,
    spec: &SandboxSpec,
    rootfs_path: PathBuf,
    scratch_path: PathBuf,
    vsock_ports: BTreeMap<u32, VsockEndpoint>,
) -> Result<VzLaunchPlan, VmmError> {
    let spec_path = spec.sandbox_dir.join(VZ_SPEC_FILE_NAME);
    let pid_path = spec.sandbox_dir.join(VZ_PID_FILE_NAME);
    let console_log_path = spec.sandbox_dir.join(VZ_CONSOLE_LOG_NAME);

    let helper_spec = VzHelperSpec {
        sandbox_id: spec.sandbox_id.as_str().to_owned(),
        vcpus: spec.vcpus,
        memory_mib: spec.memory_mib,
        kernel_image_path: config.kernel_image_path.clone(),
        initramfs_path: config.initramfs_path.clone(),
        boot_args: config.boot_args.clone(),
        rootfs_path,
        scratch_path,
        workspace_path: spec.workspace_block_path.clone(),
        vsock_ports,
        parent_death_fd: None,
        console_log_path: Some(console_log_path.clone()),
    };
    helper_spec
        .validate()
        .map_err(|err| VmmError::invalid_input(err.to_string()))?;

    let args = vec![
        "--spec".to_owned(),
        spec_path.to_string_lossy().into_owned(),
        "--parent-death-stdin".to_owned(),
    ];

    Ok(VzLaunchPlan {
        program: config.helper_binary.clone(),
        args,
        spec_path,
        pid_path,
        console_log_path,
        helper_spec,
    })
}

/// Tier 2 macOS Apple `Virtualization.framework` [`SandboxBackend`].
#[derive(Debug, Clone)]
pub struct VzBackend {
    config: VzConfig,
    active_sandboxes: Arc<SyncMutex<BTreeSet<SandboxId>>>,
}

impl VzBackend {
    /// Creates a [`VzBackend`] with explicit configuration.
    #[must_use]
    pub fn new(config: VzConfig) -> Self {
        Self {
            config,
            active_sandboxes: Arc::new(SyncMutex::new(BTreeSet::new())),
        }
    }

    /// Creates a [`VzBackend`] configured from [`RuntimeConfig`].
    #[must_use]
    pub fn from_runtime_config(config: &RuntimeConfig) -> Self {
        Self::new(VzConfig::from_runtime_config(config))
    }

    /// Returns the active [`VzConfig`].
    #[must_use]
    pub const fn config(&self) -> &VzConfig {
        &self.config
    }

    /// Returns a snapshot of Sandbox IDs currently owned by live handles from this backend.
    #[must_use]
    pub fn active_sandbox_ids(&self) -> BTreeSet<SandboxId> {
        self.active_sandboxes.lock().clone()
    }

    /// Registers a synthetic active Sandbox ID so tests can verify `reap_orphans` skips live VMs.
    #[cfg(feature = "test-util")]
    pub fn register_active_sandbox_for_test(&self, sandbox_id: SandboxId) {
        self.active_sandboxes.lock().insert(sandbox_id);
    }

    /// Unregisters a synthetic active Sandbox ID previously added in tests.
    #[cfg(feature = "test-util")]
    pub fn unregister_active_sandbox_for_test(&self, sandbox_id: &SandboxId) {
        self.active_sandboxes.lock().remove(sandbox_id);
    }

    /// Runs macOS preflight validation (OS check, helper binary presence, and `codesign` entitlement).
    ///
    /// # Errors
    ///
    /// Returns [`VmmError`] on non-macOS hosts or when the helper binary lacks
    /// `com.apple.security.virtualization`.
    pub fn preflight_check(&self) -> Result<(), VmmError> {
        #[cfg(target_os = "macos")]
        {
            if !self.config.helper_binary.is_file() {
                return Err(VmmError::not_found(format!(
                    "micro-agents-vz-helper binary not found at '{}'",
                    self.config.helper_binary.display()
                )));
            }
            if self.config.verify_entitlements {
                ma_vz_helper::entitlements::verify_codesign_entitlements(
                    &self.config.helper_binary,
                )
                .map_err(|err| VmmError::backend(err.to_string()))?;
            }
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(VmmError::unsupported(
                "Apple Virtualization.framework (vz) backend requires macOS",
            ))
        }
    }
}

#[async_trait]
impl SandboxBackend for VzBackend {
    fn name(&self) -> &'static str {
        "vz"
    }

    async fn spawn(&self, spec: SandboxSpec) -> Result<Box<dyn SandboxHandle>, VmmError> {
        #[cfg(target_os = "macos")]
        {
            self.preflight_check()?;
            macos_backend::spawn_vz(&self.config, spec, Arc::clone(&self.active_sandboxes)).await
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = spec;
            Err(VmmError::unsupported(
                "Apple Virtualization.framework (vz) backend requires macOS",
            ))
        }
    }

    async fn reap_orphans(&self, runtime_dir: &Path) -> Result<u32, VmmError> {
        let active = self.active_sandbox_ids();
        let mut reaped: u32 = 0;
        let sandboxes_dir = runtime_dir.join("sandboxes");
        let Ok(entries) = fs::read_dir(&sandboxes_dir) else {
            return Ok(reaped);
        };

        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name
                .parse::<SandboxId>()
                .is_ok_and(|id| active.contains(&id))
            {
                continue;
            }
            #[cfg(target_os = "macos")]
            macos_backend::kill_recorded_pid(&path);

            if fs::remove_dir_all(&path).is_ok() {
                reaped = reaped.saturating_add(1);
            }
        }

        Ok(reaped)
    }
}

#[cfg(target_os = "macos")]
mod macos_backend {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs::{self, File, OpenOptions};
    use std::os::unix::process::ExitStatusExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use ma_core::ids::SandboxId;
    use ma_core::traits::{AsyncStream, SandboxHandle, SandboxSpec, VmmError, VmmExitStatus};
    use ma_vz_helper::{ALL_VSOCK_PORTS, VsockEndpoint};
    use parking_lot::Mutex as SyncMutex;
    use tokio::net::UnixListener;
    use tokio::process::{Child, ChildStdin, Command as TokioCommand};
    use tokio::sync::Mutex;

    use super::{
        VZ_PID_FILE_NAME, VzConfig, build_default_unix_vsock_endpoints, build_vz_launch_plan,
    };
    use crate::firecracker::backend::resolve_rootfs_image_path;
    use crate::firecracker::cgroup::BYTES_PER_MIB;
    use crate::pid_file::PidRecord;

    struct ActiveSandboxGuard {
        id: SandboxId,
        active: Arc<SyncMutex<BTreeSet<SandboxId>>>,
    }

    impl ActiveSandboxGuard {
        fn register(id: SandboxId, active: Arc<SyncMutex<BTreeSet<SandboxId>>>) -> Self {
            active.lock().insert(id.clone());
            Self { id, active }
        }
    }

    impl Drop for ActiveSandboxGuard {
        fn drop(&mut self) {
            self.active.lock().remove(&self.id);
        }
    }

    struct HelperChildState {
        child: Option<Child>,
        parent_death_pipe: Option<ChildStdin>,
    }

    pub(super) struct VzSandboxHandle {
        id: SandboxId,
        pid: Option<u32>,
        state: Arc<Mutex<HelperChildState>>,
        listeners: BTreeMap<u32, Arc<UnixListener>>,
        sandbox_dir: PathBuf,
        // Dropped last so `sandbox_dir` and child process are cleaned up before unregistering.
        _active_guard: ActiveSandboxGuard,
    }

    pub(super) async fn spawn_vz(
        config: &VzConfig,
        spec: SandboxSpec,
        active_sandboxes: Arc<SyncMutex<BTreeSet<SandboxId>>>,
    ) -> Result<Box<dyn SandboxHandle>, VmmError> {
        let active_guard = ActiveSandboxGuard::register(spec.sandbox_id.clone(), active_sandboxes);

        ensure_file_exists(&config.kernel_image_path, "vmlinux kernel image")?;
        ensure_file_exists(&config.initramfs_path, "Guest Supervisor initramfs")?;

        let rootfs_path = resolve_rootfs_image_path(&config.images_dir, &spec.image)?;
        ensure_file_exists(&rootfs_path, "OCI rootfs ext4 block image")?;
        if let Some(ws) = &spec.workspace_block_path {
            ensure_file_exists(ws, "Workspace ext4 block image")?;
        }

        fs::create_dir_all(&spec.sandbox_dir).map_err(|err| {
            VmmError::backend(format!(
                "failed creating sandbox_dir '{}': {err}",
                spec.sandbox_dir.display()
            ))
        })?;

        let scratch_path = spec.sandbox_dir.join("scratch.ext4");
        create_sparse_ext4_scratch(&scratch_path, spec.scratch_disk_mib)?;

        // Pre-bind ALL 5 Guest-to-Host Unix listeners BEFORE spawning `micro-agents-vz-helper`
        // so PID 1 Guest Supervisor never races on connect.
        let endpoints = build_default_unix_vsock_endpoints(&spec.sandbox_dir);
        let mut listeners = BTreeMap::new();
        for port in ALL_VSOCK_PORTS {
            let Some(VsockEndpoint::UnixSocket { path: sock_path }) = endpoints.get(&port) else {
                return Err(VmmError::backend(format!(
                    "missing Unix socket endpoint for port {port}"
                )));
            };
            let _ = fs::remove_file(sock_path);
            let listener = UnixListener::bind(sock_path).map_err(|err| {
                VmmError::backend(format!(
                    "failed pre-binding vsock listener '{}': {err}",
                    sock_path.display()
                ))
            })?;
            listeners.insert(port, Arc::new(listener));
        }

        let plan = build_vz_launch_plan(config, &spec, rootfs_path, scratch_path, endpoints)?;
        let spec_json = plan
            .helper_spec
            .to_json()
            .map_err(|err| VmmError::backend(err.to_string()))?;
        fs::write(&plan.spec_path, spec_json).map_err(|err| {
            VmmError::backend(format!(
                "failed writing '{}': {err}",
                plan.spec_path.display()
            ))
        })?;

        let stderr_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(spec.sandbox_dir.join("helper.log"))
            .map_err(|err| VmmError::backend(format!("failed creating helper.log: {err}")))?;
        let stdout_file = stderr_file
            .try_clone()
            .map_err(|err| VmmError::backend(format!("failed cloning helper.log fd: {err}")))?;

        let mut cmd = TokioCommand::new(&plan.program);
        cmd.args(&plan.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::from(stdout_file))
            .stderr(Stdio::from(stderr_file))
            .kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|err| {
            VmmError::backend(format!(
                "failed spawning micro-agents-vz-helper '{}': {err}",
                plan.program.display()
            ))
        })?;
        let parent_death_pipe = child.stdin.take();
        let pid = child.id();

        if let Some(record) = pid.and_then(PidRecord::capture) {
            let _ = record.write_to(&plan.pid_path);
        }

        // Quick liveness sanity check so immediate entitlement/config crashes surface clearly.
        tokio::time::sleep(Duration::from_millis(25)).await;
        if let Ok(Some(status)) = child.try_wait() {
            let detail =
                fs::read_to_string(spec.sandbox_dir.join("helper.log")).unwrap_or_default();
            return Err(VmmError::backend(format!(
                "micro-agents-vz-helper exited prematurely (status={status}): {}",
                detail.trim()
            )));
        }

        Ok(Box::new(VzSandboxHandle {
            id: spec.sandbox_id,
            pid,
            state: Arc::new(Mutex::new(HelperChildState {
                child: Some(child),
                parent_death_pipe,
            })),
            listeners,
            sandbox_dir: spec.sandbox_dir,
            _active_guard: active_guard,
        }))
    }

    #[async_trait]
    impl SandboxHandle for VzSandboxHandle {
        fn id(&self) -> &SandboxId {
            &self.id
        }

        fn pid(&self) -> Option<u32> {
            self.pid
        }

        async fn accept_port(&self, port: u32) -> Result<Box<dyn AsyncStream>, VmmError> {
            let Some(listener) = self.listeners.get(&port) else {
                return Err(VmmError::invalid_input(format!(
                    "unsupported VzBackend vsock port {port}"
                )));
            };
            let (stream, _addr) = listener.accept().await.map_err(|err| {
                VmmError::backend(format!(
                    "failed accepting Guest-to-Host stream on port {port}: {err}"
                ))
            })?;
            Ok(Box::new(stream))
        }

        async fn stop(&self, grace: Duration) -> Result<VmmExitStatus, VmmError> {
            let mut guard = self.state.lock().await;
            // Closing the parent-death pipe triggers immediate kqueue EV_EOF teardown in helper.
            let _ = guard.parent_death_pipe.take();

            let Some(child) = guard.child.as_mut() else {
                return Ok(VmmExitStatus {
                    exit_code: Some(0),
                    signal: None,
                    oom_killed: false,
                });
            };

            if let Ok(Some(status)) = child.try_wait() {
                guard.child = None;
                return Ok(VmmExitStatus {
                    exit_code: status.code(),
                    signal: status.signal(),
                    oom_killed: false,
                });
            }

            if let Some(raw_pid) = child.id()
                && let Ok(pid_t) = libc::pid_t::try_from(raw_pid)
            {
                // SAFETY: Signaling our owned `micro-agents-vz-helper` child process.
                unsafe {
                    libc::kill(pid_t, libc::SIGTERM);
                }
            }

            if let Ok(Ok(status)) = tokio::time::timeout(grace, child.wait()).await {
                guard.child = None;
                return Ok(VmmExitStatus {
                    exit_code: status.code(),
                    signal: status.signal(),
                    oom_killed: false,
                });
            }

            let _ = child.kill().await;
            let status = child.wait().await.ok();
            guard.child = None;

            Ok(VmmExitStatus {
                exit_code: status.and_then(|s| s.code()),
                signal: status.and_then(|s| s.signal()),
                oom_killed: false,
            })
        }

        async fn destroy(&self) -> Result<(), VmmError> {
            let _ = self.stop(Duration::from_millis(250)).await;
            if self.sandbox_dir.exists() {
                fs::remove_dir_all(&self.sandbox_dir).map_err(|err| {
                    VmmError::backend(format!(
                        "failed removing sandbox_dir '{}': {err}",
                        self.sandbox_dir.display()
                    ))
                })?;
            }
            Ok(())
        }
    }

    fn ensure_file_exists(path: &Path, label: &str) -> Result<(), VmmError> {
        if !path.is_file() {
            return Err(VmmError::not_found(format!(
                "{label} not found at '{}'",
                path.display()
            )));
        }
        Ok(())
    }

    fn find_mke2fs_binary() -> PathBuf {
        for candidate in [
            "/opt/homebrew/opt/e2fsprogs/sbin/mke2fs",
            "/usr/local/opt/e2fsprogs/sbin/mke2fs",
        ] {
            let p = Path::new(candidate);
            if p.is_file() {
                return p.to_path_buf();
            }
        }
        PathBuf::from("mke2fs")
    }

    fn create_sparse_ext4_scratch(scratch_path: &Path, size_mib: u64) -> Result<(), VmmError> {
        let size_bytes = size_mib.max(16).saturating_mul(BYTES_PER_MIB);
        let file = File::create(scratch_path).map_err(|err| {
            VmmError::backend(format!(
                "failed creating sparse scratch disk '{}': {err}",
                scratch_path.display()
            ))
        })?;
        file.set_len(size_bytes).map_err(|err| {
            VmmError::backend(format!(
                "failed sizing sparse scratch disk '{}': {err}",
                scratch_path.display()
            ))
        })?;
        drop(file);

        let mke2fs = find_mke2fs_binary();
        let output = Command::new(&mke2fs)
            .args([
                "-t",
                "ext4",
                "-q",
                "-F",
                "-E",
                "lazy_itable_init=0,lazy_journal_init=0",
            ])
            .arg(scratch_path)
            .output()
            .map_err(|err| {
                VmmError::backend(format!(
                    "failed running '{}' to format scratch disk '{}': {err} (install e2fsprogs via `brew install e2fsprogs`)",
                    mke2fs.display(),
                    scratch_path.display()
                ))
            })?;
        if !output.status.success() {
            return Err(VmmError::backend(format!(
                "mke2fs failed formatting '{}': {}",
                scratch_path.display(),
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(())
    }

    /// Kills the recorded `micro-agents-vz-helper` child, but only while its PID still names it.
    pub(super) fn kill_recorded_pid(sandbox_dir: &Path) {
        if let Some(record) = PidRecord::read_live(sandbox_dir.join(VZ_PID_FILE_NAME))
            && let Ok(pid) = libc::pid_t::try_from(record.pid())
        {
            // SAFETY: `kill` takes plain integers; `read_live` confirmed `pid` (>= 2) still names
            // the vz-helper child by its start time, so a reused PID is never signalled.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
    }
}
