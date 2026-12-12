//! Real Linux/WSL 2 [`FirecrackerBackend`] implementing [`ma_core::traits::SandboxBackend`].

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ma_core::config::RuntimeConfig;
use ma_core::ids::{SandboxId, is_valid_sha256_hex};
use ma_core::traits::{SandboxBackend, SandboxHandle, SandboxSpec, VmmError};
use ma_proto::{PORT_CONSULT, PORT_CONTROL, PORT_EGRESS_PROXY, PORT_LOGS, PORT_TRANSFER};
use parking_lot::Mutex as SyncMutex;

use crate::firecracker::api::{DEFAULT_BOOT_ARGS, DEFAULT_GUEST_VSOCK_CID};
use crate::firecracker::cgroup::{
    DEFAULT_VMM_MEMORY_OVERHEAD_MIB, detect_delegated_cgroup_root, kill_and_remove_cgroup_dir,
};
use crate::firecracker::isolation::{
    DEFAULT_KVM_DEVICE_PATH, IsolationMode, JailerConfig, MAX_JAILER_ID_LEN, jail_exec_dir,
    jailer_cgroup_parent_dir, sanitize_jailer_id,
};

/// Prefix of a `jailer` instance directory created for a Sandbox: [`SandboxId`] values start
/// with `sbx_`, which [`sanitize_jailer_id`] turns into `sbx-`.
const JAILED_SANDBOX_ID_PREFIX: &str = "sbx-";

/// Canonical 5 Guest-to-Host `virtio-vsock` ports bound synchronously BEFORE Firecracker starts.
pub const ALL_VSOCK_PORTS: [u32; 5] = [
    PORT_CONTROL,
    PORT_EGRESS_PROXY,
    PORT_CONSULT,
    PORT_LOGS,
    PORT_TRANSFER,
];

/// Default wait for Firecracker to create its API socket; covers `jailer` chroot setup and a
/// cold page cache on a loaded host.
pub const DEFAULT_API_SOCKET_TIMEOUT: Duration = Duration::from_secs(5);

/// Operational configuration for [`FirecrackerBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirecrackerConfig {
    /// Path to the `firecracker` binary.
    pub firecracker_binary: PathBuf,
    /// Path to uncompressed `vmlinux` kernel image.
    pub kernel_image_path: PathBuf,
    /// Path to `initramfs` carrying the static musl PID 1 Guest Supervisor.
    pub initramfs_path: PathBuf,
    /// Directory containing digest-cached read-only OCI rootfs `ext4` images (`<hex>.ext4`).
    pub images_dir: PathBuf,
    /// Isolation mode (`Direct` rootless default or opt-in `Jailer`).
    pub isolation: IsolationMode,
    /// Delegated `cgroup v2` parent directory (auto-detected on Linux when `None`).
    pub cgroup_root: Option<PathBuf>,
    /// Extra host memory headroom (MiB) above guest RAM for Firecracker VMM overhead in `memory.max`.
    pub vmm_memory_overhead_mib: u64,
    /// Maximum time to wait for `firecracker.sock` to appear after spawning the child.
    pub api_socket_timeout: Duration,
    /// Linux kernel boot arguments.
    pub boot_args: String,
    /// Guest `virtio-vsock` CID (`>= 3`).
    pub guest_cid: u32,
    /// Path to `/dev/kvm`.
    pub kvm_device_path: PathBuf,
}

impl FirecrackerConfig {
    /// Derives default Firecracker asset and isolation paths from `<runtime_dir>` and [`RuntimeConfig`].
    #[must_use]
    pub fn from_runtime_config(config: &RuntimeConfig) -> Self {
        let assets = config.runtime_dir.join("assets");
        let isolation = if config.vmm.isolation_mode.eq_ignore_ascii_case("jailer") {
            IsolationMode::Jailer(JailerConfig {
                jailer_binary: assets.join("jailer"),
                ..JailerConfig::default()
            })
        } else {
            IsolationMode::Direct
        };
        Self {
            firecracker_binary: assets.join("firecracker"),
            kernel_image_path: assets.join("vmlinux"),
            initramfs_path: assets.join("initramfs.cpio.gz"),
            images_dir: config.runtime_dir.join("images"),
            isolation,
            cgroup_root: detect_delegated_cgroup_root(),
            vmm_memory_overhead_mib: DEFAULT_VMM_MEMORY_OVERHEAD_MIB,
            api_socket_timeout: DEFAULT_API_SOCKET_TIMEOUT,
            boot_args: DEFAULT_BOOT_ARGS.to_owned(),
            guest_cid: DEFAULT_GUEST_VSOCK_CID,
            kvm_device_path: PathBuf::from(DEFAULT_KVM_DEVICE_PATH),
        }
    }
}

/// Computes the Firecracker host-side UDS path for Guest-to-Host `virtio-vsock` `port`
/// (`<vsock_uds>_<port>`, for example `vsock.sock_5001`).
#[must_use]
pub fn vsock_port_socket_path(vsock_uds: &Path, port: u32) -> PathBuf {
    let mut os = vsock_uds.as_os_str().to_os_string();
    os.push(format!("_{port}"));
    PathBuf::from(os)
}

/// Resolves an OCI image reference (`...@sha256:<64hex>`) or direct local `.ext4` path to a host
/// rootfs block image path under `images_dir`.
///
/// # Errors
///
/// Returns [`VmmError`] if `image_ref` is neither an existing path nor a valid `@sha256:` reference.
pub fn resolve_rootfs_image_path(images_dir: &Path, image_ref: &str) -> Result<PathBuf, VmmError> {
    let trimmed = image_ref.trim();
    if trimmed.is_empty() {
        return Err(VmmError::invalid_input("rootfs image reference is empty"));
    }
    let candidate = Path::new(trimmed);
    if candidate.is_file() {
        return Ok(candidate.to_path_buf());
    }
    let Some((_repo, digest_hex)) = trimmed.split_once("@sha256:") else {
        return Err(VmmError::invalid_input(format!(
            "rootfs image '{trimmed}' is neither an existing local file nor a pinned '@sha256:<64hex>' OCI digest"
        )));
    };
    if !is_valid_sha256_hex(digest_hex) {
        return Err(VmmError::invalid_input(format!(
            "rootfs image '{trimmed}' has invalid sha256 digest '{digest_hex}'"
        )));
    }
    Ok(images_dir.join(format!("{digest_hex}.ext4")))
}

/// Linux/WSL 2 Firecracker [`SandboxBackend`] spawning one isolated `MicroVM` child per Sandbox.
#[derive(Debug, Clone)]
pub struct FirecrackerBackend {
    config: FirecrackerConfig,
    active_sandboxes: Arc<SyncMutex<BTreeSet<SandboxId>>>,
}

impl FirecrackerBackend {
    /// Creates a [`FirecrackerBackend`] with explicit configuration.
    #[must_use]
    pub fn new(config: FirecrackerConfig) -> Self {
        Self {
            config,
            active_sandboxes: Arc::new(SyncMutex::new(BTreeSet::new())),
        }
    }

    /// Creates a [`FirecrackerBackend`] configured from [`RuntimeConfig`].
    #[must_use]
    pub fn from_runtime_config(config: &RuntimeConfig) -> Self {
        Self::new(FirecrackerConfig::from_runtime_config(config))
    }

    /// Returns the active [`FirecrackerConfig`].
    #[must_use]
    pub const fn config(&self) -> &FirecrackerConfig {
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
}

#[async_trait]
impl SandboxBackend for FirecrackerBackend {
    fn name(&self) -> &'static str {
        "firecracker"
    }

    async fn spawn(&self, spec: SandboxSpec) -> Result<Box<dyn SandboxHandle>, VmmError> {
        #[cfg(target_os = "linux")]
        {
            linux_backend::spawn_firecracker(&self.config, spec, Arc::clone(&self.active_sandboxes))
                .await
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = spec;
            Err(VmmError::unsupported(
                "Firecracker backend requires Linux or WSL 2 with /dev/kvm",
            ))
        }
    }

    async fn reap_orphans(&self, runtime_dir: &Path) -> Result<u32, VmmError> {
        let active = self.active_sandbox_ids();
        let mut reaped: u32 = 0;

        reaped = reaped.saturating_add(reap_stale_cgroups_platform(
            self.config.cgroup_root.as_deref(),
            &active,
        ));

        // Sandbox directories first: their PID files kill stale VMMs before jails are removed.
        let sandboxes_dir = runtime_dir.join("sandboxes");
        for entry in fs::read_dir(&sandboxes_dir).into_iter().flatten().flatten() {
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
            #[cfg(target_os = "linux")]
            linux_backend::kill_recorded_pid(&path);

            if fs::remove_dir_all(&path).is_ok() {
                reaped = reaped.saturating_add(1);
            }
        }

        if let IsolationMode::Jailer(jailer) = &self.config.isolation {
            reaped = reaped.saturating_add(reap_stale_jailer_cgroups(
                jailer_cgroup_parent_dir(&self.config.firecracker_binary, jailer).as_deref(),
                &active,
            ));
            reaped = reaped.saturating_add(reap_stale_jails(
                &jail_exec_dir(&self.config.firecracker_binary, jailer),
                &active,
            ));
        }

        Ok(reaped)
    }
}

/// Kills processes inside and removes stale `jailer` `cgroup v2` directories (`<parent>/sbx-*`)
/// that belong to no live Sandbox.
fn reap_stale_jailer_cgroups(parent_dir: Option<&Path>, active: &BTreeSet<SandboxId>) -> u32 {
    let live: BTreeSet<String> = active
        .iter()
        .filter_map(|id| sanitize_jailer_id(id).ok())
        .collect();
    reap_matching_cgroups(parent_dir, |name| {
        is_jailed_sandbox_cgroup_name(name) && !live.contains(name)
    })
}

fn is_jailed_sandbox_cgroup_name(name: &str) -> bool {
    name.len() > JAILED_SANDBOX_ID_PREFIX.len()
        && name.starts_with(JAILED_SANDBOX_ID_PREFIX)
        && name.len() <= MAX_JAILER_ID_LEN
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn reap_matching_cgroups(parent_dir: Option<&Path>, should_reap: impl Fn(&str) -> bool) -> u32 {
    let Some(root) = parent_dir else {
        return 0;
    };
    let Ok(entries) = fs::read_dir(root) else {
        return 0;
    };
    let mut count = 0_u32;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !should_reap(&name_str) {
            continue;
        }
        let path = entry.path();
        if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            continue;
        }
        if kill_and_remove_cgroup_dir(&path) {
            count = count.saturating_add(1);
        }
    }
    count
}

/// Removes `jailer` instance directories (`<exec_dir>/sbx-*`) that belong to no live Sandbox.
fn reap_stale_jails(exec_dir: &Path, active: &BTreeSet<SandboxId>) -> u32 {
    let live: BTreeSet<String> = active
        .iter()
        .filter_map(|id| sanitize_jailer_id(id).ok())
        .collect();
    let Ok(entries) = fs::read_dir(exec_dir) else {
        return 0;
    };
    let mut count = 0_u32;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(JAILED_SANDBOX_ID_PREFIX) || live.contains(&name) {
            continue;
        }
        if entry.path().is_dir() && fs::remove_dir_all(entry.path()).is_ok() {
            count = count.saturating_add(1);
        }
    }
    count
}

fn reap_stale_cgroups_platform(cgroup_root: Option<&Path>, active: &BTreeSet<SandboxId>) -> u32 {
    #[cfg(target_os = "linux")]
    {
        linux_backend::reap_stale_cgroups(cgroup_root, active)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (cgroup_root, active);
        0
    }
}

#[cfg(target_os = "linux")]
mod linux_backend {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs::{self, OpenOptions};
    use std::os::unix::fs::{PermissionsExt, chown};
    use std::os::unix::process::ExitStatusExt;
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use async_trait::async_trait;
    use ma_core::ids::SandboxId;
    use ma_core::traits::{AsyncStream, SandboxHandle, SandboxSpec, VmmError, VmmExitStatus};
    use parking_lot::Mutex as SyncMutex;
    use tokio::net::{UnixListener, UnixStream};
    use tokio::process::{Child, Command as TokioCommand};
    use tokio::sync::Mutex;

    use super::{
        ALL_VSOCK_PORTS, FirecrackerConfig, resolve_rootfs_image_path, vsock_port_socket_path,
    };
    use crate::firecracker::api::{
        InstanceAction, VmPlanInput, build_vm_boot_plan, firecracker_put_uds, send_put_json_async,
    };
    use crate::firecracker::cgroup::{CgroupLeaf, compute_cgroup_memory_max_bytes};
    use crate::firecracker::isolation::{
        IsolationMode, JailerConfig, LaunchSpec, build_direct_launch_spec,
        build_jailer_launch_spec, check_kvm_device, jailer_cgroup_dir,
        pre_exec_set_pdeathsig_sigkill,
    };
    use crate::firecracker::jail::{JailLayout, stage_read_only_input};
    use crate::firecracker::watchdog::ParentDeathWatchdog;
    use crate::pid_file::PidRecord;
    use crate::scratch::create_sparse_ext4;

    const PID_FILE_NAME: &str = "vmm.pid";
    const CONSOLE_LOG_NAME: &str = "console.log";
    const API_POLL_INTERVAL: Duration = Duration::from_millis(10);
    /// `mke2fs` from e2fsprogs, resolved through `PATH`.
    const MKE2FS_BINARY: &str = "mke2fs";
    /// Upper bound on one Firecracker API request. A healthy VMM answers in milliseconds, even
    /// for `InstanceStart`, so this only fires when the VMM is wedged.
    const API_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
    /// Wait between `SIGTERM` and `SIGKILL` once the requested stop grace has run out; long
    /// enough for Firecracker to flush its logs.
    const SIGTERM_GRACE: Duration = Duration::from_millis(250);
    /// Stop grace used by `destroy`, which tears the Sandbox down regardless of the outcome.
    const DESTROY_STOP_GRACE: Duration = Duration::from_millis(100);
    /// Jail `run` directory: the jailed uid creates its API and `virtio-vsock` sockets there.
    const JAIL_RUN_DIR_MODE: u32 = 0o700;
    /// Writable scratch disk and pre-bound vsock listeners: only the jailed uid may use them.
    const JAIL_PRIVATE_MODE: u32 = 0o600;

    /// Ownership and layout of one `jailer` chroot prepared before Firecracker starts.
    struct JailContext {
        layout: JailLayout,
        uid: u32,
        gid: u32,
    }

    impl JailContext {
        fn prepare(launch: &LaunchSpec, jailer: &JailerConfig) -> Result<Self, VmmError> {
            let chroot_root = launch.chroot_root.clone().ok_or_else(|| {
                VmmError::backend("jailer launch specification has no chroot root")
            })?;
            let ctx = Self {
                layout: JailLayout::new(chroot_root),
                uid: jailer.uid,
                gid: jailer.gid,
            };
            let run_dir = ctx.layout.run_dir_host_path();
            fs::create_dir_all(&run_dir).map_err(|err| {
                VmmError::backend(format!(
                    "failed creating jail run dir '{}': {err}",
                    run_dir.display()
                ))
            })?;
            ctx.hand_over(&run_dir, JAIL_RUN_DIR_MODE)?;
            Ok(ctx)
        }

        /// Gives `path` to the jailed uid/gid with `mode`.
        fn hand_over(&self, path: &Path, mode: u32) -> Result<(), VmmError> {
            chown(path, Some(self.uid), Some(self.gid))
                .and_then(|()| fs::set_permissions(path, fs::Permissions::from_mode(mode)))
                .map_err(|err| {
                    VmmError::backend(format!(
                        "failed handing '{}' to jailer uid {} gid {}: {err}",
                        path.display(),
                        self.uid,
                        self.gid
                    ))
                })
        }

        fn stage_inputs(&self, host_plan: &VmPlanInput) -> Result<(), VmmError> {
            for input in self.layout.read_only_inputs(host_plan) {
                stage_read_only_input(&input.source, &input.destination, self.uid, self.gid)
                    .map_err(|err| {
                        VmmError::backend(format!(
                            "failed staging '{}' into jail as '{}': {err}",
                            input.source.display(),
                            input.destination.display()
                        ))
                    })?;
            }
            Ok(())
        }
    }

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

    pub(super) struct FirecrackerSandboxHandle {
        id: SandboxId,
        pid: Option<u32>,
        child: Arc<Mutex<Option<Child>>>,
        listeners: BTreeMap<u32, Arc<UnixListener>>,
        api_sock: PathBuf,
        sandbox_dir: PathBuf,
        cgroup: Option<CgroupLeaf>,
        /// `jailer` instance directory (`<chroot_base>/<exec>/<id>`) removed by `destroy`.
        jail_dir: Option<PathBuf>,
        /// `cgroup v2` directory `jailer` created for this instance, removed by `destroy`.
        jailer_cgroup: Option<PathBuf>,
        /// Kills a jailed Firecracker if the daemon dies, since `jailer`'s uid drop clears
        /// `PR_SET_PDEATHSIG`.
        _watchdog: Option<ParentDeathWatchdog>,
        // Dropped last so `cgroup` and `sandbox_dir` are torn down before unregistering.
        _active_guard: ActiveSandboxGuard,
    }

    #[expect(
        clippy::too_many_lines,
        reason = "orchestrates Firecracker scratch creation, 5-port vsock pre-bind, cgroup leaf enrollment, spawn, and API boot plan"
    )]
    pub(super) async fn spawn_firecracker(
        config: &FirecrackerConfig,
        spec: SandboxSpec,
        active_sandboxes: Arc<SyncMutex<BTreeSet<SandboxId>>>,
    ) -> Result<Box<dyn SandboxHandle>, VmmError> {
        let active_guard = ActiveSandboxGuard::register(spec.sandbox_id.clone(), active_sandboxes);

        check_kvm_device(&config.kvm_device_path)?;

        ensure_file_exists(&config.kernel_image_path, "vmlinux kernel image")?;
        ensure_file_exists(&config.initramfs_path, "Guest Supervisor initramfs")?;

        let rootfs_path = resolve_rootfs_image_path(&config.images_dir, &spec.image)?;
        ensure_file_exists(&rootfs_path, "OCI rootfs ext4 block image")?;
        if let Some(ws) = &spec.workspace_block_path {
            ensure_file_exists(ws, "Workspace ext4 block image")?;
        }

        tracing::info!(
            sandbox_id = %spec.sandbox_id,
            invocation_id = %spec.invocation_id,
            agent = %spec.agent_name,
            vcpus = spec.vcpus,
            memory_mib = spec.memory_mib,
            scratch_disk_mib = spec.scratch_disk_mib,
            cgroup_root = ?config.cgroup_root,
            "spawning Firecracker sandbox"
        );

        fs::create_dir_all(&spec.sandbox_dir).map_err(|err| {
            VmmError::backend(format!(
                "failed creating sandbox_dir '{}': {err}",
                spec.sandbox_dir.display()
            ))
        })?;

        let api_sock_direct = spec.sandbox_dir.join("firecracker.sock");
        let _ = fs::remove_file(&api_sock_direct);

        let launch = match &config.isolation {
            IsolationMode::Direct => build_direct_launch_spec(
                &config.firecracker_binary,
                &spec.sandbox_id,
                &api_sock_direct,
            ),
            IsolationMode::Jailer(jailer_cfg) => {
                build_jailer_launch_spec(&config.firecracker_binary, &spec.sandbox_id, jailer_cfg)?
            }
        };
        let (jail, jailer_cgroup) = match &config.isolation {
            IsolationMode::Direct => (None, None),
            IsolationMode::Jailer(jailer_cfg) => (
                Some(JailContext::prepare(&launch, jailer_cfg)?),
                jailer_cgroup_dir(&config.firecracker_binary, &spec.sandbox_id, jailer_cfg)?,
            ),
        };

        // A jailed Firecracker can only open files inside its chroot, so its scratch disk and
        // vsock sockets are created there directly.
        let (scratch_path, vsock_base) = match &jail {
            None => (
                spec.sandbox_dir.join("scratch.ext4"),
                spec.sandbox_dir.join("vsock.sock"),
            ),
            Some(ctx) => (ctx.layout.scratch_host_path(), ctx.layout.vsock_host_path()),
        };
        create_sparse_ext4(
            Path::new(MKE2FS_BINARY),
            &scratch_path,
            spec.scratch_disk_mib,
        )
        .await?;
        if let Some(ctx) = &jail {
            ctx.hand_over(&scratch_path, JAIL_PRIVATE_MODE)?;
        }

        let _ = fs::remove_file(&vsock_base);

        // CRITICAL WSL 2 / Linux Firecracker invariant: bind & listen on ALL 5 Guest-to-Host
        // `vsock.sock_<port>` sockets BEFORE spawning Firecracker so PID 1 never races on connect.
        let mut listeners = BTreeMap::new();
        for port in ALL_VSOCK_PORTS {
            let sock_path = vsock_port_socket_path(&vsock_base, port);
            let _ = fs::remove_file(&sock_path);
            let listener = UnixListener::bind(&sock_path).map_err(|err| {
                VmmError::backend(format!(
                    "failed pre-binding vsock listener '{}': {err}",
                    sock_path.display()
                ))
            })?;
            if let Some(ctx) = &jail {
                ctx.hand_over(&sock_path, JAIL_PRIVATE_MODE)?;
            }
            listeners.insert(port, Arc::new(listener));
        }

        let host_plan = VmPlanInput {
            vcpus: spec.vcpus,
            memory_mib: spec.memory_mib,
            kernel_image_path: config.kernel_image_path.clone(),
            initramfs_path: config.initramfs_path.clone(),
            boot_args: config.boot_args.clone(),
            rootfs_path,
            scratch_path,
            workspace_path: spec.workspace_block_path,
            vsock_uds_path: vsock_base,
            guest_cid: config.guest_cid,
        };
        let plan = match &jail {
            None => build_vm_boot_plan(&host_plan)?,
            Some(ctx) => {
                ctx.stage_inputs(&host_plan)?;
                build_vm_boot_plan(&ctx.layout.jail_plan(&host_plan))?
            }
        };

        let cgroup = if let Some(cg_root) = &config.cgroup_root {
            let mem_max =
                compute_cgroup_memory_max_bytes(spec.memory_mib, config.vmm_memory_overhead_mib);
            match CgroupLeaf::create(cg_root, &spec.sandbox_id, mem_max) {
                Ok(leaf) => {
                    tracing::debug!(
                        sandbox_id = %spec.sandbox_id,
                        cgroup_leaf = %leaf.path().display(),
                        memory_max_bytes = mem_max,
                        "created delegated cgroup v2 leaf for sandbox"
                    );
                    Some(leaf)
                }
                Err(err) => {
                    tracing::warn!(
                        sandbox_id = %spec.sandbox_id,
                        %err,
                        "delegated cgroup v2 leaf unavailable; continuing without cgroup limit"
                    );
                    None
                }
            }
        } else {
            None
        };

        let console_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(spec.sandbox_dir.join(CONSOLE_LOG_NAME))
            .map_err(|err| VmmError::backend(format!("failed creating console.log: {err}")))?;
        let console_err = console_file
            .try_clone()
            .map_err(|err| VmmError::backend(format!("failed cloning console.log fd: {err}")))?;

        // SAFETY: `getpid` is always safe and returns the current daemon PID.
        let parent_pid = unsafe { libc::getpid() };

        let mut cmd = TokioCommand::new(&launch.program);
        cmd.args(&launch.args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(console_file))
            .stderr(Stdio::from(console_err))
            .kill_on_drop(true);

        // SAFETY: the closure runs between `fork` and `exec`; `pre_exec_set_pdeathsig_sigkill`
        // only makes async-signal-safe calls (`prctl`, `getppid`, `_exit`) and never allocates.
        unsafe { cmd.pre_exec(move || pre_exec_set_pdeathsig_sigkill(parent_pid)) };

        let mut child = cmd.spawn().map_err(|err| {
            VmmError::backend(format!(
                "failed spawning Firecracker '{}': {err}",
                launch.program.display()
            ))
        })?;
        let pid = child.id();
        let watchdog = match (&jail, pid) {
            (Some(_), Some(raw_pid)) => Some(ParentDeathWatchdog::spawn(raw_pid).map_err(|err| {
                VmmError::backend(format!(
                    "failed arming parent-death watchdog for jailed Firecracker PID {raw_pid}: {err}"
                ))
            })?),
            _ => None,
        };
        tracing::debug!(
            sandbox_id = %spec.sandbox_id,
            program = %launch.program.display(),
            args = ?launch.args,
            pid = ?pid,
            "launched Firecracker process"
        );

        if let Some(raw_pid) = pid {
            if let Some(record) = PidRecord::capture(raw_pid) {
                let _ = record.write_to(spec.sandbox_dir.join(PID_FILE_NAME));
            }
            if let Some(leaf) = &cgroup {
                if let Err(err) = leaf.add_pid(raw_pid) {
                    tracing::warn!(sandbox_id = %spec.sandbox_id, %err, "failed enrolling Firecracker PID in cgroup");
                } else {
                    tracing::debug!(
                        sandbox_id = %spec.sandbox_id,
                        pid = raw_pid,
                        cgroup_leaf = %leaf.path().display(),
                        "enrolled Firecracker PID into cgroup v2 leaf"
                    );
                }
            }
        }

        wait_for_api_socket(
            &launch.effective_api_sock,
            &mut child,
            config.api_socket_timeout,
        )
        .await?;
        tracing::debug!(
            sandbox_id = %spec.sandbox_id,
            api_sock = %launch.effective_api_sock.display(),
            "Firecracker API socket ready"
        );

        let mut api_stream = tokio::time::timeout(
            API_REQUEST_TIMEOUT,
            UnixStream::connect(&launch.effective_api_sock),
        )
        .await
        .map_err(|elapsed| {
            VmmError::backend(format!(
                "timed out connecting to Firecracker API '{}': {elapsed}",
                launch.effective_api_sock.display()
            ))
        })?
        .map_err(|err| {
            VmmError::backend(format!(
                "failed connecting to Firecracker API '{}': {err}",
                launch.effective_api_sock.display()
            ))
        })?;

        for call in &plan {
            tracing::trace!(
                sandbox_id = %spec.sandbox_id,
                api_path = %call.path,
                body = %call.body_json,
                "sending Firecracker configuration PUT"
            );
            tokio::time::timeout(
                API_REQUEST_TIMEOUT,
                send_put_json_async(&mut api_stream, &call.path, &call.body_json),
            )
            .await
            .map_err(|elapsed| {
                VmmError::backend(format!(
                    "Firecracker API PUT {} timed out after {API_REQUEST_TIMEOUT:?}: {elapsed}",
                    call.path
                ))
            })??;
        }
        tracing::debug!(
            sandbox_id = %spec.sandbox_id,
            api_calls = plan.len(),
            "Firecracker microVM boot plan applied"
        );

        Ok(Box::new(FirecrackerSandboxHandle {
            id: spec.sandbox_id,
            pid,
            child: Arc::new(Mutex::new(Some(child))),
            listeners,
            api_sock: launch.effective_api_sock,
            sandbox_dir: spec.sandbox_dir,
            cgroup,
            jail_dir: jail
                .as_ref()
                .and_then(|ctx| ctx.layout.instance_dir().map(Path::to_path_buf)),
            jailer_cgroup,
            _watchdog: watchdog,
            _active_guard: active_guard,
        }))
    }

    #[async_trait]
    impl SandboxHandle for FirecrackerSandboxHandle {
        fn id(&self) -> &SandboxId {
            &self.id
        }

        fn pid(&self) -> Option<u32> {
            self.pid
        }

        async fn accept_port(&self, port: u32) -> Result<Box<dyn AsyncStream>, VmmError> {
            let Some(listener) = self.listeners.get(&port) else {
                return Err(VmmError::invalid_input(format!(
                    "unsupported Firecracker vsock port {port}"
                )));
            };
            let (stream, _addr) = listener.accept().await.map_err(|err| {
                VmmError::backend(format!(
                    "failed accepting Guest-to-Host stream on port {port}: {err}"
                ))
            })?;
            tracing::trace!(sandbox_id = %self.id, port, "accepted Guest-to-Host vsock connection");
            Ok(Box::new(stream))
        }

        async fn stop(&self, grace: Duration) -> Result<VmmExitStatus, VmmError> {
            let mut guard = self.child.lock().await;
            let Some(child) = guard.as_mut() else {
                let oom_killed = self
                    .cgroup
                    .as_ref()
                    .and_then(|c| c.read_snapshot(0))
                    .is_some_and(|s| s.oom_killed);
                return Ok(VmmExitStatus {
                    exit_code: Some(0),
                    signal: None,
                    oom_killed,
                });
            };

            if let Ok(Some(status)) = child.try_wait() {
                let oom_killed = self.read_oom_killed();
                *guard = None;
                return Ok(VmmExitStatus {
                    exit_code: status.code(),
                    signal: status.signal(),
                    oom_killed,
                });
            }

            // Try clean guest reboot via Firecracker Ctrl+Alt+Del before signaling.
            if let Ok(action_json) = serde_json::to_string(&InstanceAction::send_ctrl_alt_del()) {
                let _ = tokio::time::timeout(
                    API_REQUEST_TIMEOUT.min(grace),
                    firecracker_put_uds(&self.api_sock, "/actions", &action_json),
                )
                .await;
            }

            if let Ok(Ok(status)) = tokio::time::timeout(grace, child.wait()).await {
                let oom_killed = self.read_oom_killed();
                *guard = None;
                return Ok(VmmExitStatus {
                    exit_code: status.code(),
                    signal: status.signal(),
                    oom_killed,
                });
            }

            // Escalate: SIGTERM -> short grace -> SIGKILL + cgroup.kill
            if let Some(raw_pid) = child.id()
                && let Ok(pid_t) = libc::pid_t::try_from(raw_pid)
            {
                // SAFETY: Signaling our owned Firecracker child process.
                unsafe {
                    libc::kill(pid_t, libc::SIGTERM);
                }
            }
            if let Ok(Ok(status)) = tokio::time::timeout(SIGTERM_GRACE, child.wait()).await {
                let oom_killed = self.read_oom_killed();
                *guard = None;
                return Ok(VmmExitStatus {
                    exit_code: status.code(),
                    signal: status.signal(),
                    oom_killed,
                });
            }

            if let Some(cg) = &self.cgroup {
                let _ = cg.kill_all();
            }
            let _ = child.kill().await;
            let status = child.wait().await.ok();
            let oom_killed = self.read_oom_killed();
            *guard = None;

            Ok(VmmExitStatus {
                exit_code: status.and_then(|s| s.code()),
                signal: status.and_then(|s| s.signal()),
                oom_killed,
            })
        }

        async fn destroy(&self) -> Result<(), VmmError> {
            let _ = self.stop(DESTROY_STOP_GRACE).await;
            if let Some(cg) = &self.cgroup {
                let _ = cg.kill_all();
                let _ = cg.remove();
            }
            if let Some(cg_dir) = &self.jailer_cgroup {
                // Best effort: the directory only empties once the jailed VMM has been reaped.
                let _ = fs::remove_dir(cg_dir);
            }
            if let Some(jail_dir) = &self.jail_dir
                && jail_dir.exists()
            {
                fs::remove_dir_all(jail_dir).map_err(|err| {
                    VmmError::backend(format!(
                        "failed removing jail dir '{}': {err}",
                        jail_dir.display()
                    ))
                })?;
            }
            if self.sandbox_dir.exists() {
                fs::remove_dir_all(&self.sandbox_dir).map_err(|err| {
                    VmmError::backend(format!(
                        "failed removing sandbox_dir '{}': {err}",
                        self.sandbox_dir.display()
                    ))
                })?;
            }
            tracing::debug!(
                sandbox_id = %self.id,
                sandbox_dir = %self.sandbox_dir.display(),
                "destroyed Firecracker sandbox resources"
            );
            Ok(())
        }
    }

    impl FirecrackerSandboxHandle {
        fn read_oom_killed(&self) -> bool {
            self.cgroup
                .as_ref()
                .and_then(|cg| cg.read_snapshot(0))
                .is_some_and(|snap| snap.oom_killed)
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

    async fn wait_for_api_socket(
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
                    "Firecracker exited prematurely before creating API socket '{}' (status={status})",
                    api_sock.display()
                )));
            }
            tokio::time::sleep(API_POLL_INTERVAL).await;
        }
        Err(VmmError::backend(format!(
            "timed out waiting for Firecracker API socket '{}'",
            api_sock.display()
        )))
    }

    pub(super) fn reap_stale_cgroups(
        cgroup_root: Option<&Path>,
        active: &BTreeSet<SandboxId>,
    ) -> u32 {
        super::reap_matching_cgroups(cgroup_root, |name_str| {
            let Some(id_str) = name_str.strip_prefix("ma-") else {
                return false;
            };
            if !id_str.starts_with("sbx_") {
                return false;
            }
            !id_str
                .parse::<SandboxId>()
                .is_ok_and(|id| active.contains(&id))
        })
    }

    /// Kills the recorded Firecracker child, but only while its PID still names that process.
    pub(super) fn kill_recorded_pid(sandbox_dir: &Path) {
        if let Some(record) = PidRecord::read_live(sandbox_dir.join(PID_FILE_NAME))
            && let Ok(pid) = libc::pid_t::try_from(record.pid())
        {
            // SAFETY: `kill` takes plain integers; `read_live` confirmed `pid` (>= 2) still names
            // the Firecracker child by its start time, so a reused PID is never signalled.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
    }
}
