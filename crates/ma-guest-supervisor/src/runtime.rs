//! Guest OS runtime seam (`GuestRuntime`, `ManagedChild`) and native Linux PID 1 implementation.

use std::io::{Read, Write};
use std::time::Duration;

use ma_proto::WorkspaceMode;

use crate::error::SupervisorError;
use crate::harvest::HarvestReport;

/// Interface name for the kernel loopback device brought up by PID 1.
pub const LOOPBACK_IFACE: &str = "lo";

/// Linux `IFNAMSIZ` fixed buffer length for `ifreq::ifr_name` (including trailing NUL).
pub const IFNAMSIZ: usize = 16;

/// Linux `IFF_UP` interface flag bit (`<linux/if.h>`).
pub const IFF_UP_FLAG: i16 = 0x0001;

/// Linux `IFF_RUNNING` interface flag bit (`<linux/if.h>`).
pub const IFF_RUNNING_FLAG: i16 = 0x0040;

/// Returns `current_flags` with `IFF_UP | IFF_RUNNING` enabled.
#[must_use]
pub const fn enable_loopback_flags(current_flags: i16) -> i16 {
    current_flags | IFF_UP_FLAG | IFF_RUNNING_FLAG
}

/// Encodes a network interface name into a NUL-terminated [`IFNAMSIZ`]-byte buffer for `ifreq`.
///
/// # Errors
///
/// Returns [`SupervisorError`] if `name` is empty, contains an interior NUL byte, or is too long
/// to fit in [`IFNAMSIZ`] bytes with a trailing NUL terminator.
pub fn encode_iface_name(name: &str) -> Result<[u8; IFNAMSIZ], SupervisorError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= IFNAMSIZ || bytes.contains(&0) {
        return Err(SupervisorError::from(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid network interface name '{name}'"),
        )));
    }
    let mut buf = [0_u8; IFNAMSIZ];
    buf[..bytes.len()].copy_from_slice(bytes);
    Ok(buf)
}

/// Information discovered after assembling the guest `overlayfs` rootfs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RootfsContext {
    /// Default environment variables parsed from the OCI image (lowest precedence).
    pub oci_env: Vec<(String, String)>,
}

/// Resolved execution parameters for spawning the unprivileged coding agent CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecRequest {
    /// Executable path or name inside the merged guest rootfs.
    pub command: String,
    /// CLI argument vector.
    pub args: Vec<String>,
    /// Final merged environment (`Runtime > manifest > OCI` + proxy/CA vars).
    pub env: Vec<(String, String)>,
    /// Working directory inside the merged guest rootfs.
    pub workdir: String,
    /// Unprivileged target UID.
    pub agent_uid: u32,
    /// Unprivileged target GID.
    pub agent_gid: u32,
}

/// Termination metadata reported by a reaped CLI child process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildExit {
    /// Process exit status code when exited normally.
    pub exit_code: Option<i32>,
    /// Termination signal number when killed by a signal.
    pub signal: Option<i32>,
}

/// Handle to a running unprivileged CLI process group managed by PID 1.
pub trait ManagedChild: Send {
    /// Takes ownership of the child's stdout pipe for Port `5004` log streaming.
    fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>>;

    /// Takes ownership of the child's stderr pipe for Port `5004` log streaming.
    fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>>;

    /// Non-blocking check for whether the primary CLI process has exited.
    ///
    /// # Errors
    ///
    /// Returns [`SupervisorError`] if polling the process fails.
    fn try_wait(&mut self) -> Result<Option<ChildExit>, SupervisorError>;

    /// Sends `SIGTERM` to the child's entire process group (`-pgid`).
    ///
    /// # Errors
    ///
    /// Returns [`SupervisorError`] if signaling fails.
    fn signal_group_term(&mut self) -> Result<(), SupervisorError>;

    /// Sends `SIGKILL` to the child's entire process group (`-pgid`).
    ///
    /// # Errors
    ///
    /// Returns [`SupervisorError`] if signaling fails.
    fn signal_group_kill(&mut self) -> Result<(), SupervisorError>;

    /// Reaps any remaining descendant processes in the CLI process group before harvest.
    ///
    /// # Errors
    ///
    /// Returns [`SupervisorError`] if process-group reaping fails.
    fn reap_process_group(&mut self) -> Result<(), SupervisorError>;
}

/// OS abstraction for PID 1 filesystem, mount, privilege-drop, harvest, and reboot operations.
pub trait GuestRuntime: Send + Sync {
    /// Mounts `/dev/vda` (RO `ext4`) + `/dev/vdb` (RW `ext4`) via `overlayfs` at `/mnt/merged`
    /// and bind-mounts `/opt/micro-agents/bin` read-only (`0555`).
    ///
    /// # Errors
    ///
    /// Returns [`SupervisorError`] if rootfs assembly fails.
    fn mount_rootfs_and_opt(&self) -> Result<RootfsContext, SupervisorError>;

    /// Mounts `/dev/vdc` at `/mnt/merged/workspace` according to `mode`.
    ///
    /// # Errors
    ///
    /// Returns [`SupervisorError`] if workspace mounting fails.
    fn prepare_workspace(&self, mode: WorkspaceMode) -> Result<(), SupervisorError>;

    /// Writes `/etc/micro-agents/proxy-ca.pem` (`0444`) and appends it to the ephemeral system
    /// CA bundle, returning the guest path to the installed CA certificate.
    ///
    /// # Errors
    ///
    /// Returns [`SupervisorError`] if writing the CA bundle fails.
    fn install_proxy_ca(&self, ca_pem: &[u8]) -> Result<String, SupervisorError>;

    /// Opens the scratch-disk (`/dev/vdb`) backing file that receives staged `/run/<rel_path>`
    /// bytes while they stream in, so staged inputs never accumulate in guest RAM.
    ///
    /// Nothing becomes visible under `/run/` until [`GuestRuntime::commit_staged_file`] runs.
    ///
    /// # Errors
    ///
    /// Returns [`SupervisorError`] if `rel_path` is unsafe or the backing file cannot be created.
    fn create_staged_file(&self, rel_path: &str) -> Result<Box<dyn Write + Send>, SupervisorError>;

    /// Publishes a fully received and SHA-256-verified staged file at `/run/<rel_path>`, bind-mounted
    /// read-only (`MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC`, `root:<agent_gid> 0440`) when
    /// `read_only`, otherwise owned by `agent_uid:agent_gid`.
    ///
    /// # Errors
    ///
    /// Returns [`SupervisorError`] if moving, chowning, or bind-mounting the staged file fails.
    fn commit_staged_file(
        &self,
        rel_path: &str,
        read_only: bool,
        agent_uid: u32,
        agent_gid: u32,
    ) -> Result<(), SupervisorError>;

    /// Creates writable `/run/output.json` parent, `/run/artifacts/`, and `/run/consultations/`
    /// owned by `agent_uid:agent_gid` and locks `/run/inputs` & `/run/runtime` directories RO.
    ///
    /// # Errors
    ///
    /// Returns [`SupervisorError`] if directory creation or ownership setup fails.
    fn prepare_writable_run_dirs(
        &self,
        agent_uid: u32,
        agent_gid: u32,
    ) -> Result<(), SupervisorError>;

    /// Spawns the coding agent CLI after `chroot("/mnt/merged")` + `setsid()` + privilege drop.
    ///
    /// # Errors
    ///
    /// Returns [`SupervisorError`] if spawning the child process fails.
    fn spawn_cli(&self, req: ExecRequest) -> Result<Box<dyn ManagedChild>, SupervisorError>;

    /// Post-reap zero-trust walk of `/run/output.json` and `/run/artifacts/*` streamed to `writer`.
    ///
    /// # Errors
    ///
    /// Returns [`SupervisorError`] if writing Port `5005` frames fails.
    fn harvest_run(
        &self,
        include_output: bool,
        deadline: Duration,
        writer: &mut dyn Write,
    ) -> Result<HarvestReport, SupervisorError>;

    /// Returns elapsed guest uptime in milliseconds since PID 1 start.
    fn uptime_ms(&self) -> u64;

    /// Syncs filesystems, detaches mounts, and triggers clean Firecracker `exit_code = 0` reboot.
    ///
    /// # Errors
    ///
    /// Returns [`SupervisorError`] if shutdown fails.
    fn shutdown_vm(&self) -> Result<(), SupervisorError>;
}

/// Real Linux PID 1 [`GuestRuntime`] executing kernel `mount`, `chroot`, `setsid`, `setuid`,
/// `openat`/`O_NOFOLLOW`, `umount2`, and `reboot` syscalls inside a Firecracker `MicroVM`.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct LinuxGuestRuntime {
    started_at: std::time::Instant,
}

#[cfg(target_os = "linux")]
impl Default for LinuxGuestRuntime {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_os = "linux")]
impl LinuxGuestRuntime {
    /// Creates a new [`LinuxGuestRuntime`] capturing boot start time.
    #[must_use]
    pub fn new() -> Self {
        Self {
            started_at: std::time::Instant::now(),
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::ffi::CString;
    use std::fs::{self, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::thread;
    use std::time::Duration;

    use ma_proto::{WorkspaceMode, validate_relative_wire_path};

    use super::{
        ChildExit, ExecRequest, GuestRuntime, LOOPBACK_IFACE, LinuxGuestRuntime, ManagedChild,
        RootfsContext, enable_loopback_flags, encode_iface_name,
    };
    use crate::config::{
        LOWER_DIR, MERGED_DIR, OPT_BIN_GUEST_PATH, OPT_BIN_MODE, OPT_BIN_SRC, PROXY_CA_GUEST_PATH,
        PROXY_CA_MODE, ROOTFS_BLOCK_DEVICE, SCRATCH_BLOCK_DEVICE, SCRATCH_DIR, STAGED_FILE_MODE,
        SYSTEM_CA_BUNDLE_GUEST_PATH, WorkspaceMountPlan, plan_rootfs_overlay, plan_workspace_mount,
    };
    use crate::error::SupervisorError;
    use crate::harvest::{HarvestReport, harvest_run_root};

    const STAGE_BACKING_DIR: &str = "/mnt/scratch/run_stage";
    const RUN_BACKING_DIR: &str = "/mnt/scratch/run_root";
    /// Owner-only mode while a staged file is still streaming in and unverified.
    const STAGE_PENDING_MODE: u32 = 0o600;
    /// Mode of a writable staged file: agent read/write, agent group read.
    const WRITABLE_STAGED_MODE: u32 = 0o640;
    const DEVICE_WAIT_ATTEMPTS: usize = 100;
    const DEVICE_WAIT_DELAY: Duration = Duration::from_millis(5);

    struct LinuxManagedChild {
        child: Child,
        pgid: libc::pid_t,
    }

    impl ManagedChild for LinuxManagedChild {
        fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>> {
            self.child
                .stdout
                .take()
                .map(|s| Box::new(s) as Box<dyn Read + Send>)
        }

        fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>> {
            self.child
                .stderr
                .take()
                .map(|s| Box::new(s) as Box<dyn Read + Send>)
        }

        fn try_wait(&mut self) -> Result<Option<ChildExit>, SupervisorError> {
            match self.child.try_wait()? {
                Some(status) => Ok(Some(ChildExit {
                    exit_code: status.code(),
                    signal: status.signal(),
                })),
                None => Ok(None),
            }
        }

        fn signal_group_term(&mut self) -> Result<(), SupervisorError> {
            kill_pgid(self.pgid, libc::SIGTERM)
        }

        fn signal_group_kill(&mut self) -> Result<(), SupervisorError> {
            kill_pgid(self.pgid, libc::SIGKILL)
        }

        fn reap_process_group(&mut self) -> Result<(), SupervisorError> {
            // Ensure every remaining member of the CLI session/process group is terminated
            // and reaped before PID 1 touches `/run/output.json` or `/run/artifacts/*`.
            let _ = kill_pgid(self.pgid, libc::SIGKILL);
            let _ = self.child.wait();

            if std::process::id() == 1 {
                // A CLI descendant that called `setsid` left the process group above but is
                // still alive; as PID 1 every other process in the guest belongs to the run.
                kill_all_and_reap()
            } else {
                reap_exited_children();
                Ok(())
            }
        }
    }

    /// SIGKILLs every process except PID 1 and blocks until all of them are reaped.
    fn kill_all_and_reap() -> Result<(), SupervisorError> {
        // SAFETY: `kill(-1, SIGKILL)` takes no pointers; from PID 1 it signals every process
        // except the caller, which is the intent.
        let rc = unsafe { libc::kill(-1, libc::SIGKILL) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ESRCH) {
                return Err(SupervisorError::from(err));
            }
        }
        let mut status: libc::c_int = 0;
        loop {
            // SAFETY: `status` is a valid, writable `c_int` for the duration of the call.
            let pid = unsafe { libc::waitpid(-1, &raw mut status, 0) };
            if pid > 0 {
                continue;
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => {}
                Some(libc::ECHILD) => return Ok(()),
                _ => return Err(SupervisorError::from(err)),
            }
        }
    }

    /// Reaps children that have already exited without waiting for the rest.
    fn reap_exited_children() {
        let mut status: libc::c_int = 0;
        loop {
            // SAFETY: `status` is a valid, writable `c_int` for the duration of the call.
            let pid = unsafe { libc::waitpid(-1, &raw mut status, libc::WNOHANG) };
            if pid <= 0 {
                break;
            }
        }
    }

    fn kill_pgid(pgid: libc::pid_t, sig: libc::c_int) -> Result<(), SupervisorError> {
        if pgid <= 1 {
            return Ok(());
        }
        // SAFETY: Sending a signal to a dedicated child process group (`-pgid`).
        let rc = unsafe { libc::kill(-pgid, sig) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ESRCH) {
                return Err(SupervisorError::from(err));
            }
        }
        Ok(())
    }

    impl GuestRuntime for LinuxGuestRuntime {
        fn mount_rootfs_and_opt(&self) -> Result<RootfsContext, SupervisorError> {
            mount_essential_filesystems()?;
            bring_up_loopback()?;
            wait_for_device(ROOTFS_BLOCK_DEVICE)?;
            wait_for_device(SCRATCH_BLOCK_DEVICE)?;

            let rootfs_plan = plan_rootfs_overlay();
            fs::create_dir_all(&rootfs_plan.lowerdir)?;
            fs::create_dir_all(SCRATCH_DIR)?;
            fs::create_dir_all(&rootfs_plan.target)?;

            mount_fs(
                ROOTFS_BLOCK_DEVICE,
                LOWER_DIR,
                "ext4",
                libc::MS_RDONLY,
                None,
            )?;
            mount_fs(SCRATCH_BLOCK_DEVICE, SCRATCH_DIR, "ext4", 0, None)?;

            fs::create_dir_all(&rootfs_plan.upperdir)?;
            fs::create_dir_all(&rootfs_plan.workdir)?;

            // The agent rootfs image is untrusted input: setuid binaries and device nodes in it
            // must not grant privileges once the CLI drops to the agent uid.
            let opts = rootfs_plan.mount_options();
            mount_fs(
                "overlay",
                MERGED_DIR,
                "overlay",
                libc::MS_NOSUID | libc::MS_NODEV,
                Some(&opts),
            )?;

            for (source, rel_target, fstype) in [
                ("proc", "proc", "proc"),
                ("sysfs", "sys", "sysfs"),
                ("devtmpfs", "dev", "devtmpfs"),
                ("tmpfs", "tmp", "tmpfs"),
            ] {
                let target = format!("{MERGED_DIR}/{rel_target}");
                fs::create_dir_all(&target)?;
                if let Err(err) = mount_fs(source, &target, fstype, 0, None)
                    && err.raw_os_error() != Some(libc::EBUSY)
                {
                    return Err(SupervisorError::from(err));
                }
            }
            fs::set_permissions(
                format!("{MERGED_DIR}/tmp"),
                fs::Permissions::from_mode(0o1777),
            )?;

            // Scratch-backed `/run` so large staged inputs and harvested artifacts never consume RAM tmpfs.
            fs::create_dir_all(RUN_BACKING_DIR)?;
            fs::create_dir_all(STAGE_BACKING_DIR)?;
            let merged_run = format!("{MERGED_DIR}/run");
            fs::create_dir_all(&merged_run)?;
            mount_fs(RUN_BACKING_DIR, &merged_run, "", libc::MS_BIND, None)?;

            // Bind-mount `/opt/micro-agents/bin` (containing static musl `ma-consult`) RO `0555`.
            if Path::new(OPT_BIN_SRC).exists() {
                let opt_dst = format!("{MERGED_DIR}{OPT_BIN_GUEST_PATH}");
                fs::create_dir_all(&opt_dst)?;
                let _ = fs::set_permissions(OPT_BIN_SRC, fs::Permissions::from_mode(OPT_BIN_MODE));
                mount_fs(OPT_BIN_SRC, &opt_dst, "", libc::MS_BIND, None)?;
                mount_fs(
                    "",
                    &opt_dst,
                    "",
                    libc::MS_BIND
                        | libc::MS_REMOUNT
                        | libc::MS_RDONLY
                        | libc::MS_NOSUID
                        | libc::MS_NODEV,
                    None,
                )?;
            }

            let oci_env = read_optional_oci_env(&format!("{MERGED_DIR}/etc/micro-agents/oci.env"));
            Ok(RootfsContext { oci_env })
        }

        fn prepare_workspace(&self, mode: WorkspaceMode) -> Result<(), SupervisorError> {
            match plan_workspace_mount(mode) {
                WorkspaceMountPlan::None => Ok(()),
                WorkspaceMountPlan::DirectReadOnly { device, target } => {
                    wait_for_device(&device)?;
                    fs::create_dir_all(&target)?;
                    mount_fs(
                        &device,
                        &target,
                        "ext4",
                        libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
                        None,
                    )?;
                    Ok(())
                }
                WorkspaceMountPlan::OverlayReadWrite { device, overlay } => {
                    wait_for_device(&device)?;
                    fs::create_dir_all(&overlay.lowerdir)?;
                    fs::create_dir_all(&overlay.upperdir)?;
                    fs::create_dir_all(&overlay.workdir)?;
                    fs::create_dir_all(&overlay.target)?;
                    mount_fs(&device, &overlay.lowerdir, "ext4", libc::MS_RDONLY, None)?;
                    let opts = overlay.mount_options();
                    mount_fs("overlay", &overlay.target, "overlay", 0, Some(&opts))?;
                    Ok(())
                }
            }
        }

        fn install_proxy_ca(&self, ca_pem: &[u8]) -> Result<String, SupervisorError> {
            let merged_ca_path = format!("{MERGED_DIR}{PROXY_CA_GUEST_PATH}");
            if let Some(parent) = Path::new(&merged_ca_path).parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&merged_ca_path, ca_pem)?;
            fs::set_permissions(&merged_ca_path, fs::Permissions::from_mode(PROXY_CA_MODE))?;
            chown_path(Path::new(&merged_ca_path), 0, 0)?;

            // Append ephemeral CA PEM to system trust store inside ephemeral overlayfs.
            let sys_bundle = format!("{MERGED_DIR}{SYSTEM_CA_BUNDLE_GUEST_PATH}");
            if let Some(parent) = Path::new(&sys_bundle).parent() {
                fs::create_dir_all(parent)?;
            }
            let mut bundle_file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&sys_bundle)?;
            bundle_file.write_all(b"\n")?;
            bundle_file.write_all(ca_pem)?;
            bundle_file.write_all(b"\n")?;
            bundle_file.flush()?;
            fs::set_permissions(&sys_bundle, fs::Permissions::from_mode(PROXY_CA_MODE))?;

            Ok(PROXY_CA_GUEST_PATH.to_owned())
        }

        fn create_staged_file(
            &self,
            rel_path: &str,
        ) -> Result<Box<dyn Write + Send>, SupervisorError> {
            validate_relative_wire_path(rel_path)?;
            let backing_path = Path::new(STAGE_BACKING_DIR).join(rel_path);
            if let Some(parent) = backing_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(STAGE_PENDING_MODE)
                .open(&backing_path)?;
            Ok(Box::new(file))
        }

        #[expect(
            clippy::similar_names,
            reason = "trait signature pairs POSIX agent_uid and agent_gid"
        )]
        fn commit_staged_file(
            &self,
            rel_path: &str,
            read_only: bool,
            agent_uid: u32,
            agent_gid: u32,
        ) -> Result<(), SupervisorError> {
            validate_relative_wire_path(rel_path)?;
            let backing_path = Path::new(STAGE_BACKING_DIR).join(rel_path);

            if read_only {
                let target_path = Path::new(MERGED_DIR).join("run").join(rel_path);
                if let Some(parent) = target_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                if !target_path.exists() {
                    fs::write(&target_path, [])?;
                }
                chown_path(&backing_path, 0, agent_gid)?;
                fs::set_permissions(&backing_path, fs::Permissions::from_mode(STAGED_FILE_MODE))?;
                let src_str = backing_path.to_string_lossy();
                let dst_str = target_path.to_string_lossy();
                mount_fs(&src_str, &dst_str, "", libc::MS_BIND, None)?;
                mount_fs(
                    "",
                    &dst_str,
                    "",
                    libc::MS_BIND
                        | libc::MS_REMOUNT
                        | libc::MS_RDONLY
                        | libc::MS_NOSUID
                        | libc::MS_NODEV
                        | libc::MS_NOEXEC,
                    None,
                )?;
            } else {
                // Rename within the scratch filesystem: `MERGED_DIR/run` is a bind mount of
                // `RUN_BACKING_DIR`, and `rename(2)` across mount points fails with `EXDEV`.
                let run_path = Path::new(RUN_BACKING_DIR).join(rel_path);
                if let Some(parent) = run_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::rename(&backing_path, &run_path)?;
                chown_path(&run_path, agent_uid, agent_gid)?;
                fs::set_permissions(&run_path, fs::Permissions::from_mode(WRITABLE_STAGED_MODE))?;
            }

            Ok(())
        }

        #[expect(
            clippy::similar_names,
            reason = "trait signature pairs POSIX agent_uid and agent_gid"
        )]
        fn prepare_writable_run_dirs(
            &self,
            agent_uid: u32,
            agent_gid: u32,
        ) -> Result<(), SupervisorError> {
            let merged_run = Path::new(MERGED_DIR).join("run");
            let artifacts = merged_run.join("artifacts");
            let consultations = merged_run.join("consultations");

            fs::create_dir_all(&merged_run)?;
            fs::create_dir_all(&artifacts)?;
            fs::create_dir_all(&consultations)?;

            // Lock `/run/inputs` and `/run/runtime` directories read-only if staged files created them.
            for ro_dir in ["inputs", "runtime"] {
                let dir_path = merged_run.join(ro_dir);
                if dir_path.is_dir() {
                    chown_path(&dir_path, 0, agent_gid)?;
                    fs::set_permissions(&dir_path, fs::Permissions::from_mode(0o550))?;
                    let s = dir_path.to_string_lossy();
                    mount_fs(&s, &s, "", libc::MS_BIND, None)?;
                    mount_fs(
                        "",
                        &s,
                        "",
                        libc::MS_BIND
                            | libc::MS_REMOUNT
                            | libc::MS_RDONLY
                            | libc::MS_NOSUID
                            | libc::MS_NODEV
                            | libc::MS_NOEXEC,
                        None,
                    )?;
                }
            }

            chown_path(&merged_run, agent_uid, agent_gid)?;
            fs::set_permissions(&merged_run, fs::Permissions::from_mode(0o755))?;
            chown_path(&artifacts, agent_uid, agent_gid)?;
            fs::set_permissions(&artifacts, fs::Permissions::from_mode(0o755))?;
            chown_path(&consultations, agent_uid, agent_gid)?;
            fs::set_permissions(&consultations, fs::Permissions::from_mode(0o755))?;
            Ok(())
        }

        fn spawn_cli(&self, req: ExecRequest) -> Result<Box<dyn ManagedChild>, SupervisorError> {
            let merged_c = CString::new(MERGED_DIR).map_err(|err| {
                SupervisorError::exec_failed(format!("invalid MERGED_DIR: {err}"))
            })?;
            let workdir = if req.workdir.is_empty() {
                "/".to_owned()
            } else {
                req.workdir
            };
            let workdir_c = CString::new(workdir).map_err(|err| {
                SupervisorError::exec_failed(format!("workdir contains NUL: {err}"))
            })?;
            let root_c = CString::new("/").expect("static '/' contains no NUL");

            let mut cmd = Command::new(&req.command);
            cmd.args(&req.args)
                .env_clear()
                .envs(req.env)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            let uid = req.agent_uid;
            let gid = req.agent_gid;

            // SAFETY: Only async-signal-safe syscalls (`setsid`, `chroot`, `chdir`, `setgroups`,
            // `setgid`, `setuid`, `prctl`) execute in `pre_exec` using pre-allocated `CString`
            // buffers.
            unsafe {
                cmd.pre_exec(move || {
                    if libc::setsid() < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::chroot(merged_c.as_ptr()) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::chdir(workdir_c.as_ptr()) != 0 && libc::chdir(root_c.as_ptr()) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::setgroups(0, std::ptr::null()) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::setgid(gid) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::setuid(uid) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    // Forbid regaining privileges through setuid/setgid or file capabilities.
                    let no_new_privs: libc::c_ulong = 1;
                    let unused: libc::c_ulong = 0;
                    if libc::prctl(
                        libc::PR_SET_NO_NEW_PRIVS,
                        no_new_privs,
                        unused,
                        unused,
                        unused,
                    ) != 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                })
            };

            let child = cmd.spawn().map_err(|err| {
                SupervisorError::exec_failed(format!("failed spawning '{}': {err}", req.command))
            })?;
            let pgid = libc::pid_t::try_from(child.id()).map_err(|err| {
                SupervisorError::exec_failed(format!("child PID out of pid_t range: {err}"))
            })?;

            Ok(Box::new(LinuxManagedChild { child, pgid }))
        }

        fn harvest_run(
            &self,
            include_output: bool,
            deadline: Duration,
            writer: &mut dyn Write,
        ) -> Result<HarvestReport, SupervisorError> {
            let mut adapter = WriterRef(writer);
            harvest_run_root(
                Path::new(&format!("{MERGED_DIR}/run")),
                include_output,
                deadline,
                &mut adapter,
            )
        }

        fn uptime_ms(&self) -> u64 {
            if let Ok(text) = fs::read_to_string("/proc/uptime")
                && let Some(first) = text.split_whitespace().next()
                && let Ok(secs) = first.parse::<f64>()
                && secs.is_finite()
                && secs >= 0.0
            {
                #[expect(
                    clippy::cast_possible_truncation,
                    clippy::cast_sign_loss,
                    reason = "non-negative finite uptime seconds converted to milliseconds"
                )]
                return (secs * 1000.0) as u64;
            }
            u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX)
        }

        fn shutdown_vm(&self) -> Result<(), SupervisorError> {
            // SAFETY: `sync` has no preconditions.
            unsafe { libc::sync() };
            for target in [
                format!("{MERGED_DIR}/workspace"),
                format!("{MERGED_DIR}/run"),
                format!("{MERGED_DIR}/tmp"),
                format!("{MERGED_DIR}/dev"),
                format!("{MERGED_DIR}/sys"),
                format!("{MERGED_DIR}/proc"),
                MERGED_DIR.to_owned(),
                SCRATCH_DIR.to_owned(),
                LOWER_DIR.to_owned(),
            ] {
                if let Ok(c_target) = CString::new(target) {
                    // SAFETY: `c_target` is a valid NUL-terminated path string.
                    unsafe { libc::umount2(c_target.as_ptr(), libc::MNT_DETACH) };
                }
            }
            // SAFETY: `sync` has no preconditions.
            unsafe { libc::sync() };
            // SAFETY: `reboot` takes no pointers. `LINUX_REBOOT_CMD_RESTART` from PID 1 triggers
            // Firecracker's clean i8042 reset controller so the VMM exits with `exit_code = 0`;
            // on success the call does not return.
            let rc = unsafe { libc::reboot(libc::LINUX_REBOOT_CMD_RESTART) };
            if rc != 0 {
                return Err(SupervisorError::from(io::Error::last_os_error()));
            }
            Ok(())
        }
    }

    struct WriterRef<'a>(&'a mut dyn Write);

    impl Write for WriterRef<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }

    fn mount_essential_filesystems() -> Result<(), SupervisorError> {
        for (source, target, fstype) in [
            ("proc", "/proc", "proc"),
            ("sysfs", "/sys", "sysfs"),
            ("devtmpfs", "/dev", "devtmpfs"),
            ("tmpfs", "/run", "tmpfs"),
            ("tmpfs", "/tmp", "tmpfs"),
        ] {
            fs::create_dir_all(target)?;
            if let Err(err) = mount_fs(source, target, fstype, 0, None)
                && err.raw_os_error() != Some(libc::EBUSY)
            {
                return Err(SupervisorError::from(err));
            }
        }
        Ok(())
    }

    struct OwnedFd(libc::c_int);

    impl Drop for OwnedFd {
        fn drop(&mut self) {
            // SAFETY: `OwnedFd` exclusively owns this open file descriptor.
            unsafe { libc::close(self.0) };
        }
    }

    #[cfg(target_env = "musl")]
    const fn ioctl_request(req: libc::c_ulong) -> libc::Ioctl {
        req as libc::Ioctl
    }

    #[cfg(not(target_env = "musl"))]
    const fn ioctl_request(req: libc::c_ulong) -> libc::Ioctl {
        req
    }

    fn bring_up_loopback() -> Result<(), SupervisorError> {
        let name_bytes = encode_iface_name(LOOPBACK_IFACE)?;
        // SAFETY: Creating a standard AF_INET datagram socket with SOCK_CLOEXEC.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(SupervisorError::from(io::Error::last_os_error()));
        }
        let sock = OwnedFd(fd);

        // SAFETY: `libc::ifreq` is a C POD struct where all-zero bytes are a valid initial value.
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        debug_assert_eq!(name_bytes.len(), std::mem::size_of_val(&ifr.ifr_name));
        let dst = ifr.ifr_name.as_mut_ptr().cast::<u8>();
        // SAFETY: `name_bytes` and `ifr.ifr_name` are both 16-byte non-overlapping buffers.
        unsafe { std::ptr::copy_nonoverlapping(name_bytes.as_ptr(), dst, name_bytes.len()) };

        // SAFETY: `sock.0` is an open AF_INET socket and `&raw mut ifr` points to an initialized `ifreq`.
        if unsafe { libc::ioctl(sock.0, ioctl_request(libc::SIOCGIFFLAGS), &raw mut ifr) } != 0 {
            return Err(SupervisorError::from(io::Error::last_os_error()));
        }
        // SAFETY: `SIOCGIFFLAGS` populated the `ifru_flags` union field.
        let current_flags = unsafe { ifr.ifr_ifru.ifru_flags };
        ifr.ifr_ifru.ifru_flags = enable_loopback_flags(current_flags);

        // SAFETY: `sock.0` is an open AF_INET socket and `&raw mut ifr` carries valid `ifru_flags`.
        if unsafe { libc::ioctl(sock.0, ioctl_request(libc::SIOCSIFFLAGS), &raw mut ifr) } != 0 {
            return Err(SupervisorError::from(io::Error::last_os_error()));
        }
        Ok(())
    }

    fn wait_for_device(device_path: &str) -> Result<(), SupervisorError> {
        for attempt in 0..DEVICE_WAIT_ATTEMPTS {
            if Path::new(device_path).exists() {
                return Ok(());
            }
            if attempt + 1 == DEVICE_WAIT_ATTEMPTS {
                return Err(SupervisorError::from(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("expected block device '{device_path}' not found"),
                )));
            }
            thread::sleep(DEVICE_WAIT_DELAY);
        }
        Ok(())
    }

    fn mount_fs(
        source: &str,
        target: &str,
        fstype: &str,
        flags: libc::c_ulong,
        data: Option<&str>,
    ) -> io::Result<()> {
        let c_source = CString::new(source).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("source contains NUL: {err}"),
            )
        })?;
        let c_target = CString::new(target).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("target contains NUL: {err}"),
            )
        })?;
        let c_fstype = if fstype.is_empty() {
            None
        } else {
            Some(CString::new(fstype).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("fstype contains NUL: {err}"),
                )
            })?)
        };
        let c_data = match data {
            Some(d) => Some(CString::new(d).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("data contains NUL: {err}"),
                )
            })?),
            None => None,
        };

        let fstype_ptr = c_fstype.as_ref().map_or(std::ptr::null(), |s| s.as_ptr());
        let data_ptr = c_data
            .as_ref()
            .map_or(std::ptr::null(), |s| s.as_ptr().cast::<libc::c_void>());

        // SAFETY: All non-null pointers reference live NUL-terminated `CString` instances.
        let rc = unsafe {
            libc::mount(
                c_source.as_ptr(),
                c_target.as_ptr(),
                fstype_ptr,
                flags,
                data_ptr,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn chown_path(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
        let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("path contains NUL: {err}"),
            )
        })?;
        // SAFETY: `c_path` is a valid NUL-terminated path string.
        if unsafe { libc::chown(c_path.as_ptr(), uid, gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn read_optional_oci_env(path: &str) -> Vec<(String, String)> {
        let Ok(content) = fs::read_to_string(path) else {
            return Vec::new();
        };
        content
            .lines()
            .filter_map(|line| {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    return None;
                }
                let (k, v) = trimmed.split_once('=')?;
                Some((k.to_owned(), v.to_owned()))
            })
            .collect()
    }
}
