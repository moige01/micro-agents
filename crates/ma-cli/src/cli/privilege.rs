//! Early synchronous `fork()` of the privileged **Jail Broker** and immediate Runtime
//! privilege drop before Tokio, SQLite, network listeners, or external parsers start.

use std::ffi::OsString;
use std::fmt::{self, Debug, Formatter};
#[cfg(target_os = "linux")]
use std::sync::Arc;

use clap::Parser;
use ma_core::config::RuntimeConfig;
#[cfg(target_os = "linux")]
use ma_core::config::validate_jailer_daemon_uid;
#[cfg(target_os = "linux")]
use ma_vmm::firecracker::broker::{
    BrokerConfig, JailBroker, JailBrokerServer, SocketJailBrokerClient, create_unix_socketpair,
    run_broker_loop,
};

use crate::cli::context::CliError;
use crate::cli::daemon::BackendKind;
use crate::cli::{Cli, Command, load_cli_runtime_config};

/// Opaque handle carrying the optional early-forked [`JailBroker`] client into `daemon::execute`.
#[derive(Clone, Default)]
pub struct BrokerSession {
    #[cfg(target_os = "linux")]
    broker: Option<Arc<dyn JailBroker>>,
}

impl Debug for BrokerSession {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        #[cfg(target_os = "linux")]
        let active = self.broker.is_some();
        #[cfg(not(target_os = "linux"))]
        let active = false;
        f.debug_struct("BrokerSession")
            .field("has_broker", &active)
            .finish()
    }
}

impl BrokerSession {
    /// Returns a cloned Linux [`JailBroker`] handle if one was started at process startup.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn jail_broker(&self) -> Option<Arc<dyn JailBroker>> {
        self.broker.as_ref().map(Arc::clone)
    }
}

/// Startup privilege decision for `micro-agents daemon` under the `firecracker` backend.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonPrivilegePlan {
    /// `direct` mode running unprivileged: no broker needed.
    DirectUnprivileged,
    /// `direct` mode started as `root`: fail closed.
    RejectRootDirect,
    /// `jailer` mode started unprivileged without a broker: fail closed.
    RejectUnprivilegedJailer,
    /// `jailer` mode started as `root`: fork the Jail Broker and drop Runtime privileges.
    ForkJailBrokerAndDrop,
}

/// Pure decision function mapping `(backend, isolation_mode, is_root)` to the startup action.
#[cfg(any(target_os = "linux", test))]
#[must_use]
pub fn decide_daemon_privilege_plan(
    backend: BackendKind,
    isolation_mode: &str,
    is_root: bool,
) -> DaemonPrivilegePlan {
    if backend != BackendKind::Firecracker {
        return DaemonPrivilegePlan::DirectUnprivileged;
    }
    if isolation_mode.eq_ignore_ascii_case("jailer") {
        if is_root {
            DaemonPrivilegePlan::ForkJailBrokerAndDrop
        } else {
            DaemonPrivilegePlan::RejectUnprivilegedJailer
        }
    } else if is_root {
        DaemonPrivilegePlan::RejectRootDirect
    } else {
        DaemonPrivilegePlan::DirectUnprivileged
    }
}

/// Parses Linux `/proc/self/status` capability hex bitmasks and returns `true` only when all four
/// capability sets (`CapInh`, `CapPrm`, `CapEff`, `CapAmb`) are present and zero.
#[cfg(any(target_os = "linux", test))]
#[must_use]
pub fn proc_status_capabilities_are_zero(status_text: &str) -> bool {
    let mut seen = [false; 4];
    for line in status_text.lines() {
        let Some((key, raw_val)) = line.split_once(':') else {
            continue;
        };
        let slot = match key.trim() {
            "CapInh" => 0,
            "CapPrm" => 1,
            "CapEff" => 2,
            "CapAmb" => 3,
            _ => continue,
        };
        let hex = raw_val.trim();
        if hex.is_empty() || !hex.bytes().all(|b| b == b'0') {
            return false;
        }
        seen[slot] = true;
    }
    seen.into_iter().all(std::convert::identity)
}

/// Prepares daemon privilege separation synchronously before Tokio or tracing starts.
///
/// Enforces fail-closed `root` checks and, for `daemon` with `vmm.isolation_mode = "jailer"`,
/// forks the Jail Broker and drops the Runtime process to `daemon_user:daemon_group`.
///
/// # Errors
///
/// Returns [`CliError`] if config loading fails, `direct` mode is launched as `root`, `jailer`
/// mode is launched unprivileged, `daemon_user` is missing/collides, or privilege drop fails.
pub fn prepare_daemon_privileges_before_tokio(
    args: &[OsString],
) -> Result<BrokerSession, CliError> {
    let Ok(cli) = Cli::try_parse_from(args) else {
        return Ok(BrokerSession::default());
    };
    let Command::Daemon(ref daemon_args) = cli.command else {
        return Ok(BrokerSession::default());
    };

    let config = load_cli_runtime_config(&cli)?;
    let backend = match daemon_args.backend {
        Some(kind) => kind,
        None => BackendKind::from_config_name(&config.vmm.backend)
            .map_err(|err| CliError::validation(err.to_string()))?,
    };

    prepare_for_daemon(&config, backend)
}

#[cfg(target_os = "linux")]
fn prepare_for_daemon(
    config: &RuntimeConfig,
    backend: BackendKind,
) -> Result<BrokerSession, CliError> {
    // SAFETY: `geteuid` has no preconditions.
    let is_root = unsafe { libc::geteuid() } == 0;
    match decide_daemon_privilege_plan(backend, &config.vmm.isolation_mode, is_root) {
        DaemonPrivilegePlan::DirectUnprivileged => Ok(BrokerSession::default()),
        DaemonPrivilegePlan::RejectRootDirect => Err(CliError::operational(
            "refusing to run `micro-agents daemon` as root with `vmm.isolation_mode = \"direct\"`; \
             run as an unprivileged user (for example `micro-agents`) or configure `vmm.isolation_mode = \"jailer\"`",
        )),
        DaemonPrivilegePlan::RejectUnprivilegedJailer => Err(CliError::operational(
            "`vmm.isolation_mode = \"jailer\"` requires starting `micro-agents daemon` as root \
             (for example via the systemd unit from `micro-agents init --service`) so it can fork \
             the Jail Broker and drop to `vmm.jailer.daemon_user`, or switch to `vmm.isolation_mode = \"direct\"`",
        )),
        DaemonPrivilegePlan::ForkJailBrokerAndDrop => {
            let broker = fork_jail_broker_and_drop_privileges(config)?;
            Ok(BrokerSession {
                broker: Some(broker),
            })
        }
    }
}

#[cfg(not(target_os = "linux"))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the Linux signature where fork and privilege drop return Result"
)]
fn prepare_for_daemon(
    _config: &RuntimeConfig,
    _backend: BackendKind,
) -> Result<BrokerSession, CliError> {
    Ok(BrokerSession::default())
}

/// Initial scratch buffer size for reentrant glibc NSS queries (`sysconf(_SC_GETPW_R_SIZE_MAX)` is typically 1024).
#[cfg(target_os = "linux")]
const NSS_INITIAL_BUF_BYTES: usize = 4096;
/// Upper bound on NSS scratch buffer growth for large group member lists before failing lookup.
#[cfg(target_os = "linux")]
const NSS_MAX_BUF_BYTES: usize = 64 * 1024;

#[cfg(target_os = "linux")]
fn lookup_nss_record<Rec, F>(name: &str, mut query: F) -> Option<Rec>
where
    F: FnMut(
        *const libc::c_char,
        &mut std::mem::MaybeUninit<Rec>,
        &mut [u8],
    ) -> (libc::c_int, bool),
{
    let c_name = std::ffi::CString::new(name).ok()?;
    let mut rec = std::mem::MaybeUninit::<Rec>::uninit();
    let mut buf = vec![0_u8; NSS_INITIAL_BUF_BYTES];

    loop {
        let (rc, found) = query(c_name.as_ptr(), &mut rec, &mut buf);
        if rc == libc::ERANGE && buf.len() < NSS_MAX_BUF_BYTES {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 || !found {
            return None;
        }
        // SAFETY: `query` reported `rc == 0` and non-null `result` initializing `rec`.
        return Some(unsafe { rec.assume_init() });
    }
}

/// Resolves an OS user name to its numeric UID via `getpwnam_r`.
#[cfg(target_os = "linux")]
#[must_use]
pub fn lookup_user_uid(username: &str) -> Option<u32> {
    let pwd = lookup_nss_record::<libc::passwd, _>(username, |c_name, pwd, buf| {
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: `c_name` is NUL-terminated, `pwd` and `buf` are valid writable buffers.
        let rc = unsafe {
            libc::getpwnam_r(
                c_name,
                pwd.as_mut_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                &raw mut result,
            )
        };
        (rc, !result.is_null())
    })?;
    Some(pwd.pw_uid)
}

/// Resolves an OS group name to its numeric GID via `getgrnam_r`.
#[cfg(target_os = "linux")]
#[must_use]
pub fn lookup_group_gid(groupname: &str) -> Option<u32> {
    let grp = lookup_nss_record::<libc::group, _>(groupname, |c_name, grp, buf| {
        let mut result: *mut libc::group = std::ptr::null_mut();
        // SAFETY: `c_name` is NUL-terminated, `grp` and `buf` are valid writable buffers.
        let rc = unsafe {
            libc::getgrnam_r(
                c_name,
                grp.as_mut_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                &raw mut result,
            )
        };
        (rc, !result.is_null())
    })?;
    Some(grp.gr_gid)
}

#[cfg(target_os = "linux")]
fn fork_jail_broker_and_drop_privileges(
    config: &RuntimeConfig,
) -> Result<Arc<dyn JailBroker>, CliError> {
    let jailer_cfg = &config.vmm.jailer;
    let user_id = lookup_user_uid(&jailer_cfg.daemon_user).ok_or_else(|| {
        CliError::operational(format!(
            "configured `vmm.jailer.daemon_user` '{}' does not exist on this host; \
             create it with `sudo useradd --system --no-create-home --shell /usr/sbin/nologin -G kvm {}`",
            jailer_cfg.daemon_user, jailer_cfg.daemon_user
        ))
    })?;
    let group_id = lookup_group_gid(&jailer_cfg.daemon_group).ok_or_else(|| {
        CliError::operational(format!(
            "configured `vmm.jailer.daemon_group` '{}' does not exist on this host",
            jailer_cfg.daemon_group
        ))
    })?;

    validate_jailer_daemon_uid(jailer_cfg, user_id)
        .map_err(|err| CliError::validation(err.to_string()))?;

    if !jailer_cfg.chroot_base_dir.is_absolute() {
        return Err(CliError::validation(format!(
            "`vmm.jailer.chroot_base_dir` '{}' must be an absolute path",
            jailer_cfg.chroot_base_dir.display()
        )));
    }

    let preserve_kvm_gid = lookup_group_gid("kvm").filter(|&gid| process_has_group(gid));
    let broker_config = BrokerConfig::from_runtime_config(config, user_id);

    let (runtime_fd, broker_fd) = create_unix_socketpair().map_err(|err| {
        CliError::operational(format!("failed creating Jail Broker socketpair: {err}"))
    })?;

    // SAFETY: called synchronously in `main()` before Tokio threads or async loggers start.
    let pid = unsafe { libc::fork() };
    match pid {
        -1 => Err(CliError::operational(format!(
            "failed forking Jail Broker process: {}",
            std::io::Error::last_os_error()
        ))),
        0 => {
            drop(runtime_fd);
            run_broker_child(broker_fd, broker_config);
        }
        _ => {
            drop(broker_fd);
            drop_runtime_privileges(&jailer_cfg.daemon_user, user_id, group_id, preserve_kvm_gid)?;
            Ok(Arc::new(SocketJailBrokerClient::from_fd(runtime_fd)))
        }
    }
}

#[cfg(target_os = "linux")]
fn run_broker_child(broker_fd: std::os::fd::OwnedFd, broker_config: BrokerConfig) -> ! {
    // Detach from the terminal session and ignore SIGINT/SIGTERM so daemon drain completes via
    // socketpair before the broker tears down stragglers and exits on socketpair EOF.
    // SAFETY: `setsid` and `signal` with `SIG_IGN` are async-signal-safe and take plain values.
    let _ = unsafe {
        libc::setsid();
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        libc::signal(libc::SIGTERM, libc::SIG_IGN)
    };

    let mut server = match JailBrokerServer::new(broker_config) {
        Ok(srv) => srv,
        Err(err) => {
            let _ = std::io::Write::write_all(
                &mut std::io::stderr(),
                format!("fatal: Jail Broker failed initialization: {err}\n").as_bytes(),
            );
            std::process::exit(1);
        }
    };
    run_broker_loop(&mut server, broker_fd);
    std::process::exit(0);
}

#[cfg(target_os = "linux")]
fn drop_runtime_privileges(
    username: &str,
    uid: u32,
    gid: u32,
    preserve_kvm_gid: Option<u32>,
) -> Result<(), CliError> {
    let c_user = std::ffi::CString::new(username).map_err(|_nul| {
        CliError::validation("daemon_user contains interior NUL byte".to_owned())
    })?;

    // SAFETY: `c_user` is valid NUL-terminated string; `gid` is resolved OS group ID.
    if unsafe { libc::initgroups(c_user.as_ptr(), gid) } != 0 {
        return Err(CliError::operational(format!(
            "failed resetting supplementary groups for '{username}': {}",
            std::io::Error::last_os_error()
        )));
    }

    if let Some(kvm_gid) = preserve_kvm_gid {
        let mut groups = current_groups()?;
        if !groups.contains(&kvm_gid) {
            groups.push(kvm_gid);
            // SAFETY: `groups` is a valid slice of `gid_t`.
            if unsafe { libc::setgroups(groups.len(), groups.as_ptr()) } != 0 {
                return Err(CliError::operational(format!(
                    "failed preserving `kvm` supplementary group {kvm_gid}: {}",
                    std::io::Error::last_os_error()
                )));
            }
        }
    }

    // Clear ambient capabilities before dropping UID/GID (best effort on kernels supporting it).
    // SAFETY: `PR_CAP_AMBIENT` / `PR_CAP_AMBIENT_CLEAR_ALL` takes plain integer arguments.
    let _ = unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        )
    };

    // Drop GID first, then UID (dropping UID first revokes CAP_SETGID).
    // SAFETY: setting real/effective/saved GID while still privileged.
    if unsafe { libc::setgid(gid) } != 0 {
        return Err(CliError::operational(format!(
            "failed dropping GID to {gid}: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: setting real/effective/saved UID clears permitted/effective/inheritable caps.
    if unsafe { libc::setuid(uid) } != 0 {
        return Err(CliError::operational(format!(
            "failed dropping UID to {uid}: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: `PR_SET_NO_NEW_PRIVS` takes plain integers and prevents future privilege escalation.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(CliError::operational(format!(
            "failed setting PR_SET_NO_NEW_PRIVS after privilege drop: {}",
            std::io::Error::last_os_error()
        )));
    }

    // Fail closed if any privilege or capability remained active.
    // SAFETY: `getuid`/`geteuid`/`getgid`/`getegid` have no preconditions.
    let (real_user, effective_user, real_group, effective_group) = unsafe {
        (
            libc::getuid(),
            libc::geteuid(),
            libc::getgid(),
            libc::getegid(),
        )
    };
    if real_user != uid || effective_user != uid || real_group != gid || effective_group != gid {
        return Err(CliError::operational(format!(
            "privilege drop verification failed: expected uid={uid} gid={gid}, \
             got ruid={real_user} euid={effective_user} rgid={real_group} egid={effective_group}"
        )));
    }

    let status = std::fs::read_to_string("/proc/self/status").map_err(|err| {
        CliError::operational(format!(
            "failed reading /proc/self/status to verify cleared capabilities: {err}"
        ))
    })?;
    if !proc_status_capabilities_are_zero(&status) {
        return Err(CliError::operational(
            "privilege drop verification failed: Linux capabilities remained non-zero".to_owned(),
        ));
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn process_has_group(target_gid: u32) -> bool {
    current_groups().is_ok_and(|groups| groups.contains(&target_gid))
}

#[cfg(target_os = "linux")]
fn current_groups() -> Result<Vec<libc::gid_t>, CliError> {
    // SAFETY: `getgroups(0, null)` queries the supplementary group count without writing.
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if count < 0 {
        return Err(CliError::operational(format!(
            "getgroups count failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let len = usize::try_from(count).unwrap_or(0);
    let mut groups = vec![libc::gid_t::default(); len];
    if len > 0 {
        // SAFETY: `groups` has exact length `count` for `getgroups`.
        let rc = unsafe { libc::getgroups(count, groups.as_mut_ptr()) };
        if rc < 0 {
            return Err(CliError::operational(format!(
                "getgroups failed: {}",
                std::io::Error::last_os_error()
            )));
        }
    }
    Ok(groups)
}

#[cfg(test)]
mod tests {
    use super::{
        DaemonPrivilegePlan, decide_daemon_privilege_plan, proc_status_capabilities_are_zero,
    };
    use crate::cli::daemon::BackendKind;

    #[test]
    fn privilege_plan_rejects_root_direct_and_unprivileged_jailer() {
        assert_eq!(
            decide_daemon_privilege_plan(BackendKind::Firecracker, "direct", false),
            DaemonPrivilegePlan::DirectUnprivileged
        );
        assert_eq!(
            decide_daemon_privilege_plan(BackendKind::Firecracker, "direct", true),
            DaemonPrivilegePlan::RejectRootDirect
        );
        assert_eq!(
            decide_daemon_privilege_plan(BackendKind::Firecracker, "jailer", false),
            DaemonPrivilegePlan::RejectUnprivilegedJailer
        );
        assert_eq!(
            decide_daemon_privilege_plan(BackendKind::Firecracker, "JAILER", true),
            DaemonPrivilegePlan::ForkJailBrokerAndDrop
        );
        assert_eq!(
            decide_daemon_privilege_plan(BackendKind::Fake, "direct", true),
            DaemonPrivilegePlan::DirectUnprivileged
        );
    }

    #[test]
    fn proc_status_capability_check_requires_all_zero_capability_sets() {
        let clean = "\
Name:\tmicro-agents
CapInh:\t0000000000000000
CapPrm:\t0000000000000000
CapEff:\t0000000000000000
CapBnd:\t000001ffffffffff
CapAmb:\t0000000000000000
";
        assert!(proc_status_capabilities_are_zero(clean));

        let non_zero_eff = clean.replace("CapEff:\t0000000000000000", "CapEff:\t0000000000000001");
        assert!(!proc_status_capabilities_are_zero(&non_zero_eff));

        let missing_amb = "\
CapInh:\t0000000000000000
CapPrm:\t0000000000000000
CapEff:\t0000000000000000
";
        assert!(!proc_status_capabilities_are_zero(missing_amb));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_user_and_group_lookup_resolves_root_and_rejects_missing_account() {
        use super::{lookup_group_gid, lookup_user_uid};

        assert_eq!(lookup_user_uid("root"), Some(0));
        assert_eq!(lookup_group_gid("root"), Some(0));
        assert_eq!(lookup_user_uid("definitely-no-such-ma-user-xyz"), None);
        assert_eq!(lookup_group_gid("definitely-no-such-ma-group-xyz"), None);
    }
}
