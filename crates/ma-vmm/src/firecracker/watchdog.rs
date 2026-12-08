//! Parent-death watchdog for processes that outlive `PR_SET_PDEATHSIG`.
//!
//! The kernel clears a process's parent-death signal whenever its credentials change, so a
//! Firecracker launched through `jailer` (which drops to an unprivileged uid/gid before `exec`)
//! would survive a crash of the Runtime daemon. [`ParentDeathWatchdog`] restores the guarantee
//! without relying on credentials: it forks a tiny watchdog process holding a pidfd for the
//! target and the read end of a pipe whose only write end stays in the daemon. When the daemon
//! exits for any reason, including `SIGKILL`, the kernel closes the write end, the watchdog's
//! `read` returns end-of-file, and it `SIGKILL`s the target through the pidfd, which cannot
//! name a recycled PID.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// Watchdog process that `SIGKILL`s a target once this value is dropped or its owner dies.
///
/// Dropping it closes the pipe, so a still-running target is killed, and then reaps the
/// watchdog process. Drop it only once the target is meant to be gone.
#[derive(Debug)]
pub struct ParentDeathWatchdog {
    write_end: Option<OwnedFd>,
    watchdog_pid: libc::pid_t,
}

impl ParentDeathWatchdog {
    /// Forks a watchdog that kills `target_pid` when this process dies or the value is dropped.
    ///
    /// Requires Linux 5.3 or newer (`pidfd_open`) and permission to signal `target_pid`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if `target_pid` is out of range or no longer exists, or if creating
    /// the pidfd, the pipe, or the watchdog process fails.
    pub fn spawn(target_pid: u32) -> io::Result<Self> {
        let target = libc::pid_t::try_from(target_pid).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("target PID {target_pid} is out of pid_t range: {err}"),
            )
        })?;
        let pidfd = pidfd_open(target)?;
        let (read_end, write_end) = cloexec_pipe()?;
        let fd_limit = open_fd_limit();

        // SAFETY: `fork` takes no arguments. The child branch below only calls async-signal-safe
        // syscalls on file descriptors that are already open, never allocates or takes locks,
        // and ends in `_exit`, so it is sound even though other threads exist in the parent.
        let pid = unsafe { libc::fork() };
        match pid {
            -1 => Err(io::Error::last_os_error()),
            0 => watchdog_main(read_end.as_raw_fd(), pidfd.as_raw_fd(), fd_limit),
            _ => Ok(Self {
                write_end: Some(write_end),
                watchdog_pid: pid,
            }),
        }
    }
}

impl Drop for ParentDeathWatchdog {
    fn drop(&mut self) {
        drop(self.write_end.take());
        loop {
            // SAFETY: `waitpid` on our own forked child; a null status pointer is permitted.
            let rc = unsafe { libc::waitpid(self.watchdog_pid, std::ptr::null_mut(), 0) };
            if rc != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                break;
            }
        }
    }
}

fn pidfd_open(pid: libc::pid_t) -> io::Result<OwnedFd> {
    // SAFETY: `pidfd_open(pid, 0)` takes plain integers and returns a new descriptor or -1.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::c_long::from(pid), 0_i64) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = RawFd::try_from(raw).map_err(|err| {
        io::Error::other(format!(
            "pidfd_open returned out-of-range descriptor {raw}: {err}"
        ))
    })?;
    // SAFETY: `fd` was just returned by `pidfd_open` and is owned by nothing else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn cloexec_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds: [libc::c_int; 2] = [-1, -1];
    // SAFETY: `fds` is a writable array of two `c_int`, as `pipe2` requires.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let [read_fd, write_fd] = fds;
    // SAFETY: both descriptors were just created by `pipe2` and are owned by nothing else.
    Ok(unsafe {
        (
            OwnedFd::from_raw_fd(read_fd),
            OwnedFd::from_raw_fd(write_fd),
        )
    })
}

/// Upper bound on open descriptor numbers, read before `fork` because `getrlimit` is not on the
/// async-signal-safe list.
fn open_fd_limit() -> libc::c_uint {
    /// Fallback when `RLIMIT_NOFILE` cannot be read: Linux's historical default soft limit.
    const DEFAULT_FD_LIMIT: libc::c_uint = 1024;
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid, writable `rlimit` for the duration of the call.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) } != 0 {
        return DEFAULT_FD_LIMIT;
    }
    libc::c_uint::try_from(limit.rlim_cur).unwrap_or(libc::c_uint::MAX)
}

/// Body of the forked watchdog: waits for end-of-file on `read_fd`, kills the target, exits.
fn watchdog_main(read_fd: RawFd, pidfd: RawFd, fd_limit: libc::c_uint) -> ! {
    close_all_except(read_fd, pidfd, fd_limit);
    let mut byte = 0_u8;
    loop {
        // SAFETY: `byte` is a valid one-byte buffer and `read_fd` is open.
        let n = unsafe { libc::read(read_fd, (&raw mut byte).cast(), 1) };
        if n == 0 {
            break;
        }
        // Reading `errno` into an `io::Error` neither allocates nor locks.
        if n < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break;
        }
    }
    // SAFETY: `pidfd_send_signal(pidfd, SIGKILL, NULL, 0)` takes an open pidfd and plain
    // integers; a null `siginfo` is permitted. Failure (target already gone) needs no handling.
    unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            libc::c_long::from(pidfd),
            libc::c_long::from(libc::SIGKILL),
            std::ptr::null::<libc::siginfo_t>(),
            0_i64,
        );
        libc::_exit(0)
    }
}

/// Closes every descriptor except `keep_a` and `keep_b`, so the watchdog holds no other pipe's
/// write end (which would keep a sibling watchdog from ever seeing end-of-file).
fn close_all_except(keep_a: RawFd, keep_b: RawFd, fd_limit: libc::c_uint) {
    let (Ok(a), Ok(b)) = (
        libc::c_uint::try_from(keep_a.min(keep_b)),
        libc::c_uint::try_from(keep_a.max(keep_b)),
    ) else {
        return;
    };
    let ranges = [
        (0, a.checked_sub(1)),
        (a.saturating_add(1), b.checked_sub(1)),
        (b.saturating_add(1), Some(libc::c_uint::MAX)),
    ];
    for (first, last) in ranges {
        let Some(last) = last.filter(|&last| last >= first) else {
            continue;
        };
        // SAFETY: `close_range` takes plain integers and only closes descriptors.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_close_range,
                libc::c_long::from(first),
                libc::c_long::from(last),
                0_i64,
            )
        };
        if rc != 0 {
            for fd in first..=last.min(fd_limit) {
                if let Ok(fd) = RawFd::try_from(fd) {
                    // SAFETY: closing a descriptor number, open or not, is async-signal-safe.
                    unsafe { libc::close(fd) };
                }
            }
        }
    }
}
