//! Kernel-bound parent-death pipe EOF monitor (`kqueue` on macOS + cross-platform EOF watcher).

use std::fmt::{self, Display, Formatter};
use std::io::{self, Read};

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::oneshot;

/// Reason the parent-death monitor triggered immediate helper termination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParentDeathReason {
    /// The write end of the parent-death pipe closed (EOF), indicating parent daemon exit or crash.
    PipeEof,
    /// Kernel `kqueue` `EVFILT_PROC` `NOTE_EXIT` observed parent daemon process exit.
    ParentProcessExited,
    /// Reading the parent-death pipe failed with an OS error.
    ReadError(String),
}

impl Display for ParentDeathReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::PipeEof => f.write_str("parent-death pipe reached EOF"),
            Self::ParentProcessExited => f.write_str("parent daemon process exited"),
            Self::ReadError(err) => write!(f, "parent-death pipe read error: {err}"),
        }
    }
}

/// Asynchronously watches `reader` until EOF or I/O error, returning immediately when the parent dies.
pub async fn watch_parent_eof_async<R: AsyncRead + Unpin>(mut reader: R) -> ParentDeathReason {
    let mut buf = [0_u8; 64];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) => return ParentDeathReason::PipeEof,
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) if err.kind() == io::ErrorKind::BrokenPipe => {
                return ParentDeathReason::PipeEof;
            }
            Err(err) => return ParentDeathReason::ReadError(err.to_string()),
        }
    }
}

/// Synchronously watches `reader` until EOF or I/O error, returning immediately when the parent dies.
pub fn watch_parent_eof_sync<R: Read>(mut reader: R) -> ParentDeathReason {
    let mut buf = [0_u8; 64];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return ParentDeathReason::PipeEof,
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) if err.kind() == io::ErrorKind::BrokenPipe => {
                return ParentDeathReason::PipeEof;
            }
            Err(err) => return ParentDeathReason::ReadError(err.to_string()),
        }
    }
}

/// Background parent-death monitor notifying the helper main loop via a one-shot channel.
#[derive(Debug)]
pub struct ParentWatchHandle {
    rx: oneshot::Receiver<ParentDeathReason>,
}

impl ParentWatchHandle {
    /// Spawns a Tokio task monitoring an async parent-death pipe reader.
    #[must_use]
    pub fn from_async_reader<R: AsyncRead + Unpin + Send + 'static>(reader: R) -> Self {
        let (tx, rx) = oneshot::channel();
        tokio::spawn(async move {
            let reason = watch_parent_eof_async(reader).await;
            let _ = tx.send(reason);
        });
        Self { rx }
    }

    /// Spawns a dedicated OS thread monitoring a blocking pipe reader (such as `stdin`).
    #[must_use]
    pub fn from_sync_reader<R: Read + Send + 'static>(reader: R) -> Self {
        let (tx, rx) = oneshot::channel();
        let _ = std::thread::Builder::new()
            .name("vz-parent-watch".to_owned())
            .spawn(move || {
                let reason = watch_parent_eof_sync(reader);
                let _ = tx.send(reason);
            });
        Self { rx }
    }

    /// Spawns the OS-native parent-death monitor for an inherited pipe file descriptor on macOS
    /// (`kqueue` `EVFILT_READ` + `EVFILT_PROC` `NOTE_EXIT`), or a standard `stdin` reader elsewhere.
    #[must_use]
    pub fn watch_stdin_or_fd(pipe_fd: Option<i32>) -> Self {
        #[cfg(target_os = "macos")]
        {
            let fd = pipe_fd.unwrap_or(libc::STDIN_FILENO);
            let (tx, rx) = oneshot::channel();
            let _ = std::thread::Builder::new()
                .name("vz-kqueue-parent-watch".to_owned())
                .spawn(move || {
                    let reason = macos::watch_parent_kqueue(fd);
                    let _ = tx.send(reason);
                });
            Self { rx }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = pipe_fd;
            Self::from_sync_reader(io::stdin())
        }
    }

    /// Awaits parent death notification.
    pub async fn wait(self) -> ParentDeathReason {
        self.rx.await.unwrap_or(ParentDeathReason::PipeEof)
    }

    /// Non-blockingly checks whether parent death has already been detected.
    #[must_use]
    pub fn try_reason(&mut self) -> Option<ParentDeathReason> {
        self.rx.try_recv().ok()
    }
}

/// macOS `kqueue` parent-death monitor watching both `EVFILT_READ` (`EV_EOF`) on the parent pipe
/// and `EVFILT_PROC` (`NOTE_EXIT`) on `getppid()`.
#[cfg(target_os = "macos")]
pub mod macos {
    use std::io;
    use std::mem;
    use std::ptr;

    use super::ParentDeathReason;

    struct OwnedKqueueFd(libc::c_int);

    impl Drop for OwnedKqueueFd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                // SAFETY: Closing our owned kqueue descriptor once on drop.
                unsafe {
                    libc::close(self.0);
                }
            }
        }
    }

    /// Blocks until either `pipe_fd` reaches EOF or the parent process exits via `kqueue`.
    #[must_use]
    pub fn watch_parent_kqueue(pipe_fd: libc::c_int) -> ParentDeathReason {
        // SAFETY: `getppid` is always safe and returns the current parent PID.
        let parent_pid = unsafe { libc::getppid() };
        if parent_pid <= 1 {
            return ParentDeathReason::ParentProcessExited;
        }

        // SAFETY: `kqueue()` allocates a fresh kernel event queue descriptor.
        let kq_raw = unsafe { libc::kqueue() };
        if kq_raw < 0 {
            return ParentDeathReason::ReadError(format!(
                "kqueue() failed: {}",
                io::Error::last_os_error()
            ));
        }
        let kq = OwnedKqueueFd(kq_raw);

        let changes = [
            libc::kevent {
                ident: usize::try_from(pipe_fd).unwrap_or(0),
                filter: libc::EVFILT_READ,
                flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_CLEAR,
                fflags: 0,
                data: 0,
                udata: ptr::null_mut(),
            },
            libc::kevent {
                ident: usize::try_from(parent_pid).unwrap_or(0),
                filter: libc::EVFILT_PROC,
                flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_ONESHOT,
                fflags: libc::NOTE_EXIT,
                data: 0,
                udata: ptr::null_mut(),
            },
        ];

        // Register both watches without blocking first.
        let zero_timeout = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: Valid `changes` array and `zero_timeout` pointer passed to `kevent`.
        let reg = unsafe {
            libc::kevent(
                kq.0,
                changes.as_ptr(),
                libc::c_int::try_from(changes.len()).unwrap_or(2),
                ptr::null_mut(),
                0,
                &raw const zero_timeout,
            )
        };
        if reg < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                return ParentDeathReason::ParentProcessExited;
            }
            return ParentDeathReason::ReadError(format!("kevent registration failed: {err}"));
        }

        // Guard against the narrow race where the parent exited before `EVFILT_PROC` registered.
        // SAFETY: `getppid` is always safe.
        if unsafe { libc::getppid() } != parent_pid {
            return ParentDeathReason::ParentProcessExited;
        }

        let mut events: [libc::kevent; 2] =
            // SAFETY: `libc::kevent` is a plain C POD struct; zero-initialization is valid.
            unsafe { mem::zeroed() };
        let mut drain_buf = [0_u8; 64];

        loop {
            // SAFETY: Valid output `events` buffer; null timeout blocks until an event arrives.
            let n = unsafe {
                libc::kevent(
                    kq.0,
                    ptr::null(),
                    0,
                    events.as_mut_ptr(),
                    libc::c_int::try_from(events.len()).unwrap_or(2),
                    ptr::null(),
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return ParentDeathReason::ReadError(format!("kevent wait failed: {err}"));
            }

            let count = usize::try_from(n).unwrap_or(0);
            for ev in &events[..count] {
                if ev.filter == libc::EVFILT_PROC && (ev.fflags & libc::NOTE_EXIT) != 0 {
                    return ParentDeathReason::ParentProcessExited;
                }
                if ev.filter == libc::EVFILT_READ {
                    if (ev.flags & libc::EV_EOF) != 0 {
                        return ParentDeathReason::PipeEof;
                    }
                    // Drain any keepalive bytes and check for EOF.
                    // SAFETY: Reading from inherited `pipe_fd` into valid stack buffer.
                    let read_n = unsafe {
                        libc::read(
                            pipe_fd,
                            drain_buf.as_mut_ptr().cast::<libc::c_void>(),
                            drain_buf.len(),
                        )
                    };
                    if read_n == 0 {
                        return ParentDeathReason::PipeEof;
                    }
                }
            }
        }
    }
}
