//! Synchronous Guest-to-Host `virtio-vsock` transport abstraction (`AF_VSOCK` on Linux;
//! loopback TCP for cross-platform tests).

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;

use crate::error::SupervisorError;

/// Host `virtio-vsock` CID (`VMADDR_CID_HOST = 2`).
pub const VMADDR_CID_HOST: u32 = 2;

/// Bidirectional synchronous stream between Guest Supervisor and Host Runtime.
pub trait HostStream: Read + Write + Send {
    /// Clones the underlying socket handle so independent reader and writer threads can pump data.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if duplicating the underlying handle fails.
    fn try_clone_stream(&self) -> io::Result<Box<dyn HostStream>>;

    /// Signals write-side EOF (`SHUT_WR`) to the peer without closing the read direction.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if shutting down the write half fails.
    fn shutdown_write(&self) -> io::Result<()>;

    /// Signals bidirectional shutdown (`SHUT_RDWR`) on the stream so transports that do not
    /// propagate one-way half-close (such as Firecracker's `virtio-vsock` bridge) tear down
    /// the peer stream immediately.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if shutting down both halves fails.
    fn shutdown_both(&self) -> io::Result<()>;

    /// Configures a read timeout on this stream (`None` restores blocking reads).
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if configuring the read timeout fails.
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
}

impl HostStream for TcpStream {
    fn try_clone_stream(&self) -> io::Result<Box<dyn HostStream>> {
        Ok(Box::new(self.try_clone()?))
    }

    fn shutdown_write(&self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }

    fn shutdown_both(&self) -> io::Result<()> {
        self.shutdown(Shutdown::Both)
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        Self::set_read_timeout(self, timeout)
    }
}

/// Factory opening Guest-to-Host connections on any of the 5 canonical `virtio-vsock` ports.
pub trait HostTransport: Send + Sync {
    /// Connects to the Host Runtime on `port` (`5001`–`5005`).
    ///
    /// # Errors
    ///
    /// Returns [`SupervisorError`] if establishing the connection fails.
    fn connect_port(&self, port: u32) -> Result<Box<dyn HostStream>, SupervisorError>;
}

/// Cross-platform TCP transport mapping logical Guest-to-Host ports (`5001`–`5005`) to loopback
/// socket addresses for deterministic tests on Windows, macOS, and Linux.
#[derive(Debug, Clone, Default)]
pub struct TcpHostTransport {
    ports: BTreeMap<u32, SocketAddr>,
}

impl TcpHostTransport {
    /// Creates an empty [`TcpHostTransport`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ports: BTreeMap::new(),
        }
    }

    /// Registers a logical Guest-to-Host `port` mapped to `addr`.
    #[must_use]
    pub fn with_port(mut self, port: u32, addr: SocketAddr) -> Self {
        self.ports.insert(port, addr);
        self
    }
}

impl HostTransport for TcpHostTransport {
    fn connect_port(&self, port: u32) -> Result<Box<dyn HostStream>, SupervisorError> {
        let Some(&addr) = self.ports.get(&port) else {
            return Err(SupervisorError::invalid_state(format!(
                "no TCP endpoint registered for guest-to-host port {port}"
            )));
        };
        let stream = TcpStream::connect(addr)?;
        let _ = stream.set_nodelay(true);
        Ok(Box::new(stream))
    }
}

/// Native Linux `AF_VSOCK` transport connecting Guest Supervisor directly to Host CID `2`.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinuxVsockTransport {
    cid: u32,
}

#[cfg(target_os = "linux")]
impl LinuxVsockTransport {
    /// Creates a [`LinuxVsockTransport`] targeting Host CID `2` (`VMADDR_CID_HOST`).
    #[must_use]
    pub const fn host_default() -> Self {
        Self {
            cid: VMADDR_CID_HOST,
        }
    }

    /// Creates a [`LinuxVsockTransport`] targeting an explicit `cid`.
    #[must_use]
    pub const fn with_cid(cid: u32) -> Self {
        Self { cid }
    }
}

#[cfg(target_os = "linux")]
struct LinuxVsockStream {
    fd: std::os::fd::OwnedFd,
    /// Optional read timeout in milliseconds (`-1` means blocking with no timeout).
    read_timeout_ms: AtomicI32,
}

#[cfg(target_os = "linux")]
impl Read for LinuxVsockStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use std::os::fd::AsRawFd;

        let timeout_ms = self.read_timeout_ms.load(Ordering::Relaxed);
        if timeout_ms >= 0 {
            let mut pfd = libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` points to a single valid `pollfd` referencing our open socket FD.
            let rc = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            if rc == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "vsock stream read timed out",
                ));
            }
        }

        // SAFETY: `self.fd` is an open socket FD and `buf` is a valid writable slice.
        let n = unsafe {
            libc::read(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            usize::try_from(n)
                .map_err(|err| io::Error::other(format!("negative read length: {err}")))
        }
    }
}

#[cfg(target_os = "linux")]
impl Write for LinuxVsockStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        use std::os::fd::AsRawFd;

        // SAFETY: `self.fd` is an open socket FD and `buf` is a valid readable slice.
        let n = unsafe {
            libc::write(
                self.fd.as_raw_fd(),
                buf.as_ptr().cast::<libc::c_void>(),
                buf.len(),
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            usize::try_from(n)
                .map_err(|err| io::Error::other(format!("negative write length: {err}")))
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl HostStream for LinuxVsockStream {
    fn try_clone_stream(&self) -> io::Result<Box<dyn HostStream>> {
        Ok(Box::new(Self {
            fd: self.fd.try_clone()?,
            read_timeout_ms: AtomicI32::new(self.read_timeout_ms.load(Ordering::Relaxed)),
        }))
    }

    fn shutdown_write(&self) -> io::Result<()> {
        use std::os::fd::AsRawFd;

        // SAFETY: `self.fd` is an open socket FD.
        if unsafe { libc::shutdown(self.fd.as_raw_fd(), libc::SHUT_WR) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn shutdown_both(&self) -> io::Result<()> {
        use std::os::fd::AsRawFd;

        // SAFETY: `self.fd` is an open socket FD.
        if unsafe { libc::shutdown(self.fd.as_raw_fd(), libc::SHUT_RDWR) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        let ms = match timeout {
            None => -1,
            Some(dur) => i32::try_from(dur.as_millis().max(1)).unwrap_or(i32::MAX),
        };
        self.read_timeout_ms.store(ms, Ordering::Relaxed);
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl HostTransport for LinuxVsockTransport {
    fn connect_port(&self, port: u32) -> Result<Box<dyn HostStream>, SupervisorError> {
        use std::mem::zeroed;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::thread;

        // Retry briefly during early kernel boot while virtio-vsock transport settles.
        const MAX_CONNECT_ATTEMPTS: usize = 50;
        const CONNECT_RETRY_DELAY: Duration = Duration::from_millis(10);

        let mut last_err = io::Error::new(io::ErrorKind::NotConnected, "vsock connect failed");

        for _ in 0..MAX_CONNECT_ATTEMPTS {
            // SAFETY: Creating an AF_VSOCK stream socket with SOCK_CLOEXEC has no pointer preconditions.
            let raw_fd =
                unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
            if raw_fd < 0 {
                return Err(SupervisorError::from(io::Error::last_os_error()));
            }
            // SAFETY: `raw_fd` was just returned by `libc::socket`.
            let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

            // SAFETY: `sockaddr_vm` is POD and valid when zeroed.
            let mut addr: libc::sockaddr_vm = unsafe { zeroed() };
            addr.svm_family =
                libc::sa_family_t::try_from(libc::AF_VSOCK).expect("AF_VSOCK fits in sa_family_t");
            addr.svm_cid = self.cid;
            addr.svm_port = port;

            let addr_len = libc::socklen_t::try_from(size_of::<libc::sockaddr_vm>())
                .expect("sockaddr_vm fits in socklen_t");
            // SAFETY: `fd` is open and `&addr` points to a valid `sockaddr_vm`.
            let rc = unsafe {
                libc::connect(
                    fd.as_raw_fd(),
                    (&raw const addr).cast::<libc::sockaddr>(),
                    addr_len,
                )
            };
            if rc == 0 {
                return Ok(Box::new(LinuxVsockStream {
                    fd,
                    read_timeout_ms: AtomicI32::new(-1),
                }));
            }

            last_err = io::Error::last_os_error();
            match last_err.raw_os_error() {
                Some(libc::ECONNREFUSED | libc::EAGAIN | libc::EINTR | libc::ENODEV) => {
                    thread::sleep(CONNECT_RETRY_DELAY);
                }
                _ => return Err(SupervisorError::from(last_err)),
            }
        }

        Err(SupervisorError::from(last_err))
    }
}
