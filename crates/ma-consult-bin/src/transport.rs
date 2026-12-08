//! Synchronous Port `5003` transport abstraction (`AF_VSOCK` on Linux; TCP/in-memory for tests).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use crate::error::ClientError;

/// Host `virtio-vsock` CID (`VMADDR_CID_HOST = 2`).
pub const VMADDR_CID_HOST: u32 = 2;

/// Longest a single read or write on a Port `5003` stream may block before failing.
///
/// A sync consultation sends nothing until the callee finishes, so this must outlast the longest
/// consultation; it only ends a call whose host side has silently gone away.
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60);

/// Optional environment variable overriding transport to a TCP endpoint (`127.0.0.1:<port>`).
pub const CONSULT_ADDR_ENV: &str = "MICRO_AGENTS_CONSULT_ADDR";

/// Synchronous bidirectional byte stream connected to the Host Port `5003` Consultation Router.
pub trait ConsultStream: Read + Write + Send {}

impl<T> ConsultStream for T where T: Read + Write + Send {}

/// Opens a fresh Guest-to-Host stream to Port `5003` per Consultation RPC.
pub trait VsockStreamFactory: Send + Sync {
    /// Connects a new bidirectional stream to the Host Consultation Router.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when the underlying socket connection fails or is rejected.
    fn connect(&self) -> Result<Box<dyn ConsultStream>, ClientError>;
}

/// Cross-platform TCP transport implementing [`VsockStreamFactory`] for tests and local bridges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpStreamFactory {
    addr: SocketAddr,
    io_timeout: Duration,
}

impl TcpStreamFactory {
    /// Creates a [`TcpStreamFactory`] connecting to `addr` with [`DEFAULT_IO_TIMEOUT`].
    #[must_use]
    pub const fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            io_timeout: DEFAULT_IO_TIMEOUT,
        }
    }

    /// Replaces the per-read and per-write timeout applied to every connected stream.
    #[must_use]
    pub const fn with_io_timeout(mut self, io_timeout: Duration) -> Self {
        self.io_timeout = io_timeout;
        self
    }

    /// Returns the configured remote socket address.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl VsockStreamFactory for TcpStreamFactory {
    fn connect(&self) -> Result<Box<dyn ConsultStream>, ClientError> {
        let stream = TcpStream::connect(self.addr)?;
        let _ = stream.set_nodelay(true);
        stream.set_read_timeout(Some(self.io_timeout))?;
        stream.set_write_timeout(Some(self.io_timeout))?;
        Ok(Box::new(stream))
    }
}

/// Native Linux `AF_VSOCK` transport connecting directly to Host CID `2`, Port `5003`.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinuxVsockStreamFactory {
    cid: u32,
    port: u32,
}

#[cfg(target_os = "linux")]
impl LinuxVsockStreamFactory {
    /// Creates a factory targeting Host CID `2` and canonical Port `5003`.
    #[must_use]
    pub const fn host_default() -> Self {
        Self {
            cid: VMADDR_CID_HOST,
            port: ma_proto::PORT_CONSULT,
        }
    }

    /// Creates a factory targeting an explicit `(cid, port)` pair.
    #[must_use]
    pub const fn new(cid: u32, port: u32) -> Self {
        Self { cid, port }
    }
}

#[cfg(target_os = "linux")]
impl VsockStreamFactory for LinuxVsockStreamFactory {
    fn connect(&self) -> Result<Box<dyn ConsultStream>, ClientError> {
        use std::fs::File;
        use std::io;
        use std::mem::zeroed;
        use std::os::unix::io::{FromRawFd, OwnedFd};

        // SAFETY: `libc::socket` creates a new file descriptor with `SOCK_CLOEXEC` and no pointers.
        let raw_fd =
            unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if raw_fd < 0 {
            return Err(ClientError::from(io::Error::last_os_error()));
        }
        // SAFETY: `raw_fd` was just returned as a valid owned socket FD by `libc::socket`.
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        // SAFETY: `sockaddr_vm` is a plain C POD struct where all-zeros is valid initialization.
        let mut addr: libc::sockaddr_vm = unsafe { zeroed() };
        addr.svm_family =
            libc::sa_family_t::try_from(libc::AF_VSOCK).expect("AF_VSOCK fits in sa_family_t");
        addr.svm_port = self.port;
        addr.svm_cid = self.cid;

        let addr_len = libc::socklen_t::try_from(size_of::<libc::sockaddr_vm>())
            .expect("sockaddr_vm fits in socklen_t");
        // SAFETY: `raw_fd` is open and `&addr` points to a valid `sockaddr_vm` of `addr_len` bytes.
        let rc =
            unsafe { libc::connect(raw_fd, (&raw const addr).cast::<libc::sockaddr>(), addr_len) };
        if rc < 0 {
            return Err(ClientError::from(io::Error::last_os_error()));
        }

        let timeout = libc::timeval {
            tv_sec: DEFAULT_IO_TIMEOUT
                .as_secs()
                .try_into()
                .unwrap_or_else(|_| i32::MAX.into()),
            tv_usec: 0,
        };
        let timeout_len = libc::socklen_t::try_from(size_of::<libc::timeval>())
            .expect("timeval fits in socklen_t");
        for option in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
            // SAFETY: `raw_fd` is an open socket and `&timeout` points to a valid `timeval` of
            // `timeout_len` bytes that outlives the call.
            let rc = unsafe {
                libc::setsockopt(
                    raw_fd,
                    libc::SOL_SOCKET,
                    option,
                    (&raw const timeout).cast::<libc::c_void>(),
                    timeout_len,
                )
            };
            if rc < 0 {
                return Err(ClientError::from(io::Error::last_os_error()));
            }
        }

        Ok(Box::new(File::from(owned)))
    }
}

/// Resolves the default [`VsockStreamFactory`] for the current host/guest environment.
///
/// Uses `MICRO_AGENTS_CONSULT_ADDR` when set; otherwise selects native `AF_VSOCK` (CID 2, Port
/// `5003`) on Linux.
///
/// # Errors
///
/// Returns [`ClientError`] if `MICRO_AGENTS_CONSULT_ADDR` is invalid or native `AF_VSOCK` is
/// unavailable on this OS.
pub fn default_stream_factory() -> Result<Box<dyn VsockStreamFactory>, ClientError> {
    if let Ok(raw_addr) = std::env::var(CONSULT_ADDR_ENV) {
        let addr: SocketAddr = raw_addr.parse().map_err(|err| {
            ClientError::invalid_input(format!(
                "invalid {CONSULT_ADDR_ENV} socket address '{raw_addr}': {err}"
            ))
        })?;
        return Ok(Box::new(TcpStreamFactory::new(addr)));
    }

    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(LinuxVsockStreamFactory::host_default()))
    }

    #[cfg(not(target_os = "linux"))]
    {
        Err(ClientError::unsupported_platform(format!(
            "native AF_VSOCK is only available on Linux guests; set {CONSULT_ADDR_ENV} for TCP transport"
        )))
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::net::TcpListener;
    use std::time::Instant;

    use super::*;

    #[test]
    fn tcp_reads_give_up_when_the_host_stays_silent() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let factory = TcpStreamFactory::new(listener.local_addr().unwrap())
            .with_io_timeout(Duration::from_millis(100));

        let mut stream = factory.connect().unwrap();
        let _silent_host = listener.accept().unwrap();
        let started = Instant::now();
        let err = stream.read(&mut [0_u8; 1]).unwrap_err();

        assert!(
            matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
            "{err:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
