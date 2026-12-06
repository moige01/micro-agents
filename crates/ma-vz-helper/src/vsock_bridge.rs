//! Five-port (`5001`–`5005`) Guest-to-Host `virtio-vsock` socket bridge.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::io::{AsyncRead, AsyncWrite, copy_bidirectional};
use tokio::net::TcpStream;

use crate::{ALL_VSOCK_PORTS, VsockEndpoint, VzHelperError};

/// Per-port connection and byte transfer statistics for [`VsockBridgeRouter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VsockBridgeStats {
    /// Cumulative accepted Guest-to-Host connections on this port.
    pub total_connections: u64,
    /// Currently active bridged connections on this port.
    pub active_connections: u64,
    /// Cumulative bytes forwarded from Guest to Host.
    pub bytes_guest_to_host: u64,
    /// Cumulative bytes forwarded from Host to Guest.
    pub bytes_host_to_guest: u64,
}

#[derive(Debug, Default)]
struct AtomicPortStats {
    total_connections: AtomicU64,
    active_connections: AtomicU64,
    bytes_guest_to_host: AtomicU64,
    bytes_host_to_guest: AtomicU64,
}

impl AtomicPortStats {
    fn snapshot(&self) -> VsockBridgeStats {
        VsockBridgeStats {
            total_connections: self.total_connections.load(Ordering::Relaxed),
            active_connections: self.active_connections.load(Ordering::Relaxed),
            bytes_guest_to_host: self.bytes_guest_to_host.load(Ordering::Relaxed),
            bytes_host_to_guest: self.bytes_host_to_guest.load(Ordering::Relaxed),
        }
    }
}

struct ActiveConnectionGuard {
    stats: Arc<AtomicPortStats>,
}

impl ActiveConnectionGuard {
    fn enter(stats: Arc<AtomicPortStats>) -> Self {
        stats.total_connections.fetch_add(1, Ordering::Relaxed);
        stats.active_connections.fetch_add(1, Ordering::Relaxed);
        Self { stats }
    }
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.stats
            .active_connections
            .fetch_sub(1, Ordering::Relaxed);
    }
}

/// Symmetrical 5-port (`5001`–`5005`) Guest-to-Host `virtio-vsock` bridge router.
#[derive(Debug, Clone)]
pub struct VsockBridgeRouter {
    ports: Arc<BTreeMap<u32, VsockEndpoint>>,
    stats: Arc<BTreeMap<u32, Arc<AtomicPortStats>>>,
}

impl VsockBridgeRouter {
    /// Creates a [`VsockBridgeRouter`] after verifying all 5 canonical ports (`5001`–`5005`) are bound.
    ///
    /// # Errors
    ///
    /// Returns [`VzHelperError`] when any canonical port is missing or an unsupported port is supplied.
    pub fn new(ports: BTreeMap<u32, VsockEndpoint>) -> Result<Self, VzHelperError> {
        for port in ALL_VSOCK_PORTS {
            if !ports.contains_key(&port) {
                return Err(VzHelperError::invalid_config(format!(
                    "vsock bridge missing required canonical port {port}"
                )));
            }
        }
        for &port in ports.keys() {
            if !ALL_VSOCK_PORTS.contains(&port) {
                return Err(VzHelperError::invalid_config(format!(
                    "vsock bridge does not permit unsupported port {port}"
                )));
            }
        }

        let mut stats = BTreeMap::new();
        for port in ALL_VSOCK_PORTS {
            stats.insert(port, Arc::new(AtomicPortStats::default()));
        }

        Ok(Self {
            ports: Arc::new(ports),
            stats: Arc::new(stats),
        })
    }

    /// Returns the host bridge endpoint configured for `port`.
    ///
    /// # Errors
    ///
    /// Returns [`VzHelperError`] if `port` is not one of the 5 authorized Guest-to-Host ports.
    pub fn endpoint_for(&self, port: u32) -> Result<&VsockEndpoint, VzHelperError> {
        self.ports.get(&port).ok_or_else(|| {
            VzHelperError::bridge(format!(
                "unauthorized Guest-to-Host vsock port {port} (permitted: {ALL_VSOCK_PORTS:?})"
            ))
        })
    }

    /// Connects a guest-initiated `virtio-vsock` stream on `port` to its pre-bound host listener
    /// and forwards bytes bidirectionally until both sides close.
    ///
    /// # Errors
    ///
    /// Returns [`VzHelperError`] if `port` is unauthorized, connecting to the host endpoint fails,
    /// or stream copying fails.
    pub async fn bridge_guest_stream<S>(
        &self,
        port: u32,
        mut guest_stream: S,
    ) -> Result<(u64, u64), VzHelperError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let endpoint = self.endpoint_for(port)?;
        let port_stats = Arc::clone(self.stats.get(&port).ok_or_else(|| {
            VzHelperError::bridge(format!("missing stats entry for vsock port {port}"))
        })?);
        let _active_guard = ActiveConnectionGuard::enter(Arc::clone(&port_stats));

        let (guest_to_host, host_to_guest) = match endpoint {
            VsockEndpoint::TcpLoopback { addr } => {
                let mut host_stream = TcpStream::connect(*addr).await.map_err(|err| {
                    VzHelperError::bridge(format!(
                        "failed connecting host bridge endpoint {addr} for port {port}: {err}"
                    ))
                })?;
                copy_bidirectional(&mut guest_stream, &mut host_stream)
                    .await
                    .map_err(|err| {
                        VzHelperError::bridge(format!(
                            "bidirectional stream copy failed on port {port}: {err}"
                        ))
                    })?
            }
            VsockEndpoint::UnixSocket { path } => {
                #[cfg(unix)]
                {
                    let mut host_stream =
                        tokio::net::UnixStream::connect(path).await.map_err(|err| {
                            VzHelperError::bridge(format!(
                                "failed connecting host UDS '{}' for port {port}: {err}",
                                path.display()
                            ))
                        })?;
                    copy_bidirectional(&mut guest_stream, &mut host_stream)
                        .await
                        .map_err(|err| {
                            VzHelperError::bridge(format!(
                                "bidirectional stream copy failed on port {port}: {err}"
                            ))
                        })?
                }
                #[cfg(not(unix))]
                {
                    let _ = path;
                    return Err(VzHelperError::unsupported(
                        "Unix domain socket vsock bridge endpoints require Unix/macOS",
                    ));
                }
            }
        };

        port_stats
            .bytes_guest_to_host
            .fetch_add(guest_to_host, Ordering::Relaxed);
        port_stats
            .bytes_host_to_guest
            .fetch_add(host_to_guest, Ordering::Relaxed);

        Ok((guest_to_host, host_to_guest))
    }

    /// Bridges a duplicated macOS `VZVirtioSocketConnection.fileDescriptor` on `port` to its
    /// pre-bound host listener socket.
    ///
    /// # Errors
    ///
    /// Returns [`VzHelperError`] if wrapping the file descriptor or bridging fails.
    #[cfg(target_os = "macos")]
    pub async fn bridge_guest_fd(
        &self,
        port: u32,
        owned_fd: std::os::fd::OwnedFd,
    ) -> Result<(u64, u64), VzHelperError> {
        use std::os::unix::net::UnixStream as StdUnixStream;

        let std_stream = StdUnixStream::from(owned_fd);
        std_stream.set_nonblocking(true).map_err(|err| {
            VzHelperError::bridge(format!(
                "failed setting non-blocking mode on guest vsock fd for port {port}: {err}"
            ))
        })?;
        let guest_stream = tokio::net::UnixStream::from_std(std_stream).map_err(|err| {
            VzHelperError::bridge(format!(
                "failed adopting guest vsock fd into Tokio for port {port}: {err}"
            ))
        })?;
        self.bridge_guest_stream(port, guest_stream).await
    }

    /// Returns live transfer statistics for `port`.
    #[must_use]
    pub fn stats(&self, port: u32) -> Option<VsockBridgeStats> {
        self.stats.get(&port).map(|s| s.snapshot())
    }

    /// Returns live transfer statistics for all 5 canonical ports.
    #[must_use]
    pub fn all_stats(&self) -> BTreeMap<u32, VsockBridgeStats> {
        self.stats
            .iter()
            .map(|(&port, stats)| (port, stats.snapshot()))
            .collect()
    }
}
