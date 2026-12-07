//! Loopback HTTP/HTTPS proxy forwarder (`127.0.0.1:<ephemeral_port>`) piping raw 1:1
//! bidirectional byte streams to Host Port `5002`.

use std::fmt::{self, Debug, Formatter};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ma_proto::PORT_EGRESS_PROXY;

use crate::error::SupervisorError;
use crate::transport::{HostStream, HostTransport};

const PIPE_BUF_BYTES: usize = 16 * 1024;
const PIPE_POLL_INTERVAL: Duration = Duration::from_millis(100);
const HALF_CLOSE_DRAIN_GRACE: Duration = Duration::from_millis(250);

/// Active loopback TCP listener forwarding each connection 1:1 to Host Port `5002`.
pub struct LoopbackProxyForwarder {
    port: u16,
    stop_flag: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl Debug for LoopbackProxyForwarder {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoopbackProxyForwarder")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl LoopbackProxyForwarder {
    /// Binds `127.0.0.1:0` and spawns a background acceptor forwarding each loopback socket
    /// 1:1 to Host Port `5002` via `transport`.
    ///
    /// # Errors
    ///
    /// Returns [`SupervisorError`] if binding the loopback TCP listener fails.
    pub fn start(transport: Arc<dyn HostTransport>) -> Result<Self, SupervisorError> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let port = listener.local_addr()?.port();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_flag);

        let accept_thread = thread::Builder::new()
            .name("ma-loopback-proxy".to_owned())
            .spawn(move || accept_loop(&listener, &transport, &stop_clone))?;

        Ok(Self {
            port,
            stop_flag,
            accept_thread: Some(accept_thread),
        })
    }

    /// Returns the ephemeral loopback TCP port bound on `127.0.0.1`.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Signals the acceptor loop to stop and joins its thread.
    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        // Unblock `TcpListener::accept` cleanly by making a short wake-up connection.
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for LoopbackProxyForwarder {
    fn drop(&mut self) {
        if self.accept_thread.is_some() {
            self.stop();
        }
    }
}

fn accept_loop(listener: &TcpListener, transport: &Arc<dyn HostTransport>, stop_flag: &AtomicBool) {
    for incoming in listener.incoming() {
        if stop_flag.load(Ordering::SeqCst) {
            break;
        }
        let Ok(client) = incoming else {
            continue;
        };
        let _ = client.set_nodelay(true);
        let transport_clone = Arc::clone(transport);
        let _ = thread::Builder::new()
            .name("ma-proxy-conn".to_owned())
            .spawn(move || {
                pipe_connection(client, transport_clone.as_ref());
            });
    }
}

fn pipe_connection(mut client_read: TcpStream, transport: &dyn HostTransport) {
    let Ok(mut host_write) = transport.connect_port(PORT_EGRESS_PROXY) else {
        let _ = client_read.shutdown(Shutdown::Both);
        return;
    };
    let Ok(mut client_write) = client_read.try_clone() else {
        return;
    };
    let Ok(mut host_read) = host_write.try_clone_stream() else {
        return;
    };

    let _ = client_read.set_read_timeout(Some(PIPE_POLL_INTERVAL));
    let _ = host_read.set_read_timeout(Some(PIPE_POLL_INTERVAL));

    let client_eof = Arc::new(AtomicBool::new(false));
    let host_eof = Arc::new(AtomicBool::new(false));
    let client_eof_c2h = Arc::clone(&client_eof);
    let host_eof_c2h = Arc::clone(&host_eof);

    let c2h = thread::spawn(move || {
        let mut buf = [0_u8; PIPE_BUF_BYTES];
        let mut host_eof_since: Option<Instant> = None;
        loop {
            match client_read.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if host_write.write_all(&buf[..n]).is_err() {
                        break;
                    }
                    if host_eof_since.is_some() {
                        host_eof_since = Some(Instant::now());
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock
                        || err.kind() == io::ErrorKind::TimedOut =>
                {
                    if host_eof_c2h.load(Ordering::Acquire) {
                        let since = *host_eof_since.get_or_insert_with(Instant::now);
                        if since.elapsed() >= HALF_CLOSE_DRAIN_GRACE {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        let _ = HostStream::shutdown_write(host_write.as_ref());
        client_eof_c2h.store(true, Ordering::Release);
    });

    let mut buf = [0_u8; PIPE_BUF_BYTES];
    let mut client_eof_since: Option<Instant> = None;
    loop {
        match host_read.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if client_write.write_all(&buf[..n]).is_err() {
                    // Guest client already closed its read half; tear down the vsock stream
                    // immediately so the host proxy releases its connection permit.
                    let _ = host_read.shutdown_both();
                    break;
                }
                if client_eof_since.is_some() {
                    client_eof_since = Some(Instant::now());
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::TimedOut =>
            {
                if client_eof.load(Ordering::Acquire) {
                    let since = *client_eof_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= HALF_CLOSE_DRAIN_GRACE {
                        // Firecracker's virtio-vsock CSM does not forward one-way SHUT_WR to the
                        // host UDS; close both halves once no further host bytes arrive.
                        let _ = host_read.shutdown_both();
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }
    host_eof.store(true, Ordering::Release);
    let _ = client_write.shutdown(Shutdown::Write);

    let _ = c2h.join();
}
