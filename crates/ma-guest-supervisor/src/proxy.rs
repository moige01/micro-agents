//! Loopback HTTP/HTTPS proxy forwarder (`127.0.0.1:<ephemeral_port>`) piping raw 1:1
//! bidirectional byte streams to Host Port `5002`.

use std::fmt::{self, Debug, Formatter};
use std::io;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

use ma_proto::PORT_EGRESS_PROXY;

use crate::error::SupervisorError;
use crate::transport::{HostStream, HostTransport};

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

    let c2h = thread::spawn(move || {
        let _ = io::copy(&mut client_read, &mut host_write);
        let _ = HostStream::shutdown_write(host_write.as_ref());
    });

    let _ = io::copy(&mut host_read, &mut client_write);
    let _ = client_write.shutdown(Shutdown::Write);

    let _ = c2h.join();
}
