use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use ma_guest_supervisor::error::SupervisorError;
use ma_guest_supervisor::proxy::LoopbackProxyForwarder;
use ma_guest_supervisor::transport::{HostStream, HostTransport, TcpHostTransport};
use ma_proto::PORT_EGRESS_PROXY;

#[test]
fn loopback_proxy_forwards_raw_bidirectional_bytes_one_to_one_to_port_5002() {
    // Mock Host Port 5002 Credential Proxy listener that responds to an HTTP/1.1 request.
    let host_5002 = TcpListener::bind("127.0.0.1:0").unwrap();
    let host_addr = host_5002.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (mut conn, _) = host_5002.accept().unwrap();
        let mut req = Vec::new();
        conn.read_to_end(&mut req).unwrap();
        assert_eq!(
            req,
            b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n"
        );
        conn.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .unwrap();
        conn.flush().unwrap();
    });

    let transport = Arc::new(TcpHostTransport::new().with_port(PORT_EGRESS_PROXY, host_addr));
    let mut forwarder = LoopbackProxyForwarder::start(transport).unwrap();
    let port = forwarder.port();
    assert!(port > 0);

    let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    client
        .write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
        .unwrap();
    client.flush().unwrap();
    client.shutdown(Shutdown::Write).unwrap();

    let mut resp = Vec::new();
    client.read_to_end(&mut resp).unwrap();
    assert_eq!(resp, b"HTTP/1.1 200 Connection Established\r\n\r\n");

    server.join().unwrap();
    forwarder.stop();
}

/// Wrapper around `TcpStream` simulating Firecracker's `virtio-vsock` CSM behavior where a
/// one-way guest `SHUT_WR` (`VSOCK_FLAGS_SHUTDOWN_SEND`) is not forwarded to the host Unix
/// socket until the stream is closed or shut down in both directions.
struct NoHalfCloseHostStream {
    inner: TcpStream,
}

impl Read for NoHalfCloseHostStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for NoHalfCloseHostStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl HostStream for NoHalfCloseHostStream {
    fn try_clone_stream(&self) -> io::Result<Box<dyn HostStream>> {
        Ok(Box::new(Self {
            inner: self.inner.try_clone()?,
        }))
    }

    fn shutdown_write(&self) -> io::Result<()> {
        // Intentionally ignore one-way SHUT_WR (matching Firecracker v1.10.1 vsock CSM).
        Ok(())
    }

    fn shutdown_both(&self) -> io::Result<()> {
        self.inner.shutdown(Shutdown::Both)
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(timeout)
    }
}

struct NoHalfCloseTransport {
    addr: SocketAddr,
}

impl HostTransport for NoHalfCloseTransport {
    fn connect_port(&self, port: u32) -> Result<Box<dyn HostStream>, SupervisorError> {
        assert_eq!(port, PORT_EGRESS_PROXY);
        let stream = TcpStream::connect(self.addr)?;
        let _ = stream.set_nodelay(true);
        Ok(Box::new(NoHalfCloseHostStream { inner: stream }))
    }
}

#[test]
fn loopback_proxy_closes_host_stream_after_client_close_even_when_transport_ignores_shut_wr() {
    let host_5002 = TcpListener::bind("127.0.0.1:0").unwrap();
    let host_addr = host_5002.local_addr().unwrap();
    let (eof_tx, eof_rx) = mpsc::channel();

    // Mock keep-alive host proxy: reads one request, replies, then waits for EOF (next request).
    let server = thread::spawn(move || {
        let (mut conn, _) = host_5002.accept().unwrap();
        let mut req = [0_u8; 4];
        conn.read_exact(&mut req).unwrap();
        assert_eq!(&req, b"PING");
        conn.write_all(b"PONG").unwrap();
        conn.flush().unwrap();

        // Wait for EOF as the keep-alive host proxy would before closing its connection permit.
        let mut trailing = [0_u8; 16];
        let res = conn.read(&mut trailing);
        let _ = eof_tx.send(res.map_err(|e| e.kind()));
    });

    let transport = Arc::new(NoHalfCloseTransport { addr: host_addr });
    let mut forwarder = LoopbackProxyForwarder::start(transport).unwrap();
    let port = forwarder.port();

    let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    client.write_all(b"PING").unwrap();
    client.flush().unwrap();
    let mut resp = [0_u8; 4];
    client.read_exact(&mut resp).unwrap();
    assert_eq!(&resp, b"PONG");
    // Client closes its TCP socket (like Node.js undici destroying a keep-alive/canceled socket).
    drop(client);

    // Host proxy MUST observe EOF (or reset) promptly instead of deadlocking forever.
    let host_eof = eof_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("host stream deadlocked waiting for EOF after guest client closed");
    assert!(
        matches!(host_eof, Ok(0) | Err(_)),
        "expected EOF or closed socket, got {host_eof:?}"
    );

    server.join().unwrap();
    forwarder.stop();
}
