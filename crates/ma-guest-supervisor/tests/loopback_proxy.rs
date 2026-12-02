use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

use ma_guest_supervisor::proxy::LoopbackProxyForwarder;
use ma_guest_supervisor::transport::TcpHostTransport;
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
