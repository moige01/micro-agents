use std::sync::Arc;

use ma_proxy::ca::SandboxCa;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[tokio::test]
async fn ephemeral_sandbox_ca_mints_cached_leaf_cert_verified_by_tls_client() {
    let ca = SandboxCa::generate().expect("generate ephemeral CA");
    let pem = std::str::from_utf8(ca.ca_pem()).expect("valid UTF-8 PEM");
    assert!(pem.contains("-----BEGIN CERTIFICATE-----"));
    assert!(!format!("{ca:?}").contains("PRIVATE KEY"));

    let leaf1 = ca
        .cert_for_host("api.anthropic.com")
        .expect("mint first leaf");
    let leaf2 = ca
        .cert_for_host("api.anthropic.com")
        .expect("cache hit leaf");
    assert!(Arc::ptr_eq(&leaf1, &leaf2));

    let server_cfg = ca
        .server_config_for_host("api.anthropic.com")
        .expect("server config");
    let acceptor = TlsAcceptor::from(server_cfg);

    let mut roots = RootCertStore::empty();
    let mut reader = std::io::Cursor::new(ca.ca_pem());
    for cert in rustls_pemfile::certs(&mut reader) {
        roots.add(cert.expect("parse CA cert")).expect("add root");
    }
    let client_cfg = Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let connector = TlsConnector::from(client_cfg);

    let (client_io, server_io) = tokio::io::duplex(4096);
    let server_task = tokio::spawn(async move {
        let mut tls = acceptor.accept(server_io).await.expect("server TLS accept");
        let mut buf = [0_u8; 4];
        tls.read_exact(&mut buf).await.expect("read ping");
        assert_eq!(&buf, b"ping");
        tls.write_all(b"pong").await.expect("write pong");
        tls.shutdown().await.expect("shutdown server");
    });

    let server_name = ServerName::try_from("api.anthropic.com".to_owned()).expect("server name");
    let mut client_tls = connector
        .connect(server_name, client_io)
        .await
        .expect("client TLS connect");
    client_tls.write_all(b"ping").await.expect("write ping");
    let mut resp = [0_u8; 4];
    client_tls.read_exact(&mut resp).await.expect("read pong");
    assert_eq!(&resp, b"pong");
    server_task.await.expect("server task");
}

#[tokio::test]
async fn extracts_sni_from_real_rustls_client_hello_and_rejects_non_tls() {
    let ca = SandboxCa::generate().expect("generate CA");
    let mut roots = RootCertStore::empty();
    let mut reader = std::io::Cursor::new(ca.ca_pem());
    for cert in rustls_pemfile::certs(&mut reader) {
        roots.add(cert.expect("parse CA cert")).expect("add root");
    }
    let client_cfg = Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let connector = TlsConnector::from(client_cfg);
    let (client_io, mut server_io) = tokio::io::duplex(4096);

    let server_name =
        ServerName::try_from("registry.npmjs.org".to_owned()).expect("valid server name");
    let client_task = tokio::spawn(async move {
        let _ = connector.connect(server_name, client_io).await;
    });

    let (raw, sni) = ma_proxy::sni::read_client_hello_and_sni(&mut server_io)
        .await
        .expect("read ClientHello");
    assert_ne!(raw.len(), 0);
    assert_eq!(sni.as_deref(), Some("registry.npmjs.org"));
    drop(server_io);
    let _ = client_task.await;

    let err = ma_proxy::sni::parse_client_hello_sni(b"GET / HTTP/1.1\r\n\r\n")
        .expect_err("plaintext HTTP must fail ClientHello parsing");
    assert!(err.is_tls());
}
