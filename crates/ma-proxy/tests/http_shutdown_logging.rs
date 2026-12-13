use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Incoming};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use ma_core::domain::{SecretBytes, SecretMeta};
use ma_core::ids::{FlowRunId, InvocationId};
use ma_core::traits::{AsyncStream, AuditStore, SecretError, SecretProvider};
use ma_proxy::ProxyError;
use ma_proxy::audit::SqliteAuditStore;
use ma_proxy::ca::SandboxCa;
use ma_proxy::policy::{CredentialBinding, EffectiveEgressPolicy};
use ma_proxy::proxy::{CredentialProxy, CredentialProxyConfig};
use ma_proxy::ssrf::{Dialer, ProductionSsrfDialer};
use ma_secrets::SentinelToken;
use parking_lot::{Mutex, RwLock};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::TcpListener;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

#[derive(Debug, Clone)]
struct CapturedEvent {
    level: Level,
    message: String,
    fields: BTreeMap<String, String>,
}

#[derive(Clone, Default)]
struct LogCapture {
    events: Arc<Mutex<Vec<CapturedEvent>>>,
}

impl LogCapture {
    fn events(&self) -> Vec<CapturedEvent> {
        self.events.lock().clone()
    }

    fn clear(&self) {
        self.events.lock().clear();
    }

    fn has_debug_or_higher(&self, message_substr: &str) -> bool {
        self.events().iter().any(|ev| {
            ev.level <= Level::DEBUG
                && (ev.message.contains(message_substr)
                    || ev.fields.values().any(|val| val.contains(message_substr)))
        })
    }

    fn find_error_event(&self, message_substr: &str) -> Option<CapturedEvent> {
        self.events().into_iter().find(|ev| {
            ev.level <= Level::DEBUG
                && ev.message.contains(message_substr)
                && (ev.fields.contains_key("error") || ev.fields.contains_key("err"))
        })
    }
}

#[derive(Default)]
struct EventVisitor {
    message: String,
    fields: BTreeMap<String, String>,
}

impl Visit for EventVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let rendered = format!("{value:?}");
        if field.name() == "message" {
            rendered.trim_matches('"').clone_into(&mut self.message);
        } else {
            self.fields.insert(field.name().to_owned(), rendered);
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            value.clone_into(&mut self.message);
        } else {
            self.fields
                .insert(field.name().to_owned(), value.to_owned());
        }
    }
}

impl Subscriber for LogCapture {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut visitor = EventVisitor::default();
        event.record(&mut visitor);
        self.events.lock().push(CapturedEvent {
            level: *event.metadata().level(),
            message: visitor.message,
            fields: visitor.fields,
        });
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

struct ClientShutdownHook {
    inner: DuplexStream,
    on_shutdown_write: Arc<AtomicBool>,
    on_shutdown_eof: Arc<AtomicBool>,
}

impl AsyncRead for ClientShutdownHook {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ClientShutdownHook {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.on_shutdown_write.store(true, Ordering::Release);
        self.on_shutdown_eof.store(true, Ordering::Release);
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct ShutdownFailStream {
    inner: DuplexStream,
    fail_write: Arc<AtomicBool>,
    fail_shutdown: Arc<AtomicBool>,
}

impl ShutdownFailStream {
    fn new(
        inner: DuplexStream,
        fail_write: Arc<AtomicBool>,
        fail_shutdown: Arc<AtomicBool>,
    ) -> Self {
        Self {
            inner,
            fail_write,
            fail_shutdown,
        }
    }
}

impl AsyncRead for ShutdownFailStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ShutdownFailStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.fail_write.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::BrokenPipe,
                "peer closed both halves",
            )));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.fail_write.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::BrokenPipe,
                "peer closed both halves",
            )));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.fail_shutdown.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::BrokenPipe,
                "peer closed both halves",
            )));
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Default)]
struct InMemorySecretProvider {
    map: RwLock<BTreeMap<String, SecretBytes>>,
}

impl InMemorySecretProvider {
    fn with_secret(name: &str, value: &str) -> Self {
        let mut map = BTreeMap::new();
        map.insert(name.to_owned(), SecretBytes::new(value.as_bytes().to_vec()));
        Self {
            map: RwLock::new(map),
        }
    }
}

#[async_trait]
impl SecretProvider for InMemorySecretProvider {
    async fn get_secret(&self, name: &str) -> Result<Option<SecretBytes>, SecretError> {
        Ok(self.map.read().get(name).cloned())
    }

    async fn list_metadata(&self) -> Result<Vec<SecretMeta>, SecretError> {
        Ok(self
            .map
            .read()
            .keys()
            .map(|k| SecretMeta {
                name: k.clone(),
                updated_at: None,
            })
            .collect())
    }

    async fn set_secret(&self, name: &str, value: SecretBytes) -> Result<(), SecretError> {
        self.map.write().insert(name.to_owned(), value);
        Ok(())
    }

    async fn delete_secret(&self, name: &str) -> Result<(), SecretError> {
        self.map.write().remove(name);
        Ok(())
    }

    async fn reload(&self) -> Result<(), SecretError> {
        Ok(())
    }
}

struct TcpAddrDialer(SocketAddr);

#[async_trait]
impl Dialer for TcpAddrDialer {
    async fn connect(&self, _host: &str, _port: u16) -> Result<Box<dyn AsyncStream>, ProxyError> {
        let stream = tokio::net::TcpStream::connect(self.0).await?;
        Ok(Box::new(stream))
    }
}

struct ScriptedDialer {
    response_bytes: Vec<u8>,
    fail_shutdown_after_write: bool,
}

#[async_trait]
impl Dialer for ScriptedDialer {
    async fn connect(&self, _host: &str, _port: u16) -> Result<Box<dyn AsyncStream>, ProxyError> {
        let (proxy_end, mut upstream_end) = tokio::io::duplex(64 * 1024);
        let fail_write = Arc::new(AtomicBool::new(false));
        let fail_shutdown = Arc::new(AtomicBool::new(self.fail_shutdown_after_write));
        let response_bytes = self.response_bytes.clone();

        tokio::spawn(async move {
            let mut req_buf = Vec::new();
            let mut byte = [0_u8; 1];
            while !req_buf.ends_with(b"\r\n\r\n") {
                match upstream_end.read(&mut byte).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => req_buf.push(byte[0]),
                }
            }
            let _ = upstream_end.write_all(&response_bytes).await;
            let _ = upstream_end.flush().await;
            drop(upstream_end);
        });

        Ok(Box::new(ShutdownFailStream::new(
            proxy_end,
            fail_write,
            fail_shutdown,
        )))
    }
}

fn tls_client_config_trusting_pem(ca_pem: &[u8]) -> Arc<ClientConfig> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = RootCertStore::empty();
    let mut reader = io::Cursor::new(ca_pem);
    for cert in rustls_pemfile::certs(&mut reader) {
        roots.add(cert.expect("parse CA cert")).expect("add root");
    }
    let mut cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

async fn spawn_https_server<F, Fut, B>(host: &str, handler: F) -> (SocketAddr, Vec<u8>)
where
    F: Fn(hyper::Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<B>> + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let ca = SandboxCa::generate().expect("generate test server CA");
    let ca_pem = ca.ca_pem().to_vec();
    let server_cfg = ca.server_config_for_host(host).expect("server config");
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let _ = server_http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(tls),
                        service_fn(move |req| {
                            let h = Arc::clone(&handler);
                            async move { Ok::<_, std::convert::Infallible>(h(req).await) }
                        }),
                    )
                    .await;
            });
        }
    });

    (addr, ca_pem)
}

async fn read_http_response_head(stream: &mut (impl AsyncRead + Unpin)) -> String {
    let mut buf = Vec::new();
    let mut byte = [0_u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        let n = stream.read(&mut byte).await.expect("read response header");
        assert!(n > 0, "unexpected EOF reading HTTP response header");
        buf.push(byte[0]);
    }
    String::from_utf8(buf).expect("UTF-8 response header")
}

async fn wait_for_active_connections(proxy: &CredentialProxy, target: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while proxy.counters_snapshot().active_connections != target {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for active_connections == {target}, got {}",
            proxy.counters_snapshot().active_connections
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn port_5002_handle_stream_suppresses_benign_shutdown_and_logs_errors() {
    let capture = LogCapture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());

    let tmp = TempDir::new().expect("tempdir");
    let audit = Arc::new(SqliteAuditStore::open(tmp.path().join("telemetry")).expect("audit"));
    let policy = EffectiveEgressPolicy::builder()
        .allow_domains(["allowed.example"])
        .build()
        .expect("policy");
    let proxy = CredentialProxy::new(CredentialProxyConfig {
        flow_run_id: FlowRunId::new(),
        invocation_id: InvocationId::new(),
        policy,
        secrets: Arc::new(InMemorySecretProvider::default()),
        dialer: Arc::new(ProductionSsrfDialer::new()),
        audit_store: Arc::clone(&audit) as Arc<dyn AuditStore>,
        state_store: None,
        upstream_tls_config: None,
    })
    .expect("construct proxy");

    // 1. Benign shutdown after completed Port 5002 HTTP/1.1 exchange must not emit any log line.
    let (client_io, host_io) = tokio::io::duplex(64 * 1024);
    let fail_write = Arc::new(AtomicBool::new(false));
    let fail_shutdown = Arc::new(AtomicBool::new(false));
    let wrapped_host =
        ShutdownFailStream::new(host_io, Arc::clone(&fail_write), Arc::clone(&fail_shutdown));
    let handle = tokio::spawn({
        let proxy = proxy.clone();
        async move { proxy.handle_stream(Box::new(wrapped_host)).await }
    });

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
        .await
        .expect("HTTP handshake");
    let conn_task = tokio::spawn(conn);
    let req = hyper::Request::builder()
        .method(http::Method::GET)
        .uri("http://blocked.example/")
        .header("host", "blocked.example")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.expect("HTTP request");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let _ = resp.into_body().collect().await.expect("read body");

    fail_shutdown.store(true, Ordering::Release);
    drop(sender);
    let _ = conn_task.await;
    handle.await.expect("join").expect("handle_stream");

    assert!(
        !capture.has_debug_or_higher("Port 5002 proxy HTTP connection ended"),
        "benign shutdown must not log: {:?}",
        capture.events()
    );
    assert!(
        !capture.has_debug_or_higher("error shutting down connection"),
        "benign shutdown error must be suppressed: {:?}",
        capture.events()
    );

    // 2. Malformed HTTP on Port 5002 must still log at debug with the error field.
    capture.clear();
    let (mut client_io, host_io) = tokio::io::duplex(64 * 1024);
    let handle = tokio::spawn({
        let proxy = proxy.clone();
        async move { proxy.handle_stream(Box::new(host_io)).await }
    });
    client_io
        .write_all(b"NOT_HTTP\r\n\r\n")
        .await
        .expect("write bad bytes");
    drop(client_io);
    handle.await.expect("join").expect("handle_stream");

    assert!(
        capture
            .find_error_event("Port 5002 proxy HTTP connection ended")
            .is_some(),
        "genuine HTTP parse failure must still log with error field: {:?}",
        capture.events()
    );
}

async fn open_mitm_tls(
    proxy: &CredentialProxy,
    host_stream: Box<dyn AsyncStream>,
    mut client_io: DuplexStream,
    client_tls_cfg: &Arc<ClientConfig>,
    on_shutdown_eof: Arc<AtomicBool>,
) -> (
    tokio::task::JoinHandle<Result<(), ProxyError>>,
    tokio_rustls::client::TlsStream<ClientShutdownHook>,
) {
    let handle = tokio::spawn({
        let proxy = proxy.clone();
        async move { proxy.handle_stream(host_stream).await }
    });

    client_io
        .write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
        .await
        .expect("write CONNECT");
    let connect_head = read_http_response_head(&mut client_io).await;
    assert!(connect_head.starts_with("HTTP/1.1 200"));

    let server_name = ServerName::try_from("api.anthropic.com".to_owned()).unwrap();
    let hooked_client = ClientShutdownHook {
        inner: client_io,
        on_shutdown_write: Arc::new(AtomicBool::new(false)),
        on_shutdown_eof,
    };
    let tls = TlsConnector::from(Arc::clone(client_tls_cfg))
        .connect(server_name, hooked_client)
        .await
        .expect("guest TLS handshake");
    (handle, tls)
}

fn build_mitm_test_proxy(
    llm_addr: SocketAddr,
    llm_ca_pem: &[u8],
    audit: Arc<SqliteAuditStore>,
) -> (CredentialProxy, SentinelToken) {
    let sentinel = SentinelToken::generate();
    let policy = EffectiveEgressPolicy::builder()
        .credential(CredentialBinding {
            sentinel: sentinel.clone(),
            secret_name: "anthropic_api_key".to_owned(),
            allowed_hosts: vec!["api.anthropic.com".to_owned()],
            header: Some("x-api-key".to_owned()),
            prefix: None,
        })
        .build()
        .expect("policy");
    let proxy = CredentialProxy::new(CredentialProxyConfig {
        flow_run_id: FlowRunId::new(),
        invocation_id: InvocationId::new(),
        policy,
        secrets: Arc::new(InMemorySecretProvider::with_secret(
            "anthropic_api_key",
            "sk-real-secret",
        )),
        dialer: Arc::new(TcpAddrDialer(llm_addr)),
        audit_store: audit as Arc<dyn AuditStore>,
        state_store: None,
        upstream_tls_config: Some(tls_client_config_trusting_pem(llm_ca_pem)),
    })
    .expect("construct proxy");
    (proxy, sentinel)
}

#[tokio::test(flavor = "current_thread")]
async fn selective_mitm_suppresses_benign_tls_shutdown_and_logs_errors() {
    let capture = LogCapture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());

    let (llm_addr, llm_ca_pem) = spawn_https_server("api.anthropic.com", |_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(b"ok")))
            .unwrap()
    })
    .await;

    let tmp = TempDir::new().expect("tempdir");
    let audit = Arc::new(SqliteAuditStore::open(tmp.path().join("telemetry")).expect("audit"));
    let (proxy, sentinel) = build_mitm_test_proxy(llm_addr, &llm_ca_pem, audit);
    let client_tls_cfg = tls_client_config_trusting_pem(proxy.ca_pem().expect("proxy CA"));

    // 1. Reproduce post-response guest shutdown_both() over Selective-MITM TLS.
    let (client_io, host_io) = tokio::io::duplex(64 * 1024);
    let fail_write = Arc::new(AtomicBool::new(false));
    let fail_shutdown = Arc::new(AtomicBool::new(false));
    let wrapped_host =
        ShutdownFailStream::new(host_io, Arc::clone(&fail_write), Arc::clone(&fail_shutdown));
    let (handle, tls) = open_mitm_tls(
        &proxy,
        Box::new(wrapped_host),
        client_io,
        &client_tls_cfg,
        Arc::clone(&fail_shutdown),
    )
    .await;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .expect("HTTP handshake");
    let conn_task = tokio::spawn(conn);

    let req = hyper::Request::builder()
        .method(http::Method::GET)
        .uri("/v1/models")
        .header("host", "api.anthropic.com")
        .header("x-api-key", sentinel.expose_str())
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.expect("HTTPS request");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    assert_eq!(body.as_ref(), b"ok");

    // Dropping `sender` causes hyper client to call `TlsStream::poll_shutdown`, which sends
    // `close_notify` and triggers `fail_shutdown` on the host side.
    drop(sender);
    let _ = conn_task.await;
    handle.await.expect("join").expect("handle_stream");
    wait_for_active_connections(&proxy, 0).await;

    assert!(
        !capture.has_debug_or_higher("MITM HTTP connection closed"),
        "benign MITM TLS shutdown must not log: {:?}",
        capture.events()
    );
    assert!(
        !capture.has_debug_or_higher("error shutting down connection"),
        "benign MITM TLS shutdown error must be suppressed: {:?}",
        capture.events()
    );

    // 2. Genuine malformed HTTP inside Selective-MITM tunnel must still log with error.
    capture.clear();
    let (client_io, host_io) = tokio::io::duplex(64 * 1024);
    let (handle, mut tls) = open_mitm_tls(
        &proxy,
        Box::new(host_io),
        client_io,
        &client_tls_cfg,
        Arc::new(AtomicBool::new(false)),
    )
    .await;
    tls.write_all(b"BAD_HTTP\r\n\r\n")
        .await
        .expect("write bad HTTP inside TLS");
    tls.flush().await.expect("flush bad HTTP");
    let mut resp_buf = Vec::new();
    let _ = tls.read_to_end(&mut resp_buf).await;
    drop(tls);
    handle.await.expect("join").expect("handle_stream");
    wait_for_active_connections(&proxy, 0).await;

    assert!(
        capture
            .find_error_event("MITM HTTP connection closed")
            .is_some(),
        "genuine MITM HTTP failure must still log with error field: {:?}",
        capture.events()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn upstream_http_client_suppresses_benign_shutdown_and_logs_errors() {
    let capture = LogCapture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());

    let tmp = TempDir::new().expect("tempdir");
    let audit = Arc::new(SqliteAuditStore::open(tmp.path().join("telemetry")).expect("audit"));

    // 1. Benign upstream poll_shutdown failure after valid response + Connection: close.
    let policy = EffectiveEgressPolicy::builder()
        .allow_domains(["upstream.example:80"])
        .allow_plaintext_http(true)
        .build()
        .expect("policy");
    let proxy = CredentialProxy::new(CredentialProxyConfig {
        flow_run_id: FlowRunId::new(),
        invocation_id: InvocationId::new(),
        policy: policy.clone(),
        secrets: Arc::new(InMemorySecretProvider::default()),
        dialer: Arc::new(ScriptedDialer {
            response_bytes: b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                .to_vec(),
            fail_shutdown_after_write: true,
        }),
        audit_store: Arc::clone(&audit) as Arc<dyn AuditStore>,
        state_store: None,
        upstream_tls_config: None,
    })
    .expect("construct proxy");

    let (mut client_io, host_io) = tokio::io::duplex(64 * 1024);
    let handle = tokio::spawn({
        let proxy = proxy.clone();
        async move { proxy.handle_stream(Box::new(host_io)).await }
    });
    client_io
        .write_all(b"GET http://upstream.example/ping HTTP/1.1\r\nHost: upstream.example\r\nConnection: close\r\n\r\n")
        .await
        .expect("write request");
    let head = read_http_response_head(&mut client_io).await;
    assert!(head.starts_with("HTTP/1.1 200"));
    let mut body = Vec::new();
    client_io.read_to_end(&mut body).await.expect("read body");
    assert_eq!(body, b"ok");
    drop(client_io);
    handle.await.expect("join").expect("handle_stream");
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;

    assert!(
        !capture.has_debug_or_higher("upstream HTTP client connection ended"),
        "benign upstream shutdown must not log: {:?}",
        capture.events()
    );
    assert!(
        !capture.has_debug_or_higher("error shutting down connection"),
        "benign upstream shutdown error must be suppressed: {:?}",
        capture.events()
    );

    // 2. Genuine upstream write failure while streaming a request body after early 200 OK headers
    //    must still log with the error field.
    capture.clear();
    let bad_proxy = CredentialProxy::new(CredentialProxyConfig {
        flow_run_id: FlowRunId::new(),
        invocation_id: InvocationId::new(),
        policy,
        secrets: Arc::new(InMemorySecretProvider::default()),
        dialer: Arc::new(ScriptedDialer {
            response_bytes: b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
            fail_shutdown_after_write: false,
        }),
        audit_store: Arc::clone(&audit) as Arc<dyn AuditStore>,
        state_store: None,
        upstream_tls_config: None,
    })
    .expect("construct bad proxy");

    let (mut client_io, host_io) = tokio::io::duplex(64 * 1024);
    let handle = tokio::spawn(async move { bad_proxy.handle_stream(Box::new(host_io)).await });
    client_io
        .write_all(b"POST http://upstream.example/upload HTTP/1.1\r\nHost: upstream.example\r\nContent-Length: 16\r\nConnection: close\r\n\r\n")
        .await
        .expect("write request headers");
    let head = read_http_response_head(&mut client_io).await;
    assert!(head.starts_with("HTTP/1.1 200"));
    let _ = client_io.write_all(b"0123456789abcdef").await;
    let mut body = Vec::new();
    let _ = client_io.read_to_end(&mut body).await;
    drop(client_io);
    handle.await.expect("join").expect("handle_stream");
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;

    assert!(
        capture
            .find_error_event("upstream HTTP client connection ended")
            .is_some(),
        "genuine upstream HTTP failure must still log with error field: {:?}",
        capture.events()
    );
}
