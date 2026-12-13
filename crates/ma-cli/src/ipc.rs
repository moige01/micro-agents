//! Local Operator IPC transport (`runtime.sock` Unix domain socket).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use axum::Router;
use axum::body::Body;
use bytes::Bytes;
use http::{HeaderMap, Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1 as client_http1;
use hyper::server::conn::http1 as server_http1;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;
use tower::Service;

use crate::server::auth::IDEMPOTENCY_KEY_HEADER;

/// Upper bound on connecting to the local daemon and finishing the HTTP/1.1 handshake.
///
/// The daemon runs on the same host, so a connect or handshake slower than this means it is
/// wedged; failing fast lets the CLI report "unreachable" (exit code `3`) instead of hanging.
pub const IPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Pause after a failed `accept()` before trying again.
///
/// Persistent failures such as `EMFILE` would otherwise spin a core and flood the log; 100 ms
/// keeps the listener responsive once descriptors free up.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

/// Peer identity extracted from local IPC credentials (`SO_PEERCRED` / `LOCAL_PEERCRED`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerIdentity {
    /// Effective OS user ID of the connected local client, when available.
    pub uid: Option<u32>,
}

/// Response returned by [`LocalIpcClient::request`].
#[derive(Debug, Clone)]
pub struct IpcResponse {
    /// HTTP status code.
    pub status: StatusCode,
    /// HTTP response headers.
    pub headers: HeaderMap,
    /// Raw HTTP response body bytes.
    pub body: Bytes,
}

/// Response returned by [`LocalIpcClient::request_streaming`] before its body has been read.
#[derive(Debug)]
pub struct IpcStreamResponse {
    /// HTTP status code.
    pub status: StatusCode,
    /// HTTP response headers.
    pub headers: HeaderMap,
    /// Response body, read frame by frame as the daemon sends it.
    pub body: hyper::body::Incoming,
}

/// Serves an [`axum::Router`] over `<runtime_dir>/run/runtime.sock` until `shutdown` triggers.
///
/// Binds an `AF_UNIX` stream socket with `0600` permissions inside a directory created as `0700`,
/// and only serves peers whose `SO_PEERCRED` / `LOCAL_PEERCRED` UID is the socket owner or root.
///
/// A socket left behind by a dead daemon is replaced; one that still answers is left alone and the
/// bind fails. On shutdown the path is removed only if it still belongs to this listener.
///
/// # Errors
///
/// Returns an error if another daemon is already listening on `sock_path`, the parent directory
/// cannot be created, or the local listener fails to bind.
pub async fn bind_local_ipc(
    sock_path: PathBuf,
    app: Router,
    shutdown: CancellationToken,
) -> Result<tokio::task::JoinHandle<Result<()>>> {
    if let Some(parent) = sock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        create_private_dir(parent)?;
    }

    bind_unix_ipc(sock_path, app, shutdown).await
}

fn create_private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("failed creating IPC directory '{}'", dir.display()))
}

/// Returns `true` when a local IPC peer may use the admin socket: the socket owner or root.
fn peer_is_authorized(peer_uid: Option<u32>, owner_uid: u32) -> bool {
    matches!(peer_uid, Some(uid) if uid == owner_uid || uid == 0)
}

/// Removes a leftover file at `sock_path` unless a live daemon still accepts connections on it.
///
/// A path that is not a socket cannot have a listener, so it is removed without probing: the
/// `connect` error for that case differs by OS (`ECONNREFUSED` on Linux, `ENOTSOCK` on macOS).
async fn clear_stale_unix_socket(sock_path: &Path) -> Result<()> {
    use std::os::unix::fs::FileTypeExt as _;

    match fs::symlink_metadata(sock_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Ok(meta) if !meta.file_type().is_socket() => {
            return fs::remove_file(sock_path).with_context(|| {
                format!(
                    "failed removing stale non-socket file at IPC path '{}'",
                    sock_path.display()
                )
            });
        }
        _ => {}
    }

    let probe = tokio::time::timeout(
        IPC_CONNECT_TIMEOUT,
        tokio::net::UnixStream::connect(sock_path),
    )
    .await;
    match probe {
        Ok(Ok(_live)) => bail!(
            "another micro-agents daemon is already listening on '{}'",
            sock_path.display()
        ),
        Ok(Err(err)) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(Err(err)) if err.kind() == std::io::ErrorKind::ConnectionRefused => {
            fs::remove_file(sock_path).with_context(|| {
                format!("failed removing stale IPC socket '{}'", sock_path.display())
            })
        }
        Ok(Err(err)) => Err(err).with_context(|| {
            format!(
                "failed probing existing IPC socket '{}'",
                sock_path.display()
            )
        }),
        Err(_elapsed) => bail!(
            "existing IPC socket '{}' did not accept a connection within {}s; another daemon may be wedged",
            sock_path.display(),
            IPC_CONNECT_TIMEOUT.as_secs()
        ),
    }
}

async fn bind_unix_ipc(
    sock_path: PathBuf,
    app: Router,
    shutdown: CancellationToken,
) -> Result<tokio::task::JoinHandle<Result<()>>> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    clear_stale_unix_socket(&sock_path).await?;
    let listener = tokio::net::UnixListener::bind(&sock_path)
        .with_context(|| format!("failed binding Unix socket '{}'", sock_path.display()))?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).with_context(|| {
        format!(
            "failed setting 0600 permissions on '{}'",
            sock_path.display()
        )
    })?;
    let bound = fs::symlink_metadata(&sock_path)
        .with_context(|| format!("failed inspecting Unix socket '{}'", sock_path.display()))?;
    let owner_uid = bound.uid();
    let bound_identity = (bound.dev(), bound.ino());

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                accepted = listener.accept() => {
                    let (stream, _addr) = match accepted {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::warn!(%err, "Unix IPC accept failed");
                            tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                            continue;
                        }
                    };
                    let uid = stream.peer_cred().ok().map(|cred| cred.uid());
                    if !peer_is_authorized(uid, owner_uid) {
                        tracing::warn!(
                            peer_uid = ?uid,
                            owner_uid,
                            "rejected local IPC connection from a different user"
                        );
                        continue;
                    }
                    let router = app.clone();
                    tokio::spawn(serve_unix_ipc_stream(stream, router, uid));
                }
            }
        }
        let still_ours = fs::symlink_metadata(&sock_path)
            .is_ok_and(|meta| (meta.dev(), meta.ino()) == bound_identity);
        if still_ours {
            let _ = fs::remove_file(&sock_path);
        }
        Ok(())
    });

    Ok(handle)
}

async fn serve_unix_ipc_stream<S>(stream: S, router: Router, uid: Option<u32>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let svc = hyper::service::service_fn(move |mut req: Request<hyper::body::Incoming>| {
        req.extensions_mut().insert(PeerIdentity { uid });
        let mut r = router.clone();
        async move {
            let (parts, body) = req.into_parts();
            let axum_req = Request::from_parts(parts, Body::new(body));
            r.call(axum_req).await
        }
    });
    if let Err(err) = server_http1::Builder::new().serve_connection(io, svc).await
        && !err.is_shutdown()
    {
        tracing::debug!(%err, "Unix IPC connection closed");
    }
}

/// Client for communicating with the local Operator API daemon over `runtime.sock`.
#[derive(Debug, Clone)]
pub struct LocalIpcClient {
    sock_path: PathBuf,
}

impl LocalIpcClient {
    /// Creates a new [`LocalIpcClient`] targeting `sock_path`.
    #[must_use]
    pub fn new(sock_path: impl AsRef<Path>) -> Self {
        Self {
            sock_path: sock_path.as_ref().to_path_buf(),
        }
    }

    /// Sends an HTTP/1.1 request to the local daemon and collects the full response.
    ///
    /// # Errors
    ///
    /// Returns an error if the daemon socket cannot be reached within [`IPC_CONNECT_TIMEOUT`] or
    /// HTTP transport fails.
    pub async fn request(
        &self,
        method: Method,
        path_and_query: &str,
        json_body: Option<&serde_json::Value>,
    ) -> Result<IpcResponse> {
        self.request_with_idempotency_key(method, path_and_query, json_body, None)
            .await
    }

    /// Sends a request carrying an optional `Idempotency-Key` header and collects the response.
    ///
    /// # Errors
    ///
    /// Returns an error if the daemon socket cannot be reached within [`IPC_CONNECT_TIMEOUT`] or
    /// HTTP transport fails.
    pub async fn request_with_idempotency_key(
        &self,
        method: Method,
        path_and_query: &str,
        json_body: Option<&serde_json::Value>,
        idempotency_key: Option<&str>,
    ) -> Result<IpcResponse> {
        let resp = self
            .request_streaming(method, path_and_query, json_body, idempotency_key)
            .await?;
        let body = resp.body.collect().await?.to_bytes();
        Ok(IpcResponse {
            status: resp.status,
            headers: resp.headers,
            body,
        })
    }

    /// Sends a request and returns once response headers arrive, leaving the body unread.
    ///
    /// # Errors
    ///
    /// Returns an error if the daemon socket cannot be reached within [`IPC_CONNECT_TIMEOUT`] or
    /// HTTP transport fails.
    pub async fn request_streaming(
        &self,
        method: Method,
        path_and_query: &str,
        json_body: Option<&serde_json::Value>,
        idempotency_key: Option<&str>,
    ) -> Result<IpcStreamResponse> {
        let body_bytes = match json_body {
            Some(val) => Bytes::from(serde_json::to_vec(val)?),
            None => Bytes::new(),
        };
        let mut sender = self.connect().await?;

        let mut builder = Request::builder()
            .method(method)
            .uri(path_and_query)
            .header(header::HOST, "localhost");
        if let Some(key) = idempotency_key {
            builder = builder.header(IDEMPOTENCY_KEY_HEADER, key);
        }
        if !body_bytes.is_empty() {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        let req = builder.body(Full::new(body_bytes))?;
        let resp = sender.send_request(req).await?;
        let (parts, body) = resp.into_parts();
        Ok(IpcStreamResponse {
            status: parts.status,
            headers: parts.headers,
            body,
        })
    }

    async fn connect(&self) -> Result<client_http1::SendRequest<Full<Bytes>>> {
        let stream = tokio::time::timeout(
            IPC_CONNECT_TIMEOUT,
            tokio::net::UnixStream::connect(&self.sock_path),
        )
        .await
        .map_err(|_elapsed| {
            anyhow!(
                "timed out after {}s connecting to daemon socket '{}'",
                IPC_CONNECT_TIMEOUT.as_secs(),
                self.sock_path.display()
            )
        })?
        .with_context(|| {
            format!(
                "failed connecting to daemon socket '{}'",
                self.sock_path.display()
            )
        })?;
        handshake(stream).await
    }
}

async fn handshake<S>(stream: S) -> Result<client_http1::SendRequest<Full<Bytes>>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, conn) = tokio::time::timeout(
        IPC_CONNECT_TIMEOUT,
        client_http1::handshake(TokioIo::new(stream)),
    )
    .await
    .map_err(|_elapsed| {
        anyhow!(
            "timed out after {}s completing the HTTP handshake with the local daemon",
            IPC_CONNECT_TIMEOUT.as_secs()
        )
    })??;
    tokio::spawn(async move {
        if let Err(err) = conn.await
            && !err.is_shutdown()
        {
            tracing::debug!(%err, "local IPC client connection closed");
        }
    });
    Ok(sender)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use axum::Router;
    use axum::routing::get;
    use bytes::Bytes;
    use http::{Method, Request, StatusCode};
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::TokioIo;
    use tokio::io::AsyncWriteExt;

    use super::{handshake, peer_is_authorized, serve_unix_ipc_stream};
    use crate::test_util::{LogCapture, ShutdownFailStream};

    #[test]
    fn only_the_socket_owner_or_root_may_use_the_admin_socket() {
        assert!(peer_is_authorized(Some(1000), 1000));
        assert!(peer_is_authorized(Some(0), 1000));
        assert!(!peer_is_authorized(Some(1001), 1000));
        assert!(!peer_is_authorized(None, 1000));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn unix_ipc_suppresses_benign_shutdown_and_logs_errors() {
        let capture = LogCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let router = Router::new().route("/ping", get(|| async { "pong" }));

        // 1. Benign shutdown after completed exchange must not log.
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let fail_shutdown = Arc::new(AtomicBool::new(false));
        let wrapped = ShutdownFailStream::new(server_io, Arc::clone(&fail_shutdown));
        let server_task = tokio::spawn(serve_unix_ipc_stream(wrapped, router.clone(), Some(1000)));

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
            .await
            .expect("handshake");
        let conn_task = tokio::spawn(conn);
        let req = Request::builder()
            .method(Method::GET)
            .uri("/ping")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.expect("send_request");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.expect("body").to_bytes();
        assert_eq!(body.as_ref(), b"pong");

        fail_shutdown.store(true, Ordering::Release);
        drop(sender);
        let _ = conn_task.await;
        server_task.await.expect("server join");

        assert!(
            !capture.has_debug_or_higher("Unix IPC connection closed"),
            "benign IPC shutdown must not log: {:?}",
            capture.events()
        );
        assert!(
            !capture.has_debug_or_higher("error shutting down connection"),
            "benign IPC shutdown error must be suppressed: {:?}",
            capture.events()
        );

        // 2. Malformed HTTP on Unix IPC must still log with err field.
        capture.clear();
        let (mut client_io, server_io) = tokio::io::duplex(16 * 1024);
        let server_task = tokio::spawn(serve_unix_ipc_stream(server_io, router, Some(1000)));
        client_io
            .write_all(b"BAD_IPC_HTTP\r\n\r\n")
            .await
            .expect("write bad HTTP");
        drop(client_io);
        server_task.await.expect("server join");

        assert!(
            capture
                .find_error_event("Unix IPC connection closed")
                .is_some(),
            "genuine IPC HTTP failure must still log with err field: {:?}",
            capture.events()
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn unix_ipc_client_suppresses_benign_shutdown_and_logs_errors() {
        use tokio::io::AsyncReadExt;

        let capture = LogCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());

        // 1. Benign shutdown on client IPC stream after completed exchange must not log.
        let (client_io, mut server_io) = tokio::io::duplex(16 * 1024);
        let fail_shutdown = Arc::new(AtomicBool::new(false));
        let wrapped = ShutdownFailStream::new(client_io, Arc::clone(&fail_shutdown));
        let mut sender = handshake(wrapped).await.expect("handshake");

        let server_task = tokio::spawn(async move {
            let mut req_buf = Vec::new();
            let mut byte = [0_u8; 1];
            while !req_buf.ends_with(b"\r\n\r\n") {
                if server_io.read(&mut byte).await.unwrap_or(0) == 0 {
                    return;
                }
                req_buf.push(byte[0]);
            }
            server_io
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            server_io.flush().await.unwrap();
        });

        fail_shutdown.store(true, Ordering::Release);
        let req = Request::builder()
            .method(Method::GET)
            .uri("/ping")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.expect("send_request");
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await.expect("body");
        drop(sender);
        server_task.await.expect("server join");
        tokio::task::yield_now().await;

        assert!(
            !capture.has_debug_or_higher("local IPC client connection closed"),
            "benign IPC client shutdown must not log: {:?}",
            capture.events()
        );

        // 2. Genuine write error while streaming request body after early 200 OK headers must log.
        capture.clear();
        let (client_io, mut server_io) = tokio::io::duplex(16 * 1024);
        let mut sender = handshake(client_io).await.expect("handshake");
        let server_task = tokio::spawn(async move {
            let mut req_buf = Vec::new();
            let mut byte = [0_u8; 1];
            while !req_buf.ends_with(b"\r\n\r\n") {
                if server_io.read(&mut byte).await.unwrap_or(0) == 0 {
                    return;
                }
                req_buf.push(byte[0]);
            }
            server_io
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            server_io.flush().await.unwrap();
            drop(server_io);
        });

        // Send a 64 KiB body (larger than the 16 KiB duplex buffer) so the server sends early
        // `200 OK` headers and drops the socket while the client connection task is still writing.
        let req = Request::builder()
            .method(Method::POST)
            .uri("/upload")
            .body(Full::new(Bytes::from(vec![b'x'; 64 * 1024])))
            .unwrap();
        let resp = sender.send_request(req).await.expect("early 200 OK");
        assert_eq!(resp.status(), StatusCode::OK);
        drop(sender);
        server_task.await.expect("server join");
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }

        assert!(
            capture
                .find_error_event("local IPC client connection closed")
                .is_some(),
            "genuine IPC client error must still log with err field: {:?}",
            capture.events()
        );
    }
}
