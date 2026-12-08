//! Local Operator IPC transport (`runtime.sock` UDS on Unix; loopback rendezvous file on Windows).

#[cfg(windows)]
use std::fmt::{self, Debug, Formatter};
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
#[cfg(windows)]
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;
use tower::Service;

use crate::server::auth::IDEMPOTENCY_KEY_HEADER;

/// Header carrying the per-daemon rendezvous token on the Windows loopback transport.
const LOCAL_TOKEN_HEADER: &str = "x-ma-local-token";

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

/// Peer identity extracted from local IPC credentials (`SO_PEERCRED` / `LOCAL_PEERCRED` on Unix).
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

#[cfg(windows)]
#[derive(Serialize, Deserialize)]
struct WindowsRendezvous {
    addr: String,
    token: String,
}

#[cfg(windows)]
impl Debug for WindowsRendezvous {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsRendezvous")
            .field("addr", &self.addr)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

/// Serves an [`axum::Router`] over `<runtime_dir>/run/runtime.sock` until `shutdown` triggers.
///
/// On Unix, binds a real `AF_UNIX` stream socket with `0600` permissions inside a directory
/// created as `0700`, and only serves peers whose `SO_PEERCRED` / `LOCAL_PEERCRED` UID is the
/// socket owner or root. On Windows, binds `127.0.0.1:0` and atomically writes a JSON rendezvous
/// descriptor with a per-daemon random token to `sock_path`.
///
/// A socket or rendezvous file left behind by a dead daemon is replaced; one that still answers
/// is left alone and the bind fails. On shutdown the path is removed only if it still belongs to
/// this listener.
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

    #[cfg(unix)]
    {
        bind_unix_ipc(sock_path, app, shutdown).await
    }

    #[cfg(windows)]
    {
        bind_windows_ipc(sock_path, app, shutdown).await
    }
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("failed creating IPC directory '{}'", dir.display()))
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)
        .with_context(|| format!("failed creating IPC directory '{}'", dir.display()))
}

/// Returns `true` when a local IPC peer may use the admin socket: the socket owner or root.
#[cfg(unix)]
fn peer_is_authorized(peer_uid: Option<u32>, owner_uid: u32) -> bool {
    matches!(peer_uid, Some(uid) if uid == owner_uid || uid == 0)
}

/// Removes a leftover file at `sock_path` unless a live daemon still accepts connections on it.
///
/// A path that is not a socket cannot have a listener, so it is removed without probing: the
/// `connect` error for that case differs by OS (`ECONNREFUSED` on Linux, `ENOTSOCK` on macOS).
#[cfg(unix)]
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

#[cfg(unix)]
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
                    tokio::spawn(async move {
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
                        if let Err(err) = server_http1::Builder::new().serve_connection(io, svc).await {
                            tracing::debug!(%err, "Unix IPC connection closed");
                        }
                    });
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

#[cfg(windows)]
fn read_rendezvous(sock_path: &Path) -> Result<Option<WindowsRendezvous>> {
    let raw = match fs::read(sock_path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed reading IPC rendezvous file '{}'",
                    sock_path.display()
                )
            });
        }
    };
    Ok(serde_json::from_slice(&raw).ok())
}

#[cfg(windows)]
async fn clear_stale_rendezvous(sock_path: &Path) -> Result<()> {
    let Some(existing) = read_rendezvous(sock_path)? else {
        return Ok(());
    };
    let probe = tokio::time::timeout(
        IPC_CONNECT_TIMEOUT,
        tokio::net::TcpStream::connect(&existing.addr),
    )
    .await;
    if matches!(probe, Ok(Ok(_))) {
        bail!(
            "another micro-agents daemon is already listening at {} (rendezvous file '{}'); stop it first, or delete the file if no daemon is running",
            existing.addr,
            sock_path.display()
        );
    }
    Ok(())
}

#[cfg(windows)]
async fn bind_windows_ipc(
    sock_path: PathBuf,
    app: Router,
    shutdown: CancellationToken,
) -> Result<tokio::task::JoinHandle<Result<()>>> {
    use subtle::ConstantTimeEq;

    clear_stale_rendezvous(&sock_path).await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .context("failed binding loopback TCP listener for Windows local IPC")?;
    let addr = listener.local_addr()?.to_string();

    let mut token_bytes = [0_u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut token_bytes);
    let expected_token = hex::encode(token_bytes);

    let rendezvous = WindowsRendezvous {
        addr,
        token: expected_token.clone(),
    };
    let tmp_path = sock_path.with_extension("sock.tmp");
    fs::write(&tmp_path, serde_json::to_vec(&rendezvous)?)
        .with_context(|| format!("failed writing rendezvous file '{}'", tmp_path.display()))?;
    fs::rename(&tmp_path, &sock_path).with_context(|| {
        format!(
            "failed publishing rendezvous file '{}'",
            sock_path.display()
        )
    })?;

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                accepted = listener.accept() => {
                    let (stream, _addr) = match accepted {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::warn!(%err, "Windows local IPC accept failed");
                            tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                            continue;
                        }
                    };
                    let router = app.clone();
                    let token = expected_token.clone();
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = hyper::service::service_fn(move |mut req: Request<hyper::body::Incoming>| {
                            let mut r = router.clone();
                            let expected = token.clone();
                            async move {
                                let authorized = req
                                    .headers()
                                    .get(LOCAL_TOKEN_HEADER)
                                    .is_some_and(|v| bool::from(v.as_bytes().ct_eq(expected.as_bytes())));
                                if !authorized {
                                    let problem = crate::problem::ProblemDetails::unauthorized(
                                        "missing or invalid local IPC rendezvous token",
                                    );
                                    return Ok::<_, std::convert::Infallible>(
                                        axum::response::IntoResponse::into_response(problem),
                                    );
                                }
                                req.extensions_mut().insert(PeerIdentity { uid: None });
                                let (parts, body) = req.into_parts();
                                let axum_req = Request::from_parts(parts, Body::new(body));
                                r.call(axum_req).await
                            }
                        });
                        if let Err(err) = server_http1::Builder::new().serve_connection(io, svc).await {
                            tracing::debug!(%err, "Windows local IPC connection closed");
                        }
                    });
                }
            }
        }
        let still_ours = read_rendezvous(&sock_path)
            .ok()
            .flatten()
            .is_some_and(|current| current.token == expected_token);
        if still_ours {
            let _ = fs::remove_file(&sock_path);
        }
        Ok(())
    });

    Ok(handle)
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
        let (mut sender, local_token) = self.connect().await?;

        let mut builder = Request::builder()
            .method(method)
            .uri(path_and_query)
            .header(header::HOST, "localhost");
        if let Some(token) = local_token {
            builder = builder.header(LOCAL_TOKEN_HEADER, token);
        }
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

    #[cfg(unix)]
    async fn connect(&self) -> Result<(client_http1::SendRequest<Full<Bytes>>, Option<String>)> {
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
        Ok((handshake(stream).await?, None))
    }

    #[cfg(windows)]
    async fn connect(&self) -> Result<(client_http1::SendRequest<Full<Bytes>>, Option<String>)> {
        let raw = fs::read(&self.sock_path).with_context(|| {
            format!(
                "failed reading daemon IPC rendezvous file '{}'; is `micro-agents daemon` running?",
                self.sock_path.display()
            )
        })?;
        let rendezvous: WindowsRendezvous = serde_json::from_slice(&raw)
            .map_err(|err| anyhow!("corrupt local IPC rendezvous file: {err}"))?;

        let stream = tokio::time::timeout(
            IPC_CONNECT_TIMEOUT,
            tokio::net::TcpStream::connect(&rendezvous.addr),
        )
        .await
        .map_err(|_elapsed| {
            anyhow!(
                "timed out after {}s connecting to local daemon at {}",
                IPC_CONNECT_TIMEOUT.as_secs(),
                rendezvous.addr
            )
        })?
        .with_context(|| format!("failed connecting to local daemon at {}", rendezvous.addr))?;
        Ok((handshake(stream).await?, Some(rendezvous.token)))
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
        if let Err(err) = conn.await {
            tracing::debug!(%err, "local IPC client connection closed");
        }
    });
    Ok(sender)
}

#[cfg(all(test, unix))]
mod unix_tests {
    use super::peer_is_authorized;

    #[test]
    fn only_the_socket_owner_or_root_may_use_the_admin_socket() {
        assert!(peer_is_authorized(Some(1000), 1000));
        assert!(peer_is_authorized(Some(0), 1000));
        assert!(!peer_is_authorized(Some(1001), 1000));
        assert!(!peer_is_authorized(None, 1000));
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::WindowsRendezvous;

    #[test]
    fn windows_rendezvous_debug_redacts_token() {
        let raw_token = "super_secret_rendezvous_token_987654";
        let rendezvous = WindowsRendezvous {
            addr: "127.0.0.1:4242".to_owned(),
            token: raw_token.to_owned(),
        };
        let rendered = format!("{rendezvous:?}");
        assert!(
            !rendered.contains(raw_token),
            "Debug must never leak raw rendezvous token: {rendered}"
        );
        assert!(rendered.contains("[REDACTED]"));
        assert!(rendered.contains("127.0.0.1:4242"));
    }
}
