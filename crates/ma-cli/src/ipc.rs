//! Local Operator IPC transport (`runtime.sock` UDS on Unix; loopback rendezvous file on Windows).

#[cfg(windows)]
use std::fmt::{self, Debug, Formatter};
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(windows)]
use anyhow::anyhow;
use anyhow::{Context, Result};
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
use tokio_util::sync::CancellationToken;
use tower::Service;

#[cfg(windows)]
const LOCAL_TOKEN_HEADER: &str = "x-ma-local-token";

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
/// On Unix, binds a real `AF_UNIX` stream socket with `0600` permissions and attaches peer UID
/// via `SO_PEERCRED` / `LOCAL_PEERCRED`. On Windows, binds `127.0.0.1:0` and atomically writes
/// a JSON rendezvous descriptor with a per-daemon random token to `sock_path`.
///
/// # Errors
///
/// Returns an error if the parent directory cannot be created or the local listener fails to bind.
pub async fn bind_local_ipc(
    sock_path: PathBuf,
    app: Router,
    shutdown: CancellationToken,
) -> Result<tokio::task::JoinHandle<Result<()>>> {
    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed creating IPC directory '{}'", parent.display()))?;
    }

    #[cfg(unix)]
    {
        bind_unix_ipc(sock_path, app, shutdown)
    }

    #[cfg(windows)]
    {
        bind_windows_ipc(sock_path, app, shutdown).await
    }
}

#[cfg(unix)]
fn bind_unix_ipc(
    sock_path: PathBuf,
    app: Router,
    shutdown: CancellationToken,
) -> Result<tokio::task::JoinHandle<Result<()>>> {
    use std::os::unix::fs::PermissionsExt;

    if sock_path.exists() {
        let _ = fs::remove_file(&sock_path);
    }
    let listener = tokio::net::UnixListener::bind(&sock_path)
        .with_context(|| format!("failed binding Unix socket '{}'", sock_path.display()))?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).with_context(|| {
        format!(
            "failed setting 0600 permissions on '{}'",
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
                            tracing::warn!(%err, "Unix IPC accept failed");
                            continue;
                        }
                    };
                    let uid = stream.peer_cred().ok().map(|cred| cred.uid());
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
        let _ = fs::remove_file(&sock_path);
        Ok(())
    });

    Ok(handle)
}

#[cfg(windows)]
async fn bind_windows_ipc(
    sock_path: PathBuf,
    app: Router,
    shutdown: CancellationToken,
) -> Result<tokio::task::JoinHandle<Result<()>>> {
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
                                let provided = req
                                    .headers()
                                    .get(LOCAL_TOKEN_HEADER)
                                    .and_then(|v| v.to_str().ok());
                                if provided != Some(expected.as_str()) {
                                    let problem = crate::problem::ProblemDetails::bad_request(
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
        let _ = fs::remove_file(&sock_path);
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
    /// Returns an error if the daemon socket cannot be reached or HTTP transport fails.
    pub async fn request(
        &self,
        method: Method,
        path_and_query: &str,
        json_body: Option<&serde_json::Value>,
    ) -> Result<IpcResponse> {
        let body_bytes = match json_body {
            Some(val) => Bytes::from(serde_json::to_vec(val)?),
            None => Bytes::new(),
        };

        #[cfg(unix)]
        {
            self.request_unix(method, path_and_query, body_bytes).await
        }

        #[cfg(windows)]
        {
            self.request_windows(method, path_and_query, body_bytes)
                .await
        }
    }

    #[cfg(unix)]
    async fn request_unix(
        &self,
        method: Method,
        path_and_query: &str,
        body_bytes: Bytes,
    ) -> Result<IpcResponse> {
        let stream = tokio::net::UnixStream::connect(&self.sock_path)
            .await
            .with_context(|| {
                format!(
                    "failed connecting to daemon socket '{}'",
                    self.sock_path.display()
                )
            })?;
        let io = TokioIo::new(stream);
        let (mut sender, conn) = client_http1::handshake(io).await?;
        tokio::spawn(async move {
            if let Err(err) = conn.await {
                tracing::debug!(%err, "Unix IPC client connection closed");
            }
        });

        let mut builder = Request::builder()
            .method(method)
            .uri(path_and_query)
            .header(header::HOST, "localhost");
        if !body_bytes.is_empty() {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        let req = builder.body(Full::new(body_bytes))?;
        let resp = sender.send_request(req).await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = resp.into_body().collect().await?.to_bytes();
        Ok(IpcResponse {
            status,
            headers,
            body,
        })
    }

    #[cfg(windows)]
    async fn request_windows(
        &self,
        method: Method,
        path_and_query: &str,
        body_bytes: Bytes,
    ) -> Result<IpcResponse> {
        let raw = fs::read(&self.sock_path).with_context(|| {
            format!(
                "failed reading daemon IPC rendezvous file '{}'; is `micro-agents daemon` running?",
                self.sock_path.display()
            )
        })?;
        let rendezvous: WindowsRendezvous = serde_json::from_slice(&raw)
            .map_err(|err| anyhow!("corrupt local IPC rendezvous file: {err}"))?;

        let stream = tokio::net::TcpStream::connect(&rendezvous.addr)
            .await
            .with_context(|| format!("failed connecting to local daemon at {}", rendezvous.addr))?;
        let io = TokioIo::new(stream);
        let (mut sender, conn) = client_http1::handshake(io).await?;
        tokio::spawn(async move {
            if let Err(err) = conn.await {
                tracing::debug!(%err, "Windows IPC client connection closed");
            }
        });

        let mut builder = Request::builder()
            .method(method)
            .uri(path_and_query)
            .header(header::HOST, "localhost")
            .header(LOCAL_TOKEN_HEADER, rendezvous.token);
        if !body_bytes.is_empty() {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        let req = builder.body(Full::new(body_bytes))?;
        let resp = sender.send_request(req).await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = resp.into_body().collect().await?.to_bytes();
        Ok(IpcResponse {
            status,
            headers,
            body,
        })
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
