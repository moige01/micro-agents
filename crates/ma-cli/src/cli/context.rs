//! Named `--context` remote CLI profiles (`~/.config/micro-agents/cli.toml`),
//! unified UDS/HTTP client transport, TTY-aware `NO_COLOR` formatting, and semantic exit codes.

use std::collections::BTreeMap;
use std::env;
use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode, header};
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::{Host, Url};

use crate::ipc::{IpcResponse, LocalIpcClient};
use crate::problem::ProblemDetails;
use crate::server::auth::IDEMPOTENCY_KEY_HEADER;

/// Upper bound on opening the TCP/TLS connection to a remote Operator API.
///
/// Ten seconds tolerates a slow TLS handshake over a congested link while still reporting an
/// unreachable host (exit code `3`) promptly instead of hanging the terminal.
pub const REMOTE_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Upper bound on one bounded Operator API call: connect, send, wait, and read the body.
///
/// The slowest bounded call is an Action approval, which re-submits to the VCS provider under
/// that client's own 60 s request timeout; 120 s leaves margin for it. `micro-agents run` and
/// `logs -f` are exempt because the daemon answers a Flow Run only when it finishes and keeps a
/// log follow open for as long as the Invocation runs.
pub const CLI_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// Environment variable selecting a named `--context` from `cli.toml`.
pub const ENV_CLI_CONTEXT: &str = "MICRO_AGENTS_CONTEXT";

/// Environment variable overriding the path to `cli.toml`.
pub const ENV_CLI_CONFIG: &str = "MICRO_AGENTS_CLI_CONFIG";

/// Semantic exit codes returned by the `micro-agents` CLI (ADR-0009).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CliExitCode {
    /// Command completed successfully.
    Ok = 0,
    /// Operational, runtime, I/O, or server error (`5xx`).
    Operational = 1,
    /// CLI usage, argument parsing, or input/manifest validation error (`400`, `422`).
    Validation = 2,
    /// Daemon unreachable, missing IPC socket, network timeout, or not-ready (`503`).
    Unreachable = 3,
    /// Authentication, authorization, conflict, or security policy rejection (`401`, `403`, `409`).
    AuthOrPolicy = 4,
}

impl CliExitCode {
    /// Returns the numeric process exit code (`0`–`4`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// CLI error carrying a semantic [`CliExitCode`] (`1`–`4`) and human-readable diagnostic message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    code: CliExitCode,
    message: String,
    stdout: Option<String>,
}

impl CliError {
    /// Creates an operational error (exit code `1`).
    #[must_use]
    pub fn operational(msg: impl Into<String>) -> Self {
        Self {
            code: CliExitCode::Operational,
            message: msg.into(),
            stdout: None,
        }
    }

    /// Creates a validation or usage error (exit code `2`).
    #[must_use]
    pub fn validation(msg: impl Into<String>) -> Self {
        Self {
            code: CliExitCode::Validation,
            message: msg.into(),
            stdout: None,
        }
    }

    /// Creates an unreachable / not-ready error (exit code `3`).
    #[must_use]
    pub fn unreachable(msg: impl Into<String>) -> Self {
        Self {
            code: CliExitCode::Unreachable,
            message: msg.into(),
            stdout: None,
        }
    }

    /// Creates an auth, conflict, or policy rejection error (exit code `4`).
    #[must_use]
    pub fn auth_or_policy(msg: impl Into<String>) -> Self {
        Self {
            code: CliExitCode::AuthOrPolicy,
            message: msg.into(),
            stdout: None,
        }
    }

    /// Attaches a formatted stdout payload (for example structured `--json` diagnostic output from
    /// `micro-agents doctor`) that should be printed to stdout before exiting non-zero.
    #[must_use]
    pub fn with_stdout(mut self, payload: impl Into<String>) -> Self {
        self.stdout = Some(payload.into());
        self
    }

    /// Returns the optional formatted stdout payload attached to this error.
    #[must_use]
    pub fn stdout(&self) -> Option<&str> {
        self.stdout.as_deref()
    }

    /// Maps an HTTP error status and optional RFC 9457 `ProblemDetails` body into a [`CliError`].
    #[must_use]
    pub fn from_http_status(status: StatusCode, body: &[u8]) -> Self {
        let message = if let Ok(problem) = serde_json::from_slice::<ProblemDetails>(body) {
            format!(
                "API error {} ({}): {}",
                problem.status, problem.title, problem.detail
            )
        } else {
            format!(
                "API error {}: {}",
                status.as_u16(),
                String::from_utf8_lossy(body)
            )
        };

        let code = match status {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::CONFLICT => {
                CliExitCode::AuthOrPolicy
            }
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => CliExitCode::Validation,
            StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT => {
                CliExitCode::Unreachable
            }
            _ => CliExitCode::Operational,
        };
        Self {
            code,
            message,
            stdout: None,
        }
    }

    /// Returns the semantic exit code associated with this error.
    #[must_use]
    pub const fn exit_code(&self) -> CliExitCode {
        self.code
    }
}

impl Display for CliError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for CliError {}

impl From<anyhow::Error> for CliError {
    fn from(err: anyhow::Error) -> Self {
        Self::operational(format!("{err:#}"))
    }
}

/// TTY- and `NO_COLOR`-aware terminal text styler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputStyle {
    use_color: bool,
}

impl OutputStyle {
    /// Detects whether ANSI colors should be emitted based on stdout TTY, `NO_COLOR`, and `--json`.
    #[must_use]
    pub fn from_env(json_output: bool) -> Self {
        let is_tty = std::io::stdout().is_terminal();
        let no_color = env::var("NO_COLOR").ok();
        Self::detect(is_tty, no_color.as_deref(), json_output)
    }

    /// Pure color-detection helper honoring `NO_COLOR` (<https://no-color.org/>) and `--json`.
    #[must_use]
    pub fn detect(is_tty: bool, no_color_env: Option<&str>, json_output: bool) -> Self {
        let no_color_set = no_color_env.is_some_and(|v| !v.is_empty());
        Self {
            use_color: is_tty && !no_color_set && !json_output,
        }
    }

    /// Returns `true` when ANSI color escapes are enabled.
    #[must_use]
    pub const fn use_color(self) -> bool {
        self.use_color
    }

    /// Formats a success label in green when ANSI colors are enabled.
    #[must_use]
    pub fn ok(self, text: &str) -> String {
        if self.use_color {
            format!("\x1b[32m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }

    /// Formats a bold heading when ANSI colors are enabled.
    #[must_use]
    pub fn bold(self, text: &str) -> String {
        if self.use_color {
            format!("\x1b[1m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }
}

/// Persistent CLI context configuration (`~/.config/micro-agents/cli.toml`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CliConfig {
    /// Optional default named context when `--context` is not supplied.
    #[serde(default)]
    pub current_context: Option<String>,
    /// Map of named `--context` profiles.
    #[serde(default)]
    pub contexts: BTreeMap<String, ContextProfile>,
}

/// Named CLI connection profile stored in `cli.toml`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextProfile {
    /// Local Operator IPC socket path (`runtime.sock`).
    #[serde(default)]
    pub socket: Option<PathBuf>,
    /// Remote Operator HTTP/HTTPS base URL (for example `https://agents.example.com`).
    #[serde(default)]
    pub url: Option<String>,
    /// Inline scoped bearer token (prefer `token_env` or `token_file`).
    #[serde(default)]
    pub token: Option<String>,
    /// Environment variable name holding the scoped bearer token.
    #[serde(default)]
    pub token_env: Option<String>,
    /// Path to a file containing the scoped bearer token.
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    /// Optional custom root CA PEM path for private or self-signed TLS certificates.
    #[serde(default)]
    pub ca_cert: Option<PathBuf>,
}

impl Debug for ContextProfile {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContextProfile")
            .field("socket", &self.socket)
            .field("url", &self.url)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("token_env", &self.token_env)
            .field("token_file", &self.token_file)
            .field("ca_cert", &self.ca_cert)
            .finish()
    }
}

/// Resolves the path to `cli.toml` (`--cli-config` > `MICRO_AGENTS_CLI_CONFIG` > `~/.config/micro-agents/cli.toml`).
#[must_use]
pub fn resolve_cli_config_path(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return Some(path.to_path_buf());
    }
    if let Ok(env_path) = env::var(ENV_CLI_CONFIG)
        && !env_path.trim().is_empty()
    {
        return Some(PathBuf::from(env_path.trim()));
    }
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return Some(
            PathBuf::from(xdg.trim())
                .join("micro-agents")
                .join("cli.toml"),
        );
    }
    dirs::config_dir().map(|dir| dir.join("micro-agents").join("cli.toml"))
}

/// Loads [`CliConfig`] from `path`, returning an empty default when the file does not exist
/// (unless `must_exist` is `true`).
///
/// # Errors
///
/// Returns [`CliError`] with exit code `2` on invalid TOML or missing explicit config file.
pub fn load_cli_config(path: &Path, must_exist: bool) -> Result<CliConfig, CliError> {
    if !path.exists() {
        if must_exist {
            return Err(CliError::validation(format!(
                "CLI config file '{}' does not exist",
                path.display()
            )));
        }
        return Ok(CliConfig::default());
    }
    let raw = fs::read_to_string(path).map_err(|err| {
        CliError::operational(format!(
            "failed reading CLI config '{}': {err}",
            path.display()
        ))
    })?;
    toml::from_str(&raw).map_err(|err| {
        CliError::validation(format!("invalid CLI config '{}': {err}", path.display()))
    })
}

/// Concrete transport resolved for an Operator API CLI invocation.
#[derive(Clone)]
pub enum OperatorClient {
    /// Local Unix domain socket (or Windows loopback rendezvous file).
    LocalUds(PathBuf),
    /// Remote authenticated Operator HTTP/HTTPS endpoint.
    RemoteHttp {
        /// Base URL without trailing slash.
        base_url: String,
        /// Optional bearer token sent in `Authorization: Bearer`.
        token: Option<String>,
        /// Optional custom root CA certificate PEM path.
        ca_cert: Option<PathBuf>,
    },
}

impl Debug for OperatorClient {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocalUds(path) => f.debug_tuple("LocalUds").field(path).finish(),
            Self::RemoteHttp {
                base_url,
                token,
                ca_cert,
            } => f
                .debug_struct("RemoteHttp")
                .field("base_url", base_url)
                .field("token", &token.as_ref().map(|_| "[REDACTED]"))
                .field("ca_cert", ca_cert)
                .finish(),
        }
    }
}

impl OperatorClient {
    /// Resolves the target [`OperatorClient`] from CLI flags, `cli.toml` contexts, and defaults.
    ///
    /// Precedence:
    /// 1. Explicit `--socket <path>` -> local UDS
    /// 2. `--context <name>` (or `MICRO_AGENTS_CONTEXT` or `cli.toml` `current_context`)
    /// 3. Default local UDS (`default_socket`)
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if a named context does not exist, is malformed, or references an
    /// unreadable token file.
    pub fn resolve(
        explicit_socket: Option<&Path>,
        explicit_context: Option<&str>,
        cli_config_path: Option<&Path>,
        default_socket: PathBuf,
    ) -> Result<Self, CliError> {
        if let Some(sock) = explicit_socket {
            return Ok(Self::LocalUds(sock.to_path_buf()));
        }

        let cfg_path = resolve_cli_config_path(cli_config_path);
        let cli_cfg = match &cfg_path {
            Some(path) => load_cli_config(path, cli_config_path.is_some())?,
            None => CliConfig::default(),
        };

        let context_name = explicit_context
            .map(ToOwned::to_owned)
            .or_else(|| {
                env::var(ENV_CLI_CONTEXT)
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .or(cli_cfg.current_context);

        let Some(name) = context_name else {
            return Ok(Self::LocalUds(default_socket));
        };

        let Some(profile) = cli_cfg.contexts.get(&name) else {
            return Err(CliError::validation(format!(
                "CLI context '{name}' was not found in cli.toml"
            )));
        };

        if let Some(url) = &profile.url {
            let token = resolve_profile_token(profile)?;
            validate_remote_url(url, token.is_some())?;
            return Ok(Self::RemoteHttp {
                base_url: url.trim_end_matches('/').to_owned(),
                token,
                ca_cert: profile.ca_cert.clone(),
            });
        }
        if let Some(sock) = &profile.socket {
            return Ok(Self::LocalUds(sock.clone()));
        }
        Err(CliError::validation(format!(
            "CLI context '{name}' must specify either `url` or `socket`"
        )))
    }

    /// Returns `true` when this client targets a local UDS daemon (not remote HTTP).
    #[must_use]
    pub const fn is_local_uds(&self) -> bool {
        matches!(self, Self::LocalUds(_))
    }

    /// Returns the local UDS socket path when using local IPC.
    #[must_use]
    pub fn local_socket_path(&self) -> Option<&Path> {
        match self {
            Self::LocalUds(path) => Some(path),
            Self::RemoteHttp { .. } => None,
        }
    }

    /// Sends an HTTP/1.1 request to the target daemon over UDS or authenticated remote HTTP(S).
    ///
    /// The whole call, including reading the response body, is bounded by
    /// [`CLI_REQUEST_TIMEOUT`]. Use [`OperatorClient::request_unbounded`] for calls the daemon
    /// answers only when a Flow Run finishes.
    ///
    /// # Errors
    ///
    /// Maps connection failures and timeouts to exit code `3` (`Unreachable`). HTTP error
    /// responses are returned as-is for callers to map via [`CliError::from_http_status`].
    pub async fn request(
        &self,
        method: Method,
        path_and_query: &str,
        json_body: Option<&Value>,
        idempotency_key: Option<&str>,
    ) -> Result<IpcResponse, CliError> {
        self.send_collect(
            method,
            path_and_query,
            json_body,
            idempotency_key,
            Some(CLI_REQUEST_TIMEOUT),
        )
        .await
    }

    /// Sends a request bounded only by the connect timeout, for calls that last as long as a Flow Run.
    ///
    /// # Errors
    ///
    /// Maps connection failures to exit code `3` (`Unreachable`) and body read failures to `1`.
    pub async fn request_unbounded(
        &self,
        method: Method,
        path_and_query: &str,
        json_body: Option<&Value>,
        idempotency_key: Option<&str>,
    ) -> Result<IpcResponse, CliError> {
        self.send_collect(method, path_and_query, json_body, idempotency_key, None)
            .await
    }

    /// Sends a `GET`-style request and returns as soon as response headers arrive.
    ///
    /// The body is read incrementally through [`StreamingResponse::next_chunk`], so long-lived
    /// Server-Sent Events streams render while the daemon is still producing them.
    ///
    /// # Errors
    ///
    /// Maps connection failures to exit code `3` (`Unreachable`).
    pub async fn request_stream(
        &self,
        method: Method,
        path_and_query: &str,
    ) -> Result<StreamingResponse, CliError> {
        self.send(method, path_and_query, None, None).await
    }

    async fn send_collect(
        &self,
        method: Method,
        path_and_query: &str,
        json_body: Option<&Value>,
        idempotency_key: Option<&str>,
        deadline: Option<Duration>,
    ) -> Result<IpcResponse, CliError> {
        let exchange = async {
            let mut resp = self
                .send(method, path_and_query, json_body, idempotency_key)
                .await?;
            let body = resp.collect_body().await?;
            Ok(IpcResponse {
                status: resp.status,
                headers: resp.headers,
                body,
            })
        };
        match deadline {
            Some(limit) => tokio::time::timeout(limit, exchange)
                .await
                .map_err(|_elapsed| {
                    CliError::unreachable(format!(
                        "timed out after {}s waiting for the daemon to answer '{path_and_query}'",
                        limit.as_secs()
                    ))
                })?,
            None => exchange.await,
        }
    }

    async fn send(
        &self,
        method: Method,
        path_and_query: &str,
        json_body: Option<&Value>,
        idempotency_key: Option<&str>,
    ) -> Result<StreamingResponse, CliError> {
        match self {
            Self::LocalUds(sock_path) => {
                let resp = LocalIpcClient::new(sock_path)
                    .request_streaming(method, path_and_query, json_body, idempotency_key)
                    .await
                    .map_err(|err| CliError::unreachable(format!("{err:#}")))?;
                Ok(StreamingResponse {
                    status: resp.status,
                    headers: resp.headers,
                    body: ResponseBody::Local(resp.body),
                })
            }
            Self::RemoteHttp {
                base_url,
                token,
                ca_cert,
            } => {
                let http_client = build_remote_client(ca_cert.as_deref())?;
                let url = format!("{base_url}{path_and_query}");
                let req_method = reqwest::Method::from_bytes(method.as_str().as_bytes())
                    .map_err(|err| CliError::validation(format!("invalid HTTP method: {err}")))?;
                let mut req = http_client.request(req_method, &url);
                if let Some(tok) = token {
                    req = req.bearer_auth(tok);
                }
                if let Some(idem) = idempotency_key {
                    req = req.header(IDEMPOTENCY_KEY_HEADER, idem);
                }
                if let Some(body) = json_body {
                    req = req
                        .header(header::CONTENT_TYPE, "application/json")
                        .json(body);
                }

                let resp = req.send().await.map_err(|err| {
                    CliError::unreachable(format!("failed connecting to '{url}': {err}"))
                })?;
                Ok(StreamingResponse {
                    status: resp.status(),
                    headers: resp.headers().clone(),
                    body: ResponseBody::Remote(resp),
                })
            }
        }
    }
}

/// Operator API response whose body is read incrementally as the daemon sends it.
#[derive(Debug)]
pub struct StreamingResponse {
    /// HTTP status code.
    pub status: StatusCode,
    /// HTTP response headers.
    pub headers: HeaderMap,
    body: ResponseBody,
}

#[derive(Debug)]
enum ResponseBody {
    Local(hyper::body::Incoming),
    Remote(reqwest::Response),
}

impl StreamingResponse {
    /// Returns the next chunk of body bytes, or `None` once the daemon has ended the body.
    ///
    /// # Errors
    ///
    /// Returns an operational error (exit code `1`) when the connection fails mid-body.
    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>, CliError> {
        match &mut self.body {
            ResponseBody::Local(body) => loop {
                match body.frame().await {
                    None => return Ok(None),
                    Some(Err(err)) => {
                        return Err(CliError::operational(format!(
                            "failed reading daemon response: {err}"
                        )));
                    }
                    Some(Ok(frame)) => {
                        if let Ok(data) = frame.into_data() {
                            return Ok(Some(data));
                        }
                    }
                }
            },
            ResponseBody::Remote(resp) => resp.chunk().await.map_err(|err| {
                CliError::operational(format!("failed reading HTTP response: {err}"))
            }),
        }
    }

    /// Reads the rest of the body into memory.
    ///
    /// # Errors
    ///
    /// Returns an operational error (exit code `1`) when the connection fails mid-body.
    pub async fn collect_body(&mut self) -> Result<Bytes, CliError> {
        let mut buf = Vec::new();
        while let Some(chunk) = self.next_chunk().await? {
            buf.extend_from_slice(&chunk);
        }
        Ok(Bytes::from(buf))
    }
}

fn build_remote_client(ca_cert: Option<&Path>) -> Result<reqwest::Client, CliError> {
    let mut builder = reqwest::Client::builder().connect_timeout(REMOTE_CONNECT_TIMEOUT);
    if let Some(ca_path) = ca_cert {
        let pem = fs::read(ca_path).map_err(|err| {
            CliError::validation(format!(
                "failed reading context ca_cert '{}': {err}",
                ca_path.display()
            ))
        })?;
        let cert = reqwest::Certificate::from_pem(&pem).map_err(|err| {
            CliError::validation(format!(
                "invalid PEM in context ca_cert '{}': {err}",
                ca_path.display()
            ))
        })?;
        builder = builder.add_root_certificate(cert);
    }
    builder
        .build()
        .map_err(|err| CliError::operational(format!("failed building HTTP client: {err}")))
}

/// Checks a context `url`, refusing to send a bearer token in cleartext to a non-loopback host.
fn validate_remote_url(raw: &str, has_token: bool) -> Result<(), CliError> {
    let url = Url::parse(raw)
        .map_err(|err| CliError::validation(format!("invalid context url '{raw}': {err}")))?;
    match url.scheme() {
        "https" => Ok(()),
        "http" if !has_token || is_loopback_host(&url) => Ok(()),
        "http" => Err(CliError::validation(format!(
            "refusing to send a bearer token over plain http to '{raw}'; use an https:// context url"
        ))),
        other => Err(CliError::validation(format!(
            "unsupported context url scheme '{other}' in '{raw}'; expected http or https"
        ))),
    }
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn resolve_profile_token(profile: &ContextProfile) -> Result<Option<String>, CliError> {
    if let Some(env_name) = &profile.token_env {
        if let Ok(val) = env::var(env_name)
            && !val.trim().is_empty()
        {
            return Ok(Some(val.trim().to_owned()));
        }
        return Err(CliError::auth_or_policy(format!(
            "context token environment variable '{env_name}' is not set or empty"
        )));
    }
    if let Some(file_path) = &profile.token_file {
        let raw = fs::read_to_string(file_path).map_err(|err| {
            CliError::auth_or_policy(format!(
                "failed reading context token_file '{}': {err}",
                file_path.display()
            ))
        })?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(CliError::auth_or_policy(format!(
                "context token_file '{}' is empty",
                file_path.display()
            )));
        }
        return Ok(Some(trimmed.to_owned()));
    }
    Ok(profile.token.clone())
}

#[cfg(test)]
mod tests {
    use super::{CliError, CliExitCode, validate_remote_url};

    #[test]
    fn bearer_token_over_plain_http_to_remote_host_is_refused() {
        let err = validate_remote_url("http://agents.example.com", true).unwrap_err();
        assert_eq!(err.exit_code(), CliExitCode::Validation);
        assert!(err.to_string().contains("plain http"), "{err}");
    }

    #[test]
    fn plain_http_is_allowed_for_loopback_or_without_token() {
        validate_remote_url("http://127.0.0.1:8080", true).unwrap();
        validate_remote_url("http://[::1]:8080", true).unwrap();
        validate_remote_url("http://localhost:8080", true).unwrap();
        validate_remote_url("http://agents.example.com", false).unwrap();
        validate_remote_url("https://agents.example.com", true).unwrap();
    }

    #[test]
    fn unsupported_or_malformed_context_urls_are_validation_errors() {
        for raw in ["ftp://agents.example.com", "not a url"] {
            let err = validate_remote_url(raw, false).unwrap_err();
            assert_eq!(err.exit_code(), CliExitCode::Validation, "{raw}");
        }
    }

    #[test]
    fn anyhow_conversion_keeps_the_underlying_cause() {
        let err = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            "Address in use",
        ))
        .context("failed binding Unix socket '/x/run/runtime.sock'");
        let cli: CliError = err.into();
        let rendered = cli.to_string();
        assert!(
            rendered.contains("failed binding Unix socket"),
            "{rendered}"
        );
        assert!(rendered.contains("Address in use"), "{rendered}");
    }
}
