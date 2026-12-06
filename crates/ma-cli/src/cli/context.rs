//! Named `--context` remote CLI profiles (`~/.config/micro-agents/cli.toml`),
//! unified UDS/HTTP client transport, TTY-aware `NO_COLOR` formatting, and semantic exit codes.

use std::collections::BTreeMap;
use std::env;
use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode, header};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ipc::{IpcResponse, LocalIpcClient};
use crate::problem::ProblemDetails;
use crate::server::auth::IDEMPOTENCY_KEY_HEADER;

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
        Self::operational(err.to_string())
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
    /// # Errors
    ///
    /// Maps connection failures to exit code `3` (`Unreachable`) and HTTP error responses via
    /// [`CliError::from_http_status`].
    pub async fn request(
        &self,
        method: Method,
        path_and_query: &str,
        json_body: Option<&Value>,
        idempotency_key: Option<&str>,
    ) -> Result<IpcResponse, CliError> {
        match self {
            Self::LocalUds(sock_path) => {
                let client = LocalIpcClient::new(sock_path);
                let resp = client
                    .request(method, path_and_query, json_body)
                    .await
                    .map_err(|err| CliError::unreachable(err.to_string()))?;
                Ok(resp)
            }
            Self::RemoteHttp {
                base_url,
                token,
                ca_cert,
            } => {
                let mut builder = reqwest::Client::builder();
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
                let http_client = builder.build().map_err(|err| {
                    CliError::operational(format!("failed building HTTP client: {err}"))
                })?;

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
                let status = resp.status();
                let headers: HeaderMap = resp.headers().clone();
                let body: Bytes = resp.bytes().await.map_err(|err| {
                    CliError::operational(format!("failed reading HTTP response: {err}"))
                })?;

                Ok(IpcResponse {
                    status,
                    headers,
                    body,
                })
            }
        }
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
