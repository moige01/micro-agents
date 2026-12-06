//! Canonical error struct for Credential Proxy operations.

use std::backtrace::Backtrace;
use std::error::Error;
use std::fmt::{self, Display, Formatter};

use ma_core::traits::{AuditError, ObjectStoreError, SecretError};

/// Error returned by Credential Proxy, ephemeral CA, anti-SSRF dialer, and audit operations.
#[derive(Debug)]
pub struct ProxyError(Box<ProxyErrorInner>);

#[derive(Debug)]
struct ProxyErrorInner {
    kind: ErrorKind,
    backtrace: Backtrace,
}

#[derive(Debug)]
enum ErrorKind {
    SsrfBlocked { host: String, reason: String },
    PolicyDenied { host: String, reason: String },
    QuotaExceeded { reason: String },
    SentinelExfiltration { host: String, detail: String },
    Tls(String),
    Io(std::io::Error),
    Config(String),
    Secret(SecretError),
    Audit(AuditError),
    ObjectStore(ObjectStoreError),
}

impl ProxyError {
    fn new(kind: ErrorKind) -> Self {
        Self(Box::new(ProxyErrorInner {
            kind,
            backtrace: Backtrace::capture(),
        }))
    }

    /// Creates an anti-SSRF block error.
    #[must_use]
    pub fn ssrf_blocked(host: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::new(ErrorKind::SsrfBlocked {
            host: host.into(),
            reason: reason.into(),
        })
    }

    /// Creates an Egress Policy denial error.
    #[must_use]
    pub fn policy_denied(host: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::new(ErrorKind::PolicyDenied {
            host: host.into(),
            reason: reason.into(),
        })
    }

    /// Creates a per-Sandbox egress quota exhaustion error.
    #[must_use]
    pub fn quota_exceeded(reason: impl Into<String>) -> Self {
        Self::new(ErrorKind::QuotaExceeded {
            reason: reason.into(),
        })
    }

    /// Creates a Sentinel Token exfiltration error.
    #[must_use]
    pub fn sentinel_exfiltration(host: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::new(ErrorKind::SentinelExfiltration {
            host: host.into(),
            detail: detail.into(),
        })
    }

    /// Creates a TLS certificate or handshake error.
    #[must_use]
    pub fn tls(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Tls(msg.into()))
    }

    /// Creates an invalid configuration or policy error.
    #[must_use]
    pub fn config(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Config(msg.into()))
    }

    /// Returns `true` when dial-time anti-SSRF validation blocked the target IP.
    #[must_use]
    pub fn is_ssrf_blocked(&self) -> bool {
        matches!(self.0.kind, ErrorKind::SsrfBlocked { .. })
    }

    /// Returns `true` when the Egress Policy or L7 profile denied the request.
    #[must_use]
    pub fn is_policy_denied(&self) -> bool {
        matches!(self.0.kind, ErrorKind::PolicyDenied { .. })
    }

    /// Returns `true` when a per-Sandbox egress quota was exceeded.
    #[must_use]
    pub fn is_quota_exceeded(&self) -> bool {
        matches!(self.0.kind, ErrorKind::QuotaExceeded { .. })
    }

    /// Returns `true` when a `ma_sec_*` Sentinel Token exfiltration attempt was detected.
    #[must_use]
    pub fn is_sentinel_exfiltration(&self) -> bool {
        matches!(self.0.kind, ErrorKind::SentinelExfiltration { .. })
    }

    /// Returns `true` when a TLS certificate minting or handshake error occurred.
    #[must_use]
    pub fn is_tls(&self) -> bool {
        matches!(self.0.kind, ErrorKind::Tls(_))
    }

    /// Returns `true` when an underlying I/O error occurred.
    #[must_use]
    pub fn is_io(&self) -> bool {
        matches!(self.0.kind, ErrorKind::Io(_))
    }

    /// Returns the captured backtrace for diagnostics.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.0.backtrace
    }
}

impl Display for ProxyError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &self.0.kind {
            ErrorKind::SsrfBlocked { host, reason } => {
                write!(f, "anti-SSRF blocked egress to '{host}': {reason}")
            }
            ErrorKind::PolicyDenied { host, reason } => {
                write!(f, "egress policy denied '{host}': {reason}")
            }
            ErrorKind::QuotaExceeded { reason } => {
                write!(f, "sandbox egress quota exceeded: {reason}")
            }
            ErrorKind::SentinelExfiltration { host, detail } => {
                write!(
                    f,
                    "sentinel token exfiltration attempt to '{host}': {detail}"
                )
            }
            ErrorKind::Tls(msg) => write!(f, "proxy TLS error: {msg}"),
            ErrorKind::Io(err) => write!(f, "proxy I/O error: {err}"),
            ErrorKind::Config(msg) => write!(f, "invalid proxy configuration: {msg}"),
            ErrorKind::Secret(err) => write!(f, "secret provider error: {err}"),
            ErrorKind::Audit(err) => write!(f, "egress audit error: {err}"),
            ErrorKind::ObjectStore(err) => write!(f, "object store error: {err}"),
        }
    }
}

impl Error for ProxyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.0.kind {
            ErrorKind::Io(err) => Some(err),
            ErrorKind::Secret(err) => Some(err),
            ErrorKind::Audit(err) => Some(err),
            ErrorKind::ObjectStore(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for ProxyError {
    fn from(err: std::io::Error) -> Self {
        Self::new(ErrorKind::Io(err))
    }
}

impl From<SecretError> for ProxyError {
    fn from(err: SecretError) -> Self {
        Self::new(ErrorKind::Secret(err))
    }
}

impl From<AuditError> for ProxyError {
    fn from(err: AuditError) -> Self {
        Self::new(ErrorKind::Audit(err))
    }
}

impl From<ObjectStoreError> for ProxyError {
    fn from(err: ObjectStoreError) -> Self {
        Self::new(ErrorKind::ObjectStore(err))
    }
}
