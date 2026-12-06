//! Canonical error type for `ma-vz-helper`.

use std::backtrace::Backtrace;
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::io;

/// Error returned by `ma-vz-helper` configuration, entitlements, bridge, or VM lifecycle operations.
#[derive(Debug)]
pub struct VzHelperError {
    kind: ErrorKind,
    backtrace: Backtrace,
}

#[derive(Debug)]
enum ErrorKind {
    InvalidConfig(String),
    Entitlement(String),
    Bridge(String),
    Vm(String),
    Unsupported(String),
    Io(io::Error),
}

impl VzHelperError {
    fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            backtrace: Backtrace::capture(),
        }
    }

    /// Creates an invalid-configuration error.
    #[must_use]
    pub fn invalid_config(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidConfig(msg.into()))
    }

    /// Creates a code-signing or virtualization entitlement error.
    #[must_use]
    pub fn entitlement(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Entitlement(msg.into()))
    }

    /// Creates a 5-port `virtio-vsock` bridge error.
    #[must_use]
    pub fn bridge(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Bridge(msg.into()))
    }

    /// Creates a `Virtualization.framework` VM lifecycle error.
    #[must_use]
    pub fn vm(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Vm(msg.into()))
    }

    /// Creates an unsupported-platform error.
    #[must_use]
    pub fn unsupported(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Unsupported(msg.into()))
    }

    /// Returns `true` when configuration validation or deserialization failed.
    #[must_use]
    pub fn is_invalid_config(&self) -> bool {
        matches!(self.kind, ErrorKind::InvalidConfig(_))
    }

    /// Returns `true` when Apple virtualization entitlement verification failed.
    #[must_use]
    pub fn is_entitlement(&self) -> bool {
        matches!(self.kind, ErrorKind::Entitlement(_))
    }

    /// Returns `true` when 5-port vsock bridging failed.
    #[must_use]
    pub fn is_bridge(&self) -> bool {
        matches!(self.kind, ErrorKind::Bridge(_))
    }

    /// Returns `true` when VM initialization or execution failed.
    #[must_use]
    pub fn is_vm(&self) -> bool {
        matches!(self.kind, ErrorKind::Vm(_))
    }

    /// Returns `true` when the operation is unsupported on the current host OS.
    #[must_use]
    pub fn is_unsupported(&self) -> bool {
        matches!(self.kind, ErrorKind::Unsupported(_))
    }

    /// Returns `true` when an underlying I/O error occurred.
    #[must_use]
    pub fn is_io(&self) -> bool {
        matches!(self.kind, ErrorKind::Io(_))
    }

    /// Returns the captured diagnostic backtrace.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.backtrace
    }
}

impl Display for VzHelperError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &self.kind {
            ErrorKind::InvalidConfig(msg) => write!(f, "invalid vz helper config: {msg}"),
            ErrorKind::Entitlement(msg) => write!(f, "virtualization entitlement error: {msg}"),
            ErrorKind::Bridge(msg) => write!(f, "vsock bridge error: {msg}"),
            ErrorKind::Vm(msg) => write!(f, "virtualization vm error: {msg}"),
            ErrorKind::Unsupported(msg) => write!(f, "unsupported platform: {msg}"),
            ErrorKind::Io(err) => write!(f, "vz helper I/O error: {err}"),
        }
    }
}

impl Error for VzHelperError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.kind {
            ErrorKind::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for VzHelperError {
    fn from(err: io::Error) -> Self {
        Self::new(ErrorKind::Io(err))
    }
}
