//! Canonical error type for the Guest Supervisor crate.

use std::backtrace::Backtrace;
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::io;

use ma_proto::ProtoError;

/// Error returned by Guest Supervisor lifecycle, mount, transport, or harvest operations.
#[derive(Debug)]
pub struct SupervisorError {
    inner: Box<ErrorInner>,
}

#[derive(Debug)]
struct ErrorInner {
    kind: ErrorKind,
    backtrace: Backtrace,
}

#[derive(Debug)]
enum ErrorKind {
    Io(io::Error),
    Proto(ProtoError),
    InvalidState(String),
    SecurityViolation(String),
    ExecFailed(String),
    UnsupportedPlatform(String),
}

impl SupervisorError {
    fn new(kind: ErrorKind) -> Self {
        Self {
            inner: Box::new(ErrorInner {
                kind,
                backtrace: Backtrace::capture(),
            }),
        }
    }

    /// Creates an invalid-state or protocol-ordering error.
    #[must_use]
    pub fn invalid_state(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidState(msg.into()))
    }

    /// Creates a security-policy violation error (for example unsafe path, symlink, or digest mismatch).
    #[must_use]
    pub fn security_violation(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::SecurityViolation(msg.into()))
    }

    /// Creates a CLI execution or process-management failure.
    #[must_use]
    pub fn exec_failed(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::ExecFailed(msg.into()))
    }

    /// Creates an unsupported-platform error when Linux-only PID 1 operations are invoked elsewhere.
    #[must_use]
    pub fn unsupported_platform(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::UnsupportedPlatform(msg.into()))
    }

    /// Returns `true` when this error wraps an underlying I/O failure.
    #[must_use]
    pub fn is_io(&self) -> bool {
        matches!(self.inner.kind, ErrorKind::Io(_))
    }

    /// Returns `true` when this error wraps a `ma-proto` framing or CBOR codec error.
    #[must_use]
    pub fn is_proto(&self) -> bool {
        matches!(self.inner.kind, ErrorKind::Proto(_))
    }

    /// Returns `true` when the peer closed the stream cleanly at a frame boundary.
    #[must_use]
    pub fn is_eof(&self) -> bool {
        matches!(&self.inner.kind, ErrorKind::Proto(err) if err.is_eof())
    }

    /// Returns `true` when a message violated the Guest Supervisor state machine ordering.
    #[must_use]
    pub fn is_invalid_state(&self) -> bool {
        matches!(self.inner.kind, ErrorKind::InvalidState(_))
    }

    /// Returns `true` when a guest security invariant (path traversal, digest, symlink) failed.
    #[must_use]
    pub fn is_security_violation(&self) -> bool {
        matches!(self.inner.kind, ErrorKind::SecurityViolation(_))
    }

    /// Returns `true` when spawning or managing the unprivileged CLI failed.
    #[must_use]
    pub fn is_exec_failed(&self) -> bool {
        matches!(self.inner.kind, ErrorKind::ExecFailed(_))
    }

    /// Returns `true` when the operation requires a Linux guest kernel.
    #[must_use]
    pub fn is_unsupported_platform(&self) -> bool {
        matches!(self.inner.kind, ErrorKind::UnsupportedPlatform(_))
    }

    /// Returns a machine-readable error code suitable for [`ma_proto::GuestControlMsg::Error`].
    #[must_use]
    pub fn error_code(&self) -> &'static str {
        match &self.inner.kind {
            ErrorKind::Io(_) => "io_error",
            ErrorKind::Proto(_) => "proto_error",
            ErrorKind::InvalidState(_) => "invalid_state",
            ErrorKind::SecurityViolation(_) => "security_violation",
            ErrorKind::ExecFailed(_) => "exec_failed",
            ErrorKind::UnsupportedPlatform(_) => "unsupported_platform",
        }
    }

    /// Returns the captured backtrace for diagnostics.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.inner.backtrace
    }
}

impl Display for SupervisorError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &self.inner.kind {
            ErrorKind::Io(err) => write!(f, "guest supervisor I/O error: {err}"),
            ErrorKind::Proto(err) => write!(f, "guest supervisor wire protocol error: {err}"),
            ErrorKind::InvalidState(msg) => write!(f, "invalid supervisor state: {msg}"),
            ErrorKind::SecurityViolation(msg) => write!(f, "guest security violation: {msg}"),
            ErrorKind::ExecFailed(msg) => write!(f, "CLI execution failed: {msg}"),
            ErrorKind::UnsupportedPlatform(msg) => write!(f, "unsupported platform: {msg}"),
        }
    }
}

impl Error for SupervisorError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.inner.kind {
            ErrorKind::Io(err) => Some(err),
            ErrorKind::Proto(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for SupervisorError {
    fn from(err: io::Error) -> Self {
        Self::new(ErrorKind::Io(err))
    }
}

impl From<ProtoError> for SupervisorError {
    fn from(err: ProtoError) -> Self {
        Self::new(ErrorKind::Proto(err))
    }
}
