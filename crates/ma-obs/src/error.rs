//! Canonical error type for the `ma-obs` observability engine.

use std::backtrace::Backtrace;
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::io;

use ma_core::traits::{MetricsError, ObjectStoreError, StoreError};
use ma_proto::ProtoError;

/// Error returned by observability log streaming, rollup storage, Prometheus, or OTLP operations.
#[derive(Debug)]
pub struct ObsError {
    inner: Box<ObsErrorInner>,
}

#[derive(Debug)]
struct ObsErrorInner {
    kind: ErrorKind,
    backtrace: Backtrace,
}

#[derive(Debug)]
enum ErrorKind {
    NotFound(String),
    InvalidInput(String),
    Protocol(ProtoError),
    Storage(String),
    Export(String),
    Io(io::Error),
}

impl ObsError {
    fn new(kind: ErrorKind) -> Self {
        Self {
            inner: Box::new(ObsErrorInner {
                kind,
                backtrace: Backtrace::capture(),
            }),
        }
    }

    /// Creates a not-found error with contextual detail.
    #[must_use]
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::NotFound(msg.into()))
    }

    /// Creates an invalid-input error (for example banned Prometheus labels or invalid traceparent).
    #[must_use]
    pub fn invalid_input(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidInput(msg.into()))
    }

    /// Creates a storage or database error.
    #[must_use]
    pub fn storage(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Storage(msg.into()))
    }

    /// Creates an external export error (for example OTLP/HTTP export failure).
    #[must_use]
    pub fn export(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Export(msg.into()))
    }

    /// Returns `true` when the requested entity or stream was not found.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(self.inner.kind, ErrorKind::NotFound(_))
    }

    /// Returns `true` when caller input failed validation.
    #[must_use]
    pub fn is_invalid_input(&self) -> bool {
        matches!(self.inner.kind, ErrorKind::InvalidInput(_))
    }

    /// Returns `true` when a Port `5004` wire protocol frame failed to decode or exceeded limits.
    #[must_use]
    pub fn is_protocol(&self) -> bool {
        matches!(self.inner.kind, ErrorKind::Protocol(_))
    }

    /// Returns `true` when SQLite or Object Store persistence failed.
    #[must_use]
    pub fn is_storage(&self) -> bool {
        matches!(self.inner.kind, ErrorKind::Storage(_))
    }

    /// Returns `true` when external telemetry export failed.
    #[must_use]
    pub fn is_export(&self) -> bool {
        matches!(self.inner.kind, ErrorKind::Export(_))
    }

    /// Returns `true` when an underlying I/O operation failed.
    #[must_use]
    pub fn is_io(&self) -> bool {
        matches!(self.inner.kind, ErrorKind::Io(_))
    }

    /// Returns the captured backtrace for diagnostics.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.inner.backtrace
    }
}

impl Display for ObsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &self.inner.kind {
            ErrorKind::NotFound(msg) => write!(f, "not found: {msg}"),
            ErrorKind::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            ErrorKind::Protocol(err) => write!(f, "log protocol error: {err}"),
            ErrorKind::Storage(msg) => write!(f, "storage error: {msg}"),
            ErrorKind::Export(msg) => write!(f, "telemetry export error: {msg}"),
            ErrorKind::Io(err) => write!(f, "observability I/O error: {err}"),
        }
    }
}

impl Error for ObsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.inner.kind {
            ErrorKind::Protocol(err) => Some(err),
            ErrorKind::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for ObsError {
    fn from(err: io::Error) -> Self {
        Self::new(ErrorKind::Io(err))
    }
}

impl From<ProtoError> for ObsError {
    fn from(err: ProtoError) -> Self {
        Self::new(ErrorKind::Protocol(err))
    }
}

impl From<StoreError> for ObsError {
    fn from(err: StoreError) -> Self {
        if err.is_not_found() {
            Self::not_found(err.to_string())
        } else if err.is_invalid_input() {
            Self::invalid_input(err.to_string())
        } else {
            Self::storage(err.to_string())
        }
    }
}

impl From<ObjectStoreError> for ObsError {
    fn from(err: ObjectStoreError) -> Self {
        if err.is_not_found() {
            Self::not_found(err.to_string())
        } else if err.is_invalid_input() {
            Self::invalid_input(err.to_string())
        } else {
            Self::storage(err.to_string())
        }
    }
}

impl From<MetricsError> for ObsError {
    fn from(err: MetricsError) -> Self {
        if err.is_not_found() {
            Self::not_found(err.to_string())
        } else if err.is_invalid_input() {
            Self::invalid_input(err.to_string())
        } else {
            Self::storage(err.to_string())
        }
    }
}
