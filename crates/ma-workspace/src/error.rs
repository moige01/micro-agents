//! Canonical error types for OCI image preparation, Workspace staging, and Port `5005` transfers.

use std::backtrace::Backtrace;
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::io;

use ma_core::domain::{FailureClass, FailureCode};
use ma_core::traits::{ObjectStoreError, SecretError};
use ma_proto::ProtoError;

/// Canonical error returned by `ma-workspace` operations.
#[derive(Debug)]
pub struct WorkspaceError {
    kind: Box<ErrorKind>,
    backtrace: Backtrace,
}

#[derive(Debug)]
enum ErrorKind {
    QuotaExceeded(String),
    InvalidPath(String),
    PolicyViolation(String),
    InvalidOutput(String),
    InvalidInput(String),
    Oci(String),
    OciDigestMismatch { expected: String, actual: String },
    Git(String),
    Timeout(String),
    NotFound(String),
    Unsupported(String),
    Protocol(String),
    Io(io::Error),
    ObjectStore(ObjectStoreError),
    Secret(SecretError),
}

impl WorkspaceError {
    fn new(kind: ErrorKind) -> Self {
        Self {
            kind: Box::new(kind),
            backtrace: Backtrace::capture(),
        }
    }

    /// Creates a quota-exceeded error mapped to `(resource, artifact_quota_exceeded)`.
    #[must_use]
    pub fn quota_exceeded(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::QuotaExceeded(msg.into()))
    }

    /// Creates a wire or archive path-safety error.
    #[must_use]
    pub fn invalid_path(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidPath(msg.into()))
    }

    /// Creates a security/policy violation error (for example symlink, hardlink, or cross-host submodule).
    #[must_use]
    pub fn policy_violation(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::PolicyViolation(msg.into()))
    }

    /// Creates an invalid output validation error mapped to `(agent, invalid_output)`.
    #[must_use]
    pub fn invalid_output(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidOutput(msg.into()))
    }

    /// Creates an invalid caller input error.
    #[must_use]
    pub fn invalid_input(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidInput(msg.into()))
    }

    /// Creates an OCI image preparation error.
    #[must_use]
    pub fn oci(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Oci(msg.into()))
    }

    /// Creates an OCI digest mismatch error.
    #[must_use]
    pub fn oci_digest_mismatch(expected: impl Into<String>, actual: impl Into<String>) -> Self {
        Self::new(ErrorKind::OciDigestMismatch {
            expected: expected.into(),
            actual: actual.into(),
        })
    }

    /// Creates a host git preparation error.
    #[must_use]
    pub fn git(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Git(msg.into()))
    }

    /// Creates a preparation or transfer timeout error.
    #[must_use]
    pub fn timeout(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Timeout(msg.into()))
    }

    /// Creates a not-found error.
    #[must_use]
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::NotFound(msg.into()))
    }

    /// Creates an unsupported platform/operation error.
    #[must_use]
    pub fn unsupported(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Unsupported(msg.into()))
    }

    /// Creates a wire protocol error.
    #[must_use]
    pub fn protocol(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Protocol(msg.into()))
    }

    /// Returns `true` when a byte, file-count, or workspace size quota was exceeded.
    #[must_use]
    pub fn is_quota_exceeded(&self) -> bool {
        matches!(*self.kind, ErrorKind::QuotaExceeded(_))
    }

    /// Returns `true` when a path failed traversal, depth, or normalization checks.
    #[must_use]
    pub fn is_invalid_path(&self) -> bool {
        matches!(*self.kind, ErrorKind::InvalidPath(_))
    }

    /// Returns `true` when a security or filesystem safety policy was violated.
    #[must_use]
    pub fn is_policy_violation(&self) -> bool {
        matches!(*self.kind, ErrorKind::PolicyViolation(_))
    }

    /// Returns `true` when `/run/output.json` failed JSON parsing or schema validation.
    #[must_use]
    pub fn is_invalid_output(&self) -> bool {
        matches!(*self.kind, ErrorKind::InvalidOutput(_))
    }

    /// Returns `true` when caller input or configuration was malformed.
    #[must_use]
    pub fn is_invalid_input(&self) -> bool {
        matches!(*self.kind, ErrorKind::InvalidInput(_))
    }

    /// Returns `true` when an OCI manifest or layer SHA-256 digest verification failed.
    #[must_use]
    pub fn is_oci_digest_mismatch(&self) -> bool {
        matches!(*self.kind, ErrorKind::OciDigestMismatch { .. })
    }

    /// Returns the `(expected, actual)` digests of an OCI digest mismatch.
    pub(crate) fn digest_mismatch_parts(&self) -> Option<(&str, &str)> {
        match &*self.kind {
            ErrorKind::OciDigestMismatch { expected, actual } => {
                Some((expected.as_str(), actual.as_str()))
            }
            _ => None,
        }
    }

    /// Returns `true` when an OCI image preparation error occurred.
    #[must_use]
    pub fn is_oci(&self) -> bool {
        matches!(
            *self.kind,
            ErrorKind::Oci(_) | ErrorKind::OciDigestMismatch { .. }
        )
    }

    /// Returns `true` when a git mirror or checkout operation failed.
    #[must_use]
    pub fn is_git(&self) -> bool {
        matches!(*self.kind, ErrorKind::Git(_))
    }

    /// Returns `true` when an operation exceeded its configured timeout.
    #[must_use]
    pub fn is_timeout(&self) -> bool {
        matches!(*self.kind, ErrorKind::Timeout(_))
    }

    /// Returns `true` when a requested local path or resource was not found.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(*self.kind, ErrorKind::NotFound(_))
    }

    /// Returns `true` when an operation is unsupported on the current platform.
    #[must_use]
    pub fn is_unsupported(&self) -> bool {
        matches!(*self.kind, ErrorKind::Unsupported(_))
    }

    /// Returns `true` when a wire protocol error occurred.
    #[must_use]
    pub fn is_protocol(&self) -> bool {
        matches!(*self.kind, ErrorKind::Protocol(_))
    }

    /// Returns `true` when an underlying OS I/O error occurred.
    #[must_use]
    pub fn is_io(&self) -> bool {
        matches!(*self.kind, ErrorKind::Io(_))
    }

    /// Maps this error to its canonical Runtime `(FailureClass, FailureCode)` taxonomy pair.
    #[must_use]
    pub fn failure_taxonomy(&self) -> (FailureClass, FailureCode) {
        match *self.kind {
            ErrorKind::QuotaExceeded(_) => {
                (FailureClass::Resource, FailureCode::ArtifactQuotaExceeded)
            }
            ErrorKind::InvalidPath(_) | ErrorKind::PolicyViolation(_) => {
                (FailureClass::Policy, FailureCode::InvalidOutput)
            }
            ErrorKind::InvalidOutput(_) => (FailureClass::Agent, FailureCode::InvalidOutput),
            ErrorKind::Oci(_) | ErrorKind::OciDigestMismatch { .. } => {
                (FailureClass::Infra, FailureCode::ImagePrepFailed)
            }
            ErrorKind::Git(_) | ErrorKind::Timeout(_) | ErrorKind::Secret(_) => {
                (FailureClass::Connector, FailureCode::WorkspacePrepFailed)
            }
            ErrorKind::InvalidInput(_)
            | ErrorKind::NotFound(_)
            | ErrorKind::Unsupported(_)
            | ErrorKind::Protocol(_)
            | ErrorKind::Io(_)
            | ErrorKind::ObjectStore(_) => (FailureClass::Infra, FailureCode::InternalError),
        }
    }

    /// Returns the captured backtrace for diagnostics.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.backtrace
    }
}

impl Display for WorkspaceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &*self.kind {
            ErrorKind::QuotaExceeded(msg) => write!(f, "quota exceeded: {msg}"),
            ErrorKind::InvalidPath(msg) => write!(f, "invalid path: {msg}"),
            ErrorKind::PolicyViolation(msg) => write!(f, "policy violation: {msg}"),
            ErrorKind::InvalidOutput(msg) => write!(f, "invalid output: {msg}"),
            ErrorKind::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            ErrorKind::Oci(msg) => write!(f, "OCI image preparation failed: {msg}"),
            ErrorKind::OciDigestMismatch { expected, actual } => {
                write!(f, "OCI digest mismatch: expected {expected}, got {actual}")
            }
            ErrorKind::Git(msg) => write!(f, "git workspace preparation failed: {msg}"),
            ErrorKind::Timeout(msg) => write!(f, "operation timed out: {msg}"),
            ErrorKind::NotFound(msg) => write!(f, "not found: {msg}"),
            ErrorKind::Unsupported(msg) => write!(f, "unsupported: {msg}"),
            ErrorKind::Protocol(msg) => write!(f, "transfer protocol error: {msg}"),
            ErrorKind::Io(err) => write!(f, "I/O error: {err}"),
            ErrorKind::ObjectStore(err) => write!(f, "object store error: {err}"),
            ErrorKind::Secret(err) => write!(f, "credential resolution error: {err}"),
        }
    }
}

impl Error for WorkspaceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &*self.kind {
            ErrorKind::Io(err) => Some(err),
            ErrorKind::ObjectStore(err) => Some(err),
            ErrorKind::Secret(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for WorkspaceError {
    fn from(err: io::Error) -> Self {
        Self::new(ErrorKind::Io(err))
    }
}

impl From<ProtoError> for WorkspaceError {
    fn from(err: ProtoError) -> Self {
        if err.is_invalid_path() {
            Self::invalid_path(err.to_string())
        } else if err.is_frame_too_large() {
            Self::quota_exceeded(err.to_string())
        } else {
            Self::protocol(err.to_string())
        }
    }
}

impl From<ObjectStoreError> for WorkspaceError {
    fn from(err: ObjectStoreError) -> Self {
        if err.is_invalid_input() {
            Self::quota_exceeded(err.to_string())
        } else {
            Self::new(ErrorKind::ObjectStore(err))
        }
    }
}

impl From<SecretError> for WorkspaceError {
    fn from(err: SecretError) -> Self {
        Self::new(ErrorKind::Secret(err))
    }
}
