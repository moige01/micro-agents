//! Canonical error type for the guest `ma-consult` Port `5003` client, MCP server, and CLI.

use std::backtrace::Backtrace;
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::io;

use ma_proto::ProtoError;

/// Canonical error returned by guest `ma-consult` transport, framing, MCP, or CLI operations.
#[derive(Debug)]
pub struct ClientError {
    kind: Box<ErrorKind>,
    backtrace: Backtrace,
}

#[derive(Debug)]
enum ErrorKind {
    InvalidInput(String),
    Protocol(String),
    ChecksumMismatch { expected: String, actual: String },
    UnsupportedPlatform(String),
    Io(io::Error),
}

impl ClientError {
    fn new(kind: ErrorKind) -> Self {
        Self {
            kind: Box::new(kind),
            backtrace: Backtrace::capture(),
        }
    }

    /// Creates an invalid CLI/JSON/path input error.
    #[must_use]
    pub fn invalid_input(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidInput(msg.into()))
    }

    /// Creates a Port `5003` CBOR protocol error.
    #[must_use]
    pub fn protocol(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Protocol(msg.into()))
    }

    /// Creates an artifact SHA-256 verification error.
    #[must_use]
    pub fn checksum_mismatch(expected: impl Into<String>, actual: impl Into<String>) -> Self {
        Self::new(ErrorKind::ChecksumMismatch {
            expected: expected.into(),
            actual: actual.into(),
        })
    }

    /// Creates an unsupported platform transport error.
    #[must_use]
    pub fn unsupported_platform(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::UnsupportedPlatform(msg.into()))
    }

    /// Returns `true` when caller input, attachment path, or JSON payload was invalid.
    #[must_use]
    pub fn is_invalid_input(&self) -> bool {
        matches!(*self.kind, ErrorKind::InvalidInput(_))
    }

    /// Returns `true` when Port `5003` framing or response sequence was malformed.
    #[must_use]
    pub fn is_protocol(&self) -> bool {
        matches!(*self.kind, ErrorKind::Protocol(_))
    }

    /// Returns `true` when a downloaded artifact failed SHA-256 verification.
    #[must_use]
    pub fn is_checksum_mismatch(&self) -> bool {
        matches!(*self.kind, ErrorKind::ChecksumMismatch { .. })
    }

    /// Returns `true` when an underlying OS I/O error occurred.
    #[must_use]
    pub fn is_io(&self) -> bool {
        matches!(*self.kind, ErrorKind::Io(_))
    }

    /// Returns the captured backtrace for diagnostics.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.backtrace
    }
}

impl Display for ClientError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &*self.kind {
            ErrorKind::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            ErrorKind::Protocol(msg) => write!(f, "consultation protocol error: {msg}"),
            ErrorKind::ChecksumMismatch { expected, actual } => {
                write!(
                    f,
                    "artifact SHA-256 mismatch: expected {expected}, got {actual}"
                )
            }
            ErrorKind::UnsupportedPlatform(msg) => write!(f, "unsupported platform: {msg}"),
            ErrorKind::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl Error for ClientError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &*self.kind {
            ErrorKind::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for ClientError {
    fn from(err: io::Error) -> Self {
        Self::new(ErrorKind::Io(err))
    }
}

impl From<ProtoError> for ClientError {
    fn from(err: ProtoError) -> Self {
        if err.is_invalid_path() {
            Self::invalid_input(err.to_string())
        } else {
            Self::protocol(err.to_string())
        }
    }
}
