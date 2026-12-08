//! Canonical error type for the burst Sandbox Scheduler and Lifecycle Manager.

use std::backtrace::Backtrace;
use std::error::Error;
use std::fmt::{self, Display, Formatter};

use ma_core::traits::{ObjectStoreError, StoreError, VmmError};

/// Error returned by scheduler admission, persistence, lifecycle, or recovery operations.
#[derive(Debug)]
pub struct SchedulerError {
    kind: Box<ErrorKind>,
    backtrace: Backtrace,
}

#[derive(Debug)]
enum ErrorKind {
    CapacityRejected(String),
    CircuitBreakerOpen(String),
    ShuttingDown,
    Cancelled(String),
    InvalidRequest(String),
    Store(StoreError),
    ObjectStore(ObjectStoreError),
    Vmm(VmmError),
    QueueDb(String),
    Sqlite(&'static str, rusqlite::Error),
    Io(std::io::Error),
}

impl SchedulerError {
    fn new(kind: ErrorKind) -> Self {
        Self {
            kind: Box::new(kind),
            backtrace: Backtrace::capture(),
        }
    }

    /// Creates a capacity-rejection error when `max_queue_depth` is exceeded.
    #[must_use]
    pub fn capacity_rejected(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::CapacityRejected(msg.into()))
    }

    /// Creates a circuit-breaker-open error.
    #[must_use]
    pub fn circuit_breaker_open(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::CircuitBreakerOpen(msg.into()))
    }

    /// Creates a shutting-down error when the daemon is draining on `SIGTERM`.
    #[must_use]
    pub fn shutting_down() -> Self {
        Self::new(ErrorKind::ShuttingDown)
    }

    /// Creates a cancellation error.
    #[must_use]
    pub fn cancelled(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Cancelled(msg.into()))
    }

    /// Creates an invalid-request error.
    #[must_use]
    pub fn invalid_request(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidRequest(msg.into()))
    }

    /// Creates a durable queue database error.
    #[must_use]
    pub fn queue_db(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::QueueDb(msg.into()))
    }

    /// Wraps a SQLite failure from the durable queue, keeping it as the error source.
    pub(crate) fn sqlite(context: &'static str, err: rusqlite::Error) -> Self {
        Self::new(ErrorKind::Sqlite(context, err))
    }

    /// Returns `true` when the durable scheduler queue database failed.
    #[must_use]
    pub fn is_queue_db(&self) -> bool {
        matches!(*self.kind, ErrorKind::QueueDb(_) | ErrorKind::Sqlite(..))
    }

    /// Returns `true` when the invocation was rejected due to `max_queue_depth` backpressure.
    #[must_use]
    pub fn is_capacity_rejected(&self) -> bool {
        matches!(*self.kind, ErrorKind::CapacityRejected(_))
    }

    /// Returns `true` when VMM `spawn_breaker` is currently open.
    #[must_use]
    pub fn is_circuit_breaker_open(&self) -> bool {
        matches!(*self.kind, ErrorKind::CircuitBreakerOpen(_))
    }

    /// Returns `true` when the scheduler is draining for shutdown and rejecting new work.
    #[must_use]
    pub fn is_shutting_down(&self) -> bool {
        matches!(*self.kind, ErrorKind::ShuttingDown)
    }

    /// Returns `true` when the operation was cancelled.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        matches!(*self.kind, ErrorKind::Cancelled(_))
    }

    /// Returns `true` when caller input failed validation.
    #[must_use]
    pub fn is_invalid_request(&self) -> bool {
        matches!(*self.kind, ErrorKind::InvalidRequest(_))
    }

    /// Returns the captured backtrace for diagnostics.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.backtrace
    }
}

impl Display for SchedulerError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &*self.kind {
            ErrorKind::CapacityRejected(msg) => write!(f, "capacity rejected: {msg}"),
            ErrorKind::CircuitBreakerOpen(msg) => write!(f, "spawn breaker open: {msg}"),
            ErrorKind::ShuttingDown => f.write_str("scheduler is draining for shutdown"),
            ErrorKind::Cancelled(msg) => write!(f, "cancelled: {msg}"),
            ErrorKind::InvalidRequest(msg) => write!(f, "invalid scheduler request: {msg}"),
            ErrorKind::Store(err) => write!(f, "state store error: {err}"),
            ErrorKind::ObjectStore(err) => write!(f, "object store error: {err}"),
            ErrorKind::Vmm(err) => write!(f, "vmm backend error: {err}"),
            ErrorKind::QueueDb(msg) => write!(f, "scheduler queue database error: {msg}"),
            ErrorKind::Sqlite(context, err) => {
                write!(f, "scheduler queue database error: {context}: {err}")
            }
            ErrorKind::Io(err) => write!(f, "filesystem I/O error: {err}"),
        }
    }
}

impl Error for SchedulerError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &*self.kind {
            ErrorKind::Store(err) => Some(err),
            ErrorKind::ObjectStore(err) => Some(err),
            ErrorKind::Vmm(err) => Some(err),
            ErrorKind::Io(err) => Some(err),
            ErrorKind::Sqlite(_, err) => Some(err),
            _ => None,
        }
    }
}

impl From<StoreError> for SchedulerError {
    fn from(err: StoreError) -> Self {
        Self::new(ErrorKind::Store(err))
    }
}

impl From<ObjectStoreError> for SchedulerError {
    fn from(err: ObjectStoreError) -> Self {
        Self::new(ErrorKind::ObjectStore(err))
    }
}

impl From<VmmError> for SchedulerError {
    fn from(err: VmmError) -> Self {
        Self::new(ErrorKind::Vmm(err))
    }
}

impl From<std::io::Error> for SchedulerError {
    fn from(err: std::io::Error) -> Self {
        Self::new(ErrorKind::Io(err))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_errors_keep_their_source() {
        let err = SchedulerError::sqlite("test", rusqlite::Error::InvalidQuery);
        assert!(err.is_queue_db());
        assert!(err.source().is_some());
    }
}
