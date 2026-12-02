//! Canonical error types for the host Port `5003` Consultation Router and policy engine.

use std::backtrace::Backtrace;
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::io;

use ma_core::traits::{ObjectStoreError, StoreError, VmmError};
use ma_proto::{ConsultResponse, ProtoError};

/// Canonical error returned by `ma-consult` policy resolution, validation, and routing operations.
#[derive(Debug)]
pub struct ConsultError {
    kind: Box<ErrorKind>,
    backtrace: Backtrace,
}

#[derive(Debug)]
enum ErrorKind {
    Unauthorized(String),
    ModeNotAllowed(String),
    InvalidInput(String),
    CycleDetected(String),
    DepthExceeded { depth: u32, max_depth: u32 },
    InvocationBudgetExceeded { count: u32, max: u32 },
    ConcurrencyLimitExceeded { in_flight: u32, max: u32 },
    FlowRunBudgetExceeded { count: u32, max: u32 },
    TimeoutExceeded(String),
    AttachmentQuotaExceeded(String),
    InvalidAttachment(String),
    NotFound(String),
    Cancelled(String),
    Protocol(String),
    Backend(String),
    Io(io::Error),
    Store(StoreError),
    ObjectStore(ObjectStoreError),
    Vmm(VmmError),
}

impl ConsultError {
    fn new(kind: ErrorKind) -> Self {
        Self {
            kind: Box::new(kind),
            backtrace: Backtrace::capture(),
        }
    }

    /// Creates an unauthorized consultation target error.
    #[must_use]
    pub fn unauthorized(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Unauthorized(msg.into()))
    }

    /// Creates a consultation mode error (for example `async` requested when only `sync` allowed).
    #[must_use]
    pub fn mode_not_allowed(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::ModeNotAllowed(msg.into()))
    }

    /// Creates an invalid callee input or manifest configuration error.
    #[must_use]
    pub fn invalid_input(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidInput(msg.into()))
    }

    /// Creates a runtime consultation cycle detection error (`A -> A` or `A -> B -> A`).
    #[must_use]
    pub fn cycle_detected(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::CycleDetected(msg.into()))
    }

    /// Creates a nesting depth limit error.
    #[must_use]
    pub fn depth_exceeded(depth: u32, max_depth: u32) -> Self {
        Self::new(ErrorKind::DepthExceeded { depth, max_depth })
    }

    /// Creates a per-Invocation call budget error.
    #[must_use]
    pub fn invocation_budget_exceeded(count: u32, max: u32) -> Self {
        Self::new(ErrorKind::InvocationBudgetExceeded { count, max })
    }

    /// Creates a per-Invocation concurrent consultations limit error.
    #[must_use]
    pub fn concurrency_limit_exceeded(in_flight: u32, max: u32) -> Self {
        Self::new(ErrorKind::ConcurrencyLimitExceeded { in_flight, max })
    }

    /// Creates a per-Flow-Run call budget error.
    #[must_use]
    pub fn flow_run_budget_exceeded(count: u32, max: u32) -> Self {
        Self::new(ErrorKind::FlowRunBudgetExceeded { count, max })
    }

    /// Creates a timeout error (such as expired parent deadline or zero caller hint).
    #[must_use]
    pub fn timeout_exceeded(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::TimeoutExceeded(msg.into()))
    }

    /// Creates an attachment file-count or byte-quota error.
    #[must_use]
    pub fn attachment_quota_exceeded(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::AttachmentQuotaExceeded(msg.into()))
    }

    /// Creates an invalid attachment path, framing, or SHA-256 checksum error.
    #[must_use]
    pub fn invalid_attachment(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidAttachment(msg.into()))
    }

    /// Creates a not-found error (unknown Invocation or Artifact).
    #[must_use]
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::NotFound(msg.into()))
    }

    /// Creates a cancellation error.
    #[must_use]
    pub fn cancelled(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Cancelled(msg.into()))
    }

    /// Creates a Port `5003` wire protocol error.
    #[must_use]
    pub fn protocol(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Protocol(msg.into()))
    }

    /// Creates an internal host backend error.
    #[must_use]
    pub fn backend(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Backend(msg.into()))
    }

    /// Returns `true` when the requested target or mode was denied by policy.
    #[must_use]
    pub fn is_unauthorized(&self) -> bool {
        matches!(
            *self.kind,
            ErrorKind::Unauthorized(_) | ErrorKind::ModeNotAllowed(_)
        )
    }

    /// Returns `true` when the caller payload failed JSON or Draft 2020-12 schema validation.
    #[must_use]
    pub fn is_invalid_input(&self) -> bool {
        matches!(*self.kind, ErrorKind::InvalidInput(_))
    }

    /// Returns `true` when a runtime consultation cycle was rejected.
    #[must_use]
    pub fn is_cycle_detected(&self) -> bool {
        matches!(*self.kind, ErrorKind::CycleDetected(_))
    }

    /// Returns `true` when `max_depth` was exceeded.
    #[must_use]
    pub fn is_depth_exceeded(&self) -> bool {
        matches!(*self.kind, ErrorKind::DepthExceeded { .. })
    }

    /// Returns `true` when any invocation, concurrency, or Flow Run budget was exceeded.
    #[must_use]
    pub fn is_budget_exceeded(&self) -> bool {
        matches!(
            *self.kind,
            ErrorKind::InvocationBudgetExceeded { .. }
                | ErrorKind::ConcurrencyLimitExceeded { .. }
                | ErrorKind::FlowRunBudgetExceeded { .. }
        )
    }

    /// Returns `true` when a timeout or expired parent deadline was encountered.
    #[must_use]
    pub fn is_timeout_exceeded(&self) -> bool {
        matches!(*self.kind, ErrorKind::TimeoutExceeded(_))
    }

    /// Returns `true` when an attachment violated wire safety or quota ceilings.
    #[must_use]
    pub fn is_attachment_error(&self) -> bool {
        matches!(
            *self.kind,
            ErrorKind::AttachmentQuotaExceeded(_) | ErrorKind::InvalidAttachment(_)
        )
    }

    /// Returns `true` when a referenced Invocation or Artifact was not found.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(*self.kind, ErrorKind::NotFound(_))
    }

    /// Returns `true` when the operation was cancelled.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        matches!(*self.kind, ErrorKind::Cancelled(_))
    }

    /// Returns the machine-readable Port `5003` wire error code.
    #[must_use]
    pub fn wire_code(&self) -> &'static str {
        match *self.kind {
            ErrorKind::Unauthorized(_) => "unauthorized",
            ErrorKind::ModeNotAllowed(_) => "mode_not_allowed",
            ErrorKind::InvalidInput(_) => "invalid_input",
            ErrorKind::CycleDetected(_) => "cycle_detected",
            ErrorKind::DepthExceeded { .. } => "depth_limit_exceeded",
            ErrorKind::InvocationBudgetExceeded { .. } => "invocation_budget_exceeded",
            ErrorKind::ConcurrencyLimitExceeded { .. } => "concurrency_limit_exceeded",
            ErrorKind::FlowRunBudgetExceeded { .. } => "flow_run_budget_exceeded",
            ErrorKind::TimeoutExceeded(_) => "timeout_exceeded",
            ErrorKind::AttachmentQuotaExceeded(_) => "attachment_quota_exceeded",
            ErrorKind::InvalidAttachment(_) => "invalid_attachment",
            ErrorKind::NotFound(_) => "not_found",
            ErrorKind::Cancelled(_) => "cancelled",
            ErrorKind::Protocol(_) => "protocol_error",
            ErrorKind::Backend(_)
            | ErrorKind::Io(_)
            | ErrorKind::Store(_)
            | ErrorKind::ObjectStore(_)
            | ErrorKind::Vmm(_) => "internal_error",
        }
    }

    /// Returns `true` when the caller may reasonably retry this failure.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        matches!(
            *self.kind,
            ErrorKind::ConcurrencyLimitExceeded { .. }
                | ErrorKind::TimeoutExceeded(_)
                | ErrorKind::Backend(_)
                | ErrorKind::Io(_)
                | ErrorKind::Vmm(_)
        )
    }

    /// Converts this error into a non-fatal Port `5003` [`ConsultResponse::Error`].
    #[must_use]
    pub fn to_wire_response(&self, invocation_id: Option<String>) -> ConsultResponse {
        ConsultResponse::Error {
            code: self.wire_code().to_owned(),
            message: self.to_string(),
            retryable: self.is_retryable(),
            invocation_id,
        }
    }

    /// Returns the captured backtrace for diagnostics.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.backtrace
    }
}

impl Display for ConsultError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &*self.kind {
            ErrorKind::Unauthorized(msg) => write!(f, "unauthorized consultation: {msg}"),
            ErrorKind::ModeNotAllowed(msg) => write!(f, "consultation mode not allowed: {msg}"),
            ErrorKind::InvalidInput(msg) => write!(f, "invalid consultation input: {msg}"),
            ErrorKind::CycleDetected(msg) => write!(f, "consultation cycle detected: {msg}"),
            ErrorKind::DepthExceeded { depth, max_depth } => {
                write!(
                    f,
                    "consultation nesting depth {depth} exceeds max_depth {max_depth}"
                )
            }
            ErrorKind::InvocationBudgetExceeded { count, max } => {
                write!(
                    f,
                    "per-invocation consultation budget exceeded ({count}/{max})"
                )
            }
            ErrorKind::ConcurrencyLimitExceeded { in_flight, max } => {
                write!(
                    f,
                    "per-invocation concurrent consultation limit exceeded ({in_flight}/{max})"
                )
            }
            ErrorKind::FlowRunBudgetExceeded { count, max } => {
                write!(
                    f,
                    "per-flow-run consultation budget exceeded ({count}/{max})"
                )
            }
            ErrorKind::TimeoutExceeded(msg) => write!(f, "consultation timeout exceeded: {msg}"),
            ErrorKind::AttachmentQuotaExceeded(msg) => {
                write!(f, "consultation attachment quota exceeded: {msg}")
            }
            ErrorKind::InvalidAttachment(msg) => {
                write!(f, "invalid consultation attachment: {msg}")
            }
            ErrorKind::NotFound(msg) => write!(f, "not found: {msg}"),
            ErrorKind::Cancelled(msg) => write!(f, "consultation cancelled: {msg}"),
            ErrorKind::Protocol(msg) => write!(f, "consultation wire protocol error: {msg}"),
            ErrorKind::Backend(msg) => write!(f, "consultation backend error: {msg}"),
            ErrorKind::Io(err) => write!(f, "consultation I/O error: {err}"),
            ErrorKind::Store(err) => write!(f, "state store error: {err}"),
            ErrorKind::ObjectStore(err) => write!(f, "object store error: {err}"),
            ErrorKind::Vmm(err) => write!(f, "sandbox backend error: {err}"),
        }
    }
}

impl Error for ConsultError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &*self.kind {
            ErrorKind::Io(err) => Some(err),
            ErrorKind::Store(err) => Some(err),
            ErrorKind::ObjectStore(err) => Some(err),
            ErrorKind::Vmm(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for ConsultError {
    fn from(err: io::Error) -> Self {
        Self::new(ErrorKind::Io(err))
    }
}

impl From<ProtoError> for ConsultError {
    fn from(err: ProtoError) -> Self {
        if err.is_invalid_path() {
            Self::invalid_attachment(err.to_string())
        } else {
            Self::protocol(err.to_string())
        }
    }
}

impl From<StoreError> for ConsultError {
    fn from(err: StoreError) -> Self {
        Self::new(ErrorKind::Store(err))
    }
}

impl From<ObjectStoreError> for ConsultError {
    fn from(err: ObjectStoreError) -> Self {
        Self::new(ErrorKind::ObjectStore(err))
    }
}

impl From<VmmError> for ConsultError {
    fn from(err: VmmError) -> Self {
        Self::new(ErrorKind::Vmm(err))
    }
}
