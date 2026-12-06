//! Pre-reservation OCI image and Workspace preparation seam executed before VM budget admission.

use std::backtrace::Backtrace;
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::path::PathBuf;

use async_trait::async_trait;
use ma_core::domain::{FailureClass, FailureCode};
use serde_json::Value;

/// Input describing pre-reservation OCI image and optional Workspace preparation work.
#[derive(Debug, Clone, PartialEq)]
pub struct PrepInput {
    /// OCI rootfs image reference (for example `ghcr.io/acme/claude@sha256:...`).
    pub image: String,
    /// Optional serialized Workspace preparation specification.
    pub workspace_spec: Option<Value>,
}

/// Result produced by pre-reservation preparation before acquiring VM resource budgets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PreparedSandbox {
    /// Optional host-staged read-only ext4 Workspace block image path.
    pub workspace_block_path: Option<PathBuf>,
    /// Measured OCI rootfs preparation duration in milliseconds.
    pub image_prep_ms: u64,
    /// Measured Workspace mirror/snapshot preparation duration in milliseconds.
    pub workspace_prep_ms: u64,
}

#[derive(Debug)]
enum PrepErrorKind {
    ImagePrep(String),
    WorkspacePrep(String),
}

/// Failure returned when pre-reservation image or workspace preparation fails.
///
/// Pre-reservation faults consume `max_infra_retries` without tripping VMM `spawn_breaker`.
#[derive(Debug)]
pub struct PrepFailure {
    kind: PrepErrorKind,
    image_prep_ms: Option<u64>,
    workspace_prep_ms: Option<u64>,
    transient: bool,
    backtrace: Backtrace,
}

impl PrepFailure {
    /// Creates an OCI image preparation failure.
    #[must_use]
    pub fn image_prep(detail: impl Into<String>, image_prep_ms: u64) -> Self {
        Self {
            kind: PrepErrorKind::ImagePrep(detail.into()),
            image_prep_ms: Some(image_prep_ms),
            workspace_prep_ms: None,
            transient: true,
            backtrace: Backtrace::capture(),
        }
    }

    /// Creates a host workspace preparation failure.
    #[must_use]
    pub fn workspace_prep(
        detail: impl Into<String>,
        image_prep_ms: u64,
        workspace_prep_ms: u64,
    ) -> Self {
        Self {
            kind: PrepErrorKind::WorkspacePrep(detail.into()),
            image_prep_ms: Some(image_prep_ms),
            workspace_prep_ms: Some(workspace_prep_ms),
            transient: true,
            backtrace: Backtrace::capture(),
        }
    }

    /// Overrides whether this preparation failure is transient and eligible for infra retries.
    #[must_use]
    pub const fn with_transient(mut self, transient: bool) -> Self {
        self.transient = transient;
        self
    }

    /// Returns `true` when OCI image preparation failed.
    #[must_use]
    pub const fn is_image_prep(&self) -> bool {
        matches!(self.kind, PrepErrorKind::ImagePrep(_))
    }

    /// Returns `true` when host Workspace preparation failed.
    #[must_use]
    pub const fn is_workspace_prep(&self) -> bool {
        matches!(self.kind, PrepErrorKind::WorkspacePrep(_))
    }

    /// Returns `true` when this failure is transient and eligible for pre-reservation retries.
    #[must_use]
    pub const fn is_transient(&self) -> bool {
        self.transient
    }

    /// Returns the measured image preparation duration before failure when available.
    #[must_use]
    pub const fn image_prep_ms(&self) -> Option<u64> {
        self.image_prep_ms
    }

    /// Returns the measured workspace preparation duration before failure when available.
    #[must_use]
    pub const fn workspace_prep_ms(&self) -> Option<u64> {
        self.workspace_prep_ms
    }

    /// Returns the canonical [`FailureClass`] for this preparation failure.
    #[must_use]
    pub const fn failure_class(&self) -> FailureClass {
        match self.kind {
            PrepErrorKind::ImagePrep(_) => FailureClass::Infra,
            PrepErrorKind::WorkspacePrep(_) => FailureClass::Connector,
        }
    }

    /// Returns the canonical [`FailureCode`] for this preparation failure.
    #[must_use]
    pub const fn failure_code(&self) -> FailureCode {
        match self.kind {
            PrepErrorKind::ImagePrep(_) => FailureCode::ImagePrepFailed,
            PrepErrorKind::WorkspacePrep(_) => FailureCode::WorkspacePrepFailed,
        }
    }

    /// Returns the human-readable failure detail.
    #[must_use]
    pub fn detail(&self) -> &str {
        match &self.kind {
            PrepErrorKind::ImagePrep(msg) | PrepErrorKind::WorkspacePrep(msg) => msg,
        }
    }

    /// Returns the captured backtrace for diagnostics.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.backtrace
    }
}

impl Display for PrepFailure {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &self.kind {
            PrepErrorKind::ImagePrep(msg) => write!(f, "image prep failed: {msg}"),
            PrepErrorKind::WorkspacePrep(msg) => write!(f, "workspace prep failed: {msg}"),
        }
    }
}

impl Error for PrepFailure {}

/// Pre-reservation preparer executed before reserving Sandbox RAM/vCPU/disk budgets (ADR-0005).
#[async_trait]
pub trait PreReservationPreparer: Send + Sync {
    /// Prepares cached OCI rootfs and optional Workspace block images single-flight.
    async fn prepare(&self, input: &PrepInput) -> Result<PreparedSandbox, PrepFailure>;
}

/// Default no-op [`PreReservationPreparer`] used when no OCI/Workspace preparer is attached.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopPreparer;

#[async_trait]
impl PreReservationPreparer for NoopPreparer {
    async fn prepare(&self, _input: &PrepInput) -> Result<PreparedSandbox, PrepFailure> {
        Ok(PreparedSandbox::default())
    }
}
