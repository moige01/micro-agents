//! Pre-reservation OCI image and Workspace preparation seam executed before VM budget admission.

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

/// Specific pre-reservation preparation failure phase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrepErrorKind {
    /// OCI rootfs pull or conversion failed (`image_prep_failed`).
    ImagePrep(String),
    /// Host git mirror or ext4 workspace snapshot preparation failed (`workspace_prep_failed`).
    WorkspacePrep(String),
}

/// Failure returned when pre-reservation image or workspace preparation fails.
///
/// Pre-reservation faults consume `max_infra_retries` without tripping VMM `spawn_breaker`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrepFailure {
    /// Underlying prep failure phase and detail.
    pub kind: PrepErrorKind,
    /// Measured image prep duration before failure when available.
    pub image_prep_ms: Option<u64>,
    /// Measured workspace prep duration before failure when available.
    pub workspace_prep_ms: Option<u64>,
}

impl PrepFailure {
    /// Creates an OCI image preparation failure.
    #[must_use]
    pub fn image_prep(detail: impl Into<String>, image_prep_ms: u64) -> Self {
        Self {
            kind: PrepErrorKind::ImagePrep(detail.into()),
            image_prep_ms: Some(image_prep_ms),
            workspace_prep_ms: None,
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
        }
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
}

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
