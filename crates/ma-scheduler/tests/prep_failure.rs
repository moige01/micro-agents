use std::error::Error;

use ma_core::domain::{FailureClass, FailureCode};
use ma_scheduler::prep::PrepFailure;

#[test]
fn prep_failure_exposes_canonical_predicates_display_error_and_backtrace() {
    let img_err = PrepFailure::image_prep("registry 503", 42);
    assert!(img_err.is_image_prep());
    assert!(!img_err.is_workspace_prep());
    assert!(img_err.is_transient());
    assert_eq!(img_err.image_prep_ms(), Some(42));
    assert_eq!(img_err.workspace_prep_ms(), None);
    assert_eq!(img_err.failure_class(), FailureClass::Infra);
    assert_eq!(img_err.failure_code(), FailureCode::ImagePrepFailed);
    assert_eq!(img_err.detail(), "registry 503");
    assert!(img_err.to_string().contains("registry 503"));
    let dyn_err: &dyn Error = &img_err;
    assert!(dyn_err.source().is_none());
    let _ = img_err.backtrace();

    let ws_err = PrepFailure::workspace_prep("git auth denied", 10, 25).with_transient(false);
    assert!(!ws_err.is_image_prep());
    assert!(ws_err.is_workspace_prep());
    assert!(!ws_err.is_transient());
    assert_eq!(ws_err.image_prep_ms(), Some(10));
    assert_eq!(ws_err.workspace_prep_ms(), Some(25));
    assert_eq!(ws_err.failure_class(), FailureClass::Connector);
    assert_eq!(ws_err.failure_code(), FailureCode::WorkspacePrepFailed);
    assert!(ws_err.to_string().contains("git auth denied"));
}
