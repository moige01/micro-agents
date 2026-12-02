//! Pre-reservation single-flight OCI rootfs cache, host-staged Workspace block images,
//! and zero-trust Port `5005` staging and Artifact harvesting.

pub mod block_builder;
pub mod error;
pub mod oci;
pub mod preparer;
pub mod transfer;
pub mod workspace;
