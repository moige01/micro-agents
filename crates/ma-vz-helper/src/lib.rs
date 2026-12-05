//! Library backing the macOS `Virtualization.framework` child helper (`micro-agents-vz-helper`).
//!
//! Pure configuration, entitlements generation, parent-death pipe monitoring, and the 5-port
//! Guest-to-Host `virtio-vsock` bridge are platform-agnostic so they are tested deterministically
//! across Windows, Linux, and macOS, while macOS-only `Virtualization.framework` and `kqueue`
//! syscalls are cleanly isolated behind `#[cfg(target_os = "macos")]`.

pub mod entitlements;
pub mod error;
pub mod parent_watch;
pub mod spec;
pub mod vsock_bridge;
pub mod vz_vm;

pub use error::VzHelperError;
pub use spec::{
    ALL_VSOCK_PORTS, DEFAULT_VZ_BOOT_ARGS, DiskAttachment, DiskSlot, VsockEndpoint, VzHelperSpec,
};
