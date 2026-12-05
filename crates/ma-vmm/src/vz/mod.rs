//! Tier 2 macOS Apple `Virtualization.framework` `SandboxBackend` (`VzBackend`)
//! and `proc_pid_rusage` (`RUSAGE_INFO_V6`) per-Sandbox resource probe (`MacosResourceProbe`).

pub mod backend;
pub mod rusage;

pub use backend::{
    VzBackend, VzConfig, VzLaunchPlan, build_default_unix_vsock_endpoints, build_vz_launch_plan,
};
pub use rusage::{MacosResourceProbe, RusageV6Sample, mach_abs_to_ns};
