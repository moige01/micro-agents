//! `SandboxBackend` and `ResourceProbe` implementations for Micro Agents.

pub mod fake;
pub mod firecracker;
#[cfg(any(target_os = "linux", target_os = "macos", test))]
mod pid_file;
pub mod probe;
pub mod scratch;
pub mod vz;

pub use fake::{FakeExecContext, FakeGuestScenario, FakeSandboxBackend, FakeSandboxHandle};
#[cfg(any(test, feature = "test-util"))]
pub use probe::FakeResourceProbe;
pub use probe::SystemResourceProbe;
