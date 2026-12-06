//! `SandboxBackend` and `ResourceProbe` implementations for Micro Agents.

pub mod fake;
pub mod firecracker;
pub mod probe;
pub mod vz;

pub use fake::{FakeExecContext, FakeGuestScenario, FakeSandboxBackend, FakeSandboxHandle};
#[cfg(any(test, feature = "test-util"))]
pub use probe::FakeResourceProbe;
pub use probe::SystemResourceProbe;
