//! `SandboxBackend` implementations for Micro Agents.

pub mod fake;

pub use fake::{FakeExecContext, FakeGuestScenario, FakeSandboxBackend, FakeSandboxHandle};
