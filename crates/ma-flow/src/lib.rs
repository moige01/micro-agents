//! Flow execution engine driving Sandbox lifecycle, CLI profiles, output validation, and Artifact persistence.

pub mod cel;
pub mod cli_profile;
pub mod cron;
mod runner;
mod sandbox;
pub mod triggers;

pub use runner::{ActiveSandboxes, FlowError, FlowRunResult, FlowRunner};
pub use sandbox::ActiveSandboxHandle;
