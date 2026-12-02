//! Flow execution engine driving Sandbox lifecycle, CLI profiles, output validation, and Artifact persistence.

pub mod cli_profile;
mod runner;

pub use runner::{FlowError, FlowRunResult, FlowRunner};
