//! Single-binary `micro-agents` CLI and local Operator daemon library.

pub mod cli;
pub mod ipc;
pub mod problem;
pub mod server;
#[cfg(test)]
pub(crate) mod test_util;
