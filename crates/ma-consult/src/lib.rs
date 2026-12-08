//! Host Port `5003` Consultation Router, two-layer authorization policy, and MCP config builder.

pub mod error;
pub mod executor;
pub mod mcp_config;
pub mod policy;
pub mod router;

#[cfg(test)]
mod tests;
