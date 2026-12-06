//! Guest `ma-consult` library speaking CBOR over Port `5003` with MCP `stdio` and CLI interfaces.
//!
//! Intentionally free of async runtimes (`tokio`) and database dependencies (`rusqlite`) so the
//! `/opt/micro-agents/bin/ma-consult` binary compiles tiny for static musl Linux guests.

pub mod cli;
pub mod client;
pub mod error;
pub mod mcp;
pub mod transport;
