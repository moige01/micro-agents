//! Host-side zero-trust `virtio-vsock` Port `5002` Credential Proxy, ephemeral per-Sandbox
//! ECDSA P-256 CA, dial-time anti-SSRF dialer, L7 read-only profiles, passive SSE LLM token
//! observer, and weekly SQLite egress audit store (ADR-0006).

pub mod audit;
pub mod ca;
mod error;
pub mod policy;
pub mod proxy;
pub mod sni;
pub mod sse;
pub mod ssrf;

pub use error::ProxyError;
