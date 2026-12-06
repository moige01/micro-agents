//! Static-musl-friendly PID 1 **Guest Supervisor** library for Micro Agents **Sandboxes**.
//!
//! Implements the 5-port Guest-to-Host `virtio-vsock` lifecycle (`Ready` -> `Prepare` -> `Stage`
//! -> `Exec` -> `Heartbeat`/`Cancel`/`Exited` -> `Harvest` -> `Shutdown`), loopback egress proxy
//! forwarding to Port `5002`, environment precedence merging, read-only mount planning, and
//! zero-trust post-reap `/run/` harvest guards.

pub mod config;
pub mod error;
pub mod harvest;
pub mod proxy;
pub mod runtime;
pub mod supervisor;
pub mod transport;
