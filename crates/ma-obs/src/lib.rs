//! Zero-TSDB local observability engine, Port `5004` log streaming, dual-source LLM telemetry,
//! weekly time-partitioned SQLite rollups, Prometheus `/metrics`, host-authored OTLP tracing,
//! and the [`service::ObservabilityService`] facade (ADR-0008).

mod error;
pub mod llm_usage;
pub mod logs;
pub mod otlp;
pub mod prometheus;
pub mod ring_buffer;
pub mod rollups;
pub mod service;

pub use error::ObsError;

/// SQLite `busy_timeout` (`5s`) for telemetry and trace databases: long enough to ride out a
/// concurrent WAL checkpoint, short enough that a wedged writer surfaces as an error.
const SQLITE_BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Up-front slot allocation for replay rings; larger rings grow on demand instead of reserving
/// their full capacity for every idle subscriber.
const INITIAL_REPLAY_ALLOC: usize = 64;
