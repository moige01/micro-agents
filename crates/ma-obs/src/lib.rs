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
