//! Host-authored W3C trace context persistence and opt-in OTLP/HTTP JSON v1 trace export.
//!
//! Mints fresh host `trace_id`/`span_id` values (ignoring guest headers), persists contexts in
//! `state/runtime.db` across queue waits and restarts, attaches `OTel` span links for retries
//! and `async` Consultations, and exports OTLP/HTTP JSON v1 spans via `reqwest`.

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Display, Formatter};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::Utc;
use rand::RngCore;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::ObsError;

/// W3C traceparent version prefix (`00`).
const W3C_TRACEPARENT_VERSION: &str = "00";

/// Default sampled trace flag (`0x01`).
const W3C_FLAG_SAMPLED: u8 = 0x01;

/// Default OTLP/HTTP JSON export timeout (`5s`).
const DEFAULT_OTLP_TIMEOUT_MS: u64 = 5_000;

const TRACE_CONTEXT_SCHEMA_SQL: &str = r"
CREATE TABLE IF NOT EXISTS trace_contexts (
    entity_id TEXT PRIMARY KEY,
    trace_id TEXT NOT NULL,
    span_id TEXT NOT NULL,
    parent_span_id TEXT,
    links_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
";

/// Host-authored W3C 128-bit `trace_id` (always non-zero, rendered as 32 lowercase hex chars).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TraceId([u8; 16]);

impl TraceId {
    /// Generates a fresh cryptographically random non-zero W3C [`TraceId`].
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = [0_u8; 16];
        let mut rng = rand::rng();
        loop {
            rng.fill_bytes(&mut bytes);
            if bytes.iter().any(|&b| b != 0) {
                return Self(bytes);
            }
        }
    }

    /// Parses a 32-character lowercase hexadecimal W3C trace identifier.
    ///
    /// # Errors
    ///
    /// Returns [`ObsError`] if `hex_str` is not 32 hex digits or is all zeros.
    pub fn from_hex(hex_str: &str) -> Result<Self, ObsError> {
        let decoded = hex::decode(hex_str)
            .map_err(|err| ObsError::invalid_input(format!("invalid W3C trace_id hex: {err}")))?;
        let arr: [u8; 16] = decoded.try_into().map_err(|_wrong_len| {
            ObsError::invalid_input("W3C trace_id must be exactly 32 hex characters")
        })?;
        if arr.iter().all(|&b| b == 0) {
            return Err(ObsError::invalid_input(
                "W3C trace_id must not be all zeros",
            ));
        }
        Ok(Self(arr))
    }

    /// Encodes this [`TraceId`] as a 32-character lowercase hexadecimal string.
    #[must_use]
    pub fn to_hex(self) -> String {
        hex::encode(self.0)
    }
}

impl Debug for TraceId {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "TraceId({})", self.to_hex())
    }
}

impl Display for TraceId {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for TraceId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for TraceId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::from_hex(&raw).map_err(serde::de::Error::custom)
    }
}

/// Host-authored W3C 64-bit `span_id` (always non-zero, rendered as 16 lowercase hex chars).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpanId([u8; 8]);

impl SpanId {
    /// Generates a fresh cryptographically random non-zero W3C [`SpanId`].
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = [0_u8; 8];
        let mut rng = rand::rng();
        loop {
            rng.fill_bytes(&mut bytes);
            if bytes.iter().any(|&b| b != 0) {
                return Self(bytes);
            }
        }
    }

    /// Parses a 16-character lowercase hexadecimal W3C span identifier.
    ///
    /// # Errors
    ///
    /// Returns [`ObsError`] if `hex_str` is not 16 hex digits or is all zeros.
    pub fn from_hex(hex_str: &str) -> Result<Self, ObsError> {
        let decoded = hex::decode(hex_str)
            .map_err(|err| ObsError::invalid_input(format!("invalid W3C span_id hex: {err}")))?;
        let arr: [u8; 8] = decoded.try_into().map_err(|_wrong_len| {
            ObsError::invalid_input("W3C span_id must be exactly 16 hex characters")
        })?;
        if arr.iter().all(|&b| b == 0) {
            return Err(ObsError::invalid_input("W3C span_id must not be all zeros"));
        }
        Ok(Self(arr))
    }

    /// Encodes this [`SpanId`] as a 16-character lowercase hexadecimal string.
    #[must_use]
    pub fn to_hex(self) -> String {
        hex::encode(self.0)
    }
}

impl Debug for SpanId {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "SpanId({})", self.to_hex())
    }
}

impl Display for SpanId {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for SpanId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for SpanId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::from_hex(&raw).map_err(serde::de::Error::custom)
    }
}

/// Host-authored W3C trace context (`trace_id`, `span_id`, `trace_flags`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TraceContext {
    /// 128-bit W3C trace identifier.
    pub trace_id: TraceId,
    /// 64-bit W3C span identifier.
    pub span_id: SpanId,
    /// W3C trace flags bitfield (`0x01` = sampled).
    pub trace_flags: u8,
}

impl TraceContext {
    /// Mints a fresh host-authored root [`TraceContext`].
    #[must_use]
    pub fn mint_root() -> Self {
        Self {
            trace_id: TraceId::generate(),
            span_id: SpanId::generate(),
            trace_flags: W3C_FLAG_SAMPLED,
        }
    }

    /// Mints a fresh host-authored root [`TraceContext`] for untrusted external webhooks or
    /// guest traffic, explicitly ignoring any caller-supplied `traceparent` or `tracestate` headers.
    #[must_use]
    pub fn from_untrusted_headers(_headers: &BTreeMap<String, String>) -> Self {
        Self::mint_root()
    }

    /// Derives a child [`TraceContext`] preserving `trace_id` with a fresh `span_id`.
    #[must_use]
    pub fn child(self) -> Self {
        Self {
            trace_id: self.trace_id,
            span_id: SpanId::generate(),
            trace_flags: self.trace_flags,
        }
    }

    /// Encodes this context in canonical W3C `traceparent` format (`00-<trace_id>-<span_id>-<flags>`).
    #[must_use]
    pub fn to_traceparent(self) -> String {
        format!(
            "{W3C_TRACEPARENT_VERSION}-{}-{}-{:02x}",
            self.trace_id.to_hex(),
            self.span_id.to_hex(),
            self.trace_flags
        )
    }

    /// Parses a persisted host-authored W3C `traceparent` string.
    ///
    /// # Errors
    ///
    /// Returns [`ObsError`] if the string is not a valid `00-<32hex>-<16hex>-<2hex>` traceparent.
    pub fn parse_traceparent(raw: &str) -> Result<Self, ObsError> {
        let parts: Vec<&str> = raw.trim().split('-').collect();
        if parts.len() != 4 {
            return Err(ObsError::invalid_input(format!(
                "invalid W3C traceparent '{raw}': expected 4 hyphen-separated parts"
            )));
        }
        if parts[0] != W3C_TRACEPARENT_VERSION {
            return Err(ObsError::invalid_input(format!(
                "unsupported W3C traceparent version '{}'",
                parts[0]
            )));
        }
        let trace_id = TraceId::from_hex(parts[1])?;
        let span_id = SpanId::from_hex(parts[2])?;
        let flags = u8::from_str_radix(parts[3], 16)
            .map_err(|err| ObsError::invalid_input(format!("invalid traceparent flags: {err}")))?;
        Ok(Self {
            trace_id,
            span_id,
            trace_flags: flags,
        })
    }
}

/// OpenTelemetry span link connecting retries or `async` Consultations across trace/attempt boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpanLink {
    /// Linked span's W3C trace identifier.
    pub trace_id: TraceId,
    /// Linked span's W3C span identifier.
    pub span_id: SpanId,
    /// Low-cardinality string attributes describing the link relationship.
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
}

impl SpanLink {
    /// Creates an OpenTelemetry span link referencing a prior failed retry attempt.
    #[must_use]
    pub fn for_retry(previous: &TraceContext, previous_attempt: u32) -> Self {
        let mut attributes = BTreeMap::new();
        attributes.insert("micro_agents.link_kind".to_owned(), "retry".to_owned());
        attributes.insert(
            "micro_agents.previous_attempt".to_owned(),
            previous_attempt.to_string(),
        );
        Self {
            trace_id: previous.trace_id,
            span_id: previous.span_id,
            attributes,
        }
    }

    /// Creates an OpenTelemetry span link referencing the parent Invocation of an `async` Consultation.
    #[must_use]
    pub fn for_async_consultation(parent: &TraceContext) -> Self {
        let mut attributes = BTreeMap::new();
        attributes.insert(
            "micro_agents.link_kind".to_owned(),
            "async_consultation".to_owned(),
        );
        Self {
            trace_id: parent.trace_id,
            span_id: parent.span_id,
            attributes,
        }
    }
}

/// Persisted trace context record stored in `state/runtime.db` across queue waits and daemon restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedTraceContext {
    /// Entity identifier (`run_...` or `inv_...`).
    pub entity_id: String,
    /// Host-authored W3C trace identifier.
    pub trace_id: TraceId,
    /// Host-authored W3C span identifier.
    pub span_id: SpanId,
    /// Optional parent span identifier within the same trace.
    pub parent_span_id: Option<SpanId>,
    /// OpenTelemetry span links attached for retries or `async` Consultations.
    pub links: Vec<SpanLink>,
}

/// SQLite WAL repository persisting host-authored W3C trace contexts in `state/runtime.db`.
#[derive(Debug, Clone)]
pub struct SqliteTraceContextStore {
    db_path: PathBuf,
}

impl SqliteTraceContextStore {
    /// Opens or initializes the `trace_contexts` table inside `runtime_db_path`.
    ///
    /// # Errors
    ///
    /// Returns [`ObsError`] if parent directories cannot be created or SQLite initialization fails.
    pub fn open(runtime_db_path: impl AsRef<Path>) -> Result<Self, ObsError> {
        let db_path = runtime_db_path.as_ref().to_path_buf();
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let conn = open_trace_db(&db_path)?;
        conn.execute_batch(TRACE_CONTEXT_SCHEMA_SQL)
            .map_err(|err| {
                ObsError::storage(format!("failed initializing trace_contexts: {err}"))
            })?;
        Ok(Self { db_path })
    }

    /// Persists or updates a [`PersistedTraceContext`] inside a `BEGIN IMMEDIATE` transaction.
    ///
    /// # Errors
    ///
    /// Returns [`ObsError`] if JSON encoding or SQLite commit fails.
    pub fn save(&self, ctx: &PersistedTraceContext) -> Result<(), ObsError> {
        let mut conn = open_trace_db(&self.db_path)?;
        let links_json = serde_json::to_string(&ctx.links)
            .map_err(|err| ObsError::storage(format!("failed encoding span links JSON: {err}")))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| ObsError::storage(format!("trace BEGIN IMMEDIATE failed: {err}")))?;
        tx.execute(
            "INSERT INTO trace_contexts (entity_id, trace_id, span_id, parent_span_id, links_json, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
             ON CONFLICT(entity_id) DO UPDATE SET \
             trace_id = excluded.trace_id, span_id = excluded.span_id, \
             parent_span_id = excluded.parent_span_id, links_json = excluded.links_json, \
             updated_at = excluded.updated_at",
            params![
                &ctx.entity_id,
                ctx.trace_id.to_hex(),
                ctx.span_id.to_hex(),
                ctx.parent_span_id.map(SpanId::to_hex),
                links_json,
                Utc::now().to_rfc3339(),
            ],
        )
        .map_err(|err| ObsError::storage(format!("failed saving trace context: {err}")))?;
        tx.commit()
            .map_err(|err| ObsError::storage(format!("failed committing trace context: {err}")))?;
        Ok(())
    }

    /// Loads a persisted [`PersistedTraceContext`] for `entity_id` after queue waits or restarts.
    ///
    /// # Errors
    ///
    /// Returns [`ObsError`] if SQLite lookup fails or stored trace fields are malformed.
    pub fn load(&self, entity_id: &str) -> Result<Option<PersistedTraceContext>, ObsError> {
        let conn = open_trace_db(&self.db_path)?;
        let row: Option<(String, String, Option<String>, String)> = conn
            .query_row(
                "SELECT trace_id, span_id, parent_span_id, links_json \
                 FROM trace_contexts WHERE entity_id = ?1",
                params![entity_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|err| ObsError::storage(format!("failed querying trace context: {err}")))?;

        let Some((trace_hex, span_hex, parent_hex, links_json)) = row else {
            return Ok(None);
        };
        let trace_id = TraceId::from_hex(&trace_hex)?;
        let span_id = SpanId::from_hex(&span_hex)?;
        let parent_span_id = parent_hex.as_deref().map(SpanId::from_hex).transpose()?;
        let links: Vec<SpanLink> = serde_json::from_str(&links_json)
            .map_err(|err| ObsError::storage(format!("corrupt span links JSON: {err}")))?;

        Ok(Some(PersistedTraceContext {
            entity_id: entity_id.to_owned(),
            trace_id,
            span_id,
            parent_span_id,
            links,
        }))
    }
}

fn open_trace_db(path: &Path) -> Result<Connection, ObsError> {
    let conn = Connection::open(path).map_err(|err| {
        ObsError::storage(format!(
            "failed opening runtime.db for trace contexts '{}': {err}",
            path.display()
        ))
    })?;
    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")
        .map_err(|err| ObsError::storage(format!("failed configuring trace db pragmas: {err}")))?;
    conn.busy_timeout(crate::SQLITE_BUSY_TIMEOUT)
        .map_err(|err| ObsError::storage(format!("failed setting trace db busy timeout: {err}")))?;
    Ok(conn)
}

/// OpenTelemetry OTLP numeric span kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SpanKind {
    /// Internal runtime span (`1`).
    Internal = 1,
    /// Inbound server span (`2`).
    Server = 2,
    /// Outbound client span (`3`).
    Client = 3,
}

/// OpenTelemetry OTLP span status code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SpanStatusCode {
    /// Unset status (`0`).
    Unset = 0,
    /// Completed successfully (`1`).
    Ok = 1,
    /// Completed with error (`2`).
    Error = 2,
}

/// Host-authored span exported via OTLP/HTTP JSON v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtlpSpan {
    /// W3C trace identifier.
    pub trace_id: TraceId,
    /// W3C span identifier.
    pub span_id: SpanId,
    /// Optional parent span identifier.
    pub parent_span_id: Option<SpanId>,
    /// Low-cardinality span name (for example `invocation.exec`).
    pub name: String,
    /// OpenTelemetry span kind.
    pub kind: SpanKind,
    /// Span start timestamp in Unix epoch nanoseconds.
    pub start_time_unix_nano: u64,
    /// Span end timestamp in Unix epoch nanoseconds.
    pub end_time_unix_nano: u64,
    /// Low-cardinality string attributes.
    pub attributes: BTreeMap<String, String>,
    /// OpenTelemetry span links for retries and `async` Consultations.
    pub links: Vec<SpanLink>,
    /// Span status code.
    pub status_code: SpanStatusCode,
    /// Optional error message when `status_code == SpanStatusCode::Error`.
    pub status_message: Option<String>,
}

/// Configuration for the opt-in [`OtlpHttpExporter`].
///
/// `Debug` prints header names only, because header values usually carry credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct OtlpExporterConfig {
    /// Target OTLP/HTTP JSON v1 traces endpoint (for example `http://127.0.0.1:4318/v1/traces`).
    pub endpoint: String,
    /// `service.name` resource attribute.
    pub service_name: String,
    /// Optional custom HTTP headers (for example authentication headers).
    pub headers: BTreeMap<String, String>,
    /// HTTP export request timeout in milliseconds.
    pub timeout_ms: u64,
}

impl Debug for OtlpExporterConfig {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtlpExporterConfig")
            .field("endpoint", &self.endpoint)
            .field("service_name", &self.service_name)
            .field("header_names", &self.headers.keys().collect::<Vec<_>>())
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

impl Default for OtlpExporterConfig {
    fn default() -> Self {
        Self {
            endpoint: "http://127.0.0.1:4318/v1/traces".to_owned(),
            service_name: "micro-agents".to_owned(),
            headers: BTreeMap::new(),
            timeout_ms: DEFAULT_OTLP_TIMEOUT_MS,
        }
    }
}

/// Opt-in host-only OTLP/HTTP JSON v1 trace exporter backed directly by `reqwest`.
#[derive(Clone)]
pub struct OtlpHttpExporter {
    config: OtlpExporterConfig,
    client: reqwest::Client,
}

impl Debug for OtlpHttpExporter {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtlpHttpExporter")
            .field("endpoint", &self.config.endpoint)
            .field("service_name", &self.config.service_name)
            .field("timeout_ms", &self.config.timeout_ms)
            .finish_non_exhaustive()
    }
}

impl OtlpHttpExporter {
    /// Creates an [`OtlpHttpExporter`] targeting `config.endpoint`.
    ///
    /// # Errors
    ///
    /// Returns [`ObsError`] if `config.endpoint` is empty or the `reqwest::Client` fails to build.
    pub fn new(config: OtlpExporterConfig) -> Result<Self, ObsError> {
        if config.endpoint.trim().is_empty() {
            return Err(ObsError::invalid_input(
                "OTLP endpoint URL must not be empty",
            ));
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(config.timeout_ms.max(100)))
            .build()
            .map_err(|err| ObsError::export(format!("failed building OTLP HTTP client: {err}")))?;
        Ok(Self { config, client })
    }

    /// Encodes `spans` into an OpenTelemetry OTLP/HTTP JSON v1 `ExportTraceServiceRequest` payload.
    #[must_use]
    pub fn build_payload(&self, spans: &[OtlpSpan]) -> Value {
        let otlp_spans: Vec<Value> = spans.iter().map(encode_otlp_span).collect();
        json!({
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [
                            {
                                "key": "service.name",
                                "value": { "stringValue": self.config.service_name }
                            }
                        ]
                    },
                    "scopeSpans": [
                        {
                            "scope": {
                                "name": "micro-agents.observability",
                                "version": env!("CARGO_PKG_VERSION")
                            },
                            "spans": otlp_spans
                        }
                    ]
                }
            ]
        })
    }

    /// Exports a batch of host-authored [`OtlpSpan`] records over OTLP/HTTP JSON v1.
    ///
    /// # Errors
    ///
    /// Returns [`ObsError`] if the HTTP POST fails or the collector responds with a non-2xx status.
    pub async fn export_spans(&self, spans: &[OtlpSpan]) -> Result<(), ObsError> {
        if spans.is_empty() {
            return Ok(());
        }
        let payload = self.build_payload(spans);
        let mut req = self.client.post(&self.config.endpoint).json(&payload);
        for (k, v) in &self.config.headers {
            req = req.header(k, v);
        }
        let resp = req
            .send()
            .await
            .map_err(|err| ObsError::export(format!("OTLP HTTP POST failed: {err}")))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(ObsError::export(format!(
                "OTLP collector returned HTTP {status}: {body}"
            )));
        }
        Ok(())
    }
}

fn encode_otlp_span(span: &OtlpSpan) -> Value {
    let attributes: Vec<Value> = span
        .attributes
        .iter()
        .map(|(k, v)| {
            json!({
                "key": k,
                "value": { "stringValue": v }
            })
        })
        .collect();

    let links: Vec<Value> = span
        .links
        .iter()
        .map(|link| {
            let link_attrs: Vec<Value> = link
                .attributes
                .iter()
                .map(|(k, v)| {
                    json!({
                        "key": k,
                        "value": { "stringValue": v }
                    })
                })
                .collect();
            json!({
                "traceId": link.trace_id.to_hex(),
                "spanId": link.span_id.to_hex(),
                "attributes": link_attrs
            })
        })
        .collect();

    let mut status = json!({
        "code": span.status_code as u8
    });
    if let Some(ref msg) = span.status_message {
        status["message"] = Value::String(msg.clone());
    }

    let mut obj = json!({
        "traceId": span.trace_id.to_hex(),
        "spanId": span.span_id.to_hex(),
        "name": span.name,
        "kind": span.kind as u8,
        "startTimeUnixNano": span.start_time_unix_nano.to_string(),
        "endTimeUnixNano": span.end_time_unix_nano.to_string(),
        "attributes": attributes,
        "links": links,
        "status": status
    });
    if let Some(parent) = span.parent_span_id {
        obj["parentSpanId"] = Value::String(parent.to_hex());
    }
    obj
}
