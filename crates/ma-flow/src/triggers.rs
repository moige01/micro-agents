//! Trigger ingestion, Generic HTTP Push verification, transactional deduplication, and DLQ replay.

use std::backtrace::Backtrace;
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use ma_connectors::ConnectorRegistry;
use ma_core::config::SchedulerConfig;
use ma_core::domain::{
    AlertRecord, DeadLetterRecord, FailureClass, FailureCode, FlowRunRecord, FlowRunStatus,
    ListFilter, TriggerEvent,
};
use ma_core::ids::{AlertId, BundleDigest, FlowRunId, TriggerEventId};
use ma_core::manifest::{ConcurrencyConflict, ManifestBundle, TriggerManifest, TriggerMode};
use ma_core::traits::{StateStore, StoreError, SupersededGroup, WebhookRequest};
use ma_obs::service::{ALERT_CAPACITY_REJECTED_BURST, ObservabilityService};
use ma_secrets::{CredentialResolver, ResolvedProfile};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use ulid::Ulid;

use crate::cel::{CelContext, eval_bool, eval_string};
use crate::runner::{FlowRunner, STORE_PAGE_SIZE, allow_terminal_conflict};

type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

/// Default maximum inbound webhook body size (`1 MiB`).
pub const DEFAULT_MAX_WEBHOOK_PAYLOAD_BYTES: usize = 1024 * 1024;

/// Default replay-window tolerance for timestamped webhooks (`5m`).
pub const DEFAULT_REPLAY_WINDOW: Duration = Duration::from_secs(300);

/// Configuration governing inbound webhook size caps, replay window, and queue backpressure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TriggerIngestorConfig {
    /// Maximum accepted HTTP webhook payload size in bytes.
    pub max_webhook_payload_bytes: usize,
    /// Maximum tolerated clock skew / age for timestamped webhooks.
    pub replay_window: Duration,
    /// Maximum queued Flow Runs admitted before rejecting excess burst load as `rejected_capacity`.
    pub max_queue_depth: u32,
}

impl Default for TriggerIngestorConfig {
    fn default() -> Self {
        Self {
            max_webhook_payload_bytes: DEFAULT_MAX_WEBHOOK_PAYLOAD_BYTES,
            replay_window: DEFAULT_REPLAY_WINDOW,
            max_queue_depth: SchedulerConfig::default().max_queue_depth,
        }
    }
}

/// Canonical error returned by [`TriggerIngestor`] operations.
#[derive(Debug)]
pub struct IngestError {
    kind: Box<ErrorKind>,
    backtrace: Backtrace,
}

#[derive(Debug)]
enum ErrorKind {
    NotFound(String),
    Unauthorized(String),
    Forbidden(String),
    PayloadTooLarge {
        max_bytes: usize,
        actual_bytes: usize,
    },
    BadRequest(String),
    Store(StoreError),
}

impl IngestError {
    fn new(kind: ErrorKind) -> Self {
        Self {
            kind: Box::new(kind),
            backtrace: Backtrace::capture(),
        }
    }

    /// Returns `true` when the target trigger or dead-letter entry does not exist.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(*self.kind, ErrorKind::NotFound(_))
    }

    /// Returns `true` when webhook HMAC, token, or replay-window verification failed.
    #[must_use]
    pub fn is_unauthorized(&self) -> bool {
        matches!(*self.kind, ErrorKind::Unauthorized(_))
    }

    /// Returns `true` when repository allowlist or policy checks rejected the webhook.
    #[must_use]
    pub fn is_forbidden(&self) -> bool {
        matches!(*self.kind, ErrorKind::Forbidden(_))
    }

    /// Returns `true` when the webhook payload exceeded `max_webhook_payload_bytes`.
    #[must_use]
    pub fn is_payload_too_large(&self) -> bool {
        matches!(*self.kind, ErrorKind::PayloadTooLarge { .. })
    }

    /// Returns `true` when the caller request was structurally invalid.
    #[must_use]
    pub fn is_bad_request(&self) -> bool {
        matches!(*self.kind, ErrorKind::BadRequest(_))
    }

    /// Returns the captured backtrace for diagnostics.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.backtrace
    }
}

impl Display for IngestError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &*self.kind {
            ErrorKind::NotFound(msg) => write!(f, "not found: {msg}"),
            ErrorKind::Unauthorized(msg) => write!(f, "unauthorized: {msg}"),
            ErrorKind::Forbidden(msg) => write!(f, "forbidden: {msg}"),
            ErrorKind::PayloadTooLarge {
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "webhook payload size {actual_bytes} bytes exceeds limit of {max_bytes} bytes"
            ),
            ErrorKind::BadRequest(msg) => write!(f, "bad request: {msg}"),
            ErrorKind::Store(err) => write!(f, "state store error: {err}"),
        }
    }
}

impl Error for IngestError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &*self.kind {
            ErrorKind::Store(err) => Some(err),
            _ => None,
        }
    }
}

impl From<StoreError> for IngestError {
    fn from(err: StoreError) -> Self {
        Self::new(ErrorKind::Store(err))
    }
}

/// Result of ingesting a single Trigger Event through [`TriggerIngestor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IngestOutcome {
    /// Event was persisted transactionally and dispatched to zero or more Flow Runs.
    Accepted {
        /// Persisted Trigger Event identifier.
        event_id: TriggerEventId,
        /// Flow Run identifiers created by this Trigger Event.
        flow_run_ids: Vec<FlowRunId>,
    },
    /// Event matched an existing `provider_delivery_id` or semantic `idempotency_key`.
    Deduplicated {
        /// Semantic idempotency key that matched.
        idempotency_key: String,
    },
    /// Event was ignored because its event type is not subscribed by the trigger.
    Ignored {
        /// Reason the event was ignored.
        reason: String,
    },
    /// Event failed parsing, normalization, or CEL evaluation and was stored in `dead_letters`.
    DeadLettered {
        /// Persisted dead-letter identifier.
        dead_letter_id: String,
        /// Diagnostic failure reason.
        reason: String,
    },
}

/// Normalizes, verifies, deduplicates, and dispatches incoming Trigger Events.
#[derive(Clone)]
pub struct TriggerIngestor {
    state: Arc<dyn StateStore>,
    flow_runner: FlowRunner,
    credentials: Arc<CredentialResolver>,
    connectors: ConnectorRegistry,
    observability: Option<ObservabilityService>,
    config: TriggerIngestorConfig,
}

impl Debug for TriggerIngestor {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("TriggerIngestor")
            .field("connectors", &self.connectors)
            .field("has_observability", &self.observability.is_some())
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl TriggerIngestor {
    /// Creates a new [`TriggerIngestor`] pre-wired with the default built-in Connectors.
    #[must_use]
    pub fn new(
        state: Arc<dyn StateStore>,
        flow_runner: FlowRunner,
        credentials: Arc<CredentialResolver>,
        config: TriggerIngestorConfig,
    ) -> Self {
        Self {
            state,
            flow_runner,
            credentials,
            connectors: ConnectorRegistry::with_defaults(),
            observability: None,
            config,
        }
    }

    /// Replaces the [`ConnectorRegistry`] used for compiled-in webhook verification and normalization.
    #[must_use]
    pub fn with_connectors(mut self, connectors: ConnectorRegistry) -> Self {
        self.connectors = connectors;
        self
    }

    /// Attaches an [`ObservabilityService`] so `capacity_rejected_burst` alerts also broadcast on SSE.
    #[must_use]
    pub fn with_observability(mut self, observability: ObservabilityService) -> Self {
        self.observability = Some(observability);
        self
    }

    /// Returns the configured maximum webhook payload size in bytes.
    #[must_use]
    pub const fn max_webhook_payload_bytes(&self) -> usize {
        self.config.max_webhook_payload_bytes
    }

    /// Handles an inbound Generic HTTP Push webhook (`POST /webhooks/v1/{trigger}`).
    ///
    /// Enforces payload size caps, constant-time HMAC/token verification, and optional
    /// replay-window checks before normalizing, deduplicating, and dispatching asynchronously.
    /// Authenticated payloads that fail JSON parsing or CEL evaluation are persisted to
    /// `dead_letters` without stalling subsequent ingestion.
    ///
    /// # Errors
    ///
    /// Returns [`IngestError`] on unknown triggers (`404`), oversized payloads (`413`),
    /// missing/invalid HMAC or token signatures (`401`), or storage failures.
    pub async fn ingest_http_webhook(
        &self,
        bundle: &ManifestBundle,
        bundle_digest: &BundleDigest,
        trigger_name: &str,
        request: &WebhookRequest,
        now: DateTime<Utc>,
    ) -> Result<IngestOutcome, IngestError> {
        let trigger = find_trigger(bundle, trigger_name)?;

        if request.body.len() > self.config.max_webhook_payload_bytes {
            return Err(IngestError::new(ErrorKind::PayloadTooLarge {
                max_bytes: self.config.max_webhook_payload_bytes,
                actual_bytes: request.body.len(),
            }));
        }

        if trigger.mode == TriggerMode::Poll {
            return Err(IngestError::new(ErrorKind::BadRequest(format!(
                "trigger '{trigger_name}' is configured for poll mode and does not accept push webhooks"
            ))));
        }

        // Normalize header names to lowercase for consistent lookup.
        let headers: BTreeMap<String, String> = request
            .headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();

        // Delegate to compiled-in Connector (for example `github`, `gitlab`) when registered.
        if let Some(connector) = self.connectors.get(&trigger.connector) {
            return self
                .ingest_connector_webhook(
                    bundle,
                    bundle_digest,
                    trigger,
                    connector,
                    headers,
                    &request.body,
                )
                .await;
        }

        let basis = self
            .verify_webhook_auth(trigger, &headers, &request.body, now)
            .await?;

        // Authenticated payload: parse JSON; if malformed, persist to dead_letter!
        let parsed = match serde_json::from_slice::<Value>(&request.body) {
            Ok(v) if v.is_object() => v,
            Ok(other) => {
                let reason = format!(
                    "webhook payload must be a JSON object, got {}",
                    json_kind(&other)
                );
                let dlq_id = self
                    .record_dead_letter(trigger_name, &reason, json!({ "payload": other }))
                    .await?;
                return Ok(IngestOutcome::DeadLettered {
                    dead_letter_id: dlq_id,
                    reason,
                });
            }
            Err(err) => {
                let reason = format!("malformed webhook JSON payload: {err}");
                let raw_text = String::from_utf8_lossy(&request.body).into_owned();
                let dlq_id = self
                    .record_dead_letter(
                        trigger_name,
                        &reason,
                        json!({ "raw_body": raw_text, "headers": headers }),
                    )
                    .await?;
                return Ok(IngestOutcome::DeadLettered {
                    dead_letter_id: dlq_id,
                    reason,
                });
            }
        };

        let event = normalize_http_event(trigger, &headers, &request.body, parsed, now, &basis);
        self.dispatch_trigger_event(bundle, bundle_digest, trigger, event)
            .await
    }

    /// Handles an authenticated local ingest event (`POST /api/v1/triggers/{name}/events`).
    ///
    /// # Errors
    ///
    /// Returns [`IngestError`] if the trigger does not exist, payload is not a JSON object, or
    /// persistence fails.
    pub async fn ingest_local_event(
        &self,
        bundle: &ManifestBundle,
        bundle_digest: &BundleDigest,
        trigger_name: &str,
        payload: Value,
        now: DateTime<Utc>,
    ) -> Result<IngestOutcome, IngestError> {
        let trigger = find_trigger(bundle, trigger_name)?;
        if !payload.is_object() {
            return Err(IngestError::new(ErrorKind::BadRequest(
                "trigger event payload must be a JSON object".to_owned(),
            )));
        }

        let raw_bytes = serde_json::to_vec(&payload).unwrap_or_default();
        let event = normalize_http_event(
            trigger,
            &BTreeMap::new(),
            &raw_bytes,
            payload,
            now,
            &DedupeBasis::TrustedHeaders,
        );
        self.dispatch_trigger_event(bundle, bundle_digest, trigger, event)
            .await
    }

    /// Dispatches an already-normalized canonical [`TriggerEvent`] (for example from `CronRunner`
    /// or a Connector) through transactional deduplication, concurrency evaluation, and background
    /// Flow Run execution.
    ///
    /// # Errors
    ///
    /// Returns [`IngestError`] if the trigger is absent or SQLite persistence fails.
    pub async fn dispatch_canonical_event(
        &self,
        bundle: &ManifestBundle,
        bundle_digest: &BundleDigest,
        event: TriggerEvent,
    ) -> Result<IngestOutcome, IngestError> {
        let trigger = find_trigger(bundle, &event.trigger)?;
        self.dispatch_trigger_event(bundle, bundle_digest, trigger, event)
            .await
    }

    /// Replays a persisted dead-letter record against the active bundle, optionally using a
    /// caller-supplied corrected JSON `override_payload`.
    ///
    /// # Errors
    ///
    /// Returns [`IngestError`] if the dead-letter entry or trigger does not exist, the stored
    /// payload cannot be normalized without an override, or storage fails.
    pub async fn replay_dead_letter(
        &self,
        bundle: &ManifestBundle,
        bundle_digest: &BundleDigest,
        dead_letter_id: &str,
        override_payload: Option<Value>,
    ) -> Result<IngestOutcome, IngestError> {
        let Some(record) = self.find_dead_letter(dead_letter_id).await? else {
            return Err(IngestError::new(ErrorKind::NotFound(format!(
                "dead letter '{dead_letter_id}'"
            ))));
        };

        let trigger = find_trigger(bundle, &record.trigger_name)?;
        let payload = match override_payload {
            Some(p) => p,
            None => extract_replayable_payload(&record.payload_json)?,
        };
        if !payload.is_object() {
            return Err(IngestError::new(ErrorKind::BadRequest(
                "replay payload must be a JSON object".to_owned(),
            )));
        }

        let raw_bytes = serde_json::to_vec(&payload).unwrap_or_default();
        let event = normalize_http_event(
            trigger,
            &BTreeMap::new(),
            &raw_bytes,
            payload,
            Utc::now(),
            &DedupeBasis::TrustedHeaders,
        );
        let outcome = self
            .dispatch_trigger_event(bundle, bundle_digest, trigger, event)
            .await?;

        if matches!(
            outcome,
            IngestOutcome::Accepted { .. }
                | IngestOutcome::Deduplicated { .. }
                | IngestOutcome::Ignored { .. }
        ) {
            self.state.mark_dead_letter_replayed(dead_letter_id).await?;
        }

        Ok(outcome)
    }

    async fn ingest_connector_webhook(
        &self,
        bundle: &ManifestBundle,
        bundle_digest: &BundleDigest,
        trigger: &TriggerManifest,
        connector: Arc<dyn ma_core::traits::Connector>,
        headers: BTreeMap<String, String>,
        body: &bytes::Bytes,
    ) -> Result<IngestOutcome, IngestError> {
        let Some(cred_name) = &trigger.webhook_credential else {
            return Err(IngestError::new(ErrorKind::Unauthorized(format!(
                "trigger '{}' has no webhook_credential configured",
                trigger.name
            ))));
        };
        let creds = self
            .credentials
            .resolve_credential(cred_name)
            .await
            .map_err(|err| {
                IngestError::new(ErrorKind::Unauthorized(format!(
                    "failed resolving webhook credential '{cred_name}': {err}"
                )))
            })?;

        let normalized_req = WebhookRequest {
            headers: headers.clone(),
            body: body.clone(),
        };
        let events = match connector
            .verify_and_parse_webhook(&normalized_req, trigger, &creds)
            .await
        {
            Ok(evts) => evts,
            Err(err) if err.is_unauthorized() => {
                return Err(IngestError::new(ErrorKind::Unauthorized(err.to_string())));
            }
            Err(err) if err.is_forbidden() => {
                return Err(IngestError::new(ErrorKind::Forbidden(err.to_string())));
            }
            Err(err) if err.is_invalid_input() => {
                let reason = err.to_string();
                let raw_text = String::from_utf8_lossy(body).into_owned();
                let dlq_id = self
                    .record_dead_letter(
                        &trigger.name,
                        &reason,
                        json!({ "raw_body": raw_text, "headers": headers }),
                    )
                    .await?;
                return Ok(IngestOutcome::DeadLettered {
                    dead_letter_id: dlq_id,
                    reason,
                });
            }
            Err(err) => {
                return Err(IngestError::new(ErrorKind::BadRequest(err.to_string())));
            }
        };

        let Some(first_event) = events.into_iter().next() else {
            return Ok(IngestOutcome::Ignored {
                reason: format!(
                    "connector '{}' ignored webhook event for trigger '{}'",
                    trigger.connector, trigger.name
                ),
            });
        };
        self.dispatch_trigger_event(bundle, bundle_digest, trigger, first_event)
            .await
    }

    async fn find_dead_letter(
        &self,
        dead_letter_id: &str,
    ) -> Result<Option<DeadLetterRecord>, StoreError> {
        let mut cursor = None;
        loop {
            let page = self
                .state
                .list_dead_letters(cursor, STORE_PAGE_SIZE)
                .await?;
            if let Some(found) = page.items.into_iter().find(|r| r.id == dead_letter_id) {
                return Ok(Some(found));
            }
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        Ok(None)
    }

    async fn verify_webhook_auth(
        &self,
        trigger: &TriggerManifest,
        headers: &BTreeMap<String, String>,
        body: &[u8],
        now: DateTime<Utc>,
    ) -> Result<DedupeBasis, IngestError> {
        let Some(cred_name) = &trigger.webhook_credential else {
            return Err(IngestError::new(ErrorKind::Unauthorized(format!(
                "trigger '{}' has no webhook_credential configured",
                trigger.name
            ))));
        };

        let profile = self.credentials.resolve(cred_name).await.map_err(|err| {
            IngestError::new(ErrorKind::Unauthorized(format!(
                "failed resolving webhook credential '{cred_name}': {err}"
            )))
        })?;

        // Enforce optional replay-window timestamp header when present.
        let timestamp_raw = headers
            .get("x-micro-agents-timestamp")
            .or_else(|| headers.get("x-webhook-timestamp"));
        if let Some(ts_str) = timestamp_raw {
            verify_replay_window(ts_str, now, self.config.replay_window)?;
        }

        match profile {
            ResolvedProfile::HmacSecret { algorithm, secret } => {
                let sig_header = headers
                    .get("x-hub-signature-256")
                    .or_else(|| headers.get("x-signature-256"))
                    .or_else(|| headers.get("x-micro-agents-signature"))
                    .ok_or_else(|| {
                        IngestError::new(ErrorKind::Unauthorized(
                            "missing webhook HMAC signature header".to_owned(),
                        ))
                    })?;
                verify_hmac_signature(
                    &algorithm,
                    secret.expose_bytes(),
                    sig_header,
                    body,
                    timestamp_raw.map(String::as_str),
                )
            }
            ResolvedProfile::StaticToken { secret } => {
                let provided = headers
                    .get("x-webhook-token")
                    .or_else(|| headers.get("x-micro-agents-token"))
                    .or_else(|| headers.get("x-gitlab-token"))
                    .map(String::as_str)
                    .or_else(|| {
                        headers
                            .get("authorization")
                            .and_then(|v| v.strip_prefix("Bearer "))
                    })
                    .ok_or_else(|| {
                        IngestError::new(ErrorKind::Unauthorized(
                            "missing webhook static token header".to_owned(),
                        ))
                    })?;
                let expected_hash: [u8; 32] = Sha256::digest(secret.expose_bytes()).into();
                let provided_hash: [u8; 32] = Sha256::digest(provided.as_bytes()).into();
                if !bool::from(expected_hash.ct_eq(&provided_hash)) {
                    return Err(IngestError::new(ErrorKind::Unauthorized(
                        "invalid webhook static token".to_owned(),
                    )));
                }
                Ok(DedupeBasis::TrustedHeaders)
            }
            other => Err(IngestError::new(ErrorKind::Unauthorized(format!(
                "credential profile '{cred_name}' ({other:?}) is not a supported webhook verification profile"
            )))),
        }
    }

    async fn dispatch_trigger_event(
        &self,
        bundle: &ManifestBundle,
        bundle_digest: &BundleDigest,
        trigger: &TriggerManifest,
        event: TriggerEvent,
    ) -> Result<IngestOutcome, IngestError> {
        if !trigger.events.is_empty() && !trigger.events.iter().any(|e| e == &event.event_type) {
            return Ok(IngestOutcome::Ignored {
                reason: format!(
                    "event type '{}' is not in trigger '{}' events allowlist",
                    event.event_type, trigger.name
                ),
            });
        }

        let PlannedRuns { runs, cancel_keys } =
            match plan_triggered_runs(bundle, bundle_digest, trigger, &event) {
                Ok(planned) => planned,
                Err(reason) => {
                    let event_json = serde_json::to_value(&event).unwrap_or_else(|_| json!({}));
                    let dlq_id = self
                        .record_dead_letter(&trigger.name, &reason, event_json)
                        .await?;
                    return Ok(IngestOutcome::DeadLettered {
                        dead_letter_id: dlq_id,
                        reason,
                    });
                }
            };

        let primary_group = cancel_keys.first().map(|(flow_name, key)| SupersededGroup {
            flow_name: flow_name.clone(),
            concurrency_key: key.clone(),
        });
        let event_id = event.id.clone();
        let idem_key = event.idempotency_key.clone();
        let run_ids: Vec<FlowRunId> = runs.iter().map(|r| r.id.clone()).collect();

        let inserted = self
            .state
            .insert_trigger_event_and_runs(event.clone(), runs.clone(), primary_group)
            .await?;

        if !inserted {
            return Ok(IngestOutcome::Deduplicated {
                idempotency_key: idem_key,
            });
        }

        // Cascade cancellation to any active in-memory Sandboxes in superseded concurrency groups
        // BEFORE enforcing `max_queue_depth` backpressure.
        for (index, (flow_name, key)) in cancel_keys.iter().enumerate() {
            let _ = self
                .flow_runner
                .cancel_concurrency_group(Some(flow_name), key, &run_ids);
            // The insert transaction already superseded the first group; later groups are
            // cancelled here.
            if index > 0 {
                self.cancel_secondary_db_runs(flow_name, key, &run_ids)
                    .await;
            }
        }

        // Enforce `max_queue_depth` AFTER `cancel_in_progress` has freed superseded queue slots.
        let other_queued = self.count_other_queued_runs(&run_ids).await?;
        let mut accepted_count: u32 = 0;

        // Dispatch admitted Flow Runs asynchronously so webhook ingress returns 202 promptly;
        // persist excess runs as `rejected_capacity` and emit `capacity_rejected_burst` alerts.
        for run in runs {
            let projected_depth = other_queued.saturating_add(accepted_count);
            if projected_depth >= self.config.max_queue_depth {
                let reason = format!(
                    "queue depth {projected_depth} reached max_queue_depth {}",
                    self.config.max_queue_depth
                );
                self.state
                    .update_flow_run_status(
                        &run.id,
                        FlowRunStatus::RejectedCapacity,
                        None,
                        Some(FailureClass::Resource),
                        Some(FailureCode::InternalError),
                        Some(reason.clone()),
                    )
                    .await?;
                self.emit_capacity_rejected_alert(&run, projected_depth)
                    .await;
                continue;
            }
            accepted_count = accepted_count.saturating_add(1);
            let runner = self.flow_runner.clone();
            let bundle_owned = bundle.clone();
            let event_owned = event.clone();
            tokio::spawn(async move {
                if let Err(err) = runner
                    .execute_persisted_run(&bundle_owned, run, Some(event_owned))
                    .await
                {
                    tracing::warn!(%err, "background flow run execution failed");
                }
            });
        }

        Ok(IngestOutcome::Accepted {
            event_id,
            flow_run_ids: run_ids,
        })
    }

    async fn count_other_queued_runs(&self, exclude: &[FlowRunId]) -> Result<u32, StoreError> {
        let mut count: u32 = 0;
        let mut cursor = None;
        loop {
            let page = self
                .state
                .list_flow_runs(ListFilter {
                    flow_name: None,
                    status: Some(FlowRunStatus::Queued),
                    cursor,
                    limit: STORE_PAGE_SIZE,
                })
                .await?;
            for r in &page.items {
                if !exclude.contains(&r.id) {
                    count = count.saturating_add(1);
                }
            }
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        Ok(count)
    }

    async fn emit_capacity_rejected_alert(&self, run: &FlowRunRecord, queued_depth: u32) {
        let message = format!(
            "rejected flow run '{}' for flow '{}': queue depth {} >= max_queue_depth {}",
            run.id, run.flow_name, queued_depth, self.config.max_queue_depth
        );
        if let Some(ref obs) = self.observability {
            let _ = obs
                .emit_alert(ALERT_CAPACITY_REJECTED_BURST, "warning", message)
                .await;
        } else {
            let _ = self
                .state
                .insert_alert(AlertRecord {
                    id: AlertId::new(),
                    code: ALERT_CAPACITY_REJECTED_BURST.to_owned(),
                    severity: "warning".to_owned(),
                    message,
                    acknowledged: false,
                    created_at: Utc::now(),
                })
                .await;
        }
    }

    /// Cancels every in-flight run of `flow_name` in concurrency group `key`, except `exclude`.
    ///
    /// Failures are logged rather than returned: the triggering event is already persisted.
    async fn cancel_secondary_db_runs(&self, flow_name: &str, key: &str, exclude: &[FlowRunId]) {
        let superseded = match self.superseded_run_ids(flow_name, key, exclude).await {
            Ok(ids) => ids,
            Err(err) => {
                tracing::warn!(%err, flow_name, "listing superseded flow runs failed");
                return;
            }
        };
        for run_id in superseded {
            let res = allow_terminal_conflict(
                self.state
                    .update_flow_run_status(
                        &run_id,
                        FlowRunStatus::Cancelled,
                        None,
                        Some(FailureClass::Cancelled),
                        Some(FailureCode::Superseded),
                        Some("superseded by newer event in concurrency group".to_owned()),
                    )
                    .await,
            );
            if let Err(err) = res {
                tracing::warn!(%err, %run_id, "cancelling superseded flow run failed");
            }
        }
    }

    /// Lists every in-flight run of `flow_name` in group `key` across all pages.
    ///
    /// Collected before any status change so cancellations cannot shift the pagination.
    async fn superseded_run_ids(
        &self,
        flow_name: &str,
        key: &str,
        exclude: &[FlowRunId],
    ) -> Result<Vec<FlowRunId>, StoreError> {
        let mut ids = Vec::new();
        for status in [
            FlowRunStatus::Queued,
            FlowRunStatus::Running,
            FlowRunStatus::WaitingApproval,
        ] {
            let mut cursor = None;
            loop {
                let page = self
                    .state
                    .list_flow_runs(ListFilter {
                        flow_name: Some(flow_name.to_owned()),
                        status: Some(status),
                        cursor,
                        limit: STORE_PAGE_SIZE,
                    })
                    .await?;
                ids.extend(
                    page.items
                        .into_iter()
                        .filter(|r| {
                            !exclude.contains(&r.id) && r.concurrency_key.as_deref() == Some(key)
                        })
                        .map(|r| r.id),
                );
                cursor = page.next_cursor;
                if cursor.is_none() {
                    break;
                }
            }
        }
        Ok(ids)
    }

    async fn record_dead_letter(
        &self,
        trigger_name: &str,
        reason: &str,
        payload_json: Value,
    ) -> Result<String, StoreError> {
        let id = format!("dlq_{}", Ulid::new());
        let record = DeadLetterRecord {
            id: id.clone(),
            trigger_name: trigger_name.to_owned(),
            reason: reason.to_owned(),
            payload_json,
            replayed: false,
            created_at: Utc::now(),
        };
        self.state.insert_dead_letter(record).await?;
        Ok(id)
    }
}

struct PlannedRuns {
    runs: Vec<FlowRunRecord>,
    cancel_keys: Vec<(String, String)>,
}

fn plan_triggered_runs(
    bundle: &ManifestBundle,
    bundle_digest: &BundleDigest,
    trigger: &TriggerManifest,
    event: &TriggerEvent,
) -> Result<PlannedRuns, String> {
    let event_json = serde_json::to_value(event).unwrap_or_else(|_| json!({}));
    let cel_ctx = CelContext::new()
        .with_event(event_json)
        .with_input(event.data.clone());

    let mut runs = Vec::new();
    let mut cancel_keys = Vec::new();
    let now = Utc::now();

    for flow in &bundle.flows {
        let Some(binding) = flow.triggers.iter().find(|b| b.trigger_ref == trigger.name) else {
            continue;
        };

        if let Some(filter_expr) = &binding.filter {
            match eval_bool(filter_expr, &cel_ctx) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(err) => {
                    return Err(format!(
                        "flow '{}' trigger filter '{}' failed: {err}",
                        flow.name, filter_expr
                    ));
                }
            }
        }

        let concurrency_key = if let Some(conc) = &flow.concurrency {
            match eval_string(&conc.group, &cel_ctx) {
                Ok(key) => {
                    if conc.on_conflict == ConcurrencyConflict::CancelInProgress {
                        cancel_keys.push((flow.name.clone(), key.clone()));
                    }
                    Some(key)
                }
                Err(err) => {
                    return Err(format!(
                        "flow '{}' concurrency.group '{}' failed: {err}",
                        flow.name, conc.group
                    ));
                }
            }
        } else {
            None
        };

        runs.push(FlowRunRecord {
            id: FlowRunId::new(),
            flow_name: flow.name.clone(),
            bundle_digest: bundle_digest.clone(),
            trigger_event_id: Some(event.id.clone()),
            status: FlowRunStatus::Queued,
            concurrency_key,
            input_json: event.data.clone(),
            output_json: None,
            failure_class: None,
            failure_code: None,
            error_message: None,
            trace_id: format!("{:032x}", Ulid::new().0),
            created_at: now,
            started_at: None,
            finished_at: None,
        });
    }

    Ok(PlannedRuns { runs, cancel_keys })
}

fn find_trigger<'a>(
    bundle: &'a ManifestBundle,
    trigger_name: &str,
) -> Result<&'a TriggerManifest, IngestError> {
    bundle
        .triggers
        .iter()
        .find(|t| t.name == trigger_name)
        .ok_or_else(|| {
            IngestError::new(ErrorKind::NotFound(format!(
                "webhook trigger '{trigger_name}' not found"
            )))
        })
}

fn verify_replay_window(
    ts_str: &str,
    now: DateTime<Utc>,
    window: Duration,
) -> Result<(), IngestError> {
    let trimmed = ts_str.trim();
    let ts = if let Ok(epoch) = trimmed.parse::<i64>() {
        DateTime::from_timestamp(epoch, 0).ok_or_else(|| {
            IngestError::new(ErrorKind::Unauthorized(
                "invalid webhook timestamp".to_owned(),
            ))
        })?
    } else {
        DateTime::parse_from_rfc3339(trimmed)
            .map(|dt| dt.with_timezone(&Utc))
            .map_err(|err| {
                IngestError::new(ErrorKind::Unauthorized(format!(
                    "invalid webhook timestamp format: {err}"
                )))
            })?
    };

    let delta = (now.timestamp() - ts.timestamp()).unsigned_abs();
    if delta > window.as_secs() {
        return Err(IngestError::new(ErrorKind::Unauthorized(format!(
            "webhook timestamp outside replay window ({delta}s > {}s)",
            window.as_secs()
        ))));
    }
    Ok(())
}

/// Which parts of a webhook request were authenticated, deciding what may drive deduplication.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DedupeBasis {
    /// The sender proved possession of a shared token, so its headers are trusted.
    TrustedHeaders,
    /// Only the body is signed: anyone replaying the body can rewrite the headers.
    SignedBody,
    /// `<timestamp>.<body>` is signed; the timestamp tells intentional repeats apart.
    SignedTimestampedBody(String),
}

/// Verifies a webhook HMAC signature.
///
/// When a timestamp header is present the signature must cover `<timestamp>.<body>`, so the
/// replay-window check is authenticated; otherwise it must cover the body alone.
fn verify_hmac_signature(
    algorithm: &str,
    secret: &[u8],
    sig_header: &str,
    body: &[u8],
    timestamp_raw: Option<&str>,
) -> Result<DedupeBasis, IngestError> {
    let trimmed = sig_header.trim();
    let hex_sig = trimmed
        .strip_prefix("sha256=")
        .or_else(|| trimmed.strip_prefix("sha512="))
        .unwrap_or(trimmed);
    let provided = hex::decode(hex_sig).map_err(|err| {
        IngestError::new(ErrorKind::Unauthorized(format!(
            "malformed hex in webhook HMAC signature: {err}"
        )))
    })?;

    let verified = match timestamp_raw {
        Some(ts) => {
            let ts = ts.trim();
            let signed_payload = timestamped_payload(ts, body);
            compute_and_ct_eq_hmac(algorithm, secret, &signed_payload, &provided)?
                .then(|| DedupeBasis::SignedTimestampedBody(ts.to_owned()))
        }
        None => compute_and_ct_eq_hmac(algorithm, secret, body, &provided)?
            .then_some(DedupeBasis::SignedBody),
    };

    verified.ok_or_else(|| {
        IngestError::new(ErrorKind::Unauthorized(
            "webhook HMAC signature verification failed".to_owned(),
        ))
    })
}

fn timestamped_payload(ts: &str, body: &[u8]) -> Vec<u8> {
    let mut signed_payload = Vec::with_capacity(ts.len() + 1 + body.len());
    signed_payload.extend_from_slice(ts.as_bytes());
    signed_payload.push(b'.');
    signed_payload.extend_from_slice(body);
    signed_payload
}

fn compute_and_ct_eq_hmac(
    algorithm: &str,
    secret: &[u8],
    message: &[u8],
    provided: &[u8],
) -> Result<bool, IngestError> {
    match algorithm {
        "sha256" => {
            let mut mac = HmacSha256::new_from_slice(secret).map_err(|err| {
                IngestError::new(ErrorKind::Unauthorized(format!(
                    "HMAC-SHA256 key error: {err}"
                )))
            })?;
            mac.update(message);
            let expected = mac.finalize().into_bytes();
            Ok(provided.len() == expected.len() && bool::from(provided.ct_eq(expected.as_slice())))
        }
        "sha512" => {
            let mut mac = HmacSha512::new_from_slice(secret).map_err(|err| {
                IngestError::new(ErrorKind::Unauthorized(format!(
                    "HMAC-SHA512 key error: {err}"
                )))
            })?;
            mac.update(message);
            let expected = mac.finalize().into_bytes();
            Ok(provided.len() == expected.len() && bool::from(provided.ct_eq(expected.as_slice())))
        }
        other => Err(IngestError::new(ErrorKind::Unauthorized(format!(
            "unsupported HMAC algorithm '{other}'"
        )))),
    }
}

fn normalize_http_event(
    trigger: &TriggerManifest,
    headers: &BTreeMap<String, String>,
    raw_bytes: &[u8],
    parsed: Value,
    now: DateTime<Utc>,
    basis: &DedupeBasis,
) -> TriggerEvent {
    let event_type = parsed
        .get("type")
        .and_then(Value::as_str)
        .or_else(|| headers.get("x-event-type").map(String::as_str))
        .unwrap_or("http.push")
        .to_owned();

    let body_delivery_id = parsed
        .get("provider_delivery_id")
        .or_else(|| parsed.get("delivery_id"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let header_delivery_id = headers
        .get("x-delivery-id")
        .or_else(|| headers.get("x-github-delivery"))
        .or_else(|| headers.get("x-request-id"))
        .cloned();
    // A header delivery id only ever merges duplicates, so it is kept even when unsigned.
    let provider_delivery_id = header_delivery_id
        .clone()
        .or_else(|| body_delivery_id.clone());

    let body_key = parsed
        .get("idempotency_key")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let idempotency_key = match basis {
        DedupeBasis::TrustedHeaders => body_key
            .or_else(|| headers.get("x-idempotency-key").cloned())
            .or_else(|| headers.get("idempotency-key").cloned())
            .or_else(|| {
                provider_delivery_id
                    .as_ref()
                    .map(|deliv| format!("{}:{event_type}:{deliv}", trigger.name))
            })
            .unwrap_or_else(|| body_hash_key(trigger, &event_type, raw_bytes)),
        // Unsigned headers must not create a fresh key for a replayed signed body.
        DedupeBasis::SignedBody => body_key
            .or_else(|| {
                body_delivery_id
                    .as_ref()
                    .map(|deliv| format!("{}:{event_type}:{deliv}", trigger.name))
            })
            .unwrap_or_else(|| body_hash_key(trigger, &event_type, raw_bytes)),
        DedupeBasis::SignedTimestampedBody(ts) => body_key
            .or_else(|| {
                body_delivery_id
                    .as_ref()
                    .map(|deliv| format!("{}:{event_type}:{deliv}", trigger.name))
            })
            .unwrap_or_else(|| {
                body_hash_key(trigger, &event_type, &timestamped_payload(ts, raw_bytes))
            }),
    };

    let concurrency_key = parsed
        .get("concurrency_key")
        .and_then(Value::as_str)
        .map_or_else(
            || format!("{}:{event_type}", trigger.name),
            ToOwned::to_owned,
        );

    let occurred_at = parsed
        .get("occurred_at")
        .and_then(Value::as_str)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map_or(now, |dt| dt.with_timezone(&Utc));

    let data = parsed
        .get("data")
        .cloned()
        .unwrap_or_else(|| parsed.clone());

    TriggerEvent {
        id: TriggerEventId::new(),
        trigger: trigger.name.clone(),
        connector: trigger.connector.clone(),
        event_type,
        occurred_at,
        idempotency_key,
        concurrency_key,
        provider_delivery_id,
        data,
        raw: parsed,
    }
}

fn body_hash_key(trigger: &TriggerManifest, event_type: &str, bytes: &[u8]) -> String {
    let hash = hex::encode(Sha256::digest(bytes));
    format!("{}:{event_type}:sha256:{hash}", trigger.name)
}

fn extract_replayable_payload(stored: &Value) -> Result<Value, IngestError> {
    if let Some(raw_str) = stored.get("raw_body").and_then(Value::as_str) {
        return serde_json::from_str::<Value>(raw_str).map_err(|err| {
            IngestError::new(ErrorKind::BadRequest(format!(
                "stored dead-letter raw_body is not valid JSON; supply an override payload to replay: {err}"
            )))
        });
    }
    Ok(stored.clone())
}

fn json_kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}
