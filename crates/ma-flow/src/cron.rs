//! Cron Trigger scheduler emitting deterministic scheduled Trigger Events via `croner`.

use std::backtrace::Backtrace;
use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};
use std::str::FromStr;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use croner::Cron;
use ma_core::domain::{CursorRecord, TriggerEvent};
use ma_core::ids::{BundleDigest, TriggerEventId};
use ma_core::manifest::{ManifestBundle, TriggerManifest};
use ma_core::traits::{StateStore, StoreError};
use serde_json::json;

use crate::triggers::{IngestError, IngestOutcome, TriggerIngestor};

/// Cursor scope under which each Cron Trigger stores its last evaluated tick.
const CRON_CURSOR_SCOPE: &str = "cron";

/// Most catch-up ticks emitted for one trigger in one evaluation window.
///
/// Bounds the burst after a long daemon outage (a per-minute schedule down for a day would
/// otherwise emit 1440 events at once); the watermark advances past the emitted ticks and the
/// next tick evaluates the remainder.
const MAX_TICKS_PER_WINDOW: usize = 1000;

/// Error returned while parsing or evaluating a Cron Trigger schedule.
#[derive(Debug)]
pub struct CronError {
    kind: Box<ErrorKind>,
    backtrace: Backtrace,
}

#[derive(Debug)]
enum ErrorKind {
    InvalidSchedule(String),
    NotFound(String),
    Store(StoreError),
    Ingest(IngestError),
}

impl CronError {
    fn new(kind: ErrorKind) -> Self {
        Self {
            kind: Box::new(kind),
            backtrace: Backtrace::capture(),
        }
    }

    /// Returns `true` when the cron schedule expression is syntactically invalid.
    #[must_use]
    pub fn is_invalid_schedule(&self) -> bool {
        matches!(*self.kind, ErrorKind::InvalidSchedule(_))
    }

    /// Returns the captured backtrace for diagnostics.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.backtrace
    }
}

impl Display for CronError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &*self.kind {
            ErrorKind::InvalidSchedule(msg) => write!(f, "invalid cron schedule: {msg}"),
            ErrorKind::NotFound(msg) => write!(f, "cron trigger not found: {msg}"),
            ErrorKind::Store(err) => write!(f, "state store error: {err}"),
            ErrorKind::Ingest(err) => write!(f, "trigger ingestion error: {err}"),
        }
    }
}

impl Error for CronError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &*self.kind {
            ErrorKind::Store(err) => Some(err),
            ErrorKind::Ingest(err) => Some(err),
            _ => None,
        }
    }
}

impl From<StoreError> for CronError {
    fn from(err: StoreError) -> Self {
        Self::new(ErrorKind::Store(err))
    }
}

impl From<IngestError> for CronError {
    fn from(err: IngestError) -> Self {
        Self::new(ErrorKind::Ingest(err))
    }
}

/// Computes all UTC timestamps scheduled by `schedule` strictly after `since` and up to `until`
/// (`(since, until]`).
///
/// # Errors
///
/// Returns [`CronError`] if `schedule` cannot be parsed by `croner`.
pub fn due_ticks(
    schedule: &str,
    since: DateTime<Utc>,
    until: DateTime<Utc>,
) -> Result<Vec<DateTime<Utc>>, CronError> {
    let cron = Cron::from_str(schedule).map_err(|err| {
        CronError::new(ErrorKind::InvalidSchedule(format!(
            "failed parsing cron schedule '{schedule}': {err}"
        )))
    })?;

    if until <= since {
        return Ok(Vec::new());
    }

    let mut ticks = Vec::new();
    for occurrence in cron.iter_after(since) {
        if occurrence > until {
            break;
        }
        ticks.push(occurrence);
        if ticks.len() >= MAX_TICKS_PER_WINDOW {
            break;
        }
    }
    Ok(ticks)
}

/// Builds a canonical Cron [`TriggerEvent`] with a deterministic `idempotency_key` for `tick`.
#[must_use]
pub fn build_cron_event(
    trigger: &TriggerManifest,
    schedule: &str,
    tick: DateTime<Utc>,
) -> TriggerEvent {
    let event_type = trigger
        .events
        .first()
        .cloned()
        .unwrap_or_else(|| "cron.tick".to_owned());
    let idempotency_key = format!(
        "cron:{}:{}",
        trigger.name,
        tick.format("%Y-%m-%dT%H:%M:%SZ")
    );
    let data = json!({
        "trigger": trigger.name,
        "schedule": schedule,
        "scheduled_at": tick.to_rfc3339(),
    });
    TriggerEvent {
        id: TriggerEventId::new(),
        trigger: trigger.name.clone(),
        connector: "cron".to_owned(),
        event_type,
        occurred_at: tick,
        idempotency_key: idempotency_key.clone(),
        concurrency_key: format!("cron:{}", trigger.name),
        provider_delivery_id: Some(idempotency_key),
        data: data.clone(),
        raw: data,
    }
}

/// Evaluates `cron` triggers in an active [`ManifestBundle`] and dispatches scheduled events
/// through [`TriggerIngestor`] using persisted SQLite watermarks.
#[derive(Clone)]
pub struct CronRunner {
    state: Arc<dyn StateStore>,
    ingestor: TriggerIngestor,
}

impl Debug for CronRunner {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CronRunner")
            .field("ingestor", &self.ingestor)
            .finish_non_exhaustive()
    }
}

impl CronRunner {
    /// Creates a new [`CronRunner`] backed by `state` and `ingestor`.
    #[must_use]
    pub fn new(state: Arc<dyn StateStore>, ingestor: TriggerIngestor) -> Self {
        Self { state, ingestor }
    }

    /// Evaluates all `cron` triggers in `bundle` as of `now`, initializing missing cursors at
    /// `now` (zero historical backfill) and dispatching every newly due tick.
    ///
    /// Each trigger is evaluated independently: a failing trigger is logged and does not stop
    /// the triggers after it from firing.
    ///
    /// # Errors
    ///
    /// Returns the first [`CronError`] encountered (an invalid schedule, or a persistence or
    /// dispatch failure) after every trigger has been evaluated.
    pub async fn tick_once(
        &self,
        bundle: &ManifestBundle,
        bundle_digest: &BundleDigest,
        now: DateTime<Utc>,
    ) -> Result<Vec<IngestOutcome>, CronError> {
        let mut outcomes = Vec::new();
        let mut first_error = None;
        for trigger in &bundle.triggers {
            if trigger.connector != "cron" {
                continue;
            }
            let Some(schedule) = trigger.schedule.as_deref() else {
                continue;
            };
            if let Err(err) = self
                .tick_trigger(bundle, bundle_digest, trigger, schedule, now, &mut outcomes)
                .await
            {
                tracing::warn!(
                    name: "cron.tick.trigger_failed",
                    trigger = %trigger.name,
                    error = %err,
                    "cron trigger {{trigger}} failed; continuing with remaining triggers"
                );
                first_error.get_or_insert(err);
            }
        }
        first_error.map_or(Ok(outcomes), Err)
    }

    async fn tick_trigger(
        &self,
        bundle: &ManifestBundle,
        bundle_digest: &BundleDigest,
        trigger: &TriggerManifest,
        schedule: &str,
        now: DateTime<Utc>,
        outcomes: &mut Vec<IngestOutcome>,
    ) -> Result<(), CronError> {
        let cursor = self
            .state
            .get_cursor(&trigger.name, CRON_CURSOR_SCOPE)
            .await?;
        let Some(existing) = cursor else {
            // Initialize watermark at "now" with zero historical backfill.
            self.state
                .set_cursor(CursorRecord {
                    trigger_name: trigger.name.clone(),
                    scope: CRON_CURSOR_SCOPE.to_owned(),
                    cursor: now.to_rfc3339(),
                    updated_at: now,
                })
                .await?;
            return Ok(());
        };

        let since =
            DateTime::parse_from_rfc3339(&existing.cursor).map_or(now, |dt| dt.with_timezone(&Utc));
        let ticks = due_ticks(schedule, since, now)?;
        for tick in &ticks {
            let event = build_cron_event(trigger, schedule, *tick);
            let outcome = self
                .ingestor
                .dispatch_canonical_event(bundle, bundle_digest, event)
                .await?;
            outcomes.push(outcome);
        }
        if let Some(&last_tick) = ticks.last() {
            self.state
                .set_cursor(CursorRecord {
                    trigger_name: trigger.name.clone(),
                    scope: CRON_CURSOR_SCOPE.to_owned(),
                    cursor: last_tick.to_rfc3339(),
                    updated_at: now,
                })
                .await?;
        }
        Ok(())
    }

    /// Dispatches all ticks for a named `cron` trigger within `(since, until]` directly without
    /// modifying its stored cursor (useful for deterministic replay and deduplication verification).
    ///
    /// # Errors
    ///
    /// Returns [`CronError`] if the trigger does not exist, lacks a schedule, or dispatch fails.
    pub async fn dispatch_ticks_in_window(
        &self,
        bundle: &ManifestBundle,
        bundle_digest: &BundleDigest,
        trigger_name: &str,
        since: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<Vec<IngestOutcome>, CronError> {
        let trigger = bundle
            .triggers
            .iter()
            .find(|t| t.name == trigger_name && t.connector == "cron")
            .ok_or_else(|| CronError::new(ErrorKind::NotFound(trigger_name.to_owned())))?;
        let schedule = trigger.schedule.as_deref().ok_or_else(|| {
            CronError::new(ErrorKind::InvalidSchedule(format!(
                "cron trigger '{trigger_name}' missing schedule"
            )))
        })?;
        let ticks = due_ticks(schedule, since, until)?;
        let mut outcomes = Vec::with_capacity(ticks.len());
        for tick in ticks {
            let event = build_cron_event(trigger, schedule, tick);
            outcomes.push(
                self.ingestor
                    .dispatch_canonical_event(bundle, bundle_digest, event)
                    .await?,
            );
        }
        Ok(outcomes)
    }
}
