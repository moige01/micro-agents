//! Built-in conditional `ETag` pull poller using persisted SQLite cursors.

use std::fmt::{self, Debug, Formatter};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use ma_core::domain::{CursorRecord, TriggerEvent};
use ma_core::manifest::{ManifestBundle, TriggerManifest, TriggerMode};
use ma_core::traits::{ConnectorError, ResolvedCredential, StateStore};
use ma_secrets::CredentialResolver;

use crate::registry::ConnectorRegistry;

/// Scope key used in the SQLite `cursors` table for per-trigger poll state.
pub const POLL_CURSOR_SCOPE: &str = "poll";

/// Outcome of one conditional poll tick for a single Trigger.
#[derive(Debug, Clone, PartialEq)]
pub struct PolledTriggerEvents {
    /// Trigger manifest name that was polled.
    pub trigger_name: String,
    /// Newly discovered canonical Trigger Events (empty on initial watermark, `304`, or backoff).
    pub events: Vec<TriggerEvent>,
    /// Whether the persisted cursor in SQLite was updated.
    pub cursor_updated: bool,
}

/// Drives conditional `ETag` polling across Triggers using persisted [`StateStore`] cursors.
#[derive(Clone)]
pub struct ConnectorPoller {
    state: Arc<dyn StateStore>,
    connectors: ConnectorRegistry,
    credentials: Arc<CredentialResolver>,
}

impl Debug for ConnectorPoller {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectorPoller")
            .field("connectors", &self.connectors)
            .finish_non_exhaustive()
    }
}

impl ConnectorPoller {
    /// Creates a new [`ConnectorPoller`].
    #[must_use]
    pub fn new(
        state: Arc<dyn StateStore>,
        connectors: ConnectorRegistry,
        credentials: Arc<CredentialResolver>,
    ) -> Self {
        Self {
            state,
            connectors,
            credentials,
        }
    }

    /// Runs one conditional poll cycle for `trigger`, loading and persisting its cursor in SQLite.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError`] if the connector is missing, credentials fail to resolve,
    /// provider polling fails, or cursor persistence fails.
    pub async fn poll_trigger(
        &self,
        trigger: &TriggerManifest,
        now: DateTime<Utc>,
    ) -> Result<PolledTriggerEvents, ConnectorError> {
        if trigger.mode == TriggerMode::Push {
            return Ok(PolledTriggerEvents {
                trigger_name: trigger.name.clone(),
                events: Vec::new(),
                cursor_updated: false,
            });
        }

        let connector = self.connectors.get(&trigger.connector).ok_or_else(|| {
            ConnectorError::unsupported(format!(
                "no connector registered for trigger '{}' (connector '{}')",
                trigger.name, trigger.connector
            ))
        })?;

        let creds = match &trigger.poll_credential {
            Some(profile_name) => self
                .credentials
                .resolve_credential(profile_name)
                .await
                .map_err(|err| {
                    ConnectorError::unauthorized(format!(
                        "failed resolving poll_credential '{profile_name}' for trigger '{}': {err}",
                        trigger.name
                    ))
                })?,
            None => ResolvedCredential::default(),
        };

        let existing_cursor = self
            .state
            .get_cursor(&trigger.name, POLL_CURSOR_SCOPE)
            .await
            .map_err(|err| {
                ConnectorError::backend(format!(
                    "failed loading poll cursor for trigger '{}': {err}",
                    trigger.name
                ))
            })?;

        let prev_cursor_str = existing_cursor.as_ref().map(|c| c.cursor.as_str());
        let batch = connector.poll(trigger, prev_cursor_str, &creds).await?;

        let mut cursor_updated = false;
        if let Some(next_cursor) = batch.next_cursor
            && prev_cursor_str != Some(next_cursor.as_str())
        {
            self.state
                .set_cursor(CursorRecord {
                    trigger_name: trigger.name.clone(),
                    scope: POLL_CURSOR_SCOPE.to_owned(),
                    cursor: next_cursor,
                    updated_at: now,
                })
                .await
                .map_err(|err| {
                    ConnectorError::backend(format!(
                        "failed persisting poll cursor for trigger '{}': {err}",
                        trigger.name
                    ))
                })?;
            cursor_updated = true;
        }

        Ok(PolledTriggerEvents {
            trigger_name: trigger.name.clone(),
            events: batch.events,
            cursor_updated,
        })
    }

    /// Polls every `poll` / `push_or_poll` Trigger declared in `bundle`.
    pub async fn poll_bundle(
        &self,
        bundle: &ManifestBundle,
        now: DateTime<Utc>,
    ) -> Vec<Result<PolledTriggerEvents, ConnectorError>> {
        let mut results = Vec::new();
        for trigger in &bundle.triggers {
            if trigger.mode != TriggerMode::Push
                && self.connectors.get(&trigger.connector).is_some()
            {
                results.push(self.poll_trigger(trigger, now).await);
            }
        }
        results
    }
}
