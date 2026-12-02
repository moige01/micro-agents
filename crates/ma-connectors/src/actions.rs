//! Host-only output-driven Action executor supporting `auto`, `dry_run`, and `require_human`
//! approval gates, crash recovery, and compare-and-swap conflict protection (ADR-0001).

use std::backtrace::Backtrace;
use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};
use std::sync::Arc;

use chrono::Utc;
use ma_core::domain::{ActionRecord, ActionStatus, FailureClass, FailureCode, FlowRunStatus};
use ma_core::ids::{ActionId, FlowRunId};
use ma_core::manifest::ActionApproval;
use ma_core::traits::{
    ActionOutcome, ActionRequest, ConnectorError, ResolvedCredential, SecretError, StateStore,
    StoreError,
};
use ma_secrets::CredentialResolver;
use serde_json::{Value, json};

use crate::normalize::{format_review_marker, parse_review_params, parse_review_target};
use crate::registry::ConnectorRegistry;

/// Canonical error returned by [`ActionExecutor`] operations.
#[derive(Debug)]
pub struct ActionError {
    kind: Box<ErrorKind>,
    backtrace: Backtrace,
}

#[derive(Debug)]
enum ErrorKind {
    NotFound(String),
    Conflict(String),
    InvalidInput(String),
    Policy(String),
    Store(StoreError),
    Secret(SecretError),
    Connector(ConnectorError),
}

impl ActionError {
    fn new(kind: ErrorKind) -> Self {
        Self {
            kind: Box::new(kind),
            backtrace: Backtrace::capture(),
        }
    }

    /// Creates an invalid-input [`ActionError`].
    #[must_use]
    pub fn invalid_input(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidInput(msg.into()))
    }

    /// Creates a policy-violation [`ActionError`].
    #[must_use]
    pub fn policy(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Policy(msg.into()))
    }

    /// Returns `true` when the requested Action or Flow Run was not found.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(*self.kind, ErrorKind::NotFound(_))
    }

    /// Returns `true` when a CAS status transition failed (for example already superseded/cancelled).
    #[must_use]
    pub fn is_conflict(&self) -> bool {
        matches!(*self.kind, ErrorKind::Conflict(_))
    }

    /// Returns `true` when input or manifest parameters were invalid.
    #[must_use]
    pub fn is_invalid_input(&self) -> bool {
        matches!(*self.kind, ErrorKind::InvalidInput(_))
    }

    /// Returns `true` when a security policy (such as ADR-0001 target binding) was violated.
    #[must_use]
    pub fn is_policy(&self) -> bool {
        matches!(*self.kind, ErrorKind::Policy(_))
    }

    /// Returns the captured backtrace for diagnostics.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.backtrace
    }
}

impl Display for ActionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &*self.kind {
            ErrorKind::NotFound(msg) => write!(f, "not found: {msg}"),
            ErrorKind::Conflict(msg) => write!(f, "conflict: {msg}"),
            ErrorKind::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            ErrorKind::Policy(msg) => write!(f, "policy error: {msg}"),
            ErrorKind::Store(err) => write!(f, "state store error: {err}"),
            ErrorKind::Secret(err) => write!(f, "credential error: {err}"),
            ErrorKind::Connector(err) => write!(f, "connector error: {err}"),
        }
    }
}

impl Error for ActionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &*self.kind {
            ErrorKind::Store(err) => Some(err),
            ErrorKind::Secret(err) => Some(err),
            ErrorKind::Connector(err) => Some(err),
            _ => None,
        }
    }
}

impl From<StoreError> for ActionError {
    fn from(err: StoreError) -> Self {
        if err.is_conflict() {
            Self::new(ErrorKind::Conflict(err.to_string()))
        } else if err.is_not_found() {
            Self::new(ErrorKind::NotFound(err.to_string()))
        } else {
            Self::new(ErrorKind::Store(err))
        }
    }
}

impl From<SecretError> for ActionError {
    fn from(err: SecretError) -> Self {
        Self::new(ErrorKind::Secret(err))
    }
}

impl From<ConnectorError> for ActionError {
    fn from(err: ConnectorError) -> Self {
        Self::new(ErrorKind::Connector(err))
    }
}

/// Specification for dispatching a single host-only Action step.
#[derive(Debug, Clone)]
pub struct ActionDispatchSpec {
    /// Owning Flow Run identifier.
    pub flow_run_id: FlowRunId,
    /// Flow step ID.
    pub step_id: String,
    /// Resolved Connector name (`"github"`, `"gitlab"`).
    pub connector: String,
    /// Capability identifier (`"vcs.pr.create_review"`).
    pub capability: String,
    /// Resolved host-side Credential Profile name from `credential_by_connector` or `credential`.
    pub credential_profile: Option<String>,
    /// Approval gate mode (`auto`, `require_human`, or `dry_run`).
    pub approval: ActionApproval,
    /// Trusted host-bound target JSON evaluated strictly from Trigger Event context.
    pub target: Value,
    /// Rendered parameter payload JSON from validated upstream step outputs.
    pub params: Value,
}

/// Result of dispatching an Action step through [`ActionExecutor::dispatch`].
#[derive(Debug, Clone)]
pub enum ActionDispatchOutcome {
    /// Action executed immediately (`approval: auto`).
    Executed {
        /// Persisted terminal Action record.
        record: ActionRecord,
        /// Provider execution outcome and warnings.
        outcome: ActionOutcome,
    },
    /// Action evaluated target/payload without external mutations (`approval: dry_run`).
    DryRun {
        /// Persisted succeeded dry-run Action record.
        record: ActionRecord,
    },
    /// Action paused awaiting explicit human approval (`approval: require_human`).
    WaitingApproval {
        /// Persisted `waiting_approval` Action record.
        record: ActionRecord,
    },
}

/// Executes host-only external Actions with approval gates, CAS transitions, and crash recovery.
#[derive(Clone)]
pub struct ActionExecutor {
    state: Arc<dyn StateStore>,
    connectors: ConnectorRegistry,
    credentials: Arc<CredentialResolver>,
}

impl Debug for ActionExecutor {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionExecutor")
            .field("connectors", &self.connectors)
            .finish_non_exhaustive()
    }
}

impl ActionExecutor {
    /// Creates a new [`ActionExecutor`].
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

    /// Dispatches an Action step according to its [`ActionApproval`] mode.
    ///
    /// # Errors
    ///
    /// Returns [`ActionError`] on missing connector/credentials, invalid target/params,
    /// provider failure, or storage errors.
    pub async fn dispatch(
        &self,
        spec: ActionDispatchSpec,
    ) -> Result<ActionDispatchOutcome, ActionError> {
        let connector = self.connectors.get(&spec.connector).ok_or_else(|| {
            ActionError::invalid_input(format!(
                "no connector registered for action connector '{}'",
                spec.connector
            ))
        })?;

        if spec.capability == "vcs.pr.create_review" {
            let _ = parse_review_target(&spec.target)?;
            let _ = parse_review_params(&spec.params)?;
        }

        let now = Utc::now();
        let action_id = ActionId::new();
        let idempotency_key = format!("{}:{}", spec.flow_run_id, spec.step_id);
        let marker = format_review_marker(&spec.flow_run_id, &spec.step_id);

        match spec.approval {
            ActionApproval::DryRun => {
                let result_json = json!({
                    "dry_run": true,
                    "connector": spec.connector,
                    "capability": spec.capability,
                    "credential_profile": spec.credential_profile,
                    "target": spec.target,
                    "params": spec.params,
                    "marker": marker,
                });
                let record = ActionRecord {
                    id: action_id,
                    flow_run_id: spec.flow_run_id,
                    step_id: spec.step_id,
                    connector: spec.connector,
                    capability: spec.capability,
                    status: ActionStatus::Succeeded,
                    target_json: spec.target,
                    params_json: spec.params,
                    idempotency_key,
                    result_json: Some(result_json),
                    error_message: None,
                    created_at: now,
                    updated_at: now,
                };
                self.state.upsert_action(record.clone()).await?;
                Ok(ActionDispatchOutcome::DryRun { record })
            }
            ActionApproval::RequireHuman => {
                let record = ActionRecord {
                    id: action_id,
                    flow_run_id: spec.flow_run_id,
                    step_id: spec.step_id,
                    connector: spec.connector,
                    capability: spec.capability,
                    status: ActionStatus::WaitingApproval,
                    target_json: spec.target,
                    params_json: spec.params,
                    idempotency_key,
                    result_json: None,
                    error_message: None,
                    created_at: now,
                    updated_at: now,
                };
                self.state.upsert_action(record.clone()).await?;
                Ok(ActionDispatchOutcome::WaitingApproval { record })
            }
            ActionApproval::Auto => {
                self.dispatch_auto(spec, action_id, idempotency_key, connector, now)
                    .await
            }
        }
    }

    async fn dispatch_auto(
        &self,
        spec: ActionDispatchSpec,
        action_id: ActionId,
        idempotency_key: String,
        connector: Arc<dyn ma_core::traits::Connector>,
        now: chrono::DateTime<Utc>,
    ) -> Result<ActionDispatchOutcome, ActionError> {
        let record = ActionRecord {
            id: action_id.clone(),
            flow_run_id: spec.flow_run_id.clone(),
            step_id: spec.step_id.clone(),
            connector: spec.connector.clone(),
            capability: spec.capability.clone(),
            status: ActionStatus::Executing,
            target_json: spec.target.clone(),
            params_json: spec.params.clone(),
            idempotency_key: idempotency_key.clone(),
            result_json: None,
            error_message: None,
            created_at: now,
            updated_at: now,
        };
        self.state.upsert_action(record).await?;

        let creds = match self
            .resolve_action_credentials(spec.credential_profile.as_deref())
            .await
        {
            Ok(c) => c,
            Err(err) => {
                let _ = self
                    .state
                    .transition_action(
                        &action_id,
                        ActionStatus::Executing,
                        ActionStatus::Failed,
                        None,
                        Some(err.to_string()),
                    )
                    .await;
                return Err(err);
            }
        };

        let req = ActionRequest {
            action_id: action_id.clone(),
            flow_run_id: spec.flow_run_id,
            step_id: spec.step_id,
            capability: spec.capability,
            target: spec.target,
            params: spec.params,
            idempotency_key,
        };

        match connector.execute_action(&req, &creds).await {
            Ok(outcome) => {
                let updated = self
                    .state
                    .transition_action(
                        &action_id,
                        ActionStatus::Executing,
                        ActionStatus::Succeeded,
                        Some(outcome.result.clone()),
                        None,
                    )
                    .await?;
                Ok(ActionDispatchOutcome::Executed {
                    record: updated,
                    outcome,
                })
            }
            Err(err) => {
                let _ = self
                    .state
                    .transition_action(
                        &action_id,
                        ActionStatus::Executing,
                        ActionStatus::Failed,
                        None,
                        Some(err.to_string()),
                    )
                    .await;
                Err(ActionError::from(err))
            }
        }
    }

    /// Approves a `waiting_approval` Action via atomic CAS and executes it on the host.
    ///
    /// # Errors
    ///
    /// Returns [`ActionError`] with `is_conflict() == true` (`409 Conflict`) if the Action is
    /// already cancelled/superseded/resolved, or `is_not_found()` if unknown.
    pub async fn approve_action(
        &self,
        action_id: &ActionId,
        credential_profile: Option<&str>,
    ) -> Result<ActionRecord, ActionError> {
        let Some(existing) = self.state.get_action(action_id).await? else {
            return Err(ActionError::new(ErrorKind::NotFound(format!(
                "action '{action_id}'"
            ))));
        };

        if let Some(run) = self.state.get_flow_run(&existing.flow_run_id).await?
            && run.status == FlowRunStatus::Cancelled
        {
            let _ = self
                .state
                .cancel_actions_for_run(
                    &existing.flow_run_id,
                    "owning flow run was cancelled or superseded",
                )
                .await;
            return Err(ActionError::new(ErrorKind::Conflict(format!(
                "action '{action_id}' cannot be approved because flow run '{}' was cancelled",
                existing.flow_run_id
            ))));
        }

        // Atomic CAS WaitingApproval -> Approved (rejects superseded/cancelled/resolved with 409)
        let _approved = self
            .state
            .transition_action(
                action_id,
                ActionStatus::WaitingApproval,
                ActionStatus::Approved,
                None,
                None,
            )
            .await?;

        // Transition Approved -> Executing before external side effect
        let executing = self
            .state
            .transition_action(
                action_id,
                ActionStatus::Approved,
                ActionStatus::Executing,
                None,
                None,
            )
            .await?;

        self.execute_running_action(executing, credential_profile)
            .await
    }

    /// Rejects a `waiting_approval` Action via atomic CAS into the non-retried `rejected` state.
    ///
    /// # Errors
    ///
    /// Returns [`ActionError`] with `is_conflict() == true` if not in `waiting_approval`.
    pub async fn reject_action(
        &self,
        action_id: &ActionId,
        reason: Option<String>,
    ) -> Result<ActionRecord, ActionError> {
        let err_msg = reason
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "rejected by operator".to_owned());
        let updated = self
            .state
            .transition_action(
                action_id,
                ActionStatus::WaitingApproval,
                ActionStatus::Rejected,
                Some(json!({ "rejected": true, "reason": err_msg })),
                Some(err_msg.clone()),
            )
            .await?;

        if let Some(run) = self.state.get_flow_run(&updated.flow_run_id).await?
            && run.status == FlowRunStatus::WaitingApproval
        {
            self.state
                .update_flow_run_status(
                    &updated.flow_run_id,
                    FlowRunStatus::Failed,
                    None,
                    Some(FailureClass::Policy),
                    Some(FailureCode::UserCancelled),
                    Some(format!("action '{}' rejected: {err_msg}", updated.id)),
                )
                .await?;
        }

        Ok(updated)
    }

    /// Marks a `waiting_approval` Action as `timed_out` (non-retried) via atomic CAS.
    ///
    /// # Errors
    ///
    /// Returns [`ActionError`] with `is_conflict() == true` if not in `waiting_approval`.
    pub async fn timeout_action(
        &self,
        action_id: &ActionId,
        reason: Option<String>,
    ) -> Result<ActionRecord, ActionError> {
        let err_msg = reason
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "approval window timed out".to_owned());
        let updated = self
            .state
            .transition_action(
                action_id,
                ActionStatus::WaitingApproval,
                ActionStatus::TimedOut,
                Some(json!({ "timed_out": true, "reason": err_msg })),
                Some(err_msg.clone()),
            )
            .await?;

        if let Some(run) = self.state.get_flow_run(&updated.flow_run_id).await?
            && run.status == FlowRunStatus::WaitingApproval
        {
            self.state
                .update_flow_run_status(
                    &updated.flow_run_id,
                    FlowRunStatus::Failed,
                    None,
                    Some(FailureClass::Resource),
                    Some(FailureCode::ExecutionTimeout),
                    Some(format!("action '{}' timed out: {err_msg}", updated.id)),
                )
                .await?;
        }

        Ok(updated)
    }

    /// Resubmits a `rejected`, `timed_out`, or `failed` Action back into `waiting_approval`.
    ///
    /// Refuses resubmission with `is_conflict() == true` (`409 Conflict`) when the Action or its
    /// owning Flow Run has been cancelled/superseded or already succeeded.
    ///
    /// # Errors
    ///
    /// Returns [`ActionError`] on conflict, not-found, or storage errors.
    pub async fn resubmit_action(&self, action_id: &ActionId) -> Result<ActionRecord, ActionError> {
        let Some(existing) = self.state.get_action(action_id).await? else {
            return Err(ActionError::new(ErrorKind::NotFound(format!(
                "action '{action_id}'"
            ))));
        };

        if !matches!(
            existing.status,
            ActionStatus::Rejected | ActionStatus::TimedOut | ActionStatus::Failed
        ) {
            return Err(ActionError::new(ErrorKind::Conflict(format!(
                "action '{action_id}' in status '{:?}' cannot be resubmitted (only rejected, timed_out, or failed actions can be resubmitted)",
                existing.status
            ))));
        }

        if let Some(run) = self.state.get_flow_run(&existing.flow_run_id).await?
            && run.status == FlowRunStatus::Cancelled
        {
            return Err(ActionError::new(ErrorKind::Conflict(format!(
                "action '{action_id}' cannot be resubmitted because flow run '{}' was cancelled",
                existing.flow_run_id
            ))));
        }

        let updated = self
            .state
            .transition_action(
                action_id,
                existing.status,
                ActionStatus::WaitingApproval,
                None,
                None,
            )
            .await?;

        if let Some(run) = self.state.get_flow_run(&updated.flow_run_id).await?
            && run.status == FlowRunStatus::Failed
        {
            self.state
                .update_flow_run_status(
                    &updated.flow_run_id,
                    FlowRunStatus::WaitingApproval,
                    None,
                    None,
                    None,
                    None,
                )
                .await?;
        }

        Ok(updated)
    }

    /// Recovers an Action left in `executing` or `approved` after a daemon crash.
    ///
    /// # Errors
    ///
    /// Returns [`ActionError`] on conflict, not-found, credential, or connector failure.
    pub async fn recover_action(
        &self,
        action_id: &ActionId,
        credential_profile: Option<&str>,
    ) -> Result<ActionRecord, ActionError> {
        let Some(existing) = self.state.get_action(action_id).await? else {
            return Err(ActionError::new(ErrorKind::NotFound(format!(
                "action '{action_id}'"
            ))));
        };
        let executing = match existing.status {
            ActionStatus::Approved => {
                self.state
                    .transition_action(
                        action_id,
                        ActionStatus::Approved,
                        ActionStatus::Executing,
                        None,
                        None,
                    )
                    .await?
            }
            ActionStatus::Executing => existing,
            other => {
                return Err(ActionError::new(ErrorKind::Conflict(format!(
                    "action '{action_id}' in status '{other:?}' is not eligible for crash recovery"
                ))));
            }
        };
        self.execute_running_action(executing, credential_profile)
            .await
    }

    async fn execute_running_action(
        &self,
        action: ActionRecord,
        credential_profile: Option<&str>,
    ) -> Result<ActionRecord, ActionError> {
        let Some(connector) = self.connectors.get(&action.connector) else {
            let err = ActionError::invalid_input(format!(
                "no connector registered for '{}'",
                action.connector
            ));
            let _ = self.fail_executing_action(&action, &err.to_string()).await;
            return Err(err);
        };

        let creds = match self.resolve_action_credentials(credential_profile).await {
            Ok(c) => c,
            Err(err) => {
                let _ = self.fail_executing_action(&action, &err.to_string()).await;
                return Err(err);
            }
        };

        let req = ActionRequest {
            action_id: action.id.clone(),
            flow_run_id: action.flow_run_id.clone(),
            step_id: action.step_id.clone(),
            capability: action.capability.clone(),
            target: action.target_json.clone(),
            params: action.params_json.clone(),
            idempotency_key: action.idempotency_key.clone(),
        };

        match connector.execute_action(&req, &creds).await {
            Ok(outcome) => {
                let updated = self
                    .state
                    .transition_action(
                        &action.id,
                        ActionStatus::Executing,
                        ActionStatus::Succeeded,
                        Some(outcome.result.clone()),
                        None,
                    )
                    .await?;
                self.maybe_complete_waiting_flow_run(&action.flow_run_id, outcome.result)
                    .await?;
                Ok(updated)
            }
            Err(err) => {
                let _ = self.fail_executing_action(&action, &err.to_string()).await;
                Err(ActionError::from(err))
            }
        }
    }

    async fn fail_executing_action(
        &self,
        action: &ActionRecord,
        err_msg: &str,
    ) -> Result<(), StoreError> {
        let _ = self
            .state
            .transition_action(
                &action.id,
                ActionStatus::Executing,
                ActionStatus::Failed,
                None,
                Some(err_msg.to_owned()),
            )
            .await;
        if let Some(run) = self.state.get_flow_run(&action.flow_run_id).await?
            && run.status == FlowRunStatus::WaitingApproval
        {
            self.state
                .update_flow_run_status(
                    &action.flow_run_id,
                    FlowRunStatus::Failed,
                    None,
                    Some(FailureClass::Connector),
                    Some(FailureCode::InternalError),
                    Some(err_msg.to_owned()),
                )
                .await?;
        }
        Ok(())
    }

    async fn maybe_complete_waiting_flow_run(
        &self,
        flow_run_id: &FlowRunId,
        action_output: Value,
    ) -> Result<(), StoreError> {
        let Some(run) = self.state.get_flow_run(flow_run_id).await? else {
            return Ok(());
        };
        if run.status != FlowRunStatus::WaitingApproval {
            return Ok(());
        }
        let actions = self.state.list_actions_for_run(flow_run_id).await?;
        let still_pending = actions.iter().any(|a| !a.status.is_terminal());
        if !still_pending {
            self.state
                .update_flow_run_status(
                    flow_run_id,
                    FlowRunStatus::Succeeded,
                    Some(action_output),
                    None,
                    None,
                    None,
                )
                .await?;
        }
        Ok(())
    }

    async fn resolve_action_credentials(
        &self,
        credential_profile: Option<&str>,
    ) -> Result<ResolvedCredential, ActionError> {
        match credential_profile {
            Some(name) => Ok(self.credentials.resolve_credential(name).await?),
            None => Ok(ResolvedCredential::default()),
        }
    }
}
