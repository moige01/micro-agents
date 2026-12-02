//! Two-layer Consultation authorization policy, Draft 2020-12 input validation, and timeout clamping.

use std::collections::BTreeMap;
use std::time::Duration;

use ma_core::manifest::{
    AgentConsultDecl, AgentManifest, ConsultationLimits, EgressPolicy, FlowConsultationBinding,
    FlowManifest, FlowStep, InheritWorkspace, ManifestBundle,
};
use ma_proto::ConsultTarget;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::ConsultError;

/// Default maximum consultation nesting depth (ADR-0007).
pub const DEFAULT_MAX_DEPTH: u32 = 2;
/// Default maximum consultation calls per parent Invocation.
pub const DEFAULT_MAX_PER_INVOCATION: u32 = 10;
/// Default maximum simultaneous in-flight consultations per parent Invocation.
pub const DEFAULT_MAX_CONCURRENT_PER_INVOCATION: u32 = 4;
/// Default maximum total consultations across a single Flow Run.
pub const DEFAULT_MAX_PER_FLOW_RUN: u32 = 25;

/// Maximum number of `--attach` files accepted per Consultation (`/run/inputs/*` cap).
pub const MAX_ATTACH_FILES: u32 = 64;
/// Maximum byte length of a single `--attach` file (`32 MiB`).
pub const MAX_ATTACH_SINGLE_FILE_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum aggregate byte length of all `--attach` files in one Consultation (`64 MiB`).
pub const MAX_ATTACH_TOTAL_BYTES: u64 = 64 * 1024 * 1024;

/// Consultation invocation mode (`sync` request/reply or `async` fire-and-forget).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsultMode {
    /// Synchronous request/reply keeping the caller Sandbox alive while awaiting the callee.
    Sync,
    /// Detached asynchronous Invocation scoped strictly to the current Flow Run.
    Async,
}

impl ConsultMode {
    /// Returns the canonical wire string (`"sync"` or `"async"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sync => "sync",
            Self::Async => "async",
        }
    }

    /// Parses a manifest or wire mode string into a [`ConsultMode`].
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "sync" => Some(Self::Sync),
            "async" => Some(Self::Async),
            _ => None,
        }
    }
}

/// Resolved, fully bound Consultation target authorized by both caller Agent and active Flow.
#[derive(Debug, Clone, PartialEq)]
pub struct AuthorizedTarget {
    /// Logical Consultation binding name declared in `flow.consultations`.
    pub binding_name: String,
    /// Resolved target Micro Agent manifest from the active bundle.
    pub callee: AgentManifest,
    /// Intersected permissible modes (`sync`, `async`).
    pub modes: Vec<ConsultMode>,
    /// Workspace sharing policy (`none` or `read_only_base`).
    pub inherit_workspace: InheritWorkspace,
    /// Clamped baseline timeout `min(callee.timeout, flow_binding.timeout)`.
    pub timeout: Duration,
    /// Maximum consultation-level retries configured on the Flow binding (default `0`).
    pub retries: u32,
    /// Secret slot -> Credential Profile name bindings for the callee.
    pub secrets: BTreeMap<String, String>,
    /// Effective Egress Policy bound to the callee.
    pub egress: EgressPolicy,
}

impl AuthorizedTarget {
    /// Returns `true` when `mode` is authorized for this target.
    #[must_use]
    pub fn allows_mode(&self, mode: ConsultMode) -> bool {
        self.modes.contains(&mode)
    }

    /// Converts this authorized target into its Port `5003` wire [`ConsultTarget`] descriptor.
    #[must_use]
    pub fn to_wire_target(&self) -> ConsultTarget {
        ConsultTarget {
            name: self.binding_name.clone(),
            agent: self.callee.name.clone(),
            version: self.callee.version.clone(),
            description: self.callee.description.clone(),
            modes: self
                .modes
                .iter()
                .map(|mode| mode.as_str().to_owned())
                .collect(),
            input_schema_json: serde_json::to_string(&self.callee.input_schema)
                .unwrap_or_else(|_| "{}".to_owned()),
        }
    }
}

/// Effective default-deny Consultation policy computed for a single running Invocation.
#[derive(Debug, Clone, PartialEq)]
pub struct EffectiveConsultationPolicy {
    targets: BTreeMap<String, AuthorizedTarget>,
    limits: ConsultationLimits,
}

impl EffectiveConsultationPolicy {
    /// Creates an empty default-deny policy with zero authorized targets and default limits.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            targets: BTreeMap::new(),
            limits: default_consultation_limits(),
        }
    }

    /// Computes the two-layer Consultation policy for a root Flow invocation step:
    /// `caller_agent.consults` ∩ `step.allow_consult` ∩ `flow.consultations`.
    ///
    /// # Errors
    ///
    /// Returns [`ConsultError`] if the step's caller agent reference is missing or cannot be
    /// resolved from `bundle`.
    pub fn resolve_for_step(
        bundle: &ManifestBundle,
        flow: &FlowManifest,
        step: &FlowStep,
    ) -> Result<Self, ConsultError> {
        let Some(agent_ref) = step.agent.as_deref() else {
            return Err(ConsultError::invalid_input(format!(
                "flow step '{}' has no agent reference",
                step.id
            )));
        };
        let Some(caller_agent) = bundle.resolve_agent(agent_ref) else {
            return Err(ConsultError::invalid_input(format!(
                "flow step '{}' references unresolved agent '{agent_ref}'",
                step.id
            )));
        };
        Ok(Self::resolve_for_caller(
            bundle,
            flow,
            caller_agent,
            &step.allow_consult,
        ))
    }

    /// Computes the two-layer Consultation policy for a caller Micro Agent given an explicit slice
    /// of allowed Flow consultation binding names.
    #[must_use]
    pub fn resolve_for_caller(
        bundle: &ManifestBundle,
        flow: &FlowManifest,
        caller_agent: &AgentManifest,
        allowed_bindings: &[String],
    ) -> Self {
        let limits = flow
            .consultation_limits
            .clone()
            .unwrap_or_else(default_consultation_limits);

        if caller_agent.consults.is_empty() || allowed_bindings.is_empty() {
            return Self {
                targets: BTreeMap::new(),
                limits,
            };
        }

        let mut targets = BTreeMap::new();
        for binding_name in allowed_bindings {
            let Some(binding) = flow.consultations.get(binding_name) else {
                continue;
            };
            if let Some(authorized) = intersect_binding(bundle, caller_agent, binding_name, binding)
            {
                targets.insert(binding_name.clone(), authorized);
            }
        }

        Self { targets, limits }
    }

    /// Computes the nested two-layer Consultation policy for a callee Micro Agent running at
    /// `depth >= 1` (`callee.consults` ∩ `flow.consultations`).
    ///
    /// Returns an empty policy whenever `callee.consults` is empty or `depth >= limits.max_depth`.
    #[must_use]
    pub fn resolve_for_nested_callee(
        bundle: &ManifestBundle,
        flow: &FlowManifest,
        callee_agent: &AgentManifest,
        callee_depth: u32,
    ) -> Self {
        let limits = flow
            .consultation_limits
            .clone()
            .unwrap_or_else(default_consultation_limits);

        if callee_agent.consults.is_empty() || callee_depth >= limits.max_depth {
            return Self {
                targets: BTreeMap::new(),
                limits,
            };
        }

        let all_bindings: Vec<String> = flow.consultations.keys().cloned().collect();
        Self::resolve_for_caller(bundle, flow, callee_agent, &all_bindings)
    }

    /// Returns `true` when zero consultation targets are authorized (default-deny).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.targets.is_empty()
    }

    /// Returns the number of authorized consultation targets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.targets.len()
    }

    /// Returns the effective recursion and call-budget limits for this Flow.
    #[must_use]
    pub fn limits(&self) -> &ConsultationLimits {
        &self.limits
    }

    /// Looks up an authorized consultation target by its Flow binding name.
    #[must_use]
    pub fn target(&self, binding_name: &str) -> Option<&AuthorizedTarget> {
        self.targets.get(binding_name)
    }

    /// Iterates over all authorized targets in deterministic lexicographical order.
    pub fn targets(&self) -> impl Iterator<Item = &AuthorizedTarget> {
        self.targets.values()
    }

    /// Builds the wire target list returned by Port `5003` `ListTargets`.
    #[must_use]
    pub fn wire_targets(&self) -> Vec<ConsultTarget> {
        self.targets
            .values()
            .map(AuthorizedTarget::to_wire_target)
            .collect()
    }

    /// Validates `input` against `target.callee.input_schema` using JSON Schema Draft 2020-12.
    ///
    /// # Errors
    ///
    /// Returns [`ConsultError`] with `is_invalid_input() == true` if the schema cannot be compiled
    /// or `input` violates any schema constraint.
    pub fn validate_input(
        &self,
        target: &AuthorizedTarget,
        input: &Value,
    ) -> Result<(), ConsultError> {
        let validator =
            jsonschema::draft202012::new(&target.callee.input_schema).map_err(|err| {
                ConsultError::invalid_input(format!(
                    "callee '{}' has invalid input_schema: {err}",
                    target.callee.name
                ))
            })?;
        let errors: Vec<String> = validator
            .iter_errors(input)
            .map(|err| err.to_string())
            .collect();
        if !errors.is_empty() {
            return Err(ConsultError::invalid_input(format!(
                "input for '{}' failed input_schema validation: {}",
                target.binding_name,
                errors.join("; ")
            )));
        }
        Ok(())
    }

    /// Clamps the effective Consultation timeout to
    /// `min(caller_hint, callee.timeout, flow_binding.timeout, parent_remaining)`.
    ///
    /// Returns `None` if `parent_remaining` is zero or `caller_hint_ms` is explicitly `Some(0)`.
    #[must_use]
    pub fn compute_effective_timeout(
        &self,
        target: &AuthorizedTarget,
        caller_hint_ms: Option<u64>,
        parent_remaining: Duration,
    ) -> Option<Duration> {
        if parent_remaining.is_zero() {
            return None;
        }
        let mut effective = target.timeout.min(parent_remaining);
        if let Some(hint_ms) = caller_hint_ms {
            if hint_ms == 0 {
                return None;
            }
            effective = effective.min(Duration::from_millis(hint_ms));
        }
        if effective.is_zero() {
            None
        } else {
            Some(effective)
        }
    }
}

/// Returns V1 default [`ConsultationLimits`] from ADR-0007.
#[must_use]
pub const fn default_consultation_limits() -> ConsultationLimits {
    ConsultationLimits {
        max_depth: DEFAULT_MAX_DEPTH,
        max_per_invocation: DEFAULT_MAX_PER_INVOCATION,
        max_concurrent_per_invocation: DEFAULT_MAX_CONCURRENT_PER_INVOCATION,
        max_per_flow_run: DEFAULT_MAX_PER_FLOW_RUN,
    }
}

fn intersect_binding(
    bundle: &ManifestBundle,
    caller_agent: &AgentManifest,
    binding_name: &str,
    binding: &FlowConsultationBinding,
) -> Option<AuthorizedTarget> {
    let callee = bundle.resolve_agent(&binding.agent)?;
    let callee_version = semver::Version::parse(&callee.version).ok()?;

    let mut caller_sync_ok = false;
    let mut caller_detached_ok = false;
    let mut matched_any = false;

    for decl in &caller_agent.consults {
        if !decl_matches_callee(decl, &callee.name, &callee_version) {
            continue;
        }
        matched_any = true;
        for raw_mode in &decl.modes {
            match ConsultMode::parse(raw_mode) {
                Some(ConsultMode::Sync) => caller_sync_ok = true,
                Some(ConsultMode::Async) => caller_detached_ok = true,
                None => {}
            }
        }
    }

    if !matched_any {
        return None;
    }

    let flow_sync_ok = binding
        .modes
        .iter()
        .any(|m| ConsultMode::parse(m) == Some(ConsultMode::Sync));
    let flow_detached_ok = binding
        .modes
        .iter()
        .any(|m| ConsultMode::parse(m) == Some(ConsultMode::Async));

    let mut modes = Vec::with_capacity(2);
    if caller_sync_ok && flow_sync_ok {
        modes.push(ConsultMode::Sync);
    }
    if caller_detached_ok && flow_detached_ok {
        modes.push(ConsultMode::Async);
    }

    if modes.is_empty() {
        return None;
    }

    let timeout = binding
        .timeout
        .map_or(callee.timeout, |flow_to| flow_to.min(callee.timeout));
    let egress = binding
        .egress
        .clone()
        .unwrap_or_else(|| callee.egress.clone());

    Some(AuthorizedTarget {
        binding_name: binding_name.to_owned(),
        callee: callee.clone(),
        modes,
        inherit_workspace: binding.inherit_workspace,
        timeout,
        retries: binding.retries,
        secrets: binding.secrets.clone(),
        egress,
    })
}

fn decl_matches_callee(
    decl: &AgentConsultDecl,
    callee_name: &str,
    callee_version: &semver::Version,
) -> bool {
    let (decl_name, req_opt) = match decl.agent.split_once('@') {
        Some((name, constraint)) => (name, semver::VersionReq::parse(constraint).ok()),
        None => (decl.agent.as_str(), Some(semver::VersionReq::STAR)),
    };
    decl_name == callee_name && req_opt.is_some_and(|req| req.matches(callee_version))
}
