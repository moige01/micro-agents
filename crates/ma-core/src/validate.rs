//! Static validation for manifest bundles, CEL expressions, `MiniJinja` templates, and JSON Schemas.

use std::backtrace::Backtrace;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Display, Formatter};

use schemars::schema_for;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::RuntimeConfig;
use crate::ids::is_valid_sha256_hex;
use crate::manifest::{
    AgentManifest, FlowManifest, MANIFEST_SCHEMA_VERSION, ManifestBundle, StepKind, TriggerManifest,
};

/// Strictness mode governing OCI digest pinning during manifest validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationMode {
    /// Production publish mode: requires `@sha256:<64hex>` pinned OCI image digests.
    Strict,
    /// Local development mode (`micro-agents dev`): permits mutable OCI tags.
    Dev,
}

/// Single static validation diagnostic produced by [`validate_bundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationIssue {
    /// Machine-readable diagnostic code.
    pub code: String,
    /// Manifest path or logical location (for example `flows.pr-review.steps.review`).
    pub path: String,
    /// Human-readable description of the problem.
    pub message: String,
}

/// Result of validating a [`ManifestBundle`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationReport {
    /// Validation errors discovered in the bundle.
    pub issues: Vec<ValidationIssue>,
}

impl ValidationReport {
    /// Returns `true` when zero validation issues were found.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.issues.is_empty()
    }

    fn push(
        &mut self,
        code: impl Into<String>,
        path: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.issues.push(ValidationIssue {
            code: code.into(),
            path: path.into(),
            message: message.into(),
        });
    }
}

/// Error returned when a manifest bundle fails static validation.
#[derive(Debug)]
pub struct ValidationError {
    report: ValidationReport,
    backtrace: Backtrace,
}

impl ValidationError {
    /// Wraps a non-empty [`ValidationReport`] into a canonical [`ValidationError`].
    #[must_use]
    pub fn new(report: ValidationReport) -> Self {
        Self {
            report,
            backtrace: Backtrace::capture(),
        }
    }

    /// Borrows the underlying validation issues.
    #[must_use]
    pub fn report(&self) -> &ValidationReport {
        &self.report
    }

    /// Returns the captured backtrace for diagnostics.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.backtrace
    }
}

impl Display for ValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "manifest validation failed with {} issue(s):",
            self.report.issues.len()
        )?;
        for issue in &self.report.issues {
            write!(
                f,
                "\n  - [{}] {}: {}",
                issue.code, issue.path, issue.message
            )?;
        }
        Ok(())
    }
}

impl Error for ValidationError {}

/// Validates a [`ManifestBundle`] against all V1 static invariants.
#[must_use]
pub fn validate_bundle(
    bundle: &ManifestBundle,
    mode: ValidationMode,
    runtime_config: Option<&RuntimeConfig>,
) -> ValidationReport {
    let mut report = ValidationReport::default();

    validate_triggers(bundle, runtime_config, &mut report);
    validate_agents(bundle, mode, &mut report);
    validate_flows(bundle, runtime_config, &mut report);
    validate_static_consultation_cycles(bundle, &mut report);

    report
}

/// Validates a single CEL expression for V1 syntax compatibility.
///
/// # Errors
///
/// Returns an error message when the CEL expression fails to compile.
pub fn validate_cel_expression(expr: &str) -> Result<(), String> {
    if expr.trim().is_empty() {
        return Err("CEL expression must not be empty".to_owned());
    }
    cel_interpreter::Program::compile(expr)
        .map(|_prog| ())
        .map_err(|err| err.to_string())
}

/// Exports JSON Schemas for `trigger`, `agent`, `flow`, and `runtime-config` (`--export-schemas`).
///
/// # Panics
///
/// Panics only if internal `schemars` schema serialization fails, which cannot occur for static types.
#[must_use]
pub fn export_manifest_schemas() -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    map.insert(
        "trigger".to_owned(),
        serde_json::to_value(schema_for!(TriggerManifest))
            .expect("TriggerManifest schema serialization cannot fail"),
    );
    map.insert(
        "agent".to_owned(),
        serde_json::to_value(schema_for!(AgentManifest))
            .expect("AgentManifest schema serialization cannot fail"),
    );
    map.insert(
        "flow".to_owned(),
        serde_json::to_value(schema_for!(FlowManifest))
            .expect("FlowManifest schema serialization cannot fail"),
    );
    map.insert(
        "runtime-config".to_owned(),
        serde_json::to_value(schema_for!(RuntimeConfig))
            .expect("RuntimeConfig schema serialization cannot fail"),
    );
    map
}

fn validate_triggers(
    bundle: &ManifestBundle,
    runtime_config: Option<&RuntimeConfig>,
    report: &mut ValidationReport,
) {
    let mut seen = BTreeSet::new();
    for trigger in &bundle.triggers {
        let loc = format!("triggers.{}", trigger.name);
        if trigger.schema_version != MANIFEST_SCHEMA_VERSION {
            report.push(
                "unsupported_schema_version",
                &loc,
                format!(
                    "expected schema_version '{MANIFEST_SCHEMA_VERSION}', got '{}'",
                    trigger.schema_version
                ),
            );
        }
        if !seen.insert(trigger.name.as_str()) {
            report.push(
                "duplicate_trigger",
                &loc,
                format!("duplicate trigger name '{}'", trigger.name),
            );
        }
        if let Some(cfg) = runtime_config {
            if let Some(cred) = &trigger.webhook_credential
                && !cfg.credentials.contains_key(cred)
            {
                report.push(
                    "unknown_credential_profile",
                    format!("{loc}.webhook_credential"),
                    format!("credential profile '{cred}' is not defined in runtime.toml"),
                );
            }
            if let Some(cred) = &trigger.poll_credential
                && !cfg.credentials.contains_key(cred)
            {
                report.push(
                    "unknown_credential_profile",
                    format!("{loc}.poll_credential"),
                    format!("credential profile '{cred}' is not defined in runtime.toml"),
                );
            }
        }
    }
}

fn validate_agents(bundle: &ManifestBundle, mode: ValidationMode, report: &mut ValidationReport) {
    let mut seen = BTreeSet::new();
    for agent in &bundle.agents {
        let loc = format!("agents.{}@{}", agent.name, agent.version);
        if agent.schema_version != MANIFEST_SCHEMA_VERSION {
            report.push(
                "unsupported_schema_version",
                &loc,
                format!(
                    "expected schema_version '{MANIFEST_SCHEMA_VERSION}', got '{}'",
                    agent.schema_version
                ),
            );
        }
        if !seen.insert((agent.name.as_str(), agent.version.as_str())) {
            report.push(
                "duplicate_agent",
                &loc,
                format!("duplicate agent '{}@{}'", agent.name, agent.version),
            );
        }
        if semver::Version::parse(&agent.version).is_err() {
            report.push(
                "invalid_semver",
                format!("{loc}.version"),
                format!("agent version '{}' is not valid semver", agent.version),
            );
        }
        if mode == ValidationMode::Strict && !has_pinned_sha256_digest(&agent.image) {
            report.push(
                "unpinned_oci_image",
                format!("{loc}.image"),
                format!(
                    "OCI image '{}' must be pinned with '@sha256:<64 hex>' outside dev mode",
                    agent.image
                ),
            );
        }
        if agent.resources.vcpus == 0 || agent.resources.memory_mib == 0 {
            report.push(
                "invalid_resources",
                format!("{loc}.resources"),
                "vcpus and memory_mib must be greater than zero",
            );
        }
        if let Err(err) = validate_json_schema(&agent.input_schema) {
            report.push(
                "invalid_json_schema",
                format!("{loc}.input_schema"),
                format!("invalid input_schema: {err}"),
            );
        }
        if let Err(err) = validate_json_schema(&agent.output_schema) {
            report.push(
                "invalid_json_schema",
                format!("{loc}.output_schema"),
                format!("invalid output_schema: {err}"),
            );
        }
        let mut jinja = minijinja::Environment::new();
        if let Err(err) = jinja.add_template("prompt", &agent.prompt_template) {
            report.push(
                "invalid_prompt_template",
                format!("{loc}.prompt_template"),
                format!("invalid MiniJinja template: {err}"),
            );
        }
        for consult in &agent.consults {
            if let Err(reason) = validate_agent_ref(bundle, &consult.agent) {
                report.push("unresolved_agent_ref", format!("{loc}.consults"), reason);
            }
        }
    }
}

fn validate_flows(
    bundle: &ManifestBundle,
    runtime_config: Option<&RuntimeConfig>,
    report: &mut ValidationReport,
) {
    let trigger_map: BTreeMap<&str, &TriggerManifest> = bundle
        .triggers
        .iter()
        .map(|t| (t.name.as_str(), t))
        .collect();

    let mut seen_flows = BTreeSet::new();
    for flow in &bundle.flows {
        let loc = format!("flows.{}", flow.name);
        if flow.schema_version != MANIFEST_SCHEMA_VERSION {
            report.push(
                "unsupported_schema_version",
                &loc,
                format!(
                    "expected schema_version '{MANIFEST_SCHEMA_VERSION}', got '{}'",
                    flow.schema_version
                ),
            );
        }
        if !seen_flows.insert(flow.name.as_str()) {
            report.push(
                "duplicate_flow",
                &loc,
                format!("duplicate flow name '{}'", flow.name),
            );
        }

        let mut bound_connectors = BTreeSet::new();
        for binding in &flow.triggers {
            if let Some(trigger) = trigger_map.get(binding.trigger_ref.as_str()) {
                bound_connectors.insert(trigger.connector.as_str());
            } else {
                report.push(
                    "unknown_trigger_ref",
                    format!("{loc}.triggers"),
                    format!("trigger '{}' is not defined in bundle", binding.trigger_ref),
                );
            }
            if let Some(filter) = &binding.filter
                && let Err(err) = validate_cel_expression(filter)
            {
                report.push(
                    "invalid_cel",
                    format!("{loc}.triggers.{}.filter", binding.trigger_ref),
                    format!("invalid CEL filter: {err}"),
                );
            }
        }

        if let Some(concurrency) = &flow.concurrency
            && let Err(err) = validate_cel_expression(&concurrency.group)
        {
            report.push(
                "invalid_cel",
                format!("{loc}.concurrency.group"),
                format!("invalid CEL concurrency group: {err}"),
            );
        }

        for (cname, cbinding) in &flow.consultations {
            if let Err(reason) = validate_agent_ref(bundle, &cbinding.agent) {
                report.push(
                    "unresolved_agent_ref",
                    format!("{loc}.consultations.{cname}"),
                    reason,
                );
            }
        }

        validate_flow_steps(bundle, flow, &bound_connectors, runtime_config, report);
    }
}

fn validate_flow_steps(
    bundle: &ManifestBundle,
    flow: &FlowManifest,
    bound_connectors: &BTreeSet<&str>,
    runtime_config: Option<&RuntimeConfig>,
    report: &mut ValidationReport,
) {
    let loc = format!("flows.{}", flow.name);
    if flow.steps.is_empty() {
        report.push("empty_flow", &loc, "flow must declare at least one step");
        return;
    }

    let mut step_ids = BTreeSet::new();
    for step in &flow.steps {
        if !step_ids.insert(step.id.as_str()) {
            report.push(
                "duplicate_step_id",
                format!("{loc}.steps.{}", step.id),
                format!("duplicate step id '{}'", step.id),
            );
        }
    }

    for step in &flow.steps {
        let step_loc = format!("{loc}.steps.{}", step.id);
        for dep in &step.depends_on {
            if !step_ids.contains(dep.as_str()) {
                report.push(
                    "unknown_step_dependency",
                    format!("{step_loc}.depends_on"),
                    format!("depends_on references unknown step '{dep}'"),
                );
            }
        }

        if let Some(when_expr) = &step.when
            && let Err(err) = validate_cel_expression(when_expr)
        {
            report.push(
                "invalid_cel",
                format!("{step_loc}.when"),
                format!("invalid CEL expression: {err}"),
            );
        }

        match step.kind {
            StepKind::Invocation => {
                validate_invocation_step(
                    bundle,
                    flow,
                    step,
                    &step_loc,
                    bound_connectors,
                    runtime_config,
                    report,
                );
            }
            StepKind::Action => {
                validate_action_step(step, &step_loc, bound_connectors, runtime_config, report);
            }
        }
    }

    if has_dag_cycle(flow) {
        report.push(
            "cyclic_flow_dag",
            format!("{loc}.steps"),
            format!("flow '{}' contains a dependency cycle in steps", flow.name),
        );
    }
}

fn validate_invocation_step(
    bundle: &ManifestBundle,
    flow: &FlowManifest,
    step: &crate::manifest::FlowStep,
    step_loc: &str,
    bound_connectors: &BTreeSet<&str>,
    runtime_config: Option<&RuntimeConfig>,
    report: &mut ValidationReport,
) {
    if let Some(agent_ref) = &step.agent {
        if let Err(reason) = validate_agent_ref(bundle, agent_ref) {
            report.push("unresolved_agent_ref", format!("{step_loc}.agent"), reason);
        }
    } else {
        report.push(
            "missing_agent",
            format!("{step_loc}.agent"),
            "invocation step must specify an agent",
        );
    }
    for consult_name in &step.allow_consult {
        if !flow.consultations.contains_key(consult_name) {
            report.push(
                "unknown_consultation_binding",
                format!("{step_loc}.allow_consult"),
                format!("allow_consult references undeclared flow consultation '{consult_name}'"),
            );
        }
    }
    for (k, expr) in &step.inputs {
        if let Err(err) = validate_cel_expression(expr) {
            report.push(
                "invalid_cel",
                format!("{step_loc}.inputs.{k}"),
                format!("invalid CEL expression: {err}"),
            );
        }
    }
    if let Some(ws) = &step.workspace {
        validate_workspace_cel_and_creds(ws, step_loc, bound_connectors, runtime_config, report);
    }
}

fn validate_action_step(
    step: &crate::manifest::FlowStep,
    step_loc: &str,
    bound_connectors: &BTreeSet<&str>,
    runtime_config: Option<&RuntimeConfig>,
    report: &mut ValidationReport,
) {
    if let Some(conn) = &step.connector {
        if is_dynamic_event_connector(conn) {
            if let Err(err) = validate_cel_expression(conn) {
                report.push(
                    "invalid_cel",
                    format!("{step_loc}.connector"),
                    format!("invalid CEL connector expression: {err}"),
                );
            }
            validate_credential_coverage(
                &step.credential_by_connector,
                bound_connectors,
                &format!("{step_loc}.credential_by_connector"),
                runtime_config,
                report,
            );
        }
    } else {
        report.push(
            "missing_connector",
            format!("{step_loc}.connector"),
            "action step must specify a connector",
        );
    }
    for (k, expr) in &step.target {
        if let Err(err) = validate_cel_expression(expr) {
            report.push(
                "invalid_cel",
                format!("{step_loc}.target.{k}"),
                format!("invalid CEL expression: {err}"),
            );
        }
    }
    for (k, expr) in &step.params {
        if let Err(err) = validate_cel_expression(expr) {
            report.push(
                "invalid_cel",
                format!("{step_loc}.params.{k}"),
                format!("invalid CEL expression: {err}"),
            );
        }
    }
}

fn validate_workspace_cel_and_creds(
    ws: &crate::manifest::WorkspaceSpec,
    step_loc: &str,
    bound_connectors: &BTreeSet<&str>,
    runtime_config: Option<&RuntimeConfig>,
    report: &mut ValidationReport,
) {
    for (field, expr_opt) in [
        ("repo", &ws.repo),
        ("clone_url", &ws.clone_url),
        ("head_sha", &ws.head_sha),
        ("base_sha", &ws.base_sha),
    ] {
        if let Some(expr) = expr_opt
            && let Err(err) = validate_cel_expression(expr)
        {
            report.push(
                "invalid_cel",
                format!("{step_loc}.workspace.{field}"),
                format!("invalid CEL expression: {err}"),
            );
        }
    }

    if let Some(conn) = &ws.connector
        && is_dynamic_event_connector(conn)
    {
        if let Err(err) = validate_cel_expression(conn) {
            report.push(
                "invalid_cel",
                format!("{step_loc}.workspace.connector"),
                format!("invalid CEL expression: {err}"),
            );
        }
        validate_credential_coverage(
            &ws.credential_by_connector,
            bound_connectors,
            &format!("{step_loc}.workspace.credential_by_connector"),
            runtime_config,
            report,
        );
    }
}

fn validate_credential_coverage(
    cred_map: &BTreeMap<String, String>,
    bound_connectors: &BTreeSet<&str>,
    loc: &str,
    runtime_config: Option<&RuntimeConfig>,
    report: &mut ValidationReport,
) {
    for connector in bound_connectors {
        if let Some(profile_name) = cred_map.get(*connector) {
            if let Some(cfg) = runtime_config
                && !cfg.credentials.contains_key(profile_name)
            {
                report.push(
                    "unknown_credential_profile",
                    format!("{loc}.{connector}"),
                    format!("credential profile '{profile_name}' is not defined in runtime.toml"),
                );
            }
        } else {
            report.push(
                "incomplete_credential_by_connector",
                loc,
                format!(
                    "connector '{connector}' bound via flow triggers is missing from credential_by_connector"
                ),
            );
        }
    }
}

fn is_dynamic_event_connector(connector: &str) -> bool {
    connector.trim() == "event.connector"
}

fn has_pinned_sha256_digest(image: &str) -> bool {
    let Some((prefix, digest)) = image.rsplit_once("@sha256:") else {
        return false;
    };
    !prefix.is_empty() && is_valid_sha256_hex(digest)
}

fn validate_json_schema(schema: &Value) -> Result<(), String> {
    if !schema.is_object() {
        return Err("schema root must be a JSON object".to_owned());
    }
    jsonschema::draft202012::options()
        .build(schema)
        .map(|_validator| ())
        .map_err(|err| err.to_string())
}

fn validate_agent_ref(bundle: &ManifestBundle, agent_ref: &str) -> Result<(), String> {
    let (name, constraint_str) = match agent_ref.split_once('@') {
        Some((n, c)) => (n, Some(c)),
        None => (agent_ref, None),
    };
    if let Some(constraint) = constraint_str
        && semver::VersionReq::parse(constraint).is_err()
    {
        return Err(format!(
            "invalid semver constraint '{constraint}' in agent reference '{agent_ref}'"
        ));
    }
    if bundle.resolve_agent(agent_ref).is_none() {
        return Err(format!(
            "no Micro Agent in bundle satisfies reference '{agent_ref}' (agent '{name}')"
        ));
    }
    Ok(())
}

fn has_dag_cycle(flow: &FlowManifest) -> bool {
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for step in &flow.steps {
        adj.entry(step.id.as_str()).or_default();
        for dep in &step.depends_on {
            adj.entry(step.id.as_str()).or_default().push(dep.as_str());
        }
    }
    has_directed_cycle(&adj)
}

fn validate_static_consultation_cycles(bundle: &ManifestBundle, report: &mut ValidationReport) {
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for agent in &bundle.agents {
        let entry = adj.entry(agent.name.as_str()).or_default();
        for consult in &agent.consults {
            if let Some(target) = bundle.resolve_agent(&consult.agent) {
                entry.push(target.name.as_str());
            }
        }
    }
    for flow in &bundle.flows {
        for step in &flow.steps {
            let Some(caller_ref) = &step.agent else {
                continue;
            };
            let Some(caller) = bundle.resolve_agent(caller_ref) else {
                continue;
            };
            for consult_name in &step.allow_consult {
                if let Some(binding) = flow.consultations.get(consult_name)
                    && let Some(target) = bundle.resolve_agent(&binding.agent)
                {
                    adj.entry(caller.name.as_str())
                        .or_default()
                        .push(target.name.as_str());
                }
            }
        }
    }

    if has_directed_cycle(&adj) {
        report.push(
            "cyclic_consultation_graph",
            "agents.consults",
            "static consultation graph contains a cycle",
        );
    }
}

fn has_directed_cycle(adj: &BTreeMap<&str, Vec<&str>>) -> bool {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Color {
        White,
        Gray,
        Black,
    }

    fn dfs<'a>(
        node: &'a str,
        adj: &BTreeMap<&'a str, Vec<&'a str>>,
        colors: &mut BTreeMap<&'a str, Color>,
    ) -> bool {
        colors.insert(node, Color::Gray);
        if let Some(neighbors) = adj.get(node) {
            for &next in neighbors {
                match colors.get(next).copied().unwrap_or(Color::White) {
                    Color::Gray => return true,
                    Color::White => {
                        if dfs(next, adj, colors) {
                            return true;
                        }
                    }
                    Color::Black => {}
                }
            }
        }
        colors.insert(node, Color::Black);
        false
    }

    let mut colors: BTreeMap<&str, Color> = BTreeMap::new();
    for &node in adj.keys() {
        if colors.get(node).copied().unwrap_or(Color::White) == Color::White
            && dfs(node, adj, &mut colors)
        {
            return true;
        }
    }
    false
}
