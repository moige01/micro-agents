//! Declarative YAML manifests (`Trigger`, `Micro Agent`, `Flow`) and immutable bundle loading.

use std::backtrace::Backtrace;
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::ids::BundleDigest;

/// Canonical schema version for all V1 YAML manifests.
pub const MANIFEST_SCHEMA_VERSION: &str = "v1";

/// Error returned while reading or deserializing YAML manifests from disk.
#[derive(Debug)]
pub struct ManifestError {
    kind: ErrorKind,
    backtrace: Backtrace,
}

#[derive(Debug)]
enum ErrorKind {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Yaml {
        path: PathBuf,
        message: String,
    },
    Serialize(String),
}

impl ManifestError {
    fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            backtrace: Backtrace::capture(),
        }
    }

    /// Returns `true` when YAML parsing failed (including unknown fields).
    #[must_use]
    pub fn is_yaml(&self) -> bool {
        matches!(self.kind, ErrorKind::Yaml { .. })
    }

    /// Returns the captured backtrace for diagnostics.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.backtrace
    }
}

impl Display for ManifestError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &self.kind {
            ErrorKind::Io { path, source } => {
                write!(f, "failed reading manifest '{}': {source}", path.display())
            }
            ErrorKind::Yaml { path, message } => {
                write!(f, "invalid YAML manifest '{}': {message}", path.display())
            }
            ErrorKind::Serialize(msg) => write!(f, "failed serializing manifest bundle: {msg}"),
        }
    }
}

impl Error for ManifestError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.kind {
            ErrorKind::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Ingestion delivery mode supported by a Trigger manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TriggerMode {
    /// Inbound push webhooks only.
    Push,
    /// Conditional `ETag` polling only.
    Poll,
    /// Both inbound push webhooks and conditional polling with transactional dedup.
    PushOrPoll,
}

/// Declarative Trigger manifest (`triggers/*.yaml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TriggerManifest {
    /// Manifest schema version (`"v1"`).
    pub schema_version: String,
    /// Unique Trigger name referenced by Flows.
    pub name: String,
    /// Compiled-in Connector name (`github`, `gitlab`, `http`, `cron`).
    pub connector: String,
    /// Delivery mode (`push`, `poll`, or `push_or_poll`).
    pub mode: TriggerMode,
    /// Credential Profile name used to verify inbound webhooks.
    #[serde(default)]
    pub webhook_credential: Option<String>,
    /// Credential Profile name used for `ETag` conditional polling.
    #[serde(default)]
    pub poll_credential: Option<String>,
    /// Polling cadence for `poll` / `push_or_poll` triggers.
    #[serde(default, with = "humantime_serde")]
    #[schemars(with = "Option<String>")]
    pub poll_interval: Option<Duration>,
    /// Optional cron schedule expression for `cron` triggers.
    #[serde(default)]
    pub schedule: Option<String>,
    /// Explicit repository allowlist / poller target globs.
    #[serde(default)]
    pub repos: Vec<String>,
    /// Canonical event types emitted by this trigger.
    #[serde(default)]
    pub events: Vec<String>,
}

/// Per-Sandbox compute and scratch disk resource allocation for a Micro Agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    /// Virtual CPU count.
    pub vcpus: u32,
    /// Guest RAM allocation in MiB.
    pub memory_mib: u64,
    /// Ephemeral scratch ext4 disk size in MiB.
    pub scratch_disk_mib: u64,
}

/// Host-side coding agent CLI profile selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CliProfile {
    /// Anthropic Claude Code headless non-interactive profile.
    Claude,
    /// `OpenAI` Codex headless CLI profile.
    Codex,
    /// `OpenCode` headless CLI profile.
    Opencode,
    /// Custom user-specified CLI command.
    Custom,
}

/// Strategy for collecting structured JSON output from a Micro Agent Invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OutputMode {
    /// Agent writes `/run/output.json` harvested over Port `5005`.
    File,
    /// Host extracts structured JSON directly from Port `5004` `stdout`.
    StdoutJson,
}

/// CLI execution and output extraction configuration inside a Micro Agent manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CliConfig {
    /// Host-side CLI profile.
    pub profile: CliProfile,
    /// Output collection mode (`file` or `stdout_json`).
    #[serde(default = "default_output_mode")]
    pub output_mode: OutputMode,
    /// Optional command override for `custom` or specialized invocations.
    #[serde(default)]
    pub command: Option<String>,
    /// Optional explicit CLI argument list.
    #[serde(default)]
    pub args: Vec<String>,
    /// Optional working directory inside the Sandbox (defaults to `/workspace`).
    #[serde(default)]
    pub workdir: Option<String>,
}

const fn default_output_mode() -> OutputMode {
    OutputMode::File
}

/// Environment variable target receiving a host-minted `ma_sec_*` Sentinel Token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretBinding {
    /// Environment variable name injected into the guest CLI process.
    pub env: String,
}

/// Declarative outbound network allowlist for a Micro Agent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EgressPolicy {
    /// Explicit additional allowed domains or rules (empty baseline = Credential Profile hosts only).
    #[serde(default)]
    pub allow: Vec<String>,
}

/// Consultation target declared as permissible by a Micro Agent manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentConsultDecl {
    /// Semver reference to target Micro Agent (for example `sheriff@^1.0`).
    pub agent: String,
    /// Permitted consultation modes (`sync`, `async`).
    #[serde(default)]
    pub modes: Vec<String>,
}

/// Declarative Micro Agent manifest (`agents/*.yaml`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentManifest {
    /// Manifest schema version (`"v1"`).
    pub schema_version: String,
    /// Unique Micro Agent name.
    pub name: String,
    /// Semver version string (for example `1.0.0`).
    pub version: String,
    /// Concise human-readable description.
    #[serde(default)]
    pub description: String,
    /// OCI rootfs image reference (pinned `@sha256:<64hex>` in strict mode).
    pub image: String,
    /// Sandbox vCPU, RAM, and scratch disk limits.
    pub resources: ResourceLimits,
    /// Maximum agent execution timeout.
    #[serde(with = "humantime_serde")]
    #[schemars(with = "String")]
    pub timeout: Duration,
    /// Coding CLI profile and output mode.
    pub cli: CliConfig,
    /// Logical secret slot declarations mapped to guest env vars.
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretBinding>,
    /// Static environment variables merged at manifest precedence.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Default-deny Egress Policy baseline.
    #[serde(default)]
    pub egress: EgressPolicy,
    /// Permissible downstream Consultation declarations.
    #[serde(default)]
    pub consults: Vec<AgentConsultDecl>,
    /// JSON Schema Draft 2020-12 validating `/run/input.json`.
    pub input_schema: Value,
    /// JSON Schema Draft 2020-12 validating `/run/output.json` (or `stdout_json`).
    pub output_schema: Value,
    /// `MiniJinja` prompt template rendered to `/run/prompt.md`.
    pub prompt_template: String,
}

/// Trigger binding attached to a Flow manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FlowTriggerBinding {
    /// Referenced Trigger manifest name.
    #[serde(rename = "ref")]
    pub trigger_ref: String,
    /// Optional CEL boolean filter predicate evaluated against `event`.
    #[serde(default)]
    pub filter: Option<String>,
}

/// Action to take when a new Flow Run matches an active concurrency group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConcurrencyConflict {
    /// Immediately cancel active and `waiting_approval` runs in the same group.
    CancelInProgress,
    /// Queue behind active runs in the same group.
    Queue,
    /// Allow concurrent runs in the same group.
    Allow,
}

/// Per-Flow concurrency control configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConcurrencyConfig {
    /// CEL expression deriving the concurrency group key.
    pub group: String,
    /// Conflict resolution strategy.
    pub on_conflict: ConcurrencyConflict,
}

/// Per-Flow Consultation recursion and fan-out guardrails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConsultationLimits {
    /// Maximum consultation call depth (default `2`).
    pub max_depth: u32,
    /// Maximum consultation calls per parent Invocation.
    pub max_per_invocation: u32,
    /// Maximum simultaneous in-flight consultations per parent Invocation.
    pub max_concurrent_per_invocation: u32,
    /// Maximum total consultations across the entire Flow Run.
    pub max_per_flow_run: u32,
}

/// Workspace inheritance mode for a Consultation callee.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InheritWorkspace {
    /// Do not mount the caller's workspace.
    None,
    /// Mount the exact same host RO ext4 Workspace block directly at `/workspace`.
    ReadOnlyBase,
}

/// Flow-level binding configuring a Consultation target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FlowConsultationBinding {
    /// Semver target agent reference (for example `sheriff@^1.0`).
    pub agent: String,
    /// Permitted consultation modes (`sync`, `async`).
    #[serde(default)]
    pub modes: Vec<String>,
    /// Workspace sharing mode (`none` or `read_only_base`).
    #[serde(default = "default_inherit_workspace")]
    pub inherit_workspace: InheritWorkspace,
    /// Optional consultation timeout override.
    #[serde(default, with = "humantime_serde")]
    #[schemars(with = "Option<String>")]
    pub timeout: Option<Duration>,
    /// Maximum retries for this consultation binding (defaults to `0`).
    #[serde(default)]
    pub retries: u32,
    /// Secret slot -> Credential Profile name bindings.
    #[serde(default)]
    pub secrets: BTreeMap<String, String>,
    /// Optional egress policy override.
    #[serde(default)]
    pub egress: Option<EgressPolicy>,
}

const fn default_inherit_workspace() -> InheritWorkspace {
    InheritWorkspace::None
}

/// Step retry backoff curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BackoffKind {
    /// Fixed delay between retries.
    Fixed,
    /// Exponential backoff between retries.
    Exponential,
}

/// Per-step retry configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RetryPolicy {
    /// Maximum retry attempts after the initial try.
    pub max: u32,
    /// Backoff curve between attempts.
    #[serde(default = "default_backoff_kind")]
    pub backoff: BackoffKind,
}

const fn default_backoff_kind() -> BackoffKind {
    BackoffKind::Exponential
}

/// Workspace source type for a Flow invocation step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceSource {
    /// Host bare git mirror + immutable RO ext4 snapshot.
    Git,
    /// Ephemeral local directory snapshot (used in `micro-agents dev`).
    LocalPath,
}

/// Declarative Workspace specification attached to an invocation step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSpec {
    /// Workspace source (`git` or `local_path`).
    pub source: WorkspaceSource,
    /// Optional connector name or CEL expression (for example `'event.connector'`).
    #[serde(default)]
    pub connector: Option<String>,
    /// Credential Profile lookup table keyed by connector name.
    #[serde(default)]
    pub credential_by_connector: BTreeMap<String, String>,
    /// Optional single Credential Profile name for non-cross-provider flows.
    #[serde(default)]
    pub credential: Option<String>,
    /// Repository slug CEL expression (for git workspaces).
    #[serde(default)]
    pub repo: Option<String>,
    /// Clone URL CEL expression (for git workspaces).
    #[serde(default)]
    pub clone_url: Option<String>,
    /// Head commit SHA CEL expression.
    #[serde(default)]
    pub head_sha: Option<String>,
    /// Base commit SHA CEL expression.
    #[serde(default)]
    pub base_sha: Option<String>,
    /// Local host path (for `local_path` workspaces).
    #[serde(default)]
    pub path: Option<String>,
    /// Guest mount mode (`read_only` or `read_write`).
    #[serde(default = "default_workspace_mode_str")]
    pub mode: String,
    /// Shallow git clone depth.
    #[serde(default)]
    pub depth: Option<u32>,
    /// Git submodule policy (`none` or `same_host_https`).
    #[serde(default)]
    pub submodules: Option<String>,
    /// Whether git-lfs smudge is enabled.
    #[serde(default)]
    pub lfs: Option<bool>,
    /// Optional sparse checkout paths.
    #[serde(default)]
    pub sparse_paths: Vec<String>,
}

fn default_workspace_mode_str() -> String {
    "read_only".to_owned()
}

/// Step discriminator (`invocation` or `action`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StepKind {
    /// Executes a Micro Agent inside a Sandbox.
    Invocation,
    /// Executes a trusted host-only external Action.
    Action,
}

/// Human approval gate mode for a host-only Action step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActionApproval {
    /// Execute immediately once upstream dependencies succeed.
    Auto,
    /// Pause Flow Run in `waiting_approval` until explicit operator approval.
    RequireHuman,
    /// Evaluate target bindings and params without performing external mutations.
    DryRun,
}

/// Declarative step within a Flow DAG (`flows/*.yaml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FlowStep {
    /// Unique step identifier within the Flow.
    pub id: String,
    /// Step kind (`invocation` or `action`).
    pub kind: StepKind,
    /// Upstream step IDs that must complete before this step runs.
    #[serde(default)]
    pub depends_on: Vec<String>,
    /// Optional CEL boolean guard expression controlling execution.
    #[serde(default)]
    pub when: Option<String>,
    /// Semver Micro Agent constraint (required when `kind == invocation`).
    #[serde(default)]
    pub agent: Option<String>,
    /// Optional step retry policy.
    #[serde(default)]
    pub retries: Option<RetryPolicy>,
    /// Authorized consultation binding names for this step.
    #[serde(default)]
    pub allow_consult: Vec<String>,
    /// Secret slot -> Credential Profile name bindings.
    #[serde(default)]
    pub secrets: BTreeMap<String, String>,
    /// Optional Workspace attachment specification.
    #[serde(default)]
    pub workspace: Option<WorkspaceSpec>,
    /// CEL input mapping expressions evaluated into `/run/input.json`.
    #[serde(default)]
    pub inputs: BTreeMap<String, String>,
    /// Connector name or CEL expression (for `action` steps).
    #[serde(default)]
    pub connector: Option<String>,
    /// Connector capability identifier (for `action` steps).
    #[serde(default)]
    pub capability: Option<String>,
    /// Credential Profile lookup table keyed by connector name.
    #[serde(default)]
    pub credential_by_connector: BTreeMap<String, String>,
    /// Optional single Credential Profile name for non-cross-provider actions.
    #[serde(default)]
    pub credential: Option<String>,
    /// Approval mode for `action` steps.
    #[serde(default)]
    pub approval: Option<ActionApproval>,
    /// Trusted host-bound Action target CEL expressions.
    #[serde(default)]
    pub target: BTreeMap<String, String>,
    /// Action parameter CEL expressions.
    #[serde(default)]
    pub params: BTreeMap<String, String>,
}

/// Declarative Flow manifest (`flows/*.yaml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FlowManifest {
    /// Manifest schema version (`"v1"`).
    pub schema_version: String,
    /// Unique Flow name.
    pub name: String,
    /// Trigger bindings that initiate this Flow automatically.
    #[serde(default)]
    pub triggers: Vec<FlowTriggerBinding>,
    /// Optional concurrency group policy.
    #[serde(default)]
    pub concurrency: Option<ConcurrencyConfig>,
    /// Whether the Flow cancels sibling branches on first step failure.
    #[serde(default)]
    pub fail_fast: bool,
    /// Optional consultation recursion and call limits.
    #[serde(default)]
    pub consultation_limits: Option<ConsultationLimits>,
    /// Named consultation target bindings available to steps via `allow_consult`.
    #[serde(default)]
    pub consultations: BTreeMap<String, FlowConsultationBinding>,
    /// Ordered list of DAG steps.
    pub steps: Vec<FlowStep>,
}

/// Complete immutable bundle of Trigger, Micro Agent, and Flow manifests.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ManifestBundle {
    /// Trigger manifests included in the bundle.
    pub triggers: Vec<TriggerManifest>,
    /// Micro Agent manifests included in the bundle.
    pub agents: Vec<AgentManifest>,
    /// Flow manifests included in the bundle.
    pub flows: Vec<FlowManifest>,
}

impl ManifestBundle {
    /// Finds a Flow manifest by exact name.
    #[must_use]
    pub fn find_flow(&self, name: &str) -> Option<&FlowManifest> {
        self.flows.iter().find(|flow| flow.name == name)
    }

    /// Resolves a semver Micro Agent reference (`name@constraint` or exact `name`) to the highest
    /// matching [`AgentManifest`] version in the bundle.
    #[must_use]
    pub fn resolve_agent(&self, agent_ref: &str) -> Option<&AgentManifest> {
        let (name, req_opt) = match agent_ref.split_once('@') {
            Some((n, constraint)) => (n, semver::VersionReq::parse(constraint).ok()),
            None => (agent_ref, Some(semver::VersionReq::STAR)),
        };
        let req = req_opt?;
        self.agents
            .iter()
            .filter(|a| a.name == name)
            .filter_map(|a| {
                let ver = semver::Version::parse(&a.version).ok()?;
                req.matches(&ver).then_some((ver, a))
            })
            .max_by(|(v1, _), (v2, _)| v1.cmp(v2))
            .map(|(_, agent)| agent)
    }
}

/// Loads all YAML manifests under `<dir>/{triggers,agents,flows}/*.{yaml,yml}` into a sorted
/// [`ManifestBundle`].
///
/// # Errors
///
/// Returns [`ManifestError`] when reading files fails or any YAML file violates its strict
/// schema (`deny_unknown_fields`).
pub fn load_bundle_from_dir(root: impl AsRef<Path>) -> Result<ManifestBundle, ManifestError> {
    let root = root.as_ref();
    let mut triggers = load_yaml_dir::<TriggerManifest>(&root.join("triggers"))?;
    let mut agents = load_yaml_dir::<AgentManifest>(&root.join("agents"))?;
    let mut flows = load_yaml_dir::<FlowManifest>(&root.join("flows"))?;

    triggers.sort_by(|a, b| a.name.cmp(&b.name));
    agents.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));
    flows.sort_by(|a, b| a.name.cmp(&b.name));

    Ok(ManifestBundle {
        triggers,
        agents,
        flows,
    })
}

fn load_yaml_dir<T>(dir: &Path) -> Result<Vec<T>, ManifestError>
where
    T: for<'de> Deserialize<'de>,
{
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut paths = Vec::new();
    let entries = fs::read_dir(dir).map_err(|source| {
        ManifestError::new(ErrorKind::Io {
            path: dir.to_path_buf(),
            source,
        })
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|source| {
            ManifestError::new(ErrorKind::Io {
                path: dir.to_path_buf(),
                source,
            })
        })?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let is_yaml = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"));
        if is_yaml {
            paths.push(path);
        }
    }
    paths.sort();

    let mut out = Vec::with_capacity(paths.len());
    for path in paths {
        let content = fs::read_to_string(&path).map_err(|source| {
            ManifestError::new(ErrorKind::Io {
                path: path.clone(),
                source,
            })
        })?;
        let parsed: T = serde_yaml::from_str(&content).map_err(|err| {
            ManifestError::new(ErrorKind::Yaml {
                path: path.clone(),
                message: err.to_string(),
            })
        })?;
        out.push(parsed);
    }
    Ok(out)
}

/// Computes the deterministic SHA-256 [`BundleDigest`] for a [`ManifestBundle`].
///
/// # Errors
///
/// Returns [`ManifestError`] if canonical JSON serialization fails.
pub fn compute_bundle_digest(bundle: &ManifestBundle) -> Result<BundleDigest, ManifestError> {
    let mut normalized = bundle.clone();
    normalized.triggers.sort_by(|a, b| a.name.cmp(&b.name));
    normalized
        .agents
        .sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));
    normalized.flows.sort_by(|a, b| a.name.cmp(&b.name));

    let bytes = serde_json::to_vec(&normalized)
        .map_err(|err| ManifestError::new(ErrorKind::Serialize(err.to_string())))?;
    let hash = Sha256::digest(&bytes);
    let hex_str = hex::encode(hash);
    BundleDigest::from_hex(hex_str)
        .map_err(|err| ManifestError::new(ErrorKind::Serialize(err.to_string())))
}
