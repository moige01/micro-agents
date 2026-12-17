//! Field metadata, defaults, and context-sensitive applicability notes for the manifest TUI.

use ma_core::manifest::{
    AgentManifest, CliProfile, OutputMode, StepKind, TriggerManifest, TriggerMode, WorkspaceSource,
    WorkspaceSpec,
};

use super::modals::FieldTarget;

/// Static metadata describing a single manifest or nested modal field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ManifestFieldMeta {
    /// Logical YAML field name or dotted path (for example `"cli.output_mode"`).
    pub name: &'static str,
    /// Human-readable value type or syntax hint.
    pub value_kind: &'static str,
    /// Discrete allowed values when enum-constrained.
    pub allowed_values: &'static [&'static str],
    /// Default value when omitted or initialized by starters, if any.
    pub default_value: Option<&'static str>,
    /// Clear explanation of what the field controls and its runtime effect.
    pub description: &'static str,
}

/// Context-dependent applicability status and editor annotation for a field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FieldApplicability {
    /// `false` when the runtime ignores this field for the current parent configuration.
    pub applicable: bool,
    /// Short tag appended to the Editor row when non-applicable (for example `"[n/a: cron]"`).
    pub editor_tag: Option<&'static str>,
    /// Detailed applicability explanation displayed in the Inspector or modal hint strip.
    pub note: String,
}

const CONNECTORS: &[&str] = &["github", "gitlab", "http", "cron"];
const TRIGGER_MODES: &[&str] = &["push", "poll", "push_or_poll"];
const CLI_PROFILES: &[&str] = &["claude", "codex", "opencode", "custom"];
const OUTPUT_MODES: &[&str] = &["file", "stdout_json"];
const CONSULT_MODES: &[&str] = &["sync", "async"];
const STEP_KINDS: &[&str] = &["invocation", "action"];
const BACKOFF_KINDS: &[&str] = &["exponential", "fixed"];
const ACTION_APPROVALS: &[&str] = &["auto", "require_human", "dry_run"];
const WORKSPACE_SOURCES: &[&str] = &["git", "local_path"];
const WORKSPACE_MODES: &[&str] = &["read_only", "read_write"];
const WORKSPACE_SUBMODULES: &[&str] = &["none", "same_host_https"];
const CONCURRENCY_CONFLICTS: &[&str] = &["cancel_in_progress", "queue", "allow"];
const INHERIT_WORKSPACES: &[&str] = &["none", "read_only_base"];
const BOOL_VALUES: &[&str] = &["true", "false"];

const META_TRIGGER_NAME: ManifestFieldMeta = ManifestFieldMeta {
    name: "name",
    value_kind: "slug (ASCII [A-Za-z0-9._-])",
    allowed_values: &[],
    default_value: None,
    description: "Unique Trigger identifier referenced by Flow `triggers[].ref` bindings and persisted as `triggers/<name>.yaml`.",
};

const META_TRIGGER_CONNECTOR: ManifestFieldMeta = ManifestFieldMeta {
    name: "connector",
    value_kind: "enum",
    allowed_values: CONNECTORS,
    default_value: None,
    description: "Event source connector. `github`/`gitlab` support webhooks and ETag polling; `http` accepts inbound push webhooks only; `cron` fires on a UTC schedule.",
};

const META_TRIGGER_MODE: ManifestFieldMeta = ManifestFieldMeta {
    name: "mode",
    value_kind: "enum",
    allowed_values: TRIGGER_MODES,
    default_value: None,
    description: "Ingestion delivery mode: inbound webhooks (`push`), conditional ETag polling (`poll`), or both with dedup (`push_or_poll`).",
};

const META_TRIGGER_WEBHOOK_CRED: ManifestFieldMeta = ManifestFieldMeta {
    name: "webhook_credential",
    value_kind: "credential profile name (optional)",
    allowed_values: &[],
    default_value: None,
    description: "Name of a `[credentials.*]` profile in `runtime.toml` (HMAC or static token) used to verify inbound webhook signatures.",
};

const META_TRIGGER_POLL_CRED: ManifestFieldMeta = ManifestFieldMeta {
    name: "poll_credential",
    value_kind: "credential profile name (optional)",
    allowed_values: &[],
    default_value: None,
    description: "Name of a `[credentials.*]` profile in `runtime.toml` used by `ConnectorPoller` for authenticated `ETag` polling.",
};

const META_TRIGGER_POLL_INTERVAL: ManifestFieldMeta = ManifestFieldMeta {
    name: "poll_interval",
    value_kind: "duration (optional, e.g. 60s, 5m)",
    allowed_values: &[],
    default_value: None,
    description: "Polling cadence for `poll` or `push_or_poll` triggers (parsed via `humantime`). Uses the runtime default when unset.",
};

const META_TRIGGER_SCHEDULE: ManifestFieldMeta = ManifestFieldMeta {
    name: "schedule",
    value_kind: "5-field UTC cron expression",
    allowed_values: &[],
    default_value: None,
    description: "UTC cron expression evaluated by the scheduler (required when `connector` is `cron`, e.g. `0 * * * *`).",
};

const META_TRIGGER_REPOS: ManifestFieldMeta = ManifestFieldMeta {
    name: "repos",
    value_kind: "string[] (owner/repo or globs)",
    allowed_values: &[],
    default_value: Some("[]"),
    description: "Repository allowlist for `github`/`gitlab` webhooks (empty allows any repo) and explicit `owner/repo` targets for polling.",
};

const META_TRIGGER_EVENTS: ManifestFieldMeta = ManifestFieldMeta {
    name: "events",
    value_kind: "string[]",
    allowed_values: &[],
    default_value: Some("[]"),
    description: "Canonical event-type allowlist (empty = allow all). For `cron`, the first entry overrides the emitted `event_type` (default `cron.tick`).",
};

const META_AGENT_NAME: ManifestFieldMeta = ManifestFieldMeta {
    name: "name",
    value_kind: "slug (ASCII [A-Za-z0-9._-])",
    allowed_values: &[],
    default_value: None,
    description: "Unique Micro Agent name referenced by Flow steps and consultations (`<name>@<version>` or semver range).",
};

const META_AGENT_VERSION: ManifestFieldMeta = ManifestFieldMeta {
    name: "version",
    value_kind: "semver (e.g. 1.0.0)",
    allowed_values: &[],
    default_value: Some("1.0.0"),
    description: "Semantic version of this Micro Agent manifest. Multiple versions of the same name are saved as `agents/<name>-<version>.yaml`.",
};

const META_AGENT_DESCRIPTION: ManifestFieldMeta = ManifestFieldMeta {
    name: "description",
    value_kind: "string (optional)",
    allowed_values: &[],
    default_value: Some("\"\""),
    description: "Concise human-readable description shown in the dashboard and bundle documentation.",
};

const META_AGENT_IMAGE: ManifestFieldMeta = ManifestFieldMeta {
    name: "image",
    value_kind: "OCI image ref",
    allowed_values: &[],
    default_value: None,
    description: "Guest rootfs image reference. Strict/publish mode requires a pinned `@sha256:<64hex>` digest matching `<runtime_dir>/images/<sha256>.ext4`.",
};

const META_AGENT_VCPUS: ManifestFieldMeta = ManifestFieldMeta {
    name: "resources.vcpus",
    value_kind: "integer (u32 > 0)",
    allowed_values: &[],
    default_value: Some("2"),
    description: "Virtual CPU count allocated to each Sandbox booted for this Micro Agent.",
};

const META_AGENT_MEMORY: ManifestFieldMeta = ManifestFieldMeta {
    name: "resources.memory_mib",
    value_kind: "integer (u64 > 0, MiB)",
    allowed_values: &[],
    default_value: Some("1024"),
    description: "Guest RAM allocation in MiB for the MicroVM Sandbox.",
};

const META_AGENT_SCRATCH: ManifestFieldMeta = ManifestFieldMeta {
    name: "resources.scratch_disk_mib",
    value_kind: "integer (u64 > 0, MiB)",
    allowed_values: &[],
    default_value: Some("1024"),
    description: "Ephemeral writable scratch ext4 disk size in MiB mounted inside the Sandbox.",
};

const META_AGENT_TIMEOUT: ManifestFieldMeta = ManifestFieldMeta {
    name: "timeout",
    value_kind: "duration (e.g. 5m, 300s; max 7d)",
    allowed_values: &[],
    default_value: Some("5m"),
    description: "Maximum wall-clock runtime for a single Sandbox invocation before forced termination.",
};

const META_AGENT_CLI_PROFILE: ManifestFieldMeta = ManifestFieldMeta {
    name: "cli.profile",
    value_kind: "enum",
    allowed_values: CLI_PROFILES,
    default_value: None,
    description: "Host-selected coding agent CLI adapter launched inside the Sandbox (`custom` uses `cli.command` + `cli.args`).",
};

const META_AGENT_OUTPUT_MODE: ManifestFieldMeta = ManifestFieldMeta {
    name: "cli.output_mode",
    value_kind: "enum",
    allowed_values: OUTPUT_MODES,
    default_value: Some("file"),
    description: "How structured JSON output is harvested: `file` reads `/run/output.json` over vsock 5005; `stdout_json` parses JSON from stdout.",
};

const META_AGENT_CLI_COMMAND: ManifestFieldMeta = ManifestFieldMeta {
    name: "cli.command",
    value_kind: "string (optional)",
    allowed_values: &[],
    default_value: None,
    description: "Executable path or command name inside the Sandbox. Required for `custom` profile; overrides the default binary otherwise.",
};

const META_AGENT_CLI_ARGS: ManifestFieldMeta = ManifestFieldMeta {
    name: "cli.args",
    value_kind: "string[]",
    allowed_values: &[],
    default_value: Some("[]"),
    description: "Additional CLI flags passed to the guest coding agent executable.",
};

const META_AGENT_CLI_WORKDIR: ManifestFieldMeta = ManifestFieldMeta {
    name: "cli.workdir",
    value_kind: "path (optional)",
    allowed_values: &[],
    default_value: Some("/workspace"),
    description: "Working directory for the guest CLI process inside the Sandbox.",
};

const META_AGENT_SECRETS: ManifestFieldMeta = ManifestFieldMeta {
    name: "secrets",
    value_kind: "map<slot, { env }>",
    allowed_values: &[],
    default_value: Some("{}"),
    description: "Logical secret slots mapped to guest env vars. The host injects `ma_sec_*` sentinel tokens; raw secrets stay on the host.",
};

const META_AGENT_SECRETS_SLOT: ManifestFieldMeta = ManifestFieldMeta {
    name: "secrets.<slot>",
    value_kind: "slug",
    allowed_values: &[],
    default_value: None,
    description: "Logical slot name bound by Flow steps or consultations to a `[credentials.*]` profile in `runtime.toml`.",
};

const META_AGENT_SECRETS_ENV: ManifestFieldMeta = ManifestFieldMeta {
    name: "secrets.<slot>.env",
    value_kind: "env var name",
    allowed_values: &[],
    default_value: None,
    description: "Environment variable inside the Sandbox that receives the host-minted `ma_sec_*` sentinel token.",
};

const META_AGENT_ENV: ManifestFieldMeta = ManifestFieldMeta {
    name: "env",
    value_kind: "map<string, string>",
    allowed_values: &[],
    default_value: Some("{}"),
    description: "Static non-secret environment variables injected into the Sandbox (precedence: Runtime > manifest > OCI).",
};

const META_AGENT_EGRESS: ManifestFieldMeta = ManifestFieldMeta {
    name: "egress.allow",
    value_kind: "string[] (host / wildcard rules)",
    allowed_values: &[],
    default_value: Some("[]"),
    description: "Additional outbound host allowlist beyond bound Credential Profile hosts. Default-deny baseline blocks all unlisted hosts.",
};

const META_AGENT_CONSULTS: ManifestFieldMeta = ManifestFieldMeta {
    name: "consults",
    value_kind: "list<{ agent, modes }>",
    allowed_values: &[],
    default_value: Some("[]"),
    description: "Downstream Micro Agents this agent may consult via `ma-consult` (must also be bound on the calling Flow).",
};

const META_AGENT_INPUT_SCHEMA: ManifestFieldMeta = ManifestFieldMeta {
    name: "input_schema",
    value_kind: "JSON Schema (Draft 2020-12)",
    allowed_values: &[],
    default_value: Some("{\"type\": \"object\", ...}"),
    description: "JSON Schema Draft 2020-12 validating `/run/input.json` before launching the Sandbox. Press `Enter` for inline edit or `e` for `$EDITOR`.",
};

const META_AGENT_OUTPUT_SCHEMA: ManifestFieldMeta = ManifestFieldMeta {
    name: "output_schema",
    value_kind: "JSON Schema (Draft 2020-12)",
    allowed_values: &[],
    default_value: Some("{\"type\": \"object\", \"required\": [\"summary\"], ...}"),
    description: "JSON Schema Draft 2020-12 validating `/run/output.json` (or `stdout_json`) after execution. Press `Enter` for inline edit or `e` for `$EDITOR`.",
};

const META_AGENT_PROMPT: ManifestFieldMeta = ManifestFieldMeta {
    name: "prompt_template",
    value_kind: "MiniJinja template",
    allowed_values: &[],
    default_value: None,
    description: "MiniJinja template rendered to `/run/prompt.md` with `input` context. Press `Enter` for inline edit or `e` for `$EDITOR`.",
};

const META_FLOW_NAME: ManifestFieldMeta = ManifestFieldMeta {
    name: "name",
    value_kind: "slug (ASCII [A-Za-z0-9._-])",
    allowed_values: &[],
    default_value: None,
    description: "Unique Flow identifier persisted as `flows/<name>.yaml` and used to launch manual or triggered Flow Runs.",
};

const META_FLOW_TRIGGERS: ManifestFieldMeta = ManifestFieldMeta {
    name: "triggers",
    value_kind: "list<{ ref, filter? }>",
    allowed_values: &[],
    default_value: Some("[]"),
    description: "Trigger bindings that start this Flow automatically when matching events arrive (optional CEL `filter` predicate).",
};

const META_FLOW_CONCURRENCY: ManifestFieldMeta = ManifestFieldMeta {
    name: "concurrency",
    value_kind: "object? { group, on_conflict }",
    allowed_values: &[],
    default_value: None,
    description: "Per-Flow concurrency group policy controlling how simultaneous Flow Runs with the same key interact.",
};

const META_FLOW_FAIL_FAST: ManifestFieldMeta = ManifestFieldMeta {
    name: "fail_fast",
    value_kind: "bool",
    allowed_values: BOOL_VALUES,
    default_value: Some("false"),
    description: "When `true`, failing any step cancels remaining sibling branches in the Flow DAG immediately.",
};

const META_FLOW_LIMITS: ManifestFieldMeta = ManifestFieldMeta {
    name: "consultation_limits",
    value_kind: "object? { max_depth, ... }",
    allowed_values: &[],
    default_value: None,
    description: "Recursion depth and call-count guardrails limiting downstream `ma-consult` calls within a Flow Run.",
};

const META_FLOW_CONSULTATIONS: ManifestFieldMeta = ManifestFieldMeta {
    name: "consultations",
    value_kind: "map<name, FlowConsultationBinding>",
    allowed_values: &[],
    default_value: Some("{}"),
    description: "Named consultation bindings authorizing target Micro Agents, modes, secrets, workspace inheritance, and egress.",
};

const META_FLOW_STEPS: ManifestFieldMeta = ManifestFieldMeta {
    name: "steps",
    value_kind: "list<FlowStep> (non-empty DAG)",
    allowed_values: &[],
    default_value: None,
    description: "Ordered DAG of `invocation` (Micro Agent Sandbox) and `action` (host connector operation) steps.",
};

const META_STEP_ID: ManifestFieldMeta = ManifestFieldMeta {
    name: "id",
    value_kind: "slug (unique in flow)",
    allowed_values: &[],
    default_value: None,
    description: "Unique step identifier referenced in `depends_on` and downstream CEL expressions (`steps.<id>.output`).",
};

const META_STEP_KIND: ManifestFieldMeta = ManifestFieldMeta {
    name: "kind",
    value_kind: "enum",
    allowed_values: STEP_KINDS,
    default_value: Some("invocation"),
    description: "`invocation` runs a Micro Agent inside an isolated Sandbox; `action` runs a trusted host-only connector mutation.",
};

const META_STEP_DEPENDS_ON: ManifestFieldMeta = ManifestFieldMeta {
    name: "depends_on",
    value_kind: "string[] (step IDs)",
    allowed_values: &[],
    default_value: Some("[]"),
    description: "Upstream step IDs that must finish successfully before this step is scheduled (must remain acyclic).",
};

const META_STEP_WHEN: ManifestFieldMeta = ManifestFieldMeta {
    name: "when",
    value_kind: "CEL boolean expression (optional)",
    allowed_values: &[],
    default_value: None,
    description: "Optional CEL guard evaluated against `event` and `steps`; when false, the step is skipped.",
};

const META_STEP_RETRIES_MAX: ManifestFieldMeta = ManifestFieldMeta {
    name: "retries.max",
    value_kind: "integer (u32, 0..=100; blank disables)",
    allowed_values: &[],
    default_value: None,
    description: "Maximum retry attempts after initial failure. Leave blank to disable step retries.",
};

const META_STEP_RETRIES_BACKOFF: ManifestFieldMeta = ManifestFieldMeta {
    name: "retries.backoff",
    value_kind: "enum",
    allowed_values: BACKOFF_KINDS,
    default_value: Some("exponential"),
    description: "Delay curve between retry attempts (`exponential` or `fixed`).",
};

const META_STEP_AGENT: ManifestFieldMeta = ManifestFieldMeta {
    name: "agent",
    value_kind: "agent ref (<name>@<semver>)",
    allowed_values: &[],
    default_value: None,
    description: "Target Micro Agent and version/caret constraint (e.g. `reviewer@^1.0`) executed by this invocation step.",
};

const META_STEP_ALLOW_CONSULT: ManifestFieldMeta = ManifestFieldMeta {
    name: "allow_consult",
    value_kind: "string[] (flow consultation names)",
    allowed_values: &[],
    default_value: Some("[]"),
    description: "Names from Flow `consultations` that this step's Micro Agent is permitted to call at runtime.",
};

const META_STEP_SECRETS: ManifestFieldMeta = ManifestFieldMeta {
    name: "secrets",
    value_kind: "map<slot, credential_profile>",
    allowed_values: &[],
    default_value: Some("{}"),
    description: "Binds the Micro Agent's declared `secrets.<slot>` keys to `[credentials.*]` profiles in `runtime.toml`.",
};

const META_STEP_WORKSPACE: ManifestFieldMeta = ManifestFieldMeta {
    name: "workspace",
    value_kind: "object? (WorkspaceSpec)",
    allowed_values: &[],
    default_value: None,
    description: "Optional repository snapshot mounted at `/workspace` inside the Sandbox (`git` or `local_path`).",
};

const META_STEP_INPUTS: ManifestFieldMeta = ManifestFieldMeta {
    name: "inputs",
    value_kind: "map<key, CEL expression>",
    allowed_values: &[],
    default_value: Some("{}"),
    description: "CEL expressions evaluated to build `/run/input.json` (validated against the agent's `input_schema`).",
};

const META_STEP_CONNECTOR: ManifestFieldMeta = ManifestFieldMeta {
    name: "connector",
    value_kind: "string or CEL expression",
    allowed_values: &[],
    default_value: Some("github"),
    description: "Connector name (e.g. `github`, `gitlab`) or CEL expression (`event.connector`) executing this host Action.",
};

const META_STEP_CAPABILITY: ManifestFieldMeta = ManifestFieldMeta {
    name: "capability",
    value_kind: "string",
    allowed_values: &[],
    default_value: None,
    description: "Connector action capability identifier (for example `post_pr_review` or `add_comment`).",
};

const META_STEP_CREDENTIAL: ManifestFieldMeta = ManifestFieldMeta {
    name: "credential",
    value_kind: "credential profile name (optional)",
    allowed_values: &[],
    default_value: None,
    description: "Single `[credentials.*]` profile in `runtime.toml` used for this Action step.",
};

const META_STEP_CRED_BY_CONN: ManifestFieldMeta = ManifestFieldMeta {
    name: "credential_by_connector",
    value_kind: "map<connector, credential_profile>",
    allowed_values: &[],
    default_value: Some("{}"),
    description: "Connector-keyed `[credentials.*]` lookup table for multi-provider Action steps (`connector: event.connector`).",
};

const META_STEP_APPROVAL: ManifestFieldMeta = ManifestFieldMeta {
    name: "approval",
    value_kind: "enum",
    allowed_values: ACTION_APPROVALS,
    default_value: Some("require_human"),
    description: "Action execution gate: `auto` runs immediately, `require_human` pauses for operator approval, `dry_run` evaluates without mutating.",
};

const META_STEP_TARGET: ManifestFieldMeta = ManifestFieldMeta {
    name: "target",
    value_kind: "map<key, CEL expression>",
    allowed_values: &[],
    default_value: Some("{}"),
    description: "CEL expressions resolving the external Action target (e.g. `repo: event.data.repo`, `pr_number: event.data.pr_number`).",
};

const META_STEP_PARAMS: ManifestFieldMeta = ManifestFieldMeta {
    name: "params",
    value_kind: "map<key, CEL expression>",
    allowed_values: &[],
    default_value: Some("{}"),
    description: "CEL expressions providing payload parameters for the Action (e.g. `body: steps.review.output.summary`).",
};

const META_WS_ENABLED: ManifestFieldMeta = ManifestFieldMeta {
    name: "workspace.enabled",
    value_kind: "toggle (present / none)",
    allowed_values: &[],
    default_value: Some("none"),
    description: "Enable or remove the `/workspace` attachment for this invocation step.",
};

const META_WS_SOURCE: ManifestFieldMeta = ManifestFieldMeta {
    name: "workspace.source",
    value_kind: "enum",
    allowed_values: WORKSPACE_SOURCES,
    default_value: Some("git"),
    description: "`git` snapshots a host bare mirror into ext4; `local_path` snapshots a host directory (dev mode only).",
};

const META_WS_CONNECTOR: ManifestFieldMeta = ManifestFieldMeta {
    name: "workspace.connector",
    value_kind: "string or CEL (optional)",
    allowed_values: &[],
    default_value: None,
    description: "Connector name or CEL expression (`event.connector`) selecting an entry in `credential_by_connector`.",
};

const META_WS_CREDENTIAL: ManifestFieldMeta = ManifestFieldMeta {
    name: "workspace.credential",
    value_kind: "credential profile name (optional)",
    allowed_values: &[],
    default_value: None,
    description: "Single `[credentials.*]` profile used to clone private git repositories.",
};

const META_WS_CRED_BY_CONN: ManifestFieldMeta = ManifestFieldMeta {
    name: "workspace.credential_by_connector",
    value_kind: "map<connector, credential_profile>",
    allowed_values: &[],
    default_value: Some("{}"),
    description: "Per-connector `[credentials.*]` lookup table for git clones in cross-provider Flows.",
};

const META_WS_REPO: ManifestFieldMeta = ManifestFieldMeta {
    name: "workspace.repo",
    value_kind: "CEL expression (optional)",
    allowed_values: &[],
    default_value: Some("event.data.repo"),
    description: "CEL expression evaluating to the `owner/repo` slug used to key the host bare git mirror.",
};

const META_WS_CLONE_URL: ManifestFieldMeta = ManifestFieldMeta {
    name: "workspace.clone_url",
    value_kind: "CEL expression (optional)",
    allowed_values: &[],
    default_value: Some("event.data.clone_url"),
    description: "CEL expression evaluating to the HTTPS git clone URL.",
};

const META_WS_HEAD_SHA: ManifestFieldMeta = ManifestFieldMeta {
    name: "workspace.head_sha",
    value_kind: "CEL expression (optional)",
    allowed_values: &[],
    default_value: Some("event.data.head_sha"),
    description: "CEL expression evaluating to the commit SHA checked out in `/workspace`.",
};

const META_WS_BASE_SHA: ManifestFieldMeta = ManifestFieldMeta {
    name: "workspace.base_sha",
    value_kind: "CEL expression (optional)",
    allowed_values: &[],
    default_value: None,
    description: "Optional CEL expression evaluating to the base commit SHA fetched alongside `head_sha`.",
};

const META_WS_PATH: ManifestFieldMeta = ManifestFieldMeta {
    name: "workspace.path",
    value_kind: "host directory path",
    allowed_values: &[],
    default_value: None,
    description: "Host directory path snapshotted into `/workspace` (required when `source` is `local_path`; dev mode only).",
};

const META_WS_MODE: ManifestFieldMeta = ManifestFieldMeta {
    name: "workspace.mode",
    value_kind: "enum",
    allowed_values: WORKSPACE_MODES,
    default_value: Some("read_only"),
    description: "Mount mode inside the Sandbox: `read_only` mounts an immutable ext4 block; `read_write` layers a writable overlay.",
};

const META_WS_DEPTH: ManifestFieldMeta = ManifestFieldMeta {
    name: "workspace.depth",
    value_kind: "integer (u32, optional)",
    allowed_values: &[],
    default_value: None,
    description: "Shallow git fetch depth (blank performs a full fetch).",
};

const META_WS_SUBMODULES: ManifestFieldMeta = ManifestFieldMeta {
    name: "workspace.submodules",
    value_kind: "enum (optional)",
    allowed_values: WORKSPACE_SUBMODULES,
    default_value: Some("none"),
    description: "Submodule handling during git workspace preparation (`none` or `same_host_https`).",
};

const META_WS_LFS: ManifestFieldMeta = ManifestFieldMeta {
    name: "workspace.lfs",
    value_kind: "bool",
    allowed_values: BOOL_VALUES,
    default_value: Some("false"),
    description: "Whether to run `git-lfs` smudge when checking out the workspace snapshot.",
};

const META_WS_SPARSE: ManifestFieldMeta = ManifestFieldMeta {
    name: "workspace.sparse_paths",
    value_kind: "string[] (relative paths)",
    allowed_values: &[],
    default_value: Some("[]"),
    description: "Optional sparse-checkout path prefixes restricting files materialized into `/workspace`.",
};

const META_CONC_ENABLED: ManifestFieldMeta = ManifestFieldMeta {
    name: "concurrency.enabled",
    value_kind: "toggle (present / none)",
    allowed_values: &[],
    default_value: Some("none"),
    description: "Enable or remove Flow concurrency serialization.",
};

const META_CONC_GROUP: ManifestFieldMeta = ManifestFieldMeta {
    name: "concurrency.group",
    value_kind: "CEL expression",
    allowed_values: &[],
    default_value: Some("event.concurrency_key"),
    description: "CEL expression deriving the concurrency group key shared by colliding Flow Runs.",
};

const META_CONC_CONFLICT: ManifestFieldMeta = ManifestFieldMeta {
    name: "concurrency.on_conflict",
    value_kind: "enum",
    allowed_values: CONCURRENCY_CONFLICTS,
    default_value: Some("queue"),
    description: "Conflict policy: `cancel_in_progress` aborts active runs, `queue` serializes behind them, `allow` runs concurrently.",
};

const META_LIM_ENABLED: ManifestFieldMeta = ManifestFieldMeta {
    name: "consultation_limits.enabled",
    value_kind: "toggle (present / none)",
    allowed_values: &[],
    default_value: Some("none"),
    description: "Enable or clear explicit Consultation recursion and fan-out limits for this Flow.",
};

const META_LIM_DEPTH: ManifestFieldMeta = ManifestFieldMeta {
    name: "consultation_limits.max_depth",
    value_kind: "integer (u32 > 0)",
    allowed_values: &[],
    default_value: Some("2"),
    description: "Maximum nested consultation call depth allowed from a root invocation.",
};

const META_LIM_PER_INV: ManifestFieldMeta = ManifestFieldMeta {
    name: "consultation_limits.max_per_invocation",
    value_kind: "integer (u32 > 0)",
    allowed_values: &[],
    default_value: Some("10"),
    description: "Maximum total consultation calls a single parent invocation may initiate.",
};

const META_LIM_CONCURRENT: ManifestFieldMeta = ManifestFieldMeta {
    name: "consultation_limits.max_concurrent_per_invocation",
    value_kind: "integer (u32 > 0)",
    allowed_values: &[],
    default_value: Some("4"),
    description: "Maximum simultaneous in-flight consultation Sandboxes per parent invocation.",
};

const META_LIM_PER_FLOW: ManifestFieldMeta = ManifestFieldMeta {
    name: "consultation_limits.max_per_flow_run",
    value_kind: "integer (u32 > 0)",
    allowed_values: &[],
    default_value: Some("25"),
    description: "Maximum total consultations permitted across an entire Flow Run.",
};

const META_FLOW_TRIG_REF: ManifestFieldMeta = ManifestFieldMeta {
    name: "triggers[].ref",
    value_kind: "trigger name",
    allowed_values: &[],
    default_value: None,
    description: "Name of a Trigger manifest in this bundle that starts this Flow.",
};

const META_FLOW_TRIG_FILTER: ManifestFieldMeta = ManifestFieldMeta {
    name: "triggers[].filter",
    value_kind: "CEL boolean expression (optional)",
    allowed_values: &[],
    default_value: None,
    description: "Optional CEL boolean predicate evaluated against `event`; only matching events launch this Flow.",
};

const META_AGENT_CONSULT_AGENT: ManifestFieldMeta = ManifestFieldMeta {
    name: "consults[].agent",
    value_kind: "agent ref (<name>@<semver>)",
    allowed_values: &[],
    default_value: None,
    description: "Target Micro Agent semver reference this agent is allowed to consult.",
};

const META_AGENT_CONSULT_MODES: ManifestFieldMeta = ManifestFieldMeta {
    name: "consults[].modes",
    value_kind: "enum[]",
    allowed_values: CONSULT_MODES,
    default_value: Some("[\"sync\"]"),
    description: "Permitted consultation call modes (`sync` waits for result; `async` polls via `ma-consult`).",
};

const META_FLOW_CONSULT_NAME: ManifestFieldMeta = ManifestFieldMeta {
    name: "consultations.<name>",
    value_kind: "slug",
    allowed_values: &[],
    default_value: None,
    description: "Logical consultation binding name referenced in step `allow_consult` and `ma-consult --target <name>`.",
};

const META_FLOW_CONSULT_AGENT: ManifestFieldMeta = ManifestFieldMeta {
    name: "consultations.<name>.agent",
    value_kind: "agent ref (<name>@<semver>)",
    allowed_values: &[],
    default_value: None,
    description: "Target Micro Agent executed when this consultation binding is invoked.",
};

const META_FLOW_CONSULT_MODES: ManifestFieldMeta = ManifestFieldMeta {
    name: "consultations.<name>.modes",
    value_kind: "enum[]",
    allowed_values: CONSULT_MODES,
    default_value: Some("[\"sync\"]"),
    description: "Permitted consultation modes (`sync`, `async`) for this Flow binding.",
};

const META_FLOW_CONSULT_INHERIT: ManifestFieldMeta = ManifestFieldMeta {
    name: "consultations.<name>.inherit_workspace",
    value_kind: "enum",
    allowed_values: INHERIT_WORKSPACES,
    default_value: Some("none"),
    description: "`read_only_base` mounts the caller's read-only ext4 workspace at `/workspace`; `none` boots without a workspace.",
};

const META_FLOW_CONSULT_TIMEOUT: ManifestFieldMeta = ManifestFieldMeta {
    name: "consultations.<name>.timeout",
    value_kind: "duration (optional)",
    allowed_values: &[],
    default_value: None,
    description: "Optional consultation execution timeout overriding the target Micro Agent's default `timeout`.",
};

const META_FLOW_CONSULT_RETRIES: ManifestFieldMeta = ManifestFieldMeta {
    name: "consultations.<name>.retries",
    value_kind: "integer (u32 >= 0)",
    allowed_values: &[],
    default_value: Some("0"),
    description: "Maximum retry attempts if the consulted Micro Agent invocation fails.",
};

const META_FLOW_CONSULT_SECRETS: ManifestFieldMeta = ManifestFieldMeta {
    name: "consultations.<name>.secrets",
    value_kind: "map<slot, credential_profile>",
    allowed_values: &[],
    default_value: Some("{}"),
    description: "Binds the consulted agent's secret slots to `[credentials.*]` profiles in `runtime.toml`.",
};

const META_FLOW_CONSULT_EGRESS: ManifestFieldMeta = ManifestFieldMeta {
    name: "consultations.<name>.egress.allow",
    value_kind: "string[]",
    allowed_values: &[],
    default_value: Some("[]"),
    description: "Optional outbound host allowlist override for the consulted Micro Agent.",
};

const META_MAP_KEY: ManifestFieldMeta = ManifestFieldMeta {
    name: "key",
    value_kind: "string (non-empty)",
    allowed_values: &[],
    default_value: None,
    description: "Map entry key (for example env var name, secret slot, connector name, or input/param field).",
};

const META_MAP_VALUE: ManifestFieldMeta = ManifestFieldMeta {
    name: "value",
    value_kind: "string or CEL expression",
    allowed_values: &[],
    default_value: None,
    description: "Associated map value (static env string, `[credentials.*]` profile name, or CEL expression).",
};

const META_NEW_FLOW_INIT_AGENT: ManifestFieldMeta = ManifestFieldMeta {
    name: "initial agent",
    value_kind: "agent ref (optional)",
    allowed_values: &[],
    default_value: Some("(none)"),
    description: "Optional Micro Agent assigned to the starter `step-1` invocation step.",
};

/// Returns static field metadata for a [`FieldTarget`].
#[must_use]
pub(crate) const fn lookup_field_meta(target: &FieldTarget) -> &'static ManifestFieldMeta {
    match target {
        FieldTarget::TriggerName => &META_TRIGGER_NAME,
        FieldTarget::TriggerConnector => &META_TRIGGER_CONNECTOR,
        FieldTarget::TriggerMode => &META_TRIGGER_MODE,
        FieldTarget::TriggerWebhookCred => &META_TRIGGER_WEBHOOK_CRED,
        FieldTarget::TriggerPollCred => &META_TRIGGER_POLL_CRED,
        FieldTarget::TriggerPollInterval => &META_TRIGGER_POLL_INTERVAL,
        FieldTarget::TriggerSchedule => &META_TRIGGER_SCHEDULE,
        FieldTarget::TriggerRepos => &META_TRIGGER_REPOS,
        FieldTarget::TriggerEvents => &META_TRIGGER_EVENTS,
        FieldTarget::AgentName => &META_AGENT_NAME,
        FieldTarget::AgentVersion => &META_AGENT_VERSION,
        FieldTarget::AgentDescription => &META_AGENT_DESCRIPTION,
        FieldTarget::AgentImage => &META_AGENT_IMAGE,
        FieldTarget::AgentVcpus => &META_AGENT_VCPUS,
        FieldTarget::AgentMemoryMib => &META_AGENT_MEMORY,
        FieldTarget::AgentScratchMib => &META_AGENT_SCRATCH,
        FieldTarget::AgentTimeout => &META_AGENT_TIMEOUT,
        FieldTarget::AgentCliProfile => &META_AGENT_CLI_PROFILE,
        FieldTarget::AgentOutputMode => &META_AGENT_OUTPUT_MODE,
        FieldTarget::AgentCliCommand => &META_AGENT_CLI_COMMAND,
        FieldTarget::AgentCliArgs => &META_AGENT_CLI_ARGS,
        FieldTarget::AgentCliWorkdir => &META_AGENT_CLI_WORKDIR,
        FieldTarget::AgentSecrets => &META_AGENT_SECRETS,
        FieldTarget::AgentSecretsSlot => &META_AGENT_SECRETS_SLOT,
        FieldTarget::AgentSecretsEnv => &META_AGENT_SECRETS_ENV,
        FieldTarget::AgentEnvMap => &META_AGENT_ENV,
        FieldTarget::AgentEgressAllow => &META_AGENT_EGRESS,
        FieldTarget::AgentConsults => &META_AGENT_CONSULTS,
        FieldTarget::AgentInputSchema => &META_AGENT_INPUT_SCHEMA,
        FieldTarget::AgentOutputSchema => &META_AGENT_OUTPUT_SCHEMA,
        FieldTarget::AgentPromptTemplate => &META_AGENT_PROMPT,
        FieldTarget::FlowName => &META_FLOW_NAME,
        FieldTarget::FlowTriggers => &META_FLOW_TRIGGERS,
        FieldTarget::FlowConcurrency => &META_FLOW_CONCURRENCY,
        FieldTarget::FlowFailFast => &META_FLOW_FAIL_FAST,
        FieldTarget::FlowLimits => &META_FLOW_LIMITS,
        FieldTarget::FlowConsultations => &META_FLOW_CONSULTATIONS,
        FieldTarget::FlowSteps => &META_FLOW_STEPS,
        FieldTarget::StepId => &META_STEP_ID,
        FieldTarget::StepKind => &META_STEP_KIND,
        FieldTarget::StepDependsOn => &META_STEP_DEPENDS_ON,
        FieldTarget::StepWhen => &META_STEP_WHEN,
        FieldTarget::StepRetriesMax => &META_STEP_RETRIES_MAX,
        FieldTarget::StepRetriesBackoff => &META_STEP_RETRIES_BACKOFF,
        FieldTarget::StepAgent => &META_STEP_AGENT,
        FieldTarget::StepAllowConsult => &META_STEP_ALLOW_CONSULT,
        FieldTarget::StepSecrets => &META_STEP_SECRETS,
        FieldTarget::StepWorkspace => &META_STEP_WORKSPACE,
        FieldTarget::StepInputs => &META_STEP_INPUTS,
        FieldTarget::StepConnector => &META_STEP_CONNECTOR,
        FieldTarget::StepCapability => &META_STEP_CAPABILITY,
        FieldTarget::StepCredential => &META_STEP_CREDENTIAL,
        FieldTarget::StepCredentialByConnector => &META_STEP_CRED_BY_CONN,
        FieldTarget::StepApproval => &META_STEP_APPROVAL,
        FieldTarget::StepTarget => &META_STEP_TARGET,
        FieldTarget::StepParams => &META_STEP_PARAMS,
        FieldTarget::WorkspaceEnabled => &META_WS_ENABLED,
        FieldTarget::WorkspaceSource => &META_WS_SOURCE,
        FieldTarget::WorkspaceConnector => &META_WS_CONNECTOR,
        FieldTarget::WorkspaceCredential => &META_WS_CREDENTIAL,
        FieldTarget::WorkspaceCredByConnector => &META_WS_CRED_BY_CONN,
        FieldTarget::WorkspaceRepo => &META_WS_REPO,
        FieldTarget::WorkspaceCloneUrl => &META_WS_CLONE_URL,
        FieldTarget::WorkspaceHeadSha => &META_WS_HEAD_SHA,
        FieldTarget::WorkspaceBaseSha => &META_WS_BASE_SHA,
        FieldTarget::WorkspacePath => &META_WS_PATH,
        FieldTarget::WorkspaceMode => &META_WS_MODE,
        FieldTarget::WorkspaceDepth => &META_WS_DEPTH,
        FieldTarget::WorkspaceSubmodules => &META_WS_SUBMODULES,
        FieldTarget::WorkspaceLfs => &META_WS_LFS,
        FieldTarget::WorkspaceSparsePaths => &META_WS_SPARSE,
        FieldTarget::ConcurrencyEnabled => &META_CONC_ENABLED,
        FieldTarget::ConcurrencyGroup => &META_CONC_GROUP,
        FieldTarget::ConcurrencyOnConflict => &META_CONC_CONFLICT,
        FieldTarget::LimitsEnabled => &META_LIM_ENABLED,
        FieldTarget::LimitsMaxDepth => &META_LIM_DEPTH,
        FieldTarget::LimitsMaxPerInv => &META_LIM_PER_INV,
        FieldTarget::LimitsMaxConcurrent => &META_LIM_CONCURRENT,
        FieldTarget::LimitsMaxPerFlow => &META_LIM_PER_FLOW,
        FieldTarget::FlowTriggerFilter(_) => &META_FLOW_TRIG_FILTER,
        FieldTarget::FlowTriggerRef(_) | FieldTarget::FlowTriggerAdd => &META_FLOW_TRIG_REF,
        FieldTarget::AgentConsultAgent(_) | FieldTarget::AgentConsultAdd => {
            &META_AGENT_CONSULT_AGENT
        }
        FieldTarget::AgentConsultModes(_) => &META_AGENT_CONSULT_MODES,
        FieldTarget::FlowConsultName { .. } => &META_FLOW_CONSULT_NAME,
        FieldTarget::FlowConsultAgent(_) => &META_FLOW_CONSULT_AGENT,
        FieldTarget::FlowConsultModes(_) => &META_FLOW_CONSULT_MODES,
        FieldTarget::FlowConsultInherit(_) => &META_FLOW_CONSULT_INHERIT,
        FieldTarget::FlowConsultTimeout(_) => &META_FLOW_CONSULT_TIMEOUT,
        FieldTarget::FlowConsultRetries(_) => &META_FLOW_CONSULT_RETRIES,
        FieldTarget::FlowConsultSecrets(_) => &META_FLOW_CONSULT_SECRETS,
        FieldTarget::FlowConsultEgress(_) => &META_FLOW_CONSULT_EGRESS,
        FieldTarget::MapPairKey => &META_MAP_KEY,
        FieldTarget::MapPairValue => &META_MAP_VALUE,
        FieldTarget::NewFlowInitialAgent => &META_NEW_FLOW_INIT_AGENT,
    }
}

/// Computes runtime applicability and Editor tags for a [`TriggerManifest`] field.
#[must_use]
pub(crate) fn trigger_field_applicability(
    trigger: &TriggerManifest,
    target: &FieldTarget,
) -> Option<FieldApplicability> {
    let conn = trigger.connector.as_str();
    let mode = trigger.mode;
    match target {
        FieldTarget::TriggerMode => match conn {
            "cron" => Some(FieldApplicability {
                applicable: false,
                editor_tag: Some("[ignored by cron]"),
                note: "Ignored at runtime for `cron` triggers (the YAML schema still requires `mode`, so leave it as `push`).".to_owned(),
            }),
            "http" => Some(FieldApplicability {
                applicable: true,
                editor_tag: None,
                note: "Only `push` is supported for `http` triggers (`ConnectorPoller` does not poll `http`).".to_owned(),
            }),
            _ => Some(FieldApplicability {
                applicable: true,
                editor_tag: None,
                note: format!("Active for `{conn}`: select `push`, `poll`, or `push_or_poll`."),
            }),
        },
        FieldTarget::TriggerWebhookCred => {
            if conn == "cron" {
                Some(na("[n/a: cron]", "Not applicable to `cron` triggers (scheduled ticks do not receive webhooks)."))
            } else if mode == TriggerMode::Poll {
                Some(na("[n/a: poll mode]", "Not applicable when `mode` is `poll`; switch to `push` or `push_or_poll` to accept webhooks."))
            } else {
                Some(applicable_note(
                    "Required at runtime for webhook signature/token verification in `push` / `push_or_poll` mode.",
                ))
            }
        }
        FieldTarget::TriggerPollCred | FieldTarget::TriggerPollInterval => {
            if conn == "cron" {
                Some(na("[n/a: cron]", "Not applicable to `cron` triggers."))
            } else if conn == "http" {
                Some(na("[n/a: http]", "Not applicable to `http` triggers (`http` supports inbound `push` webhooks only)."))
            } else if mode == TriggerMode::Push {
                Some(na("[n/a: push mode]", "Not applicable when `mode` is `push`; switch to `poll` or `push_or_poll` to enable polling."))
            } else {
                Some(applicable_note(
                    "Used by `ConnectorPoller` in `poll` / `push_or_poll` mode.",
                ))
            }
        }
        FieldTarget::TriggerRepos => {
            if conn == "cron" {
                Some(na("[n/a: cron]", "Not applicable to `cron` triggers."))
            } else if conn == "http" {
                Some(na("[n/a: http]", "Not applicable to `http` triggers."))
            } else if mode == TriggerMode::Push {
                Some(applicable_note(
                    "Optional webhook repository allowlist in `push` mode; polling is inactive unless `mode` is `poll` or `push_or_poll`.",
                ))
            } else {
                Some(applicable_note(
                    "Explicit `owner/repo` entries are polled; glob patterns also filter inbound webhooks.",
                ))
            }
        }
        FieldTarget::TriggerSchedule => {
            if conn == "cron" {
                Some(applicable_note(
                    "Required for `cron` triggers; evaluated in UTC using standard 5-field cron syntax.",
                ))
            } else {
                Some(na(
                    "[n/a: non-cron]",
                    &format!("Not applicable when `connector` is `{conn}` (only used by `cron`)."),
                ))
            }
        }
        FieldTarget::TriggerEvents => (conn == "cron").then(|| {
            applicable_note(
                "Optional for `cron`: the first entry sets the emitted `event_type` (defaults to `cron.tick`).",
            )
        }),
        _ => None,
    }
}

/// Computes helpful context notes for an [`AgentManifest`] field.
#[must_use]
pub(crate) fn agent_field_applicability(
    agent: &AgentManifest,
    target: &FieldTarget,
) -> Option<FieldApplicability> {
    match target {
        FieldTarget::AgentCliCommand => {
            if agent.cli.profile == CliProfile::Custom {
                Some(applicable_note("Required when `cli.profile` is `custom`."))
            } else {
                Some(applicable_note(
                    "Optional executable override for the built-in CLI profile.",
                ))
            }
        }
        FieldTarget::AgentPromptTemplate => match agent.cli.output_mode {
            OutputMode::File => Some(applicable_note(
                "With `cli.output_mode: file`, instruct the agent to write JSON to `/run/output.json`.",
            )),
            OutputMode::StdoutJson => Some(applicable_note(
                "With `cli.output_mode: stdout_json`, instruct the agent to emit final JSON on stdout.",
            )),
        },
        _ => None,
    }
}

/// Computes context applicability for a [`WorkspaceSpec`] field inside [`super::modals::WorkspaceModal`].
#[must_use]
pub(crate) fn workspace_field_applicability(
    ws: Option<&WorkspaceSpec>,
    target: &FieldTarget,
) -> Option<FieldApplicability> {
    let ws = ws?;
    match (ws.source, target) {
        (WorkspaceSource::Git, FieldTarget::WorkspacePath) => Some(na(
            "[n/a: git]",
            "Only used when `workspace.source` is `local_path`.",
        )),
        (
            WorkspaceSource::LocalPath,
            FieldTarget::WorkspaceConnector
            | FieldTarget::WorkspaceCredential
            | FieldTarget::WorkspaceCredByConnector
            | FieldTarget::WorkspaceRepo
            | FieldTarget::WorkspaceCloneUrl
            | FieldTarget::WorkspaceHeadSha
            | FieldTarget::WorkspaceBaseSha
            | FieldTarget::WorkspaceDepth
            | FieldTarget::WorkspaceSubmodules
            | FieldTarget::WorkspaceLfs
            | FieldTarget::WorkspaceSparsePaths,
        ) => Some(na(
            "[n/a: local_path]",
            "Only used when `workspace.source` is `git`.",
        )),
        _ => None,
    }
}

/// Maps `StepEditorModal.selected_row` to its [`FieldTarget`].
#[must_use]
pub(crate) const fn step_row_target(kind: StepKind, row: usize) -> Option<FieldTarget> {
    match row {
        0 => Some(FieldTarget::StepId),
        1 => Some(FieldTarget::StepKind),
        2 => Some(FieldTarget::StepDependsOn),
        3 => Some(FieldTarget::StepWhen),
        4 => Some(FieldTarget::StepRetriesMax),
        5 => Some(FieldTarget::StepRetriesBackoff),
        _ => match kind {
            StepKind::Invocation => match row {
                6 => Some(FieldTarget::StepAgent),
                7 => Some(FieldTarget::StepAllowConsult),
                8 => Some(FieldTarget::StepSecrets),
                9 => Some(FieldTarget::StepWorkspace),
                10 => Some(FieldTarget::StepInputs),
                _ => None,
            },
            StepKind::Action => match row {
                6 => Some(FieldTarget::StepConnector),
                7 => Some(FieldTarget::StepCapability),
                8 => Some(FieldTarget::StepCredential),
                9 => Some(FieldTarget::StepCredentialByConnector),
                10 => Some(FieldTarget::StepApproval),
                11 => Some(FieldTarget::StepTarget),
                12 => Some(FieldTarget::StepParams),
                _ => None,
            },
        },
    }
}

/// Maps `WorkspaceModal.selected_row` to its [`FieldTarget`].
#[must_use]
pub(crate) const fn workspace_row_target(row: usize) -> Option<FieldTarget> {
    match row {
        0 => Some(FieldTarget::WorkspaceEnabled),
        1 => Some(FieldTarget::WorkspaceSource),
        2 => Some(FieldTarget::WorkspaceConnector),
        3 => Some(FieldTarget::WorkspaceCredential),
        4 => Some(FieldTarget::WorkspaceCredByConnector),
        5 => Some(FieldTarget::WorkspaceRepo),
        6 => Some(FieldTarget::WorkspaceCloneUrl),
        7 => Some(FieldTarget::WorkspaceHeadSha),
        8 => Some(FieldTarget::WorkspaceBaseSha),
        9 => Some(FieldTarget::WorkspacePath),
        10 => Some(FieldTarget::WorkspaceMode),
        11 => Some(FieldTarget::WorkspaceDepth),
        12 => Some(FieldTarget::WorkspaceSubmodules),
        13 => Some(FieldTarget::WorkspaceLfs),
        14 => Some(FieldTarget::WorkspaceSparsePaths),
        _ => None,
    }
}

/// Maps `ConcurrencyModal.selected_row` to its [`FieldTarget`].
#[must_use]
pub(crate) const fn concurrency_row_target(row: usize) -> Option<FieldTarget> {
    match row {
        0 => Some(FieldTarget::ConcurrencyEnabled),
        1 => Some(FieldTarget::ConcurrencyGroup),
        2 => Some(FieldTarget::ConcurrencyOnConflict),
        _ => None,
    }
}

/// Maps `LimitsModal.selected_row` to its [`FieldTarget`].
#[must_use]
pub(crate) const fn limits_row_target(row: usize) -> Option<FieldTarget> {
    match row {
        0 => Some(FieldTarget::LimitsEnabled),
        1 => Some(FieldTarget::LimitsMaxDepth),
        2 => Some(FieldTarget::LimitsMaxPerInv),
        3 => Some(FieldTarget::LimitsMaxConcurrent),
        4 => Some(FieldTarget::LimitsMaxPerFlow),
        _ => None,
    }
}

/// Maps `NewTriggerForm.focus_idx` to its [`FieldTarget`].
#[must_use]
pub(crate) const fn new_trigger_focus_target(focus_idx: usize) -> Option<FieldTarget> {
    match focus_idx {
        0 => Some(FieldTarget::TriggerName),
        1 => Some(FieldTarget::TriggerConnector),
        2 => Some(FieldTarget::TriggerMode),
        _ => None,
    }
}

/// Maps `NewAgentForm.focus_idx` to its [`FieldTarget`].
#[must_use]
pub(crate) const fn new_agent_focus_target(focus_idx: usize) -> Option<FieldTarget> {
    match focus_idx {
        0 => Some(FieldTarget::AgentName),
        1 => Some(FieldTarget::AgentVersion),
        2 => Some(FieldTarget::AgentCliProfile),
        3 => Some(FieldTarget::AgentOutputMode),
        4 => Some(FieldTarget::AgentImage),
        _ => None,
    }
}

/// Maps `NewFlowForm.focus_idx` to its [`FieldTarget`].
#[must_use]
pub(crate) const fn new_flow_focus_target(focus_idx: usize) -> Option<FieldTarget> {
    match focus_idx {
        0 => Some(FieldTarget::FlowName),
        1 => Some(FieldTarget::FlowTriggers),
        2 => Some(FieldTarget::NewFlowInitialAgent),
        _ => None,
    }
}

/// Maps `SecretSlotForm.focus_idx` to its [`FieldTarget`].
#[must_use]
pub(crate) const fn secret_slot_focus_target(focus_idx: usize) -> Option<FieldTarget> {
    match focus_idx {
        0 => Some(FieldTarget::AgentSecretsSlot),
        1 => Some(FieldTarget::AgentSecretsEnv),
        _ => None,
    }
}

/// Formats a compact one-line/two-line hint string for nested modals.
#[must_use]
pub(crate) fn format_compact_hint(target: &FieldTarget, extra_note: Option<&str>) -> String {
    format_compact_hint_with_allowed(target, None, extra_note)
}

/// Formats a compact hint string with an optional context-specific `allowed_values` override.
#[must_use]
pub(crate) fn format_compact_hint_with_allowed(
    target: &FieldTarget,
    allowed_override: Option<&[&str]>,
    extra_note: Option<&str>,
) -> String {
    let meta = lookup_field_meta(target);
    let mut parts = vec![format!("{} ({})", meta.name, meta.value_kind)];
    if let Some(def) = meta.default_value {
        parts.push(format!("default: {def}"));
    }
    let allowed = allowed_override.unwrap_or(meta.allowed_values);
    if !allowed.is_empty() {
        parts.push(format!("allowed: {}", allowed.join(" | ")));
    }
    let header = parts.join(" · ");
    match extra_note {
        Some(note) if !note.is_empty() => format!("{header} — {} {note}", meta.description),
        _ => format!("{header} — {}", meta.description),
    }
}

fn na(tag: &'static str, note: &str) -> FieldApplicability {
    FieldApplicability {
        applicable: false,
        editor_tag: Some(tag),
        note: note.to_owned(),
    }
}

fn applicable_note(note: &str) -> FieldApplicability {
    FieldApplicability {
        applicable: true,
        editor_tag: None,
        note: note.to_owned(),
    }
}
