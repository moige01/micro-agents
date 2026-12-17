//! `micro-agents manifest` interactive TUI bundle editor, live validator, and atomic persistence.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Args;
use ma_core::config::{ConfigOverrides, RuntimeConfig, load_runtime_config, resolve_runtime_dir};
use ma_core::ids::is_valid_sha256_hex;
use ma_core::manifest::{
    AgentManifest, CliConfig, CliProfile, EgressPolicy, FlowManifest, FlowStep,
    MANIFEST_SCHEMA_VERSION, ManifestBundle, OutputMode, ResourceLimits, StepKind, TriggerManifest,
    TriggerMode, WorkspaceSource,
};
use ma_core::validate::{ValidationMode, validate_bundle};
use serde::Serialize;
use serde_yaml::{Mapping, Value as YamlValue};
use ulid::Ulid;

use crate::cli::config::resolve_runtime_toml_path;
use crate::cli::context::CliError;
use crate::cli::manifest_tui;

/// Default starter Micro Agent timeout (5 minutes): matches `create-manifest-bundle` starter
/// skeleton so single-task coding agents have sufficient headroom without risking runaway hangs.
const DEFAULT_AGENT_TIMEOUT_SECS: u64 = 300;
/// Default starter Sandbox vCPU count (`2` vCPUs): enough concurrency for typical build/test tools.
const DEFAULT_VCPUS: u32 = 2;
/// Default starter Sandbox RAM (`1024` MiB): accommodates modern coding agent runtimes without OOM.
const DEFAULT_MEMORY_MIB: u64 = 1024;
/// Default starter Sandbox scratch ext4 disk (`1024` MiB): leaves room for git checkouts and `/tmp`.
const DEFAULT_SCRATCH_DISK_MIB: u64 = 1024;

/// Arguments for `micro-agents manifest`.
#[derive(Debug, Clone, Args)]
pub struct ManifestArgs {
    /// Directory containing `triggers/`, `agents/`, and `flows/` YAML manifests.
    #[arg(default_value = ".")]
    pub dir: PathBuf,
    /// Start live validation in local development mode (allows mutable OCI image tags and `local_path` workspaces).
    #[arg(long)]
    pub dev: bool,
    /// Initialize a new manifest bundle in `<dir>` (fails if `<dir>` is non-empty unless `--force` is passed).
    #[arg(long)]
    pub new: bool,
    /// Allow `--new` to proceed when `<dir>` already contains files or directories.
    #[arg(long, requires = "new")]
    pub force: bool,
}

/// Invocation options forwarded from top-level CLI flags to `micro-agents manifest`.
#[derive(Debug, Clone, Copy)]
pub struct ManifestRunOptions<'a> {
    /// Explicit `--config <path>` flag.
    pub config_path: Option<&'a Path>,
    /// Global `--runtime-dir <dir>` flag.
    pub runtime_dir_override: Option<&'a Path>,
    /// Global `--context <name>` flag.
    pub context_override: Option<&'a str>,
    /// Global `--json` flag.
    pub json_output: bool,
}

/// Injectable host-environment seam for deterministic `micro-agents manifest` testing.
pub trait ManifestEnvironment: Send + Sync {
    /// Returns `true` when both stdin and stdout are attached to an interactive terminal.
    fn is_tty(&self) -> bool;
    /// Process environment variables (`MICRO_AGENTS__*`, `VISUAL`, `EDITOR`).
    fn env_vars(&self) -> BTreeMap<String, String>;
    /// Launches an external editor with `program`, `args`, and `file_path`, returning its exit code.
    ///
    /// # Errors
    ///
    /// Returns an error description if the editor process fails to spawn or wait.
    fn run_external_editor(
        &self,
        program: &str,
        args: &[String],
        file_path: &Path,
    ) -> Result<i32, String> {
        let status = std::process::Command::new(program)
            .args(args)
            .arg(file_path)
            .status()
            .map_err(|err| format!("failed launching editor '{program}': {err}"))?;
        Ok(status.code().unwrap_or(1))
    }
}

/// Real host [`ManifestEnvironment`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemManifestEnvironment;

impl ManifestEnvironment for SystemManifestEnvironment {
    fn is_tty(&self) -> bool {
        use std::io::IsTerminal as _;
        std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
    }

    fn env_vars(&self) -> BTreeMap<String, String> {
        std::env::vars().collect()
    }
}

/// Malformed YAML file surfaced in the bundle list as a read-only `[parse error]` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokenManifestFile {
    /// Path relative to the bundle root directory.
    pub source_path: PathBuf,
    /// File name displayed in the list.
    pub file_name: String,
    /// YAML parse or I/O error message.
    pub error: String,
}

/// In-session valid manifest entry paired with its disk origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidManifest<T> {
    /// Current in-session manifest value.
    pub manifest: T,
    /// Path relative to the bundle root directory if already on disk.
    pub source_path: Option<PathBuf>,
    /// Last saved or loaded manifest value for dirty detection.
    pub original: Option<T>,
}

/// Either a valid manifest or a read-only broken YAML file on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestSlot<T> {
    /// Valid schema-conforming manifest.
    Valid(ValidManifest<T>),
    /// Malformed YAML file surfaced for reload or deletion.
    Broken(BrokenManifestFile),
}

/// Complete mutable manifest bundle session state.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SessionBundle {
    /// Root bundle directory containing `triggers/`, `agents/`, and `flows/`.
    pub root_dir: PathBuf,
    /// Trigger entries (valid and broken).
    pub triggers: Vec<ManifestSlot<TriggerManifest>>,
    /// Micro Agent entries (valid and broken).
    pub agents: Vec<ManifestSlot<AgentManifest>>,
    /// Flow entries (valid and broken).
    pub flows: Vec<ManifestSlot<FlowManifest>>,
    /// Relative paths of deleted disk files to unlink on save.
    pub pending_deletes: Vec<PathBuf>,
}

impl SessionBundle {
    /// Collects all currently valid manifests into a [`ManifestBundle`].
    #[must_use]
    pub fn to_manifest_bundle(&self) -> ManifestBundle {
        ManifestBundle {
            triggers: self
                .triggers
                .iter()
                .filter_map(|slot| match slot {
                    ManifestSlot::Valid(v) => Some(v.manifest.clone()),
                    ManifestSlot::Broken(_) => None,
                })
                .collect(),
            agents: self
                .agents
                .iter()
                .filter_map(|slot| match slot {
                    ManifestSlot::Valid(v) => Some(v.manifest.clone()),
                    ManifestSlot::Broken(_) => None,
                })
                .collect(),
            flows: self
                .flows
                .iter()
                .filter_map(|slot| match slot {
                    ManifestSlot::Valid(v) => Some(v.manifest.clone()),
                    ManifestSlot::Broken(_) => None,
                })
                .collect(),
        }
    }

    /// Returns `true` when any manifest was added, modified, renamed, or deleted.
    #[must_use]
    pub fn is_dirty(&self) -> bool {
        if !self.pending_deletes.is_empty() {
            return true;
        }
        has_dirty_slots(&self.triggers)
            || has_dirty_slots(&self.agents)
            || has_dirty_slots(&self.flows)
    }

    /// Returns all valid Trigger names currently in the session.
    #[must_use]
    pub fn trigger_names(&self) -> Vec<String> {
        self.triggers
            .iter()
            .filter_map(|slot| match slot {
                ManifestSlot::Valid(v) => Some(v.manifest.name.clone()),
                ManifestSlot::Broken(_) => None,
            })
            .collect()
    }

    /// Returns all valid Micro Agent `(name, version)` pairs currently in the session.
    #[must_use]
    pub fn agent_refs(&self) -> Vec<(String, String)> {
        self.agents
            .iter()
            .filter_map(|slot| match slot {
                ManifestSlot::Valid(v) => {
                    Some((v.manifest.name.clone(), v.manifest.version.clone()))
                }
                ManifestSlot::Broken(_) => None,
            })
            .collect()
    }
}

fn has_dirty_slots<T: PartialEq>(slots: &[ManifestSlot<T>]) -> bool {
    slots.iter().any(|slot| match slot {
        ManifestSlot::Valid(v) => {
            v.source_path.is_none() || v.original.as_ref() != Some(&v.manifest)
        }
        ManifestSlot::Broken(_) => false,
    })
}

/// Discovered host runtime configuration, credentials, and local rootfs images.
#[derive(Debug, Clone, Default)]
pub struct RuntimeProbe {
    /// Parsed `RuntimeConfig` when `runtime.toml` was found and valid.
    pub runtime_config: Option<RuntimeConfig>,
    /// Effective `<runtime_dir>` path.
    pub runtime_dir: PathBuf,
    /// Absent `runtime.toml` path when `--config` was omitted and no default file existed.
    pub missing_config_path: Option<PathBuf>,
    /// Sorted `[credentials.*]` profile names from `runtime.toml`.
    pub credential_profiles: Vec<String>,
    /// Lowercase 64-hex SHA-256 digests discovered in `<runtime_dir>/images/*.ext4`.
    pub image_digests: BTreeSet<String>,
}

/// Severity level for live manifest validation diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticSeverity {
    /// Blocking error that prevents saving until resolved.
    Error,
    /// Non-blocking advisory warning requiring explicit confirmation before save.
    Warning,
}

/// Single diagnostic entry displayed in the live validation pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestDiagnostic {
    /// Whether this diagnostic blocks saving.
    pub severity: DiagnosticSeverity,
    /// Stable diagnostic code.
    pub code: String,
    /// Logical manifest path or file location.
    pub path: String,
    /// Human-readable diagnostic message.
    pub message: String,
}

/// Combined blocking errors and non-blocking warnings for a session bundle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LiveValidation {
    /// Blocking errors that refuse saving.
    pub errors: Vec<ManifestDiagnostic>,
    /// Non-blocking advisory warnings.
    pub warnings: Vec<ManifestDiagnostic>,
}

/// Executes `micro-agents manifest` against the real host environment.
///
/// # Errors
///
/// Returns [`CliError::validation`] if invoked without a TTY, with `--json`/`--context`, or with
/// a malformed `runtime.toml`, or [`CliError::operational`] on terminal/file I/O failure.
pub fn execute(args: &ManifestArgs, opts: &ManifestRunOptions<'_>) -> Result<String, CliError> {
    let env = SystemManifestEnvironment;
    execute_with_env(args, opts, &env)
}

/// Executes `micro-agents manifest` using an injected [`ManifestEnvironment`].
///
/// # Errors
///
/// Returns [`CliError::validation`] on non-TTY/`--json`/`--context`/`--new` guard/malformed
/// `runtime.toml`, or [`CliError::operational`] on terminal/file I/O failure.
pub fn execute_with_env(
    args: &ManifestArgs,
    opts: &ManifestRunOptions<'_>,
    env: &dyn ManifestEnvironment,
) -> Result<String, CliError> {
    if opts.context_override.is_some() {
        return Err(CliError::validation(
            "`micro-agents manifest` edits local manifest bundles only and cannot be used with `--context`",
        ));
    }
    if opts.json_output {
        return Err(CliError::validation(
            "`--json` cannot be combined with interactive `micro-agents manifest` (use `micro-agents validate --json` for machine output)",
        ));
    }
    if args.force && !args.new {
        return Err(CliError::validation("`--force` requires `--new`"));
    }
    if args.new {
        validate_new_manifest_dir(&args.dir, args.force)?;
    }
    if !env.is_tty() {
        return Err(CliError::validation(
            "`micro-agents manifest` requires an interactive terminal (stdin and stdout must both be a TTY)",
        ));
    }

    let env_vars = env.env_vars();
    let probe = probe_runtime_context(opts.config_path, opts.runtime_dir_override, &env_vars)?;
    manifest_tui::run_interactive_tui(&args.dir, args.dev, probe, env)
}

/// Checks whether `dir` is safe for `--new` manifest initialization unless `force` is set.
///
/// Ignores `.git` and `.DS_Store` when checking for existing entries.
///
/// # Errors
///
/// Returns [`CliError::validation`] if `dir` exists as a non-directory or is non-empty without
/// `force`, or [`CliError::operational`] if reading `dir` fails.
pub fn validate_new_manifest_dir(dir: impl AsRef<Path>, force: bool) -> Result<(), CliError> {
    let dir = dir.as_ref();
    if !dir.exists() {
        return Ok(());
    }
    if !dir.is_dir() {
        return Err(CliError::validation(format!(
            "manifest path '{}' exists and is not a directory",
            dir.display()
        )));
    }
    if force {
        return Ok(());
    }
    let entries = fs::read_dir(dir).map_err(|err| {
        CliError::operational(format!(
            "failed reading directory '{}': {err}",
            dir.display()
        ))
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|err| {
            CliError::operational(format!(
                "failed iterating directory '{}': {err}",
                dir.display()
            ))
        })?;
        let name = entry.file_name();
        if name != ".git" && name != ".DS_Store" {
            return Err(CliError::validation(format!(
                "manifest directory '{}' is not empty; pass `--force` to proceed or choose an empty directory",
                dir.display()
            )));
        }
    }
    Ok(())
}

/// Validates a manifest `name` or `FlowStep.id` as a safe single path-component slug.
///
/// # Errors
///
/// Returns a descriptive reason if the slug is empty, hidden, contains path separators, or `..`.
pub fn validate_safe_slug(value: &str, label: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if value == "." || value == ".." || value.starts_with('.') || value.contains("..") {
        return Err(format!(
            "{label} '{value}' must not start with '.' or contain '..'"
        ));
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(format!(
            "{label} '{value}' may only contain ASCII letters, digits, '-', '_', and '.'"
        ));
    }
    Ok(())
}

/// Discovers `runtime.toml` (failing on malformed files, warning if absent) and `<runtime_dir>/images/*.ext4`.
///
/// # Errors
///
/// Returns [`CliError::validation`] when an explicit `--config` is missing or an existing
/// `runtime.toml` is malformed.
pub fn probe_runtime_context(
    config_path: Option<&Path>,
    runtime_dir_override: Option<&Path>,
    env_vars: &BTreeMap<String, String>,
) -> Result<RuntimeProbe, CliError> {
    let candidate_cfg = resolve_runtime_toml_path(config_path, runtime_dir_override, env_vars);
    let overrides = ConfigOverrides {
        runtime_dir: runtime_dir_override.map(Path::to_path_buf),
        ..ConfigOverrides::default()
    };

    let (runtime_config, runtime_dir, missing_config_path) =
        match fs::read_to_string(&candidate_cfg) {
            Ok(raw) => {
                let cfg = load_runtime_config(Some(&raw), env_vars, &overrides).map_err(|err| {
                    CliError::validation(format!(
                        "malformed runtime.toml '{}': {err}",
                        candidate_cfg.display()
                    ))
                })?;
                let dir = cfg.runtime_dir.clone();
                (Some(cfg), dir, None)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if config_path.is_some() {
                    return Err(CliError::validation(format!(
                        "runtime.toml not found at '{}'",
                        candidate_cfg.display()
                    )));
                }
                let fallback_dir = resolve_runtime_dir(runtime_dir_override, env_vars);
                (None, fallback_dir, Some(candidate_cfg))
            }
            Err(err) => {
                return Err(CliError::validation(format!(
                    "failed reading runtime.toml '{}': {err}",
                    candidate_cfg.display()
                )));
            }
        };

    let credential_profiles = runtime_config
        .as_ref()
        .map(|cfg| cfg.credentials.keys().cloned().collect())
        .unwrap_or_default();
    let image_digests = discover_image_digests(&runtime_dir.join("images"));

    Ok(RuntimeProbe {
        runtime_config,
        runtime_dir,
        missing_config_path,
        credential_profiles,
        image_digests,
    })
}

fn discover_image_digests(images_dir: &Path) -> BTreeSet<String> {
    let mut digests = BTreeSet::new();
    let Ok(entries) = fs::read_dir(images_dir) else {
        return digests;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let is_ext4 = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("ext4"));
        if is_ext4
            && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            && is_valid_sha256_hex(stem)
        {
            digests.insert(stem.to_owned());
        }
    }
    digests
}

/// Loads `triggers/`, `agents/`, and `flows/` YAML files per-file without aborting on malformed files.
///
/// # Errors
///
/// Returns [`CliError::operational`] if reading a directory fails.
pub fn load_session_bundle(root: impl AsRef<Path>) -> Result<SessionBundle, CliError> {
    let root_dir = root.as_ref().to_path_buf();
    let triggers = load_slot_dir::<TriggerManifest>(&root_dir, "triggers")?;
    let agents = load_slot_dir::<AgentManifest>(&root_dir, "agents")?;
    let flows = load_slot_dir::<FlowManifest>(&root_dir, "flows")?;

    Ok(SessionBundle {
        root_dir,
        triggers,
        agents,
        flows,
        pending_deletes: Vec::new(),
    })
}

fn load_slot_dir<T>(root_dir: &Path, subdir: &str) -> Result<Vec<ManifestSlot<T>>, CliError>
where
    T: for<'de> serde::Deserialize<'de> + Clone,
{
    let dir = root_dir.join(subdir);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let entries = fs::read_dir(&dir).map_err(|err| {
        CliError::operational(format!("failed reading '{}': {err}", dir.display()))
    })?;
    let mut paths = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|err| {
            CliError::operational(format!("failed iterating '{}': {err}", dir.display()))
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
    for abs_path in paths {
        let file_name = abs_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("manifest.yaml")
            .to_owned();
        let rel_path = PathBuf::from(subdir).join(&file_name);
        out.push(load_single_slot::<T>(&abs_path, rel_path, file_name));
    }
    Ok(out)
}

pub(crate) fn load_single_slot<T>(
    abs_path: &Path,
    rel_path: PathBuf,
    file_name: String,
) -> ManifestSlot<T>
where
    T: for<'de> serde::Deserialize<'de> + Clone,
{
    match fs::read_to_string(abs_path) {
        Ok(content) => match serde_yaml::from_str::<T>(&content) {
            Ok(parsed) => ManifestSlot::Valid(ValidManifest {
                original: Some(parsed.clone()),
                manifest: parsed,
                source_path: Some(rel_path),
            }),
            Err(err) => ManifestSlot::Broken(BrokenManifestFile {
                source_path: rel_path,
                file_name,
                error: err.to_string(),
            }),
        },
        Err(err) => ManifestSlot::Broken(BrokenManifestFile {
            source_path: rel_path,
            file_name,
            error: err.to_string(),
        }),
    }
}

/// Evaluates blocking errors and non-blocking warnings for the in-session bundle.
#[must_use]
pub fn validate_session_bundle(
    session: &SessionBundle,
    mode: ValidationMode,
    probe: &RuntimeProbe,
) -> LiveValidation {
    let mut out = LiveValidation::default();

    collect_broken_file_errors("triggers", &session.triggers, &mut out.errors);
    collect_broken_file_errors("agents", &session.agents, &mut out.errors);
    collect_broken_file_errors("flows", &session.flows, &mut out.errors);

    collect_slug_and_collision_errors(session, &mut out.errors);

    let bundle = session.to_manifest_bundle();
    let core_report = validate_bundle(&bundle, mode, probe.runtime_config.as_ref());
    for issue in core_report.issues {
        out.errors.push(ManifestDiagnostic {
            severity: DiagnosticSeverity::Error,
            code: issue.code,
            path: issue.path,
            message: issue.message,
        });
    }

    collect_advisory_warnings(session, &bundle, mode, probe, &mut out.warnings);
    out
}

fn collect_broken_file_errors<T>(
    kind: &str,
    slots: &[ManifestSlot<T>],
    errors: &mut Vec<ManifestDiagnostic>,
) {
    for slot in slots {
        if let ManifestSlot::Broken(broken) = slot {
            errors.push(ManifestDiagnostic {
                severity: DiagnosticSeverity::Error,
                code: "parse_error".to_owned(),
                path: format!("{kind}/{}", broken.file_name),
                message: broken.error.clone(),
            });
        }
    }
}

fn collect_slug_and_collision_errors(
    session: &SessionBundle,
    errors: &mut Vec<ManifestDiagnostic>,
) {
    for slot in &session.triggers {
        if let ManifestSlot::Valid(v) = slot
            && let Err(reason) = validate_safe_slug(&v.manifest.name, "trigger name")
        {
            errors.push(ManifestDiagnostic {
                severity: DiagnosticSeverity::Error,
                code: "invalid_slug".to_owned(),
                path: format!("triggers.{}", v.manifest.name),
                message: reason,
            });
        }
    }
    for slot in &session.agents {
        if let ManifestSlot::Valid(v) = slot {
            if let Err(reason) = validate_safe_slug(&v.manifest.name, "agent name") {
                errors.push(ManifestDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    code: "invalid_slug".to_owned(),
                    path: format!("agents.{}@{}", v.manifest.name, v.manifest.version),
                    message: reason,
                });
            }
            if v.manifest.version.contains("..")
                || v.manifest.version.contains('/')
                || v.manifest.version.contains('\\')
            {
                errors.push(ManifestDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    code: "invalid_slug".to_owned(),
                    path: format!("agents.{}@{}.version", v.manifest.name, v.manifest.version),
                    message: format!(
                        "agent version '{}' must not contain '..' or path separators",
                        v.manifest.version
                    ),
                });
            }
        }
    }
    for slot in &session.flows {
        if let ManifestSlot::Valid(v) = slot {
            if let Err(reason) = validate_safe_slug(&v.manifest.name, "flow name") {
                errors.push(ManifestDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    code: "invalid_slug".to_owned(),
                    path: format!("flows.{}", v.manifest.name),
                    message: reason,
                });
            }
            for step in &v.manifest.steps {
                if let Err(reason) = validate_safe_slug(&step.id, "step id") {
                    errors.push(ManifestDiagnostic {
                        severity: DiagnosticSeverity::Error,
                        code: "invalid_slug".to_owned(),
                        path: format!("flows.{}.steps.{}", v.manifest.name, step.id),
                        message: reason,
                    });
                }
            }
        }
    }

    let targets = compute_all_target_paths(session);
    let mut seen = BTreeSet::new();
    for path in targets.all_paths() {
        if !seen.insert(path.clone()) {
            errors.push(ManifestDiagnostic {
                severity: DiagnosticSeverity::Error,
                code: "filename_collision".to_owned(),
                path: path.display().to_string(),
                message: format!("multiple manifests target '{}'", path.display()),
            });
        }
    }
}

fn collect_advisory_warnings(
    session: &SessionBundle,
    bundle: &ManifestBundle,
    mode: ValidationMode,
    probe: &RuntimeProbe,
    warnings: &mut Vec<ManifestDiagnostic>,
) {
    if let Some(missing) = &probe.missing_config_path {
        warnings.push(ManifestDiagnostic {
            severity: DiagnosticSeverity::Warning,
            code: "missing_runtime_config".to_owned(),
            path: missing.display().to_string(),
            message: format!(
                "runtime.toml not found at '{}'; [credentials.*] profiles and local runtime settings could not be verified",
                missing.display()
            ),
        });
    }

    let referenced_triggers: BTreeSet<&str> = bundle
        .flows
        .iter()
        .flat_map(|f| f.triggers.iter().map(|t| t.trigger_ref.as_str()))
        .collect();
    for slot in &session.triggers {
        if let ManifestSlot::Valid(v) = slot {
            if !referenced_triggers.contains(v.manifest.name.as_str()) {
                warnings.push(ManifestDiagnostic {
                    severity: DiagnosticSeverity::Warning,
                    code: "orphaned_trigger".to_owned(),
                    path: format!("triggers.{}", v.manifest.name),
                    message: format!(
                        "trigger '{}' is not bound by any flow in this bundle",
                        v.manifest.name
                    ),
                });
            }
            if v.manifest.connector == "http" && v.manifest.mode != TriggerMode::Push {
                let mode_label = match v.manifest.mode {
                    TriggerMode::Push => "push",
                    TriggerMode::Poll => "poll",
                    TriggerMode::PushOrPoll => "push_or_poll",
                };
                warnings.push(ManifestDiagnostic {
                    severity: DiagnosticSeverity::Warning,
                    code: "http_trigger_non_push_mode".to_owned(),
                    path: format!("triggers.{}.mode", v.manifest.name),
                    message: format!(
                        "http trigger '{}' has mode '{}', but http only supports inbound push webhooks (`push`)",
                        v.manifest.name, mode_label
                    ),
                });
            }
        }
    }

    let used_agents = collect_reachable_agents(bundle);
    collect_agent_warnings(session, &used_agents, mode, probe, warnings);
    collect_dev_workspace_warnings(bundle, mode, warnings);
}

fn collect_agent_warnings(
    session: &SessionBundle,
    used_agents: &BTreeSet<(&str, &str)>,
    mode: ValidationMode,
    probe: &RuntimeProbe,
    warnings: &mut Vec<ManifestDiagnostic>,
) {
    for slot in &session.agents {
        let ManifestSlot::Valid(v) = slot else {
            continue;
        };
        let a = &v.manifest;
        let key = (a.name.as_str(), a.version.as_str());
        if !used_agents.contains(&key) {
            warnings.push(ManifestDiagnostic {
                severity: DiagnosticSeverity::Warning,
                code: "orphaned_agent".to_owned(),
                path: format!("agents.{}@{}", a.name, a.version),
                message: format!(
                    "agent '{}@{}' is not referenced by any flow or consultation in this bundle",
                    a.name, a.version
                ),
            });
        }
        if let Some(digest) = extract_pinned_sha256(&a.image) {
            if !probe.image_digests.contains(digest) {
                warnings.push(ManifestDiagnostic {
                    severity: DiagnosticSeverity::Warning,
                    code: "missing_local_rootfs_image".to_owned(),
                    path: format!("agents.{}@{}.image", a.name, a.version),
                    message: format!(
                        "local rootfs image '{}/images/{digest}.ext4' not found for agent '{}@{}'",
                        probe.runtime_dir.display(),
                        a.name,
                        a.version
                    ),
                });
            }
        } else if mode == ValidationMode::Dev {
            warnings.push(ManifestDiagnostic {
                severity: DiagnosticSeverity::Warning,
                code: "dev_unpinned_image".to_owned(),
                path: format!("agents.{}@{}.image", a.name, a.version),
                message: format!(
                    "unpinned OCI image '{}' is allowed in dev mode only (`micro-agents publish` requires `@sha256:<64hex>`)",
                    a.image
                ),
            });
        }
        if a.cli.output_mode == OutputMode::File && !a.prompt_template.contains("/run/output.json")
        {
            warnings.push(ManifestDiagnostic {
                severity: DiagnosticSeverity::Warning,
                code: "missing_output_file_mention".to_owned(),
                path: format!("agents.{}@{}.prompt_template", a.name, a.version),
                message: format!(
                    "agent '{}@{}' uses output_mode: file, but prompt_template does not mention /run/output.json",
                    a.name, a.version
                ),
            });
        }
    }
}

fn collect_dev_workspace_warnings(
    bundle: &ManifestBundle,
    mode: ValidationMode,
    warnings: &mut Vec<ManifestDiagnostic>,
) {
    if mode != ValidationMode::Dev {
        return;
    }
    for flow in &bundle.flows {
        for step in &flow.steps {
            if step
                .workspace
                .as_ref()
                .is_some_and(|ws| ws.source == WorkspaceSource::LocalPath)
            {
                warnings.push(ManifestDiagnostic {
                    severity: DiagnosticSeverity::Warning,
                    code: "dev_local_path_workspace".to_owned(),
                    path: format!("flows.{}.steps.{}.workspace.source", flow.name, step.id),
                    message: "local_path workspace is allowed in dev mode only (`micro-agents publish` requires `git`)"
                        .to_owned(),
                });
            }
        }
    }
}

fn collect_reachable_agents(bundle: &ManifestBundle) -> BTreeSet<(&str, &str)> {
    let mut visited = BTreeSet::new();
    let mut queue = Vec::new();
    for flow in &bundle.flows {
        for step in &flow.steps {
            if step.kind == StepKind::Invocation
                && let Some(agent_ref) = &step.agent
                && let Some(agent) = bundle.resolve_agent(agent_ref)
            {
                queue.push(agent);
            }
        }
        for binding in flow.consultations.values() {
            if let Some(agent) = bundle.resolve_agent(&binding.agent) {
                queue.push(agent);
            }
        }
    }
    while let Some(agent) = queue.pop() {
        let key = (agent.name.as_str(), agent.version.as_str());
        if !visited.insert(key) {
            continue;
        }
        for consult in &agent.consults {
            if let Some(target) = bundle.resolve_agent(&consult.agent) {
                queue.push(target);
            }
        }
    }
    visited
}

fn extract_pinned_sha256(image: &str) -> Option<&str> {
    let (prefix, digest) = image.rsplit_once("@sha256:")?;
    (!prefix.is_empty() && is_valid_sha256_hex(digest)).then_some(digest)
}

struct TargetPaths {
    triggers: Vec<PathBuf>,
    agents: Vec<PathBuf>,
    flows: Vec<PathBuf>,
}

impl TargetPaths {
    fn all_paths(&self) -> impl Iterator<Item = &PathBuf> {
        self.triggers
            .iter()
            .chain(self.agents.iter())
            .chain(self.flows.iter())
    }
}

fn trigger_target_path(v: &ValidManifest<TriggerManifest>) -> PathBuf {
    target_named_path(
        "triggers",
        &v.manifest.name,
        v.source_path.as_deref(),
        v.original.as_ref().map(|o| o.name.as_str()),
    )
}

fn flow_target_path(v: &ValidManifest<FlowManifest>) -> PathBuf {
    target_named_path(
        "flows",
        &v.manifest.name,
        v.source_path.as_deref(),
        v.original.as_ref().map(|o| o.name.as_str()),
    )
}

fn compute_all_target_paths(session: &SessionBundle) -> TargetPaths {
    let triggers = session
        .triggers
        .iter()
        .map(|slot| match slot {
            ManifestSlot::Valid(v) => trigger_target_path(v),
            ManifestSlot::Broken(b) => b.source_path.clone(),
        })
        .collect();

    let agent_name_counts = count_agent_names(&session.agents);

    let agents = session
        .agents
        .iter()
        .map(|slot| match slot {
            ManifestSlot::Valid(v) => {
                let count = agent_name_counts
                    .get(v.manifest.name.as_str())
                    .copied()
                    .unwrap_or(1);
                target_agent_path(v, count)
            }
            ManifestSlot::Broken(b) => b.source_path.clone(),
        })
        .collect();

    let flows = session
        .flows
        .iter()
        .map(|slot| match slot {
            ManifestSlot::Valid(v) => flow_target_path(v),
            ManifestSlot::Broken(b) => b.source_path.clone(),
        })
        .collect();

    TargetPaths {
        triggers,
        agents,
        flows,
    }
}

fn target_named_path(
    subdir: &str,
    name: &str,
    source_path: Option<&Path>,
    original_name: Option<&str>,
) -> PathBuf {
    if let (Some(src), Some(orig)) = (source_path, original_name)
        && orig == name
    {
        return src.to_path_buf();
    }
    PathBuf::from(subdir).join(format!("{name}.yaml"))
}

fn target_agent_path(v: &ValidManifest<AgentManifest>, same_name_count: usize) -> PathBuf {
    if let (Some(src), Some(orig)) = (&v.source_path, &v.original)
        && orig.name == v.manifest.name
        && (orig.version == v.manifest.version || same_name_count <= 1)
    {
        return src.clone();
    }
    let filename = if same_name_count > 1 {
        format!("{}-{}.yaml", v.manifest.name, v.manifest.version)
    } else {
        format!("{}.yaml", v.manifest.name)
    };
    PathBuf::from("agents").join(filename)
}

fn count_agent_names(slots: &[ManifestSlot<AgentManifest>]) -> BTreeMap<&str, usize> {
    let mut counts = BTreeMap::new();
    for slot in slots {
        if let ManifestSlot::Valid(v) = slot {
            *counts.entry(v.manifest.name.as_str()).or_insert(0) += 1;
        }
    }
    counts
}

struct SavePlan {
    active_targets: BTreeSet<PathBuf>,
    writes: Vec<(PathBuf, String)>,
    obsolete_sources: Vec<PathBuf>,
}

fn plan_bundle_save(session: &SessionBundle) -> Result<SavePlan, CliError> {
    let agent_name_counts = count_agent_names(&session.agents);
    let mut plan = SavePlan {
        active_targets: BTreeSet::new(),
        writes: Vec::new(),
        obsolete_sources: session.pending_deletes.clone(),
    };

    plan_slots_save(
        &session.triggers,
        trigger_target_path,
        serialize_trigger_yaml,
        &mut plan,
    )?;
    plan_slots_save(
        &session.agents,
        |v| {
            let count = agent_name_counts
                .get(v.manifest.name.as_str())
                .copied()
                .unwrap_or(1);
            target_agent_path(v, count)
        },
        serialize_agent_yaml,
        &mut plan,
    )?;
    plan_slots_save(
        &session.flows,
        flow_target_path,
        serialize_flow_yaml,
        &mut plan,
    )?;
    Ok(plan)
}

fn plan_slots_save<T: PartialEq>(
    slots: &[ManifestSlot<T>],
    target_fn: impl Fn(&ValidManifest<T>) -> PathBuf,
    serialize_fn: impl Fn(&T) -> Result<String, CliError>,
    plan: &mut SavePlan,
) -> Result<(), CliError> {
    for slot in slots {
        let ManifestSlot::Valid(v) = slot else {
            continue;
        };
        let target = target_fn(v);
        plan.active_targets.insert(target.clone());
        if let Some(old) = &v.source_path
            && old != &target
        {
            plan.obsolete_sources.push(old.clone());
        }
        if v.source_path.as_ref() != Some(&target) || v.original.as_ref() != Some(&v.manifest) {
            plan.writes.push((target, serialize_fn(&v.manifest)?));
        }
    }
    Ok(())
}

fn mark_slots_saved<T: Clone>(
    slots: &mut [ManifestSlot<T>],
    target_fn: impl Fn(&ValidManifest<T>) -> PathBuf,
) {
    for slot in slots {
        if let ManifestSlot::Valid(v) = slot {
            let target = target_fn(v);
            v.source_path = Some(target);
            v.original = Some(v.manifest.clone());
        }
    }
}

/// Atomically writes dirty/new manifests and removes pending deleted/renamed files.
///
/// # Errors
///
/// Returns [`CliError::operational`] on filesystem staging, sync, rename, or unlink failure.
pub fn save_session_bundle(session: &mut SessionBundle) -> Result<Vec<PathBuf>, CliError> {
    let plan = plan_bundle_save(session)?;
    let mut written_paths = Vec::with_capacity(plan.writes.len());
    for (rel_path, content) in plan.writes {
        atomic_write_manifest(&session.root_dir.join(&rel_path), &content)?;
        written_paths.push(rel_path);
    }
    for old_rel in plan.obsolete_sources {
        if plan.active_targets.contains(&old_rel) {
            continue;
        }
        let abs_old = session.root_dir.join(&old_rel);
        match fs::remove_file(&abs_old) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(CliError::operational(format!(
                    "failed removing obsolete manifest '{}': {err}",
                    abs_old.display()
                )));
            }
        }
    }

    let agent_counts: BTreeMap<String, usize> = count_agent_names(&session.agents)
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect();
    mark_slots_saved(&mut session.triggers, trigger_target_path);
    mark_slots_saved(&mut session.agents, |v| {
        let count = agent_counts.get(&v.manifest.name).copied().unwrap_or(1);
        target_agent_path(v, count)
    });
    mark_slots_saved(&mut session.flows, flow_target_path);
    session.pending_deletes.clear();
    Ok(written_paths)
}

struct StagedManifestTempGuard {
    path: PathBuf,
    armed: bool,
}

impl Drop for StagedManifestTempGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn atomic_write_manifest(path: &Path, content: &str) -> Result<(), CliError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|err| {
        CliError::operational(format!(
            "failed creating manifest directory '{}': {err}",
            parent.display()
        ))
    })?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("manifest.yaml");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", Ulid::new()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|err| {
            CliError::operational(format!(
                "failed staging temporary manifest '{}': {err}",
                tmp_path.display()
            ))
        })?;
    let mut guard = StagedManifestTempGuard {
        path: tmp_path.clone(),
        armed: true,
    };

    let lf_content = normalize_lf_trailing_newline(content);
    file.write_all(lf_content.as_bytes())
        .map_err(|err| CliError::operational(format!("failed writing staged manifest: {err}")))?;
    file.flush()
        .map_err(|err| CliError::operational(format!("failed flushing staged manifest: {err}")))?;
    file.sync_all()
        .map_err(|err| CliError::operational(format!("failed syncing staged manifest: {err}")))?;
    drop(file);

    fs::rename(&tmp_path, path).map_err(|err| {
        CliError::operational(format!(
            "failed atomically replacing '{}': {err}",
            path.display()
        ))
    })?;
    guard.armed = false;
    Ok(())
}

fn normalize_lf_trailing_newline(raw: &str) -> String {
    let mut out = raw.replace("\r\n", "\n");
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Serializes a [`TriggerManifest`] as clean LF YAML omitting `None` and empty default fields.
///
/// # Errors
///
/// Returns [`CliError::operational`] if YAML serialization fails.
pub fn serialize_trigger_yaml(trigger: &TriggerManifest) -> Result<String, CliError> {
    let mut val = to_yaml_value(trigger)?;
    if let Some(map) = val.as_mapping_mut() {
        prune_null_fields(map);
        prune_empty_seq(map, "repos");
        prune_empty_seq(map, "events");
    }
    emit_clean_yaml(&val)
}

/// Serializes an [`AgentManifest`] as clean LF YAML omitting `None` and empty default fields.
///
/// # Errors
///
/// Returns [`CliError::operational`] if YAML serialization fails.
pub fn serialize_agent_yaml(agent: &AgentManifest) -> Result<String, CliError> {
    let mut val = to_yaml_value(agent)?;
    if let Some(map) = val.as_mapping_mut() {
        prune_null_fields(map);
        if is_empty_str(map, "description") {
            remove_key(map, "description");
        }
        if let Some(cli_map) = get_mapping_mut(map, "cli") {
            prune_null_fields(cli_map);
            prune_empty_seq(cli_map, "args");
        }
        prune_empty_map(map, "secrets");
        prune_empty_map(map, "env");
        if is_empty_egress(map, "egress") {
            remove_key(map, "egress");
        }
        if let Some(YamlValue::Sequence(consults)) = get_value_mut(map, "consults") {
            for consult in consults {
                if let Some(cmap) = consult.as_mapping_mut() {
                    prune_null_fields(cmap);
                    prune_empty_seq(cmap, "modes");
                }
            }
        }
        prune_empty_seq(map, "consults");
    }
    emit_clean_yaml(&val)
}

/// Serializes a [`FlowManifest`] as clean LF YAML omitting `None` and empty default fields.
///
/// # Errors
///
/// Returns [`CliError::operational`] if YAML serialization fails.
pub fn serialize_flow_yaml(flow: &FlowManifest) -> Result<String, CliError> {
    let mut val = to_yaml_value(flow)?;
    if let Some(map) = val.as_mapping_mut() {
        prune_null_fields(map);
        if let Some(YamlValue::Sequence(triggers)) = get_value_mut(map, "triggers") {
            for trig in triggers {
                if let Some(tmap) = trig.as_mapping_mut() {
                    prune_null_fields(tmap);
                }
            }
        }
        prune_empty_seq(map, "triggers");
        if is_false(map, "fail_fast") {
            remove_key(map, "fail_fast");
        }
        if let Some(consults_map) = get_mapping_mut(map, "consultations") {
            for (_, binding_val) in consults_map.iter_mut() {
                if let Some(bmap) = binding_val.as_mapping_mut() {
                    prune_null_fields(bmap);
                    prune_empty_seq(bmap, "modes");
                    if is_str_eq(bmap, "inherit_workspace", "none") {
                        remove_key(bmap, "inherit_workspace");
                    }
                    if is_zero_int(bmap, "retries") {
                        remove_key(bmap, "retries");
                    }
                    prune_empty_map(bmap, "secrets");
                    if is_empty_egress(bmap, "egress") {
                        remove_key(bmap, "egress");
                    }
                }
            }
        }
        prune_empty_map(map, "consultations");
        if let Some(YamlValue::Sequence(steps)) = get_value_mut(map, "steps") {
            for step_val in steps {
                if let Some(smap) = step_val.as_mapping_mut() {
                    prune_flow_step_map(smap);
                }
            }
        }
    }
    emit_clean_yaml(&val)
}

fn prune_flow_step_map(smap: &mut Mapping) {
    prune_null_fields(smap);
    prune_empty_seq(smap, "depends_on");
    prune_empty_seq(smap, "allow_consult");
    prune_empty_map(smap, "secrets");
    prune_empty_map(smap, "inputs");
    prune_empty_map(smap, "credential_by_connector");
    prune_empty_map(smap, "target");
    prune_empty_map(smap, "params");
    if let Some(ws_map) = get_mapping_mut(smap, "workspace") {
        prune_null_fields(ws_map);
        prune_empty_map(ws_map, "credential_by_connector");
        prune_empty_seq(ws_map, "sparse_paths");
        if is_str_eq(ws_map, "mode", "read_only") {
            remove_key(ws_map, "mode");
        }
    }
}

fn to_yaml_value<T: Serialize>(value: &T) -> Result<YamlValue, CliError> {
    serde_yaml::to_value(value)
        .map_err(|err| CliError::operational(format!("failed converting manifest to YAML: {err}")))
}

fn emit_clean_yaml(val: &YamlValue) -> Result<String, CliError> {
    let raw = serde_yaml::to_string(val)
        .map_err(|err| CliError::operational(format!("failed serializing manifest YAML: {err}")))?;
    Ok(normalize_lf_trailing_newline(&raw))
}

fn key(name: &str) -> YamlValue {
    YamlValue::String(name.to_owned())
}

fn remove_key(map: &mut Mapping, name: &str) {
    let _ = map.remove(key(name));
}

fn get_value_mut<'a>(map: &'a mut Mapping, name: &str) -> Option<&'a mut YamlValue> {
    map.get_mut(key(name))
}

fn get_mapping_mut<'a>(map: &'a mut Mapping, name: &str) -> Option<&'a mut Mapping> {
    map.get_mut(key(name)).and_then(YamlValue::as_mapping_mut)
}

fn prune_null_fields(map: &mut Mapping) {
    map.retain(|_, v| !v.is_null());
}

fn prune_empty_seq(map: &mut Mapping, name: &str) {
    if let Some(YamlValue::Sequence(seq)) = map.get(key(name))
        && seq.is_empty()
    {
        remove_key(map, name);
    }
}

fn prune_empty_map(map: &mut Mapping, name: &str) {
    if let Some(YamlValue::Mapping(sub)) = map.get(key(name))
        && sub.is_empty()
    {
        remove_key(map, name);
    }
}

fn is_empty_str(map: &Mapping, name: &str) -> bool {
    matches!(map.get(key(name)), Some(YamlValue::String(s)) if s.is_empty())
}

fn is_str_eq(map: &Mapping, name: &str, expected: &str) -> bool {
    matches!(map.get(key(name)), Some(YamlValue::String(s)) if s == expected)
}

fn is_false(map: &Mapping, name: &str) -> bool {
    matches!(map.get(key(name)), Some(YamlValue::Bool(false)))
}

fn is_zero_int(map: &Mapping, name: &str) -> bool {
    matches!(map.get(key(name)), Some(YamlValue::Number(n)) if n.as_u64() == Some(0))
}

fn is_empty_egress(map: &Mapping, name: &str) -> bool {
    let Some(YamlValue::Mapping(eg)) = map.get(key(name)) else {
        return false;
    };
    eg.is_empty()
        || (eg.len() == 1
            && matches!(eg.get(key("allow")), Some(YamlValue::Sequence(s)) if s.is_empty()))
}

/// Creates a valid V1 starter [`TriggerManifest`].
#[must_use]
pub fn starter_trigger(
    name: impl Into<String>,
    connector: impl Into<String>,
    mode: TriggerMode,
) -> TriggerManifest {
    let connector = connector.into();
    let schedule = (connector == "cron").then(|| "0 * * * *".to_owned());
    TriggerManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_owned(),
        name: name.into(),
        connector,
        mode,
        webhook_credential: None,
        poll_credential: None,
        poll_interval: None,
        schedule,
        repos: Vec::new(),
        events: Vec::new(),
    }
}

/// Creates a valid V1 starter [`AgentManifest`].
#[must_use]
pub fn starter_agent(
    name: impl Into<String>,
    version: impl Into<String>,
    profile: CliProfile,
    output_mode: OutputMode,
    image: impl Into<String>,
) -> AgentManifest {
    let name = name.into();
    let prompt_template = match output_mode {
        OutputMode::File => {
            "Complete the task for {{ input | tojson }}.\nWrite the final JSON result to /run/output.json.\n"
                .to_owned()
        }
        OutputMode::StdoutJson => {
            "Complete the task for {{ input | tojson }}.\nReturn the final JSON object on stdout.\n"
                .to_owned()
        }
    };
    AgentManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_owned(),
        name,
        version: version.into(),
        description: String::new(),
        image: image.into(),
        resources: ResourceLimits {
            vcpus: DEFAULT_VCPUS,
            memory_mib: DEFAULT_MEMORY_MIB,
            scratch_disk_mib: DEFAULT_SCRATCH_DISK_MIB,
        },
        timeout: Duration::from_secs(DEFAULT_AGENT_TIMEOUT_SECS),
        cli: CliConfig {
            profile,
            output_mode,
            command: None,
            args: Vec::new(),
            workdir: None,
        },
        secrets: BTreeMap::new(),
        env: BTreeMap::new(),
        egress: EgressPolicy::default(),
        consults: Vec::new(),
        input_schema: serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {}
        }),
        output_schema: serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["summary"],
            "properties": {
                "summary": { "type": "string", "minLength": 1 }
            }
        }),
        prompt_template,
    }
}

/// Creates a valid V1 starter [`FlowManifest`].
#[must_use]
pub fn starter_flow(name: impl Into<String>) -> FlowManifest {
    FlowManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_owned(),
        name: name.into(),
        triggers: Vec::new(),
        concurrency: None,
        fail_fast: false,
        consultation_limits: None,
        consultations: BTreeMap::new(),
        steps: vec![FlowStep {
            id: "step-1".to_owned(),
            kind: StepKind::Invocation,
            depends_on: Vec::new(),
            when: None,
            agent: None,
            retries: None,
            allow_consult: Vec::new(),
            secrets: BTreeMap::new(),
            workspace: None,
            inputs: BTreeMap::new(),
            connector: None,
            capability: None,
            credential_by_connector: BTreeMap::new(),
            credential: None,
            approval: None,
            target: BTreeMap::new(),
            params: BTreeMap::new(),
        }],
    }
}
