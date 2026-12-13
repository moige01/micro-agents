//! `micro-agents config` offline inspection, comment-preserving editing, and interactive TUI.

use std::collections::BTreeMap;
use std::fmt::{self, Display, Formatter, Write as _};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use clap::{Args, Subcommand};
use ma_core::config::{
    ConfigFieldMeta, ConfigOverrides, ConfigSection, ConfigValueKind, CredentialProfile,
    OperatorTokenConfig, RuntimeConfig, SubFieldMeta, load_runtime_config, lookup_config_field,
    lookup_credential_variant, runtime_config_metadata, validate_jailer_daemon_uid,
    validate_runtime_dir_not_drvfs,
};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use toml_edit::{Array, ArrayOfTables, DocumentMut, InlineTable, Item, Table, Value};
use ulid::Ulid;

use crate::cli::config_tui;
use crate::cli::context::{CliError, OutputStyle};
use crate::cli::init::TargetPlatform;
use crate::server::auth::validate_session_ttl;
use crate::server::listeners::validate_operator_http_bind;

/// Arguments for `micro-agents config`.
#[derive(Debug, Clone, Args)]
pub struct ConfigArgs {
    /// Subcommand to execute (defaults to interactive `edit` when omitted).
    #[command(subcommand)]
    pub action: Option<ConfigAction>,
}

/// Subcommands under `micro-agents config`.
#[derive(Debug, Clone, Subcommand)]
pub enum ConfigAction {
    /// Launch interactive terminal UI to browse, inspect, validate, and edit `runtime.toml`.
    Edit,
    /// List all `RuntimeConfig` options with configured, effective, source, and metadata columns.
    List,
    /// Inspect a single `RuntimeConfig` option or named `credentials.<name>` entry.
    Get {
        /// Dotted configuration key (for example `vmm.backend` or `credentials.anthropic.header`).
        key: String,
    },
    /// Update a `RuntimeConfig` option in `runtime.toml` after validation.
    Set {
        /// Dotted configuration key (for example `vmm.backend` or `credentials.anthropic`).
        key: String,
        /// New value (unquoted scalar, TOML/JSON literal, or comma-separated list).
        #[arg(allow_hyphen_values = true)]
        value: String,
        /// Validate and preview the change without writing `runtime.toml`.
        #[arg(long)]
        dry_run: bool,
    },
    /// Remove an explicit setting or `credentials.<name>` profile from `runtime.toml`.
    Unset {
        /// Dotted configuration key to unset.
        key: String,
        /// Validate and preview the removal without writing `runtime.toml`.
        #[arg(long)]
        dry_run: bool,
    },
}

/// Invocation options forwarded from top-level CLI flags to `micro-agents config`.
#[derive(Debug, Clone, Copy)]
pub struct ConfigRunOptions<'a> {
    /// Explicit `--config <path>` flag.
    pub config_path: Option<&'a Path>,
    /// Global `--runtime-dir <dir>` flag.
    pub runtime_dir_override: Option<&'a Path>,
    /// Global `--socket <path>` flag.
    pub socket_override: Option<&'a Path>,
    /// Global `--json` flag.
    pub json_output: bool,
    /// Detected terminal color style.
    pub style: OutputStyle,
}

/// Injectable host-environment seam for deterministic `micro-agents config` testing.
pub trait ConfigEnvironment: Send + Sync {
    /// Target host operating system.
    fn platform(&self) -> TargetPlatform;
    /// Returns `true` when running inside WSL 2.
    fn is_wsl(&self) -> bool;
    /// Returns `true` when both stdin and stdout are attached to an interactive terminal.
    fn is_tty(&self) -> bool;
    /// Process environment variables (`MICRO_AGENTS__*`).
    fn env_vars(&self) -> BTreeMap<String, String>;
    /// Resolves an OS user name to its numeric UID on Linux.
    fn lookup_user_uid(&self, _username: &str) -> Option<u32> {
        None
    }
}

/// Real host [`ConfigEnvironment`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemConfigEnvironment;

impl ConfigEnvironment for SystemConfigEnvironment {
    fn platform(&self) -> TargetPlatform {
        TargetPlatform::host_default()
    }

    fn is_wsl(&self) -> bool {
        ma_core::config::detect_wsl()
    }

    fn is_tty(&self) -> bool {
        use std::io::IsTerminal as _;
        std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
    }

    fn env_vars(&self) -> BTreeMap<String, String> {
        std::env::vars().collect()
    }

    fn lookup_user_uid(&self, username: &str) -> Option<u32> {
        #[cfg(target_os = "linux")]
        {
            crate::cli::privilege::lookup_user_uid(username)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = username;
            None
        }
    }
}

/// Precedence layer supplying the effective runtime value for a configuration option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigValueSource {
    /// Explicit value in `runtime.toml`.
    File,
    /// Compiled `RuntimeConfig` default.
    Default,
    /// `MICRO_AGENTS__*` environment variable override.
    Env,
    /// Explicit CLI flag override (`--runtime-dir`, `--socket`).
    Cli,
}

impl Display for ConfigValueSource {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::File => f.write_str("file"),
            Self::Default => f.write_str("default"),
            Self::Env => f.write_str("env"),
            Self::Cli => f.write_str("cli"),
        }
    }
}

/// Stable warning category emitted while validating `runtime.toml` changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigWarningCode {
    /// Mutation changes or unsets a state-path or secret-backend option.
    DestructiveChange,
    /// `runtime_dir` resolves to a Windows `DrvFs` mount under WSL 2.
    WslDrvfs,
    /// Configured `vmm.backend` targets a different host operating system.
    BackendOsMismatch,
    /// `vmm.isolation_mode = "jailer"` privilege and binary reminder.
    JailerPrivilegeReminder,
    /// Active `MICRO_AGENTS__*` environment variable overrides the edited key.
    EnvOverrideShadow,
}

/// Non-blocking advisory warning produced while validating a `runtime.toml` edit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigWarning {
    /// Stable machine-readable warning code.
    pub code: ConfigWarningCode,
    /// Affected configuration key, if specific to one field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// `true` when changing this setting alters state paths or secret storage.
    pub destructive: bool,
    /// Human-readable advisory message.
    pub message: String,
}

/// Combined blocking errors and non-blocking warnings for a candidate `runtime.toml` document.
#[derive(Debug, Clone)]
pub struct ConfigValidationOutcome {
    /// Effective [`RuntimeConfig`] when blocking validation succeeded.
    pub effective: Option<RuntimeConfig>,
    /// Blocking validation errors that refuse saving.
    pub errors: Vec<String>,
    /// Non-blocking advisory and destructive-change warnings.
    pub warnings: Vec<ConfigWarning>,
}

/// Inspected metadata and resolved values for a single `runtime.toml` option.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConfigEntryDetails {
    /// Dotted configuration key.
    pub key: String,
    /// Logical section name.
    pub section: String,
    /// Explicit value configured in `runtime.toml`, or `null` when unset.
    pub configured: JsonValue,
    /// Effective runtime value after `MICRO_AGENTS__*` env and CLI overrides, or `null`.
    pub effective: JsonValue,
    /// Precedence layer providing `effective`.
    pub source: ConfigValueSource,
    /// Compiled default value, or `null` when unset by default.
    #[serde(rename = "default")]
    pub default_value: JsonValue,
    /// Value type / parsing format.
    pub value_kind: String,
    /// Optional unit or format hint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub units: Option<String>,
    /// Enumerated allowed values when constrained.
    pub allowed_values: Vec<String>,
    /// Whether changing this option requires restarting `micro-agents daemon`.
    pub restart_required: bool,
    /// Whether changing or unsetting this option is destructive to state/storage.
    pub destructive_on_change: bool,
    /// Backing `MICRO_AGENTS__*` environment variable name, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env_var: Option<String>,
    /// Human-readable option description.
    pub description: String,
}

#[derive(Debug, Clone, Serialize)]
struct ConfigMutationOutput {
    config_path: PathBuf,
    key: String,
    status: &'static str,
    dry_run: bool,
    written: bool,
    configured: JsonValue,
    effective: JsonValue,
    restart_required: bool,
    warnings: Vec<ConfigWarning>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolvedTargetKind<'a> {
    Static(&'a ConfigFieldMeta),
    CredentialProfile,
    CredentialSubField(SubFieldMeta),
    OperatorTokens,
}

struct MutationContext<'a, W: Write> {
    config_path: &'a Path,
    raw_toml: &'a str,
    dry_run: bool,
    opts: &'a ConfigRunOptions<'a>,
    env: &'a dyn ConfigEnvironment,
    err_out: &'a mut W,
}

/// Executes `micro-agents config` against the real host environment.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `2` on validation/usage/missing-config errors or `1` on I/O errors.
pub fn execute(args: &ConfigArgs, opts: &ConfigRunOptions<'_>) -> Result<String, CliError> {
    let env = SystemConfigEnvironment;
    let mut stderr = std::io::stderr();
    execute_with_env(args, opts, &env, &mut stderr)
}

/// Executes `micro-agents config` using an injected [`ConfigEnvironment`] and `stderr` writer.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `2` on validation/usage/missing-config errors or `1` on I/O errors.
pub fn execute_with_env(
    args: &ConfigArgs,
    opts: &ConfigRunOptions<'_>,
    env: &dyn ConfigEnvironment,
    err_out: &mut impl Write,
) -> Result<String, CliError> {
    let env_vars = env.env_vars();
    let config_path =
        resolve_runtime_toml_path(opts.config_path, opts.runtime_dir_override, &env_vars);
    let raw_toml = read_existing_config(&config_path)?;

    match &args.action {
        None | Some(ConfigAction::Edit) => {
            if !env.is_tty() {
                return Err(CliError::validation(
                    "interactive `micro-agents config` requires a TTY; pass `list`, `get`, `set`, or `unset` in non-interactive shells",
                ));
            }
            if opts.json_output {
                return Err(CliError::validation(
                    "`--json` cannot be combined with interactive `micro-agents config edit`",
                ));
            }
            config_tui::run_interactive_tui(&config_path, opts, env)
        }
        Some(ConfigAction::List) => execute_list(&config_path, &raw_toml, opts, &env_vars),
        Some(ConfigAction::Get { key }) => {
            execute_get(&config_path, &raw_toml, key, opts, &env_vars)
        }
        Some(ConfigAction::Set {
            key,
            value,
            dry_run,
        }) => {
            let mut ctx = MutationContext {
                config_path: &config_path,
                raw_toml: &raw_toml,
                dry_run: *dry_run,
                opts,
                env,
                err_out,
            };
            execute_set(&mut ctx, key, value)
        }
        Some(ConfigAction::Unset { key, dry_run }) => {
            let mut ctx = MutationContext {
                config_path: &config_path,
                raw_toml: &raw_toml,
                dry_run: *dry_run,
                opts,
                env,
                err_out,
            };
            execute_unset(&mut ctx, key)
        }
    }
}

/// Resolves the target `runtime.toml` path from CLI flags, env, or default.
#[must_use]
pub fn resolve_runtime_toml_path(
    config_path: Option<&Path>,
    runtime_dir_override: Option<&Path>,
    env_vars: &BTreeMap<String, String>,
) -> PathBuf {
    if let Some(path) = config_path {
        return path.to_path_buf();
    }
    let runtime_dir = runtime_dir_override
        .map(Path::to_path_buf)
        .or_else(|| env_vars.get("MICRO_AGENTS__RUNTIME_DIR").map(PathBuf::from))
        .unwrap_or_else(|| RuntimeConfig::default().runtime_dir);
    runtime_dir.join("runtime.toml")
}

/// Reads an existing `runtime.toml`, distinguishing missing files from I/O errors.
///
/// # Errors
///
/// Returns [`CliError::validation`] if the file does not exist (directing the user to
/// `micro-agents init`) or [`CliError::operational`] on other filesystem errors.
pub fn read_existing_config(path: &Path) -> Result<String, CliError> {
    match fs::read_to_string(path) {
        Ok(content) => Ok(content),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Err(CliError::validation(format!(
            "runtime.toml not found at '{}'; run `micro-agents init` first",
            path.display()
        ))),
        Err(err) => Err(CliError::operational(format!(
            "failed reading '{}': {err}",
            path.display()
        ))),
    }
}

/// Parses `raw_toml` into a comment-preserving [`DocumentMut`].
///
/// # Errors
///
/// Returns [`CliError::validation`] if the file contains invalid TOML syntax.
pub(crate) fn parse_toml_document(raw_toml: &str) -> Result<DocumentMut, CliError> {
    raw_toml
        .parse::<DocumentMut>()
        .map_err(|err| CliError::validation(format!("invalid runtime.toml syntax: {err}")))
}

/// Builds [`ConfigOverrides`] from top-level CLI flags.
#[must_use]
pub(crate) fn build_cli_overrides(opts: &ConfigRunOptions<'_>) -> ConfigOverrides {
    ConfigOverrides {
        runtime_dir: opts.runtime_dir_override.map(Path::to_path_buf),
        vmm_backend: None,
        operator_uds_path: opts.socket_override.map(Path::to_path_buf),
    }
}

/// Collects all canonical option inspections for `runtime.toml` (plus configured credential entries).
///
/// # Errors
///
/// Returns [`CliError::operational`] if internal JSON serialization fails.
pub(crate) fn inspect_all_entries(
    doc: &DocumentMut,
    effective: &RuntimeConfig,
    overrides: &ConfigOverrides,
    env_vars: &BTreeMap<String, String>,
) -> Result<Vec<ConfigEntryDetails>, CliError> {
    let effective_json = serde_json::to_value(effective)
        .map_err(|err| CliError::operational(format!("failed serializing RuntimeConfig: {err}")))?;

    let mut items =
        Vec::with_capacity(runtime_config_metadata().len() + effective.credentials.len());
    for meta in runtime_config_metadata() {
        items.push(inspect_static_field(
            doc,
            &effective_json,
            meta,
            overrides,
            env_vars,
        ));
    }
    for name in effective.credentials.keys() {
        let key = format!("credentials.{name}");
        if let Ok(entry) =
            inspect_entry_with_json(doc, effective, &effective_json, &key, overrides, env_vars)
        {
            items.push(entry);
        }
    }
    Ok(items)
}

/// Inspects a single dotted key (canonical field, `credentials.<name>`, `credentials.<name>.<field>`,
/// or `listeners.operator.tokens.<idx|name>`).
///
/// # Errors
///
/// Returns [`CliError::validation`] when `key` does not match a known configuration option or entry.
pub(crate) fn inspect_single_entry(
    doc: &DocumentMut,
    effective: &RuntimeConfig,
    key: &str,
    overrides: &ConfigOverrides,
    env_vars: &BTreeMap<String, String>,
) -> Result<ConfigEntryDetails, CliError> {
    let effective_json = serde_json::to_value(effective)
        .map_err(|err| CliError::operational(format!("failed serializing RuntimeConfig: {err}")))?;
    inspect_entry_with_json(doc, effective, &effective_json, key, overrides, env_vars)
}

fn inspect_entry_with_json(
    doc: &DocumentMut,
    effective: &RuntimeConfig,
    effective_json: &JsonValue,
    key: &str,
    overrides: &ConfigOverrides,
    env_vars: &BTreeMap<String, String>,
) -> Result<ConfigEntryDetails, CliError> {
    if let Some(meta) = lookup_config_field(key) {
        return Ok(inspect_static_field(
            doc,
            effective_json,
            meta,
            overrides,
            env_vars,
        ));
    }

    if let Some(rest) = key.strip_prefix("credentials.") {
        return inspect_credential_key(doc, effective, effective_json, rest, key);
    }

    if let Some(rest) = key.strip_prefix("listeners.operator.tokens.") {
        return inspect_operator_token_key(doc, effective, effective_json, rest, key);
    }

    Err(CliError::validation(format!(
        "unknown configuration key '{key}'"
    )))
}

fn inspect_static_field(
    doc: &DocumentMut,
    effective_json: &JsonValue,
    meta: &ConfigFieldMeta,
    overrides: &ConfigOverrides,
    env_vars: &BTreeMap<String, String>,
) -> ConfigEntryDetails {
    let configured_item = doc_get_item(doc, meta.key);
    let configured = configured_item.map_or(JsonValue::Null, toml_item_to_json);
    let effective = json_at_dotted_path(effective_json, meta.key).unwrap_or(JsonValue::Null);
    let source = resolve_value_source(meta, configured_item.is_some(), overrides, env_vars);
    let default_value = default_meta_json(meta);

    ConfigEntryDetails {
        key: meta.key.to_owned(),
        section: meta.section.to_string(),
        configured,
        effective,
        source,
        default_value,
        value_kind: meta.value_kind.to_string(),
        units: meta.units.map(str::to_owned),
        allowed_values: meta
            .allowed_values
            .iter()
            .map(|v| (*v).to_owned())
            .collect(),
        restart_required: meta.restart_required,
        destructive_on_change: meta.destructive_on_change,
        env_var: meta.env_var.map(str::to_owned),
        description: meta.description.to_owned(),
    }
}

fn inspect_credential_key(
    doc: &DocumentMut,
    effective: &RuntimeConfig,
    effective_json: &JsonValue,
    rest: &str,
    full_key: &str,
) -> Result<ConfigEntryDetails, CliError> {
    let mut parts = rest.splitn(2, '.');
    let name = parts.next().unwrap_or("");
    let sub = parts.next();
    if name.is_empty() {
        return Err(CliError::validation(format!(
            "unknown configuration key '{full_key}'"
        )));
    }
    let Some(profile) = effective.credentials.get(name) else {
        return Err(CliError::validation(format!(
            "unknown credential profile 'credentials.{name}'"
        )));
    };

    let configured_item = doc_get_item(doc, full_key);
    let configured = configured_item.map_or(JsonValue::Null, toml_item_to_json);
    let effective_val = json_at_dotted_path(effective_json, full_key).unwrap_or(JsonValue::Null);

    let Some(field_name) = sub else {
        let variant = lookup_credential_variant(credential_kind_name(profile));
        return Ok(ConfigEntryDetails {
            key: full_key.to_owned(),
            section: ConfigSection::Credentials.to_string(),
            configured,
            effective: effective_val,
            source: ConfigValueSource::File,
            default_value: JsonValue::Null,
            value_kind: "credential_profile".to_owned(),
            units: None,
            allowed_values: Vec::new(),
            restart_required: true,
            destructive_on_change: false,
            env_var: None,
            description: variant
                .map_or("Named host-side Credential Profile.", |v| v.description)
                .to_owned(),
        });
    };

    let variant_kind = credential_kind_name(profile);
    let variant = lookup_credential_variant(variant_kind).ok_or_else(|| {
        CliError::validation(format!("unknown credential variant '{variant_kind}'"))
    })?;
    if field_name == "type" {
        return Ok(ConfigEntryDetails {
            key: full_key.to_owned(),
            section: ConfigSection::Credentials.to_string(),
            configured,
            effective: effective_val,
            source: ConfigValueSource::File,
            default_value: JsonValue::Null,
            value_kind: ConfigValueKind::Enum.to_string(),
            units: None,
            allowed_values: vec![variant.kind.to_owned()],
            restart_required: true,
            destructive_on_change: false,
            env_var: None,
            description: "Credential profile variant discriminator.".to_owned(),
        });
    }

    let sub_meta = variant
        .fields
        .iter()
        .find(|f| f.key == field_name)
        .ok_or_else(|| {
            CliError::validation(format!(
                "unknown field '{field_name}' on credential profile 'credentials.{name}' (type '{variant_kind}')"
            ))
        })?;

    Ok(ConfigEntryDetails {
        key: full_key.to_owned(),
        section: ConfigSection::Credentials.to_string(),
        configured,
        effective: effective_val,
        source: if configured_item.is_some() {
            ConfigValueSource::File
        } else {
            ConfigValueSource::Default
        },
        default_value: sub_meta.default_value.map_or(JsonValue::Null, |d| {
            if d == "{}" {
                JsonValue::Object(serde_json::Map::new())
            } else {
                JsonValue::String(d.to_owned())
            }
        }),
        value_kind: sub_meta.value_kind.to_string(),
        units: None,
        allowed_values: sub_meta
            .allowed_values
            .iter()
            .map(|v| (*v).to_owned())
            .collect(),
        restart_required: true,
        destructive_on_change: false,
        env_var: None,
        description: sub_meta.description.to_owned(),
    })
}

fn inspect_operator_token_key(
    doc: &DocumentMut,
    effective: &RuntimeConfig,
    effective_json: &JsonValue,
    rest: &str,
    full_key: &str,
) -> Result<ConfigEntryDetails, CliError> {
    if rest.contains('.') {
        return Err(CliError::validation(format!(
            "unknown configuration key '{full_key}'"
        )));
    }
    let idx = if let Ok(i) = rest.parse::<usize>() {
        (i < effective.listeners.operator.tokens.len()).then_some(i)
    } else {
        effective
            .listeners
            .operator
            .tokens
            .iter()
            .position(|t| t.name == rest)
    };
    let Some(idx) = idx else {
        return Err(CliError::validation(format!(
            "unknown operator token entry '{full_key}'"
        )));
    };
    let effective_val = effective_json
        .get("listeners")
        .and_then(|v| v.get("operator"))
        .and_then(|v| v.get("tokens"))
        .and_then(|v| v.get(idx))
        .cloned()
        .unwrap_or(JsonValue::Null);
    let configured = doc_get_item(doc, "listeners.operator.tokens")
        .and_then(|item| match item {
            Item::ArrayOfTables(aot) => aot.get(idx).map(toml_table_to_json),
            Item::Value(Value::Array(arr)) => arr.get(idx).map(toml_value_to_json),
            _ => None,
        })
        .unwrap_or(JsonValue::Null);

    Ok(ConfigEntryDetails {
        key: full_key.to_owned(),
        section: ConfigSection::ListenersOperator.to_string(),
        configured,
        effective: effective_val,
        source: ConfigValueSource::File,
        default_value: JsonValue::Null,
        value_kind: "operator_token".to_owned(),
        units: None,
        allowed_values: Vec::new(),
        restart_required: true,
        destructive_on_change: false,
        env_var: None,
        description: "Configured Operator HTTP RBAC bearer token entry.".to_owned(),
    })
}

pub(crate) const fn credential_kind_name(profile: &CredentialProfile) -> &'static str {
    match profile {
        CredentialProfile::StaticHeader { .. } => "static_header",
        CredentialProfile::HmacSecret { .. } => "hmac_secret",
        CredentialProfile::StaticToken { .. } => "static_token",
        CredentialProfile::GithubApp { .. } => "github_app",
        CredentialProfile::GitlabToken { .. } => "gitlab_token",
    }
}

pub(crate) fn resolve_value_source(
    meta: &ConfigFieldMeta,
    in_file: bool,
    overrides: &ConfigOverrides,
    env_vars: &BTreeMap<String, String>,
) -> ConfigValueSource {
    let has_cli_override = match meta.key {
        "runtime_dir" => overrides.runtime_dir.is_some(),
        "vmm.backend" => overrides.vmm_backend.is_some(),
        "listeners.operator.uds_path" => overrides.operator_uds_path.is_some(),
        _ => false,
    };
    if has_cli_override {
        return ConfigValueSource::Cli;
    }
    if let Some(ev) = meta.env_var
        && env_vars.contains_key(ev)
    {
        return ConfigValueSource::Env;
    }
    if in_file {
        ConfigValueSource::File
    } else {
        ConfigValueSource::Default
    }
}

fn default_meta_json(meta: &ConfigFieldMeta) -> JsonValue {
    let Some(raw) = meta.default_value else {
        return JsonValue::Null;
    };
    match meta.value_kind {
        ConfigValueKind::Bool => raw
            .parse::<bool>()
            .map_or_else(|_| JsonValue::String(raw.to_owned()), JsonValue::Bool),
        ConfigValueKind::Integer => raw.parse::<u64>().map_or_else(
            |_| JsonValue::String(raw.to_owned()),
            |n| JsonValue::Number(n.into()),
        ),
        ConfigValueKind::Float => raw
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map_or_else(|| JsonValue::String(raw.to_owned()), JsonValue::Number),
        ConfigValueKind::StringList | ConfigValueKind::TokenList => JsonValue::Array(Vec::new()),
        ConfigValueKind::CredentialMap | ConfigValueKind::StringMap => {
            JsonValue::Object(serde_json::Map::new())
        }
        ConfigValueKind::String
        | ConfigValueKind::Enum
        | ConfigValueKind::Path
        | ConfigValueKind::Duration => JsonValue::String(raw.to_owned()),
    }
}

fn execute_list(
    config_path: &Path,
    raw_toml: &str,
    opts: &ConfigRunOptions<'_>,
    env_vars: &BTreeMap<String, String>,
) -> Result<String, CliError> {
    let doc = parse_toml_document(raw_toml)?;
    let overrides = build_cli_overrides(opts);
    let effective = load_runtime_config(Some(raw_toml), env_vars, &overrides)
        .map_err(|err| CliError::validation(err.to_string()))?;
    let items = inspect_all_entries(&doc, &effective, &overrides, env_vars)?;

    if opts.json_output {
        return serde_json::to_string_pretty(&serde_json::json!({
            "config_path": config_path,
            "items": items,
        }))
        .map_err(|err| CliError::operational(err.to_string()));
    }

    let mut out = format!("Configuration ({}):\n", config_path.display());
    for item in &items {
        let configured = format_json_compact(&item.configured);
        let effective_str = format_json_compact(&item.effective);
        let default_str = format_json_compact(&item.default_value);
        let restart = if item.restart_required {
            "restart"
        } else {
            "live"
        };
        let _ = writeln!(
            out,
            "{:<44}  configured={:<18}  effective={:<18}  default={:<14}  source={:<7}  [{}]  {}",
            item.key,
            configured,
            effective_str,
            default_str,
            item.source,
            restart,
            item.description
        );
    }
    Ok(out.trim_end().to_owned())
}

fn execute_get(
    config_path: &Path,
    raw_toml: &str,
    key: &str,
    opts: &ConfigRunOptions<'_>,
    env_vars: &BTreeMap<String, String>,
) -> Result<String, CliError> {
    let doc = parse_toml_document(raw_toml)?;
    let overrides = build_cli_overrides(opts);
    let effective = load_runtime_config(Some(raw_toml), env_vars, &overrides)
        .map_err(|err| CliError::validation(err.to_string()))?;
    let entry = inspect_single_entry(&doc, &effective, key, &overrides, env_vars)?;

    if opts.json_output {
        return serde_json::to_string_pretty(&entry)
            .map_err(|err| CliError::operational(err.to_string()));
    }

    let mut out = String::new();
    let _ = writeln!(out, "{} ({})", opts.style.bold(&entry.key), entry.section);
    let _ = writeln!(out, "  file:             {}", config_path.display());
    let _ = writeln!(
        out,
        "  configured:       {}",
        format_json_compact(&entry.configured)
    );
    let _ = writeln!(
        out,
        "  effective:        {}",
        format_json_compact(&entry.effective)
    );
    let _ = writeln!(out, "  source:           {}", entry.source);
    let _ = writeln!(
        out,
        "  default:          {}",
        format_json_compact(&entry.default_value)
    );
    let units_suffix = entry
        .units
        .as_deref()
        .map_or_else(String::new, |u| format!(" ({u})"));
    let _ = writeln!(
        out,
        "  type:             {}{units_suffix}",
        entry.value_kind
    );
    if !entry.allowed_values.is_empty() {
        let _ = writeln!(
            out,
            "  allowed_values:   {}",
            entry.allowed_values.join(", ")
        );
    }
    let _ = writeln!(out, "  restart_required: {}", entry.restart_required);
    let _ = writeln!(out, "  destructive:      {}", entry.destructive_on_change);
    if let Some(ev) = &entry.env_var {
        let _ = writeln!(out, "  env_var:          {ev}");
    }
    let _ = write!(out, "  description:      {}", entry.description);
    Ok(out)
}

fn execute_set<W: Write>(
    ctx: &mut MutationContext<'_, W>,
    key: &str,
    raw_value: &str,
) -> Result<String, CliError> {
    let original_doc = parse_toml_document(ctx.raw_toml)?;
    let mut candidate_doc = original_doc.clone();
    let target = resolve_target_for_mutation(&original_doc, key)?;

    let new_item = match target {
        ResolvedTargetKind::Static(meta) => parse_value_for_kind(meta.value_kind, raw_value)?,
        ResolvedTargetKind::CredentialProfile => parse_credential_profile_item(raw_value)?,
        ResolvedTargetKind::CredentialSubField(sub) => {
            parse_value_for_kind(sub.value_kind, raw_value)?
        }
        ResolvedTargetKind::OperatorTokens => parse_operator_tokens_item(raw_value)?,
    };

    doc_set_item(&mut candidate_doc, key, new_item)?;
    finalize_mutation(ctx, &original_doc, &candidate_doc, key)
}

fn execute_unset<W: Write>(
    ctx: &mut MutationContext<'_, W>,
    key: &str,
) -> Result<String, CliError> {
    let original_doc = parse_toml_document(ctx.raw_toml)?;
    let mut candidate_doc = original_doc.clone();
    let target = resolve_target_for_mutation(&original_doc, key)?;
    if matches!(target, ResolvedTargetKind::CredentialProfile)
        && doc_get_item(&original_doc, key).is_none()
    {
        return Err(CliError::validation(format!(
            "unknown credential profile '{key}'"
        )));
    }
    let _removed = doc_remove_key(&mut candidate_doc, key);
    finalize_mutation(ctx, &original_doc, &candidate_doc, key)
}

fn finalize_mutation<W: Write>(
    ctx: &mut MutationContext<'_, W>,
    original_doc: &DocumentMut,
    candidate_doc: &DocumentMut,
    key: &str,
) -> Result<String, CliError> {
    let candidate_text = candidate_doc.to_string();
    let overrides = build_cli_overrides(ctx.opts);
    let validation =
        validate_document_text(original_doc, &candidate_text, &[key], &overrides, ctx.env);
    if !validation.errors.is_empty() {
        return Err(CliError::validation(validation.errors.join("; ")));
    }

    let effective = validation
        .effective
        .ok_or_else(|| CliError::operational("missing effective config after validation"))?;
    let changed = original_doc.to_string() != candidate_text;
    let written = if ctx.dry_run || !changed {
        false
    } else {
        atomic_write_config(ctx.config_path, &candidate_text)?;
        true
    };

    if !ctx.opts.json_output {
        for warning in &validation.warnings {
            let _ = writeln!(ctx.err_out, "warning: {}", warning.message);
        }
    }

    let configured = doc_get_item(candidate_doc, key).map_or(JsonValue::Null, toml_item_to_json);
    let effective_json = serde_json::to_value(&effective)
        .map_err(|err| CliError::operational(format!("failed serializing RuntimeConfig: {err}")))?;
    let effective_val = json_at_dotted_path(&effective_json, key).unwrap_or(JsonValue::Null);
    let restart_required = lookup_config_field(key).is_none_or(|m| m.restart_required);
    let status = if ctx.dry_run {
        "dry_run"
    } else if changed {
        "updated"
    } else {
        "unchanged"
    };

    if ctx.opts.json_output {
        let payload = ConfigMutationOutput {
            config_path: ctx.config_path.to_path_buf(),
            key: key.to_owned(),
            status,
            dry_run: ctx.dry_run,
            written,
            configured,
            effective: effective_val,
            restart_required,
            warnings: validation.warnings,
        };
        return serde_json::to_string_pretty(&payload)
            .map_err(|err| CliError::operational(err.to_string()));
    }

    let verb = if ctx.dry_run {
        "Dry-run valid"
    } else if written {
        "Updated"
    } else {
        "Unchanged"
    };
    let restart_note = if restart_required {
        " (daemon restart required)"
    } else {
        ""
    };
    Ok(format!(
        "{} {key} = {}{restart_note}",
        ctx.opts.style.ok(verb),
        format_json_compact(&effective_val)
    ))
}

fn resolve_target_for_mutation<'a>(
    doc: &DocumentMut,
    key: &str,
) -> Result<ResolvedTargetKind<'a>, CliError> {
    if key == "listeners.operator.tokens" {
        return Ok(ResolvedTargetKind::OperatorTokens);
    }
    if let Some(meta) = lookup_config_field(key) {
        if meta.value_kind == ConfigValueKind::CredentialMap {
            return Err(CliError::validation(
                "specify a named credential profile key like `credentials.<name>`",
            ));
        }
        return Ok(ResolvedTargetKind::Static(meta));
    }
    if let Some(rest) = key.strip_prefix("credentials.") {
        if rest.is_empty() {
            return Err(CliError::validation("missing credential profile name"));
        }
        if let Some((name, field)) = rest.split_once('.') {
            if name.is_empty() || field.is_empty() || field.contains('.') {
                return Err(CliError::validation(format!(
                    "invalid credential field key '{key}'"
                )));
            }
            let Some(profile_item) = doc_get_item(doc, &format!("credentials.{name}")) else {
                return Err(CliError::validation(format!(
                    "credential profile 'credentials.{name}' does not exist; create it first with `credentials.{name}`"
                )));
            };
            let kind = profile_item
                .as_table_like()
                .and_then(|t| t.get("type"))
                .and_then(Item::as_str)
                .ok_or_else(|| {
                    CliError::validation(format!(
                        "credential profile 'credentials.{name}' is missing a `type` field"
                    ))
                })?;
            let variant = lookup_credential_variant(kind).ok_or_else(|| {
                CliError::validation(format!("unknown credential profile type '{kind}'"))
            })?;
            let sub = variant
                .fields
                .iter()
                .find(|f| f.key == field)
                .copied()
                .ok_or_else(|| {
                    CliError::validation(format!(
                        "unknown field '{field}' on credential profile type '{kind}'"
                    ))
                })?;
            return Ok(ResolvedTargetKind::CredentialSubField(sub));
        }
        return Ok(ResolvedTargetKind::CredentialProfile);
    }
    Err(CliError::validation(format!(
        "unknown configuration key '{key}'"
    )))
}

/// Validates a candidate `runtime.toml` string using the canonical `ma-core` and `ma-cli` validators
/// and collects destructive-change and host/env advisory warnings.
#[must_use]
pub(crate) fn validate_document_text(
    original_doc: &DocumentMut,
    candidate_text: &str,
    edited_keys: &[&str],
    overrides: &ConfigOverrides,
    env: &dyn ConfigEnvironment,
) -> ConfigValidationOutcome {
    let env_vars = env.env_vars();
    let candidate_doc = match parse_toml_document(candidate_text) {
        Ok(doc) => doc,
        Err(err) => {
            return ConfigValidationOutcome {
                effective: None,
                errors: vec![err.to_string()],
                warnings: Vec::new(),
            };
        }
    };

    // Validate the file standalone first so active env/CLI overrides never mask an invalid file edit.
    let file_only_cfg = match load_runtime_config(
        Some(candidate_text),
        &BTreeMap::new(),
        &ConfigOverrides::default(),
    ) {
        Ok(cfg) => cfg,
        Err(err) => {
            return ConfigValidationOutcome {
                effective: None,
                errors: vec![err.to_string()],
                warnings: Vec::new(),
            };
        }
    };

    let effective = match load_runtime_config(Some(candidate_text), &env_vars, overrides) {
        Ok(cfg) => cfg,
        Err(err) => {
            return ConfigValidationOutcome {
                effective: None,
                errors: vec![err.to_string()],
                warnings: Vec::new(),
            };
        }
    };

    let mut errors = Vec::new();
    collect_blocking_policy_errors(&file_only_cfg, env, &mut errors);
    collect_blocking_policy_errors(&effective, env, &mut errors);
    errors.dedup();

    let warnings = collect_config_warnings(
        original_doc,
        &candidate_doc,
        &effective,
        edited_keys,
        &env_vars,
        env,
    );

    ConfigValidationOutcome {
        effective: Some(effective),
        errors,
        warnings,
    }
}

fn collect_blocking_policy_errors(
    cfg: &RuntimeConfig,
    env: &dyn ConfigEnvironment,
    errors: &mut Vec<String>,
) {
    if let Err(err) = validate_operator_http_bind(&cfg.listeners.operator) {
        errors.push(err.to_string());
    }
    if let Some(ttl) = cfg.listeners.operator.session_ttl
        && let Err(err) = validate_session_ttl(ttl)
    {
        errors.push(err.to_string());
    }
    if cfg.vmm.isolation_mode.eq_ignore_ascii_case("jailer")
        && env.platform() == TargetPlatform::Linux
        && let Some(uid) = env.lookup_user_uid(&cfg.vmm.jailer.daemon_user)
        && let Err(err) = validate_jailer_daemon_uid(&cfg.vmm.jailer, uid)
    {
        errors.push(err.to_string());
    }
}

fn collect_config_warnings(
    original_doc: &DocumentMut,
    candidate_doc: &DocumentMut,
    effective: &RuntimeConfig,
    edited_keys: &[&str],
    env_vars: &BTreeMap<String, String>,
    env: &dyn ConfigEnvironment,
) -> Vec<ConfigWarning> {
    let mut warnings = Vec::new();
    for meta in runtime_config_metadata()
        .iter()
        .filter(|m| m.destructive_on_change)
    {
        let before = doc_get_item(original_doc, meta.key).map(toml_item_to_json);
        let after = doc_get_item(candidate_doc, meta.key).map(toml_item_to_json);
        if before != after {
            warnings.push(ConfigWarning {
                code: ConfigWarningCode::DestructiveChange,
                key: Some(meta.key.to_owned()),
                destructive: true,
                message: format!(
                    "changing '{}' alters persistent state paths or secret storage and may orphan existing data",
                    meta.key
                ),
            });
        }
    }

    if let Err(err) = validate_runtime_dir_not_drvfs(&effective.runtime_dir, env.is_wsl()) {
        warnings.push(ConfigWarning {
            code: ConfigWarningCode::WslDrvfs,
            key: Some("runtime_dir".to_owned()),
            destructive: false,
            message: err.to_string(),
        });
    }

    match (env.platform(), effective.vmm.backend.as_str()) {
        (TargetPlatform::Linux, "vz") => warnings.push(ConfigWarning {
            code: ConfigWarningCode::BackendOsMismatch,
            key: Some("vmm.backend".to_owned()),
            destructive: false,
            message: "vmm.backend 'vz' targets macOS Virtualization.framework; Linux hosts use 'firecracker' or 'fake'".to_owned(),
        }),
        (TargetPlatform::Macos, "firecracker") => warnings.push(ConfigWarning {
            code: ConfigWarningCode::BackendOsMismatch,
            key: Some("vmm.backend".to_owned()),
            destructive: false,
            message: "vmm.backend 'firecracker' targets Linux KVM; macOS hosts use 'vz' or 'fake'".to_owned(),
        }),
        _ => {}
    }

    if effective.vmm.isolation_mode.eq_ignore_ascii_case("jailer") {
        warnings.push(ConfigWarning {
            code: ConfigWarningCode::JailerPrivilegeReminder,
            key: Some("vmm.isolation_mode".to_owned()),
            destructive: false,
            message: format!(
                "vmm.isolation_mode 'jailer' requires starting `micro-agents daemon` as root to fork the Jail Broker before dropping to '{}' and requires '<runtime_dir>/assets/jailer'",
                effective.vmm.jailer.daemon_user
            ),
        });
    }

    for &key in edited_keys {
        if let Some(meta) = lookup_config_field(key)
            && let Some(env_var) = meta.env_var
            && env_vars.contains_key(env_var)
        {
            warnings.push(ConfigWarning {
                code: ConfigWarningCode::EnvOverrideShadow,
                key: Some(key.to_owned()),
                destructive: false,
                message: format!(
                    "environment variable '{env_var}' is currently set and overrides '{key}' in runtime.toml at runtime"
                ),
            });
        }
    }

    warnings
}

struct StagedTempGuard {
    path: PathBuf,
    armed: bool,
}

impl Drop for StagedTempGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Atomically replaces `path` via a same-directory temporary file and rename.
///
/// # Errors
///
/// Returns [`CliError::operational`] (exit code `1`) if staging, syncing, or renaming fails.
pub(crate) fn atomic_write_config(path: &Path, content: &str) -> Result<(), CliError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let existing_perms = fs::metadata(path).ok().map(|m| m.permissions());
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("runtime.toml");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", Ulid::new()));

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|err| {
            CliError::operational(format!(
                "failed staging temporary config file '{}': {err}",
                tmp_path.display()
            ))
        })?;
    let mut guard = StagedTempGuard {
        path: tmp_path.clone(),
        armed: true,
    };

    if let Some(perms) = existing_perms {
        file.set_permissions(perms).map_err(|err| {
            CliError::operational(format!(
                "failed preserving permissions on '{}': {err}",
                path.display()
            ))
        })?;
    }
    file.write_all(content.as_bytes())
        .map_err(|err| CliError::operational(format!("failed writing staged config: {err}")))?;
    file.flush()
        .map_err(|err| CliError::operational(format!("failed flushing staged config: {err}")))?;
    file.sync_all()
        .map_err(|err| CliError::operational(format!("failed syncing staged config: {err}")))?;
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

/// Parses a string argument into a [`toml_edit::Item`] according to [`ConfigValueKind`].
///
/// # Errors
///
/// Returns [`CliError::validation`] when the raw input cannot be parsed as the expected type.
pub(crate) fn parse_value_for_kind(kind: ConfigValueKind, raw: &str) -> Result<Item, CliError> {
    match kind {
        ConfigValueKind::String | ConfigValueKind::Enum | ConfigValueKind::Path => {
            Ok(toml_edit::value(unquote_scalar_string(raw)))
        }
        ConfigValueKind::Duration => {
            let unquoted = unquote_scalar_string(raw);
            let _ = humantime::parse_duration(&unquoted)
                .map_err(|err| CliError::validation(format!("invalid duration '{raw}': {err}")))?;
            Ok(toml_edit::value(unquoted))
        }
        ConfigValueKind::Bool => {
            let parsed = raw.parse::<bool>().map_err(|err| {
                CliError::validation(format!(
                    "expected boolean (`true` or `false`), got '{raw}': {err}"
                ))
            })?;
            Ok(toml_edit::value(parsed))
        }
        ConfigValueKind::Integer => {
            let parsed = raw.parse::<i64>().map_err(|err| {
                CliError::validation(format!("expected non-negative integer, got '{raw}': {err}"))
            })?;
            if parsed < 0 {
                return Err(CliError::validation(format!(
                    "expected non-negative integer, got '{raw}'"
                )));
            }
            Ok(toml_edit::value(parsed))
        }
        ConfigValueKind::Float => {
            let parsed = raw.parse::<f64>().map_err(|err| {
                CliError::validation(format!("expected number, got '{raw}': {err}"))
            })?;
            if !parsed.is_finite() {
                return Err(CliError::validation(format!(
                    "expected finite float, got '{raw}'"
                )));
            }
            Ok(toml_edit::value(parsed))
        }
        ConfigValueKind::StringList => parse_string_list_item(raw),
        ConfigValueKind::StringMap => parse_string_map_item(raw),
        ConfigValueKind::TokenList => parse_operator_tokens_item(raw),
        ConfigValueKind::CredentialMap => Err(CliError::validation(
            "expected named credential profile key `credentials.<name>`",
        )),
    }
}

fn unquote_scalar_string(raw: &str) -> String {
    let trimmed = raw.trim();
    if ((trimmed.starts_with('"') && trimmed.ends_with('"'))
        || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
        && trimmed.len() >= 2
        && let Ok(val) = Value::from_str(trimmed)
        && let Some(s) = val.as_str()
    {
        return s.to_owned();
    }
    raw.to_owned()
}

/// Parses a JSON array, TOML array literal, or comma-separated fallback into a `Vec<String>`.
///
/// # Errors
///
/// Returns [`CliError::validation`] when bracketed input is not a valid array of strings.
pub(crate) fn parse_string_list_vec(raw: &str) -> Result<Vec<String>, CliError> {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        if let Ok(json_arr) = serde_json::from_str::<Vec<String>>(trimmed) {
            Ok(json_arr)
        } else {
            let val = Value::from_str(trimmed).map_err(|err| {
                CliError::validation(format!("invalid string array '{raw}': {err}"))
            })?;
            let Some(arr) = val.as_array() else {
                return Err(CliError::validation(format!(
                    "expected string array, got '{raw}'"
                )));
            };
            arr.iter()
                .map(|elem| {
                    elem.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| CliError::validation("array elements must be strings"))
                })
                .collect::<Result<Vec<_>, _>>()
        }
    } else if trimmed.is_empty() {
        Ok(Vec::new())
    } else {
        Ok(trimmed
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect())
    }
}

fn parse_string_list_item(raw: &str) -> Result<Item, CliError> {
    let items = parse_string_list_vec(raw)?;
    let mut arr = Array::new();
    for entry in items {
        arr.push(entry);
    }
    Ok(Item::Value(Value::Array(arr)))
}

/// Parses a JSON object or TOML inline table into a `BTreeMap<String, String>`.
///
/// # Errors
///
/// Returns [`CliError::validation`] if parsing fails or any value is not a string.
pub(crate) fn parse_string_map_btree(raw: &str) -> Result<BTreeMap<String, String>, CliError> {
    let trimmed = raw.trim();
    if let Ok(parsed) = serde_json::from_str(trimmed) {
        Ok(parsed)
    } else {
        let val = Value::from_str(trimmed)
            .map_err(|err| CliError::validation(format!("invalid map literal '{raw}': {err}")))?;
        let Some(tbl) = val.as_inline_table() else {
            return Err(CliError::validation(format!(
                "expected inline table or JSON object, got '{raw}'"
            )));
        };
        tbl.iter()
            .map(|(k, v)| {
                v.as_str()
                    .map(|s| (k.to_owned(), s.to_owned()))
                    .ok_or_else(|| CliError::validation("map values must be strings"))
            })
            .collect::<Result<BTreeMap<_, _>, _>>()
    }
}

fn parse_string_map_item(raw: &str) -> Result<Item, CliError> {
    let map = parse_string_map_btree(raw)?;
    let mut tbl = InlineTable::new();
    for (k, v) in map {
        tbl.insert(k, Value::from(v));
    }
    Ok(Item::Value(Value::InlineTable(tbl)))
}

/// Parses a JSON object or TOML inline table into a validated [`CredentialProfile`] TOML table.
///
/// # Errors
///
/// Returns [`CliError::validation`] if parsing or [`CredentialProfile`] schema validation fails.
pub(crate) fn parse_credential_profile_item(raw: &str) -> Result<Item, CliError> {
    let profile: CredentialProfile = if let Ok(p) = serde_json::from_str(raw.trim()) {
        p
    } else {
        let val = Value::from_str(raw.trim()).map_err(|err| {
            CliError::validation(format!("invalid credential profile '{raw}': {err}"))
        })?;
        let Some(inline) = val.as_inline_table() else {
            return Err(CliError::validation(
                "expected JSON object or TOML inline table for CredentialProfile",
            ));
        };
        let snippet = inline.to_string();
        let wrapped = format!("profile = {snippet}");
        let parsed_map: BTreeMap<String, CredentialProfile> = toml::from_str(&wrapped)
            .map_err(|err| CliError::validation(format!("invalid credential profile: {err}")))?;
        parsed_map
            .into_values()
            .next()
            .ok_or_else(|| CliError::validation("empty credential profile"))?
    };

    credential_profile_to_toml_table(&profile)
}

/// Converts a [`CredentialProfile`] into a [`toml_edit::Item::Table`].
///
/// # Errors
///
/// Returns [`CliError::operational`] if internal serialization fails.
pub(crate) fn credential_profile_to_toml_table(
    profile: &CredentialProfile,
) -> Result<Item, CliError> {
    let serialized = toml::to_string(profile)
        .map_err(|err| CliError::operational(format!("failed serializing credential: {err}")))?;
    let doc = parse_toml_document(&serialized)?;
    Ok(Item::Table(doc.as_table().clone()))
}

#[derive(Deserialize)]
struct TokensTomlWrapper {
    tokens: Vec<OperatorTokenConfig>,
}

/// Parses a JSON array or TOML array of [`OperatorTokenConfig`] entries.
///
/// # Errors
///
/// Returns [`CliError::validation`] if parsing or deserialization fails.
pub(crate) fn parse_operator_tokens_item(raw: &str) -> Result<Item, CliError> {
    let trimmed = raw.trim();
    let tokens: Vec<OperatorTokenConfig> = if let Ok(list) = serde_json::from_str(trimmed) {
        list
    } else {
        let wrapped = format!("tokens = {trimmed}");
        let parsed: TokensTomlWrapper = toml::from_str(&wrapped)
            .map_err(|err| CliError::validation(format!("invalid operator tokens: {err}")))?;
        parsed.tokens
    };

    operator_tokens_to_toml_item(&tokens)
}

/// Converts a slice of [`OperatorTokenConfig`] entries into a [`toml_edit::Item`].
///
/// # Errors
///
/// Returns [`CliError::operational`] if internal serialization fails.
pub(crate) fn operator_tokens_to_toml_item(
    tokens: &[OperatorTokenConfig],
) -> Result<Item, CliError> {
    if tokens.is_empty() {
        return Ok(Item::Value(Value::Array(Array::new())));
    }
    let mut aot = ArrayOfTables::new();
    for tok in tokens {
        let serialized = toml::to_string(tok)
            .map_err(|err| CliError::operational(format!("failed serializing token: {err}")))?;
        let doc = parse_toml_document(&serialized)?;
        aot.push(doc.as_table().clone());
    }
    Ok(Item::ArrayOfTables(aot))
}

/// Reads an [`Item`] from a [`DocumentMut`] at a dotted key path.
#[must_use]
pub(crate) fn doc_get_item<'a>(doc: &'a DocumentMut, dotted_key: &str) -> Option<&'a Item> {
    let mut current = doc.as_item();
    for segment in dotted_key.split('.') {
        current = current.as_table_like()?.get(segment)?;
    }
    Some(current)
}

/// Inserts or updates a [`toml_edit::Item`] at a dotted key path, creating implicit parent tables
/// while preserving existing comments and formatting.
///
/// # Errors
///
/// Returns [`CliError::validation`] if an intermediate path segment is not a TOML table.
pub(crate) fn doc_set_item(
    doc: &mut DocumentMut,
    dotted_key: &str,
    new_item: Item,
) -> Result<(), CliError> {
    let segments: Vec<&str> = dotted_key.split('.').collect();
    let Some((leaf, parents)) = segments.split_last() else {
        return Err(CliError::validation("configuration key cannot be empty"));
    };

    let mut current = doc.as_item_mut();
    for (idx, seg) in parents.iter().enumerate() {
        if current.is_none() {
            let mut tbl = Table::new();
            tbl.set_implicit(true);
            *current = Item::Table(tbl);
        }
        let table = current.as_table_like_mut().ok_or_else(|| {
            CliError::validation(format!(
                "cannot set '{dotted_key}': parent '{}' is not a table",
                parents[..=idx].join(".")
            ))
        })?;
        if !table.contains_key(seg) {
            let mut tbl = Table::new();
            tbl.set_implicit(idx + 1 < parents.len());
            table.insert(seg, Item::Table(tbl));
        }
        current = table
            .get_mut(seg)
            .ok_or_else(|| CliError::operational("inserted table missing"))?;
    }

    let parent_table = current.as_table_like_mut().ok_or_else(|| {
        CliError::validation(format!("cannot set '{dotted_key}': parent is not a table"))
    })?;
    parent_table.insert(leaf, new_item);
    Ok(())
}

/// Removes a dotted key from a [`DocumentMut`], returning `true` when an entry was removed.
pub(crate) fn doc_remove_key(doc: &mut DocumentMut, dotted_key: &str) -> bool {
    let segments: Vec<&str> = dotted_key.split('.').collect();
    let Some((leaf, parents)) = segments.split_last() else {
        return false;
    };
    let mut current = doc.as_item_mut();
    for seg in parents {
        let Some(table) = current.as_table_like_mut() else {
            return false;
        };
        let Some(next) = table.get_mut(seg) else {
            return false;
        };
        current = next;
    }
    current
        .as_table_like_mut()
        .is_some_and(|table| table.remove(leaf).is_some())
}

fn json_at_dotted_path(root: &JsonValue, dotted_key: &str) -> Option<JsonValue> {
    let mut current = root;
    for seg in dotted_key.split('.') {
        current = current.get(seg)?;
    }
    Some(current.clone())
}

/// Converts a [`toml_edit::Item`] to a [`serde_json::Value`] for inspection and JSON output.
#[must_use]
pub(crate) fn toml_item_to_json(item: &Item) -> JsonValue {
    match item {
        Item::None => JsonValue::Null,
        Item::Value(v) => toml_value_to_json(v),
        Item::Table(t) => toml_table_to_json(t),
        Item::ArrayOfTables(aot) => JsonValue::Array(aot.iter().map(toml_table_to_json).collect()),
    }
}

fn toml_table_to_json(table: &Table) -> JsonValue {
    let mut map = serde_json::Map::new();
    for (k, v) in table {
        map.insert(k.to_owned(), toml_item_to_json(v));
    }
    JsonValue::Object(map)
}

fn toml_value_to_json(val: &Value) -> JsonValue {
    match val {
        Value::String(s) => JsonValue::String(s.value().clone()),
        Value::Integer(i) => JsonValue::Number((*i.value()).into()),
        Value::Float(f) => {
            serde_json::Number::from_f64(*f.value()).map_or(JsonValue::Null, JsonValue::Number)
        }
        Value::Boolean(b) => JsonValue::Bool(*b.value()),
        Value::Datetime(dt) => JsonValue::String(dt.to_string()),
        Value::Array(arr) => JsonValue::Array(arr.iter().map(toml_value_to_json).collect()),
        Value::InlineTable(t) => {
            let mut map = serde_json::Map::new();
            for (k, v) in t {
                map.insert(k.to_owned(), toml_value_to_json(v));
            }
            JsonValue::Object(map)
        }
    }
}

/// Formats a [`JsonValue`] concisely for human tables and TUI cells.
#[must_use]
pub(crate) fn format_json_compact(val: &JsonValue) -> String {
    match val {
        JsonValue::Null => "(unset)".to_owned(),
        JsonValue::String(s) => s.clone(),
        JsonValue::Bool(b) => b.to_string(),
        JsonValue::Number(n) => n.to_string(),
        JsonValue::Array(_) | JsonValue::Object(_) => val.to_string(),
    }
}
