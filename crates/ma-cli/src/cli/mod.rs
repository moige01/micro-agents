//! Top-level Clap CLI argument definitions, `--context` dispatch, and semantic exit code mapping.

pub mod actions;
pub mod alerts;
pub mod assets;
pub mod bundles;
pub mod context;
pub mod daemon;
pub mod dev;
pub mod dlq;
pub mod doctor;
pub mod init;
pub mod logs;
pub mod runs;
pub mod secrets;
pub mod triggers;
pub mod validate;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use http::Method;
use ma_core::config::{ConfigOverrides, RuntimeConfig, load_runtime_config};

use crate::cli::context::{CliError, OperatorClient, OutputStyle};
use crate::server::status::StatusResponse;

/// Single-binary `micro-agents` Runtime CLI and Operator daemon.
#[derive(Debug, Parser)]
#[command(name = "micro-agents", version, about = "Micro Agents V1 Runtime CLI")]
pub struct Cli {
    /// Path to host `runtime.toml` configuration file.
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,
    /// Override `<runtime_dir>` root directory.
    #[arg(long, global = true)]
    pub runtime_dir: Option<PathBuf>,
    /// Override local Operator IPC socket (`runtime.sock`) path.
    #[arg(long, global = true)]
    pub socket: Option<PathBuf>,
    /// Named CLI context profile from `~/.config/micro-agents/cli.toml`.
    #[arg(long, global = true)]
    pub context: Option<String>,
    /// Override path to `cli.toml` context configuration file.
    #[arg(long, global = true)]
    pub cli_config: Option<PathBuf>,
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,
    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level `micro-agents` subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Initialize `<runtime_dir>`, starter `runtime.toml`, pinned guest/VMM assets, and OS services.
    Init(init::InitArgs),
    /// Discover local guest/VMM assets and generate an `AssetManifest` (`assets.json`).
    Assets(assets::AssetsArgs),
    /// Run host pre-flight diagnostics (`/dev/kvm`, WSL 2 `DrvFs`, tools, asset SHA-256, config guards).
    Doctor(doctor::DoctorArgs),
    /// Validate `runtime.toml` and declarative YAML manifests or export JSON Schemas.
    Validate(validate::ValidateArgs),
    /// Validate and atomically publish an immutable manifest bundle.
    Publish(bundles::PublishArgs),
    /// List and switch active published manifest bundles.
    Bundles(bundles::BundlesArgs),
    /// Start the Micro Agents daemon with configured listeners.
    Daemon(daemon::DaemonArgs),
    /// Start an ergonomic local development Runtime with manifest hot-reload and Dashboard auth.
    Dev(dev::DevArgs),
    /// Query daemon status over local UDS or a configured remote `--context`.
    Status,
    /// Manage host-side encrypted Secrets locally (CLI/UDS only; never over HTTP).
    Secrets(secrets::SecretsArgs),
    /// Execute a Flow from the active manifest bundle via the daemon.
    Run(runs::RunArgs),
    /// Inspect a Flow Run (`run_`), Invocation (`inv_`), or Artifact (`art_`).
    Inspect(runs::InspectArgs),
    /// Dispatch a local Trigger Event to a configured Trigger via `/api/v1/triggers/{name}/events`.
    Trigger(triggers::TriggerArgs),
    /// Cancel an active or queued Flow Run (`run_...`) and cascade cancellation to its Sandboxes.
    Cancel(triggers::CancelArgs),
    /// Inspect and replay dead-lettered Trigger Events.
    Dlq(dlq::DlqArgs),
    /// Approve a single pending host-only Action by explicit ID (never supports `--all`).
    Approve(actions::ApproveArgs),
    /// Reject a single pending host-only Action by explicit ID (never supports `--all`).
    Reject(actions::RejectArgs),
    /// Inspect and resubmit host-only Actions.
    Actions(actions::ActionsArgs),
    /// List and acknowledge persisted Runtime alerts.
    Alerts(alerts::AlertsArgs),
    /// Inspect or follow (`-f`) redacted Port `5004` Invocation logs.
    Logs(logs::LogsArgs),
}

/// Outcome returned by [`run_cli_with_exit`] distinguishing normal output from `--help`/`--version`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliOutcome {
    /// Command succeeded and produced output text to print to stdout.
    Output(String),
}

/// Parses CLI arguments from `args`, executes the requested subcommand, and returns either
/// formatted output or a [`CliError`] carrying a semantic exit code (`1`–`4`).
///
/// # Errors
///
/// Returns [`CliError`] with semantic exit code:
/// - `1` operational error
/// - `2` usage / validation error
/// - `3` unreachable daemon / not-ready
/// - `4` auth / conflict / policy rejection
pub async fn run_cli_with_exit<I, T>(args: I) -> std::result::Result<String, CliError>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(parsed) => parsed,
        Err(err) => {
            if !err.use_stderr() {
                return Ok(err.to_string());
            }
            return Err(CliError::validation(err.to_string()));
        }
    };

    let style = OutputStyle::from_env(cli.json);

    if let Some(result) = try_execute_offline(&cli, style).await {
        return result;
    }
    if let Command::Approve(a_args) = &cli.command {
        let _ = actions::validate_approve_args(a_args)?;
    }
    if let Command::Reject(r_args) = &cli.command {
        let _ = actions::validate_reject_args(r_args)?;
    }

    let config = load_cli_runtime_config(&cli)?;
    let default_sock = config.operator_uds_path();
    let client = OperatorClient::resolve(
        cli.socket.as_deref(),
        cli.context.as_deref(),
        cli.cli_config.as_deref(),
        default_sock,
    )?;

    match &cli.command {
        Command::Init(_) | Command::Assets(_) | Command::Doctor(_) | Command::Validate(_) => {
            unreachable!("handled above")
        }
        Command::Publish(p_args) => bundles::execute_publish(p_args, &config, cli.json)
            .await
            .map_err(|err| {
                let msg = err.to_string();
                if msg.contains("validation") || msg.contains("unknown field") {
                    CliError::validation(msg)
                } else {
                    CliError::operational(msg)
                }
            }),
        Command::Bundles(b_args) => bundles::execute_bundles(b_args, &config, cli.json)
            .await
            .map_err(CliError::from),
        Command::Daemon(d_args) => daemon::execute(d_args, config)
            .await
            .map_err(CliError::from),
        Command::Dev(d_args) => {
            dev::validate_dev_manifests_dir(&d_args.manifests)
                .map_err(|err| CliError::validation(err.to_string()))?;
            dev::execute(d_args, config).await.map_err(CliError::from)
        }
        Command::Status => execute_status(&client, cli.json, style).await,
        Command::Secrets(s_args) => {
            secrets::execute(s_args, &config, &client, cli.json, style).await
        }
        Command::Run(r_args) => runs::execute_run(r_args, &client, cli.json, style).await,
        Command::Inspect(i_args) => runs::execute_inspect(i_args, &client, cli.json).await,
        Command::Trigger(t_args) => {
            triggers::execute_trigger(t_args, &client, cli.json, style).await
        }
        Command::Cancel(c_args) => triggers::execute_cancel(c_args, &client, cli.json, style).await,
        Command::Dlq(d_args) => dlq::execute(d_args, &client, cli.json, style).await,
        Command::Approve(a_args) => {
            actions::execute_approve(a_args, &client, cli.json, style).await
        }
        Command::Reject(r_args) => actions::execute_reject(r_args, &client, cli.json, style).await,
        Command::Actions(a_args) => {
            actions::execute_actions(a_args, &client, cli.json, style).await
        }
        Command::Alerts(a_args) => alerts::execute(a_args, &client, cli.json, style).await,
        Command::Logs(l_args) => logs::execute(l_args, &client, cli.json).await,
    }
}

/// Convenience wrapper around [`run_cli_with_exit`] returning [`anyhow::Result<String>`].
///
/// # Errors
///
/// Propagates any [`CliError`] as an [`anyhow::Error`].
pub async fn run_cli<I, T>(args: I) -> Result<String>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    run_cli_with_exit(args).await.map_err(anyhow::Error::from)
}

async fn try_execute_offline(
    cli: &Cli,
    style: OutputStyle,
) -> Option<std::result::Result<String, CliError>> {
    match &cli.command {
        Command::Init(i_args) => Some(
            init::execute(
                i_args,
                cli.config.as_deref(),
                cli.runtime_dir.as_deref(),
                cli.json,
            )
            .await
            .map_err(CliError::from),
        ),
        Command::Assets(a_args) => Some(assets::execute(a_args, cli.json)),
        Command::Doctor(d_args) => Some(doctor::execute(
            d_args,
            cli.config.as_deref(),
            cli.runtime_dir.as_deref(),
            cli.json,
            style,
        )),
        Command::Validate(v_args) => Some(
            validate::execute(
                v_args,
                cli.config.as_ref(),
                cli.runtime_dir.clone(),
                cli.json,
            )
            .map_err(|err| CliError::validation(err.to_string())),
        ),
        _ => None,
    }
}

async fn execute_status(
    client: &OperatorClient,
    json_output: bool,
    style: OutputStyle,
) -> std::result::Result<String, CliError> {
    let resp = client
        .request(Method::GET, "/api/v1/status", None, None)
        .await?;
    if !resp.status.is_success() {
        return Err(CliError::from_http_status(resp.status, &resp.body));
    }
    let status: StatusResponse = serde_json::from_slice(&resp.body)
        .map_err(|err| CliError::operational(format!("failed decoding status JSON: {err}")))?;
    if json_output {
        return serde_json::to_string_pretty(&status)
            .map_err(|err| CliError::operational(err.to_string()));
    }
    let bundle = status
        .active_bundle_digest
        .as_ref()
        .map_or_else(|| "none".to_owned(), ToString::to_string);
    Ok(format!(
        "{} (backend={}, runtime_dir={}, active_bundle={}, wal_bytes={})",
        style.ok(&status.status),
        status.backend,
        status.runtime_dir,
        bundle,
        status.wal_size_bytes
    ))
}

fn load_cli_runtime_config(cli: &Cli) -> std::result::Result<RuntimeConfig, CliError> {
    let toml_content = match &cli.config {
        Some(path) => Some(fs::read_to_string(path).map_err(|err| {
            CliError::validation(format!("failed reading config '{}': {err}", path.display()))
        })?),
        None => None,
    };
    let env_vars: BTreeMap<String, String> = std::env::vars().collect();
    let overrides = ConfigOverrides {
        runtime_dir: cli.runtime_dir.clone(),
        vmm_backend: None,
        operator_uds_path: cli.socket.clone(),
    };
    load_runtime_config(toml_content.as_deref(), &env_vars, &overrides)
        .map_err(|err| CliError::validation(err.to_string()))
}
