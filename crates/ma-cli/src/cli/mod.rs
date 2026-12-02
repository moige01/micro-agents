//! Top-level Clap CLI argument definitions and command dispatch.

pub mod bundles;
pub mod daemon;
pub mod runs;
pub mod validate;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use ma_core::config::{ConfigOverrides, RuntimeConfig, load_runtime_config};

/// Single-binary `micro-agents` Runtime CLI and local Operator daemon.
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
    /// Validate `runtime.toml` and declarative YAML manifests or export JSON Schemas.
    Validate(validate::ValidateArgs),
    /// Validate and atomically publish an immutable manifest bundle.
    Publish(bundles::PublishArgs),
    /// List and switch active published manifest bundles.
    Bundles(bundles::BundlesArgs),
    /// Start the local Micro Agents Operator daemon.
    Daemon(daemon::DaemonArgs),
    /// Execute a Flow from the active manifest bundle via the local daemon.
    Run(runs::RunArgs),
    /// Inspect a Flow Run (`run_`), Invocation (`inv_`), or Artifact (`art_`).
    Inspect(runs::InspectArgs),
}

/// Parses CLI arguments from `args`, executes the requested subcommand, and returns formatted output.
///
/// # Errors
///
/// Returns an error when argument parsing, validation, storage, or daemon RPC fails.
pub async fn run_cli<I, T>(args: I) -> Result<String>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = Cli::try_parse_from(args)?;
    if let Command::Validate(v_args) = &cli.command {
        return validate::execute(
            v_args,
            cli.config.as_ref(),
            cli.runtime_dir.clone(),
            cli.json,
        );
    }

    let config = load_cli_runtime_config(&cli)?;
    let sock_path = cli
        .socket
        .clone()
        .unwrap_or_else(|| config.operator_uds_path());

    match &cli.command {
        Command::Validate(_) => unreachable!("handled above"),
        Command::Publish(p_args) => bundles::execute_publish(p_args, &config, cli.json).await,
        Command::Bundles(b_args) => bundles::execute_bundles(b_args, &config, cli.json).await,
        Command::Daemon(d_args) => daemon::execute(d_args, config).await,
        Command::Run(r_args) => runs::execute_run(r_args, &sock_path, cli.json).await,
        Command::Inspect(i_args) => runs::execute_inspect(i_args, &sock_path, cli.json).await,
    }
}

fn load_cli_runtime_config(cli: &Cli) -> Result<RuntimeConfig> {
    let toml_content = match &cli.config {
        Some(path) => Some(
            fs::read_to_string(path)
                .with_context(|| format!("failed reading config '{}'", path.display()))?,
        ),
        None => None,
    };
    let env_vars: BTreeMap<String, String> = std::env::vars().collect();
    let overrides = ConfigOverrides {
        runtime_dir: cli.runtime_dir.clone(),
        vmm_backend: None,
        operator_uds_path: cli.socket.clone(),
    };
    Ok(load_runtime_config(
        toml_content.as_deref(),
        &env_vars,
        &overrides,
    )?)
}
