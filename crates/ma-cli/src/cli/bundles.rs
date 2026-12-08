//! `micro-agents publish` and `micro-agents bundles list|activate` subcommands.

use std::path::PathBuf;

use anyhow::Result;
use clap::{Args, Subcommand};
use ma_core::config::RuntimeConfig;
use ma_core::ids::BundleDigest;
use ma_core::manifest::load_bundle_from_dir;
use ma_core::validate::ValidationMode;
use ma_store::{BundleStore, LocalFsObjectStore};

use crate::cli::context::CliError;

/// Arguments for `micro-agents publish`.
#[derive(Debug, Args)]
pub struct PublishArgs {
    /// Directory containing `triggers/`, `agents/`, and `flows/` YAML manifests.
    #[arg(default_value = ".")]
    pub dir: PathBuf,
    /// Allow unpinned mutable OCI image tags (local development mode).
    #[arg(long)]
    pub dev: bool,
}

/// Arguments for `micro-agents bundles`.
#[derive(Debug, Args)]
pub struct BundlesArgs {
    /// Bundle management operation.
    #[command(subcommand)]
    pub command: BundlesCommand,
}

/// Subcommands under `micro-agents bundles`.
#[derive(Debug, Subcommand)]
pub enum BundlesCommand {
    /// List all published immutable bundle digests and indicate the active bundle.
    List,
    /// Atomically activate an existing immutable bundle digest (rollback / switch).
    Activate {
        /// Target bundle digest (`sha256:<64 hex>`).
        digest: String,
    },
}

/// Executes `micro-agents publish`.
///
/// # Errors
///
/// Returns a validation error (exit code `2`) when a manifest does not parse or the bundle fails
/// static validation, and an operational error (exit code `1`) when reading manifests or
/// persisting to the Object Store fails.
pub async fn execute_publish(
    args: &PublishArgs,
    config: &RuntimeConfig,
    json_output: bool,
) -> Result<String, CliError> {
    let bundle = load_bundle_from_dir(&args.dir).map_err(|err| {
        if err.is_yaml() {
            CliError::validation(err.to_string())
        } else {
            CliError::operational(err.to_string())
        }
    })?;
    let obj_store = LocalFsObjectStore::new(config.object_store_local_root())
        .map_err(|err| CliError::operational(err.to_string()))?;
    let store = BundleStore::new(obj_store);
    let mode = if args.dev {
        ValidationMode::Dev
    } else {
        ValidationMode::Strict
    };
    let digest = store.publish(&bundle, mode, None).await.map_err(|err| {
        if err.is_validation() {
            CliError::validation(err.to_string())
        } else {
            CliError::operational(err.to_string())
        }
    })?;

    if json_output {
        return serde_json::to_string_pretty(&serde_json::json!({
            "digest": digest,
            "active": true,
        }))
        .map_err(|err| CliError::operational(err.to_string()));
    }
    Ok(format!("Published and activated bundle {digest}"))
}

/// Executes `micro-agents bundles list|activate`.
///
/// # Errors
///
/// Returns an error if listing or activating a bundle fails.
pub async fn execute_bundles(
    args: &BundlesArgs,
    config: &RuntimeConfig,
    json_output: bool,
) -> Result<String> {
    let obj_store = LocalFsObjectStore::new(config.object_store_local_root())?;
    let store = BundleStore::new(obj_store);

    match &args.command {
        BundlesCommand::List => {
            let active = store.active_digest().await?;
            let bundles = store.list_bundles().await?;
            if json_output {
                return Ok(serde_json::to_string_pretty(&serde_json::json!({
                    "active_digest": active,
                    "bundles": bundles,
                }))?);
            }
            if bundles.is_empty() {
                return Ok("No manifest bundles published.".to_owned());
            }
            let mut lines = Vec::with_capacity(bundles.len());
            for d in bundles {
                let marker = if active.as_ref() == Some(&d) {
                    " (active)"
                } else {
                    ""
                };
                lines.push(format!("{d}{marker}"));
            }
            Ok(lines.join("\n"))
        }
        BundlesCommand::Activate { digest } => {
            let parsed: BundleDigest = digest.parse()?;
            store.activate(&parsed).await?;
            if json_output {
                return Ok(serde_json::to_string_pretty(&serde_json::json!({
                    "digest": parsed,
                    "active": true,
                }))?);
            }
            Ok(format!("Activated bundle {parsed}"))
        }
    }
}
