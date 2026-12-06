//! `micro-agents validate` subcommand implementation.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::Args;
use ma_core::config::{ConfigOverrides, RuntimeConfig, load_runtime_config};
use ma_core::manifest::load_bundle_from_dir;
use ma_core::validate::{ValidationMode, export_manifest_schemas, validate_bundle};

/// Arguments for `micro-agents validate`.
#[derive(Debug, Args)]
pub struct ValidateArgs {
    /// Directory containing `triggers/`, `agents/`, and `flows/` YAML manifests.
    #[arg(default_value = ".")]
    pub dir: PathBuf,
    /// Export JSON Schemas for `trigger`, `agent`, `flow`, and `runtime-config` to a directory.
    #[arg(long)]
    pub export_schemas: Option<PathBuf>,
    /// Allow unpinned mutable OCI image tags (local development mode).
    #[arg(long)]
    pub dev: bool,
}

/// Runs `micro-agents validate`.
///
/// # Errors
///
/// Returns an error if `runtime.toml` fails parsing/precedence checks, YAML manifests contain
/// unknown fields, or static bundle validation reports any issues.
pub fn execute(
    args: &ValidateArgs,
    config_path: Option<&PathBuf>,
    runtime_dir_override: Option<PathBuf>,
    json_output: bool,
) -> Result<String> {
    if let Some(out_dir) = &args.export_schemas {
        fs::create_dir_all(out_dir).with_context(|| {
            format!("failed creating schema export dir '{}'", out_dir.display())
        })?;
        let schemas = export_manifest_schemas();
        let mut exported_paths = Vec::with_capacity(schemas.len());
        for (name, schema) in schemas {
            let path = out_dir.join(format!("{name}.schema.json"));
            let bytes = serde_json::to_vec_pretty(&schema)?;
            fs::write(&path, bytes)
                .with_context(|| format!("failed writing schema '{}'", path.display()))?;
            exported_paths.push(path.display().to_string());
        }
        if json_output {
            return Ok(serde_json::to_string_pretty(&serde_json::json!({
                "status": "exported",
                "files": exported_paths,
            }))?);
        }
        return Ok(format!(
            "Exported {} JSON Schema file(s) to {}",
            exported_paths.len(),
            out_dir.display()
        ));
    }

    let loaded_config: Option<RuntimeConfig> = if let Some(cfg_path) = config_path {
        let raw = fs::read_to_string(cfg_path)
            .with_context(|| format!("failed reading config '{}'", cfg_path.display()))?;
        let env_map: BTreeMap<String, String> = std::env::vars().collect();
        let overrides = ConfigOverrides {
            runtime_dir: runtime_dir_override,
            ..ConfigOverrides::default()
        };
        let cfg = load_runtime_config(Some(&raw), &env_map, &overrides)?;
        Some(cfg)
    } else {
        None
    };

    let has_manifest_dirs = args.dir.join("triggers").exists()
        || args.dir.join("agents").exists()
        || args.dir.join("flows").exists();

    if !has_manifest_dirs && let Some(cfg) = &loaded_config {
        if json_output {
            return Ok(serde_json::to_string_pretty(&serde_json::json!({
                "status": "valid",
                "runtime_dir": cfg.runtime_dir,
                "vmm_backend": cfg.vmm.backend,
            }))?);
        }
        return Ok(format!(
            "Configuration valid (runtime_dir={}, vmm.backend={})",
            cfg.runtime_dir.display(),
            cfg.vmm.backend
        ));
    }

    let bundle = load_bundle_from_dir(&args.dir)?;
    let mode = if args.dev {
        ValidationMode::Dev
    } else {
        ValidationMode::Strict
    };
    let report = validate_bundle(&bundle, mode, loaded_config.as_ref());
    if !report.is_valid() {
        let mut msg = format!(
            "Manifest validation failed with {} issue(s):",
            report.issues.len()
        );
        for issue in &report.issues {
            let _ = write!(
                msg,
                "\n  - [{}] {}: {}",
                issue.code, issue.path, issue.message
            );
        }
        bail!("{msg}");
    }

    if json_output {
        return Ok(serde_json::to_string_pretty(&serde_json::json!({
            "status": "valid",
            "triggers": bundle.triggers.len(),
            "agents": bundle.agents.len(),
            "flows": bundle.flows.len(),
        }))?);
    }

    Ok(format!(
        "Manifests valid ({} trigger(s), {} agent(s), {} flow(s))",
        bundle.triggers.len(),
        bundle.agents.len(),
        bundle.flows.len()
    ))
}
