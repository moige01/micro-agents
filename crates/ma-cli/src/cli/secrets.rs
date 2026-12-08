//! Local-only `micro-agents secrets list|set|delete|rotate-key` CLI subcommands.
//!
//! Raw Secret writes are strictly local CLI/UDS operations and are refused against remote HTTP contexts.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use http::Method;
use ma_core::config::RuntimeConfig;
use ma_core::domain::SecretBytes;
use ma_core::traits::SecretProvider;
use ma_secrets::permissions::atomic_write_owner_only;
use ma_secrets::{EncryptedFileSecretProvider, EnvFileSecretProvider, MasterKey};
use zeroize::Zeroizing;

use crate::cli::context::{CliError, OperatorClient, OutputStyle};
use crate::ipc::LocalIpcClient;

/// Arguments for `micro-agents secrets`.
#[derive(Debug, Args)]
pub struct SecretsArgs {
    /// Secret management subcommand.
    #[command(subcommand)]
    pub command: SecretsCommand,
}

/// Subcommands under `micro-agents secrets`.
#[derive(Debug, Subcommand)]
pub enum SecretsCommand {
    /// List configured secret names and update timestamps (never displays secret values).
    List,
    /// Encrypt and store a secret value locally in `secrets.enc` (`0600`) and live-reload the daemon.
    Set {
        /// Logical secret name referenced by `[credentials.<name>]` profiles.
        name: String,
        /// Inline secret value (prefer `--value-file`, `--from-env`, or stdin in production).
        #[arg(long, conflicts_with_all = ["value_file", "from_env"])]
        value: Option<String>,
        /// Read raw secret bytes from a file.
        #[arg(long, conflicts_with_all = ["value", "from_env"])]
        value_file: Option<PathBuf>,
        /// Read secret value from a host environment variable.
        #[arg(long, conflicts_with_all = ["value", "value_file"])]
        from_env: Option<String>,
    },
    /// Remove a secret from `secrets.enc` and live-reload the running daemon.
    Delete {
        /// Logical secret name to remove.
        name: String,
    },
    /// Re-encrypt `secrets.enc` under a fresh 256-bit master key and live-reload the daemon.
    ///
    /// The new key is written next to its destination as `<key file>.new` before `secrets.enc`
    /// is touched, and renamed into place afterwards. A generated key needs a destination
    /// (`--new-key-file` or `secrets.master_key_file`); otherwise the command refuses to rotate.
    RotateKey {
        /// Destination path for the new master key (defaults to `secrets.master_key_file`).
        #[arg(long)]
        new_key_file: Option<PathBuf>,
        /// Name of an environment variable holding the master key (64 hex characters) to rotate to.
        #[arg(long, value_name = "VAR")]
        new_key_from_env: Option<String>,
    },
}

/// Executes `micro-agents secrets list|set|delete|rotate-key`.
///
/// Refuses secret mutations (`set`, `delete`, `rotate-key`) whenever targeting a remote HTTP
/// `--context`, enforcing ADR-0009's local-only secret boundary.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `4` on remote HTTP mutation attempts, `2` on invalid
/// input/key arguments, or `1` on storage/encryption failures.
pub async fn execute(
    args: &SecretsArgs,
    config: &RuntimeConfig,
    client: &OperatorClient,
    json_output: bool,
    style: OutputStyle,
) -> Result<String, CliError> {
    match &args.command {
        SecretsCommand::List => execute_list(config, client, json_output, style).await,
        SecretsCommand::Set {
            name,
            value,
            value_file,
            from_env,
        } => {
            require_local_transport(client, "secrets set")?;
            let raw_bytes =
                resolve_secret_input(value.as_deref(), value_file.as_deref(), from_env.as_deref())?;
            let provider = open_encrypted_store_for_write(config, true)?;
            provider
                .set_secret(name, SecretBytes::new(raw_bytes))
                .await
                .map_err(|err| {
                    if err.is_invalid_input() {
                        CliError::validation(err.to_string())
                    } else {
                        CliError::operational(err.to_string())
                    }
                })?;

            let reloaded = notify_local_daemon_reload(client.local_socket_path()).await;
            if json_output {
                return serde_json::to_string_pretty(&serde_json::json!({
                    "name": name,
                    "status": "saved",
                    "daemon_reloaded": reloaded,
                }))
                .map_err(|err| CliError::operational(err.to_string()));
            }
            let suffix = if reloaded { " (daemon reloaded)" } else { "" };
            Ok(format!("{} secret '{name}'{suffix}", style.ok("Stored")))
        }
        SecretsCommand::Delete { name } => {
            require_local_transport(client, "secrets delete")?;
            let provider = open_encrypted_store_for_write(config, false)?;
            provider.delete_secret(name).await.map_err(|err| {
                if err.is_invalid_input() {
                    CliError::validation(err.to_string())
                } else {
                    CliError::operational(err.to_string())
                }
            })?;

            let reloaded = notify_local_daemon_reload(client.local_socket_path()).await;
            if json_output {
                return serde_json::to_string_pretty(&serde_json::json!({
                    "name": name,
                    "status": "deleted",
                    "daemon_reloaded": reloaded,
                }))
                .map_err(|err| CliError::operational(err.to_string()));
            }
            let suffix = if reloaded { " (daemon reloaded)" } else { "" };
            Ok(format!("{} secret '{name}'{suffix}", style.ok("Deleted")))
        }
        SecretsCommand::RotateKey {
            new_key_file,
            new_key_from_env,
        } => {
            require_local_transport(client, "secrets rotate-key")?;
            let target_key_file = new_key_file
                .clone()
                .or_else(|| config.secrets.master_key_file.clone());
            let new_key = match new_key_from_env {
                Some(var) => read_master_key_from_env(var)?,
                None if target_key_file.is_none() => {
                    return Err(CliError::validation(
                        "refusing to rotate to a generated master key with nowhere to save it; \
                         pass --new-key-file <path>, set `secrets.master_key_file`, or supply \
                         the key with --new-key-from-env <VAR>",
                    ));
                }
                None => MasterKey::generate(),
            };
            let provider = open_encrypted_store_for_write(config, false)?;
            rotate_with_staged_key(&provider, new_key, target_key_file.as_deref())?;

            let reloaded = notify_local_daemon_reload(client.local_socket_path()).await;
            if json_output {
                return serde_json::to_string_pretty(&serde_json::json!({
                    "status": "rotated",
                    "key_file": target_key_file.as_ref().map(|p| p.display().to_string()),
                    "daemon_reloaded": reloaded,
                }))
                .map_err(|err| CliError::operational(err.to_string()));
            }
            let suffix = if reloaded { " (daemon reloaded)" } else { "" };
            Ok(format!(
                "{} secrets.enc master key{suffix}",
                style.ok("Rotated")
            ))
        }
    }
}

async fn execute_list(
    config: &RuntimeConfig,
    client: &OperatorClient,
    json_output: bool,
    style: OutputStyle,
) -> Result<String, CliError> {
    // When targeting a remote HTTP context, read-only GET /api/v1/secrets returns metadata only.
    if !client.is_local_uds() {
        let resp = client
            .request(Method::GET, "/api/v1/secrets", None, None)
            .await?;
        if !resp.status.is_success() {
            return Err(CliError::from_http_status(resp.status, &resp.body));
        }
        let parsed: serde_json::Value = serde_json::from_slice(&resp.body)
            .map_err(|err| CliError::operational(format!("invalid JSON from daemon: {err}")))?;
        if json_output {
            return serde_json::to_string_pretty(&parsed)
                .map_err(|err| CliError::operational(err.to_string()));
        }
        let items = parsed["items"].as_array().cloned().unwrap_or_default();
        if items.is_empty() {
            return Ok("No secrets configured.".to_owned());
        }
        let lines: Vec<String> = items
            .iter()
            .map(|item| {
                let name = item["name"].as_str().unwrap_or("<unknown>");
                let ts = item["updated_at"].as_str().unwrap_or("-");
                format!("{}  (updated_at={ts})", style.bold(name))
            })
            .collect();
        return Ok(lines.join("\n"));
    }

    let items = if config.secrets.provider == "env_file" {
        let path = config.secrets_file_path();
        if path.exists() {
            let provider = EnvFileSecretProvider::open(&path)
                .map_err(|err| CliError::operational(err.to_string()))?;
            provider
                .list_metadata()
                .await
                .map_err(|err| CliError::operational(err.to_string()))?
        } else {
            Vec::new()
        }
    } else {
        let path = config.secrets_file_path();
        if path.exists() {
            let provider = open_encrypted_store_for_write(config, false)?;
            provider
                .list_metadata()
                .await
                .map_err(|err| CliError::operational(err.to_string()))?
        } else {
            Vec::new()
        }
    };

    if json_output {
        return serde_json::to_string_pretty(&serde_json::json!({ "items": items }))
            .map_err(|err| CliError::operational(err.to_string()));
    }
    if items.is_empty() {
        return Ok("No secrets configured.".to_owned());
    }
    let lines: Vec<String> = items
        .iter()
        .map(|meta| {
            let ts = meta
                .updated_at
                .map_or_else(|| "-".to_owned(), |t| t.to_rfc3339());
            format!("{}  (updated_at={ts})", style.bold(&meta.name))
        })
        .collect();
    Ok(lines.join("\n"))
}

fn read_master_key_from_env(var: &str) -> Result<MasterKey, CliError> {
    let encoded = Zeroizing::new(std::env::var(var).map_err(|_err| {
        CliError::validation(format!(
            "environment variable '{var}' passed to --new-key-from-env is not set"
        ))
    })?);
    MasterKey::from_encoded(&encoded).map_err(|err| {
        CliError::validation(format!(
            "environment variable '{var}' does not hold a valid master key: {err}"
        ))
    })
}

/// Re-encrypts `secrets.enc` under `new_key`, persisting the key to `key_file` when given.
///
/// The key is staged at `<key_file>.new` before `secrets.enc` changes, so a failure at any
/// point leaves a key on disk that decrypts the current `secrets.enc`.
fn rotate_with_staged_key(
    provider: &EncryptedFileSecretProvider,
    new_key: MasterKey,
    key_file: Option<&Path>,
) -> Result<(), CliError> {
    let Some(key_path) = key_file else {
        return provider
            .rotate_key(new_key)
            .map_err(|err| CliError::operational(err.to_string()));
    };

    let staged = staged_key_path(key_path);
    atomic_write_owner_only(&staged, new_key.to_hex().as_bytes()).map_err(|err| {
        CliError::operational(format!(
            "failed staging new master key '{}': {err}",
            staged.display()
        ))
    })?;

    if let Err(err) = provider.rotate_key(new_key) {
        let _ = fs::remove_file(&staged);
        return Err(CliError::operational(format!(
            "failed re-encrypting secrets.enc; the previous master key is still in use: {err}"
        )));
    }

    fs::rename(&staged, key_path).map_err(|err| {
        CliError::operational(format!(
            "secrets.enc now uses the new master key saved at '{}', but moving it to '{}' failed: {err}",
            staged.display(),
            key_path.display()
        ))
    })
}

fn staged_key_path(key_path: &Path) -> PathBuf {
    let mut name = key_path.as_os_str().to_owned();
    name.push(".new");
    PathBuf::from(name)
}

fn require_local_transport(client: &OperatorClient, op: &str) -> Result<(), CliError> {
    if !client.is_local_uds() {
        return Err(CliError::auth_or_policy(format!(
            "refusing '{op}' over remote HTTP context: raw Secret mutations are strictly local (CLI/UDS only)"
        )));
    }
    Ok(())
}

fn open_encrypted_store_for_write(
    config: &RuntimeConfig,
    auto_init_key: bool,
) -> Result<EncryptedFileSecretProvider, CliError> {
    if config.secrets.provider != "encrypted_file" {
        return Err(CliError::validation(format!(
            "secrets mutations require `secrets.provider = \"encrypted_file\"` (current: '{}')",
            config.secrets.provider
        )));
    }

    let enc_path = config.secrets_file_path();
    let env_vars: BTreeMap<String, String> = std::env::vars().collect();
    let master_key =
        match MasterKey::load_from_sources(config.secrets.master_key_file.as_deref(), &env_vars) {
            Ok(k) => k,
            Err(err) => {
                if auto_init_key
                    && !enc_path.exists()
                    && let Some(key_file) = &config.secrets.master_key_file
                    && !key_file.exists()
                {
                    let generated = MasterKey::generate();
                    let hex_key = generated.to_hex();
                    atomic_write_owner_only(key_file, hex_key.as_bytes()).map_err(|io_err| {
                        CliError::operational(format!(
                            "failed initializing master key file '{}': {io_err}",
                            key_file.display()
                        ))
                    })?;
                    generated
                } else {
                    return Err(CliError::auth_or_policy(err.to_string()));
                }
            }
        };

    EncryptedFileSecretProvider::open_or_create(&enc_path, master_key)
        .map_err(|err| CliError::operational(err.to_string()))
}

fn resolve_secret_input(
    value: Option<&str>,
    value_file: Option<&Path>,
    from_env: Option<&str>,
) -> Result<Vec<u8>, CliError> {
    if let Some(v) = value {
        return Ok(v.as_bytes().to_vec());
    }
    if let Some(path) = value_file {
        return fs::read(path).map_err(|err| {
            CliError::validation(format!(
                "failed reading --value-file '{}': {err}",
                path.display()
            ))
        });
    }
    if let Some(env_name) = from_env {
        let v = std::env::var(env_name).map_err(|_err| {
            CliError::validation(format!(
                "environment variable '{env_name}' passed to --from-env is not set"
            ))
        })?;
        return Ok(v.into_bytes());
    }
    let mut buf = Vec::new();
    std::io::stdin()
        .read_to_end(&mut buf)
        .map_err(|err| CliError::operational(format!("failed reading secret from stdin: {err}")))?;
    while buf.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
        buf.pop();
    }
    if buf.is_empty() {
        return Err(CliError::validation(
            "secret value must not be empty (pass --value, --value-file, --from-env, or pipe via stdin)",
        ));
    }
    Ok(buf)
}

async fn notify_local_daemon_reload(sock_path: Option<&Path>) -> bool {
    let Some(path) = sock_path else {
        return false;
    };
    if !path.exists() {
        return false;
    }
    let client = LocalIpcClient::new(path);
    match client.request(Method::POST, "/_local/reload", None).await {
        Ok(resp) => resp.status.is_success(),
        Err(err) => {
            tracing::debug!(%err, "local daemon reload notification skipped");
            false
        }
    }
}
