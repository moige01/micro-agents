//! Host-side coding agent CLI profiles (`claude`, `codex`, `opencode`, `custom`) and `stdout_json` extraction.

use ma_core::manifest::{AgentManifest, CliProfile, OutputMode};
use serde_json::Value;

/// Resolved command invocation passed to `HostControlMsg::Exec`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliCommandSpec {
    /// Executable name or path inside the Sandbox rootfs.
    pub command: String,
    /// CLI argument vector.
    pub args: Vec<String>,
    /// Environment variables merged in precedence order.
    pub env: Vec<(String, String)>,
    /// Working directory inside the Sandbox.
    pub workdir: String,
}

/// Builds the host-managed CLI invocation for an [`AgentManifest`].
#[must_use]
pub fn build_cli_command(agent: &AgentManifest) -> CliCommandSpec {
    let workdir = agent
        .cli
        .workdir
        .clone()
        .unwrap_or_else(|| "/workspace".to_owned());

    let (command, args) = match agent.cli.profile {
        CliProfile::Claude => {
            let cmd = agent
                .cli
                .command
                .clone()
                .unwrap_or_else(|| "claude".to_owned());
            let args = if agent.cli.args.is_empty() {
                let mut defaults = vec![
                    "--print".to_owned(),
                    "--dangerously-skip-permissions".to_owned(),
                    "--prompt-file".to_owned(),
                    "/run/prompt.md".to_owned(),
                ];
                if agent.cli.output_mode == OutputMode::StdoutJson {
                    defaults.push("--output-format".to_owned());
                    defaults.push("json".to_owned());
                    defaults.push("--json-schema".to_owned());
                    defaults.push("/run/runtime/output-schema.json".to_owned());
                }
                defaults
            } else {
                agent.cli.args.clone()
            };
            (cmd, args)
        }
        CliProfile::Codex => {
            let cmd = agent
                .cli
                .command
                .clone()
                .unwrap_or_else(|| "codex".to_owned());
            let args = if agent.cli.args.is_empty() {
                vec!["exec".to_owned(), "--json".to_owned()]
            } else {
                agent.cli.args.clone()
            };
            (cmd, args)
        }
        CliProfile::Opencode => {
            let cmd = agent
                .cli
                .command
                .clone()
                .unwrap_or_else(|| "opencode".to_owned());
            let args = if agent.cli.args.is_empty() {
                vec!["run".to_owned(), "--format".to_owned(), "json".to_owned()]
            } else {
                agent.cli.args.clone()
            };
            (cmd, args)
        }
        CliProfile::Custom => {
            let cmd = agent
                .cli
                .command
                .clone()
                .unwrap_or_else(|| "/bin/sh".to_owned());
            (cmd, agent.cli.args.clone())
        }
    };

    let mut env: Vec<(String, String)> = agent
        .env
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    env.push((
        "MICRO_AGENTS_INPUT_PATH".to_owned(),
        "/run/input.json".to_owned(),
    ));
    env.push((
        "MICRO_AGENTS_PROMPT_PATH".to_owned(),
        "/run/prompt.md".to_owned(),
    ));
    env.push((
        "MICRO_AGENTS_OUTPUT_PATH".to_owned(),
        "/run/output.json".to_owned(),
    ));

    CliCommandSpec {
        command,
        args,
        env,
        workdir,
    }
}

/// Extracts structured JSON output from Port `5004` `stdout` for `output_mode: stdout_json`.
///
/// Supports direct JSON payloads as well as Claude/Codex JSON envelope objects carrying
/// `structured_output` or `result`.
///
/// # Errors
///
/// Returns an error description if no valid JSON value can be extracted from `raw_stdout`.
pub fn extract_stdout_json(profile: CliProfile, raw_stdout: &str) -> Result<Value, String> {
    let trimmed = raw_stdout.trim();
    if trimmed.is_empty() {
        return Err("stdout was empty in stdout_json mode".to_owned());
    }

    if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
        return Ok(unwrap_profile_envelope(profile, parsed));
    }

    // Fall back to scanning non-empty NDJSON lines from the end (common for streaming CLIs).
    for line in trimmed.lines().rev() {
        let candidate = line.trim();
        if candidate.is_empty() {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<Value>(candidate) {
            return Ok(unwrap_profile_envelope(profile, parsed));
        }
    }

    Err("failed to parse structured JSON from stdout".to_owned())
}

fn unwrap_profile_envelope(profile: CliProfile, value: Value) -> Value {
    if !matches!(
        profile,
        CliProfile::Claude | CliProfile::Codex | CliProfile::Opencode
    ) {
        return value;
    }
    let Some(obj) = value.as_object() else {
        return value;
    };
    if let Some(structured) = obj.get("structured_output")
        && !structured.is_null()
    {
        return structured.clone();
    }
    if obj.get("type").and_then(Value::as_str) == Some("result")
        && let Some(result_val) = obj.get("result")
    {
        if let Some(result_str) = result_val.as_str()
            && let Ok(inner) = serde_json::from_str::<Value>(result_str)
        {
            return inner;
        }
        if result_val.is_object() || result_val.is_array() {
            return result_val.clone();
        }
    }
    value
}
