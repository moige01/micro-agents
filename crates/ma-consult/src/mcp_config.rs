//! Host CLI-profile `/run/runtime/mcp-config.json` generator for `ma-consult mcp`.

use ma_core::manifest::CliProfile;
use serde_json::json;

use crate::policy::EffectiveConsultationPolicy;

/// Read-only guest path to the static musl `ma-consult` helper binary.
pub const GUEST_CONSULT_BIN_PATH: &str = "/opt/micro-agents/bin/ma-consult";

/// Relative staged path under `/run/` for the host-generated MCP server registration file.
pub const GUEST_MCP_CONFIG_PATH: &str = "runtime/mcp-config.json";

/// Absolute guest path to the host-staged MCP configuration file.
pub const GUEST_MCP_CONFIG_ABS_PATH: &str = "/run/runtime/mcp-config.json";

/// Logical MCP server name registered inside `/run/runtime/mcp-config.json`.
pub const MCP_SERVER_NAME: &str = "micro-agents-consult";

/// Host-staged MCP runtime configuration and CLI profile wiring for an authorized Invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpRuntimeConfig {
    /// Relative path under `/run/` (`runtime/mcp-config.json`) staged read-only over Port `5005`.
    pub relative_path: String,
    /// Serialized JSON contents written to `/run/runtime/mcp-config.json`.
    pub content_json: String,
    /// Additional CLI arguments to append to the coding CLI command for this profile.
    pub cli_args: Vec<String>,
    /// Additional environment variables to inject into the coding CLI process.
    pub cli_env: Vec<(String, String)>,
}

/// Builds `/run/runtime/mcp-config.json` and profile wiring when `policy` authorizes at least one
/// consultation target.
///
/// Returns `None` when zero targets are authorized so the host omits MCP registration entirely
/// from `/run/runtime/` (ADR-0007).
///
/// # Panics
///
/// Panics only if serializing the static in-memory JSON object fails, which cannot occur.
#[must_use]
pub fn build_mcp_runtime_config(
    profile: CliProfile,
    policy: &EffectiveConsultationPolicy,
) -> Option<McpRuntimeConfig> {
    if policy.is_empty() {
        return None;
    }

    let (payload, cli_args, mut cli_env) = match profile {
        CliProfile::Claude => (
            json!({
                "mcpServers": {
                    MCP_SERVER_NAME: {
                        "command": GUEST_CONSULT_BIN_PATH,
                        "args": ["mcp"]
                    }
                }
            }),
            vec![
                "--mcp-config".to_owned(),
                GUEST_MCP_CONFIG_ABS_PATH.to_owned(),
            ],
            Vec::new(),
        ),
        CliProfile::Codex => (
            json!({
                "mcpServers": {
                    MCP_SERVER_NAME: {
                        "command": GUEST_CONSULT_BIN_PATH,
                        "args": ["mcp"]
                    }
                }
            }),
            vec![
                "--config".to_owned(),
                format!("mcp_config={GUEST_MCP_CONFIG_ABS_PATH}"),
            ],
            vec![(
                "CODEX_MCP_CONFIG".to_owned(),
                GUEST_MCP_CONFIG_ABS_PATH.to_owned(),
            )],
        ),
        CliProfile::Opencode => (
            json!({
                "mcp": {
                    MCP_SERVER_NAME: {
                        "type": "local",
                        "command": [GUEST_CONSULT_BIN_PATH, "mcp"]
                    }
                }
            }),
            Vec::new(),
            vec![(
                "OPENCODE_CONFIG".to_owned(),
                GUEST_MCP_CONFIG_ABS_PATH.to_owned(),
            )],
        ),
        CliProfile::Custom => (
            json!({
                "mcpServers": {
                    MCP_SERVER_NAME: {
                        "command": GUEST_CONSULT_BIN_PATH,
                        "args": ["mcp"]
                    }
                }
            }),
            Vec::new(),
            Vec::new(),
        ),
    };

    cli_env.push((
        "MICRO_AGENTS_MCP_CONFIG".to_owned(),
        GUEST_MCP_CONFIG_ABS_PATH.to_owned(),
    ));
    cli_env.push((
        "MICRO_AGENTS_CONSULT_BIN".to_owned(),
        GUEST_CONSULT_BIN_PATH.to_owned(),
    ));

    let content_json = serde_json::to_string_pretty(&payload)
        .expect("static MCP config JSON serialization cannot fail");

    Some(McpRuntimeConfig {
        relative_path: GUEST_MCP_CONFIG_PATH.to_owned(),
        content_json,
        cli_args,
        cli_env,
    })
}
