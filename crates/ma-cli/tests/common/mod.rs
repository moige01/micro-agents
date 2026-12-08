//! Shared sanitized CLI binary command builder for `ma-cli` E2E tests.

use tokio::process::Command;

/// Path to the compiled `micro-agents` test binary.
pub const MICRO_AGENTS_BIN: &str = env!("CARGO_BIN_EXE_micro-agents");

/// Builds a `micro-agents` [`Command`] with host `MICRO_AGENTS_*`, `CREDENTIALS_DIRECTORY`,
/// and `PATH` environment variables scrubbed for deterministic E2E execution.
#[must_use]
pub fn micro_agents_command() -> Command {
    let mut cmd = Command::new(MICRO_AGENTS_BIN);
    cmd.env_remove("MICRO_AGENTS_CONTEXT");
    cmd.env_remove("MICRO_AGENTS_CLI_CONFIG");
    cmd.env_remove("MICRO_AGENTS_MASTER_KEY");
    cmd.env_remove("MICRO_AGENTS_MASTER_KEY_FILE");
    cmd.env_remove("CREDENTIALS_DIRECTORY");
    cmd.env("PATH", "");
    cmd
}
