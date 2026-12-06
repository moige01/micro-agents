---
name: micro-agents
description: >-
  Translates natural-language user queries into runnable `micro-agents` (`ma-cli`)
  CLI commands, or explains clearly why a query cannot be translated into a valid
  CLI command. Use when the user asks for a `micro-agents` / `ma-cli` command to
  perform an operation, invokes `/micro-agents`, or wants to know how to express
  a task as a `micro-agents` CLI invocation.
---

# `micro-agents` (`ma-cli`) Query-to-Command Translator

Translate natural-language requests into exact, runnable `micro-agents` CLI commands (the binary produced by the `ma-cli` crate), or explain why the request cannot be expressed as a `micro-agents` CLI command.

Always consult [`references/cli-reference.md`](./references/cli-reference.md) before answering; emit only subcommands, flags, and ID prefixes documented there.

## Procedure

### 1. Ground the Query Against `ma-cli`

Read [`references/cli-reference.md`](./references/cli-reference.md) and map the user's intent against:

- The 19 supported `micro-agents` subcommands and global flags.
- Required entity ID prefixes (`run_`, `inv_`, `art_`, `act_`, `alt_`, `dlq_`, `sha256:<64hex>`).
- Transport and policy boundaries (local-only `secrets set|delete|rotate-key`, local-store `publish`/`bundles`, prohibited `--all` on `approve`/`reject`).
- The non-translatable operations table.

### 2. Apply the Host OS Invocation Template

Select the command template from the host OS before emitting or executing any CLI command:

- **Windows**: run and emit commands inside the WSL2 `ma-sandbox` instance wrapped in the delegated systemd user scope using the exact template:
  ```powershell
  wsl -d ma-sandbox -e sh -c 'exec env XDG_RUNTIME_DIR="/run/user/$(id -u)" systemd-run --user --scope --quiet -- micro-agents "$@"' _ <commands>
  ```
  Use Linux paths inside `ma-sandbox` (e.g., `/var/lib/micro-agents`, `~/manifests/<bundle>`). Using `-e sh -c '...' _` keeps `$(id -u)` evaluated inside WSL2 (not PowerShell) and passes `<commands>` verbatim through `"$@"` inside the delegated `user@<uid>.service` cgroup v2 scope. If `ma-sandbox` does not exist when running a command, stop and suggest provisioning it with the `wsl2-sandbox-init` skill.
- **Linux / macOS**: run and emit `micro-agents <commands>` directly in a fenced `bash` code block.

### 3. Classify and Respond

Choose the matching branch and answer concisely in the user's language:

1. **Directly translatable** — the query maps cleanly to one `micro-agents` command with all required arguments supplied:
   - Output the exact runnable command using the host OS template from Step 2.
   - Add at most 1–2 concise lines noting relevant flags, defaults, or side effects (e.g., `--json` for scripting or local-only socket requirement).
2. **Translatable with missing arguments** — the operation is supported, but the user omitted required values (such as `<flow>`, `<act_...>`, `<run_...>`, or `--event` JSON):
   - Output the exact command using the host OS template with angle-bracket placeholders showing required prefixes (e.g., `<run_...>`, `<inv_...>`, `<act_...>`, `<sha256:...>`).
   - Briefly list each placeholder the user needs to substitute.
   - If the user's intent requires a two-step CLI lookup (e.g., getting logs for a Flow Run requires inspecting `<run_...>` to find `<inv_...>` before streaming `logs <inv_...>`), explain the gap briefly and provide both commands using the host OS template.
3. **Not translatable** — no `micro-agents` subcommand/flag supports the request, or the request violates a hard `ma-cli` constraint:
   - State directly that the query cannot be translated into a usable `micro-agents` CLI command.
   - Give the **exact reason** grounded in [`references/cli-reference.md`](./references/cli-reference.md) (e.g., subcommand does not exist, flag is prohibited for safety, operation is local-only, or ID prefix is unsupported).
   - Provide the closest real alternative (Operator HTTP API route, OS signal, embedded Web Dashboard, `cli.toml` edit, or supported CLI workaround) when one exists.

### 4. Execution Boundary

Only output the translated command (or refusal + reason) unless the user asks to run it. When executing any CLI command, always use the host OS template from Step 2.

**Done when:** Every part of the user's query is resolved with either a verified command formatted (and, if requested, executed) via the host OS template with zero invented subcommands or flags, or an explicit refusal stating the exact reason `ma-cli` cannot perform it and the closest real alternative.
