---
name: micro-agents-guide
description: >-
  Self-contained functional reference for using and operating micro-agents. Use
  when the user asks how micro-agents works, how to configure runtime.toml, VMM
  backends (firecracker, vz, fake), manifests (triggers, agents, flows),
  consultations, workspaces, actions, secrets, credential proxy/egress,
  scheduler, observability/API, CLI commands, or how to test and run flows
  locally or in production (also in Spanish: "cómo funciona micro-agents",
  "ayuda con runtime.toml/flows/agents/triggers", "pruebas locales", "secretos").
---

# Micro Agents Functional Guide

Self-contained functional and operational reference for `micro-agents`. All reference material lives inside this skill's `references/` folder; answer questions strictly from these local reference files without reading files outside this skill directory.

## Audience & Scope

Respond strictly from the **functional / operator** perspective: how `micro-agents` works, how to configure `runtime.toml` and manifests, how to manage secrets, how to run and test Flows locally or in production, and how to operate the CLI, HTTP API, and Web Dashboard.

- Always invoke commands with the `micro-agents` binary directly (e.g., `micro-agents validate`, `micro-agents dev`, `micro-agents run`, `micro-agents secrets set`, `micro-agents doctor`).
- Interpret questions like "local testing" functionally: validating manifests, running `micro-agents dev --backend fake`, triggering Flows/Events, inspecting Runs/Invocations/Logs, or checking host readiness with `micro-agents doctor`.
- Omit repository-development and build details: never include `cargo` commands (`cargo run`, `cargo build`, `cargo test`), unit/frontend test suites (`npm test`), compilation steps, or source-code/crate internals.

## Procedure

1. **Map the question to its reference file(s)** using the routing table below.
2. **Read only the matching file(s) inside `references/`** (progressive disclosure) instead of loading all files unless the user asks for a full overview.
3. **Respond clearly in the user's language**:
   - Use canonical domain terminology (`Micro Agent`, `Sandbox`, `Trigger`, `Flow`, `Runtime`, `Connector`, `Flow Run`, `Invocation`, `Consultation`, `Action`, `Artifact`, `Guest Supervisor`, `Credential Proxy`, `Egress Policy`, `Secret`, `Credential Profile`, `Sentinel Token`, `Diagnostic Bundle`, `Workspace`).
   - Include concrete YAML, TOML, or `micro-agents` CLI snippets grounded in the reference files.
   - Present a direct, clean answer without mentioning, citing, or linking the skill's `references/` files or adding a references footer.

**Done when:** Every part of the user's question is answered accurately from this skill's `references/` files, from a strictly functional/operator perspective, using canonical terminology and concrete `micro-agents` examples, with no Cargo/build/unit-test content and no references footer or internal file links.

## Topic Routing Table

| Topic / Question | Reference File |
| --- | --- |
| Architecture, data flow, canonical glossary, ID prefixes (`evt_`, `run_`, `inv_`, `sbx_`, `act_`, `art_`, `alt_`, `dlq_`), Runtime 3 listeners, `<runtime_dir>` layout, startup guards (WSL 2 DrvFs, KVM, TLS), `SIGHUP` live reload, VMM backends (`firecracker`, `vz`, `fake`), 5 `virtio-vsock` ports (`5001`–`5005`), Guest Supervisor PID 1 lifecycle, `/run/` quotas | [`references/architecture-and-runtime.md`](references/architecture-and-runtime.md) |
| `runtime.toml` schema, precedence (`CLI > env > toml > defaults`), RBAC roles, `[credentials.*]` profiles, `MICRO_AGENTS__*` env vars, `secrets.enc` vs `env_file`, Master Key precedence, `micro-agents secrets`, Credential Proxy, default-deny Egress Policy, blind tunnel vs selective MITM, L7 profiles (`rest_read_only`, `git_read_only`), anti-SSRF, Sentinel Tokens (`ma_sec_*`) | [`references/host-config-and-security.md`](references/host-config-and-security.md) |
| Manifest layout, static validation (`Strict` vs `--dev`), JSON Schema export, immutable bundles & rollback, `triggers/*.yaml` & connectors (`github`, `gitlab`, `http`, `cron`), `TriggerEvent`, dedup & DLQ, `agents/*.yaml` & CLI profiles (`claude`, `codex`, `opencode`, `custom`) & `file`/`stdout_json`, `flows/*.yaml` (DAG, CEL, concurrency, Workspaces `git`/`local_path`, host-only Actions & approvals `auto`/`require_human`/`dry_run`, status enums), Consultations & `ma-consult` CLI/MCP | [`references/manifests-and-workflows.md`](references/manifests-and-workflows.md) |
| Burst Scheduler, consultation floor, fairness, pressure brake, `spawn_breaker`, `FailureClass`/`FailureCode`, `PhaseTimings`, `Diagnostic Bundle`, live telemetry, SQLite `1m`/`1h` rollups, dual LLM token accounting, HTTP API routes, Web Dashboard, `micro-agents` CLI flags/subcommands/exit codes/`cli.toml`, local testing (`dev --backend fake`, `validate`, `doctor`, `run`, `trigger`), Windows vs WSL 2 notes, production `daemon` quickstart | [`references/operations-cli-and-quickstart.md`](references/operations-cli-and-quickstart.md) |
