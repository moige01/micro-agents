# Project Instructions

## Rules

- Rust (`*.rs`, `Cargo.toml`): write behavior changes and bug fixes through the `rust-code-writer` skill (test-first; replaces `tdd` for Rust), and ticket work through `/rust-implement`. Coding guidelines are enforced by CI and `CODING_STANDARDS.md` at review time. The workspace targets Unix hosts (Linux and macOS) only (`compile_error!` on non-Unix); run build, format, clippy, and test tasks via `just` (see `justfile` / `just --list`), including `just check-all-os` for Linux (gnu + musl) and macOS. On Windows, Rust build/check/test recipes delegate into WSL 2 (`just check-all-os`, `just test`, `just linux-wsl`, `just test-kvm-wsl`, `just test-kvm-jailer-wsl`, `just miri`) and must run outside the sandbox (`BypassSandbox: true`); run `just fmt`, `just check-skills`, `just check-tests`, and `just dashboard` inside the sandbox.
- Run Cargo through cargo gc: `cargo gc build`, `cargo gc test`, `cargo gc clippy`, and so on.
- Skills (`.agents/skills/**`): read `writing-for-agents` before editing; `just check-skills` validates links, line endings and rust-code-writer rules.
- Windows shell is PowerShell 5.1 despite the `pwsh` label: no `-NoNewline` on `Set-Content`; write files with `[IO.File]::WriteAllText`.
- Functional changes (CLI, `runtime.toml`, manifests, VMM/Sandbox, security/secrets, HTTP API, observability): update `.agents/skills/micro-agents-guide/references/` (and `SKILL.md` if topics change) and, for CLI changes, `.agents/skills/micro-agents/references/cli-reference.md` to stay in sync.
- Releases: when finishing a releasable change on `main`, invoke the `bump-version` skill (`.agents/skills/bump-version/SKILL.md`) to bump `[workspace.package].version` and create the local `vX.Y.Z` tag.

## Agent skills

### Issue tracker

Issues and specs are tracked as GitHub Issues in `moige01/micro-agents` via `gh`. See `docs/agents/issue-tracker.md`.

### Triage labels

Uses the five default triage labels (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context layout (`GLOSSARY.md` and `docs/adr/` at the repo root). See `docs/agents/domain.md`.
