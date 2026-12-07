# Project Instructions

## Rules

- Rust (`*.rs`, `Cargo.toml`): write behavior changes and bug fixes test-first (TDD); coding guidelines are enforced by CI and `CODING_STANDARDS.md` at review time. Run build, format, clippy, and test tasks via `just` (see `justfile` / `just --list`), including `just check-all-os` for Windows, Linux, and macOS.
- Functional changes (CLI, `runtime.toml`, manifests, VMM/Sandbox, security/secrets, HTTP API, observability): update `.agents/skills/micro-agents-guide/references/` (and `SKILL.md` if topics change) and, for CLI changes, `.agents/skills/micro-agents/references/cli-reference.md` to stay in sync.
- Releases: when finishing a releasable change on `main`, invoke the `bump-version` skill (`.agents/skills/bump-version/SKILL.md`) to bump `[workspace.package].version` and create the local `vX.Y.Z` tag.

## Agent skills

### Issue tracker

Issues and specs are tracked as GitHub Issues in `moige01/micro-agents` via `gh`. See `docs/agents/issue-tracker.md`.

### Triage labels

Uses the five default triage labels (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context layout (`GLOSSARY.md` and `docs/adr/` at the repo root). See `docs/agents/domain.md`.
