# `ma-cli` (`micro-agents`) CLI Reference & Capability Boundaries

Authoritative CLI surface for the `micro-agents` binary (crate `ma-cli`).

## Binary & Global Flags

Binary name: `micro-agents`

Global flags (valid before or after the subcommand):

| Flag | Env Var | Purpose |
| --- | --- | --- |
| `--config <path>` | — | Path to host `runtime.toml`. |
| `--runtime-dir <dir>` | — | Override `<runtime_dir>` root directory. |
| `--socket <path>` | — | Override local Operator IPC socket (`runtime.sock`). |
| `--context <name>` | `MICRO_AGENTS_CONTEXT` | Named profile from `~/.config/micro-agents/cli.toml`. |
| `--cli-config <path>` | `MICRO_AGENTS_CLI_CONFIG` | Override path to `cli.toml`. |
| `--json` | — | Structured JSON output (disables ANSI colors; also respects `NO_COLOR`). |
| `-h`, `--help` / `-V`, `--version` | — | Print help or version. |

Daemon requests time out with exit code `3`: connecting gives up after 5 s (local IPC) or 10 s (remote `--context`), and a request waits at most 120 s for its answer. `run` and `logs -f` have no overall limit. A remote `--context` with a token must use `https://` unless the host is loopback (`localhost`, `127.0.0.0/8`, `::1`); plain `http://` otherwise exits `2`. IDs, names and query values are percent-encoded into request paths.

---

## Supported Subcommands

### Setup, Diagnostics & Validation

- **`micro-agents init`** `[--service] [--platform linux|macos] [--isolation-mode direct|jailer] [--service-binary <path>] [--jailer-chroot-base-dir <path>] [--master-key-file <path>] [--assets-manifest <file>] [--assets-base-url <url>] [--output-service-dir <dir>] [--force]`
  - Initializes `<runtime_dir>`, starter `runtime.toml`, SHA-256-verified guest/VMM assets, and optional OS service unit (`systemd` on Linux, `launchd` on macOS).
  - `--service-binary <path>`, `--jailer-chroot-base-dir <path>`, and `--master-key-file <path>` require non-empty absolute paths (exit code `2` otherwise; targets need not exist yet). `--service-binary` overrides `ExecStart=` / `ProgramArguments` (default `/usr/local/bin/micro-agents`). `--jailer-chroot-base-dir` sets `vmm.jailer.chroot_base_dir` in newly written/`--force` `runtime.toml` and `ReadWritePaths` in `jailer` `systemd` units (updating the unit with a preservation note when existing `runtime.toml` is kept). `--master-key-file` sets `LoadCredential=master.key:<path>` in Linux `direct --service` units (default `/etc/micro-agents/master.key`, keeping `secrets.master_key_file` unset in starter `runtime.toml`), and writes `secrets.master_key_file` in newly written/`--force` `runtime.toml` for `jailer`, `macos`, or non-`--service` `direct` runs.
  - Emits mode- and platform-specific `next_steps` (and `Next steps:` in human output) checking the service/`daemon_user` account, `chroot_base_dir` (`jailer`), delegated `cgroup v2` root (`direct` without `--service`), master key file (warning against `/home` and `/root` under `jailer` `ProtectHome=yes`), and `systemctl` / `launchctl` install commands when `--service` is set.
  - For Linux `systemd` (`--service`), emits the unprivileged `User=micro-agents` + `NoNewPrivileges=yes` unit in `direct` mode (default), or a `systemd`-confined unit (`ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, scoped `ReadWritePaths` for `<runtime_dir>`, `chroot_base_dir`, and `jailer` cgroup parent, `CapabilityBoundingSet=...`, `KillMode=mixed`, omitting `User=`) when `vmm.isolation_mode = "jailer"` is configured in `runtime.toml` or passed via `--isolation-mode jailer`.
  - `<runtime_dir>` resolves like the daemon: `--runtime-dir` → `MICRO_AGENTS__RUNTIME_DIR` → `runtime_dir` of an existing `--config` file (ignored with `--force`) → default. It and the `runtime.toml` path are made absolute before being written to `runtime.toml` and service files.
  - Remote asset downloads give up after 30 s connecting or 60 s without receiving data. If any asset cannot be committed, no staged `.tmp.*` files are left in `<runtime_dir>/assets/`.
- **`micro-agents assets init`** `[--platform linux|macos] [--search-dir <dir>]... [--firecracker <path>] [--jailer <path>] [--vmlinux <path>] [--initramfs <path>] [--vz-helper <path>] [--url-mode auto|relative|file | --base-url <url>] [--allow-partial] [--output <path>] [--force] [--manifest-version <label>]`
  - Runs offline (no daemon, IPC socket, or `runtime.toml` required) to discover local guest/VMM assets, compute lowercase 64-hex SHA-256 digests, and atomically write an `AssetManifest` (`assets.json`) directly consumable by `micro-agents init --assets-manifest`.
  - Linux catalog: `firecracker` (required, executable), `jailer` (optional, executable — included automatically when found and silently omitted when absent; explicit `--jailer` with missing/invalid path exits `2`), `vmlinux` (required), `initramfs.cpio.gz` (required).
  - macOS catalog: `micro-agents-vz-helper` (required, executable), `vmlinux` (required), `initramfs.cpio.gz` (required).
  - Discovery priority: explicit per-asset flags → repeatable `--search-dir` in CLI order (defaults to `.`, exact canonical filenames only) → executable-only fallback (`PATH` for `firecracker`, `jailer`, `micro-agents-vz-helper`, plus current-executable sibling directory for `micro-agents-vz-helper`). Never implicitly searches `<runtime_dir>/assets`.
  - URL modes: `--url-mode auto` (default: co-located filename when in `--output`'s parent dir, otherwise `file://` URL), `--url-mode relative` (canonical name), `--url-mode file` (`file://` URL), or mutually exclusive `--base-url <url>` (`<trimmed-base-url>/<canonical-name>`).
  - Defaults: `--output ./assets.json`, `--manifest-version <cli-version>`, `--url-mode auto`. Refuses to overwrite an existing `--output` without `--force` (exit code `4`); missing required assets exit `1` without writing unless `--allow-partial` is set (still exits `1` if zero assets are found).
- **`micro-agents image convert`** `<INPUT>` `[--platform <os/arch>] [--output <path>] [--force] [--tag <tag>] [--engine docker|podman] [--from-tar] [--headroom <pct>] [--strict] [-v|--verbose | -q|--quiet]`
  - Runs offline (no daemon or `runtime.toml` required; refuses `--context` with exit code `2`) to convert a `Dockerfile` directory/file, local container image ref, Docker `save` tarball (`manifest.json`), OCI Image Layout directory/tarball (`oci-layout` + `index.json`), or pre-flattened rootfs tarball (`--from-tar` or plain `.tar`/`.tar.gz`/`.tar.zst`) into a journal-less, read-only `ext4` block image (`-O ^has_journal -E root_owner=0:0`).
  - Unpacks Docker `save`, OCI Image Layout, and `gzip`/`zstd`/raw tarballs natively in pure Rust; uses `docker` (excluding WSL 2 `/mnt/*` interop unless selected via `--engine` or `CONTAINER_CLI`) or `podman` for `Dockerfile` builds and local image ref exports.
  - Creates required **Guest Supervisor** mountpoints (`/workspace`, `/run`, `/tmp` `1777`, `/etc/micro-agents`, `/opt/micro-agents/bin`), strips `.dockerenv`, `/run/.containerenv`, device nodes, and FIFOs, and checks `/etc/ssl/certs/ca-certificates.crt`, `/etc/passwd`, and non-root guest `PATH` executables (warns by default; exits `2` under `--strict`).
  - Runs `mke2fs` (including macOS Homebrew `e2fsprogs` discovery) with `--headroom` (default `35%`), verifies with `e2fsck -fn` when available, and atomically installs `<runtime_dir>/images/<sha256>.ext4` (idempotent) or `--output <path>` (exits `4` if existing without `--force`). Emits `--json` with `source_kind`, `target_platform`, `output_path`, `size_bytes`, `sha256`, `e2fsck_status`, `warnings`, and pinned `manifest_image` (`<repo>@sha256:<64hex>`).
  - Emits plain newline-terminated `[k/N]` phase progress (and non-fatal warnings) to `stderr` by default; `-v`/`--verbose` adds step metadata (source kind, engine/binary, platform, sizing, timings) and streams `docker`/`podman`, `mke2fs` (without `-q`), and `e2fsck` output to `stderr` (even with `--json`, keeping `stdout` valid JSON); `-q`/`--quiet` suppresses progress lines and warnings (conflicts with `-v`, exiting `2`); `--json` without `-v` suppresses default `stderr` progress.
- **`micro-agents config`** `[edit | list | get <dotted.key> | set <dotted.key> <value> [--dry-run] | unset <dotted.key> [--dry-run]]`
  - Runs offline on the local `runtime.toml` resolved from `--config` or `<runtime_dir>/runtime.toml` (`--runtime-dir` → `MICRO_AGENTS__RUNTIME_DIR` → default `$HOME/.micro-agents`). Exits `2` when `runtime.toml` does not exist (directing to `micro-agents init`) or when `--context` remote editing is attempted.
  - `config` (no subcommand) / `config edit`: launches the full-screen interactive `ratatui` TUI when stdin/stdout are attached to a TTY (exits `2` in non-interactive shells or with `--json`). Supports section/key browsing, metadata inspection (`configured`, `effective`, `source`, `default`, `restart_required`, allowed values, `MICRO_AGENTS__*` env var), inline edits, `[credentials.*]` and `listeners.operator.tokens` CRUD, live blocking/warning validation, and a confirmation modal for destructive state-path/backend changes.
  - `config list` / `config get <dotted.key>`: inspects all `RuntimeConfig` options (plus configured `credentials.<name>` profiles) or a single option/entry, including `configured`, `effective`, `source` (`file` | `default` | `env` | `cli`), `default`, and metadata; unknown keys exit `2`.
  - `config set <dotted.key> <value> [--dry-run]` / `config unset <dotted.key> [--dry-run]`: updates or removes keys via comment-preserving `toml_edit`, validates against `RuntimeConfig`, `validate_operator_http_bind`, `validate_jailer_uid_range`, and `validate_jailer_daemon_uid` (refusing errors with exit `2`), emits destructive-change and host/env advisory warnings to `stderr` (or JSON `warnings`), and atomically replaces `runtime.toml` (exit `1` on I/O failure).
- **`micro-agents doctor`** `[--platform linux|macos] [--kvm-device <path>]`
  - Pre-flight host diagnostics: `/dev/kvm`, WSL 2 DrvFs, `cgroup v2`, host and `image convert` tools (`git`, `git-lfs`, `mke2fs` and `e2fsck` via `PATH` and platform `e2fsprogs` fallback directories, plus `CONTAINER_CLI` / native `docker` / `podman` / WSL `/mnt/*` `docker`), asset SHA-256 checksums, `runtime.toml` security guards, and (when `vmm.isolation_mode = "jailer"` on Linux) `jailer` binary, `daemon_user`/`daemon_group`, UID pool range, and root-owned non-group/world-writable `chroot_base_dir` checks (`Warn` when missing without a service, `Fail` when missing with an installed `jailer` service).
  - Detects installed OS service units directly without shelling out (`service.unit`: `/etc/systemd/system/micro-agents.service` on Linux, `~/Library/LaunchAgents/io.micro-agents.daemon.plist` on macOS), verifies isolation mode and `ReadWritePaths=` / `ProgramArguments` / `WorkingDirectory` alignment, validates `<runtime_dir>` and existing writable canonical subdirectories (`state`, `telemetry`, `objects`, `images`, `workspaces`, `sandboxes`, `run`) against the service user on Linux (`runtime_dir.permissions`), and inspects master key placement/ownership/mode via metadata only (`secrets.master_key`, failing inside `chroot_base_dir` or under `/home`/`/root` with `ProtectHome=yes`/`tmpfs`, ignoring caller shell `MICRO_AGENTS_MASTER_KEY*` when a service is installed, and warning on `secrets.master_key_file` vs `LoadCredential=` divergence).
  - Emits concrete copy-pasteable remediation commands on every `Warn`/`Fail`, turns `PermissionDenied` metadata/service probes into `Warn` with `sudo micro-agents doctor ...`, maps all new failures to exit code `1` (keeping `2` for config/policy errors), and evaluates `runtime.toml` with the same `MICRO_AGENTS__*` environment overrides the daemon applies.
- **`micro-agents manifest`** `[dir]` `[--dev]` `[--new [--force]]`
  - Launches a strictly interactive `ratatui` TUI (requires both stdin and stdout attached to a TTY; rejects non-TTY invocations, `--json`, and `--context` with exit code `2`) to create, edit, rename, delete, live-validate, and atomically save `triggers/*.yaml`, `agents/*.yaml`, and `flows/*.yaml` in `[dir]` (default `.`).
  - `--new` guards new bundle initialization by failing with exit code `2` if `[dir]` already exists and contains entries other than `.git` or `.DS_Store`, unless `--force` is also passed (`--force` requires `--new`; `--new --force` preserves existing manifests and unrelated files without deleting them).
  - Displays available Triggers, Micro Agents, and Flows alongside dynamic Inspector field descriptions, types, defaults, allowed values, and `connector`/`mode` applicability notes (`http` constrains `mode` to `push` and warns if a loaded `http` trigger is non-`push`; `cron` marks `mode` and webhook/polling fields as ignored/n/a), plus compact focused-field hint strips in nested modals.
  - Populates pickers from in-session Triggers/Agents, `[credentials.*]` profiles in `runtime.toml` (warning if absent when `--config` is omitted; failing launch with exit `2` if malformed), and `<runtime_dir>/images/*.ext4` digests; supports both built-in multiline modals (`Enter`) and external `$VISUAL` / `$EDITOR` / `vi` editing (`e` in Editor or `Ctrl+E` inside `MultilineModal`) for `input_schema`, `output_schema` (Draft 2020-12), and `prompt_template` (MiniJinja), recovering invalid drafts inside `MultilineModal`.
  - Runs live `validate_bundle` diagnostics with an interactive `Strict`/`Dev` toggle (`--dev` starts in `Dev`), separates blocking **Errors** (including malformed `[parse error]` files with Reload/Delete actions) from non-blocking **Warnings** (including `http_trigger_non_push_mode`, orphaned Triggers/Agents, missing `runtime.toml`, missing local `.ext4` images, dev constructs, missing `/run/output.json` prompt mention), opens a wrapped scrollable full-text detail modal on `Enter` in `Warnings & Errors`, blocks saves while errors remain, confirms before saving with warnings or quitting dirty, and disambiguates multi-version Micro Agent filenames (`agents/<name>-<version>.yaml`).
- **`micro-agents validate`** `[dir]` `[--dev] [--export-schemas <out_dir>]`
  - Validates `triggers/`, `agents/`, `flows/` YAML manifests (default `dir`: `.`) and optional `--config runtime.toml`.
  - `--dev` relaxes `@sha256` OCI image digest pinning.
  - `--export-schemas <out_dir>` writes JSON Schemas for `trigger`, `agent`, `flow`, and `runtime-config`.
  - Passing `--config <runtime.toml>` in a directory without manifest subdirectories validates `runtime.toml` alone.

### Manifest Bundles (Local `<runtime_dir>` Object Store)

- **`micro-agents publish`** `[dir]` `[--dev]`
  - Validates and atomically publishes + activates an immutable manifest bundle in local `<runtime_dir>` (default `dir`: `.`).
- **`micro-agents bundles list`**
  - Lists published immutable bundle digests in local `<runtime_dir>` and marks the active bundle.
- **`micro-agents bundles activate <sha256:<64hex>>`**
  - Atomically switches/rolls back the active bundle in local `<runtime_dir>`.

### Runtime Daemons & Status

- **`micro-agents daemon`** `[--backend firecracker|vz|fake]`
  - Starts the foreground production Runtime (`SIGTERM`/`Ctrl-C` drains Sandboxes; `SIGHUP` on Unix live-reloads TLS certs and `secrets.enc`).
  - `--backend` accepts only `firecracker`, `vz`, or `fake` (other values exit `2`); without it, `[vmm].backend` from `runtime.toml` is used.
  - Fails fast if launched as `root` with `vmm.isolation_mode = "direct"`, or unprivileged with `vmm.isolation_mode = "jailer"`. In `jailer` mode, forks the minimal **Jail Broker** before Tokio/SQLite/HTTP initialization and immediately drops the **Runtime** to `[vmm.jailer].daemon_user`.
  - Refuses to start (exit `1`) when another daemon is already listening on the local IPC socket; a stale socket left by a dead daemon is replaced. On Unix the socket's parent directory is created `0700` and only the daemon's user (or root) may connect.
- **`micro-agents dev`** `[--manifests <dir>] [--http-bind <addr:port>] [--backend fake|firecracker|vz] [--debounce-ms <ms>] [-v|--verbose] [--log-file <path>]`
  - Local dev Runtime with manifest hot-reload, relaxed `@sha256`, and auto-authenticated loopback Web Dashboard. Requires `--manifests` to contain `agents/` and `flows/` with at least one `.yaml`/`.yml` file each (exits `2` otherwise).
  - `-v`/`--verbose` is repeatable to increase log verbosity: default `warn` (or `RUST_LOG`), `-v` = `info`, `-vv` = `ma_*` `debug`, `-vvv` = `ma_*` `trace`, `-vvvv` = global `trace`.
  - `--log-file <path>` tees plain-text (non-ANSI) logs alongside stderr in append mode (defaults to `<runtime_dir>/dev.log`).
  - Defaults: `--manifests .`, `--http-bind 127.0.0.1:8080`, `--backend fake`, `--debounce-ms 150`, `--log-file <runtime_dir>/dev.log`.
- **`micro-agents status`**
  - Queries daemon health, backend, `runtime_dir`, active bundle digest, and WAL size (works over local UDS or remote `--context`).

### Encrypted Secrets

- **`micro-agents secrets list`**
  - Lists configured secret names and update timestamps only (never displays raw values; works locally and over remote `--context`).
- **`micro-agents secrets set <name>`** `[--value <str> | --value-file <path> | --from-env <ENV_VAR>]`
  - **Local-only** (CLI/UDS; refused over remote HTTP `--context` with exit code `4`). Requires `secrets.provider = "encrypted_file"`.
  - Input flags are mutually exclusive; omitting all three reads the secret from `stdin`. Automatically notifies local daemon reload. Prefer `--from-env`, `--value-file`, or `stdin` over inline `--value`.
- **`micro-agents secrets delete <name>`**
  - **Local-only**. Removes secret from `secrets.enc` and notifies local daemon reload.
- **`micro-agents secrets rotate-key`** `[--new-key-file <path>] [--new-key-from-env <VAR>]`
  - **Local-only**. Re-encrypts `secrets.enc` with a generated 256-bit master key (or the hex key held in environment variable `<VAR>`) and notifies local daemon reload. Keys are never accepted on the command line.
  - The new key is written to `--new-key-file` (default `secrets.master_key_file`) by staging `<key file>.new` first, re-encrypting, then renaming it into place. A generated key with no key file to save it to is refused (exit `2`) before `secrets.enc` changes.

### Flow Runs, Triggers, Inspection & Logs

- **`micro-agents run <flow>`** `[--input '<json>'|@<file>] [--follow] [--idempotency-key <key>]`
  - Starts a Flow Run manually from the active bundle. (`--follow` has no `-f` short alias.) Waits for the daemon's answer with no overall time limit; `--idempotency-key` is honored over local IPC and remote `--context` alike.
- **`micro-agents inspect <id>`**
  - Inspects a single entity as pretty JSON. Accepts **only** prefixes `run_`, `inv_`, or `art_` (other prefixes fail with exit code `2`).
- **`micro-agents trigger <name> --event '<json>'|@<file>`** `[--idempotency-key <key>]`
  - Injects a Trigger Event into Trigger `<name>` (`--event` is required).
- **`micro-agents cancel <run_...>`**
  - Cancels an active or queued Flow Run (`run_` prefix required) and cascades cancellation to its Sandboxes and pending Actions.
- **`micro-agents logs <inv_...>`** `[-f|--follow]`
  - Prints archived redacted logs or streams live SSE logs for an Invocation (`inv_` prefix). With `-f`, each log line is printed as soon as it arrives until the stream ends or the reader closes the pipe (`| head` exits cleanly).

### Dead-Letter Queue (DLQ)

- **`micro-agents dlq list`** `[--limit <N>] [--cursor <C>]`
  - Lists persisted dead-lettered trigger events with cursor pagination.
- **`micro-agents dlq replay <dlq_...>`** `[--payload '<json>'|@<file>]`
  - Replays a dead-letter entry against the active bundle, optionally overriding its stored JSON payload.

### Host-Only Actions & Approvals

- **`micro-agents actions list`** `[--status <status>] [--flow-run <run_...>] [--limit <N>] [--cursor <C>]`
  - Lists persisted Actions. Valid `--status` values: `waiting_approval`, `succeeded`, `rejected`, `timed_out`, `cancelled`.
- **`micro-agents approve <act_...>`**
  - Approves a single pending Action by explicit ID. Explicitly rejects `--all` (exit code `2`).
- **`micro-agents reject <act_...>`** `[--reason "<text>"]`
  - Rejects a single pending Action by explicit ID. Explicitly rejects `--all` (exit code `2`).
- **`micro-agents actions resubmit <act_...>`**
  - Resubmits a `rejected`, `timed_out`, or `failed` Action back into `waiting_approval`.

### Runtime Alerts

- **`micro-agents alerts list`** `[--limit <N>] [--cursor <C>]`
  - Lists persisted Runtime alerts with cursor pagination.
- **`micro-agents alerts ack <alt_...>`**
  - Acknowledges a Runtime alert by ID.

---

## Semantic Exit Codes

| Code | Meaning |
| ---: | --- |
| `0` | Success. |
| `1` | Operational, I/O, or server error (`5xx`). |
| `2` | Usage, argument, syntax, ID-prefix, or validation error (`400`, `422`), including `--all` on `approve`/`reject` or `--strict` on `image convert`. |
| `3` | Daemon unreachable, missing socket, or not ready (`503`). |
| `4` | Auth, authorization, conflict, or policy rejection (`401`, `403`, `409`, existing `--output` without `--force` on `assets init` or `image convert`, or remote `secrets set \| delete \| rotate-key`). |

---

## Non-Translatable Queries & Capability Boundaries

When a user asks for any of the following, do **not** invent a CLI command. State the exact reason `ma-cli` cannot translate it and suggest the real alternative:

| Requested Operation | Why `ma-cli` Cannot Translate It | Closest Real Alternative |
| --- | --- | --- |
| Approve or reject all pending Actions in bulk | `approve` and `reject` explicitly forbid `--all` (exit code `2`) so every side-effecting Action requires an explicit `<act_...>` ID. | Run `micro-agents actions list --status waiting_approval`, then `approve`/`reject` each `<act_...>` individually. |
| Read, print, or export decrypted secret values | `secrets list` returns metadata only (names + timestamps); `ma-cli` intentionally never prints plaintext secrets. | None via CLI/API by design; rotate/overwrite with `micro-agents secrets set` if lost. |
| Set, delete, or rotate secrets on a remote `--context` (or when `secrets.provider = "env_file"`) | Secret mutations are strictly local CLI/UDS operations (exit code `4` over remote HTTP) and require `secrets.provider = "encrypted_file"`. | Run `micro-agents secrets ...` locally on the daemon host (e.g., via SSH), or edit the configured `env_file` directly. |
| Publish, list, or activate bundles on a remote `--context` | `publish` and `bundles list\|activate` operate directly on the local `<runtime_dir>` Object Store rather than the remote Operator HTTP client. | Run locally on the daemon host, or call `GET`/`POST /api/v1/bundles` and `POST /api/v1/bundles/{digest}/activate` on the Operator HTTP API. |
| List Flow Runs, Flows, Agents, Triggers, or Invocations | `ma-cli` has no `list` subcommand for runs, flows, agents, triggers, or invocations. | Call Operator HTTP API (`GET /api/v1/flow-runs`, `/api/v1/flows`, `/api/v1/agents`, `/api/v1/triggers`) or open the Web Dashboard. |
| Inspect an Action (`act_`), Alert (`alt_`), DLQ entry (`dlq_`), Event (`evt_`), or Sandbox (`sbx_`) | `micro-agents inspect` only accepts `run_`, `inv_`, and `art_` ID prefixes (exit code `2` for others). | Use `actions list`, `alerts list`, `dlq list`, or `GET /api/v1/actions/{id}`. |
| Download raw Artifact bytes, Artifact previews, or Invocation Diagnostic Bundles | `micro-agents inspect <art_...>` / `<inv_...>` returns JSON metadata only; no CLI subcommand downloads raw bytes or diagnostic bundles. | Call `GET /api/v1/artifacts/{id}/content`, `GET /api/v1/artifacts/{id}/preview`, or `GET /api/v1/invocations/{id}/diagnostic-bundle`. |
| Stream logs directly from a Flow Run ID (`run_...`) | `micro-agents logs` requires an Invocation ID (`inv_...`), not a Flow Run ID. | Two-step workaround: `micro-agents inspect <run_...>` to get the step's `inv_...` ID, then `micro-agents logs <inv_...> [-f]`. |
| Cancel a single Invocation (`inv_...`) or Sandbox (`sbx_...`) | `micro-agents cancel` only cancels at Flow Run granularity (`run_...` required). | Cancel the owning Flow Run with `micro-agents cancel <run_...>`. |
| Stop, restart, or reload a running daemon via CLI | `ma-cli` has no `stop`, `restart`, or `reload` subcommand. | Send `SIGTERM` (`Ctrl-C`) to drain/stop, `SIGHUP` on Unix to live-reload TLS/secrets (or `POST /_local/reload` over local UDS), or use `systemctl`/`launchctl`. |
| Query live telemetry, timeseries metrics, Prometheus `/metrics`, SSE event stream, or egress audit logs | No observability or audit subcommands exist in `ma-cli`. | Query `GET /api/v1/observability/live`, `/api/v1/observability/timeseries`, `/api/v1/events/stream`, `/api/v1/audit/egress`, or `/metrics`/`/healthz`/`/readyz` on the Observability listener, or use the Web Dashboard. |
| Manage CLI contexts (`cli.toml`) or login/issue operator tokens via CLI | `ma-cli` has no `context` or `auth`/`login` subcommands. | Edit `~/.config/micro-agents/cli.toml` manually and pass `--context <name>` (or set `MICRO_AGENTS_CONTEXT`). |
| Filter `alerts list` / `dlq list` by severity, state, or trigger, or delete alerts/DLQ entries | Both commands only accept `--limit` and `--cursor`; no server-side filter flags or delete subcommands exist. | Pipe `--json` output to `jq` for client-side filtering. |
| Edit `runtime.toml` on a remote `--context` | `micro-agents config` operates on local `runtime.toml` files only (`--config` or `<runtime_dir>/runtime.toml`). | Run `micro-agents config ...` locally on the daemon host (e.g., via SSH). |
| Author YAML manifests non-interactively (batch/scripted) or run guest consultations | `micro-agents manifest` is strictly interactive (requires a TTY; refuses `--json` and `--context` with exit code `2`), and `ma-consult` is a separate in-guest binary rather than a `micro-agents` subcommand. | Run `micro-agents manifest [dir]` in an interactive terminal, author files directly and verify with `micro-agents validate` / `publish`, and invoke `ma-consult` inside Sandboxes. |
| List, inspect, or prune cached `.ext4` images via CLI | `ma-cli image` currently provides only `image convert` (no `list`, `inspect`, or `prune` subcommands). | Inspect `<runtime_dir>/images/*.ext4` directly on disk; pass `image convert --json` for the pinned `<repo>@sha256:<64hex>` reference. |
