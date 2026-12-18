# Scheduler, Observability, HTTP API, CLI & Local/Production Quickstarts

## 1. Scheduler, Resilience & Failure Taxonomy

### Scheduling Behavior

1. **Pre-reservation single-flight prep**: prepares OCI images (`@sha256` → `images/<hex>.ext4`) and **Workspaces** (`workspaces/snapshots/<key>.ext4`) before reserving host RAM/vCPU, deduplicating concurrent work. Transient prep failures consume `max_infra_retries` without tripping the VMM circuit breaker.
2. **Budgets & Consultation floor**: enforces RAM, scratch disk, vCPUs (with `vcpu_oversubscription`), `max_sandboxes`, and per-Flow caps. Normal **Invocations** only draw from `total - reserved_consult_floor`, guaranteeing **Consultations** (`priority: consult`) never deadlock waiting for capacity.
3. **Fairness & anti-starvation**: round-robin across **Flows**; once a large **Invocation** waits longer than `starvation_threshold` (`30s`), smaller jobs stop backfilling ahead of it. A starved **Invocation** whose own **Flow** is at its per-Flow cap does not hold back other **Flows**.
4. **Pressure brake & `spawn_breaker`**:
   - **Pressure Brake**: reads host resource pressure (`cgroup v2` on Linux / `rusage` on macOS) and pauses admission under memory/CPU pressure.
   - **`spawn_breaker`**: opens temporarily after `spawn_breaker_threshold` (`5`) consecutive VMM spawn failures before probing in `HalfOpen`. A probe that ends without a boot verdict (cancelled, or failed before boot) frees the probe slot so the next **Invocation** can probe.
5. **Drain & crash recovery**: on `SIGTERM`, drains running **Sandboxes** up to `shutdown_drain_timeout` (`30s`) and marks leftovers `interrupted`, keeping their infra retry count. On restart, cleans up orphan sandboxes/cgroups and reconciles pending queues and **Actions**: `queued` and `preparing` rows are queued again (preparation reruns), and a row whose stored request no longer decodes is marked `failed` (`scheduler.recovery.decode_failed`). The orphan reaper lists leases and `sandboxes/*` before it snapshots live **Sandboxes**, so a **Sandbox** that starts during a sweep is never reaped. An **Invocation** cancelled while its image or workspace is being prepared ends `cancelled` with a reply to the caller. A leftover VMM process is killed only while its PID still matches the start time recorded in `<sandbox_dir>/vmm.pid`, so a PID the OS has since reused is never signalled.

### Canonical `(FailureClass, FailureCode)` Taxonomy

| `FailureClass` | Possible `FailureCode` Values | Typical Behavior |
| --- | --- | --- |
| `infra` | `image_prep_failed`, `boot_timeout`, `heartbeat_timeout`, `vmm_crashed`, `daemon_interrupted`, `internal_error` | Consumes `max_infra_retries`; VMM failures count toward `spawn_breaker`. |
| `resource` | `oom_killed`, `execution_timeout`, `artifact_quota_exceeded` | Uses step `retries:` only; not counted as infra failure. |
| `agent` | `non_zero_exit`, `invalid_output` | Uses step `retries:` only; `/run/output.json` is never trusted. |
| `policy` | `sentinel_exfiltration` | Never retried; raises critical security alert. |
| `connector` | `workspace_prep_failed` | Upstream repo or external connector error. |
| `cancelled` | `superseded`, `user_cancelled` | Never retried; skips port `5005` harvest. |

### `PhaseTimings` & `Diagnostic Bundle`

Each **Invocation** records 7 duration metrics in milliseconds:
`queue_wait_ms`, `image_prep_ms`, `workspace_prep_ms`, `boot_ms`, `exec_ms`, `harvest_ms`, `teardown_ms`.

On abnormal termination, the **Runtime** captures a bounded **Diagnostic Bundle** in the Object Store containing: failure class/code, exit status/signal, cgroup OOM flag and peak memory, VMM console tail, redacted agent log tail, recent **Credential Proxy** denials, and `PhaseTimings`.

---

## 2. Observability, HTTP API & Embedded Web Dashboard

### Telemetry & Dual LLM Token Accounting

- **Live samples**: in-memory ring buffer sampled every `1s`–`2s` (no disk writes), served at `GET /api/v1/observability/live`.
- **Historical rollups**: async aggregation to `telemetry_1m_YYYY-Www.db` (7d) and `telemetry_1h.db` (90d) for `GET /api/v1/observability/timeseries`, low-cardinality Prometheus `/metrics`, and optional OTLP HTTP export. Buffered rollups are committed at least every flush interval (`10s`) even under continuous load. Histogram buckets span `5ms` to `10m`: metrics named `*_ms` are bucketed in milliseconds, all others in seconds. Hourly rows older than 90 days are removed with `SqliteMetricsStore::expire_1h_rollups_before`.
- **Dual LLM token accounting**: reconciles tokens reported by `cli_profile` against passive SSE observation in the **Credential Proxy**, recording `input_tokens`, `output_tokens`, `cache_read_tokens`, `cache_creation_tokens`, `total_tokens`, `estimated_cost_usd`, and `discrepancy_detected` if sources diverge by more than `25%`.

### HTTP Routes Across the 3 Listeners

**Operator Control API** (`runtime.sock` and optional `listeners.operator.http_bind`):

- Status & catalog: `GET /api/v1/status`, `GET /api/v1/openapi.json`, `GET /api/v1/flows`, `GET /api/v1/agents`, `GET /api/v1/triggers`, `GET /api/v1/secrets` (metadata only).
- Dashboard session: `GET|POST|DELETE /api/v1/auth/session`.
- Bundles: `GET|POST /api/v1/bundles`, `POST /api/v1/bundles/{digest}/activate`.
- Runs, Invocations & Artifacts: `POST /api/v1/flows/{name}/runs`, `GET /api/v1/flow-runs`, `GET /api/v1/flow-runs/{id}`, `POST /api/v1/flow-runs/{id}/cancel`, `GET /api/v1/invocations/{id}`, `GET /api/v1/invocations/{id}/diagnostic-bundle`, `GET /api/v1/invocations/{id}/logs[?follow=true]`, `GET /api/v1/artifacts/{id}`, `GET /api/v1/artifacts/{id}/content`, `GET /api/v1/artifacts/{id}/preview`.
- Triggers & DLQ: `POST /api/v1/triggers/{name}/events`, `GET /api/v1/dead-letters`, `POST /api/v1/dead-letters/{id}/replay`.
- Actions: `GET /api/v1/actions`, `GET /api/v1/actions/{id}`, `POST /api/v1/actions/{id}/approve`, `POST /api/v1/actions/{id}/reject`, `POST /api/v1/actions/{id}/resubmit`.
- Observability, audit & alerts: `GET /api/v1/observability/live`, `GET /api/v1/observability/timeseries`, `GET /api/v1/events/stream` (SSE), `GET /api/v1/audit/egress`, `GET /api/v1/alerts`, `POST /api/v1/alerts/{id}/ack`.
- Local UDS only: `POST /_local/reload`.

Route behavior worth knowing:

- `POST /api/v1/flows/{name}/runs` runs the **Flow** to completion and answers `201 Created` with the finished **Flow Run**. The run continues even if the client disconnects; poll `GET /api/v1/flow-runs` to find it. It answers `403` when the **Flow** uses a `local_path` Workspace outside `micro-agents dev`.
- `POST /api/v1/bundles` with `"dev": true` requires the `admin` role over HTTP (the local socket is always allowed).
- `Idempotency-Key` on `POST` routes: keys are scoped to the caller (each HTTP token or session subject, or the local socket). Repeating a key with the same body replays the stored response with `Idempotency-Replayed: true`; a different body, or a repeat while the first request is still running, gets `409 Conflict`. Server errors and responses over `4 MiB` are not stored, so those keys can be retried.
- `GET /api/v1/artifacts/{id}/content` refuses Artifacts above `64 MiB` with `413`. Archived Invocation logs are served up to `16 MiB` decompressed.
- `GET /api/v1/observability/timeseries` serves `step` values under `3600` from the `1m` rollups and `3600` or more from the `1h` rollups; `step_secs` in the response reports the resolution actually used.
- `GET /api/v1/observability/live` reports `scheduler_queue_depth` as the total number of queued **Flow Runs**.

**Webhook Ingress** (`listeners.webhooks.http_bind`): `POST /webhooks/v1/{trigger}`

**Observability** (`listeners.observability.http_bind`): `GET /healthz`, `GET /readyz`, `GET /metrics`. `/readyz` checks the Object Store with a single `head` of `_health/readyz` (a missing key still counts as reachable), never a full listing.

**`GET /api/v1/events/stream` replay**: a `Last-Event-ID` newer than anything the **Runtime** has issued (for example, an ID from before a daemon restart) yields a `lagged` notice with `skipped: 0`, then every buffered event and all new ones.

### Embedded Web Dashboard

Served exclusively on the Operator HTTP listener with strict CSP (`default-src 'self'`, `frame-ancestors 'none'`) and `HttpOnly; SameSite=Strict` session cookies. In `micro-agents dev`, it runs at `http://127.0.0.1:8080` with automatic local authentication.

---

## 3. CLI Reference (`micro-agents`) & `cli.toml`

### Global Flags

| Flag | Description |
| --- | --- |
| `--config <path>` | Path to `runtime.toml`. |
| `--runtime-dir <dir>` | Overrides `runtime_dir`. |
| `--socket <path>` | Overrides Operator IPC socket (`runtime.sock`). |
| `--context <name>` | Selects a local/remote profile from `~/.config/micro-agents/cli.toml` (or `MICRO_AGENTS_CONTEXT`). |
| `--cli-config <path>` | Overrides `cli.toml` path (or `MICRO_AGENTS_CLI_CONFIG`). |
| `--json` | Structured JSON output (disables ANSI colors; also respects `NO_COLOR`). |

### Subcommands

| Command | Usage & Purpose |
| --- | --- |
| `init` | `micro-agents init [--service] [--platform linux\|macos] [--isolation-mode direct\|jailer] [--service-binary <path>] [--jailer-chroot-base-dir <path>] [--master-key-file <path>] [--assets-manifest <file>] [--assets-base-url <url>] [--output-service-dir <dir>] [--force]` — Initializes `<runtime_dir>`, `runtime.toml`, SHA-256-verified assets, optional OS service units (`systemd` unprivileged unit for `direct`, or `systemd`-confined unit with `CapabilityBoundingSet` and scoped `ReadWritePaths` for `jailer`; `launchd` on macOS), and mode/platform-tailored post-init setup steps (`next_steps` in `--json`). |
| `assets` | `micro-agents assets init [--platform linux\|macos] [--search-dir <dir>]... [--firecracker\|--jailer\|--vmlinux\|--initramfs\|--vz-helper <path>] [--url-mode auto\|relative\|file \| --base-url <url>] [--allow-partial] [--output <path>] [--force] [--manifest-version <label>]` — Offline discovery of local guest/VMM assets (`firecracker`, optional `jailer`, `micro-agents-vz-helper`, `vmlinux`, `initramfs.cpio.gz`), SHA-256 hashing, and atomic `assets.json` generation for `micro-agents init --assets-manifest`. |
| `image` | `micro-agents image convert <INPUT> [--platform <os/arch>] [--output <path>] [--force] [--tag <tag>] [--engine docker\|podman] [--from-tar] [--headroom <pct>] [--strict] [-v\|--verbose \| -q\|--quiet]` — Offline conversion of a `Dockerfile`, local container image ref, Docker `save` archive, OCI Image Layout, or rootfs tar (`gzip`/`zstd`/raw) into a verified read-only `ext4` image under `<runtime_dir>/images/<sha256>.ext4` with **Guest Supervisor** rootfs prep/validation, `[k/N]` `stderr` progress (`-v` streams step metadata and `docker`/`podman`/`mke2fs`/`e2fsck` output even with `--json`; `-q` suppresses progress and warnings), and pinned `<repo>@sha256:<64hex>` output. |
| `config` | `micro-agents config [edit \| list \| get <key> \| set <key> <value> [--dry-run] \| unset <key> [--dry-run]]` — Offline `runtime.toml` browser, inspector, and atomic comment-preserving editor (`edit` launches the interactive TUI on a TTY; `list`/`get`/`set`/`unset` support `--json` and `--dry-run`, validate canonical guards, and warn on destructive changes or active `MICRO_AGENTS__*` overrides). |
| `doctor` | `micro-agents doctor [--platform linux\|macos] [--kvm-device <path>]` — Preflight host diagnostics: `/dev/kvm`, WSL 2 DrvFs, `cgroup v2`, host & `image convert` tools (`git`, `git-lfs`, `mke2fs`/`e2fsck` with `e2fsprogs` fallback discovery, `CONTAINER_CLI`/`docker`/`podman`), asset checksums, `runtime.toml` security checks (with `MICRO_AGENTS__*` overrides), installed OS service consistency (`systemd` `/etc/systemd/system/micro-agents.service` / `launchd` `~/Library/LaunchAgents/io.micro-agents.daemon.plist`), `<runtime_dir>` ownership against the service user, `secrets.master_key` placement/ownership/mode (metadata-only, ignoring caller shell `MICRO_AGENTS_MASTER_KEY*` when a service is installed), and `jailer` prerequisites (`jailer` binary, `daemon_user`, UID range, root-owned non-group/world-writable `chroot_base_dir`) when `isolation_mode = "jailer"`. `PermissionDenied` probes warn with `sudo micro-agents doctor ...` remediation. |
| `manifest` | `micro-agents manifest [dir] [--dev] [--new [--force]]` — Strictly interactive `ratatui` TUI (requires TTY; rejects `--json` and `--context` with exit code `2`; `--new` guards non-empty directories ignoring `.git`/`.DS_Store` unless `--force` is passed) with Inspector field docs & `http`/`cron` applicability hints, nested modal hint strips, external `$VISUAL`/`$EDITOR` editing (`e` / `Ctrl+E`) for schemas and prompts, full-text diagnostic modal (`Enter` in `Warnings & Errors`), live `Strict`/`Dev` validation, and atomic YAML saves. |
| `validate` | `micro-agents validate [dir] [--dev] [--export-schemas <out_dir>]` — Validates `runtime.toml` and YAML manifests or exports JSON Schemas. |
| `publish` | `micro-agents publish [dir] [--dev]` — Validates, publishes, and activates an immutable manifest bundle atomically. |
| `bundles` | `micro-agents bundles list` / `micro-agents bundles activate <sha256:...>` — Lists bundles or switches/rolls back active bundle. |
| `daemon` | `micro-agents daemon [--backend firecracker\|vz\|fake]` — Runs the production **Runtime** with `SIGTERM` drain and `SIGHUP` reload. Fails fast if run as `root` in `direct` mode or unprivileged in `jailer` mode; in `jailer` mode forks the **Jail Broker** before dropping to `daemon_user`. Refuses to start while another daemon listens on `runtime.sock`. |
| `dev` | `micro-agents dev [--manifests <dir>] [--http-bind 127.0.0.1:8080] [--backend fake\|firecracker\|vz] [--debounce-ms 150] [-v\|--verbose] [--log-file <path>]` — Local development **Runtime** with manifest hot-reload (fails fast with exit code `2` if `--manifests` lacks `agents/*.yaml` or `flows/*.yaml`; keeps last valid bundle on reload error), relaxed `@sha256`, repeatable verbosity (`warn` default, `-v` = `info`, `-vv` = `ma_*` `debug`, `-vvv` = `ma_*` `trace`, `-vvvv` = global `trace`), plain-text log teeing (defaults to `<runtime_dir>/dev.log`), and auto-authenticated Dashboard. |
| `status` | `micro-agents status` — Shows daemon status, backend, active bundle, and WAL size. |
| `secrets` | `micro-agents secrets list` / `set <name> [--value \| --value-file \| --from-env]` / `delete <name>` / `rotate-key [--new-key-file <path>] [--new-key-from-env <VAR>]` — Local-only encrypted secret management with live reload. |
| `run` | `micro-agents run <flow> [--input '<json>'\|@file] [--follow] [--idempotency-key <k>]` — Starts a **Flow Run** manually. |
| `inspect` | `micro-agents inspect <run_...\|inv_...\|art_...>` — Inspects full details of a **Flow Run**, **Invocation**, or **Artifact**. |
| `trigger` | `micro-agents trigger <name> --event '<json>'\|@file [--idempotency-key <k>]` — Injects a local **Trigger Event** into a **Trigger**. |
| `cancel` | `micro-agents cancel <run_...>` — Cancels a **Flow Run** and its **Sandboxes**/**Actions** in cascade. |
| `dlq` | `micro-agents dlq list [--limit N] [--cursor C]` / `replay <dlq_...> [--payload '<json>'\|@file]` — Inspects and replays dead-lettered events. |
| `approve` | `micro-agents approve <act_...>` — Approves a pending **Action** (rejects `--all` with exit code `2`). |
| `reject` | `micro-agents reject <act_...> [--reason "..."]` — Rejects a pending **Action** (rejects `--all` with exit code `2`). |
| `actions` | `micro-agents actions list [--status ...] [--flow-run run_...] [--limit N] [--cursor C]` / `resubmit <act_...>` — Lists or resubmits **Actions**. |
| `alerts` | `micro-agents alerts list [--limit N] [--cursor C]` / `ack <alt_...>` — Lists and acknowledges **Runtime** alerts. |
| `logs` | `micro-agents logs <inv_...> [-f\|--follow]` — Prints archived logs or streams live SSE logs line by line as they arrive. |

### Semantic Exit Codes

| Code | Meaning |
| ---: | --- |
| `0` | Success. |
| `1` | Operational, I/O, or server error (`5xx`). |
| `2` | Usage, argument, syntax, or validation error (`400`, `422`). |
| `3` | Daemon unreachable, missing socket, or not ready (`503`). |
| `4` | Auth, authorization, conflict, or policy error (`401`, `403`, `409`, existing `--output` without `--force` on `assets init` or `image convert`, or remote `secrets set`). |

### Remote Contexts (`~/.config/micro-agents/cli.toml`)

```toml
current_context = "prod"

[contexts.local]
socket = "/var/lib/micro-agents/run/runtime.sock"

[contexts.prod]
url = "https://agents.example.com"
token_env = "MICRO_AGENTS_PROD_TOKEN"      # Alternatives: `token_file = "..."` or `token = "..."`
ca_cert = "/etc/ssl/certs/internal-ca.pem" # Optional
```

A context with a token must use `https://`; plain `http://` is accepted only for loopback hosts (`localhost`, `127.0.0.0/8`, `::1`) and exits `2` otherwise. Requests give up with exit code `3` after 10 s connecting (5 s over local IPC) or 120 s waiting for an answer; `run` and `logs -f` wait without an overall limit.

---

## 4. Local Testing & Production Quickstarts

### Fast Local Testing (No Virtualization)

Works on Linux, WSL 2, and macOS using the `fake` backend:

```bash
# 1. Validate manifests (--dev relaxes @sha256 OCI digest pinning)
micro-agents validate ./my-project --dev

# 2. Start local Runtime with hot-reload and Dashboard at http://127.0.0.1:8080
micro-agents dev --manifests ./my-project --backend fake

# 3. In another terminal: check status, run a Flow, simulate a Trigger Event, and inspect logs
micro-agents status
micro-agents run pr-review --input '{"repo":"acme/payments","pr_number":42}' --follow
micro-agents trigger github-pr --event @sample-event.json
micro-agents inspect run_01JXYZ...
micro-agents logs inv_01JXYZ... --follow
```

**Local testing tips**:

- Use `workspace.source: local_path` (`path: "./my-repo"`) to test against a local directory without remote git cloning. It works only under `micro-agents dev`; switch to `source: git` before publishing to a production daemon.
- Use `approval: dry_run` on **Actions** to verify `target` and `params` without external side effects, or `approval: require_human` to test operator approvals via `micro-agents actions list` and `micro-agents approve <act_...>`.

### Local Testing with Real Sandboxes (`firecracker` / `vz`)

```bash
# 1. Verify host prerequisites (/dev/kvm, WSL 2 DrvFs, cgroup v2, git, mke2fs, asset checksums)
micro-agents doctor --config runtime.toml

# 2. Start dev with a real VMM backend
# On Linux / WSL 2, wrap in a delegated systemd user scope for per-Sandbox cgroup v2 memory limits:
systemd-run --user --scope -- micro-agents dev --manifests ./my-project --backend firecracker
micro-agents dev --manifests ./my-project --backend vz            # macOS
```

> **Windows / WSL 2 note**: `micro-agents` targets Unix hosts (**Linux**, **WSL 2**, and **macOS**) exclusively. On Windows, run `micro-agents` (for `validate`, `dev --backend fake`, `--context`, and **Firecracker** KVM **Sandboxes**) inside **WSL 2 (Linux)** with `--runtime-dir` on a native Linux filesystem (e.g., `~/.local/share/micro-agents` or `/var/lib/micro-agents`, never `/mnt/c/...`).

### Production Deployment (`daemon`)

```bash
# 1. Initialize runtime_dir, SHA-256 assets, and OS service unit
micro-agents init --runtime-dir /var/lib/micro-agents --service --assets-manifest assets.json

# 2. Check host prerequisites
micro-agents doctor --config /var/lib/micro-agents/runtime.toml

# 3. Store encrypted secrets locally in secrets.enc
micro-agents --config /var/lib/micro-agents/runtime.toml secrets set anthropic_api_key --from-env ANTHROPIC_API_KEY

# 4. Validate strictly (with @sha256 pinning) and publish immutable bundle
micro-agents --config /var/lib/micro-agents/runtime.toml validate ./my-project
micro-agents --config /var/lib/micro-agents/runtime.toml publish ./my-project

# 5. Start production daemon
micro-agents --config /var/lib/micro-agents/runtime.toml daemon
```
