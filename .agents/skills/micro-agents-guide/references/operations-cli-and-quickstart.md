# Scheduler, Observability, HTTP API, CLI & Local/Production Quickstarts

## 1. Scheduler, Resilience & Failure Taxonomy

### Scheduling Behavior

1. **Pre-reservation single-flight prep**: prepares OCI images (`@sha256` → `images/<hex>.ext4`) and **Workspaces** (`workspaces/snapshots/<key>.ext4`) before reserving host RAM/vCPU, deduplicating concurrent work. Transient prep failures consume `max_infra_retries` without tripping the VMM circuit breaker.
2. **Budgets & Consultation floor**: enforces RAM, scratch disk, vCPUs (with `vcpu_oversubscription`), `max_sandboxes`, and per-Flow caps. Normal **Invocations** only draw from `total - reserved_consult_floor`, guaranteeing **Consultations** (`priority: consult`) never deadlock waiting for capacity.
3. **Fairness & anti-starvation**: round-robin across **Flows**; once a large **Invocation** waits longer than `starvation_threshold` (`30s`), smaller jobs stop backfilling ahead of it.
4. **Pressure brake & `spawn_breaker`**:
   - **Pressure Brake**: reads host resource pressure (`cgroup v2` on Linux / `rusage` on macOS) and pauses admission under memory/CPU pressure.
   - **`spawn_breaker`**: opens temporarily after `spawn_breaker_threshold` (`5`) consecutive VMM spawn failures before probing in `HalfOpen`.
5. **Drain & crash recovery**: on `SIGTERM`, drains running **Sandboxes** up to `shutdown_drain_timeout` (`30s`) and marks leftovers `interrupted`. On restart, cleans up orphan sandboxes/cgroups and reconciles pending queues and **Actions**. A leftover VMM process is killed only while its PID still matches the start time recorded in `<sandbox_dir>/vmm.pid`, so a PID the OS has since reused is never signalled.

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
- **Historical rollups**: async aggregation to `telemetry_1m_YYYY-Www.db` (7d) and `telemetry_1h.db` (90d) for `GET /api/v1/observability/timeseries`, low-cardinality Prometheus `/metrics`, and optional OTLP HTTP export.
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

**Webhook Ingress** (`listeners.webhooks.http_bind`): `POST /webhooks/v1/{trigger}`

**Observability** (`listeners.observability.http_bind`): `GET /healthz`, `GET /readyz`, `GET /metrics`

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
| `init` | `micro-agents init [--service] [--platform linux\|macos] [--assets-manifest <file>] [--assets-base-url <url>] [--output-service-dir <dir>] [--force]` — Initializes `<runtime_dir>`, `runtime.toml`, SHA-256-verified assets, and optional `systemd` (`Delegate=yes`, `DelegateSubgroup=daemon`) / `launchd` service units. |
| `assets` | `micro-agents assets init [--platform linux\|macos] [--search-dir <dir>]... [--firecracker\|--jailer\|--vmlinux\|--initramfs\|--vz-helper <path>] [--url-mode auto\|relative\|file \| --base-url <url>] [--allow-partial] [--output <path>] [--force] [--manifest-version <label>]` — Offline discovery of local guest/VMM assets (`firecracker`, optional `jailer`, `micro-agents-vz-helper`, `vmlinux`, `initramfs.cpio.gz`), SHA-256 hashing, and atomic `assets.json` generation for `micro-agents init --assets-manifest`. |
| `doctor` | `micro-agents doctor [--platform linux\|macos] [--kvm-device <path>]` — Preflight host diagnostics: `/dev/kvm`, WSL 2 DrvFs, `cgroup v2`, host tools (`git`, `git-lfs`, `mke2fs`), asset checksums, and `runtime.toml` security checks. |
| `validate` | `micro-agents validate [dir] [--dev] [--export-schemas <out_dir>]` — Validates `runtime.toml` and YAML manifests or exports JSON Schemas. |
| `publish` | `micro-agents publish [dir] [--dev]` — Validates, publishes, and activates an immutable manifest bundle atomically. |
| `bundles` | `micro-agents bundles list` / `micro-agents bundles activate <sha256:...>` — Lists bundles or switches/rolls back active bundle. |
| `daemon` | `micro-agents daemon [--backend firecracker\|vz\|fake]` — Runs the production **Runtime** with `SIGTERM` drain and `SIGHUP` reload. |
| `dev` | `micro-agents dev [--manifests <dir>] [--http-bind 127.0.0.1:8080] [--backend fake\|firecracker\|vz] [--debounce-ms 150] [-v\|--verbose] [--log-file <path>]` — Local development **Runtime** with manifest hot-reload (fails fast with exit code `2` if `--manifests` lacks `agents/*.yaml` or `flows/*.yaml`; keeps last valid bundle on reload error), relaxed `@sha256`, repeatable verbosity (`warn` default, `-v` = `info`, `-vv` = `ma_*` `debug`, `-vvv` = `ma_*` `trace`, `-vvvv` = global `trace`), plain-text log teeing (defaults to `<runtime_dir>/dev.log`), and auto-authenticated Dashboard. |
| `status` | `micro-agents status` — Shows daemon status, backend, active bundle, and WAL size. |
| `secrets` | `micro-agents secrets list` / `set <name> [--value \| --value-file \| --from-env]` / `delete <name>` / `rotate-key [--new-key-file \| --new-key-hex]` — Local-only encrypted secret management with live reload. |
| `run` | `micro-agents run <flow> [--input '<json>'\|@file] [--follow] [--idempotency-key <k>]` — Starts a **Flow Run** manually. |
| `inspect` | `micro-agents inspect <run_...\|inv_...\|art_...>` — Inspects full details of a **Flow Run**, **Invocation**, or **Artifact**. |
| `trigger` | `micro-agents trigger <name> --event '<json>'\|@file [--idempotency-key <k>]` — Injects a local **Trigger Event** into a **Trigger**. |
| `cancel` | `micro-agents cancel <run_...>` — Cancels a **Flow Run** and its **Sandboxes**/**Actions** in cascade. |
| `dlq` | `micro-agents dlq list [--limit N] [--cursor C]` / `replay <dlq_...> [--payload '<json>'\|@file]` — Inspects and replays dead-lettered events. |
| `approve` | `micro-agents approve <act_...>` — Approves a pending **Action** (rejects `--all` with exit code `2`). |
| `reject` | `micro-agents reject <act_...> [--reason "..."]` — Rejects a pending **Action** (rejects `--all` with exit code `2`). |
| `actions` | `micro-agents actions list [--status ...] [--flow-run run_...] [--limit N] [--cursor C]` / `resubmit <act_...>` — Lists or resubmits **Actions**. |
| `alerts` | `micro-agents alerts list [--limit N] [--cursor C]` / `ack <alt_...>` — Lists and acknowledges **Runtime** alerts. |
| `logs` | `micro-agents logs <inv_...> [-f\|--follow]` — Prints archived logs or streams live SSE logs. |

### Semantic Exit Codes

| Code | Meaning |
| ---: | --- |
| `0` | Success. |
| `1` | Operational, I/O, or server error (`5xx`). |
| `2` | Usage, argument, syntax, or validation error (`400`, `422`). |
| `3` | Daemon unreachable, missing socket, or not ready (`503`). |
| `4` | Auth, authorization, conflict, or policy error (`401`, `403`, `409`, existing `--output` without `--force` on `assets init`, or remote `secrets set`). |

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

---

## 4. Local Testing & Production Quickstarts

### Fast Local Testing (No Virtualization)

Works natively on Linux, macOS, and Windows using the `fake` backend:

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

- Use `workspace.source: local_path` (`path: "./my-repo"`) to test against a local directory without remote git cloning.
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

> **Windows vs WSL 2 note**: `micro-agents` runs natively on Windows for `validate`, `dev --backend fake`, and managing remote daemons via `--context`. To run real **Firecracker** KVM **Sandboxes**, run `micro-agents` inside **WSL 2 (Linux)** with `--runtime-dir` on a native Linux filesystem (e.g., `~/.local/share/micro-agents` or `/var/lib/micro-agents`, never `/mnt/c/...`).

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
