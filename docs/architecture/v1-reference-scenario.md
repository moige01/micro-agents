# Micro Agents V1 Reference Scenario & Cross-Component Specification

This document reconciles ADRs [`0001`](../adr/0001-host-only-output-driven-actions.md)–[`0010`](../adr/0010-host-staged-workspace-blocks-and-vsock-artifact-transport.md), [`GLOSSARY.md`](../../GLOSSARY.md), and the WSL 2 Firecracker prototype (`prototype/firecracker-wsl2-vsock`) into a single validated end-to-end specification for the V1 reference scenario:

> **GitHub/GitLab PR Trigger → `code-reviewer` Micro Agent → on-demand `sync` Consultation with `sheriff` Micro Agent → host-only PR review Action**

It serves as the authoritative contract for V1 implementation and for the system architecture diagrams ([`v1-diagrams.md`](./v1-diagrams.md)).

---

## 1. Host Configuration (`runtime.toml`), `<runtime_dir>`, and Unified Credential Profiles

Raw secret material (**Secrets**) lives exclusively outside manifests and **Sandboxes** (in `<runtime_dir>/secrets.enc`, environment variables, or `systemd` `LoadCredential=`). Typed authentication bindings (**Credential Profiles**) live in host-side `runtime.toml` under `[credentials.<name>]` and are referenced by name across **Triggers**, **Workspaces**, **Actions**, and **Flow** `secrets:` maps.

### 1.1 Canonical `<runtime_dir>` Layout

```text
<runtime_dir>/                         # /var/lib/micro-agents (prod) | ~/.local/share/micro-agents (dev)
├── state/
│   └── runtime.db                     # SQLite WAL: Trigger Events, Flow Runs, Invocations, Actions, leases, cursors
├── telemetry/
│   ├── audit_YYYY-Www.db              # Weekly egress audit + Runtime alerts (30d TTL, O(1) unlink)
│   ├── telemetry_1m_YYYY-Www.db       # Weekly 1m histogram/metric rollups (7d TTL, O(1) unlink)
│   └── telemetry_1h.db                # 1h rollups (90d TTL, <80 MiB)
├── objects/                           # Default file:// Object Store (manifest bundles, Artifacts, logs, Diagnostic Bundles)
├── images/                            # Digest-cached RO ext4 OCI rootfs block images (@sha256)
├── workspaces/
│   ├── mirrors/<repo_hash>.git/       # Persistent bare git mirrors (10 GiB LRU)
│   └── snapshots/<snapshot_key>.ext4  # Immutable UID-normalized RO ext4 Workspace blocks (10 GiB LRU / 24h TTL)
├── sandboxes/<sandbox_id>/            # Ephemeral per-Sandbox scratch ext4, firecracker.sock, vsock.sock (unlinked before lease release)
├── assets/                            # SHA-256-verified vmlinux, initramfs (Guest Supervisor + ma-consult), firecracker/jailer or vz-helper
├── secrets.enc                        # AES-256-GCM / age encrypted Secret store (0600, live-reloaded, local CLI/UDS write only)
└── run/
    └── runtime.sock                   # Operator Control API UDS (0600/0660, SO_PEERCRED/LOCAL_PEERCRED)
```

> **Startup guards (`micro-agents daemon` / `doctor`)**: Refuse Windows DrvFs (`/mnt/c/...`) paths under WSL 2, fail fast if `/dev/kvm` is absent or inaccessible (advising `modprobe kvm_amd`/`kvm_intel` + `kvm` group in WSL 2), verify `mke2fs` (or bundled ext4 builder) and `git` (plus optional `git-lfs`), and reject non-loopback Operator HTTP binds without auth + TLS (or explicit `trust_proxy_tls = true`).

### 1.2 Reference `runtime.toml` (Host Operational Config — Restart-Required)

```toml
schema_version = "v1"
runtime_dir = "/var/lib/micro-agents"

[vmm]
backend = "firecracker"                 # "firecracker" (Linux/WSL 2) | "vz" (macOS)
isolation_mode = "direct"               # "direct" (rootless default) | "jailer" (hardened Linux VPS)
boot_timeout = "10s"
heartbeat_interval = "5s"
heartbeat_timeout = "15s"
teardown_grace = "5s"
shutdown_drain_timeout = "30s"

[listeners.operator]
uds_path = "/run/micro-agents/runtime.sock"
http_bind = "127.0.0.1:8080"            # Opt-in; auth required in daemon mode (token -> HttpOnly session cookie)

[listeners.webhooks]
http_bind = "0.0.0.0:8081"              # Serves ONLY HMAC/token-verified /webhooks/v1/{trigger}

[listeners.observability]
http_bind = "127.0.0.1:9090"            # Serves ONLY /metrics, /healthz, /readyz

[object_store]
url = "file:///var/lib/micro-agents/objects"

[secrets]
provider = "encrypted_file"             # "env_file" | "encrypted_file"
file = "/var/lib/micro-agents/secrets.enc"
master_key_file = "/run/credentials/micro-agents.service/master.key"

[scheduler]
vcpu_oversubscription = 2.0
reserved_consult_ratio = 0.20
reserved_consult_min_memory_mib = 512
reserved_consult_min_vcpus = 1
max_sandboxes = 16
max_queue_depth = 200
max_queue_wait = "10m"
starvation_threshold = "30s"
max_concurrent_image_pulls = 4
max_infra_retries = 1
spawn_breaker_threshold = 5

[workspaces]
max_concurrent_workspace_preps = 4
workspace_prep_timeout = "120s"
max_workspace_size_mib = 2048
max_mirror_cache_gib = 10
max_snapshot_cache_gib = 10
snapshot_idle_ttl = "24h"

[egress.ceiling]
deny_domains = ["*.internal", "metadata.google.internal"]
sentinel_exfiltration_mode = "block_and_flag"  # or "terminate_sandbox"

# --- Typed Host-Side Credential Profiles ---

[credentials.anthropic-prod]
type = "static_header"
secret = "anthropic_api_key"
hosts = ["api.anthropic.com"]
header = "x-api-key"

[credentials.github-webhook]
type = "hmac_secret"
algorithm = "sha256"
secret = "github_pr_webhook_hmac"

[credentials.github-read]
type = "github_app"
app_id = 123456
installation_id = 98765432
private_key_secret = "github_app_private_key"
permissions = { contents = "read", pull_requests = "read" }

[credentials.github-write]
type = "github_app"
app_id = 123456
installation_id = 98765432
private_key_secret = "github_app_private_key"
permissions = { pull_requests = "write" }

[credentials.gitlab-webhook]
type = "static_token"
secret = "gitlab_mr_webhook_token"

[credentials.gitlab-read]
type = "gitlab_token"
secret = "gitlab_read_pat"
host = "gitlab.com"

[credentials.gitlab-write]
type = "gitlab_token"
secret = "gitlab_write_pat"
host = "gitlab.com"
```

---

## 2. Complete Reconciled V1 Manifest Bundle

All manifests use `schema_version: "v1"`, strict `serde(deny_unknown_fields)`, and are published atomically via `micro-agents publish` as an immutable content-addressed bundle (`manifests/bundles/<sha256>/...` + `manifests/active.json`).

### 2.1 `triggers/github-pr.yaml` & `triggers/gitlab-mr.yaml`

```yaml
# triggers/github-pr.yaml
schema_version: "v1"
name: github-pr
connector: github
mode: push_or_poll                      # push | poll | push_or_poll
webhook_credential: github-webhook      # required when push enabled; verifies X-Hub-Signature-256
poll_credential: github-read            # required when poll enabled; ETag conditional polling
poll_interval: "60s"
repos:                                  # acts as BOTH poller target list and push-mode repo allowlist
  - "acme/payments"
  - "acme/core-*"
events:
  - vcs.pr.opened
  - vcs.pr.synchronized
```

```yaml
# triggers/gitlab-mr.yaml
schema_version: "v1"
name: gitlab-mr
connector: gitlab
mode: push_or_poll
webhook_credential: gitlab-webhook      # verifies X-Gitlab-Token
poll_credential: gitlab-read
poll_interval: "60s"
repos:
  - "acme/payments"
events:
  - vcs.pr.opened
  - vcs.pr.synchronized
```

### 2.2 Canonical `vcs.pr.*` Trigger Event Envelope

Both the GitHub and GitLab **Connectors** normalize incoming push webhooks and polled items into an identical canonical **Trigger Event**:

```json
{
  "id": "evt_01JXYZ...",
  "trigger": "github-pr",
  "connector": "github",
  "type": "vcs.pr.synchronized",
  "occurred_at": "2026-12-01T18:00:00Z",
  "idempotency_key": "github:acme/payments#42:9f86d081884c:vcs.pr.synchronized",
  "concurrency_key": "github:acme/payments#42",
  "data": {
    "repo": "acme/payments",
    "clone_url": "https://github.com/acme/payments.git",
    "pr_number": 42,
    "title": "Add idempotency key validation to payout webhook",
    "head_sha": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",
    "base_sha": "4b227777d4dd1fc61c6f884f48641d02b4d121d3",
    "head_ref": "feat/payout-idempotency",
    "base_ref": "main",
    "is_draft": false,
    "labels": ["payments", "security"]
  },
  "raw": { "...": "unmodified provider payload" }
}
```

### 2.3 `agents/code-reviewer.yaml`

Exercises `output_mode: file` (Port `5005` `/run/output.json` + `/run/artifacts/*` harvest) and on-demand `sync` **Consultation** via `ma-consult` MCP (`consult_sheriff`).

```yaml
# agents/code-reviewer.yaml
schema_version: "v1"
name: code-reviewer
version: "1.0.0"
description: "Reviews a pull request diff for correctness, maintainability, and security risks."
image: "ghcr.io/acme/micro-agents-claude@sha256:1111111111111111111111111111111111111111111111111111111111111111"

resources:
  vcpus: 2
  memory_mib: 1024
  scratch_disk_mib: 1024
timeout: "10m"

cli:
  profile: claude                       # Host-side CLI profile: wires MCP config & parses stdout LLM usage
  output_mode: file                     # Writes /run/output.json (harvested on Port 5005)
  # Optional command override omitted; host claude profile invokes headless non-interactive mode

secrets:
  llm_api_key:
    env: ANTHROPIC_API_KEY              # Receives host-generated ma_sec_* Sentinel Token

egress:
  # Empty baseline: only hosts bound via Credential Profiles (api.anthropic.com) are permitted.
  # Zero VCS network egress needed because /workspace is host-staged with offline base/head refs.
  allow: []

consults:
  - agent: "sheriff@^1.0"
    modes: [sync]

input_schema:
  type: object
  additionalProperties: false
  required: [repo, pr_number, title, head_sha, base_sha]
  properties:
    repo: { type: string }
    pr_number: { type: integer, minimum: 1 }
    title: { type: string }
    head_sha: { type: string }
    base_sha: { type: string }

output_schema:
  type: object
  additionalProperties: false
  required: [verdict, summary, comments]
  properties:
    verdict: { enum: [approve, request_changes, comment] }
    summary: { type: string, minLength: 1 }
    comments:
      type: array
      items:
        type: object
        additionalProperties: false
        required: [path, line, body]
        properties:
          path: { type: string, minLength: 1 }
          line: { type: integer, minimum: 1 }
          side: { enum: [LEFT, RIGHT], default: RIGHT }
          body: { type: string, minLength: 1 }
    consultation_warnings:
      type: array
      items: { type: string }

prompt_template: |
  You are reviewing PR #{{ input.pr_number }} in {{ input.repo }}: "{{ input.title }}".
  The repository is mounted read-only at /workspace with base {{ input.base_sha }} and head {{ input.head_sha }}.
  Inspect the diff using `git diff $MICRO_AGENTS_BASE_SHA...HEAD`.

  If you observe any authentication, authorization, secret handling, cryptography, or payment-integrity risk,
  call the `consult_sheriff` tool with the suspect file paths and risk hypothesis.
  If `consult_sheriff` returns an error (e.g., timeout or unavailable), do NOT emit `verdict: "approve"`;
  fall back to `verdict: "comment"` and record the failure in `consultation_warnings`.

  Write your final JSON result matching the required schema to `/run/output.json` and optionally write
  a detailed Markdown summary to `/run/artifacts/review-report.md`.
```

### 2.4 `agents/sheriff.yaml`

Exercises `output_mode: stdout_json` (host `cli_profile` extracts and validates structured JSON directly from Port `5004` `stdout`, requiring zero guest file writes) and `inherit_workspace: read_only_base`.

```yaml
# agents/sheriff.yaml
schema_version: "v1"
name: sheriff
version: "1.0.0"
description: "Performs focused security and policy audits on specific PR files or diffs."
image: "ghcr.io/acme/micro-agents-claude@sha256:1111111111111111111111111111111111111111111111111111111111111111"

resources:
  vcpus: 1
  memory_mib: 512
  scratch_disk_mib: 512
timeout: "3m"

cli:
  profile: claude
  output_mode: stdout_json              # Host extracts structured JSON from stdout, scrubs ma_sec_*, validates & saves output.json

secrets:
  llm_api_key:
    env: ANTHROPIC_API_KEY

egress:
  allow: []                             # LLM-only via bound Credential Profile; zero VCS egress

input_schema:
  type: object
  additionalProperties: false
  required: [suspect_paths, concern]
  properties:
    suspect_paths:
      type: array
      minItems: 1
      items: { type: string }
    concern: { type: string, minLength: 1 }

output_schema:
  type: object
  additionalProperties: false
  required: [severity, blocking, findings]
  properties:
    severity: { enum: [none, low, medium, high, critical] }
    blocking: { type: boolean }
    findings:
      type: array
      items:
        type: object
        additionalProperties: false
        required: [path, line, rule, explanation]
        properties:
          path: { type: string }
          line: { type: integer, minimum: 1 }
          rule: { type: string }
          explanation: { type: string }

prompt_template: |
  Audit the following repository paths in /workspace (mounted read-only):
  {% for p in input.suspect_paths %}- {{ p }}
  {% endfor %}
  Reported concern: {{ input.concern }}
  Inspect `git diff $MICRO_AGENTS_BASE_SHA...HEAD -- <paths>` and return structured JSON matching your output schema.
```

### 2.5 `flows/pr-review.yaml`

A single cross-provider **Flow** serving both GitHub and GitLab **Triggers** via statically checked `connector: 'event.connector'` and `credential_by_connector`.

```yaml
# flows/pr-review.yaml
schema_version: "v1"
name: pr-review

triggers:
  - ref: github-pr
    filter: '!event.data.is_draft'
  - ref: gitlab-mr
    filter: '!event.data.is_draft'

concurrency:
  group: 'event.concurrency_key'
  on_conflict: cancel_in_progress       # Cancels active runs AND runs parked in waiting_approval

fail_fast: true

consultation_limits:
  max_depth: 2
  max_per_invocation: 10
  max_concurrent_per_invocation: 4
  max_per_flow_run: 25

consultations:
  sheriff:
    agent: "sheriff@^1.0"
    modes: [sync]
    inherit_workspace: read_only_base   # Mounts the exact same host RO ext4 block directly at /workspace
    timeout: "3m"
    retries: 0
    secrets:
      llm_api_key: anthropic-prod

steps:
  - id: review
    kind: invocation
    agent: "code-reviewer@^1.0"
    retries: { max: 2, backoff: exponential }
    allow_consult: [sheriff]
    secrets:
      llm_api_key: anthropic-prod
    workspace:
      source: git
      connector: 'event.connector'      # Statically validated against triggers' connectors {github, gitlab}
      credential_by_connector:
        github: github-read
        gitlab: gitlab-read
      repo: 'event.data.repo'
      clone_url: 'event.data.clone_url'
      head_sha: 'event.data.head_sha'
      base_sha: 'event.data.base_sha'
      mode: read_only                   # Direct RO mount; zero overlayfs copy-up
      depth: 50
      submodules: none
      lfs: false
    inputs:
      repo: 'event.data.repo'
      pr_number: 'event.data.pr_number'
      title: 'event.data.title'
      head_sha: 'event.data.head_sha'
      base_sha: 'event.data.base_sha'

  - id: post-review
    kind: action
    depends_on: [review]
    when: 'steps.review.output.verdict != "approve"'
    connector: 'event.connector'
    capability: vcs.pr.create_review
    credential_by_connector:
      github: github-write
      gitlab: gitlab-write
    approval: auto
    target:                             # Bound strictly from trusted Trigger Event context (ADR-0001)
      repo: 'event.data.repo'
      pr_number: 'event.data.pr_number'
      commit_sha: 'event.data.head_sha'
    params:
      verdict: 'steps.review.output.verdict'
      summary: 'steps.review.output.summary'
      comments: 'steps.review.output.comments'
      warnings: 'has(steps.review.output.consultation_warnings) ? steps.review.output.consultation_warnings : []'

  - id: post-approval
    kind: action
    depends_on: [review]
    when: 'steps.review.output.verdict == "approve"'
    connector: 'event.connector'
    capability: vcs.pr.create_review
    credential_by_connector:
      github: github-write
      gitlab: gitlab-write
    approval: require_human             # Pauses Flow Run in waiting_approval until explicit CLI/Dashboard approve
    target:
      repo: 'event.data.repo'
      pr_number: 'event.data.pr_number'
      commit_sha: 'event.data.head_sha'
    params:
      verdict: '"approve"'
      summary: 'steps.review.output.summary'
      comments: 'steps.review.output.comments'
```

---

## 3. Canonical 5-Port `virtio-vsock` Wire Contract & `/run/` Topology

All five native `virtio-vsock` ports are **100% Guest → Host**, structurally eliminating guest-side `vsock` listeners and Firecracker host→guest `CONNECT` ordering races across both Linux/WSL 2 Firecracker (`<sandbox_dir>/vsock.sock_<port>`) and macOS `Virtualization.framework` (`VZVirtioSocketDevice`).

### 3.1 Port Allocation Table

| Port | Subsystem | Initiator | Framing / Protocol | Host Enforcement |
| ---: | --- | --- | --- | --- |
| **`5001`** | **Control & Heartbeats** (ADR-0004) | Guest → Host (**Guest Supervisor** PID 1) | Length-prefixed CBOR (`v1`, `≤1 MiB` frame) | Single persistent stream per **Sandbox** (`Ready → Prepare → Stage → Exec → Heartbeat / Cancel / Harvest → Shutdown`). |
| **`5002`** | **Credential Proxy** (ADR-0006) | Guest → Host (**Guest Supervisor** loopback listener) | Raw TCP-equivalent byte stream (1:1 per guest HTTP/HTTPS proxy socket) | Host rejects immediately if effective **Egress Policy** is empty (air-gapped). Selective TLS MITM + `ma_sec_*` host-locked substitution. |
| **`5003`** | **Consultation RPC** (ADR-0007) | Guest → Host (`/opt/micro-agents/bin/ma-consult`) | Length-prefixed CBOR (`≤4 MiB` frame): `ListTargets`, `InvokeSync`, `InvokeAsync`, `Cancel`, `FetchArtifact` | Host rejects immediately if 0 targets authorized. Stream EOF on `InvokeSync` cancels child **Invocation**. |
| **`5004`** | **Log Streaming** (ADR-0008) | Guest → Host (**Guest Supervisor** PID 1) | Length-prefixed CBOR log frames (`stdout` / `stderr`, seq, ts) | Opened before `Exec`. Feeds live SSE fan-out, `ma_sec_*` redaction, `10 MiB` (`1 MiB` head + `9 MiB` tail) Object Store spool, and `cli_profile` parser (`llm_usage` + `stdout_json`). |
| **`5005`** | **Staging & Harvest Transfer** (ADR-0010) | Guest → Host (**Guest Supervisor** PID 1, on demand) | Length-prefixed CBOR (`256 KiB` chunks) | Connected only when instructed by Host `Stage` (pulls `/run/` inputs + `/run/runtime/*`) and `Harvest` (pushes `/run/output.json` + `/run/artifacts/*`). Enforces wire byte/file caps. |

### 3.2 Control Handshake (`Port 5001`)

1. **Boot → `Ready`**: **Guest Supervisor** (PID 1 from `initramfs`) mounts `/dev/vda` (RO `ext4` OCI rootfs) + `/dev/vdb` (RW `ext4` scratch disk) via `overlayfs` at `/mnt/merged`, bind-mounts `/opt/micro-agents/bin` (containing `ma-consult`) RO `0555`, connects to Host Port `5001`, and sends `Ready { protocol_version: 1, uptime_ms }`.
2. **`Prepare`**: Host replies `Prepare { workspace_mode: none|read_only|read_write, egress_enabled: bool, proxy_ca_pem: Option<bytes>, agent_uid: u32, agent_gid: u32 }`. PID 1:
   - Mounts `/dev/vdc` at `/mnt/merged/workspace` directly `MS_RDONLY` (`read_only`) or via `overlayfs` with upper/work on `/dev/vdb` (`read_write`).
   - If `egress_enabled`: writes `/etc/micro-agents/proxy-ca.pem` (`0444`), appends it to `/etc/ssl/certs/ca-certificates.crt` inside the ephemeral `overlayfs`, and binds loopback HTTP/HTTPS proxy `127.0.0.1:<ephemeral_port>` forwarding to Host Port `5002`.
   - Returns `Prepared { proxy_port: Option<u16> }`.
3. **`Stage`**: Host sends `Stage { manifest }` on `5001`; PID 1 opens Port `5005`, streams all staged files onto scratch disk `/dev/vdb`, bind-mounts `/run/input.json`, `/run/prompt.md`, `/run/inputs/*`, and `/run/runtime/*` with `MS_RDONLY,MS_NOSUID,MS_NODEV,MS_NOEXEC` (`root:<agent_gid> 0440`), creates writable `/run/output.json` parent, `/run/artifacts/`, and `/run/consultations/` owned by `agent_uid:agent_gid`, closes `5005`, and acks `Staged` on `5001`.
4. **`Exec`**: PID 1 opens Port `5004` log stream, then executes `Exec { command, args, env, workdir }` after `chroot("/mnt/merged")` + `setsid()` + privilege drop to `agent_uid:agent_gid` (with `Runtime > manifest > OCI` env precedence, `HTTP_PROXY`/`HTTPS_PROXY` if egress enabled, `SSL_CERT_FILE`/`NODE_EXTRA_CA_CERTS`/etc., `MICRO_AGENTS_HEAD_SHA`/`MICRO_AGENTS_BASE_SHA`, and `ma_sec_*` **Sentinel Tokens**). Periodic `Heartbeat` frames flow on `5001` throughout execution.
5. **Exit & `Harvest`**: When the CLI exits (or is terminated by `Cancel`: `SIGTERM` to `-pgid` → `teardown_grace` → `SIGKILL` + reap), PID 1 finishes reaping the entire process group, closes Port `5004`, and sends `Exited { exit_code, signal }` on `5001`. Host decides whether to issue `Harvest { include_output, partial, deadline_ms }`:
   - Normal exit `0`: harvests `/run/output.json` (when `output_mode: file`) and `/run/artifacts/*` over Port `5005` using `openat` + `O_NOFOLLOW | O_CLOEXEC` + `fstat` (regular files only, scratch `st_dev`, `nlink == 1`, max depth `8`).
   - `failed` / `execution_timeout`: runs bounded (`5s`) `partial: true` diagnostic harvest over Port `5005`.
   - `cancelled` / VMM crash / OOM: skips Port `5005` harvest completely (relying on Port `5004` logs + **Diagnostic Bundle**).
6. **`Shutdown`**: Host sends `Shutdown` on `5001`; PID 1 runs `sync()` + `umount2()` + `reboot(LINUX_REBOOT_CMD_RESTART)` so Firecracker exits cleanly with `exit_code = 0`.

### 3.3 Scratch-Backed `/run/` Directory Contract

| Path inside Sandbox | Mount / Permissions | Owner / Quota | Purpose |
| --- | --- | --- | --- |
| `/run/input.json` | `MS_RDONLY,NOSUID,NODEV,NOEXEC` (`0440`) | Host-staged (`≤1 MiB`) | Validated step or **Consultation** input JSON. |
| `/run/prompt.md` | `MS_RDONLY,NOSUID,NODEV,NOEXEC` (`0440`) | Host-staged (`≤1 MiB`) | MiniJinja-rendered prompt. |
| `/run/inputs/*` | `MS_RDONLY,NOSUID,NODEV,NOEXEC` (`0440`) | Host-staged (`≤64 MiB`, `≤64` files, `≤32 MiB`/file) | Upstream **Artifacts** or **Consultation** `--attach` files. |
| `/run/runtime/*` | `MS_RDONLY,NOSUID,NODEV,NOEXEC` (`0440`) | Host CLI-profile generated | Isolated runtime config (`mcp-config.json` when ≥1 consultation target authorized, `output-schema.json`), preventing filename collisions with `/run/inputs/*`. |
| `/run/output.json` | Writable on scratch `ext4` | Agent-written (`≤1 MiB`) | Structured JSON output in `output_mode: file` (omitted in `output_mode: stdout_json`, where host materializes `output.json` from Port `5004` `stdout`). |
| `/run/artifacts/*` | Writable on scratch `ext4` | Agent-written (`≤100 MiB`, `≤100` files, `≤50 MiB`/file) | Explicit **Artifacts** harvested over Port `5005`. |
| `/run/consultations/<id>/artifacts/*` | Writable on scratch `ext4` | Written by `ma-consult fetch` | Callee **Artifacts** downloaded on demand via Port `5003` `FetchArtifact`. |

---

## 4. End-to-End Cross-Component Trace

Tracing a real PR event on `acme/payments#42` from ingestion to final PR review:

1. **Bundle Publish & Activation**: Operator runs `micro-agents validate` then `micro-agents publish`. **Runtime** validates YAML (`deny_unknown_fields`), semver references (`code-reviewer@^1.0`, `sheriff@^1.0`), DAG acyclicity, static consultation cycle freedom, CEL syntax, `output_schema` / `input_schema` validity, pinned `@sha256` digests, and that every `connector: 'event.connector'` step has matching entries in `credential_by_connector` for all bound triggers (`github`, `gitlab`). The bundle is written immutably to `<runtime_dir>/objects/manifests/bundles/<sha256>/` and atomically activated via `manifests/active.json`.
2. **Trigger Ingestion & Semantic Dedup**:
   - GitHub delivers `pull_request` (`synchronize`) to the dedicated Webhook Ingress listener (`:8081/webhooks/v1/github-pr`) — or the built-in `ETag` poller detects the updated PR using `github-read`.
   - Ingress verifies `X-Hub-Signature-256` against `github-webhook` (constant-time HMAC), checks payload size and `repos` allowlist (`acme/payments`), and normalizes the canonical **Trigger Event** (`vcs.pr.synchronized`, `head_sha`, `base_sha`, `clone_url`, `connector: "github"`).
   - Inside a `BEGIN IMMEDIATE` transaction on `state/runtime.db`, **Runtime** deduplicates by `(provider_delivery_id)` and semantic `idempotency_key`. On a new event, it evaluates the Flow `filter` (`!event.data.is_draft`), mints a fresh host W3C `trace_id`, creates a **Flow Run** pinned to the active bundle digest, and evaluates `concurrency.group` (`github:acme/payments#42`) **before** `max_queue_depth`: any prior active **Flow Run** — including one parked in `waiting_approval` — is immediately transitioned to `cancelled` (cascading cancellation to its **Sandboxes** and invalidating pending **Actions** so late approvals return `409 Conflict`).
   - External webhooks immediately return `202 Accepted` (persisting `rejected_capacity` if `max_queue_depth` is still exceeded after `cancel_in_progress`).
3. **Pre-Reservation Single-Flight Preparation**:
   - Before reserving VM RAM/vCPU, the **Sandbox Scheduler** runs single-flight `image_prep` (`@sha256` → `<runtime_dir>/images/<digest>.ext4`, recording `image_prep_ms`) and single-flight `workspace_prep` (host `git fetch` via `github-read` with `-c core.hooksPath=/dev/null -c protocol.ext.allow=never` into `workspaces/mirrors/<repo_hash>.git`, deepening to merge-base of `base_sha`..`head_sha`, building UID-normalized RO `ext4` block `workspaces/snapshots/<key>.ext4` with stripped hooks/credentials, recording `workspace_prep_ms`).
   - Transient `image_prep` / `workspace_prep` failures consume `max_infra_retries` without tripping the VMM `spawn_breaker`.
4. **Admission, Lease & `code-reviewer` Sandbox Boot**:
   - **Sandbox Scheduler** admits the `review` **Invocation** (`priority: normal`, round-robin per **Flow**) once host pressure brake is green, `1024 MiB` RAM + `1024 MiB` disk + `2` vCPUs (`2.0x` oversubscription) fit inside `total_budget - reserved_consult_floor`, and hierarchical concurrency caps allow. It increments the ref-count on the RO **Workspace** snapshot and holds the resource lease until `reaped`.
   - **Sandbox Lifecycle Manager** creates `<runtime_dir>/sandboxes/<id>/`, clones a sparse `1024 MiB` scratch `ext4`, generates an ephemeral in-memory ECDSA P-256 CA + per-**Invocation** `ma_sec_*` **Sentinel Token** for `anthropic-prod`, starts the per-**Sandbox** **Credential Proxy** listener on `vsock.sock_5002` and **Consultation** handler on `vsock.sock_5003`, places the Firecracker child in its `cgroup v2` leaf (`memory.oom.group=1`, `PR_SET_PDEATHSIG(SIGKILL)`, `direct` seccomp Level 2 or opt-in `jailer`), and boots `vmlinux` + `initramfs` (~224 ms p50 in WSL 2) with `/dev/vda` (OCI RO `ext4`), `/dev/vdb` (scratch `ext4`), and `/dev/vdc` (**Workspace** RO `ext4`).
   - `Ready` → `Prepare` (`workspace_mode: read_only`, `egress_enabled: true`, `proxy_ca_pem`) → `Stage` (Port `5005`: `/run/input.json`, `/run/prompt.md`, `/run/runtime/mcp-config.json` registering `/opt/micro-agents/bin/ma-consult mcp`) → `Exec` (`claude` profile, `boot_ms` completes).
5. **Execution, Selective-MITM Egress & Live Logging**:
   - `claude` runs `git diff $MICRO_AGENTS_BASE_SHA...HEAD` against `/workspace` (zero network calls) and streams Anthropic API requests via `HTTPS_PROXY=http://127.0.0.1:<port>` → Port `5002` → Host **Credential Proxy**.
   - **Credential Proxy** validates `api.anthropic.com` against `anthropic-prod` + anti-SSRF dial-time IP blocklist, terminates TLS with the ephemeral per-**Sandbox** CA, substitutes `ma_sec_*` in `x-api-key` with the real **Secret** from `secrets.enc`, streams SSE zero-buffer while passively observing token usage, and asynchronously writes redacted audit rows to `telemetry/audit_YYYY-Www.db` + JSONL **Artifact**. Any attempt to send `ma_sec_*` to another host triggers `block_and_flag` (`403` + `sentinel_exfiltration` alert).
   - Port `5004` streams `stdout`/`stderr` into the live SSE fan-out bus, redacts `ma_sec_*`, parses `cli_profile` token usage, and spools up to `10 MiB` (`1 MiB` head + `9 MiB` tail) into the **Object Store**.
6. **On-Demand `sync` Consultation (`code-reviewer` → `sheriff`)**:
   - `code-reviewer` invokes MCP tool `consult_sheriff(suspect_paths, concern)`. `ma-consult` opens a direct `AF_VSOCK` stream on Port `5003` and sends `InvokeSync`.
   - Host verifies caller identity, two-layer allowlist (`code-reviewer.consults` ∩ `pr-review.steps[review].allow_consult`), `sheriff.input_schema`, acyclic `call_chain`, depth (`1 ≤ 2`), and call budgets; clamps timeout to `min(caller_hint, 3m, parent_remaining)`.
   - `code-reviewer`'s **Sandbox** stays running (idle on I/O, heartbeats active). **Sandbox Scheduler** schedules `sheriff` at `priority: consult` drawing from idle capacity + `reserved_consult_floor`, increments the ref-count on the **exact same RO `/dev/vdc` Workspace block image** (zero-copy sharing), boots `sheriff` (no MCP config since 0 consultation targets; Port `5003` denied), executes `claude` in `output_mode: stdout_json`, extracts and validates structured JSON from Port `5004` `stdout`, scrubs `ma_sec_*`, stores `output.json` in Object Store, tears down `sheriff`, and replies inline over `code-reviewer`'s Port `5003` stream.
   - If `code-reviewer`'s Port `5003` stream closes early (or `code-reviewer` is cancelled), the host immediately cascades cancellation to `sheriff`. If `sheriff` fails, `ma-consult` returns `{ status: "error", code, retryable, invocation_id }` without crashing `code-reviewer`.
7. **Harvest, Validation, Teardown & Lease Release**:
   - `code-reviewer` writes `/run/output.json` and `/run/artifacts/review-report.md` and exits `0`.
   - PID 1 reaps the process group, closes Port `5004`, sends `Exited(0)`. Host triggers Port `5005` `Harvest`, enforces wire caps (`1 MiB` output, `100 MiB`/100 files artifacts), scrubs `ma_sec_*` from `output.json`, validates against `code-reviewer.output_schema`, streams content-addressed SHA-256 blobs into `objects/runs/<flow_run_id>/<invocation_id>/...`, records metadata + 7 phase timings + final resource/LLM usage summaries in `state/runtime.db`, sends `Shutdown`, waits for VMM `exit_code=0`, removes `cgroup` + `<runtime_dir>/sandboxes/<id>/`, decrements **Workspace** ref-count, and releases the scheduler lease.
8. **Host-Only Output-Driven Action (`post-review` or `post-approval`)**:
   - Flow Engine evaluates `when` guards against the validated `steps.review.output`:
     - If `verdict` is `request_changes` or `comment`: `post-review` (`approval: auto`) binds `target` (`repo`, `pr_number`, `commit_sha`) strictly from trusted **Trigger Event** data, selects `github-write` via `credential_by_connector[event.connector]`, mints a short-lived GitHub App installation token, embeds hidden idempotency marker `<!-- micro-agents:flow_run=<id>:step=post-review -->`, and calls `vcs.pr.create_review`. On HTTP `422` for out-of-diff inline lines, the **Connector** deterministically folds unmappable comments into a formatted review-body section and records a warning. On crash recovery, the **Connector** first queries existing PR reviews for the marker before re-POSTing.
     - If `verdict == "approve"`: `post-approval` (`approval: require_human`) pauses the **Flow Run** in `waiting_approval` and emits an SSE event to CLI / Web Dashboard. A human inspects the exact host-bound target/payload and runs `micro-agents approve <action_id>` (or clicks Approve in Dashboard) — unless a new PR commit arrives first and `cancel_in_progress` cancels the stale run.
9. **Observability, CLI & Dashboard**:
   - Live `1s`–`2s` `cgroup v2` / `proc_pid_rusage` / **Credential Proxy** samples power `ObservabilityService::live_snapshot()` and Dashboard View 1 (fleet) without disk writes.
   - Completed summaries and fixed-bucket histograms flush asynchronously to `telemetry_1m_YYYY-Www.db` → `telemetry_1h.db` (Dashboard View 6 + low-cardinality Prometheus `/metrics` on `:9090`), while `inspect_flow_run(id)` serves the DAG + **Consultation** tree + 7-phase timings + `audit_YYYY-Www.db` egress audit + **Artifact** downloads (`Content-Disposition: attachment`, strict CSP, `1 MiB` safe preview cap) over the authenticated Operator API (`runtime.sock` / `:8080`).

---

## 5. Cross-Component Failure, Cancellation & Recovery Matrix

| Scenario | Canonical `(failure_class, failure_code)` | Retries / Circuit Breaker | Port `5005` Harvest | Logs & **Diagnostic Bundle** | Downstream Effect |
| --- | --- | --- | --- | --- | --- |
| OCI pull / `git fetch` transient error | `(connector, workspace_prep_failed)` / `(infra, image_prep_failed)` | Consumes `max_infra_retries`; **never** trips VMM `spawn_breaker` | N/A (pre-boot) | Host error recorded on **Invocation** | Step retries per `retries:`; else fails **Flow Run** |
| VMM crash / `boot_timeout` / `heartbeat_timeout` | `(infra, boot_timeout)` / `(infra, vmm_crashed)` / `(infra, heartbeat_timeout)` | Consumes `max_infra_retries`; consecutive boot faults trip `spawn_breaker` | Skipped (guest unreachable) | Host VMM console tail + **Diagnostic Bundle** | Step retries per `retries:` after breaker/backoff |
| `cgroup` memory limit OOM | `(resource, oom_killed)` | Step retry policy only (not infra retry; no breaker) | Skipped | Port `5004` logs + `cgroup` OOM counter in **Diagnostic Bundle** | Non-fatal error if **Consultation**; step retry/fail if root |
| CLI non-zero exit or `execution_timeout` | `(agent, non_zero_exit)` / `(resource, execution_timeout)` | Step retry policy (`retries: 0` default on **Consultations**) | Bounded `5s` best-effort `partial: true` diagnostic harvest | Port `5004` logs + **Diagnostic Bundle**; `/run/output.json` **never** trusted | Cancels attempt's in-flight `async` children before retry |
| Missing/invalid `output.json` or quota exceeded | `(agent, invalid_output)` / `(resource, artifact_quota_exceeded)` | Step retry policy | Aborted on wire cap | Port `5004` logs + validation error in **Diagnostic Bundle** | Never passed to downstream steps or **Actions** |
| **Sentinel Token** sent to unauthorized host | `(policy, sentinel_exfiltration)` | Never retried | Default `block_and_flag` continues; `terminate_sandbox` skips | High-severity `sentinel_exfiltration` alert + `audit_YYYY-Www.db` row | Blocks request (`403`) or terminates **Sandbox** |
| Superseding PR push (`cancel_in_progress`) | `(cancelled, superseded)` | Never retried | **Skipped** (immediate reclamation) | Finalizes already-streamed Port `5004` logs + **Diagnostic Bundle** | Tears down active **Sandboxes** + **Consultations**; cancels `waiting_approval` **Actions** (`409` on late approve) |
| `vcs.pr.create_review` HTTP `422` out-of-diff line | N/A (degraded success with warning) | No retry needed | N/A | Action audit records degraded comment count | Unmappable inline comments appended to review body |
| Daemon `SIGTERM` during active run | `(infra, daemon_interrupted)` | Restart recovery resumes/re-queues per policy | Skipped after `shutdown_drain_timeout` | Finalized logs + `interrupted` state in `runtime.db` | Startup orphan reaper sweeps stale cgroups/dirs; **Action** recovery checks idempotency marker before re-POST |

---

## 6. Cross-ADR Reconciliation Notes

Targeted consistency errata aligned alongside this specification:

- **ADR-0003**: Clarified Linux Firecracker defaults to unprivileged `direct` isolation with `jailer` as opt-in hardened VPS mode (matching ADR-0009).
- **ADR-0004**: Clarified cached RO OCI rootfs block images default to `ext4` to match stock upstream Firecracker CI kernels (`vmlinux-6.1.155`, validated in the WSL 2 prototype) without custom kernel builds, and added `/run/runtime/` for host CLI-profile staged config files.
- **ADR-0005**: Replaced stale `podman`-vs-`oci` backfilling phrasing with mixed small/large **Sandbox** resource sizes (matching ADR-0004's deferral of nested `podman` to V2), clarified pre-reservation prep faults stay separate from VMM `spawn_breaker`, and aligned `cancelled` teardown with ADR-0010 (skip Port `5005` artifact harvest; keep Port `5004` logs + **Diagnostic Bundle**).
- **ADR-0008**: Expanded **Invocation** lifecycle phase timings from 6 to **7** by adding `workspace_prep_ms` alongside `image_prep_ms`.
- **ADR-0009**: Added `<runtime_dir>/workspaces/` (from ADR-0010), noted canonical `/webhooks/v1/{trigger}` and `/api/v1/triggers/{name}/events` routes supersede the earlier `/v1/triggers/<id>/events` sketch, added host-side `[credentials.*]` **Credential Profiles** to `runtime.toml`, and added `mke2fs`/`git`/WSL 2 KVM & DrvFs checks to `micro-agents doctor`.
- **`GLOSSARY.md`**: Added **Credential Profile** and sharpened **Secret** to distinguish raw key material from typed host-side auth/host/header bindings.
