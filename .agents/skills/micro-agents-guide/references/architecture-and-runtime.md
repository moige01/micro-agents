# Architecture, Glossary, Runtime & Sandbox Lifecycle

## 1. High-Level Architecture & Data Flow

`micro-agents` is an event-driven execution and orchestration platform for running isolated, specialized coding agents on demand inside ephemeral microVMs.

```text
External Event (GitHub / GitLab / HTTP / Cron / CLI)
   │
   ▼
Trigger + Connector  ──►  Normalized Trigger Event (deduplicated in SQLite)
   │
   ▼
Flow Engine (DAG)    ──►  Flow Run pinned to active BundleDigest
   │
   ├─► `invocation` step ──► Sandbox Scheduler ──► Ephemeral microVM (Sandbox)
   │                              │                   ├─ /workspace (host-prepared ext4 RO/RW block)
   │                              │                   ├─ Port 5001: Control/Heartbeats (Guest Supervisor)
   │                              │                   ├─ Port 5002: Credential Proxy (Egress Policy + Sentinel)
   │                              │                   ├─ Port 5003: Consultations (`ma-consult` / MCP)
   │                              │                   ├─ Port 5004: Live logs + LLM metrics
   │                              │                   └─ Port 5005: `/run/*` Staging & Artifact Harvest
   │
   └─► `action` step     ──► Executed ONLY on the Host (auto / require_human / dry_run)
```

### Core Design Principles

- **Strong per-invocation isolation**: every **Micro Agent** **Invocation** runs inside its own ephemeral **Sandbox** with no network interface (`virtio-net` disabled). All guest-host traffic flows over 5 `virtio-vsock` ports strictly initiated **Guest → Host**.
- **Host-only Actions**: agents inside a **Sandbox** never perform external side effects directly (such as approving a PR). They emit JSON validated against `output_schema`, and the **Runtime** executes the **Action** on the host binding `target` exclusively to the trusted **Trigger Event** context.
- **Secrets outside manifests and Sandboxes**: raw **Secrets** live exclusively on the host (`secrets.enc` or `env_file`). The **Sandbox** receives **Sentinel Tokens** (`ma_sec_*`) that the **Credential Proxy** substitutes in flight only toward authorized hosts.
- **Single binary**: one `micro-agents` executable serves as operator CLI, production `daemon`, local `dev` environment, and embedded Web Dashboard server.

---

## 2. Canonical Glossary & ID Prefixes

Always use these canonical terms (avoid colloquial synonyms in parentheses):

| Term | Definition | ID Prefix | Avoid |
| --- | --- | --- | --- |
| **Micro Agent** | Reusable, semver-versioned definition of a specialized coding agent (image, resources, CLI profile, policies, schemas, prompt). | — | worker, bot, agent service |
| **Sandbox** | Ephemeral, isolated microVM environment created for a single **Invocation** and destroyed on completion. | `sbx_<ULID>` | container, VM, instance |
| **Trigger** | External or internal event source that initiates one or more **Flows**. | — | listener, hook, event source |
| **Connector** | Built-in **Runtime** integration for an external system (`github`, `gitlab`, `http`, `cron`) that ingests **Trigger Events** or executes **Actions**. | — | adapter, plugin, provider |
| **Trigger Event** | Normalized, deduplicated record emitted by a **Trigger** carrying an idempotency key. | `evt_<ULID>` | webhook payload, message |
| **Flow** | Declarative DAG specification connecting **Triggers** to **Invocations** and **Actions**. | — | pipeline, workflow, job |
| **Flow Run** | Single execution instance of a **Flow** pinned to an immutable **BundleDigest**. | `run_<ULID>` | job, pipeline run |
| **Invocation** | Single execution of a **Micro Agent** inside its own **Sandbox** (either a **Flow** step or a **Consultation**). | `inv_<ULID>` | task, call, sub-agent |
| **Consultation** | On-demand **Invocation** of another **Micro Agent** requested by a running **Micro Agent** through the **Runtime** (`sync` or `async`). | `inv_<ULID>` | sub-agent call, RPC call |
| **Action** | Trusted, host-executed external side effect driven by validated **Invocation** outputs under approval policy. | `act_<ULID>` | sink, tool call, hook |
| **Artifact** | Immutable, content-addressed file/blob produced by an **Invocation** and harvested by the **Runtime**. | `art_<ULID>` | attachment, output file |
| **Guest Supervisor** | Minimal PID 1 process inside every **Sandbox** managing mounts, loopback proxy, staging, `Exec`, heartbeats, and harvest. | — | guest agent, sidecar |
| **Credential Proxy** | Host-side boundary per **Sandbox** mediating outbound HTTP/HTTPS, enforcing **Egress Policy**, and injecting **Secrets**. | — | MITM server, forwarder |
| **Egress Policy** | Effective default-deny outbound network rules applied to an **Invocation** (allowed hosts, L7 read-only constraints, quotas). | — | firewall rules, ACL |
| **Secret** | Raw sensitive credential stored and managed exclusively on the host outside manifests and **Sandboxes**. | — | API key, env var, token |
| **Credential Profile** | Named host-side auth binding in `runtime.toml` pairing **Secrets** with auth scheme, allowed hosts, and injection placement. | — | auth config, secret binding |
| **Sentinel Token** | Opaque per-**Invocation** placeholder (`ma_sec_*`) injected in place of a real **Secret** for host-locked substitution and exfiltration detection. | — | dummy key, fake token |
| **Diagnostic Bundle** | Bounded failure record captured on abnormal **Invocation** exit (failure class/code, OOM peak, VMM console tail, redacted logs, proxy denials, `PhaseTimings`). | — | crash dump, debug archive |
| **Workspace** | Isolated read-only or ephemeral copy-on-write snapshot of a git repo or local path mounted at `/workspace`. | — | repo mount, checkout dir |
| **Alert** | Operational or security alert persisted by the **Runtime**. | `alt_<ULID>` | — |
| **Dead Letter** | Authenticated **Trigger** payload that failed validation/normalization and landed in the DLQ. | `dlq_<ULID>` | — |
| **BundleDigest** | Deterministic SHA-256 digest of a complete manifest bundle. | `sha256:<64hex>` | — |

---

## 3. Runtime & `<runtime_dir>` Layout

The **Runtime** runs as `micro-agents daemon` (production) or `micro-agents dev` (local development).

### Three Isolated Trust-Boundary Listeners

| Listener | Config Section | Exposed Surface | Security Controls |
| --- | --- | --- | --- |
| **Operator Control API** | `[listeners.operator]` (`uds_path`, optional `http_bind`) | `/api/v1/*`, OpenAPI, embedded Web Dashboard SPA; `/_local/reload` on UDS only | Local UDS (`0600`/`0660`). Non-loopback HTTP requires **RBAC tokens + TLS** (or `trust_proxy_tls = true`), anti-CSRF `Host`/`Origin` checks, and `HttpOnly; SameSite=Strict` cookies. Never accepts raw secret writes over HTTP. |
| **Webhook Ingress** | `[listeners.webhooks]` (`http_bind`) | Only `POST /webhooks/v1/{trigger}` (everything else returns `404`) | Constant-time HMAC/token verification, `1 MiB` body cap, 5-minute anti-replay window, repository allowlist. |
| **Observability** | `[listeners.observability]` (`http_bind`) | Only `/healthz`, `/readyz`, `/metrics` (everything else returns `404`) | Read-only monitoring surface; no control or mutation endpoints. |

### Canonical `<runtime_dir>` Directory Layout

Default is `.micro-agents` (typical production: `/var/lib/micro-agents`; local Linux/WSL 2: `~/.local/share/micro-agents`). Created by `micro-agents init`:

```text
<runtime_dir>/
├── state/
│   └── runtime.db                     # SQLite WAL: Trigger Events, Flow Runs, Invocations, Actions, leases, cursors, DLQ
├── telemetry/
│   ├── audit_YYYY-Www.db              # Weekly Credential Proxy egress audit & alerts (30d TTL)
│   ├── telemetry_1m_YYYY-Www.db       # Weekly 1-minute rollups/histograms (7d TTL)
│   └── telemetry_1h.db                # 1-hour rollups (90d TTL)
├── objects/                           # Default local Object Store (file://): bundles, Artifacts, logs, Diagnostic Bundles
├── images/                            # Cached OCI rootfs RO ext4 images (<sha256>.ext4)
├── workspaces/
│   ├── mirrors/<repo_hash>.git/       # Persistent bare git mirrors (LRU cache)
│   └── snapshots/<snapshot_key>.ext4  # Immutable RO ext4 Workspace snapshots with normalized UID (LRU + TTL)
├── sandboxes/<sandbox_id>/            # Ephemeral per-Sandbox directory (scratch.ext4, firecracker.sock, vsock.sock_5001..5005)
├── assets/                            # SHA-256 verified assets: vmlinux, initramfs.cpio.gz, firecracker/jailer or vz-helper, checksums.json
├── secrets.enc                        # AES-256-GCM encrypted secrets store (0600, live-reloaded)
└── run/
    └── runtime.sock                   # Operator API Unix Domain Socket
```

### Startup Guards & Live Reload

- **WSL 2 DrvFs guard**: the **Runtime** refuses to start if `<runtime_dir>` points to `/mnt/<drive>/...` under WSL 2 because SQLite WAL and `ext4` block images require a native Linux filesystem.
- **KVM / Virtualization guard**: `firecracker` requires R/W access to `/dev/kvm`; `vz` verifies `micro-agents-vz-helper` and its `com.apple.security.virtualization` entitlement.
- **Live reload (`SIGHUP` or UDS `/_local/reload`)**: reloads `secrets.enc`/`env_file` and TLS certs (`tls_cert_file` / `tls_key_file`) in place without restarting listeners or interrupting running **Sandboxes**.
- **Restart vs bundle publish**: modifying `runtime.toml` requires restarting the daemon; manifest updates are applied live via `micro-agents publish`.

---

## 4. VMM Backends & Sandbox Lifecycle

### Supported VMM Backends (`vmm.backend`)

| Backend | Platform | How It Works | Expected Assets in `<runtime_dir>/assets/` |
| --- | --- | --- | --- |
| **`firecracker`** | Linux & WSL 2 (Tier 1) | Spawns one pinned Firecracker (`v1.10.1`) KVM process per **Sandbox** inside a delegated `cgroup v2` leaf (`memory.oom.group=1`) with default strict seccomp and `PR_SET_PDEATHSIG(SIGKILL)`. Supports `isolation_mode = "direct"` (rootless default) or `"jailer"` (hardened chroot/UID for Linux VPS). | `firecracker`, `vmlinux`, `initramfs.cpio.gz` (plus `jailer` for `jailer` mode). |
| **`vz`** | macOS (Tier 2) | Uses Apple `Virtualization.framework` via dedicated `micro-agents-vz-helper` signed with `com.apple.security.virtualization`, parent-death watchdog, and `VZVirtioSocketDevice` Unix socket bridging. | `micro-agents-vz-helper`, `vmlinux`, `initramfs.cpio.gz`. |
| **`fake`** | Any OS (Linux / macOS / Windows) | In-process simulated backend requiring no hypervisor. Default in `micro-agents dev` for fast local testing of **Flows** and manifests. | None. |

### The 5 `virtio-vsock` Ports (Strictly Guest → Host)

Before booting the microVM, the host pre-binds `<sandbox_dir>/vsock.sock_5001`..`_5005`. All CBOR frames are length-prefixed (`u32` big-endian) with strict limits:

| Port | Subsystem | Frame Cap | Purpose |
| ---: | --- | --- | --- |
| **`5001`** | **Control & Heartbeats** | `1 MiB` | Lifecycle state machine: `Ready → Prepare → Prepared → Stage → Staged → Exec → Heartbeat / Cancel → Exited → Harvest → Harvested → Shutdown`. |
| **`5002`** | **Credential Proxy** | Raw TCP stream | Outbound HTTP/HTTPS tunnel (1:1 per connection from guest loopback proxy). Immediately rejected if the **Sandbox** is air-gapped. |
| **`5003`** | **Consultation RPC** | `4 MiB` | Used by `/opt/micro-agents/bin/ma-consult` for `ListTargets`, `InvokeSync`, `InvokeAsync`, `Cancel`, `FetchArtifact`. Rejected if no consultation targets are authorized. |
| **`5004`** | **Log Streaming** | `256 KiB` | Opened before `Exec`. Streams `stdout`/`stderr` to live SSE, redacts `ma_sec_*`, spools to Object Store (`1 MiB` head + `9 MiB` tail), and feeds the `cli_profile` parser. |
| **`5005`** | **Staging & Harvest** | `512 KiB` (`256 KiB` chunks) | Connected on demand during `Stage` (downloads `/run/*`) and `Harvest` (uploads `/run/output.json` and `/run/artifacts/*`). |

### Guest Supervisor (PID 1) Sequence

1. **Boot & Overlay**: kernel boots `initramfs` with **Guest Supervisor** as PID 1, overlays `/dev/vda` (OCI rootfs `ext4` RO) + `/dev/vdb` (scratch `ext4` RW) onto `/mnt/merged`, mounts `/opt/micro-agents/bin` (containing `ma-consult`) RO (`0555`), and sends `Ready` on port `5001`.
2. **`Prepare`**: mounts `/dev/vdc` (**Workspace**) at `/workspace` as `MS_RDONLY` (`read_only`) or overlay over scratch (`read_write`). When `egress_enabled = true`, installs the ephemeral proxy CA at `/etc/micro-agents/proxy-ca.pem` (and overlay CA bundle) and starts a loopback proxy `127.0.0.1:<port>` forwarding to port `5002`.
3. **`Stage`**: connects to port `5005`, downloads staged files to scratch, verifies SHA-256 digests, and mounts input/runtime files read-only (`MS_RDONLY,NOSUID,NODEV,NOEXEC`, `0440`).
4. **`Exec`**: opens port `5004`, runs `chroot("/mnt/merged")`, `setsid()`, drops privileges to `agent_uid:agent_gid`, and launches the agent CLI with environment precedence `Runtime > manifest > OCI`, emitting periodic `Heartbeat` frames on `5001`.
5. **`Exited` & `Harvest`**: on exit (or after `Cancel`: `SIGTERM` to `-pgid` → `teardown_grace` → `SIGKILL`), PID 1 reaps the process group, closes `5004`, and sends `Exited`:
   - Exit `0`: host runs `Harvest` on `5005` using safe traversal (`openat` + `O_NOFOLLOW | O_CLOEXEC`, regular files only, max depth 8).
   - Failure / timeout: bounded `5s` diagnostic harvest; `/run/output.json` is never trusted.
   - Cancellation / VMM crash / OOM: skips `Harvest`; preserves port `5004` logs and `Diagnostic Bundle`.
6. **`Shutdown`**: PID 1 syncs, unmounts, and cleanly powers off the microVM (`exit_code = 0`). Host cleans up cgroup, Sandbox temp dir, Workspace snapshot refcount, and Scheduler lease.

### `/run/` Contract Inside Every Sandbox

| Path | Mode / Mount | Quota | Purpose |
| --- | --- | --- | --- |
| `/run/input.json` | RO (`0440`, `noexec`) | `≤ 1 MiB` | Input JSON validated against `input_schema`. |
| `/run/prompt.md` | RO (`0440`, `noexec`) | `≤ 1 MiB` | Rendered MiniJinja prompt. |
| `/run/inputs/*` | RO (`0440`, `noexec`) | `≤ 64 MiB`, `≤ 64` files (`≤ 32 MiB`/file) | Upstream **Artifacts** or `--attach` files from a **Consultation**. |
| `/run/runtime/*` | RO (`0440`, `noexec`) | Host-generated | CLI profile support files (`mcp-config.json`, `output-schema.json`). |
| `/run/output.json` | RW (scratch) | `≤ 1 MiB` | Structured output for `output_mode: file`. |
| `/run/artifacts/*` | RW (scratch) | `≤ 100 MiB`, `≤ 100` files (`≤ 50 MiB`/file) | **Artifacts** produced by the agent and harvested to Object Store. |
| `/run/consultations/<id>/artifacts/*` | RW (scratch) | On demand | **Artifacts** fetched from a consulted agent via `ma-consult fetch`. |
