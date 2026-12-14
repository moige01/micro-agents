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
| **Jail Broker** | Minimal privileged host helper forked at startup when `jailer` isolation is enabled, owning chroot setup, jailed VMM execution, and teardown while the **Runtime** stays unprivileged. | — | root daemon, setuid helper, privileged monitor |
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
| **Observability** | `[listeners.observability]` (`http_bind`) | Only `/healthz`, `/readyz`, `/metrics` (everything else returns `404`) | Read-only monitoring surface; no control or mutation endpoints. Failure details are logged, not returned. |

Every TCP listener applies the same connection limits: a TLS handshake must finish within `10s`, a complete request head (including the idle gap between keep-alive requests) must arrive within `30s`, at most `1024` connections are served at once (further clients wait in the accept backlog), and on shutdown in-flight requests get `5s` to finish before their connections are closed. The Webhook Ingress answers runtime failures with a fixed `"internal error"` detail and logs the cause.

### Canonical `<runtime_dir>` Directory Layout

Default is `$HOME/.micro-agents` (falling back to `.micro-agents` when `HOME` is unset; typical production: `/var/lib/micro-agents`). Created by `micro-agents init`:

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

### OCI Image Preparation (`images/`)

- **Platform**: from a multi-platform index the host picks `linux/amd64` on x86-64 hosts and `linux/arm64` on aarch64 hosts; an index without that platform fails `image_prep_failed` and lists the platforms it does offer.
- **Bounded pulls**: manifests are capped at `4 MiB`; layer blobs stream to disk with their digest verified, and every byte (blobs, unpacked files, hardlink copies) counts toward the image size cap. At most `4` pulls run at once by default, and concurrent requests for one digest share a single pull.
- **Safe unpacking**: layer extraction never follows a symlink below the rootfs (entries, whiteouts and hardlink sources alike), rejects whiteouts whose target name is empty, `.` or `..`, preserves absolute symlinks as links, and applies tar file modes with setuid, setgid and sticky bits stripped (owner read always kept).
- **ext4 sizing**: the `mke2fs` image reserves a `4 KiB` block per entry plus `25 %` slack and sets the inode count to the entry count, so trees of many small files fit.

---

## 4. VMM Backends & Sandbox Lifecycle

### Supported VMM Backends (`vmm.backend`)

| Backend | Platform | How It Works | Expected Assets in `<runtime_dir>/assets/` |
| --- | --- | --- | --- |
| **`firecracker`** | Linux & WSL 2 (Tier 1) | Spawns one pinned Firecracker (`v1.10.1`) KVM process per **Sandbox** inside a delegated `cgroup v2` leaf (`memory.oom.group=1`) with default strict seccomp and `PR_SET_PDEATHSIG(SIGKILL)`. Supports `isolation_mode = "direct"` (rootless default) or `"jailer"` (hardened chroot/UID for Linux VPS). | `firecracker`, `vmlinux`, `initramfs.cpio.gz` (plus `jailer` for `jailer` mode). |
| **`vz`** | macOS (Tier 2) | Uses Apple `Virtualization.framework` via dedicated `micro-agents-vz-helper` signed with `com.apple.security.virtualization`, parent-death watchdog, and `VZVirtioSocketDevice` Unix socket bridging. On `SIGTERM`/`SIGINT` the helper asks the guest to stop and forces the stop after `2s`; on parent death it forces the stop immediately. | `micro-agents-vz-helper`, `vmlinux`, `initramfs.cpio.gz`. |
| **`fake`** | Unix (Linux / WSL 2 / macOS) | In-process simulated backend requiring no hypervisor. Default in `micro-agents dev` for fast local testing of **Flows** and manifests. | None. |

Both real backends create the sparse `ext4` scratch disk with `mke2fs` (e2fsprogs) at spawn; it must be on `PATH` (Homebrew `e2fsprogs` paths are also searched on macOS).

### Firecracker `jailer` Mode (`isolation_mode = "jailer"`)

`jailer` chroots Firecracker into `<chroot_base_dir>/firecracker/<id>/root` (`<id>` is the Sandbox ID with `_` replaced by `-`) and drops it to a distinct per-**Sandbox** numeric `uid = gid` from `[vmm.jailer]` (`60000..=64999` by default, never `0` or `daemon_user` UID). The **Runtime** itself stays completely unprivileged via an in-binary **Jail Broker**:

- **Early synchronous fork & immediate drop**: `micro-agents daemon` starts as `root` (under the `systemd`-confined unit emitted by `micro-agents init --service --isolation-mode jailer`) only long enough to fork the **Jail Broker** over a private `socketpair` before Tokio, SQLite, network listeners, or untrusted parsers initialize, then immediately drops the **Runtime** to `vmm.jailer.daemon_user:daemon_group` (default `micro-agents`), clears all Linux capabilities, and sets `PR_SET_NO_NEW_PRIVS`. Starting `daemon` as `root` in `direct` mode, or unprivileged in `jailer` mode, fails fast.
- **Zero-parser broker & `SCM_RIGHTS` FD passing**: the **Jail Broker** runs no network listeners, no external parsers, and no child tools (`git`, `mke2fs`, OCI unpackers). It validates canonical `SandboxId` syntax on every RPC, pins host source directories (`assets/`, `images/`, `workspaces/`, `sandboxes/`) at startup with `O_NOFOLLOW` regular-file checks when staging read-only inputs (`/vmlinux`, `/initramfs`, `/rootfs.ext4`, `/workspace.ext4`), and keeps `<chroot_root>` `0700` inaccessible to the **Runtime** and sibling **Sandboxes**.
- **Unprivileged disk/log creation & pre-bound sockets**: `mke2fs` formats `scratch.ext4` and the **Runtime** creates `console.log` unprivileged, passing open descriptors to the **Jail Broker**; the broker returns pre-bound `vsock` listener FDs (`/run/vsock.sock_<port>`) and Firecracker API `UnixStream` connections via `SCM_RIGHTS`.
- **Lifetime binding & orphan reaping**: `socketpair` EOF when the **Runtime** exits or crashes causes the **Jail Broker** to immediately `SIGKILL` all live jailed VMMs it spawned, remove their jails and `jailer` cgroups, release their UIDs, and exit (superseding the per-VMM `pidfd_open` watchdog for `jailer` mode). `destroy` and `reap_orphans` confine cleanup strictly to `<chroot_base>/<exec>/sbx-*` and `<cgroup_v2_mount>/<parent>/sbx-*` excluding live broker-tracked **Sandboxes**.

Every Firecracker API request (connect, each boot-plan `PUT`, `SendCtrlAltDel` on stop) is bounded by `5s`.

### The 5 `virtio-vsock` Ports (Strictly Guest → Host)

Before booting the microVM, the host pre-binds `<sandbox_dir>/vsock.sock_5001`..`_5005`. All CBOR frames are length-prefixed (`u32` big-endian) with strict limits:

| Port | Subsystem | Frame Cap | Purpose |
| ---: | --- | --- | --- |
| **`5001`** | **Control & Heartbeats** | `1 MiB` | Lifecycle state machine: `Ready → Prepare → Prepared → Stage → Staged → Exec → Heartbeat / Cancel → Exited → Harvest → Harvested → Shutdown`. |
| **`5002`** | **Credential Proxy** | Raw TCP stream | Outbound HTTP/HTTPS tunnel (1:1 per connection from guest loopback proxy). Immediately rejected if the **Sandbox** is air-gapped. |
| **`5003`** | **Consultation RPC** | `4 MiB` | Used by `/opt/micro-agents/bin/ma-consult` for `ListTargets`, `InvokeSync`, `InvokeAsync`, `Cancel`, `FetchArtifact`. Rejected if no consultation targets are authorized. |
| **`5004`** | **Log Streaming** | `256 KiB` | Opened before `Exec`. Streams `stdout`/`stderr` to live SSE, redacts `ma_sec_*` and bound raw secrets (including ones split across frames), spools to Object Store (`1 MiB` head + `9 MiB` tail), and feeds the `cli_profile` parser. The scheduler's in-memory capture keeps at most a `2 MiB` stdout tail and a `10 MiB` combined log tail. |
| **`5005`** | **Staging & Harvest** | `512 KiB` (`256 KiB` chunks) | Connected on demand during `Stage` (downloads `/run/*`) and `Harvest` (uploads `/run/output.json` and `/run/artifacts/*`). |

### Guest Supervisor (PID 1) Sequence

1. **Boot & Overlay**: kernel boots `initramfs` with **Guest Supervisor** as PID 1, overlays `/dev/vda` (OCI rootfs `ext4` RO) + `/dev/vdb` (scratch `ext4` RW) onto `/mnt/merged` with `nosuid,nodev` (setuid binaries and device nodes in the image grant nothing), mounts `/opt/micro-agents/bin` (containing `ma-consult`) RO (`0555`), and sends `Ready` on port `5001`.
2. **`Prepare`**: rejects `agent_uid = 0` or `agent_gid = 0` with `security_violation`, then mounts `/dev/vdc` (**Workspace**) at `/workspace` as `MS_RDONLY` (`read_only`) or overlay over scratch (`read_write`). When `egress_enabled = true`, installs the ephemeral proxy CA at `/etc/micro-agents/proxy-ca.pem` (and overlay CA bundle) and starts a loopback proxy `127.0.0.1:<port>` forwarding to port `5002`.
3. **`Stage`**: connects to port `5005` and streams each staged file straight to scratch (never buffered in guest RAM). A file missing from the `StageManifest`, or whose size, SHA-256 or `read_only` flag differs from its manifest entry, is a `security_violation`. Verified input/runtime files are mounted read-only (`MS_RDONLY,NOSUID,NODEV,NOEXEC`, `0440`).
4. **`Exec`**: opens port `5004`, runs `chroot("/mnt/merged")`, `setsid()`, drops privileges to `agent_uid:agent_gid`, sets `PR_SET_NO_NEW_PRIVS`, and launches the agent CLI with environment precedence `Runtime > manifest > OCI`, emitting periodic `Heartbeat` frames on `5001`.
5. **`Exited` & `Harvest`**: on exit (or after `Cancel`: `SIGTERM` to `-pgid` → `teardown_grace` → `SIGKILL`), PID 1 `SIGKILL`s every remaining guest process (including descendants that left the process group with `setsid`) and reaps them all, closes `5004`, and sends `Exited`:
   - Exit `0`: host runs `Harvest` on `5005` using safe traversal (`openat` + `O_NOFOLLOW | O_CLOEXEC`, regular files only, max depth 8).
   - The host accepts only `output.json` and `artifacts/*` paths, rejects a file that sends more bytes than it declared or whose SHA-256 differs from the guest's `FileEnd` digest, and stops a harvest still running after `30s` (the guest stops starting new files after `5s`).
   - Failure / timeout: bounded `5s` diagnostic harvest; `/run/output.json` is never trusted.
   - Cancellation / VMM crash / OOM: skips `Harvest`; preserves port `5004` logs and `Diagnostic Bundle`.
6. **`Shutdown`**: PID 1 syncs, unmounts, and cleanly powers off the microVM (`exit_code = 0`); a failed `reboot` is reported as an error. Host cleans up cgroup, Sandbox temp dir, Workspace snapshot refcount, and Scheduler lease.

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
