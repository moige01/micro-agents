# 1. System Architecture & Trust Boundaries

Covers the single-host V1 **Runtime** (`micro-agents`), its three separated listeners, embedded SQLite + pluggable **Object Store** split, compiled-in **Connectors**, per-OS `SandboxBackend` VMM child processes, **Credential Proxy**, **Credential Profiles** & **Secrets**, and Operator CLI / Web Dashboard surfaces. Every component uses canonical terminology from [`GLOSSARY.md`](../../../GLOSSARY.md).

**Authoritative references:** [ADR-0002](../../adr/0002-sqlite-and-object-store-storage-split.md), [ADR-0003](../../adr/0003-per-os-vmm-backends-and-sandbox-abstraction.md), [ADR-0006](../../adr/0006-vsock-egress-and-host-credential-proxy.md), [ADR-0008](../../adr/0008-time-partitioned-sqlite-telemetry-and-observability-engine.md), [ADR-0009](../../adr/0009-single-binary-runtime-three-listener-api-and-embedded-dashboard.md), [`v1-reference-scenario.md`](../v1-reference-scenario.md).

---

## 1A. Trust Boundaries & Execution Topology

High-level view of the four trust zones from external **Triggers** and operators across the trusted host **Runtime** into an isolated, zero-`virtio-net` **Sandbox**.

```mermaid
flowchart LR
    subgraph ZoneExt["Untrusted External Systems"]
        direction TB
        VCS["GitHub / GitLab\nTriggers, Git Repos &\nAction Targets"]
        LLM["LLM & Allowed HTTPS APIs\n(e.g., api.anthropic.com)"]
        OCI["OCI Registry\n(@sha256 Micro Agent Images)"]
    end

    subgraph ZoneOp["Operator Surface"]
        direction TB
        CLI["Operator CLI\nmicro-agents (UDS / HTTPS)"]
        Dash["Web Dashboard\nEmbedded React/Vite UI"]
    end

    subgraph ZoneHost["Trusted Host — Runtime (Unprivileged OS User)"]
        direction TB
        Conn["Connectors & Flow Engine\nTrigger Events -> Flow Runs ->\nHost-Only Actions"]
        Creds["Credential Profiles & Secrets\nruntime.toml + SecretProvider\n(Never Enter Sandboxes)"]
        Sched["Sandbox Scheduler &\nLifecycle Manager\nBudgets, Consultation RPC,\nWorkspace & Artifact Staging"]
        Proxy["Credential Proxy\nEgress Policy, Anti-SSRF,\nSelective MITM & Sentinel Swap"]
        VMM["SandboxBackend (1:1 VMM Child)\nLinux/WSL 2: Firecracker\nmacOS: Virtualization.framework"]
    end

    subgraph ZoneGuest["Untrusted Sandbox (Zero virtio-net NIC, Loopback lo Only)"]
        direction TB
        Sup["Guest Supervisor (PID 1)\noverlayfs, RO /run Mounts &\nLoopback Egress Listener"]
        Agent["Micro Agent (Unprivileged CLI)\nHolds Sentinel Tokens (ma_sec_*) Only"]
        Consult["Consultation Helper\n/opt/micro-agents/bin/ma-consult\n(MCP stdio + CLI)"]
        Disks["virtio-blk Disks\n/dev/vda RO OCI Rootfs\n/dev/vdb RW Scratch\n/dev/vdc RO Workspace"]
    end

    %% External & Operator -> Runtime
    VCS <-->|"Trigger Webhooks / Poll &\nHost-Only Actions"| Conn
    CLI & Dash -->|"Operator API\n(REST JSON + SSE)"| Conn
    OCI -->|"Single-Flight Pull"| Sched

    %% Inside Runtime
    Conn -->|"Schedule Invocations"| Sched
    Creds -->|"Host Auth"| Conn
    Creds -->|"Real Secrets"| Proxy
    Proxy -->|"Filtered HTTPS\n(Host DNS + Anti-SSRF)"| LLM
    Sched -->|"Spawn & Reap"| VMM

    %% Runtime <-> Sandbox (Block + 5 Guest->Host vsock ports)
    VMM <-->|"virtio-blk\n(No virtio-fs)"| Disks
    Sup -->|"vsock 5001 Control\n5004 Logs · 5005 /run"| Sched
    Sup -->|"vsock 5002 Egress"| Proxy
    Consult -->|"vsock 5003 Consultation"| Sched

    %% Inside Sandbox
    Agent -->|"HTTPS_PROXY=127.0.0.1"| Sup
    Agent -->|"MCP / CLI"| Consult

    classDef ext fill:#fef3c7,stroke:#d97706,color:#1f2937
    classDef op fill:#e0f2fe,stroke:#0284c7,color:#1f2937
    classDef host fill:#dcfce7,stroke:#16a34a,color:#1f2937
    classDef guest fill:#fee2e2,stroke:#dc2626,color:#1f2937

    class VCS,LLM,OCI ext
    class CLI,Dash op
    class Conn,Creds,Sched,Proxy,VMM host
    class Sup,Agent,Consult,Disks guest
```

---

## 1B. Runtime Listeners, Internal Subsystems & Storage Split

Zoomed view inside the single-binary `micro-agents` **Runtime**, showing the three isolated network/IPC listeners and the `<runtime_dir>` storage boundaries.

```mermaid
flowchart LR
    subgraph Listeners["Three Separated Listeners (ADR-0009)"]
        direction TB
        L1["1. Operator Control API\nUDS runtime.sock (SO_PEERCRED)\n+ Opt-In Auth HTTP :8080\n(Zero HTTP Secret Writes)"]
        L2["2. Webhook Ingress\nOpt-In HTTP :8081\nONLY /webhooks/v1/{trigger}\n(HMAC / Token Verified)"]
        L3["3. Observability & Health\nLoopback 127.0.0.1:9090\nONLY /metrics, /healthz, /readyz"]
    end

    subgraph Subsystems["Runtime Subsystems (Single Rust Binary)"]
        direction TB
        SConn["Connectors\nGitHub · GitLab · HTTP · Cron"]
        SFlow["Flow Engine\nTrigger Event Dedup, CEL + MiniJinja,\nDAG, Approval Gates & Actions"]
        SSched["Sandbox Scheduler & Lifecycle\nBurst Budgets, Consult Floor,\nCLI Profiles & VMM Control"]
        SProxy["Credential Proxy\nEgress Policy, Ephemeral CA &\nSentinel Token Substitution"]
        SSec["Credential Profiles & Secrets\nSecretProvider + Token Minters"]
        SObs["ObservabilityService\n1s-2s Live Ring Buffer,\nLog SSE Bus & OTLP Export"]
    end

    subgraph Storage["Local Storage ({runtime_dir})"]
        direction TB
        DBState[("Transactional State\nstate/runtime.db (SQLite WAL)\nTrigger Events, Flow Runs,\nInvocations, Leases, Cursors")]
        DBObj[("Object Store (Pluggable)\nfile:// objects/ or S3\nManifest Bundles, Artifacts,\nLogs & Diagnostic Bundles")]
        DBCache[("Block Caches & Guest Assets\nimages/*.ext4 (RO OCI)\nworkspaces/{mirrors,snapshots}\nassets/ (vmlinux, initramfs)")]
        DBTel[("Telemetry & Egress Audit\ntelemetry/audit_YYYY-Www.db (30d)\ntelemetry_1m_YYYY-Www.db (7d)\ntelemetry_1h.db (90d)")]
        DBSec[("Encrypted Secrets Store\nsecrets.enc (0600)\nLocal CLI/UDS Write Only\nSIGHUP Live-Reload")]
    end

    %% Listeners -> Subsystems
    L1 --> SFlow
    L1 --> SObs
    L2 --> SConn
    L3 --> SObs

    %% Subsystems -> Storage
    SConn --> SFlow
    SFlow <--> DBState
    SFlow <--> DBObj
    SSched <--> DBState
    SSched <--> DBObj
    SSched <--> DBCache
    SProxy -->|"Async Audit & SSE Usage"| SObs
    SSec -.-> DBSec
    SObs --> DBTel
    SObs --> DBState
    SObs --> DBObj

    classDef listen fill:#e0f2fe,stroke:#0284c7,color:#1f2937
    classDef sub fill:#dcfce7,stroke:#16a34a,color:#1f2937
    classDef store fill:#f3e8ff,stroke:#7c3aed,color:#1f2937

    class L1,L2,L3 listen
    class SConn,SFlow,SSched,SProxy,SSec,SObs sub
    class DBState,DBObj,DBCache,DBTel,DBSec store
```

---

## Component Glossary Map

| Component | Glossary Term | Trust Zone | Responsibility |
|---|---|---|---|
| **Runtime** (`micro-agents daemon`) | **Runtime** | Trusted Host | Single unprivileged Rust binary hosting **Connectors**, **Flow** Engine, **Sandbox** scheduling, **Credential Proxy**, and observability ([ADR-0009](../../adr/0009-single-binary-runtime-three-listener-api-and-embedded-dashboard.md)). |
| **Connectors** | **Connector** | Trusted Host | Compiled-in GitHub, GitLab, HTTP, and Cron integrations that ingest **Trigger Events** (push/`ETag` poll) and execute host-only **Actions** ([ADR-0001](../../adr/0001-host-only-output-driven-actions.md)). |
| **Credential Profiles** & **Secrets** | **Credential Profile**, **Secret** | Trusted Host | Host-side `runtime.toml` `[credentials.*]` bindings paired with `SecretProvider` (`secrets.enc`, env, `LoadCredential=`, short-lived app tokens); raw **Secrets** never enter a **Sandbox** ([ADR-0006](../../adr/0006-vsock-egress-and-host-credential-proxy.md)). |
| **Credential Proxy** | **Credential Proxy**, **Egress Policy**, **Sentinel Token** | Trusted Host | In-process Rust proxy (`hyper` + `tokio-rustls` + `rcgen`) serving `vsock` Port `5002` with ephemeral per-**Sandbox** CAs, anti-SSRF dial checks, host-locked `ma_sec_*` substitution, and L7 read-only guards ([ADR-0006](../../adr/0006-vsock-egress-and-host-credential-proxy.md)). |
| `SandboxBackend` VMM Child | **Sandbox** | Host VMM Boundary | 1 OS child process per **Sandbox** — Firecracker (`direct` default / opt-in `jailer`) on Linux/WSL 2 and signed `micro-agents-vz-helper` on macOS — kernel-bound to daemon lifetime ([ADR-0003](../../adr/0003-per-os-vmm-backends-and-sandbox-abstraction.md), [ADR-0005](../../adr/0005-cold-boot-burst-scheduler-and-kernel-bound-sandbox-lifecycle.md)). |
| **Guest Supervisor** (PID 1) | **Guest Supervisor** | Untrusted **Sandbox** | Static musl Rust PID 1 from `initramfs` that mounts `overlayfs`, locks `/run/` inputs read-only, runs the loopback proxy forwarder, manages the **Invocation** lifecycle, and talks to the host over `vsock` Ports `5001`, `5002`, `5004`, `5005` ([ADR-0004](../../adr/0004-oci-rootfs-guest-supervisor-and-rootless-podman-profile.md)). |
| **Micro Agent** CLI & `ma-consult` | **Micro Agent**, **Consultation** | Untrusted **Sandbox** | Unprivileged coding CLI (`claude`/`codex`/`opencode`/`custom`) executing against RO/CoW **Workspace** `/dev/vdc` and invoking authorized **Consultations** via `/opt/micro-agents/bin/ma-consult` on `vsock` Port `5003` ([ADR-0004](../../adr/0004-oci-rootfs-guest-supervisor-and-rootless-podman-profile.md), [ADR-0007](../../adr/0007-vsock-inter-agent-consultation-protocol.md)). |
| Storage (`runtime.db`, **Object Store**, `telemetry/`) | **Artifact**, **Diagnostic Bundle**, **Workspace** | Trusted Host | SQLite WAL for transactional state, pluggable **Object Store** for manifest bundles/**Artifacts**/logs/**Diagnostic Bundles**, cached RO `ext4` OCI & **Workspace** blocks, and weekly SQLite telemetry shards expired via O(1) `unlink()` ([ADR-0002](../../adr/0002-sqlite-and-object-store-storage-split.md), [ADR-0008](../../adr/0008-time-partitioned-sqlite-telemetry-and-observability-engine.md), [ADR-0010](../../adr/0010-host-staged-workspace-blocks-and-vsock-artifact-transport.md)). |

## Key Trust Boundaries & Invariants

- **Zero credentials inside Sandboxes**: Raw **Secrets** never leave `SecretProvider` / `secrets.enc`; **Sandboxes** hold only ephemeral `ma_sec_*` **Sentinel Tokens** ([ADR-0006](../../adr/0006-vsock-egress-and-host-credential-proxy.md)).
- **Zero `virtio-net` & zero `virtio-fs`**: Every **Sandbox** talks to the host strictly over `virtio-blk` disks and 5 Guest → Host `virtio-vsock` ports (`5001`–`5005`) ([ADR-0003](../../adr/0003-per-os-vmm-backends-and-sandbox-abstraction.md), [ADR-0006](../../adr/0006-vsock-egress-and-host-credential-proxy.md)).
- **Three-listener isolation**: Exposing `:8081` for public webhooks can never expose the Operator Control API (`runtime.sock` / `:8080`), **Action** approvals, or `/metrics` (`127.0.0.1:9090`); **Secret** writes are strictly local CLI/UDS only ([ADR-0009](../../adr/0009-single-binary-runtime-three-listener-api-and-embedded-dashboard.md)).
