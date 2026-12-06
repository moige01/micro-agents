# Micro Agents Codebase Map

Quick routing reference for tracing processes across the 16 Rust workspace crates, the React/TypeScript dashboard, and architectural decision records. Always read the target files directly to verify exact symbols and line numbers.

## 1. Process-to-Code Routing Table

Use this table to jump straight to the right crates and seams for common questions.

| Process / Question | End-to-End Code Path (Crates & Starting Files) | ADRs |
| --- | --- | --- |
| **Secrets lifecycle** (`secrets.enc`, `env_file`, Master Key, Credential Profiles, Sentinel Tokens) | `crates/ma-cli/src/cli/secrets.rs` & `server/secrets.rs` → `crates/ma-secrets/src/{master_key.rs, provider.rs, permissions.rs, profiles.rs, sentinel.rs}` → injected as Sentinels in `crates/ma-flow/src/sandbox.rs` → swapped host-side in `crates/ma-proxy/src/proxy.rs` | ADR-0006 |
| **Sandbox outbound requests** (Egress Policy, Credential Proxy, blind tunnel vs selective MITM, anti-SSRF, L7 read-only profiles) | Guest app (`HTTP_PROXY`/`HTTPS_PROXY`) → `crates/ma-guest-supervisor/src/{proxy.rs, transport.rs}` → `virtio-vsock` Port `5002` (`crates/ma-proto/src/lib.rs`) → VMM vsock bridge (`crates/ma-vmm/src/` or `crates/ma-vz-helper/src/vsock_bridge.rs`) → `crates/ma-proxy/src/{proxy.rs, policy.rs, ca.rs, sni.rs, ssrf.rs, sse.rs, audit.rs}` + `crates/ma-secrets/src/{profiles.rs, sentinel.rs}` | ADR-0006 |
| **Trigger ingestion & routing** (GitHub/GitLab webhooks, conditional polling, HTTP, cron, dedup, DLQ) | `crates/ma-cli/src/server/triggers.rs` & `cli/triggers.rs` → `crates/ma-connectors/src/{github.rs, gitlab.rs, normalize.rs, poller.rs, registry.rs}` + `crates/ma-flow/src/{triggers.rs, cron.rs}` → `crates/ma-store/src/sqlite.rs` | ADR-0001, ADR-0002 |
| **Flow execution** (DAG scheduling, CEL expressions, CLI profiles, output parsing, Artifacts) | `crates/ma-flow/src/{runner.rs, cel.rs, sandbox.rs, cli_profile.rs}` → `crates/ma-scheduler/src/` → `crates/ma-workspace/src/` → `crates/ma-store/src/{sqlite.rs, object_store.rs, bundles.rs}` | ADR-0002, ADR-0010 |
| **Sandbox boot, lifecycle & VMM backends** (Firecracker, macOS VZ, Fake, PID 1 Guest Supervisor) | `crates/ma-scheduler/src/{scheduler.rs, budget.rs, breaker.rs, lifecycle.rs, prep.rs, queue_store.rs, reaper.rs}` → `crates/ma-vmm/src/{firecracker/*, vz/*, fake.rs, probe.rs}` & `crates/ma-vz-helper/src/{vz_vm.rs, vsock_bridge.rs, parent_watch.rs}` → `crates/ma-proto/src/lib.rs` (Port `5001`) → `crates/ma-guest-supervisor/src/{main.rs, supervisor.rs, runtime.rs, harvest.rs}` | ADR-0003, ADR-0004, ADR-0005 |
| **Workspaces, OCI rootfs & Artifact transfer** (OCI cache, ext4 staging, Port `5005` zero-trust harvest) | `crates/ma-workspace/src/{oci.rs, workspace.rs, block_builder.rs, preparer.rs, transfer.rs}` → `virtio-vsock` Port `5005` (`crates/ma-proto/src/lib.rs`) → `crates/ma-guest-supervisor/src/{supervisor.rs, harvest.rs}` → `crates/ma-store/src/object_store.rs` | ADR-0004, ADR-0010 |
| **Inter-agent Consultations** (`ma-consult` CLI/MCP, depth/cycle/ACL policy, nested invocation) | Guest agent → `crates/ma-consult-bin/src/{cli.rs, mcp.rs, client.rs, transport.rs}` → `virtio-vsock` Port `5003` (`crates/ma-proto/src/lib.rs`) → `crates/ma-consult/src/{router.rs, policy.rs, executor.rs, mcp_config.rs}` → `crates/ma-scheduler/src/` & `crates/ma-flow/src/` | ADR-0007 |
| **Host-only Actions & human approvals** (`auto` / `require_human` / `dry_run`, Connector execution) | `crates/ma-flow/src/runner.rs` → `crates/ma-connectors/src/{actions.rs, github.rs, gitlab.rs}` → `crates/ma-cli/src/{server/actions.rs, cli/actions.rs}` → `dashboard/src/views/ApprovalsView.tsx` | ADR-0001 |
| **Observability, logs, LLM token accounting & Diagnostic Bundles** | `crates/ma-guest-supervisor/src/supervisor.rs` (Port `5004`) + `crates/ma-proxy/src/sse.rs` → `crates/ma-obs/src/{service.rs, logs.rs, llm_usage.rs, ring_buffer.rs, rollups.rs, prometheus.rs, otlp.rs}` → `crates/ma-cli/src/server/{observability.rs, bundles.rs}` → `dashboard/src/views/{FleetView.tsx, LogsView.tsx, RollupsView.tsx}` | ADR-0008 |
| **Runtime startup, config, RBAC, 3 listeners & embedded Dashboard** | `crates/ma-cli/src/{main.rs, cli/daemon.rs, cli/dev.rs, ipc.rs, server/mod.rs, server/listeners.rs, server/auth.rs, server/dashboard.rs, server/audit.rs}` + `crates/ma-core/src/{config.rs, manifest.rs, validate.rs}` + `dashboard/src/{App.tsx, api/client.ts, state/sse.ts}` | ADR-0009 |

## 2. Crate Index

| Crate / Dir | Role |
| --- | --- |
| `crates/ma-proto` | 5-port Guest-to-Host `virtio-vsock` wire protocol, CBOR framing, path safety guards. |
| `crates/ma-core` | Domain model (`domain.rs`), prefixed ULIDs (`ids.rs`), `runtime.toml` config (`config.rs`), YAML manifests (`manifest.rs`), static validator (`validate.rs`), and cross-crate traits (`traits.rs`). |
| `crates/ma-store` | SQLite WAL `StateStore` (`sqlite.rs`), content-addressed `LocalFsObjectStore` (`object_store.rs`), immutable manifest `BundleStore` (`bundles.rs`). |
| `crates/ma-secrets` | `MasterKey` resolution, `EncryptedFileSecretProvider` (`secrets.enc`) & `EnvFileSecretProvider`, `CredentialResolver`, `SentinelToken` issuance/matching, permission checks. |
| `crates/ma-vmm` | `SandboxBackend` implementations (`firecracker/`, `vz/`, `fake.rs`) and `SystemResourceProbe` (`probe.rs`). |
| `crates/ma-vz-helper` | macOS `Virtualization.framework` child helper process (`vz_vm.rs`, `vsock_bridge.rs`, `parent_watch.rs`, `entitlements.rs`). |
| `crates/ma-scheduler` | Burst admission scheduler (`scheduler.rs`), resource/fairness budget & consultation floor (`budget.rs`), `spawn_breaker` (`breaker.rs`), lifecycle state machine (`lifecycle.rs`), prep (`prep.rs`), queue persistence (`queue_store.rs`), orphan reaper (`reaper.rs`). |
| `crates/ma-workspace` | Single-flight OCI rootfs cache (`oci.rs`), Workspace checkout/staging (`workspace.rs`), ext4 block builder (`block_builder.rs`), invocation preparer (`preparer.rs`), Port `5005` staging & Artifact harvest (`transfer.rs`). |
| `crates/ma-connectors` | GitHub & GitLab webhook/poller Connectors (`github.rs`, `gitlab.rs`, `poller.rs`, `normalize.rs`, `registry.rs`) and host-only `ActionExecutor` (`actions.rs`). |
| `crates/ma-flow` | DAG Flow engine (`runner.rs`), CEL evaluator (`cel.rs`), Sandbox orchestration (`sandbox.rs`), agent CLI profiles (`cli_profile.rs`), triggers & cron (`triggers.rs`, `cron.rs`). |
| `crates/ma-proxy` | Host-side zero-trust Credential Proxy on Port `5002` (`proxy.rs`), Egress Policy & L7 profiles (`policy.rs`), per-Sandbox ephemeral ECDSA CA (`ca.rs`), SNI parser (`sni.rs`), dial-time anti-SSRF (`ssrf.rs`), passive SSE LLM usage observer (`sse.rs`), SQLite audit (`audit.rs`). |
| `crates/ma-obs` | `ObservabilityService` (`service.rs`), Port `5004` log ingest (`logs.rs`), dual-source LLM usage (`llm_usage.rs`), live ring buffers (`ring_buffer.rs`), weekly SQLite rollups (`rollups.rs`), Prometheus (`prometheus.rs`), OTLP (`otlp.rs`). |
| `crates/ma-consult` | Host Port `5003` Consultation router (`router.rs`), two-layer ACL/depth/cycle policy (`policy.rs`), executor (`executor.rs`), guest MCP config generator (`mcp_config.rs`). |
| `crates/ma-consult-bin` | Tiny static-musl guest binary (`ma-consult`) offering CLI (`cli.rs`) and MCP stdio (`mcp.rs`) over Port `5003`. |
| `crates/ma-guest-supervisor` | Static-musl PID 1 Guest Supervisor inside every Sandbox (`supervisor.rs`, `runtime.rs`, `proxy.rs`, `harvest.rs`, `transport.rs`). |
| `crates/ma-cli` | Single `micro-agents` binary: CLI subcommands (`cli/`), local IPC (`ipc.rs`), RFC 9457 error formatting (`problem.rs`), HTTP/WS/SSE server + RBAC + embedded UI (`server/`). |
| `dashboard/` | React + TypeScript Operator Web UI embedded into `ma-cli` via `rust-embed` (`src/api/client.ts`, `src/state/sse.ts`, `src/views/`). |

## 3. Cross-Boundary Seams to Always Check

### Five Guest-to-Host `virtio-vsock` Ports (`crates/ma-proto/src/lib.rs`)

All five connections are **strictly Guest-initiated** (host listens, guest connects). CBOR ports frame messages as `[u32_be length <= MAX][CBOR payload]`:

- **Port `5001` (`PORT_CONTROL`)**: Lifecycle handshake (`Ready → Prepare → Stage → Exec → Heartbeat/Cancel/Exited → Harvest → Shutdown`), max `1 MiB` frame.
- **Port `5002` (`PORT_EGRESS_PROXY`)**: Raw TCP-equivalent byte stream from Guest Supervisor loopback proxy (`ma-guest-supervisor/src/proxy.rs`) to host Credential Proxy (`ma-proxy/src/proxy.rs`).
- **Port `5003` (`PORT_CONSULT`)**: Inter-agent Consultation RPC from `ma-consult-bin` to `ma-consult`, max `4 MiB` frame.
- **Port `5004` (`PORT_LOGS`)**: Structured stdout/stderr log stream opened before `Exec`, max `256 KiB` frame, ingested by `ma-obs/src/logs.rs`.
- **Port `5005` (`PORT_TRANSFER`)**: On-demand `/run/` input staging and post-reap Artifact harvest (`ma-workspace/src/transfer.rs` ↔ `ma-guest-supervisor/src/harvest.rs`), max `512 KiB` frame (`256 KiB` chunks).

### Core Trait Seams (`crates/ma-core/src/traits.rs`)

When tracing across crates, look for `Arc<dyn Trait>` or generic bounds on these traits:
`StateStore`, `ObjectStore`, `AsyncStream`, `SnapshotCapable`, `SandboxBackend`, `SandboxHandle`, `SecretProvider`, `ResourceProbe`, `Connector`, `AuditStore`, `MetricsSink`, `MetricsQuery`.

### Architectural Decision Records (`docs/adr/`)

- `0001`: Host-only output-driven Actions
- `0002`: SQLite and object store storage split
- `0003`: Per-OS VMM backends and Sandbox abstraction
- `0004`: OCI rootfs, Guest Supervisor, and rootless Podman profile
- `0005`: Cold-boot burst scheduler and kernel-bound Sandbox lifecycle
- `0006`: `vsock` egress and host Credential Proxy
- `0007`: `vsock` inter-agent Consultation protocol
- `0008`: Time-partitioned SQLite telemetry and observability engine
- `0009`: Single-binary Runtime, three-listener API, and embedded Dashboard
- `0010`: Host-staged Workspace blocks and `vsock` Artifact transport
