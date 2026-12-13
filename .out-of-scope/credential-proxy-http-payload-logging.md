# Credential Proxy HTTP Payload Logging

This project does not log raw HTTP request headers or request/response bodies from the **Credential Proxy** into **Runtime** logs or telemetry.

## Why this is out of scope

1. **V1 privacy boundary (ADR-0008):** [ADR-0008](../docs/adr/0008-time-partitioned-sqlite-telemetry-and-observability-engine.md) explicitly establishes that raw LLM prompt and completion bodies are never captured by the **Credential Proxy** in V1. Because **Micro Agents** send prompts, repository excerpts, and tool payloads over HTTPS through the **Credential Proxy**, logging HTTP request bodies—even at `DEBUG` level—would dump sensitive prompt and workspace data into host log sinks (`stderr`, `dev.log`, or `journald`).
2. **Credential and Sentinel Token exposure risk (ADR-0006):** The **Credential Proxy** terminates TLS selectively to substitute **Sentinel Tokens** (`ma_sec_*`) with host-locked **Secrets** in outbound headers and to enforce L7 profiles. Logging raw HTTP headers or bodies increases the blast radius of credential leakage across log collectors, whereas [ADR-0006](../docs/adr/0006-vsock-egress-and-host-credential-proxy.md) restricts proxy output to secret-redacted metadata records (`host`, `port`, `method`, `decision`, `reason`, `bytes_sent`, `bytes_received`) in SQLite and per-**Invocation** `egress-audit.jsonl` **Artifacts**.
3. **Zero-buffer streaming model:** Request and response bodies stream zero-buffer through the **Credential Proxy** (`CountingRequestBody` / `ObservedBody`) without buffering payloads in memory. Inspecting or formatting arbitrary request bodies would add buffering and truncation complexity solely for payload logging.

Metadata-only egress auditing (`egress-audit.jsonl` and `egress_audit` SQLite shards) plus connection/handshake `DEBUG` diagnostics remain the supported observability surface for outbound **Sandbox** traffic.

## Prior requests

- #40: "Add support to MITM Proxy to log HTTP Request (Headers + Body) using DEBUG level (WIPE)"
