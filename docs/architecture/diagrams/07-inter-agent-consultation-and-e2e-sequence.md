# 7. Inter-Agent Consultation & End-to-End Reference Sequence

Complete end-to-end trace of the V1 reference scenario — **`GitHub/GitLab PR Trigger → code-reviewer Micro Agent → on-demand sync Consultation with sheriff Micro Agent → host-only PR review Action`** — split into two clean phases covering **Trigger** ingestion, zero-copy `read_only_base` **Workspace** sharing, Port `5003` `ma-consult` MCP RPC, `output_mode: file` vs. `stdout_json`, approval gating, and observability/telemetry capture across every hop. Every component uses canonical terminology from [`GLOSSARY.md`](../../../GLOSSARY.md).

**Authoritative references:** [ADR-0001](../../adr/0001-host-only-output-driven-actions.md)–[ADR-0010](../../adr/0010-host-staged-workspace-blocks-and-vsock-artifact-transport.md), [`v1-reference-scenario.md`](../v1-reference-scenario.md).

---

## 7A. Trigger Ingestion, `code-reviewer` Boot & `sheriff` Sync Consultation

From incoming PR webhook/poll through `code-reviewer`'s LLM analysis and its on-demand `sync` **Consultation** with `sheriff` over `vsock` Port `5003`.

```mermaid
sequenceDiagram
    autonumber
    participant VCS as GitHub / GitLab<br/>(acme/payments#42)
    participant Flow as Runtime: Connectors<br/>& Flow Engine
    participant Sched as Runtime: Scheduler<br/>& Lifecycle Mgr
    participant Proxy as Runtime: Credential<br/>Proxy (Port 5002)
    participant Rev as Sandbox 1:<br/>code-reviewer<br/>(output_mode: file)
    participant Shf as Sandbox 2:<br/>sheriff<br/>(output_mode: stdout_json)
    participant Obs as Observability,<br/>SQLite & Object Store

    %% 1. Trigger Ingestion & Deduplication
    VCS->>Flow: Webhook :8081/webhooks/v1/github-pr (or ETag Poll)<br/>pull_request synchronize (head_sha, base_sha)
    Flow->>Flow: Verify HMAC (github-webhook) & Repo Allowlist<br/>Normalize Canonical vcs.pr.synchronized Trigger Event
    Flow->>Obs: BEGIN IMMEDIATE (runtime.db): Dedup Event, Mint Host W3C trace_id,<br/>cancel_in_progress Prior Run (incl. waiting_approval), Pin Bundle sha256
    Flow-->>VCS: 202 Accepted

    %% 2. Pre-Reservation Prep & code-reviewer Boot
    Flow->>Sched: Enqueue Step review (code-reviewer@^1.0, priority: normal)
    Sched->>Sched: Pre-Reservation Single-Flight:<br/>image_prep (RO ext4 OCI) + workspace_prep (RO ext4 /dev/vdc via github-read)<br/>[Records image_prep_ms, workspace_prep_ms]
    Sched->>Sched: Acquire Lease (1024 MiB RAM, 1024 MiB Disk, 2 vCPU)<br/>from (Total − Reserved Consult Floor), Ref-Count Workspace
    Sched->>Rev: Spawn Firecracker Child (cgroup v2 + PR_SET_PDEATHSIG)<br/>Attach /dev/vda (OCI), /dev/vdb (Scratch), /dev/vdc (RO Workspace)
    Rev->>Sched: Port 5001: Ready -> Prepare (RO /workspace, proxy-ca.pem) -> Stage (Port 5005)<br/>-> Open Port 5004 Logs -> Exec claude (ma_sec_* Sentinel + /run/runtime/mcp-config.json)
    Sched--)Obs: Record queue_wait_ms, boot_ms — Start 1s-2s cgroup/rusage Live Ring Samples

    %% 3. code-reviewer Execution & LLM Egress
    Rev->>Rev: Inspect diff locally: git diff $MICRO_AGENTS_BASE_SHA...HEAD (Zero VCS Egress)
    Rev->>Proxy: Port 5002: HTTPS api.anthropic.com (x-api-key: ma_sec_*)
    Proxy->>Proxy: Anti-SSRF + Ephemeral CA Selective MITM -> Swap ma_sec_* (anthropic-prod)
    Proxy-->>Rev: Zero-Buffer SSE Stream (LLM Requests Security Audit)
    Proxy--)Obs: Async Audit Row (audit_YYYY-Www.db + JSONL) + Passive SSE Token Hook
    Rev--)Obs: Port 5004 Logs -> Live SSE Bus + ma_sec_* Redacted 10 MiB Spool

    %% 4. On-Demand Sync Consultation: code-reviewer -> sheriff
    Rev->>Sched: Port 5003 (ma-consult MCP consult_sheriff): InvokeSync { suspect_paths, concern }
    Note over Rev: code-reviewer Sandbox stays running (no VM pause, heartbeats active).<br/>Closing Port 5003 stream immediately cancels sheriff.
    Sched->>Sched: Enforce Two-Layer Policy (consults ∩ allow_consult), sheriff.input_schema,<br/>Acyclic call_chain, Depth (1 ≤ 2), Clamp Timeout (≤ 3m)<br/>Admit at priority: consult Using Idle + Reserved Consult Floor
    Sched->>Shf: Ref-Count EXACT SAME RO /dev/vdc Workspace (Zero-Copy)<br/>Spawn sheriff (512 MiB RAM, 1 vCPU, No MCP Config, Port 5003 Denied)
    Shf->>Sched: Port 5001: Ready -> Prepare -> Stage (Port 5005) -> Port 5004 Logs -> Exec claude
    Shf->>Proxy: Port 5002: HTTPS api.anthropic.com (Own Ephemeral CA & ma_sec_*)
    Proxy-->>Shf: Zero-Buffer SSE Stream
    Shf->>Obs: Port 5004 stdout: Structured Audit JSON (severity, blocking, findings)
    Shf->>Sched: Port 5001: Exited(0) -> Shutdown -> VMM exit_code=0 -> Reap & Release Lease
    Sched->>Sched: Host cli_profile Extracts JSON from Port 5004 stdout,<br/>Scrubs ma_sec_*, Validates sheriff.output_schema
    Sched->>Obs: Save sheriff output.json + 7 Phase Timings + Call-Tree Lineage (runtime.db)
    Sched-->>Rev: Port 5003 Reply: { status: ok, invocation_id, output, artifact_descriptors }
```

---

## 7B. Harvest, Host-Only PR Review Action & Observability Rollups

Completion of `code-reviewer`, Port `5005` **Artifact** harvesting, host-only **Action** execution (`auto` vs. `require_human` approval gate), and final observability rollups for the Operator CLI and Web Dashboard.

```mermaid
sequenceDiagram
    autonumber
    participant Rev as Sandbox 1:<br/>code-reviewer
    participant Sched as Runtime: Scheduler<br/>& Lifecycle Mgr
    participant Flow as Runtime: Connectors<br/>& Flow Engine
    participant VCS as GitHub / GitLab<br/>(acme/payments#42)
    participant Obs as Observability,<br/>SQLite & Object Store
    participant Op as Operator CLI /<br/>Web Dashboard

    %% 1. code-reviewer Harvest & Teardown
    Rev->>Rev: Incorporate sheriff Findings,<br/>Write /run/output.json & /run/artifacts/review-report.md
    Rev->>Sched: Port 5001: Exited(0) (After PID 1 Reaps CLI Tree)
    Sched->>Rev: Port 5001: Harvest -> Guest Streams /run/output.json + Artifacts on Port 5005
    Sched->>Sched: Host Zero-Trust Verify (Caps, Paths, ma_sec_* Scrub, code-reviewer.output_schema)
    Sched->>Obs: Stream SHA-256 Blobs to Object Store + Save Final Summaries & 7 Phase Timings
    Sched->>Rev: Port 5001: Shutdown -> VMM exit_code=0 -> Remove cgroup & sandboxes/{id}/<br/>Decrement Workspace Ref-Count -> Release Lease

    %% 2. Host-Only Output-Driven Action
    Sched->>Flow: Step review Succeeded (Validated steps.review.output)
    alt verdict != "approve" (Step post-review: approval = auto)
        Flow->>Flow: Bind target (repo, pr_number, head_sha) Strictly from Trigger Event<br/>Mint Short-Lived Token via credential_by_connector[event.connector] (github-write)
        Flow->>VCS: Execute vcs.pr.create_review with Hidden Idempotency Marker<br/>(Deterministic Body Fallback on HTTP 422 Out-of-Diff Inline Lines)
        VCS-->>Flow: Review Created
    else verdict == "approve" (Step post-approval: approval = require_human)
        Flow->>Obs: Park Flow Run in waiting_approval & Emit Operator SSE Event
        Obs-->>Op: SSE Notification: Pending Approval (Exact Host-Bound Target & Payload)
        Op->>Flow: micro-agents approve {action_id} (or Dashboard Click via Auth Operator API)
        Flow->>VCS: Execute vcs.pr.create_review (github-write, Idempotency Marker)
        VCS-->>Flow: Approval Posted
    end

    %% 3. Completion & Observability Inspection
    Flow->>Obs: Drain Any async Consults -> Mark Flow Run succeeded<br/>Flush 1m -> 1h Rollups (telemetry_1m_YYYY-Www.db, telemetry_1h.db) + /metrics + OTLP
    Op->>Obs: Inspect Flow Run DAG, Consultation Tree, 7 Phase Timings,<br/>Egress Audit & Artifacts (Content-Disposition: attachment, 1 MiB Preview Cap)
```

---

## Reference Scenario Hop & Telemetry Summary

| Hop | Glossary Entities | Wire / Isolation Boundary | Telemetry Captured |
|---|---|---|---|
| PR Ingestion | **Trigger**, **Connector**, **Trigger Event**, **Flow Run** | Webhook `:8081` (HMAC) or `ETag` poll (`github-read`) → `state/runtime.db` | Fresh host W3C `trace_id`, dedup status, `cancel_in_progress` lineage |
| `code-reviewer` | **Micro Agent**, **Invocation**, **Sandbox**, **Workspace** | `/dev/vda` OCI + `/dev/vdc` RO **Workspace** + Ports `5001`–`5005` (`output_mode: file`) | 7 phase timings (`queue_wait_ms`, `image_prep_ms`, `workspace_prep_ms`, `boot_ms`, `exec_ms`, `harvest_ms`, `teardown_ms`), `1s`–`2s` live ring, Port `5004` logs, `cli_profile` + SSE LLM tokens |
| `sheriff` Audit | **Consultation**, **Micro Agent**, **Sandbox** | `ma-consult` Port `5003` (`InvokeSync`), zero-copy shared `/dev/vdc`, `output_mode: stdout_json`, Port `5003` denied | Linked child span under same `trace_id`, SQLite call-tree lineage, separate **Credential Proxy** `audit_YYYY-Www.db` rows |
| PR Review Output | **Action**, **Credential Profile**, **Artifact** | Host-only **Connector** (`github-write`/`gitlab-write`), trusted target binding, `auto` vs. `require_human` gate | Action audit result (including `422` degraded comment warning), content-addressed **Artifacts** in **Object Store**, `telemetry_1m` → `1h` rollups & low-cardinality `/metrics` |
