# 2. Trigger Ingestion, Flow Engine & Host-Only Actions

Covers external **Trigger** ingestion (push webhooks, `ETag` polling, cron, and authenticated local ingest), transactional deduplication, `cancel_in_progress` concurrency (including runs parked in `waiting_approval`), immutable **Flow Run** DAG execution, schema-validated outputs, and host-only approval-gated **Actions**. Every component uses canonical terminology from [`GLOSSARY.md`](../../../GLOSSARY.md).

**Authoritative references:** [ADR-0001](../../adr/0001-host-only-output-driven-actions.md), [ADR-0002](../../adr/0002-sqlite-and-object-store-storage-split.md), [ADR-0005](../../adr/0005-cold-boot-burst-scheduler-and-kernel-bound-sandbox-lifecycle.md), [ADR-0009](../../adr/0009-single-binary-runtime-three-listener-api-and-embedded-dashboard.md), [`v1-reference-scenario.md`](../v1-reference-scenario.md).

---

## 2A. Trigger Ingestion, Deduplication & Concurrency Gate

Left-to-right ingestion pipeline turning untrusted external events into a deduplicated **Trigger Event** and an immutable **Flow Run** pinned to the active manifest bundle.

```mermaid
flowchart LR
    subgraph Sources["Trigger Ingestion Surfaces"]
        direction TB
        Hook["Webhook Ingress (:8081)\nPOST /webhooks/v1/{trigger}\nHMAC / Token + Repo Allowlist"]
        Poll["Connector ETag Poller\nGitHub / GitLab Poll\n(Read Credential Profile)"]
        Local["Operator API / Cron\nPOST /api/v1/triggers/{name}/events\n(Scoped Token) or Cron"]
    end

    subgraph DedupZone["Transactional Normalization (state/runtime.db)"]
        direction TB
        Canon["Canonical Trigger Event\nidempotency_key, concurrency_key,\nrepo, clone_url, head_sha, base_sha"]
        Dedup{"Duplicate Event?\n(delivery_id or\nidempotency_key)"}
        Drop["Ignore Duplicate\nReturn 202 Accepted"]
        SaveEvt["Persist Trigger Event\nMint Host W3C trace_id"]
    end

    subgraph GateZone["Flow Match, Concurrency & Capacity Gate"]
        direction TB
        Filter{"Bundle CEL filter\nPasses?\n(!event.data.is_draft)"}
        Skip["Record Filtered\n(No Flow Run)"]
        Conc{"Active Flow Run in\nconcurrency.group?\n(queued / running /\nwaiting_approval)"}
        Cancel["cancel_in_progress\nCancel Prior Flow Run,\nKill Sandboxes + Consults,\nInvalidate Actions (409)"]
        Cap{"Queue Depth ≤\nmax_queue_depth?"}
        Reject["Persist rejected_capacity\nEmit Alert (Still 202)"]
        Run[("Create Flow Run\nPinned to Immutable\nBundle sha256")]
    end

    Hook & Poll & Local --> Canon
    Canon --> Dedup
    Dedup -- "Yes" --> Drop
    Dedup -- "No" --> SaveEvt
    SaveEvt --> Filter
    Filter -- "No" --> Skip
    Filter -- "Yes" --> Conc
    Conc -- "Yes" --> Cancel
    Cancel --> Cap
    Conc -- "No" --> Cap
    Cap -- "No" --> Reject
    Cap -- "Yes" --> Run

    classDef ext fill:#fef3c7,stroke:#d97706,color:#1f2937
    classDef op fill:#e0f2fe,stroke:#0284c7,color:#1f2937
    classDef host fill:#dcfce7,stroke:#16a34a,color:#1f2937
    classDef store fill:#f3e8ff,stroke:#7c3aed,color:#1f2937
    classDef warn fill:#ffedd5,stroke:#ea580c,color:#1f2937

    class Hook,Poll ext
    class Local op
    class Canon,Dedup,SaveEvt,Filter,Conc,Cap host
    class Run store
    class Drop,Skip,Cancel,Reject warn
```

---

## 2B. Flow Run DAG Execution & Host-Only Actions

Execution of an immutable **Flow Run** DAG, strictly separating untrusted **Micro Agent** **Invocations** inside **Sandboxes** from trusted, host-executed **Actions** ([ADR-0001](../../adr/0001-host-only-output-driven-actions.md)).

```mermaid
flowchart LR
    subgraph Dispatch["Flow Engine DAG Dispatch"]
        direction TB
        Ready["Evaluate Ready Steps\n(depends_on + CEL when Guard)"]
        Kind{"Step Kind?"}
    end

    subgraph InvPath["Invocation Step (Untrusted Sandbox)"]
        direction TB
        Stage["Validate input_schema\nRender MiniJinja prompt.md"]
        Exec["Run Micro Agent in Sandbox\n(Pre-Prep -> Boot -> Exec -> Harvest)"]
        Valid{"Exit 0 &\nValid output_schema?\n(ma_sec_* Scrubbed)"}
        SaveOut[("Save Validated output.json\n& Artifacts in Object Store")]
        Retry{"Step retries\nRemaining?"}
        Fail["Record (class, code) +\nDiagnostic Bundle\nApply fail_fast"]
    end

    subgraph ActPath["Action Step (Trusted Host Only — ADR-0001)"]
        direction TB
        Bind["Bind Action target Strictly from\nTrusted Trigger Event Context\nSelect credential_by_connector"]
        Gate{"approval Policy?"}
        Wait["Park Flow Run in waiting_approval\nEmit SSE Event to Operator"]
        Decide{"Operator Approve\n(Explicit ID) or\nSuperseded?"}
        RunAct["Connector Executes Host Action\n(Idempotency Marker +\nHTTP 422 Inline Fallback)"]
        ActCancel["Action rejected / cancelled\n(Late Approve -> 409 Conflict)"]
    end

    subgraph Close["Flow Run Completion"]
        direction TB
        Drain["Drain Pending async\nConsultations in Flow Run"]
        Done[("Flow Run Terminal\nsucceeded / failed / cancelled\nFlush Metrics & SSE")]
    end

    Ready --> Kind
    Kind -- "invocation" --> Stage
    Stage --> Exec
    Exec --> Valid
    Valid -- "Yes" --> SaveOut
    SaveOut --> Ready
    Valid -- "No" --> Retry
    Retry -- "Yes (Cancel Attempt async Consults)" --> Exec
    Retry -- "No" --> Fail
    Fail --> Drain

    Kind -- "action" --> Bind
    Bind --> Gate
    Gate -- "auto" --> RunAct
    Gate -- "require_human" --> Wait
    Wait --> Decide
    Decide -- "approve {id}" --> RunAct
    Decide -- "reject / cancel_in_progress" --> ActCancel
    RunAct --> Ready
    ActCancel --> Drain

    Ready -- "All Reachable Steps Done" --> Drain
    Drain --> Done

    classDef host fill:#dcfce7,stroke:#16a34a,color:#1f2937
    classDef guest fill:#fee2e2,stroke:#dc2626,color:#1f2937
    classDef op fill:#e0f2fe,stroke:#0284c7,color:#1f2937
    classDef store fill:#f3e8ff,stroke:#7c3aed,color:#1f2937
    classDef warn fill:#ffedd5,stroke:#ea580c,color:#1f2937

    class Ready,Kind,Stage,Valid,Bind,Gate,RunAct,Drain host
    class Exec guest
    class Wait,Decide op
    class SaveOut,Done store
    class Retry,Fail,ActCancel warn
```

---

## Glossary & Policy Reference

| Concept | Glossary Term | Key V1 Rule |
| --- | --- | --- |
| Event normalization | **Trigger**, **Trigger Event**, **Connector** | GitHub/GitLab push webhooks and `ETag` pollers emit identical canonical `vcs.pr.*` envelopes deduplicated atomically inside `BEGIN IMMEDIATE` ([ADR-0002](../../adr/0002-sqlite-and-object-store-storage-split.md)). |
| Concurrency replacement | **Flow**, **Flow Run** | `cancel_in_progress` runs *before* `max_queue_depth` and cancels prior queued, running, and `waiting_approval` runs for the same PR ([ADR-0005](../../adr/0005-cold-boot-burst-scheduler-and-kernel-bound-sandbox-lifecycle.md)). |
| Step execution | **Invocation**, **Micro Agent**, **Sandbox** | Every **Flow Run** pins its immutable manifest bundle `sha256`; outputs are scrubbed of `ma_sec_*` **Sentinel Tokens** and validated against `output_schema` before any downstream step sees them ([ADR-0001](../../adr/0001-host-only-output-driven-actions.md), [ADR-0002](../../adr/0002-sqlite-and-object-store-storage-split.md)). |
| Side-effect boundary | **Action**, **Credential Profile** | Targets (`repo`, `pr_number`, `commit_sha`) come strictly from trusted **Trigger Event** context; **Actions** embed hidden idempotency markers and fold HTTP `422` out-of-diff inline comments into the review body ([`v1-reference-scenario.md`](../v1-reference-scenario.md)). |
| Failure & async closure | **Diagnostic Bundle**, **Consultation** | Abnormal exits capture a bounded **Diagnostic Bundle** and cancel attempt-scoped `async` **Consultations**; completed **Flow Runs** drain remaining `async` **Consultations** before closing ([ADR-0007](../../adr/0007-vsock-inter-agent-consultation-protocol.md), [ADR-0008](../../adr/0008-time-partitioned-sqlite-telemetry-and-observability-engine.md)). |
