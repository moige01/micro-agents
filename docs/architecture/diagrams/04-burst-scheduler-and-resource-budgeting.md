# 4. Burst Scheduler & Resource Budgeting

Covers the durable SQLite WAL queue, `cancel_in_progress`-first admission, pre-reservation single-flight image and **Workspace** preparation, priority tiers, per-**Flow** round-robin fairness, aged backfilling across mixed **Sandbox** sizes, strict 1:1 RAM/disk + `2.0x` vCPU oversubscription, reserved consultation headroom, host pressure brake, VMM spawn circuit breaker, and lease-until-reaped lifecycle with bounded daemon drain. Every component uses canonical terminology from [`GLOSSARY.md`](../../../GLOSSARY.md).

**Authoritative references:** [ADR-0005](../../adr/0005-cold-boot-burst-scheduler-and-kernel-bound-sandbox-lifecycle.md), [ADR-0007](../../adr/0007-vsock-inter-agent-consultation-protocol.md), [ADR-0010](../../adr/0010-host-staged-workspace-blocks-and-vsock-artifact-transport.md), [`v1-reference-scenario.md`](../v1-reference-scenario.md).

---

## 4A. Admission Queue, Pre-Reservation Prep & Fairness

How queued **Invocations** prepare OCI images and **Workspaces** *before* reserving VM RAM, then enter priority-ordered fair selection with anti-starvation backfilling.

```mermaid
flowchart LR
    subgraph Enqueue["1. Durable Queue (state/runtime.db)"]
        direction TB
        In["Incoming Invocation\n(Root Flow Step or Consultation)"]
        Cancel["Evaluate concurrency.group First\n(cancel_in_progress Replaces Stale\nQueued / Running / waiting_approval)"]
        Depth{"Queue Depth ≤\nmax_queue_depth (200)?"}
        Full["Reject: rejected_capacity"]
        Queue[("SQLite WAL Queue\nTracks queue_wait_ms\nmax_queue_wait = 10m")]
    end

    subgraph PrePrep["2. Pre-Reservation Single-Flight Prep"]
        direction TB
        ImgPrep["Single-Flight image_prep\n(@sha256 -> RO ext4)\nmax_concurrent_image_pulls = 4\nRecords image_prep_ms"]
        WSPrep["Single-Flight workspace_prep\n(Bare Mirror -> RO ext4)\nmax_concurrent_workspace_preps = 4\nRecords workspace_prep_ms"]
        PrepFail["Transient Prep Fault:\nConsumes max_infra_retries\nNEVER Trips VMM spawn_breaker"]
    end

    subgraph Fair["3. Priority & Anti-Starvation Selection"]
        direction TB
        Tier["Priority Tiers (Per-Flow Round-Robin):\n1. sync Consultation (Highest)\n2. Root Flow Step (Normal)\n3. async Consultation"]
        Age{"Head-of-Line Large Sandbox\nWait ≥ starvation_threshold (30s)?"}
        Hold["Anti-Starvation Hold\nBlock Smaller Backfill\nUntil Large Sandbox Fits"]
        Backfill["Aged Backfilling Allowed\nCompact 512 MiB Specialist\nRuns Around 2 GiB+ Step"]
        Ready["Candidate Ready for\nBudget Admission (Diagram 4B)"]
    end

    In --> Cancel
    Cancel --> Depth
    Depth -- "No" --> Full
    Depth -- "Yes" --> Queue
    Queue --> ImgPrep
    ImgPrep --> WSPrep
    WSPrep -- "Fault" --> PrepFail
    PrepFail -.-> Queue
    WSPrep -- "Ready" --> Tier
    Tier --> Age
    Age -- "Yes" --> Hold
    Age -- "No" --> Backfill
    Hold & Backfill --> Ready

    classDef host fill:#dcfce7,stroke:#16a34a,color:#1f2937
    classDef store fill:#f3e8ff,stroke:#7c3aed,color:#1f2937
    classDef warn fill:#ffedd5,stroke:#ea580c,color:#1f2937

    class In,Cancel,Depth,ImgPrep,WSPrep,Tier,Age,Hold,Backfill,Ready host
    class Queue store
    class Full,PrepFail warn
```

---

## 4B. Budget Reservation, Fault Classification & Lease-Until-Reaped

How the **Runtime** protects against parent→child **Consultation** deadlocks, isolates `oom_killed` from VMM boot faults, and holds leases until every OS resource is reaped.

```mermaid
flowchart LR
    subgraph Guards["1. Host Health & Circuit Breaker"]
        direction TB
        Cand["Prepared Candidate\n(from Diagram 4A)"]
        Breaker{"VMM spawn_breaker\nClosed?\n(Trips at 5 Consecutive\nVMM Boot Faults)"}
        Pause["Pause New VMM Spawns\nDegraded /readyz\nHalf-Open Probe"]
        Brake{"Host Pressure Brake Green?\n(Free RAM / Disk &\nmax_sandboxes ≤ 16)"}
    end

    subgraph Pools["2. Resource Budget & Consult Floor"]
        direction TB
        Split{"Invocation Class?"}
        RootPool["Root Invocation Pool\nTotal Budget − Reserved Consult Floor\n(Prevents Parent -> Child Deadlock)"]
        ConsultPool["Consultation Pool\nIdle Capacity +\nReserved Floor max(20%, 512 MiB, 1 vCPU)"]
        Fit{"Fits Strict Budget?\nRAM 1:1 · Disk 1:1\nvCPU ≤ 2.0x Oversubscription\nHierarchical Flow/Agent Caps"}
        Lease["Acquire Atomic Lease\n+ Increment Workspace Ref-Count"]
    end

    subgraph ExecReap["3. Execution, Faults & Lease-Until-Reaped"]
        direction TB
        Run["Sandbox Runs\n(boot_ms + exec_ms + harvest_ms)"]
        Fault{"Outcome?"}
        BootErr["VMM Crash / boot_timeout /\nheartbeat_timeout\nIncrement spawn_breaker +\nmax_infra_retries"]
        OOMErr["cgroup OOM Kill\n(resource, oom_killed)\nNO Infra Retry · NO Breaker Trip"]
        Reaped["teardown_ms Complete:\nVMM Dead · cgroup Removed\nsandboxes/{id}/ Unlinked\nWorkspace Ref-Count − 1"]
        Free["Release Lease ->\nWake Admission Loop"]
    end

    subgraph Daemon["4. Daemon Shutdown & Startup Recovery"]
        direction TB
        Term["SIGTERM: Stop Admissions ->\nDrain ≤ 30s -> Two-Stage Kill ->\nMark interrupted in runtime.db"]
        Orphan["Startup & Periodic Orphan Reaper\nSweep Stale cgroups / sandboxes/*\nResume or Re-Queue Interrupted Runs"]
    end

    Cand --> Breaker
    Breaker -- "Open" --> Pause
    Breaker -- "Closed" --> Brake
    Brake -- "Red (Re-Wait)" --> Cand
    Brake -- "Green" --> Split
    Split -- "Root Step" --> RootPool
    Split -- "Consultation" --> ConsultPool
    RootPool & ConsultPool --> Fit
    Fit -- "Wait" --> Cand
    Fit -- "Fits" --> Lease
    Lease --> Run
    Run --> Fault
    Fault -- "Normal / Agent Error / Cancel" --> Reaped
    Fault -- "VMM Boot Fault" --> BootErr
    Fault -- "cgroup OOM" --> OOMErr
    BootErr & OOMErr --> Reaped
    Reaped --> Free
    Term -.-> Reaped

    classDef host fill:#dcfce7,stroke:#16a34a,color:#1f2937
    classDef guest fill:#fee2e2,stroke:#dc2626,color:#1f2937
    classDef warn fill:#ffedd5,stroke:#ea580c,color:#1f2937

    class Cand,Breaker,Brake,Split,RootPool,ConsultPool,Fit,Lease,Reaped,Free,Orphan host
    class Run guest
    class Pause,BootErr,OOMErr,Term warn
```

---

## Scheduler Budget & Fault Matrix

| Mechanism | Glossary Scope | V1 Default & Guarantee |
|---|---|---|
| Pure cold boot | **Sandbox**, **Runtime** | No V1 warm pools (`SnapshotCapable` kept as optional backend seam); 100% of host RAM stays available for bursts ([ADR-0003](../../adr/0003-per-os-vmm-backends-and-sandbox-abstraction.md), [ADR-0005](../../adr/0005-cold-boot-burst-scheduler-and-kernel-bound-sandbox-lifecycle.md)). |
| Reserved consultation floor | **Consultation**, **Invocation** | `max(20%, 512 MiB RAM, 1 vCPU)` reserved exclusively so running parents (e.g., `code-reviewer`) can always spawn `sync` **Consultations** (`sheriff`) under saturation ([ADR-0005](../../adr/0005-cold-boot-burst-scheduler-and-kernel-bound-sandbox-lifecycle.md)). |
| Fault separation | **Invocation**, **Diagnostic Bundle** | Pre-reservation `image_prep` / `workspace_prep` faults never trip `spawn_breaker`; `cgroup` OOM is `(resource, oom_killed)` (step retries only, never infra retry or breaker trip) ([ADR-0005](../../adr/0005-cold-boot-burst-scheduler-and-kernel-bound-sandbox-lifecycle.md), [`v1-reference-scenario.md`](../v1-reference-scenario.md)). |
| Crash & restart safety | **Runtime**, **Flow Run** | No live **Sandbox** re-adoption in V1; `PR_SET_PDEATHSIG` / parent-death pipe + startup orphan reaper guarantee zero leaked cgroups or scratch disks ([ADR-0005](../../adr/0005-cold-boot-burst-scheduler-and-kernel-bound-sandbox-lifecycle.md)). |
