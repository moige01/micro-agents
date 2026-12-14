# Micro Agents

An event-driven execution and orchestration platform for running isolated, specialized coding agents on demand.

## Language

**Micro Agent**:
A reusable, versioned definition of a specialized coding agent, including its environment, role, and policies.
_Avoid_: Worker, bot, agent service

**Sandbox**:
An ephemeral, isolated execution environment instantiated for a single **Micro Agent** invocation and destroyed upon completion.
_Avoid_: Container, VM, instance

**Trigger**:
An external or internal event source that initiates a **Flow** with an event payload.
_Avoid_: Listener, hook, event source

**Flow**:
A declarative specification connecting a **Trigger** to one or more **Micro Agents**, defining how inputs, outputs, and resulting actions are routed.
_Avoid_: Pipeline, workflow, job

**Manifest Bundle**:
A versioned directory or immutable snapshot of declarative YAML definitions for **Triggers**, **Micro Agents**, and **Flows** validated and published together for the **Runtime**.
_Avoid_: Config pack, agent bundle, workflow package

**Runtime**:
The host service that ingests **Triggers**, executes **Flows**, manages **Sandbox** lifecycles, mediates communication between **Micro Agents**, and tracks operational metrics.
_Avoid_: Swarm, control plane, orchestrator

**Connector**:
A **Runtime** integration for an external system (such as GitHub or GitLab) that ingests **Trigger Events** or executes **Actions**.
_Avoid_: Adapter, plugin, provider

**Trigger Event**:
A normalized, deduplicated record emitted by a **Trigger** that carries an idempotency key and may initiate one or more **Flow Runs**.
_Avoid_: Webhook payload, message, notification

**Flow Run**:
A single execution instance of a **Flow**, initiated by a **Trigger Event** against an immutable snapshot of the **Flow** and its **Micro Agents**.
_Avoid_: Job, execution, pipeline run, workflow run

**Invocation**:
A single execution of a **Micro Agent** inside its own **Sandbox**, whether scheduled as a **Flow** step or requested on demand by another **Micro Agent**.
_Avoid_: Task, call, sub-agent

**Consultation**:
An on-demand **Invocation** of another **Micro Agent** requested by a running **Micro Agent** through the **Runtime**, either awaiting a response or dispatching asynchronously.
_Avoid_: Sub-agent call, RPC call, nested job

**Action**:
A trusted, host-executed external side effect performed by the **Runtime** using validated outputs from one or more **Invocations** under a **Flow**'s authorization policy.
_Avoid_: Sink, tool call, hook

**Artifact**:
An immutable, content-addressed file or blob produced by an **Invocation** (such as a patch, diff, report, or log) and harvested by the **Runtime** for downstream steps, **Actions**, or inspection.
_Avoid_: Attachment, output file, blob

**Guest Supervisor**:
The minimal PID 1 process running inside every **Sandbox** that prepares the guest environment, manages the **Invocation** lifecycle, and communicates with the **Runtime**.
_Avoid_: Guest agent, sidecar, init shim

**Credential Proxy**:
A host-side network boundary run by the **Runtime** for a **Sandbox** that mediates permitted outbound HTTP/HTTPS requests, enforces the **Egress Policy**, and injects **Secrets** without exposing them to the guest.
_Avoid_: MITM server, forwarder, egress gateway

**Egress Policy**:
The effective default-deny outbound network rule set applied to an **Invocation**, controlling permitted destinations, read-only HTTP constraints, and abuse quotas.
_Avoid_: Firewall rules, network allowlist, ACL

**Secret**:
Raw sensitive credential material stored and managed exclusively by the **Runtime** outside manifests and **Sandboxes**.
_Avoid_: API key, env var, token

**Credential Profile**:
A named, host-side authentication binding in the **Runtime** that pairs one or more **Secrets** with their authentication scheme, permitted hosts, and injection placement for use by **Triggers**, **Workspaces**, **Actions**, and the **Credential Proxy**.
_Avoid_: Auth config, secret binding, provider account

**Sentinel Token**:
An opaque, per-**Invocation** placeholder provided inside a **Sandbox** in place of a real **Secret** so the **Credential Proxy** can verify intent, perform host-locked substitution, and detect exfiltration attempts.
_Avoid_: Dummy key, fake token, placeholder

**Diagnostic Bundle**:
A bounded, structured failure record captured by the **Runtime** when an **Invocation** exits abnormally, preserving exit metadata, resource-limit signals, log tails, and recent **Egress Policy** denials for triage.
_Avoid_: Crash dump, error log, debug archive

**Workspace**:
An isolated, read-only or ephemeral copy-on-write snapshot of a repository or local directory provisioned into a **Sandbox** for an **Invocation** under a **Flow**'s trusted binding.
_Avoid_: Repo mount, checkout dir, volume

**Jail Broker**:
A minimal privileged host helper spawned at startup when hardened **Sandbox** isolation is enabled, owning chroot setup, jailed VMM execution, and teardown while the **Runtime** remains unprivileged.
_Avoid_: Root daemon, setuid helper, privileged monitor
