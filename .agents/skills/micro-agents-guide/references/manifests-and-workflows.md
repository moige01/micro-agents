# Manifests, Triggers, Micro Agents, Flows, Workspaces, Actions & Consultations

## 1. Manifest Layout, Validation & Immutable Bundles

Declarative manifests live in three subdirectories:

```text
my-project/
├── triggers/*.yaml   (or *.yml)
├── agents/*.yaml     (or *.yml)
└── flows/*.yaml      (or *.yml)
```

Every manifest requires `schema_version: "v1"` and rejects unknown fields.

### Interactive Authoring (`micro-agents manifest`)

Run `micro-agents manifest [dir] [--dev] [--new [--force]]` in an interactive terminal (TTY required; `--json` and `--context` are rejected) to browse, create, edit, cross-link, live-validate, and atomically save **Triggers**, **Micro Agents**, and **Flows** in `[dir]` (default `.`). Pass `--new` when initializing a new bundle directory (fails with exit code `2` if `[dir]` contains entries other than `.git` or `.DS_Store` unless `--force` is also passed). The TUI shows dynamic field descriptions, defaults, allowed values, and `connector`/`mode` applicability notes in the Inspector and nested modals, populates pickers from in-session **Triggers** and **Micro Agents**, `[credentials.*]` profiles in `runtime.toml`, and local `<runtime_dir>/images/*.ext4` rootfs images, supports both built-in multiline editors (`Enter`) and external `$VISUAL`/`$EDITOR` editing (`e` or `Ctrl+E`) for JSON Schemas and **MiniJinja** prompts, toggles `Strict`/`Dev` validation live, opens a wrapped scrollable detail modal on `Enter` in `Warnings & Errors`, surfaces malformed YAML files as `[parse error]` entries for reload or deletion, and blocks saving until all validation errors are resolved.

### Static Validation (`micro-agents validate`)

Before publishing or running, static validation checks:

- `schema_version: "v1"` and unique names/IDs.
- Valid semver on **Micro Agents** and resolution of `name@constraint` references (e.g., `sheriff@^1.0`).
- **OCI digest pinning (`@sha256:<64 hex>`)**: mandatory in strict mode (default for `validate` and `publish`); relaxed with `--dev` or `micro-agents dev`.
- Valid resources (`vcpus > 0`, `memory_mib > 0`).
- Valid **JSON Schema Draft 2020-12** in `input_schema` and `output_schema`.
- Valid **MiniJinja** syntax in `prompt_template`.
- Valid **CEL** expressions (`filter`, `concurrency.group`, `when`, `inputs`, `workspace.*`, `connector`, `target`, `params`).
- Acyclic **Flow** step DAG (`cyclic_flow_dag`) and acyclic static **Consultation** graph (`cyclic_consultation_graph`).
- Full `credential_by_connector` coverage whenever a step or **Workspace** uses `connector: 'event.connector'`.
- When `--config runtime.toml` is provided, verifies every referenced **Credential Profile** exists in `runtime.toml`.

Export JSON Schemas for editor autocomplete:

```bash
micro-agents validate --export-schemas ./schemas
# Produces: trigger.schema.json, agent.schema.json, flow.schema.json, runtime-config.schema.json
```

### Publishing & Rollback

- `micro-agents publish <dir>` validates the directory, computes the deterministic **BundleDigest** (`sha256:...`), stores it immutably under `<object_store>/manifests/bundles/<sha256>/`, and atomically updates `manifests/active.json`.
- Each **Flow Run** is pinned to the active **BundleDigest** at creation time, so publishing never mutates in-flight runs.
- `micro-agents bundles list` lists published digests; `micro-agents bundles activate sha256:<hex>` switches or rolls back instantly.
- Loading a bundle re-hashes `bundle.json` and refuses it with a "failed integrity check" error if its content no longer matches the digest it is stored under (for example, a hand-edited file in the Object Store). Republish the directory instead of editing stored bundles.
- With a `runtime.toml` available, validation also rejects credential profiles not defined under `[credentials.*]` in every reference (step and consultation `secrets`, `workspace.credential`, Action `credential` and `credential_by_connector`), and `secrets` slots the target Micro Agent does not declare (`unknown_secret_slot`).

---

## 2. Triggers & Connectors (`triggers/*.yaml`)

```yaml
schema_version: "v1"
name: github-pr                     # Unique name referenced by flows[].triggers[].ref
connector: github                   # "github" | "gitlab" | "http" | "cron"
mode: push_or_poll                  # "push" | "poll" | "push_or_poll"
webhook_credential: github-webhook  # Credential Profile for push webhook verification
poll_credential: github-read        # Credential Profile for ETag conditional polling
poll_interval: "60s"                # Polling cadence (humantime)
schedule: "*/15 * * * *"            # Cron expression (connector: cron only)
repos:                              # Repo allowlist for push AND target list for poll (globs supported)
  - "acme/payments"
  - "acme/core-*"
events:                             # Accepted canonical event types
  - vcs.pr.opened
  - vcs.pr.synchronized
```

### Supported Connectors

1. **`github`**: push verifies `X-Hub-Signature-256` (`hmac_secret`) in constant time; poll uses `github_app` with conditional `ETag` headers and SQLite cursors; emits canonical `vcs.pr.*` events.
2. **`gitlab`**: push verifies `X-Gitlab-Token` (`static_token`) in constant time; poll uses `gitlab_token`; normalizes Merge Requests to the same `vcs.pr.*` schema as GitHub for multi-provider **Flows**.
3. **`http`**: generic webhook on `POST /webhooks/v1/{trigger}` (`hmac_secret` via `X-Hub-Signature-256` / `X-Signature-256` / `X-Micro-Agents-Signature`, or `static_token` via `X-Webhook-Token` / `X-Micro-Agents-Token` / `X-Gitlab-Token` / `Authorization: Bearer <token>`) or local ingestion via `POST /api/v1/triggers/{name}/events` / `micro-agents trigger`.
4. **`cron`**: UTC cron schedule emitting deterministic events over `(since, until]` with SQLite cursors so ticks are not missed across restarts.

GitHub and GitLab polling and Actions share these rules:

- Requests time out after `10s` to connect and `60s` overall, and HTTP redirects are never followed, so a token is never replayed to another host.
- Each poll follows `Link: rel="next"` pages on the same origin, up to 10 pages of 100 PRs/MRs. When the listing is complete, PRs/MRs that are no longer open are dropped from the cursor. Duplicate-review detection scans up to 20 pages of reviews/notes.
- A failing repository is logged and skipped; the other repositories in the trigger are still polled. Only an authentication failure (`401`) aborts the whole poll.
- `Retry-After` and rate-limit reset headers are honored for at most one hour.

### Canonical `TriggerEvent`, Deduplication & DLQ

Exposed as `event` in CEL expressions:

```json
{
  "id": "evt_01JXYZ...",
  "trigger": "github-pr",
  "connector": "github",
  "type": "vcs.pr.synchronized",
  "occurred_at": "2026-12-01T18:00:00Z",
  "idempotency_key": "github:acme/payments#42:9f86d081884c:vcs.pr.synchronized",
  "concurrency_key": "github:acme/payments#42",
  "provider_delivery_id": "...",
  "data": {
    "repo": "acme/payments",
    "clone_url": "https://github.com/acme/payments.git",
    "pr_number": 42,
    "title": "...",
    "head_sha": "...",
    "base_sha": "...",
    "head_ref": "feat/...",
    "base_ref": "main",
    "is_draft": false,
    "labels": ["payments"]
  },
  "raw": {}
}
```

- **Ingress guards**: `1 MiB` body cap and 5-minute anti-replay window for timestamped webhooks.
- **Generic `http` HMAC signing**: send the hex digest (optionally prefixed with `sha256=` or `sha512=`) in `X-Hub-Signature-256`, `X-Signature-256`, or `X-Micro-Agents-Signature`. Without a timestamp header (`x-micro-agents-timestamp` / `x-webhook-timestamp`, Unix epoch seconds or RFC 3339) the signature covers the raw body; with one it must cover `<timestamp>.<body>` (a body-only signature is then rejected), so the replay window is authenticated.
- **Transactional deduplication**: SQLite `BEGIN IMMEDIATE` deduplicates by `provider_delivery_id` and semantic `idempotency_key`, allowing `push_or_poll` simultaneously without duplicate runs. For HMAC-signed `http` webhooks the `idempotency_key` comes only from signed data: the body's `idempotency_key` or `delivery_id`, else a hash of the signed payload. Unsigned `x-idempotency-key` and delivery-id headers cannot mint a new key for a replayed body; they are honored only for static-token triggers.
- **Cron triggers**: `schedule` is validated at publish time (`invalid_cron_schedule`). Each cron trigger is evaluated independently, so one failing trigger does not stop the others from firing.
- **Manifest bounds**: agent `timeout` must be between `0` (exclusive) and 7 days (`invalid_timeout`); step `retries.max` is at most 100 (`invalid_retries`).
- **Dead Letter Queue (DLQ)**: authenticated payloads failing normalization become `DeadLetterRecord` (`dlq_...`) entries inspected/replayed with `micro-agents dlq list` and `micro-agents dlq replay <id> [--payload ...]`.

---

## 3. Micro Agents (`agents/*.yaml`)

```yaml
schema_version: "v1"
name: code-reviewer
version: "1.0.0"                        # Required semver
description: "Reviews PR diffs."
image: "ghcr.io/acme/micro-agents-claude@sha256:<64 hex>"

resources:
  vcpus: 2                              # > 0
  memory_mib: 1024                      # > 0
  scratch_disk_mib: 1024                # Ephemeral scratch ext4 disk `/dev/vdb`

timeout: "10m"                          # Max CLI execution timeout

cli:
  profile: claude                       # "claude" | "codex" | "opencode" | "custom"
  output_mode: file                     # "file" (default) | "stdout_json"
  command: null                         # Optional binary override
  args: []                              # Optional default-args override
  workdir: "/workspace"                 # Optional (default: "/workspace")

secrets:                                # Logical slots -> env var receiving `ma_sec_*`
  llm_api_key:
    env: ANTHROPIC_API_KEY

env:                                    # Optional static env vars
  LOG_LEVEL: "info"

egress:
  allow: []                             # Extra glob domains, port 443 unless written host:port. Empty = Credential Profile hosts only

consults:                               # Targets this agent knows how to consult
  - agent: "sheriff@^1.0"
    modes: [sync]                       # "sync" and/or "async"

input_schema:                           # JSON Schema Draft 2020-12 for `/run/input.json`
  type: object
  additionalProperties: false
  required: [repo, pr_number]
  properties:
    repo: { type: string }
    pr_number: { type: integer, minimum: 1 }

output_schema:                          # JSON Schema Draft 2020-12 for final output
  type: object
  additionalProperties: false
  required: [verdict, summary]
  properties:
    verdict: { enum: [approve, request_changes, comment] }
    summary: { type: string, minLength: 1 }

prompt_template: |                      # MiniJinja template rendered to `/run/prompt.md`
  Review PR #{{ input.pr_number }} in {{ input.repo }}.
```

### CLI Profiles & Output Modes

| `cli.profile` | Default Executable | Default Args (when `args` is empty) |
| --- | --- | --- |
| **`claude`** | `claude` | `--print --dangerously-skip-permissions --prompt-file /run/prompt.md` (plus `--output-format json --json-schema /run/runtime/output-schema.json` in `stdout_json` mode) |
| **`codex`** | `codex` | `exec --json` |
| **`opencode`** | `opencode` | `run --format json` |
| **`custom`** | `/bin/sh` | Explicitly supplied `cli.args` |

- **`output_mode: file`** (default): agent writes JSON to `/run/output.json` (and optional files to `/run/artifacts/*`). Host harvests over port `5005`, scrubs `ma_sec_*`, and validates against `output_schema`.
- **`output_mode: stdout_json`**: host extracts structured JSON from port `5004` `stdout` (raw JSON, NDJSON, or Claude/Codex/OpenCode envelopes with `structured_output` or `{"type":"result","result":...}`), scrubs `ma_sec_*`, validates against `output_schema`, and stores `output.json`.

### Auto-Injected Environment Variables (`Runtime > manifest > OCI`)

- `MICRO_AGENTS_INPUT_PATH=/run/input.json`
- `MICRO_AGENTS_PROMPT_PATH=/run/prompt.md`
- `MICRO_AGENTS_OUTPUT_PATH=/run/output.json`
- `MICRO_AGENTS_HEAD_SHA`, `MICRO_AGENTS_BASE_SHA` (when a git **Workspace** is mounted)
- `HTTP_PROXY`, `HTTPS_PROXY`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS` (when `egress_enabled = true`)
- Variables declared in `secrets.<slot>.env` populated with **Sentinel Tokens** (`ma_sec_*`).

---

## 4. Flows, DAG, CEL, Workspaces & Actions (`flows/*.yaml`)

```yaml
schema_version: "v1"
name: pr-review

triggers:
  - ref: github-pr
    filter: '!event.data.is_draft'      # Optional boolean CEL expression
  - ref: gitlab-mr
    filter: '!event.data.is_draft'

concurrency:                            # Optional per-group concurrency control
  group: 'event.concurrency_key'        # CEL expression returning string
  on_conflict: cancel_in_progress       # "cancel_in_progress" | "queue" | "allow"

fail_fast: true                         # Cancel sibling branches if a step fails

consultation_limits:                    # Recursion & fan-out guardrails
  max_depth: 2
  max_per_invocation: 10
  max_concurrent_per_invocation: 4
  max_per_flow_run: 25

consultations:                          # Consultation bindings enabled per step
  sheriff:
    agent: "sheriff@^1.0"
    modes: [sync]
    inherit_workspace: read_only_base   # "none" (default) | "read_only_base"
    timeout: "3m"                       # Optional override
    retries: 0                          # Default: 0
    secrets:
      llm_api_key: anthropic-prod       # agent slot -> Credential Profile in runtime.toml
    egress:                             # Optional egress override
      allow: []

steps:
  - id: review
    kind: invocation
    agent: "code-reviewer@^1.0"
    depends_on: []
    when: null                          # Optional boolean CEL expression
    retries:
      max: 2
      backoff: exponential              # "fixed" | "exponential" (default)
    allow_consult: [sheriff]            # Keys declared in `flow.consultations`
    secrets:
      llm_api_key: anthropic-prod
    workspace:
      source: git                       # "git" | "local_path"
      connector: 'event.connector'
      credential_by_connector:
        github: github-read
        gitlab: gitlab-read
      # credential: github-read         # Simpler single-provider alternative
      repo: 'event.data.repo'
      clone_url: 'event.data.clone_url'
      head_sha: 'event.data.head_sha'
      base_sha: 'event.data.base_sha'
      # path: "./my-repo"               # Used when source: local_path
      mode: read_only                   # "read_only" (default) | "read_write"
      depth: 50                         # Shallow depth (auto-deepened to merge-base if needed)
      submodules: none                  # "none" (default) | "same_host_https"
      lfs: false                        # Enable git-lfs smudge
      sparse_paths: []                  # Optional partial checkout
    inputs:                             # Key -> CEL expression for `/run/input.json`
      repo: 'event.data.repo'
      pr_number: 'event.data.pr_number'
      head_sha: 'event.data.head_sha'
      base_sha: 'event.data.base_sha'

  - id: post-approval
    kind: action
    depends_on: [review]
    when: 'steps.review.output.verdict == "approve"'
    connector: 'event.connector'
    capability: vcs.pr.create_review
    credential_by_connector:
      github: github-write
      gitlab: gitlab-write
    approval: require_human             # "auto" | "require_human" | "dry_run"
    target:                             # Bound strictly to trusted event context
      repo: 'event.data.repo'
      pr_number: 'event.data.pr_number'
      commit_sha: 'event.data.head_sha'
    params:                             # Values from validated upstream step outputs
      verdict: '"approve"'
      summary: 'steps.review.output.summary'
      comments: 'steps.review.output.comments'
```

### CEL Root Variables

- `event`: full `TriggerEvent` (`event.connector`, `event.type`, `event.concurrency_key`, `event.data.*`, `event.raw.*`).
- `input`: manual input JSON passed to `micro-agents run <flow> --input ...`.
- `steps`: outputs of completed upstream steps (`steps.<step_id>.output.<field>`).

### Concurrency (`concurrency.on_conflict`)

Evaluated **before** `scheduler.max_queue_depth`:

- `cancel_in_progress`: immediately cancels active runs **and** runs paused in `waiting_approval` for the same group (cascading to **Sandboxes** and pending **Actions**; late approvals return `409 Conflict`). A group is scoped to its **Flow**: runs of other Flows that evaluate to the same key are not cancelled.
- A Flow Run that reached a terminal status (`succeeded`, `failed`, `cancelled`, `rejected_capacity`, `interrupted`) keeps it; a later status write (for example a cancel racing completion) is rejected with a conflict. The one exception is `failed` → `waiting_approval` when an Action is resubmitted.
- `queue`: queues the new run behind the active one in that group.
- `allow`: permits parallel runs in the same group.

### Host-Prepared Workspaces

- **`source: git`**: host clones/updates a bare mirror in `<runtime_dir>/workspaces/mirrors/<repo_hash>.git` with safe flags (`core.hooksPath=/dev/null`, `protocol.ext.allow=never`), strips hooks/credentials, deepens to the merge-base of `base_sha..head_sha`, and builds an immutable refcounted RO `ext4` snapshot in `workspaces/snapshots/<key>.ext4`. Mounted at `/dev/vdc` (`/workspace`) so agents can run `git diff $MICRO_AGENTS_BASE_SHA...HEAD` with zero VCS network access.
  - `base_sha` and `head_sha` must be full commit IDs: exactly 40 (SHA-1) or 64 (SHA-256) lowercase hex characters. Abbreviated or uppercase SHAs fail `workspace_prep_failed`.
  - The credential header is scoped to the clone URL's host (`http.<scheme>://<host>/.extraHeader`), and the LFS endpoint is pinned to `<clone_url>/info/lfs`, so a repository's `.lfsconfig` cannot redirect the token to another server.
  - Every git process is killed once `workspace_prep_timeout` elapses.
- **`source: local_path`**: packages a local directory into an ephemeral snapshot cleaned up when the **Flow Run** completes. It is a `micro-agents dev` capability only: strict validation (`micro-agents publish` without `--dev`) rejects it with `local_path_workspace_not_allowed`, and any other daemon refuses such **Flow Runs** (`403` over the API, `workspace_prep_failed` for triggered runs) before anything is staged. The prepared workspace spec must carry the owning `flow_run_id`; a spec without it is rejected so the snapshot is never left uncleaned.

### Host-Only Actions & Approval Gates

- **`approval: auto`**: executes immediately on the host once dependencies succeed.
- **`approval: require_human`**: pauses the **Action** and **Flow Run** in `waiting_approval` and emits an SSE event. An operator inspects `target` and `params` and approves/rejects explicitly by ID (`micro-agents approve <act_id>` or `micro-agents reject <act_id> --reason ...`). **Bulk approval (`--all`) is forbidden** (exit code `2`). Rejected, timed-out, or failed **Actions** can be re-queued via `micro-agents actions resubmit <act_id>`.
- **`approval: dry_run`**: evaluates `target` and `params` and records the result without external side effects.
- **Idempotency & fallback in `vcs.pr.create_review`**: embeds hidden marker `<!-- micro-agents:flow_run=<id>:step=<step_id> -->` to prevent duplicates after crash recovery; if the provider returns HTTP `422` on inline diff comments, falls back to embedding them in the review body with a warning.

### Lifecycle Status Enums

- **`FlowRunStatus`**: `queued`, `running`, `waiting_approval`, `succeeded`, `failed`, `cancelled`, `rejected_capacity`, `interrupted`.
- **`InvocationStatus`**: `queued`, `preparing`, `running`, `succeeded`, `failed`, `cancelled`, `timed_out`, `interrupted`.
- **`ActionStatus`**: `pending`, `waiting_approval`, `approved`, `rejected`, `timed_out`, `executing`, `succeeded`, `failed`, `cancelled`.

---

## 5. Consultations (Inter-Agent Communication)

**Consultations** let a running **Micro Agent** invoke another specialist **Micro Agent** on demand via the host, keeping full **Sandbox** isolation.

### Two-Layer Authorization

Allowed only when ALL hold:

1. Calling agent declares the target and mode in `agents/<caller>.yaml` (`consults:`).
2. The **Flow** configures it in `flows[].consultations` (and, for a root step at depth `0`, authorizes it in `steps[].allow_consult`).
3. `consultation_limits` (`max_depth`, `max_per_invocation`, `max_concurrent_per_invocation`, `max_per_flow_run`) are satisfied and no cycle exists in `call_chain`.

### Modes & Workspace Inheritance

- **`sync`**: caller waits inline for validated JSON and artifact descriptors. Parent stays alive with heartbeats; effective timeout is `min(caller_hint, consult_timeout, parent_remaining)`. Closing port `5003` or cancelling the parent cascades cancellation to the child.
- **`async`**: dispatches a detached **Invocation** under the same **Flow Run** and immediately returns `invocation_id`.
- **`inherit_workspace: read_only_base`**: consulted agent mounts the **same RO `ext4` `/dev/vdc` block** zero-copy via reference counting.
- **Non-fatal errors**: child failures/timeouts return structured JSON (`{ status: "error", code, retryable, invocation_id }`) so the parent degrades gracefully.

### Limits & Timeouts

- **Order of checks**: the host authorizes the target, mode, cycle, depth, input schema and budget **before** it reads any `--attach` payload, so an unauthorized call costs no upload. Attachment file names must be unique within one call (`invalid_attachment` otherwise).
- **Idle streams**: each port `5003` request frame and each attachment frame must arrive within `30s`. At most `16` port `5003` streams are served at once per caller **Sandbox**; further connections wait.
- **One deadline**: a consultation's timeout covers all its attempts. Flow-binding `retries` and transparent infra retries only start while time remains.
- **Callee harvest**: only `/run/output.json` and `/run/artifacts/*` are accepted, each path once, within a `15s` harvest deadline and the `/run/` quotas; anything else fails `callee_harvest_failed` and nothing from that harvest is kept.
- **Unresponsive callees**: every guest reply before exec (port accepts, `Prepared`, `Staged`) must arrive within `30s` and the consultation deadline, and caller cancellation stops the callee at any step.
- **Nested consultations**: callee **Sandboxes** at `depth < max_depth` receive `/run/runtime/mcp-config.json` and a port `5003` listener scoped to `callee.consults` ∩ `flows[].consultations`, with monotonic `inherit_workspace` (`none` blocks grandchildren from inheriting) and `attempt`-scoped `async` child cleanup on retry; at `depth >= max_depth`, MCP config is omitted and port `5003` streams are dropped.

### Using `ma-consult` Inside a Sandbox

The **Runtime** mounts `/opt/micro-agents/bin/ma-consult` (RO) and, when at least one consultation target is authorized, generates `/run/runtime/mcp-config.json` exposing `consult_<agent>` (sync) and `dispatch_<agent>` (async) MCP tools. Direct CLI inside the **Sandbox**:

```bash
ma-consult mcp                                         # JSON-RPC 2.0 MCP server over stdio
ma-consult list                                        # List authorized targets & input_schema
ma-consult sync <agent> --input '{"...":...}' [--attach <file>] [--timeout 30s] [--idempotency-key <k>]
ma-consult async <agent> --input @input.json [--attach <file>] [--idempotency-key <k>]
ma-consult cancel <inv_id>
ma-consult fetch <inv_id> <artifact_name> [--out-dir <dir>]
```

`ma-consult` gives up on a port `5003` read or write after `2h` of silence from the host. `ma-consult mcp` answers `initialize` with the client's `protocolVersion` when it is one of `2024-11-05`, `2025-03-26` or `2025-06-18`, and with `2024-11-05` otherwise.
