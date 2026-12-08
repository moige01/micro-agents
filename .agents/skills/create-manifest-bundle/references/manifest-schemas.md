# Micro Agents V1 Manifest & `runtime.toml` Schema Reference

Schema-exact reference derived from `crates/ma-core/src/manifest.rs`, `crates/ma-core/src/config.rs`, and `crates/ma-core/src/validate.rs`. Every struct enforces `#[serde(deny_unknown_fields)]` and requires `schema_version: "v1"` (`schema_version = "v1"` in TOML).

---

## 1. `TriggerManifest` (`triggers/<name>.yaml`)

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `schema_version` | string | yes | Must be `"v1"`. |
| `name` | string | yes | Unique across bundle; referenced by `flows[].triggers[].ref`. |
| `connector` | string | yes | `"github"`, `"gitlab"`, `"http"`, or `"cron"`. |
| `mode` | enum | yes | `"push"`, `"poll"`, or `"push_or_poll"`. |
| `webhook_credential` | string | optional | Credential Profile name in `runtime.toml` (for push webhooks). |
| `poll_credential` | string | optional | Credential Profile name in `runtime.toml` (for polling). |
| `poll_interval` | humantime string | optional | e.g. `"60s"`, `"5m"` (for `poll` / `push_or_poll`). |
| `schedule` | string | cron only | UTC 5-field cron expression; required and parsed for `connector: cron` (`invalid_cron_schedule`). |
| `repos` | `string[]` | optional | Repo allowlist / poller targets (globs supported, e.g. `"acme/*"`). |
| `events` | `string[]` | optional | Accepted canonical event types (e.g. `vcs.pr.opened`, `http.webhook`, `cron.tick`). |

### Templates

```yaml
# HTTP webhook / local trigger (triggers/webhook.yaml)
schema_version: "v1"
name: task-webhook
connector: http
mode: push
webhook_credential: webhook-hmac   # omit if only invoked locally via `micro-agents trigger`
events:
  - http.webhook
```

```yaml
# Cron trigger (triggers/daily-job.yaml)
schema_version: "v1"
name: daily-job
connector: cron
mode: poll
schedule: "0 9 * * *"
events:
  - cron.tick
```

```yaml
# GitHub / GitLab VCS trigger (triggers/github-pr.yaml)
schema_version: "v1"
name: github-pr
connector: github                  # or "gitlab"
mode: push_or_poll                 # push | poll | push_or_poll
webhook_credential: github-webhook
poll_credential: github-read
poll_interval: "60s"
repos:
  - "org/repo"
events:
  - vcs.pr.opened
  - vcs.pr.synchronized
```

---

## 2. `AgentManifest` (`agents/<name>.yaml`)

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `schema_version` | string | yes | Must be `"v1"`. |
| `name` | string | yes | Unique with `version`. |
| `version` | semver string | yes | Valid semver, e.g. `"1.0.0"`. |
| `description` | string | optional | Human-readable summary. |
| `image` | string | yes | Pinned `<repo>@sha256:<64-lowercase-hex>` in strict mode (`--dev` relaxes). |
| `resources` | object | yes | `{ vcpus (>0), memory_mib (>0), scratch_disk_mib }`. |
| `timeout` | humantime string | yes | Max execution time, e.g. `"5m"`, `"10m"`; greater than zero and at most `7d` (`invalid_timeout`). |
| `cli` | object | yes | `{ profile, output_mode?, command?, args?, workdir? }`. |
| `secrets` | map | optional | `<logical_slot>: { env: <ENV_VAR> }` receiving `ma_sec_*` Sentinel Token. |
| `env` | map | optional | Static env vars (`Runtime > manifest > OCI`). |
| `egress` | object | optional | `{ allow: [] }` (empty = Credential Profile hosts only). See **Egress ports** below. |
| `consults` | list | optional | `[{ agent: "name@^1.0", modes: [sync, async] }]`. |
| `input_schema` | object | yes | JSON Schema Draft 2020-12 object validating `/run/input.json`. |
| `output_schema` | object | yes | JSON Schema Draft 2020-12 object validating output JSON. |
| `prompt_template` | string | yes | MiniJinja template rendered to `/run/prompt.md` (variables: `input.*`). |

- **`cli.profile`**: `claude` | `codex` | `opencode` | `custom`.
- **`cli.output_mode`**: `file` (default; writes `/run/output.json`) | `stdout_json` (extracts structured JSON from stdout).
- **Egress ports**: an `egress.allow` entry or Credential Profile `hosts` entry without a port permits TLS on `443` only. Spell any other port as `host:port` (e.g. `registry.example.com:8443`); plaintext HTTP needs an explicit `host:80`.

### Template

```yaml
schema_version: "v1"
name: "<agent-name>"
version: "1.0.0"
description: "<concise description>"
image: "local/<agent-name>@sha256:<64-lowercase-hex>"

resources:
  vcpus: 2
  memory_mib: 1024
  scratch_disk_mib: 1024
timeout: "5m"

cli:
  profile: custom                  # claude | codex | opencode | custom
  output_mode: file                # file | stdout_json
  # command: "/usr/local/bin/<wrapper>"   # omit if using profile default
  # args: []
  # workdir: "/workspace"

secrets:
  llm_api_key:
    env: ANTHROPIC_API_KEY

egress:
  allow: []

input_schema:
  type: object
  additionalProperties: false
  required: [task]
  properties:
    task:
      type: string
      minLength: 1

output_schema:
  type: object
  additionalProperties: false
  required: [status, summary]
  properties:
    status:
      enum: [ok, error]
    summary:
      type: string
      minLength: 1

prompt_template: |
  Complete the following task:
  {{ input.task }}

  Write your final JSON result matching the required schema to `/run/output.json`.
```

---

## 3. `FlowManifest` (`flows/<name>.yaml`)

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `schema_version` | string | yes | Must be `"v1"`. |
| `name` | string | yes | Unique across bundle. |
| `triggers` | list | optional | `[{ ref: "<trigger-name>", filter?: "<CEL bool>" }]` (empty for manual `run`). |
| `concurrency` | object | optional | `{ group: "<CEL string>", on_conflict: cancel_in_progress \| queue \| allow }`. |
| `fail_fast` | bool | optional | Default `false`. |
| `consultation_limits` | object | optional | `{ max_depth, max_per_invocation, max_concurrent_per_invocation, max_per_flow_run }`. |
| `consultations` | map | optional | `<key>: { agent, modes?, inherit_workspace?, timeout?, retries?, secrets?, egress? }`. |
| `steps` | list | yes | Non-empty acyclic DAG of `FlowStep` objects. |

### `FlowStep` Fields

Common: `id` (unique), `kind` (`invocation` | `action`), `depends_on` (`string[]`), `when` (CEL bool).

- **`kind: invocation`**:
  - `agent` (required): semver ref, e.g. `"my-agent@^1.0"`.
  - `retries`: `{ max: 0..=100, backoff: fixed | exponential }`.
  - `allow_consult`: keys declared under `flow.consultations`.
  - `secrets`: `{ <agent_slot>: <credential_profile_name> }`; every slot must be declared in the agent's `secrets` (`unknown_secret_slot`).
  - `workspace`: `{ source: git | local_path, connector?, credential_by_connector?, credential?, repo?, clone_url?, head_sha?, base_sha?, path?, mode: read_only | read_write, depth?, submodules?, lfs?, sparse_paths? }`. `local_path` is a `micro-agents dev` capability: strict validation rejects it with `local_path_workspace_not_allowed`.
  - `inputs`: map of `<input_key>: '<CEL expression>'`.
- **`kind: action`**:
  - `connector` (required): literal connector or `'event.connector'`.
  - `capability`: connector capability ID (e.g. `vcs.pr.create_review`).
  - `credential` or `credential_by_connector` (must cover every trigger connector when `connector: 'event.connector'`).
  - `approval`: `auto` | `require_human` | `dry_run`.
  - `target`: map of `<key>: '<CEL expression>'` (bound from trusted event context).
  - `params`: map of `<key>: '<CEL expression>'` (e.g. `'steps.step_id.output.summary'`, literal string `'"approve"'`).

### CEL Root Variables

- `event`: `TriggerEvent` (`event.connector`, `event.type`, `event.concurrency_key`, `event.data.*`, `event.raw.*`).
- `input`: manual input JSON passed to `micro-agents run <flow> --input '{...}'`.
- `steps`: completed upstream outputs (`steps.<step_id>.output.<field>`).

### Template

```yaml
schema_version: "v1"
name: "<flow-name>"

triggers:
  - ref: task-webhook

fail_fast: true

steps:
  - id: run-agent
    kind: invocation
    agent: "<agent-name>@^1.0"
    retries:
      max: 1
      backoff: exponential
    secrets:
      llm_api_key: anthropic-prod
    inputs:
      task: 'has(input.task) ? input.task : event.data.task'
```

---

## 4. `RuntimeConfig` (`runtime.toml`)

Requires `schema_version = "v1"` and rejects unknown keys. On Linux / WSL2 `ma-sandbox`, `runtime_dir` must reside on a native Linux filesystem (e.g. `/var/lib/micro-agents`), never a Windows DrvFs mount (`/mnt/*`).

### Minimal Usable Template

```toml
schema_version = "v1"
runtime_dir = "/var/lib/micro-agents"

[vmm]
backend = "firecracker"                 # "firecracker" (Linux/WSL2) | "vz" (macOS) | "fake"
isolation_mode = "direct"               # "direct" | "jailer"
boot_timeout = "10s"
heartbeat_interval = "5s"
heartbeat_timeout = "15s"
teardown_grace = "5s"
shutdown_drain_timeout = "30s"

[listeners.operator]
uds_path = "/var/lib/micro-agents/run/runtime.sock"
http_bind = "127.0.0.1:8080"

# Include only when webhook triggers are used:
# [listeners.webhooks]
# http_bind = "0.0.0.0:8081"

[listeners.observability]
http_bind = "127.0.0.1:9090"

[object_store]
url = "file:///var/lib/micro-agents/objects"

[secrets]
provider = "encrypted_file"             # "encrypted_file" | "env_file"
file = "/var/lib/micro-agents/secrets.enc"

[egress.ceiling]
deny_domains = ["*.internal", "metadata.google.internal"]
sentinel_exfiltration_mode = "block_and_flag"

# --- Credential Profiles (add only those referenced by manifests) ---
[credentials.anthropic-prod]
type = "static_header"
secret = "anthropic_api_key"
hosts = ["api.anthropic.com"]
header = "x-api-key"
```

### Supported `[credentials.<name>]` Profile Types

```toml
# 1. static_header (LLM APIs / bearer APIs)
[credentials.openai-prod]
type = "static_header"
secret = "openai_api_key"
hosts = ["api.openai.com"]
header = "Authorization"
prefix = "Bearer "

# 2. hmac_secret (GitHub or generic HTTP webhook HMAC verification)
[credentials.webhook-hmac]
type = "hmac_secret"
algorithm = "sha256"
secret = "webhook_hmac_secret"

# 3. static_token (GitLab or static-header webhook verification)
[credentials.gitlab-webhook]
type = "static_token"
secret = "gitlab_webhook_token"

# 4. github_app (GitHub polling, git clone, PR review actions)
[credentials.github-read]
type = "github_app"
app_id = 123456
installation_id = 98765432
private_key_secret = "github_app_private_key"
permissions = { contents = "read", pull_requests = "read" }

# 5. gitlab_token (GitLab polling, git clone, MR review actions)
[credentials.gitlab-read]
type = "gitlab_token"
secret = "gitlab_read_pat"
host = "gitlab.com"
```

> **GitHub Fine-Grained PAT note (personal/dev alternative to `github_app`):**
>
> - GitHub REST API (`api.github.com` polling and `vcs.pr.create_review`) accepts `Authorization: Bearer <pat>` via `type = "static_token"`.
> - GitHub HTTPS `git clone` for **private** repos requires `Authorization: Basic base64("x-access-token:<pat>")` via a separate `type = "static_header"` profile (`hosts = ["github.com"]`, `header = "Authorization"`, `prefix = "Basic "`).
> - GitHub rejects `approve` and `request_changes` (HTTP `422`) on PRs authored by the same account that owns the PAT; use `verdict: '"comment"'` when testing against your own PRs, or use a `github_app` / bot account.

---

## 5. Static Validation Checklist (`crates/ma-core/src/validate.rs`)

`micro-agents --config <dir>/runtime.toml validate <dir>` enforces:

1. `schema_version: "v1"` and zero unknown fields in every YAML and `runtime.toml`.
2. Unique trigger names, unique `(agent.name, agent.version)` pairs, unique flow names, unique step IDs per flow.
3. Valid semver on `agent.version` and resolvable `name@constraint` references.
4. Pinned `@sha256:<64-lowercase-hex>` on `agent.image` in strict mode (relaxed only with `--dev`).
5. `resources.vcpus > 0`, `resources.memory_mib > 0`, `0 < timeout <= 7d`, `retries.max <= 100`, and a parseable `schedule` on cron triggers.
6. Valid JSON Schema Draft 2020-12 objects in `input_schema` and `output_schema`.
7. Valid MiniJinja syntax in `prompt_template`.
8. Valid CEL expressions in `filter`, `concurrency.group`, `when`, `inputs`, `workspace.*`, `connector`, `target`, and `params`.
9. Acyclic flow step DAG (`cyclic_flow_dag`) and acyclic static consultation graph (`cyclic_consultation_graph`).
10. Every referenced Credential Profile exists in `runtime.toml`, every step `secrets` slot is declared by its agent, and `credential_by_connector` covers every trigger connector whenever `connector: 'event.connector'` is used.
11. No `workspace.source: local_path` outside `--dev` (`local_path_workspace_not_allowed`); such bundles run only under `micro-agents dev`.
