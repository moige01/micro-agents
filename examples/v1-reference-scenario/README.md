# Micro Agents V1 Reference Scenario

Canonical cross-provider V1 reference bundle implementing the end-to-end architecture contract in [`docs/architecture/v1-reference-scenario.md`](../../docs/architecture/v1-reference-scenario.md):

> **GitHub/GitLab PR Trigger -> `code-reviewer` Micro Agent -> on-demand `sync` Consultation with `sheriff` Micro Agent -> host-only PR review Action**

## Bundle Contents

- `runtime.toml` — Host operational configuration, three isolated listeners, egress ceiling (`block_and_flag`), and typed Credential Profiles (`anthropic-prod`, `github-webhook`, `github-read`, `github-write`, `gitlab-webhook`, `gitlab-read`, `gitlab-write`).
- `triggers/github-pr.yaml` & `triggers/gitlab-mr.yaml` — Hybrid `push_or_poll` PR/MR Triggers with repo allowlists and conditional `ETag` polling.
- `agents/code-reviewer.yaml` — `output_mode: file` reviewer Micro Agent with LLM-only egress, zero VCS egress, and authorized `sync` Consultation against `sheriff@^1.0`.
- `agents/sheriff.yaml` — `output_mode: stdout_json` security specialist Micro Agent with zero consultation targets.
- `flows/pr-review.yaml` — Single cross-provider Flow (`connector: 'event.connector'`, `credential_by_connector`, `cancel_in_progress`, zero-copy `read_only_base` Workspace sharing, `approval: auto` for `post-review`, and `approval: require_human` for `post-approval`).

## Quickstart

### 1. Validate `runtime.toml` and Manifests

```bash
micro-agents --config examples/v1-reference-scenario/runtime.toml \
  validate examples/v1-reference-scenario
```

### 2. Provision Host Secrets & Start the Daemon

```bash
micro-agents init --runtime-dir /var/lib/micro-agents
micro-agents secrets set anthropic_api_key
micro-agents secrets set github_pr_webhook_hmac
micro-agents secrets set github_app_private_key
micro-agents secrets set gitlab_mr_webhook_token
micro-agents secrets set gitlab_read_pat
micro-agents secrets set gitlab_write_pat

micro-agents --config examples/v1-reference-scenario/runtime.toml daemon
```

### 3. Publish the Immutable Manifest Bundle

```bash
micro-agents publish examples/v1-reference-scenario
micro-agents bundles list
```

### 4. Inspect Runs & Approve Pending PR Approvals

```bash
micro-agents inspect <flow_run_id>
micro-agents actions list --status waiting_approval
micro-agents approve <action_id>
```

### 5. Local Development Mode

```bash
micro-agents dev --manifests examples/v1-reference-scenario --backend fake
```
