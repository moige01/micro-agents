---
name: create-manifest-bundle
description: >-
  Interactively scaffold and validate a usable micro-agents manifest folder
  (triggers/, agents/, flows/, runtime.toml) conforming to TriggerManifest,
  AgentManifest, FlowManifest, and RuntimeConfig. Validates image availability
  (proposing build-agent-rootfs if missing) and delivers the bundle to WSL2
  ma-sandbox on Windows (proposing wsl2-sandbox-init if absent). Use when
  creating a new micro-agents workflow, project, or manifest folder.
---

# Create a Usable `micro-agents` Manifest Folder

Scaffold a schema-valid `micro-agents` bundle containing `triggers/`, `agents/`, `flows/`, and `runtime.toml`, ensure every referenced agent image exists, deliver the bundle onto native Linux `ext4` inside WSL2 `ma-sandbox` on Windows, and verify it with `micro-agents validate`.

Consult [`references/manifest-schemas.md`](./references/manifest-schemas.md) before authoring any YAML or TOML file; every manifest struct enforces `#[serde(deny_unknown_fields)]` and `schema_version: "v1"`.

## Steps

### 1. Detect Host OS and Prepare the Execution Target

Determine the host OS (`Windows`, `Linux`, or `macOS`) before collecting paths or checking images:

- **Windows**:
  1. Check whether the WSL2 instance `ma-sandbox` exists:

     ```powershell
     $env:WSL_UTF8 = "1"; (wsl.exe --list --quiet) -replace "\0","" | ForEach-Object { $_.Trim() } | Where-Object { $_ }
     ```

  2. If `ma-sandbox` is **absent**: stop and propose running the `wsl2-sandbox-init` skill (`.agents/skills/wsl2-sandbox-init/SKILL.md`) to create and provision `ma-sandbox`. Wait for explicit user approval before running it.
     - **User allows**: read and execute `wsl2-sandbox-init` until `ma-sandbox` is ready.
     - **User declines**: continue in local-only mode on Windows; record that WSL2 delivery, Linux image checks, and `micro-agents validate` inside `ma-sandbox` are skipped.
  3. If `ma-sandbox` **exists** (or was just created): use `/var/lib/micro-agents` as `runtime_dir`, `linux/amd64` as target platform, and `~/manifests/<bundle-name>` (under `~/manifests` on native `ext4`) as the WSL2 destination path for all manifests.

- **Linux or macOS**:
  1. Operate natively (`linux/amd64` or `linux/arm64` matching `uname -m`).
  2. Default manifest root is `~/micro-agents/manifests` (placing the bundle at `~/micro-agents/manifests/<bundle-name>`); ask the user whether to keep this default folder or specify their own output folder.
  3. Confirm `runtime_dir` (default `/var/lib/micro-agents` on Linux, `~/.local/share/micro-agents` on macOS) and VMM backend (`firecracker` on Linux, `vz` on macOS, or `fake` for local dry-runs).

**Done when:** Host OS, execution target (`ma-sandbox` ready vs local-only on Windows, or native Linux/macOS), destination manifest root (`~/manifests` in `ma-sandbox` on Windows; `~/micro-agents/manifests` or user-specified folder on Linux/macOS), `runtime_dir`, and target platform are settled.

### 2. Gather Bundle Requirements from the User

Ask the user for any missing details in one concise batch (omit questions the user already answered):

1. **Purpose & Workflow (what it should do)**:
   - Bundle name and output folder:
     - **Windows (`ma-sandbox`)**: all manifests live under `~/manifests` inside `ma-sandbox` (`~/manifests/<bundle-name>`).
     - **Linux or macOS**: default folder is `~/micro-agents/manifests` (`~/micro-agents/manifests/<bundle-name>`); ask the user whether to keep this default or specify their own output folder.
   - How it starts: Trigger (`http`, `cron`, `github`, `gitlab` with `push` / `poll` / `push_or_poll`, optional `filter` CEL, `schedule` or `repos`/`events`), or manual `micro-agents run` (`triggers: []`).
   - Flow topology: single or multi-step DAG, optional `workspace` (`git` or `local_path`), optional host-only `action` step (`approval: auto | require_human | dry_run`), optional `concurrency` or `consultations`.
2. **Image & Agent CLI (what image)**:
   - Agent image reference (`<repo>@sha256:<64hex>`, local OCI tag, or coding agent CLI such as `claude`, `codex`, `opencode`, `pi`, `agy`, or custom).
   - `cli.profile` (`claude | codex | opencode | custom`), `output_mode` (`file` or `stdout_json`), optional `command`/`args`, and resource limits/timeout (defaults: `vcpus: 2`, `memory_mib: 1024`, `scratch_disk_mib: 1024`, `timeout: "5m"`).
3. **Input**:
   - Required/optional input fields, types, and constraints for `AgentManifest.input_schema` (JSON Schema Draft 2020-12).
   - How `FlowStep.inputs` maps CEL expressions from `event.data.*`, `input.*`, or upstream `steps.<id>.output.*`.
4. **Output**:
   - Required/optional output fields, types, and enums for `AgentManifest.output_schema` (JSON Schema Draft 2020-12).
   - How downstream steps or Actions consume `steps.<id>.output.*` (if multi-step).
5. **Secrets & Egress**:
   - Logical secret slots needed by each agent (e.g., `llm_api_key` -> env var `ANTHROPIC_API_KEY` or `OPENAI_API_KEY`) and any trigger/workspace/action credentials (webhook HMAC/token, GitHub App, GitLab PAT).
   - Backing `runtime.toml` `[credentials.<profile>]` type (`static_header`, `hmac_secret`, `static_token`, `github_app`, `gitlab_token`), secret store provider (`encrypted_file` default or `env_file`), and any extra `egress.allow` domains (default `[]` = Credential Profile hosts only).

**Done when:** Purpose/triggers/flow steps, image/CLI, input schema + CEL mapping, output schema, and secrets/credential profiles are all explicitly confirmed.

### 3. Validate Image Availability (Gate `build-agent-rootfs` on Approval)

Check whether every requested agent image already exists in the execution target before pinning `agents/*.yaml`:

1. **Inspect existing rootfs block images** in `<runtime_dir>/images/` (via `wsl.exe -d ma-sandbox -- bash -lc 'ls -lh /var/lib/micro-agents/images/*.ext4 2>/dev/null || true'` on Windows, or directly on Linux/macOS):
   - If the user provided a pinned `@sha256:<64hex>` reference, check whether `<runtime_dir>/images/<digest>.ext4` exists.
   - If the user named a CLI or tag (e.g., `claude`, `codex`, `opencode`, `local/<agent>:dev`), also check local OCI images (`podman images` / `docker images`) in the execution target.
2. **When the image is missing** (no matching `<runtime_dir>/images/<digest>.ext4` and no verified pinned registry image):
   - Stop and report that the image does not exist yet in `<runtime_dir>/images/`.
   - Propose running the `build-agent-rootfs` skill (`.agents/skills/build-agent-rootfs/SKILL.md`) inside the execution target (`ma-sandbox` on Windows, or native Linux/macOS) to build, smoke-test, and install `<runtime_dir>/images/<sha256>.ext4`. Wait for explicit user approval.
   - **User allows**: read and execute `build-agent-rootfs`, then record the exact pinned `local/<agent>@sha256:<digest>` and verified `cli` config (`profile`, `output_mode`, `command`, `args`).
   - **User declines**: warn that strict `micro-agents validate` and runtime execution require a pinned `@sha256:<64hex>` image backed by `<runtime_dir>/images/<digest>.ext4` (or a pullable pinned OCI registry image), and ask whether to proceed with an unpinned dev tag (`--dev` validation only) or switch to an existing image.

**Done when:** Every agent's `image` field resolves to a verified existing image or a newly built `<runtime_dir>/images/<sha256>.ext4` from `build-agent-rootfs`, or the user explicitly accepted a `--dev` placeholder after warning.

### 4. Generate the Manifest Folder (`triggers/`, `agents/`, `flows/`, `runtime.toml`)

Read [`references/manifest-schemas.md`](./references/manifest-schemas.md) and write the complete bundle directory (`~/micro-agents/manifests/<bundle-name>` or user-chosen path on Linux/macOS; on Windows with `ma-sandbox`, stage locally and deliver to `~/manifests/<bundle-name>` in Step 5):

```text
<bundle-dir>/
├── runtime.toml
├── triggers/<trigger-name>.yaml   # omit directory files only if strictly manual-run (triggers: [])
├── agents/<agent-name>.yaml
└── flows/<flow-name>.yaml
```

Enforce all static invariants while writing:

- Include `schema_version: "v1"` in every YAML file and `schema_version = "v1"` in `runtime.toml`; omit unknown or unused optional keys.
- Match every `flows[].triggers[].ref` to a `triggers/*.yaml` `name`, and every `flows[].steps[].agent` (and `consultations[].agent`) to an `agents/*.yaml` `name` + semver `version`.
- Map every `agents[].secrets.<slot>` in `flows[].steps[].secrets.<slot>` to a `[credentials.<profile>]` defined in `runtime.toml`. Never embed raw API keys or tokens in manifests or `runtime.toml`.
- Cover every connector bound by `flows[].triggers` in `credential_by_connector` whenever a step or workspace uses `connector: 'event.connector'`.
- Author valid JSON Schema Draft 2020-12 for `input_schema` and `output_schema`, valid MiniJinja referencing `input.*` in `prompt_template` (instructing `/run/output.json` when `output_mode: file`), and valid CEL in all expression fields (quote string literals inside YAML strings, e.g., `'"approve"'`).
- Set `runtime_dir` in `runtime.toml` to a native Linux filesystem path (`/var/lib/micro-agents` for Linux/WSL2 — keep `runtime_dir` off `/mnt/*` DrvFs mounts) and match `[vmm].backend` to the target host.

**Done when:** `triggers/`, `agents/`, `flows/`, and `runtime.toml` are written with zero unknown fields, zero raw secrets, and consistent cross-file references.

### 5. Deliver to WSL2 `ma-sandbox` (Windows) and Validate

- **Windows with `ma-sandbox` active**:
  Sync the generated folder onto native `ext4` inside `ma-sandbox` and run `micro-agents validate` in one step using [`scripts/sync-to-wsl2.ps1`](./scripts/sync-to-wsl2.ps1):

  ```powershell
  pwsh -NoProfile -ExecutionPolicy Bypass -File .agents/skills/create-manifest-bundle/scripts/sync-to-wsl2.ps1 `
    -SourceDir "<local-bundle-dir>" `
    -TargetDir "~/manifests/<bundle-name>" `
    -Validate
  ```

  Append `-Dev` only when the user explicitly opted into an unpinned dev image tag in Step 3.

- **Linux or macOS**:
  Run validation directly:

  ```bash
  micro-agents --config "<bundle-dir>/runtime.toml" validate "<bundle-dir>"
  ```

  Append `--dev` only when the user explicitly opted into an unpinned dev image tag.

- **Windows without `ma-sandbox`** (user declined in Step 1):
  Validate locally if `micro-agents` is available, or verify every field manually against [`references/manifest-schemas.md`](./references/manifest-schemas.md) and note that full Linux runtime validation awaits `ma-sandbox`.

If validation reports any issue, fix the affected manifest(s), re-sync (on Windows), and re-run validation until exit code `0`.

**Done when:** On Windows with `ma-sandbox`, the bundle is synced onto native `ext4` with LF line endings, and `micro-agents validate` passes with exit code `0` and zero issues.

### 6. Report Summary and Operator Next Steps

Report concisely to the user:

1. Created files (inside `ma-sandbox` at `~/manifests/<bundle-name>` on Windows, or under `~/micro-agents/manifests/<bundle-name>` / the user-specified folder on Linux/macOS).
2. Agent image status (existing verified image, newly built `.ext4` via `build-agent-rootfs` with exact `@sha256:<digest>`, or dev placeholder).
3. Validation result (`micro-agents validate` strict vs `--dev`).
4. Exact next commands to populate secrets and run the workflow:
   - One `micro-agents --config <runtime.toml> secrets set <secret_name> --from-env <ENV_VAR>` command per secret referenced in `[credentials.*]` (prefixed with `wsl -d ma-sandbox --` on Windows).
   - Dev run command: `micro-agents --config <runtime.toml> dev --manifests <bundle-dir> --backend firecracker` (or `--backend fake` for dry-run testing).
   - Manual run / trigger command: `micro-agents run <flow-name> --input '{...}'` or `micro-agents trigger <trigger-name> --payload '{...}'`.
