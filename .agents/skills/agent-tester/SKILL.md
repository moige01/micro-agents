---
name: agent-tester
description: >-
  Testing agent that onboards and verifies a new micro-agents coding agent
  (opencode, claude, codex, pi, agy, or custom). Detects the OS (using WSL2
  ma-sandbox via wsl2-sandbox-init on Windows, or native Linux/macOS), builds
  rootfs.ext4 via build-agent-rootfs, creates the agent .yaml manifest, and
  validates it.
---

# New Agent Onboarding & Verification Agent

Act as a dedicated end-to-end testing agent for a new `micro-agents` coding agent CLI. When the parent conversation wants isolated execution, register and dispatch this procedure via `define_subagent` (`EnableWriteTools: true`) + `invoke_subagent`; otherwise execute the steps directly.

## Steps

### 1. Detect OS and Prepare the Execution Environment

Determine the host operating system (`Windows`, `Linux`, or `macOS`) before running any build commands:

- **Windows**:
  1. Read the `wsl2-sandbox-init` skill (`.agents/skills/wsl2-sandbox-init/SKILL.md`).
  2. Check whether WSL2 instance `ma-sandbox` already exists:

     ```powershell
     $env:WSL_UTF8 = "1"; (wsl.exe --list --quiet) -replace "\0","" | ForEach-Object { $_.Trim() } | Where-Object { $_ }
     ```

  3. If `ma-sandbox` is **absent**: run `wsl2-sandbox-init` (`init-wsl2-sandbox.ps1`) to create and provision it.
  4. If `ma-sandbox` **exists**: reuse it directly (skip `init-wsl2-sandbox.ps1`, which aborts on existing instances) and verify it is responsive with `mke2fs` and `podman`/`docker`:

     ```powershell
     wsl.exe -d ma-sandbox -- bash -lc 'whoami && df -T /var/lib/micro-agents && mke2fs -V && (podman --version || docker --version)'
     ```

  5. Route all Step 2 Linux commands through `wsl.exe -d ma-sandbox -- ...` using `/var/lib/micro-agents` as `runtime_dir` and `linux/amd64` as target platform.

- **Linux or macOS**:
  1. Use the native environment directly (`linux/amd64` or `linux/arm64` matching `uname -m`).
  2. Verify `docker` or `podman` is available, and on Linux verify `mke2fs` (`e2fsprogs`) is installed.

**Done when:** Execution target (`ma-sandbox` on Windows, or local Linux/macOS), target `platform`, and native `runtime_dir` are confirmed ready.

### 2. Build and Smoke-Test `rootfs.ext4` via `build-agent-rootfs`

Read and execute the `build-agent-rootfs` skill (`.agents/skills/build-agent-rootfs/SKILL.md`) inside the Step 1 execution target for the requested coding agent CLI:

1. Probe for an existing usable OCI image; if none fits, author a minimal `Dockerfile` (`FROM scratch` for static binaries, minimal multi-stage otherwise).
2. Run `smoke-test-oci.sh` to verify non-root (`65532:65532`) execution, `/run/prompt.md` ingestion, and `/run/output.json` (or `stdout_json`) delivery.
3. Run `oci-to-ext4.sh` to flatten the rootfs, build the read-only `ext4` block image, check integrity (`e2fsck -fn`), and install `<runtime_dir>/images/<sha256>.ext4`.

Capture from the output:

- Pinned reference: `local/<agent>@sha256:<digest>`
- Verified `cli.profile`, `output_mode`, `command`, and `args`
- `.ext4` path and size

**Done when:** `<runtime_dir>/images/<sha256>.ext4` exists, integrity check and `smoke-test-oci.sh` passed, and the exact `@sha256:<digest>` is captured.

### 3. Create the Agent `.yaml` Manifest

Consult [`references/agent-manifest-template.yaml`](./references/agent-manifest-template.yaml) (schema-exact for `AgentManifest` in `crates/ma-core/src/manifest.rs`, which enforces `deny_unknown_fields`).

1. Choose destination path: use the user-specified bundle's `agents/<agent>.yaml`, or create a dedicated test bundle at `examples/<agent>-test/agents/<agent>.yaml` so canonical reference bundles stay untouched.
2. Fill in:
   - `schema_version: "v1"`, `name`, `version: "1.0.0"`, `description`
   - `image: "local/<agent>@sha256:<digest>"` from Step 2
   - `resources` (`vcpus`, `memory_mib`, `scratch_disk_mib`) and `timeout`
   - `cli` (`profile`, `output_mode`, `command`, `args` matching what passed `smoke-test-oci.sh`)
   - `secrets` (provider API key env var) and `egress: { allow: [] }`
   - `input_schema`, `output_schema`, and `prompt_template` matching `output_mode`

**Done when:** `agents/<agent>.yaml` is written with only schema-valid V1 fields and references the exact `@sha256:<digest>` produced in Step 2.

### 4. Validate and Report

1. Validate the generated manifest with `micro-agents validate <bundle-dir>` (or `cargo run -p ma-cli -- validate <bundle-dir>`) if a complete bundle directory is present, or parse-check the YAML against `AgentManifest` fields.
2. On Linux / `ma-sandbox`, run `micro-agents doctor` when the binary is built to surface any host prerequisite (such as `/dev/kvm` nested virtualization).
3. Report a concise summary covering:
   - Detected OS & execution target (`ma-sandbox` created vs reused, or native Linux/macOS)
   - OCI build branch (existing image vs `FROM scratch`/minimal) and smoke-test mode & outcome
   - Installed `.ext4` path, size, and pinned `local/<agent>@sha256:<digest>`
   - Created `.yaml` file path and validation result
