---
name: build-agent-rootfs
description: >-
  Package a coding agent CLI into an OCI image and convert it to a micro-agents
  read-only rootfs.ext4 under <runtime_dir>/images/.
---

# Build Coding Agent `rootfs.ext4`

Package a coding agent CLI into a verified OCI image and convert its flattened rootfs into a digest-named, read-only `ext4` block image for `micro-agents` Firecracker/VZ Sandboxes.

Consult [`references/guest-contract.md`](./references/guest-contract.md) whenever building a custom `Dockerfile`, choosing a `CliProfile`, or wiring an agent manifest.

## Steps

### 1. Fix Target Parameters

Confirm or infer from the user's request and repo config:

- **Agent CLI**: e.g. `opencode`, `claude`, `codex`, `pi`, `agy`, or custom binary/package.
- **Target platform**: `linux/amd64` (Firecracker on x86_64 Linux/WSL 2) or `linux/arm64` (macOS `vz` or ARM64 Linux).
- **Output mode**: `file` (agent writes `/run/output.json`, default) or `stdout_json` (agent emits final JSON/NDJSON on stdout).
- **Runtime dir**: host `<runtime_dir>` (default `/var/lib/micro-agents`) where `<runtime_dir>/images/<sha256>.ext4` will be installed.
- **Build dir** (`<build_dir>`): folder for all `Dockerfile`s, wrapper scripts, and OCI build contexts (created with `mkdir -p <build_dir>`):
  - **Windows (WSL2 `ma-sandbox`)**: `~/builds/<agent>` (all builds live under `~/builds`).
  - **Linux or macOS**: default `~/micro-agents/builds/<agent>` (under `~/micro-agents/builds`); ask the user whether to keep this default folder or specify their own build folder.

**Done when:** Agent name, `platform`, `output_mode`, `runtime_dir`, and `<build_dir>` are explicit.

### 2. Acquire or Build the OCI Image

Check whether a usable OCI image already exists before authoring a custom build:

1. **Probe local and upstream images**:
   - Check local images (`docker images` / `podman images`).
   - Check known official registries (e.g. `ghcr.io/anomalyco/opencode`, vendor GHCR/Docker Hub repos) or search upstream docs for an official Linux OCI image matching the target platform.
2. **Audit any candidate image** against [`references/guest-contract.md`](./references/guest-contract.md):
   - Binary present on standard `PATH` and executable (`0755`) as UID `65532` (non-root).
   - System CA bundle present at `/etc/ssl/certs/ca-certificates.crt`.
   - Prompt ingestion path works with `/run/prompt.md` (`MICRO_AGENTS_PROMPT_PATH`) and `output_mode`.
3. **Choose the build branch** (place every `Dockerfile`, wrapper script, and build context inside `<build_dir>` via `mkdir -p <build_dir>`):
   - **Candidate passes or needs thin layering**: author a minimal derivative `<build_dir>/Dockerfile` (`FROM <upstream>`) adding only missing contract pieces (`ca-certificates`, `git`, `0755` permissions, prompt wrapper, mountpoints).
   - **No usable upstream image exists**: author a multi-stage `<build_dir>/Dockerfile`:
     - Use true `FROM scratch` when the agent is a single static binary (musl/Go/Rust) and the workflow needs no shell/git tools — copy the static binary, `/etc/ssl/certs/ca-certificates.crt`, `/etc/passwd`, and empty `/tmp` (`1777`), `/workspace`, `/run`.
     - Use a minimal `debian:bookworm-slim` or `alpine` final stage when the agent requires `glibc`, `node`/`bun`, `git`, or shell tools.
4. Build from `<build_dir>` and tag the image as `local/<agent>:dev` for `--platform <platform>` (e.g. `podman build --platform <platform> -t local/<agent>:dev <build_dir>`).

**Done when:** All authored build files live under `<build_dir>`, `local/<agent>:dev` exists locally for `<platform>`, and it runs `<command> --help` (or `--version`) as `--user 65532:65532` with exit code `0`.

### 3. Smoke-Test Prompt Ingestion and Output Delivery

Mimic the `ma-guest-supervisor` runtime contract inside the container before packing `ext4` using [`scripts/smoke-test-oci.sh`](./scripts/smoke-test-oci.sh):

```bash
bash .agents/skills/build-agent-rootfs/scripts/smoke-test-oci.sh \
  --image local/<agent>:dev \
  --platform linux/amd64 \
  --output-mode file \
  --command <exec-cmd> \
  --args "<space-separated-args>"
```

- Pass `--live-env VAR=VALUE` (or `--env-file <path>`) when testing a real LLM round-trip with a provider API key; omit it to run the offline contract probe (verifies non-root exec, read-only `/run/prompt.md` + `/run/input.json` + `/workspace`, writable `/run/output.json` + `/run/artifacts/`, CA bundle readability, and wrapper/CLI argument expansion).
- If the test fails (missing shared lib, `EACCES` writing config under `/root`, missing prompt argument, invalid JSON in `stdout_json` mode), fix the `Dockerfile` or wrapper and re-run until green.

**Done when:** `smoke-test-oci.sh` exits `0` and confirms both how `/run/prompt.md` enters the CLI and how the structured result leaves (`/run/output.json` or stdout JSON).

### 4. Extract Rootfs and Build `rootfs.ext4`

Convert `local/<agent>:dev` (or a `<build_dir>` `Dockerfile`, Docker `save` tarball, OCI Image Layout, or flattened rootfs tarball) into a read-only `ext4` block image using `micro-agents image convert` (run directly on Linux/macOS, or via `wsl` when operating from Windows):

```bash
micro-agents image convert local/<agent>:dev \
  --platform linux/amd64 \
  --runtime-dir /var/lib/micro-agents \
  --strict
```

(The legacy helper [`scripts/oci-to-ext4.sh`](./scripts/oci-to-ext4.sh) remains available as a standalone bash fallback on Linux/WSL 2.)

The command:

1. Acquires and flattens layers (via pure-Rust Docker/OCI/`zstd` unpacking or `docker`/`podman export`).
2. Prepares **Guest Supervisor** mountpoints (`/workspace`, `/run`, `/tmp` `1777`, `/etc/micro-agents`, `/opt/micro-agents/bin`), strips container artifacts and special files, and validates CA certs, `/etc/passwd`, and guest `PATH` executables (`--strict` exits `2` on warnings).
3. Builds a journal-less read-only `ext4` image with `mke2fs -d <rootfs> -t ext4 -O ^has_journal -E root_owner=0:0`.
4. Verifies filesystem integrity (`e2fsck -fn` when available), computes `sha256`, atomically installs `<runtime_dir>/images/<sha256>.ext4`, and prints the pinned `manifest_image` (`--json` supported).

**Done when:** `<runtime_dir>/images/<sha256>.ext4` exists, passes integrity check, and its SHA-256 matches the filename.

### 5. Emit Ready-to-Use Manifest Config

Report back to the user:

- Build directory (`<build_dir>`: `~/builds/<agent>` in WSL2, or `~/micro-agents/builds/<agent>` / user-specified path on Linux/macOS) and source path taken (existing OCI base vs `FROM scratch` / minimal multi-stage).
- Smoke-test verdict (live LLM round-trip vs offline contract mimic) and exact command invoked.
- Installed `.ext4` path, file size, and pinned manifest reference `local/<agent>@sha256:<digest>`.
- Minimal `agents/<agent>.yaml` `image:` and `cli:` snippet ready to drop into a workflow.
