# `micro-agents` Guest Supervisor & OCI Rootfs Contract

Reference facts from the `micro-agents` runtime required when packaging a coding agent OCI image into `rootfs.ext4`.

## Guest Runtime Environment (`ma-guest-supervisor`)

Source: `crates/ma-guest-supervisor/src/config.rs`, `crates/ma-guest-supervisor/src/runtime.rs`.

| Concern | Guest Behavior | Image Requirement |
| :--- | :--- | :--- |
| Rootfs mount | `/dev/vda` (RO `ext4`) + `/dev/vdb` (RW scratch `ext4`) merged via `overlayfs` | Must be valid `ext4` (`-O ^has_journal -E root_owner=0:0`). |
| Privilege drop | PID 1 `chroot`s into merged rootfs and drops to unprivileged `agent_uid:agent_gid` | CLI binary & runtime libs must be world-readable/executable (`0755`/`0644`), placed outside `/root`. |
| `PATH` | Prepends `/opt/micro-agents/bin`; defaults to `/opt/micro-agents/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin` | Place CLI binary or wrapper in `/usr/local/bin` or `/usr/bin`. |
| `HOME` | Defaults to `/tmp` when unset | Ensure `/tmp` is `1777` and CLI tolerates ephemeral `HOME=/tmp` (config/cache dirs). |
| Egress proxy & CA | Injects `HTTP_PROXY`/`HTTPS_PROXY`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`; appends `/etc/micro-agents/proxy-ca.pem` to `/etc/ssl/certs/ca-certificates.crt` | Include `ca-certificates` so `/etc/ssl/certs/ca-certificates.crt` exists. For Node 24+ CLIs using built-in `fetch` (`undici`), set `NODE_USE_ENV_PROXY=1` in the wrapper so `HTTP_PROXY`/`HTTPS_PROXY` are honored. |
| Staged `/run/` inputs | `/run/input.json`, `/run/prompt.md`, `/run/inputs/*`, `/run/runtime/*` bind-mounted read-only (`0440`, `root:<agent_gid>`) | CLI must read `/run/prompt.md` without modifying it. |
| Writable outputs | `/run/output.json` parent, `/run/artifacts/`, `/run/consultations/` owned by `agent_uid:agent_gid` | In `output_mode: file`, instruct or wrap the CLI to write JSON to `/run/output.json`. |
| Workspace | Optional `/dev/vdc` mounted at `/workspace` (`read_only` or `read_write` overlay) | Include `/workspace` directory and `git` if workflows inspect repos. |
| Env vars always set | `MICRO_AGENTS_INPUT_PATH=/run/input.json`, `MICRO_AGENTS_PROMPT_PATH=/run/prompt.md`, `MICRO_AGENTS_OUTPUT_PATH=/run/output.json` | Wrappers can rely on these variables. |

## Host CLI Profiles (`crates/ma-flow/src/cli_profile.rs` & `crates/ma-consult/src/mcp_config.rs`)

| `cli.profile` | Default command | Default args (when `cli.args` empty) | MCP consultation wiring | Prompt-passing note |
| :--- | :--- | :--- | :--- | :--- |
| `claude` | `claude` | `--print --dangerously-skip-permissions --prompt-file /run/prompt.md` (+ `--output-format json --json-schema /run/runtime/output-schema.json` in `stdout_json`) | `--mcp-config /run/runtime/mcp-config.json` | Passes `/run/prompt.md` automatically. |
| `codex` | `codex` | `exec --json` | `--config mcp_config=/run/runtime/mcp-config.json` + `CODEX_MCP_CONFIG` | Wrap or set `cli.args` so `/run/prompt.md` is fed to `codex exec`. |
| `opencode` | `opencode` | `run --format json` | `OPENCODE_CONFIG=/run/runtime/mcp-config.json` | Wrap or set `cli.command` so `/run/prompt.md` is passed as the positional message to `opencode run`. |
| `custom` | `/bin/sh` | `[]` | `MICRO_AGENTS_MCP_CONFIG` + `MICRO_AGENTS_CONSULT_BIN` | Use for `pi`, `agy`, or any other CLI via explicit `cli.command` / `cli.args` or wrapper script. For `pi` (`@earendil-works/pi-coding-agent`), set `PI_OFFLINE=1`, `PI_CODING_AGENT_DIR=/tmp/.pi/agent`, `NODE_USE_ENV_PROXY=1`; register OpenRouter `@preset/*` models in `$PI_CODING_AGENT_DIR/models.json` (`api: "openai-completions"`, `apiKey: "$OPENROUTER_API_KEY"`) for exact context/output limits with zero fallback warnings. |

### `stdout_json` Extraction (`cli_profile.rs`)

For `claude`, `codex`, and `opencode` profiles in `output_mode: stdout_json`, the host parses stdout as JSON (or scans NDJSON lines from the end) and unwraps either `structured_output` or `{ "type": "result", "result": ... }`. For `custom` profiles, stdout (or the final NDJSON line) is validated directly against `output_schema`.

## Pre-Seeded `.ext4` Cache Contract (`crates/ma-workspace/src/oci.rs`)

- `OciImageCache::prepare` checks `<runtime_dir>/images/<64hex>.ext4` first; if present, it returns an immediate cache hit without contacting any registry.
- Both `FirecrackerBackend` and `VzBackend` resolve `image: "<anything>@sha256:<64hex>"` to `<runtime_dir>/images/<64hex>.ext4`.
- Direct registry pulling in V1 `OciImageCache` currently uses unauthenticated HTTPS and rejects absolute symlinks and `zstd` layers, making local flattening + `mke2fs` into `<runtime_dir>/images/<64hex>.ext4` the reliable path for real distro-based images.

## `Dockerfile` Patterns

### Pattern A: True `FROM scratch` (static binary CLI, no shell/git needed)

```dockerfile
FROM alpine:3.21 AS certs
RUN apk add --no-cache ca-certificates \
    && mkdir -p /rootfs/etc/ssl/certs /rootfs/etc/micro-agents /rootfs/opt/micro-agents/bin \
                /rootfs/workspace /rootfs/run /rootfs/tmp \
    && cp /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/ca-certificates.crt \
    && printf 'root:x:0:0:root:/root:/sbin/nologin\nagent:x:65532:65532:agent:/tmp:/sbin/nologin\n' > /rootfs/etc/passwd \
    && printf 'root:x:0:\nagent:x:65532:\n' > /rootfs/etc/group \
    && chmod 1777 /rootfs/tmp

FROM scratch
COPY --from=certs /rootfs/ /
COPY --chmod=0755 ./my-static-agent /usr/local/bin/my-agent
```

### Pattern B: Minimal `debian:bookworm-slim` (glibc / Node / Python / git-using CLIs)

```dockerfile
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    git \
    curl \
    ripgrep \
    && rm -rf /var/lib/apt/lists/*

# Install agent binary or package into /usr/local/bin with 0755 permissions
# ...

# Optional prompt wrapper reading $MICRO_AGENTS_PROMPT_PATH (/run/prompt.md)
RUN cat <<'EOF' > /usr/local/bin/agent-ma
#!/bin/sh
set -eu
case "${1:-}" in
  -h|--help|-v|--version) exec /usr/local/bin/<agent> "$@" ;;
esac
PROMPT="$(cat "${MICRO_AGENTS_PROMPT_PATH:-/run/prompt.md}")"
exec /usr/local/bin/<agent> <headless-flags> "$@" "$PROMPT"
EOF
RUN chmod 0755 /usr/local/bin/agent-ma \
    && mkdir -p /workspace /run /etc/micro-agents /opt/micro-agents/bin \
    && chmod 1777 /tmp
```
