# Host Configuration (`runtime.toml`), Secrets & Egress Security

## 1. Host Configuration (`runtime.toml`)

`runtime.toml` requires `schema_version = "v1"` and strictly rejects unknown keys. Inspect and edit it safely with `micro-agents config` (interactive TUI on a TTY, or `list` / `get` / `set` / `unset` with `--dry-run` and `--json` for scripts), which preserves comments, runs startup/security validators before saving, and warns on destructive path/backend changes or active `MICRO_AGENTS__*` overrides.

Mode strings are checked at load time, after environment and CLI overrides are applied, so a typo fails startup with `invalid runtime.toml setting '<key>': ...` instead of falling back to a default:

| Key | Accepted values |
| --- | --- |
| `vmm.backend` | `firecracker`, `vz`, `fake` |
| `vmm.isolation_mode` | `direct`, `jailer` (case-insensitive) |
| `vmm.jailer.uid_range_start` / `uid_range_end` | `uid_range_start >= 1`, `uid_range_start <= uid_range_end`, range covers `scheduler.max_sandboxes` in `jailer` mode, and `daemon_user` UID is non-zero and outside the range |
| `secrets.provider` | `encrypted_file`, `env_file` |
| `egress.ceiling.sentinel_exfiltration_mode` | `block_and_flag`, `terminate_sandbox` (or unset) |
| `credentials.<name>.algorithm` (`hmac_secret`) | `sha256`, `sha512` (case-insensitive) |
| `object_store.url` | `file://<path>` or a plain local path; other URL schemes (`s3://`, ...) are rejected |

### Configuration Precedence (Highest → Lowest)

1. **CLI flags** (`--runtime-dir`, `--socket`, `--backend`)
2. **Environment variables** `MICRO_AGENTS__*` (unknown variables fail validation)
3. **`runtime.toml` file** (passed with `--config <path>`)
4. **Built-in defaults**

### Full Schema & Defaults

```toml
schema_version = "v1"
runtime_dir = "$HOME/.micro-agents"     # Prod typical: "/var/lib/micro-agents"

[vmm]
backend = "firecracker"                 # "firecracker" (Linux/WSL 2) | "vz" (macOS) | "fake"
isolation_mode = "direct"               # "direct" (rootless default) | "jailer" (hardened Linux VPS)
boot_timeout = "10s"                    # Max wait for Guest Supervisor `Ready`
heartbeat_interval = "5s"               # Guest heartbeat cadence
heartbeat_timeout = "15s"               # Silence before `heartbeat_timeout`
teardown_grace = "5s"                   # Window between SIGTERM and SIGKILL on cancel
shutdown_drain_timeout = "30s"          # Max drain window on daemon SIGTERM

[vmm.jailer]
daemon_user = "micro-agents"            # Unprivileged user Runtime drops to after forking Jail Broker
daemon_group = "micro-agents"           # Unprivileged group Runtime drops to
uid_range_start = 60000                 # Inclusive start of per-Sandbox uid=gid pool (>= 1)
uid_range_end = 64999                   # Inclusive end of per-Sandbox uid=gid pool
chroot_base_dir = "/srv/jailer"         # Base directory for per-Sandbox jailer chroots
# parent_cgroup = "firecracker"         # Optional jailer --parent-cgroup
# numa_node = 0                         # Optional jailer --numa-node

[listeners.operator]
uds_path = "<runtime_dir>/run/runtime.sock"
http_bind = "127.0.0.1:8080"            # Optional. Non-loopback requires tokens + TLS (or trust_proxy_tls = true)
trust_proxy_tls = false                 # true when an external reverse proxy terminates TLS
tls_cert_file = "/path/cert.pem"        # Optional (requires tls_key_file)
tls_key_file = "/path/key.pem"          # Optional (requires tls_cert_file)
allowed_hosts = ["agents.example.com"]  # Host/Origin allowlist against DNS-rebinding & CSRF
session_ttl = "12h"                     # Signed Dashboard session cookie lifetime (> 0, at most 1 year; startup fails otherwise)

# RBAC bearer tokens for Operator HTTP listener (constant-time comparison)
[[listeners.operator.tokens]]
name = "ops-admin"
role = "admin"                          # "admin" | "operator" | "ingest" | "read_only"
token_sha256 = "<64 hex>"               # SHA-256 of bearer token (alternative: `secret = "secret_name"`)

[listeners.webhooks]
http_bind = "0.0.0.0:8081"              # Optional. Serves only POST /webhooks/v1/{trigger}

[listeners.observability]
http_bind = "127.0.0.1:9090"            # Optional. Serves only /healthz, /readyz, /metrics

[object_store]
url = "file://<runtime_dir>/objects"    # Local default; only file:// or plain local paths are accepted

[secrets]
provider = "encrypted_file"             # "encrypted_file" | "env_file"
file = "<runtime_dir>/secrets.enc"      # Or <runtime_dir>/secrets.env when provider = "env_file"
master_key_file = "/run/credentials/micro-agents.service/master.key"  # Optional

[scheduler]
vcpu_oversubscription = 2.0             # vCPU oversubscription multiplier
reserved_consult_ratio = 0.20           # Capacity fraction reserved for Consultations
reserved_consult_min_memory_mib = 512   # Minimum RAM floor reserved for Consultations
reserved_consult_min_vcpus = 1          # Minimum vCPU floor reserved for Consultations
max_sandboxes = 16                      # Max concurrent Sandboxes on host
max_queue_depth = 200                   # Max queue length before `rejected_capacity`
max_queue_wait = "10m"                  # Max queue wait time
starvation_threshold = "30s"            # Age after which large Invocations block backfill
max_concurrent_image_pulls = 4          # Concurrent OCI image preps
max_infra_retries = 1                   # Auto-retries on infra failures
spawn_breaker_threshold = 5             # Consecutive VMM spawn failures to open `spawn_breaker`

[workspaces]
max_concurrent_workspace_preps = 4      # Concurrent git/ext4 Workspace preps
workspace_prep_timeout = "120s"         # Max Workspace prep duration
max_workspace_size_mib = 2048           # Max prepared Workspace size (MiB)
max_mirror_cache_gib = 10               # LRU cap for bare git mirrors (GiB)
max_snapshot_cache_gib = 10             # LRU cap for ext4 snapshots (GiB)
snapshot_idle_ttl = "24h"               # Idle TTL before snapshot eviction

[egress.ceiling]
deny_domains = ["*.internal", "metadata.google.internal"] # Always denied; manifests cannot override
sentinel_exfiltration_mode = "block_and_flag"             # "block_and_flag" | "terminate_sandbox"
```

### RBAC Roles (`listeners.operator.tokens`)

| Role | Operator HTTP Permissions |
| --- | --- |
| `admin` | Full Operator API control (raw secret writes are still forbidden over HTTP). |
| `operator` | Manage bundles (strict validation only; `dev: true` publishes need `admin`), start/cancel **Flow Runs**, approve/reject **Actions**, replay DLQ, acknowledge alerts. |
| `ingest` | Read access plus local event injection (`POST /api/v1/triggers/{name}/events`). |
| `read_only` | Strictly read-only (`GET`/`HEAD`). |

### Supported Environment Overrides (`MICRO_AGENTS__*`)

- `MICRO_AGENTS__RUNTIME_DIR`
- `MICRO_AGENTS__VMM__BACKEND`, `MICRO_AGENTS__VMM__ISOLATION_MODE`
- `MICRO_AGENTS__VMM__BOOT_TIMEOUT`, `MICRO_AGENTS__VMM__HEARTBEAT_INTERVAL`, `MICRO_AGENTS__VMM__HEARTBEAT_TIMEOUT`, `MICRO_AGENTS__VMM__TEARDOWN_GRACE`, `MICRO_AGENTS__VMM__SHUTDOWN_DRAIN_TIMEOUT`
- `MICRO_AGENTS__VMM__JAILER__DAEMON_USER`, `MICRO_AGENTS__VMM__JAILER__DAEMON_GROUP`, `MICRO_AGENTS__VMM__JAILER__UID_RANGE_START`, `MICRO_AGENTS__VMM__JAILER__UID_RANGE_END`, `MICRO_AGENTS__VMM__JAILER__CHROOT_BASE_DIR`, `MICRO_AGENTS__VMM__JAILER__PARENT_CGROUP`, `MICRO_AGENTS__VMM__JAILER__NUMA_NODE`
- `MICRO_AGENTS__LISTENERS__OPERATOR__UDS_PATH`, `MICRO_AGENTS__LISTENERS__OPERATOR__HTTP_BIND`, `MICRO_AGENTS__LISTENERS__OPERATOR__TRUST_PROXY_TLS`, `MICRO_AGENTS__LISTENERS__OPERATOR__TLS_CERT_FILE`, `MICRO_AGENTS__LISTENERS__OPERATOR__TLS_KEY_FILE`
- `MICRO_AGENTS__LISTENERS__WEBHOOKS__HTTP_BIND`, `MICRO_AGENTS__LISTENERS__OBSERVABILITY__HTTP_BIND`
- `MICRO_AGENTS__OBJECT_STORE__URL`
- `MICRO_AGENTS__SECRETS__PROVIDER`, `MICRO_AGENTS__SECRETS__FILE`, `MICRO_AGENTS__SECRETS__MASTER_KEY_FILE`
- `MICRO_AGENTS__SCHEDULER__MAX_SANDBOXES`, `MICRO_AGENTS__SCHEDULER__MAX_QUEUE_DEPTH`

---

## 2. Credential Profiles (`[credentials.<name>]`)

Manifests never contain raw keys or tokens; they reference a named **Credential Profile** from `runtime.toml`. Five profile types exist:

1. **`static_header`** — Injects a secret into an HTTP header for allowed HTTPS hosts (typical for LLM APIs):

   ```toml
   [credentials.anthropic-prod]
   type = "static_header"
   secret = "anthropic_api_key"
   hosts = ["api.anthropic.com"]
   header = "x-api-key"
   prefix = ""                           # Optional, e.g. "Bearer "
   ```

2. **`hmac_secret`** — Verifies incoming webhook HMAC signatures (e.g., GitHub `X-Hub-Signature-256` or HTTP webhooks):

   ```toml
   [credentials.github-webhook]
   type = "hmac_secret"
   algorithm = "sha256"                  # e.g. "sha256", "sha512"
   secret = "github_pr_webhook_hmac"
   ```

3. **`static_token`** — Verifies a static shared token on incoming webhooks (e.g., GitLab `X-Gitlab-Token`):

   ```toml
   [credentials.gitlab-webhook]
   type = "static_token"
   secret = "gitlab_mr_webhook_token"
   ```

4. **`github_app`** — Mints short-lived installation tokens on the host with scoped permissions (for polling, git fetch, and GitHub **Actions**):

   ```toml
   [credentials.github-write]
   type = "github_app"
   app_id = 123456
   installation_id = 98765432
   private_key_secret = "github_app_private_key"
   permissions = { pull_requests = "write" }
   ```

5. **`gitlab_token`** — Authenticates against GitLab using a PAT or project token on the host:

   ```toml
   [credentials.gitlab-read]
   type = "gitlab_token"
   secret = "gitlab_read_pat"
   host = "gitlab.com"
   ```

---

## 3. Secrets Management

- **Providers**:
  - `encrypted_file` (default): AES-256-GCM encrypted store at `<runtime_dir>/secrets.enc` with `0600` permissions.
  - `env_file`: plain `.env` key-value file (handy for local testing).
- **Read failures stop the Invocation**: before a Sandbox boots, the Runtime reads every secret bound through the step's credential profiles to register it for log and audit redaction. If the provider returns an error for any of them, the attempt fails with `failure_class: infra` and no Sandbox starts. A secret that simply does not exist is skipped.
- **Master Key precedence** (256-bit key as 64 hex chars, `base64:<32 bytes>`, or 32 raw bytes in a key file; passphrases and other formats are rejected):
  1. `secrets.master_key_file` in `runtime.toml`
  2. `CREDENTIALS_DIRECTORY/master.key` (`systemd` `LoadCredential=`)
  3. Environment variable `MICRO_AGENTS_MASTER_KEY_FILE`
  4. Environment variable `MICRO_AGENTS_MASTER_KEY`
- **Missing or unreadable key**: if a key source is configured but cannot be read (for example `master_key_file` points at a missing file), the daemon refuses to start, and a live reload (`secrets set`/`delete`/`rotate-key`) fails instead of silently keeping the old key. Only when *no* source is configured and `secrets.enc` does not exist yet does the daemon generate an in-memory key, logging a warning; that store cannot be reopened after a restart until a master key is configured.
- **Adding, updating, deleting, rotating secrets** (strictly local CLI/UDS; rejected with exit code `4` against remote HTTP contexts):

  ```bash
  # From host environment variable (recommended)
  micro-agents --config runtime.toml secrets set anthropic_api_key --from-env ANTHROPIC_API_KEY

  # From raw file (ideal for PEM private keys)
  micro-agents --config runtime.toml secrets set github_app_private_key --value-file ./app.pem

  # From stdin (no value flag)
  printf '%s' "$SECRET_VAL" | micro-agents --config runtime.toml secrets set github_pr_webhook_hmac

  # Inline value (local quick tests only; avoid in production)
  micro-agents --config runtime.toml secrets set my_secret --value "val"

  # List metadata only (never displays values), delete, or rotate Master Key
  micro-agents --config runtime.toml secrets list
  micro-agents --config runtime.toml secrets delete my_secret
  micro-agents --config runtime.toml secrets rotate-key --new-key-file /path/new-master.key
  ```

  Saving, deleting, or rotating a key automatically triggers a live reload of the local daemon via UDS without restarting listeners or interrupting active **Sandboxes**.

  `rotate-key` stages the new key as `<key file>.new`, re-encrypts `secrets.enc`, then renames the staged key into place, so a key that decrypts `secrets.enc` is on disk at every step. It refuses (exit `2`) to generate a key when neither `--new-key-file` nor `secrets.master_key_file` names a place to save it. To rotate to a key you already hold, put its hex in an environment variable and pass `--new-key-from-env <VAR>`; keys are never accepted as command-line arguments, where `ps` and shell history would expose them.
- **HTTP boundary**: `GET /api/v1/secrets` returns metadata only (names and update timestamps); never raw values or mutations.

---

## 4. Credential Proxy, Egress Policy & Sentinel Tokens

The **Credential Proxy** runs on the host on port `5002` per **Sandbox**:

1. **Default-Deny & Air-Gapped mode**: if a **Sandbox** has neither `egress.allow` nor hosts derived from bound **Credential Profiles**, `egress_enabled` is `false` and port `5002` rejects all connections.
2. **Global ceiling (`[egress.ceiling]`)**: `deny_domains` patterns (e.g., `*.internal`, `metadata.google.internal`) always override manifests. A deny pattern without a port blocks every port.
3. **Ports**: an `egress.allow` entry, credential profile host, or L7 profile host without a port permits port `443` only. Name any other port explicitly as `host:port` (for example `mirror.example:80`, `gitlab.internal.example:8443`, or `[2001:db8::1]:8443`). A known host on an unlisted port is denied with `port_not_allowed`.
4. **Host canonicalization**: destination hosts are lowercased and lose one trailing dot (`GitHub.com.` matches `github.com`); a host that is not an IP literal or a valid letter-digit-hyphen DNS name is denied with `invalid_host`. The same canonical host is used for policy matching, SNI verification, and the upstream dial.
5. **Anti-SSRF protection**: DNS is resolved on the host; private, loopback, link-local, site-local, and reserved IP ranges are blocked at dial time, including IPv6 forms that embed an IPv4 address (IPv4-mapped/compatible, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, 6to4 `2002::/16`, Teredo `2001::/32`).
6. **Blind tunnel vs Selective TLS MITM**:
   - Hosts in `egress.allow` with no bound credentials or L7 profile: blind HTTPS `CONNECT` tunnel verified by SNI (no decryption).
   - Hosts with bound credentials or L7 profile: **selective TLS MITM** using an ephemeral in-memory ECDSA P-256 CA unique to that **Sandbox**. Enables real header injection, request auditing, unbuffered SSE LLM token observation, and L7 profiles:
     - `rest_read_only`: allows only `GET` and `HEAD`.
     - `git_read_only`: allows only smart-HTTP `git-upload-pack` (optionally scoped to allowed repos); blocks `git-receive-pack` (`git push`).
   - Inside a MITM tunnel, a request whose `Host` header or absolute-form URI names a different host or port than the `CONNECT` target (or that carries several `Host` headers) is denied with `host_header_mismatch`. Forwarded requests always carry the canonical `Host` and an origin-form URI.
7. **Default per-Sandbox quotas**:
   - Max `32` concurrent connections
   - Max `256 MiB` cumulative transfer (sent + received)
   - Max `600` requests/minute (60s sliding window). Denied `CONNECT` attempts and blind tunnels count as one request each; MITM tunnels count each decrypted request.
   - `60s` per-connection idle timeout. It applies only while no request is outstanding: a request waiting on a slow upstream or streaming its response may stay quiet for up to 10 minutes. A blind tunnel is idle only when neither direction moves a byte, so a long download with a silent client stays open.
8. **Audit artifact**: each **Invocation** archives `runs/<flow_run_id>/<invocation_id>/egress-audit.jsonl`. Allowed requests and `sentinel_exfiltration` denials are kept separately from routine denials (10,000 of each), so a denial flood cannot evict them. When entries were dropped, the last line is `{"type":"truncated","dropped_entries":N}`; the weekly SQLite audit store still records every entry.

### Sentinel Tokens (`ma_sec_*`) & Exfiltration Detection

- Each **Invocation** receives a unique opaque **Sentinel Token** (`ma_sec_...`) in the env var declared under `agents/*.yaml` (`secrets.<slot>.env`).
- When the **Sandbox** sends `ma_sec_*` to a host authorized by its **Credential Profile**, the **Credential Proxy** replaces it in memory with the real **Secret**.
- Substitution happens only in the profile's header, and only when that header's whole value is `prefix + token` (for example `Authorization: Bearer ma_sec_...` or `PRIVATE-TOKEN: ma_sec_...`). A token in the URL, in any other header, or inside a longer header value is never substituted: the request is denied with `403` and `sentinel_misplaced`. Substituted header values are marked sensitive.
- If the **Sandbox** attempts to send `ma_sec_*` to an **unauthorized** host:
  - `block_and_flag` (default): returns `403 Forbidden`, records audit entry, emits critical alert `sentinel_exfiltration`.
  - `terminate_sandbox`: additionally destroys the **Sandbox** immediately with `(policy, sentinel_exfiltration)`.
- Every `ma_sec_*` occurrence is scrubbed to `[REDACTED_SENTINEL]` before writing logs, output JSON, or **Diagnostic Bundles**.
