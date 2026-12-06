# Host Configuration (`runtime.toml`), Secrets & Egress Security

## 1. Host Configuration (`runtime.toml`)

`runtime.toml` requires `schema_version = "v1"` and strictly rejects unknown keys.

### Configuration Precedence (Highest → Lowest)

1. **CLI flags** (`--runtime-dir`, `--socket`, `--backend`)
2. **Environment variables** `MICRO_AGENTS__*` (unknown variables fail validation)
3. **`runtime.toml` file** (passed with `--config <path>`)
4. **Built-in defaults**

### Full Schema & Defaults

```toml
schema_version = "v1"
runtime_dir = ".micro-agents"           # Prod typical: "/var/lib/micro-agents"

[vmm]
backend = "firecracker"                 # "firecracker" (Linux/WSL 2) | "vz" (macOS) | "fake"
isolation_mode = "direct"               # "direct" (rootless default) | "jailer" (hardened Linux VPS)
boot_timeout = "10s"                    # Max wait for Guest Supervisor `Ready`
heartbeat_interval = "5s"               # Guest heartbeat cadence
heartbeat_timeout = "15s"               # Silence before `heartbeat_timeout`
teardown_grace = "5s"                   # Window between SIGTERM and SIGKILL on cancel
shutdown_drain_timeout = "30s"          # Max drain window on daemon SIGTERM

[listeners.operator]
uds_path = "<runtime_dir>/run/runtime.sock"
http_bind = "127.0.0.1:8080"            # Optional. Non-loopback requires tokens + TLS (or trust_proxy_tls = true)
trust_proxy_tls = false                 # true when an external reverse proxy terminates TLS
tls_cert_file = "/path/cert.pem"        # Optional (requires tls_key_file)
tls_key_file = "/path/key.pem"          # Optional (requires tls_cert_file)
allowed_hosts = ["agents.example.com"]  # Host/Origin allowlist against DNS-rebinding & CSRF
session_ttl = "12h"                     # Signed Dashboard session cookie lifetime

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
url = "file://<runtime_dir>/objects"    # Local default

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
| `operator` | Manage bundles, start/cancel **Flow Runs**, approve/reject **Actions**, replay DLQ, acknowledge alerts. |
| `ingest` | Read access plus local event injection (`POST /api/v1/triggers/{name}/events`). |
| `read_only` | Strictly read-only (`GET`/`HEAD`). |

### Supported Environment Overrides (`MICRO_AGENTS__*`)

- `MICRO_AGENTS__RUNTIME_DIR`
- `MICRO_AGENTS__VMM__BACKEND`, `MICRO_AGENTS__VMM__ISOLATION_MODE`
- `MICRO_AGENTS__VMM__BOOT_TIMEOUT`, `MICRO_AGENTS__VMM__HEARTBEAT_INTERVAL`, `MICRO_AGENTS__VMM__HEARTBEAT_TIMEOUT`, `MICRO_AGENTS__VMM__TEARDOWN_GRACE`, `MICRO_AGENTS__VMM__SHUTDOWN_DRAIN_TIMEOUT`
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
- **Master Key precedence** (256-bit key as 64 hex chars, `base64:<...>`, 32 raw bytes, or SHA-256-derived passphrase):
  1. `secrets.master_key_file` in `runtime.toml`
  2. `CREDENTIALS_DIRECTORY/master.key` (`systemd` `LoadCredential=`)
  3. Environment variable `MICRO_AGENTS_MASTER_KEY_FILE`
  4. Environment variable `MICRO_AGENTS_MASTER_KEY`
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
- **HTTP boundary**: `GET /api/v1/secrets` returns metadata only (names and update timestamps); never raw values or mutations.

---

## 4. Credential Proxy, Egress Policy & Sentinel Tokens

The **Credential Proxy** runs on the host on port `5002` per **Sandbox**:

1. **Default-Deny & Air-Gapped mode**: if a **Sandbox** has neither `egress.allow` nor hosts derived from bound **Credential Profiles**, `egress_enabled` is `false` and port `5002` rejects all connections.
2. **Global ceiling (`[egress.ceiling]`)**: `deny_domains` patterns (e.g., `*.internal`, `metadata.google.internal`) always override manifests.
3. **Anti-SSRF protection**: DNS is resolved on the host; private, loopback, link-local, and reserved IP ranges are blocked at dial time.
4. **Blind tunnel vs Selective TLS MITM**:
   - Hosts in `egress.allow` with no bound credentials or L7 profile: blind HTTPS `CONNECT` tunnel verified by SNI (no decryption).
   - Hosts with bound credentials or L7 profile: **selective TLS MITM** using an ephemeral in-memory ECDSA P-256 CA unique to that **Sandbox**. Enables real header injection, request auditing, unbuffered SSE LLM token observation, and L7 profiles:
     - `rest_read_only`: allows only `GET` and `HEAD`.
     - `git_read_only`: allows only smart-HTTP `git-upload-pack` (optionally scoped to allowed repos); blocks `git-receive-pack` (`git push`).
5. **Default per-Sandbox quotas**:
   - Max `32` concurrent connections
   - Max `256 MiB` cumulative transfer (sent + received)
   - Max `600` requests/minute (60s sliding window)
   - `60s` per-connection idle timeout

### Sentinel Tokens (`ma_sec_*`) & Exfiltration Detection

- Each **Invocation** receives a unique opaque **Sentinel Token** (`ma_sec_...`) in the env var declared under `agents/*.yaml` (`secrets.<slot>.env`).
- When the **Sandbox** sends `ma_sec_*` to a host authorized by its **Credential Profile**, the **Credential Proxy** replaces it in memory with the real **Secret**.
- If the **Sandbox** attempts to send `ma_sec_*` to an **unauthorized** host:
  - `block_and_flag` (default): returns `403 Forbidden`, records audit entry, emits critical alert `sentinel_exfiltration`.
  - `terminate_sandbox`: additionally destroys the **Sandbox** immediately with `(policy, sentinel_exfiltration)`.
- Every `ma_sec_*` occurrence is scrubbed to `[REDACTED_SENTINEL]` before writing logs, output JSON, or **Diagnostic Bundles**.
