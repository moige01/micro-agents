# Guía Completa de `micro-agents`

`micro-agents` es una plataforma de ejecución y orquestación dirigida por eventos para correr agentes de programación aislados y especializados bajo demanda dentro de microVMs efímeras.

Este documento explica cómo funciona cada componente del sistema: arquitectura, `runtime.toml`, backends VMM, `Runtime`, manifiestos (`triggers`, `agents`, `flows`), `Consultations`, `Workspaces`, `Actions`, seguridad (`Secrets`, `Credential Proxy`, `Egress Policy`), `Scheduler`, observabilidad, API y CLI.

---

## Tabla de contenidos

1. [Arquitectura General y Conceptos Clave](#1-arquitectura-general-y-conceptos-clave)
2. [Runtime y Estructura de `<runtime_dir>`](#2-runtime-y-estructura-de-runtime_dir)
3. [Configuración del Host (`runtime.toml`)](#3-configuración-del-host-runtimetoml)
4. [Backends VMM y Ciclo de Vida de un Sandbox](#4-backends-vmm-y-ciclo-de-vida-de-un-sandbox)
5. [Manifiestos y Bundles Inmutables](#5-manifiestos-y-bundles-inmutables)
6. [Triggers y Connectors (`triggers/*.yaml`)](#6-triggers-y-connectors-triggersyaml)
7. [Micro Agents (`agents/*.yaml`)](#7-micro-agents-agentsyaml)
8. [Flows, DAG, CEL, Workspaces y Actions (`flows/*.yaml`)](#8-flows-dag-cel-workspaces-y-actions-flowsyaml)
9. [Consultations (Comunicación entre Agentes)](#9-consultations-comunicación-entre-agentes)
10. [Seguridad: Secrets, Credential Proxy, Egress Policy y Sentinel Tokens](#10-seguridad-secrets-credential-proxy-egress-policy-y-sentinel-tokens)
11. [Scheduler, Resiliencia y Taxonomía de Fallos](#11-scheduler-resiliencia-y-taxonomía-de-fallos)
12. [Observabilidad, API HTTP y Dashboard Web](#12-observabilidad-api-http-y-dashboard-web)
13. [Referencia de la CLI (`micro-agents`) y `cli.toml`](#13-referencia-de-la-cli-micro-agents-y-clitoml)
14. [Compilación del Proyecto y Uso del Ejecutable](#14-compilación-del-proyecto-y-uso-del-ejecutable)
15. [Guía Rápida (Quickstart)](#15-guía-rápida-quickstart)

---

## 1. Arquitectura General y Conceptos Clave

### Flujo de alto nivel

```text
Evento externo (GitHub / GitLab / HTTP / Cron / CLI)
   │
   ▼
Trigger + Connector  ──►  Trigger Event normalizado (deduplicado en SQLite)
   │
   ▼
Flow Engine (DAG)    ──►  Flow Run fijado al BundleDigest activo
   │
   ├─► Paso `invocation` ──► Sandbox Scheduler ──► MicroVM efímera (Sandbox)
   │                              │                   ├─ /workspace (bloque ext4 RO/RW preparado por host)
   │                              │                   ├─ Puerto 5001: Control/Heartbeats (Guest Supervisor)
   │                              │                   ├─ Puerto 5002: Credential Proxy (Egress Policy + Sentinel)
   │                              │                   ├─ Puerto 5003: Consultations (`ma-consult` / MCP)
   │                              │                   ├─ Puerto 5004: Logs en vivo + métricas LLM
   │                              │                   └─ Puerto 5005: Staging `/run/*` y Harvest de Artifacts
   │
   └─► Paso `action`     ──► Ejecutado SOLO en el Host (auto / require_human / dry_run)
```

### Principios de diseño

- **Aislamiento fuerte por invocación**: cada ejecución de un **Micro Agent** corre en su propia microVM (**Sandbox**) sin interfaz de red (`virtio-net` deshabilitado). Toda comunicación con el host ocurre por 5 puertos `virtio-vsock` iniciados estrictamente de **Guest → Host**.
- **Acciones solo en el host (ADR-0001)**: los agentes dentro de un Sandbox nunca ejecutan efectos secundarios externos directamente (como aprobar un PR). Producen JSON validado contra `output_schema` y el **Runtime** ejecuta la **Action** en el host vinculando el destino (`target`) exclusivamente al contexto confiable del **Trigger Event**.
- **Secretos fuera de manifiestos y Sandboxes**: los secretos crudos viven solo en el host (`secrets.enc` o `env_file`). El Sandbox recibe **Sentinel Tokens** (`ma_sec_*`) que el **Credential Proxy** sustituye al vuelo únicamente hacia hosts autorizados.
- **Binario único**: un solo binario `micro-agents` actúa como CLI de operador, daemon de producción, entorno `dev` y servidor de Dashboard embebido.

### Glosario esencial y prefijos de IDs

| Término | Descripción | Prefijo de ID |
| --- | --- | --- |
| **Trigger** | Fuente de eventos externa o interna que inicia uno o más Flows. | — |
| **Connector** | Integración compilada en el Runtime (`github`, `gitlab`, `http`, `cron`). | — |
| **Trigger Event** | Registro normalizado y deduplicado emitido por un Trigger. | `evt_<ULID>` |
| **Micro Agent** | Definición reutilizable y versionada (semver) de un agente de código. | — |
| **Flow** | Especificación declarativa en DAG que conecta Triggers, Invocations y Actions. | — |
| **Flow Run** | Instancia de ejecución de un Flow fijada a un bundle inmutable. | `run_<ULID>` |
| **Invocation** | Ejecución única de un Micro Agent (paso de Flow o Consultation). | `inv_<ULID>` |
| **Sandbox** | Entorno microVM efímero creado para una Invocation y destruido al terminar. | `sbx_<ULID>` |
| **Consultation** | Invocation bajo demanda de otro Micro Agent solicitada por un agente en ejecución. | `inv_<ULID>` |
| **Action** | Efecto secundario externo ejecutado por el host con outputs validados. | `act_<ULID>` |
| **Artifact** | Archivo inmutable dirigido por contenido producido por una Invocation. | `art_<ULID>` |
| **Alert** | Alerta operativa o de seguridad persistida por el Runtime. | `alt_<ULID>` |
| **Dead Letter** | Evento de Trigger que falló validación/normalización y quedó en cola DLQ. | `dlq_<ULID>` |
| **BundleDigest** | Digest SHA-256 determinístico de un conjunto completo de manifiestos. | `sha256:<64hex>` |

### Mapa de crates del workspace

- `ma-core`: configuración (`runtime.toml`), modelos de dominio, IDs, manifiestos YAML y validador estático.
- `ma-proto`: protocolo binario CBOR de los 5 puertos `virtio-vsock` (`5001`–`5005`).
- `ma-store`: `SqliteStateStore` (WAL), `LocalFsObjectStore` y `BundleStore`.
- `ma-secrets`: `EncryptedFileSecretProvider` (AES-256-GCM), `EnvFileSecretProvider`, `MasterKey`, `CredentialResolver` y `SentinelToken`.
- `ma-vmm`: abstracción `SandboxBackend` con backends `FirecrackerBackend` (Linux/WSL 2), `VzBackend` (macOS) y `FakeSandboxBackend`.
- `ma-vz-helper`: proceso auxiliar firmado en macOS que gestiona `Virtualization.framework`.
- `ma-guest-supervisor`: proceso PID 1 en `initramfs` que monta overlays, proxy loopback, staging, `Exec` y harvest dentro del Sandbox.
- `ma-scheduler`: planificador durable de ráfagas, presupuestos, fairness, circuit breaker (`spawn_breaker`), drenaje y `OrphanReaper`.
- `ma-workspace`: caché de imágenes OCI (`@sha256` → `ext4`), bare git mirrors y snapshots RO `ext4` de Workspaces.
- `ma-proxy`: `Credential Proxy` con selective TLS MITM, `EffectiveEgressPolicy`, perfiles L7, anti-SSRF, auditoría semanal y conteo SSE.
- `ma-connectors`: conectores `github` y `gitlab`, `ConnectorPoller` (ETag) y `ActionExecutor` con compuertas de aprobación.
- `ma-flow`: motor DAG `FlowRunner`, evaluador CEL, perfiles CLI, `TriggerIngestor` y `CronRunner`.
- `ma-consult` / `ma-consult-bin`: enrutador host de Consultations y binario guest `ma-consult` (CLI + servidor MCP `stdio`).
- `ma-obs`: métricas en vivo, ring buffer, rollups SQLite (`1m`/`1h`), Prometheus, OTLP y logs SSE.
- `ma-cli`: binario principal `micro-agents`, CLI, servidor HTTP/UDS de 3 listeners y Dashboard SPA embebido.

---

## 2. Runtime y Estructura de `<runtime_dir>`

El **Runtime** es el servicio de host ejecutado mediante `micro-agents daemon` (producción) o `micro-agents dev` (desarrollo local).

### Tres listeners aislados por frontera de confianza

| Listener | Configuración | Superficie expuesta | Seguridad |
| --- | --- | --- | --- |
| **Operator Control API** | `[listeners.operator]` (`uds_path` y `http_bind` opcional) | `/api/v1/*`, OpenAPI, Dashboard Web SPA embebido; `/_local/reload` solo en UDS | UDS local (`0600/0660`). En HTTP no-loopback exige **tokens RBAC + TLS** (o `trust_proxy_tls = true`), guardas `Host`/`Origin` anti-CSRF y cookies `HttpOnly; SameSite=Strict`. Nunca expone escritura de secretos por HTTP. |
| **Webhook Ingress** | `[listeners.webhooks]` (`http_bind`) | Únicamente `POST /webhooks/v1/{trigger}` (todo lo demás responde `404`) | Verificación HMAC/token en tiempo constante, límite de 1 MiB, ventana anti-replay de 5 min y allowlist de repositorios. |
| **Observability** | `[listeners.observability]` (`http_bind`) | Únicamente `/healthz`, `/readyz` y `/metrics` (todo lo demás responde `404`) | Sin rutas de control ni mutación; pensado para monitoreo interno y Prometheus. |

### Estructura canónica de `<runtime_dir>`

Por defecto es `.micro-agents` (en producción suele ser `/var/lib/micro-agents` y en local `~/.local/share/micro-agents`). `micro-agents init` crea el esqueleto completo:

```text
<runtime_dir>/
├── state/
│   └── runtime.db                     # SQLite WAL: Trigger Events, Flow Runs, Invocations, Actions, leases, cursors, DLQ
├── telemetry/
│   ├── audit_YYYY-Www.db              # Auditoría semanal de egress del Credential Proxy y alertas (TTL 30d)
│   ├── telemetry_1m_YYYY-Www.db       # Rollups/histogramas semanales de 1 minuto (TTL 7d)
│   └── telemetry_1h.db                # Rollups de 1 hora (TTL 90d)
├── objects/                           # Object Store local por defecto (file://): bundles, Artifacts, logs, Diagnostic Bundles
├── images/                            # Caché de imágenes rootfs OCI en bloques ext4 RO (<sha256>.ext4)
├── workspaces/
│   ├── mirrors/<repo_hash>.git/       # Bare git mirrors persistentes (caché LRU)
│   └── snapshots/<snapshot_key>.ext4  # Bloques ext4 RO inmutables de Workspaces con UID normalizado (caché LRU + TTL)
├── sandboxes/<sandbox_id>/            # Directorio efímero por Sandbox (scratch.ext4, firecracker.sock, vsock.sock_5001..5005)
├── assets/                            # Assets verificados por SHA-256: vmlinux, initramfs.cpio.gz, firecracker/jailer o vz-helper, checksums.json
├── secrets.enc                        # Almacén cifrado AES-256-GCM de secretos (0600, recarga en vivo)
└── run/
    └── runtime.sock                   # Socket IPC UDS del Operator API
```

### Guardas de arranque y recarga en caliente

- **WSL 2 DrvFs**: el Runtime rechaza arrancar si `<runtime_dir>` apunta a `/mnt/<letra>/...` bajo WSL 2 porque SQLite WAL y los bloques `ext4` requieren un sistema de archivos Linux nativo.
- **KVM / Virtualization**: el backend `firecracker` verifica acceso R/W a `/dev/kvm`; el backend `vz` verifica el helper y su entitlement `com.apple.security.virtualization`.
- **Recarga en vivo (`SIGHUP` o `/_local/reload`)**: recarga en caliente `secrets.enc`/`env_file` y certificados TLS (`tls_cert_file` / `tls_key_file`) sin reiniciar listeners ni interrumpir Sandboxes.
- **Cambios con reinicio**: modificar `runtime.toml` requiere reiniciar el daemon; los manifiestos se actualizan sin reinicio publicando un nuevo bundle (`micro-agents publish`).

---

## 3. Configuración del Host (`runtime.toml`)

`runtime.toml` usa `schema_version = "v1"` y rechaza campos desconocidos (`deny_unknown_fields`).

### Precedencia de configuración

De mayor a menor prioridad:

1. **Flags de CLI** (`--runtime-dir`, `--socket`, `--backend`)
2. **Variables de entorno** `MICRO_AGENTS__*` (las desconocidas producen error de validación)
3. **Archivo `runtime.toml`** (pasado con `--config <ruta>`)
4. **Valores por defecto** incorporados en `ma-core`

### Referencia completa de secciones y valores por defecto

```toml
schema_version = "v1"
runtime_dir = ".micro-agents"           # En prod: "/var/lib/micro-agents"

[vmm]
backend = "firecracker"                 # "firecracker" (Linux/WSL 2) | "vz" (macOS) | "fake"
isolation_mode = "direct"               # "direct" (rootless default) | "jailer" (Linux VPS endurecido)
boot_timeout = "10s"                    # Espera máxima por Guest Supervisor `Ready`
heartbeat_interval = "5s"               # Frecuencia de heartbeats del guest
heartbeat_timeout = "15s"               # Silencio máximo antes de `heartbeat_timeout`
teardown_grace = "5s"                   # Ventana entre SIGTERM y SIGKILL al cancelar
shutdown_drain_timeout = "30s"          # Tiempo máximo de drenaje al recibir SIGTERM el daemon

[listeners.operator]
uds_path = "<runtime_dir>/run/runtime.sock"
http_bind = "127.0.0.1:8080"            # Opcional. Si no es loopback, requiere tokens + TLS o trust_proxy_tls = true
trust_proxy_tls = false                 # true si un reverse proxy externo termina TLS
tls_cert_file = "/ruta/cert.pem"        # Opcional (requiere también tls_key_file)
tls_key_file = "/ruta/key.pem"          # Opcional (requiere también tls_cert_file)
allowed_hosts = ["agents.example.com"]  # Allowlist Host/Origin contra DNS-rebinding y CSRF
session_ttl = "12h"                     # Duración de la cookie firmada de sesión del Dashboard

# Tokens RBAC para el listener HTTP del Operator API (verificados en tiempo constante)
[[listeners.operator.tokens]]
name = "ops-admin"
role = "admin"                          # "admin" | "operator" | "ingest" | "read_only"
token_sha256 = "<64 hex>"               # SHA-256 del bearer token (alternativa: `secret = "nombre_secreto"`)

[listeners.webhooks]
http_bind = "0.0.0.0:8081"              # Opcional. Sirve solo POST /webhooks/v1/{trigger}

[listeners.observability]
http_bind = "127.0.0.1:9090"            # Opcional. Sirve solo /healthz, /readyz, /metrics

[object_store]
url = "file://<runtime_dir>/objects"    # Por defecto local en <runtime_dir>/objects

[secrets]
provider = "encrypted_file"             # "encrypted_file" | "env_file"
file = "<runtime_dir>/secrets.enc"      # O <runtime_dir>/secrets.env si provider = "env_file"
master_key_file = "/run/credentials/micro-agents.service/master.key"  # Opcional

[scheduler]
vcpu_oversubscription = 2.0             # Multiplicador de sobreasignación de vCPUs
reserved_consult_ratio = 0.20           # Fracción reservada para Consultations (evita deadlock)
reserved_consult_min_memory_mib = 512   # Piso mínimo de RAM reservado para Consultations
reserved_consult_min_vcpus = 1          # Piso mínimo de vCPUs reservado para Consultations
max_sandboxes = 16                      # Máximo de Sandboxes simultáneos en el host
max_queue_depth = 200                   # Profundidad máxima de cola antes de `rejected_capacity`
max_queue_wait = "10m"                  # Tiempo máximo en cola
starvation_threshold = "30s"            # Umbral tras el cual invocaciones grandes bloquean backfill
max_concurrent_image_pulls = 4          # Descargas/preparaciones OCI concurrentes
max_infra_retries = 1                   # Reintentos automáticos ante fallos de infraestructura
spawn_breaker_threshold = 5             # Fallos consecutivos de arranque VMM para abrir `spawn_breaker`

[workspaces]
max_concurrent_workspace_preps = 4      # Preparaciones concurrentes de Workspaces git/ext4
workspace_prep_timeout = "120s"         # Timeout máximo de preparación de Workspace
max_workspace_size_mib = 2048           # Tamaño máximo de Workspace preparado (MiB)
max_mirror_cache_gib = 10               # Límite LRU de bare git mirrors (GiB)
max_snapshot_cache_gib = 10             # Límite LRU de bloques ext4 snapshot (GiB)
snapshot_idle_ttl = "24h"               # TTL de inactividad antes de evicción de snapshots

[egress.ceiling]
deny_domains = ["*.internal", "metadata.google.internal"] # Siempre bloqueados; los manifiestos no pueden abrirlos
sentinel_exfiltration_mode = "block_and_flag"             # "block_and_flag" | "terminate_sandbox"
```

### Roles RBAC en `listeners.operator.tokens`

| Rol | Permisos en Operator HTTP |
| --- | --- |
| `admin` | Control total de la API de Operador (nunca permite escribir secretos crudos por HTTP). |
| `operator` | Gestionar bundles, lanzar/cancelar Flow Runs, aprobar/rechazar Actions, reenviar DLQ, reconocer alertas. |
| `ingest` | Lectura más disparo de eventos locales (`POST /api/v1/triggers/{name}/events`). |
| `read_only` | Estrictamente solo lectura (`GET`/`HEAD`). |

### Perfiles de Credenciales (`[credentials.<nombre>]`)

Los manifiestos nunca contienen claves ni tokens; solo referencian el nombre de un **Credential Profile** definido en `runtime.toml`. Existen 5 tipos (`type`):

1. **`static_header`** — Inyecta un secreto en una cabecera HTTP para hosts HTTPS permitidos (típico para APIs de LLM):

   ```toml
   [credentials.anthropic-prod]
   type = "static_header"
   secret = "anthropic_api_key"
   hosts = ["api.anthropic.com"]
   header = "x-api-key"
   prefix = ""                           # Opcional, p.ej. "Bearer "
   ```

2. **`hmac_secret`** — Verifica firmas HMAC de webhooks entrantes (p.ej. `X-Hub-Signature-256` de GitHub o webhooks HTTP):

   ```toml
   [credentials.github-webhook]
   type = "hmac_secret"
   algorithm = "sha256"                  # p.ej. "sha256", "sha512"
   secret = "github_pr_webhook_hmac"
   ```

3. **`static_token`** — Verifica un token compartido estático en webhooks entrantes (p.ej. `X-Gitlab-Token`):

   ```toml
   [credentials.gitlab-webhook]
   type = "static_token"
   secret = "gitlab_mr_webhook_token"
   ```

4. **`github_app`** — Acuña tokens de instalación de corta duración en el host con permisos acotados (usado por polling, git fetch y Actions de GitHub):

   ```toml
   [credentials.github-write]
   type = "github_app"
   app_id = 123456
   installation_id = 98765432
   private_key_secret = "github_app_private_key"
   permissions = { pull_requests = "write" }
   ```

5. **`gitlab_token`** — Autentica contra GitLab usando un PAT o token de proyecto en el host:

   ```toml
   [credentials.gitlab-read]
   type = "gitlab_token"
   secret = "gitlab_read_pat"
   host = "gitlab.com"
   ```

### Variables de entorno soportadas (`MICRO_AGENTS__*`)

- `MICRO_AGENTS__RUNTIME_DIR`
- `MICRO_AGENTS__VMM__BACKEND`, `MICRO_AGENTS__VMM__ISOLATION_MODE`
- `MICRO_AGENTS__VMM__BOOT_TIMEOUT`, `MICRO_AGENTS__VMM__HEARTBEAT_INTERVAL`, `MICRO_AGENTS__VMM__HEARTBEAT_TIMEOUT`, `MICRO_AGENTS__VMM__TEARDOWN_GRACE`, `MICRO_AGENTS__VMM__SHUTDOWN_DRAIN_TIMEOUT`
- `MICRO_AGENTS__LISTENERS__OPERATOR__UDS_PATH`, `MICRO_AGENTS__LISTENERS__OPERATOR__HTTP_BIND`, `MICRO_AGENTS__LISTENERS__OPERATOR__TRUST_PROXY_TLS`, `MICRO_AGENTS__LISTENERS__OPERATOR__TLS_CERT_FILE`, `MICRO_AGENTS__LISTENERS__OPERATOR__TLS_KEY_FILE`
- `MICRO_AGENTS__LISTENERS__WEBHOOKS__HTTP_BIND`, `MICRO_AGENTS__LISTENERS__OBSERVABILITY__HTTP_BIND`
- `MICRO_AGENTS__OBJECT_STORE__URL`
- `MICRO_AGENTS__SECRETS__PROVIDER`, `MICRO_AGENTS__SECRETS__FILE`, `MICRO_AGENTS__SECRETS__MASTER_KEY_FILE`
- `MICRO_AGENTS__SCHEDULER__MAX_SANDBOXES`, `MICRO_AGENTS__SCHEDULER__MAX_QUEUE_DEPTH`

---

## 4. Backends VMM y Ciclo de Vida de un Sandbox

### Backends disponibles (`vmm.backend`)

| Backend | Plataforma | Cómo funciona | Assets esperados en `<runtime_dir>/assets/` |
| --- | --- | --- | --- |
| **`firecracker`** | Linux y WSL 2 (Tier 1) | Lanza un proceso Firecracker KVM por Sandbox. Asigna una hoja de `cgroup v2` (`memory.oom.group=1`), `PR_SET_PDEATHSIG(SIGKILL)` y soporta `isolation_mode = "direct"` (rootless con seccomp) o `"jailer"` (chroot/UID endurecido para VPS Linux). | `firecracker`, `vmlinux`, `initramfs.cpio.gz` (y `jailer` si se usa modo `jailer`). |
| **`vz`** | macOS (Tier 2) | Usa Apple `Virtualization.framework` a través de un subproceso auxiliar dedicado (`micro-agents-vz-helper`) firmado con el entitlement `com.apple.security.virtualization` (verificado con `codesign`), monitor de muerte del padre y puente `VZVirtioSocketDevice` hacia sockets Unix locales. | `micro-agents-vz-helper`, `vmlinux`, `initramfs.cpio.gz`. |
| **`fake`** | Cualquier OS (Linux/macOS/Windows) | Backend simulado en proceso (`FakeSandboxBackend`) que ejecuta sin hypervisor. Es el valor por defecto en `micro-agents dev` para pruebas rápidas de Flows y manifiestos. | Ninguno. |

### Contrato de los 5 puertos `virtio-vsock` (100% Guest → Host)

El host pre-enlaza 5 sockets Unix por Sandbox (`<sandbox_dir>/vsock.sock_5001`..`_5005`) antes de arrancar la microVM. Todas las conexiones CBOR llevan un prefijo de longitud `u32` big-endian con límites estrictos:

| Puerto | Subsistema | Límite de trama | Función |
| ---: | --- | --- | --- |
| **`5001`** | **Control y Heartbeats** | `1 MiB` | Ciclo de vida: `Ready → Prepare → Prepared → Stage → Staged → Exec → Heartbeat / Cancel → Exited → Harvest → Harvested → Shutdown`. |
| **`5002`** | **Credential Proxy** | Flujo TCP crudo | Túnel HTTP/HTTPS saliente (1:1 por conexión desde el proxy loopback del guest). Rechazado inmediatamente si el Sandbox es air-gapped. |
| **`5003`** | **Consultation RPC** | `4 MiB` | Usado por `/opt/micro-agents/bin/ma-consult` para `ListTargets`, `InvokeSync`, `InvokeAsync`, `Cancel` y `FetchArtifact`. Rechazado si no hay destinos autorizados. |
| **`5004`** | **Log Streaming** | `256 KiB` | Abierto antes de `Exec`. Transmite `stdout`/`stderr` hacia SSE en vivo, redacción de `ma_sec_*`, spool en Object Store (`1 MiB` cabecera + `9 MiB` cola) y parser de `cli_profile`. |
| **`5005`** | **Staging & Harvest** | `512 KiB` (chunks `256 KiB`) | Conectado bajo demanda en `Stage` (descarga `/run/*`) y en `Harvest` (sube `/run/output.json` y `/run/artifacts/*`). |

### Secuencia dentro del Sandbox (Guest Supervisor PID 1)

1. **Boot y Overlay**: el kernel arranca el `initramfs` (`ma-guest-supervisor` como PID 1). Monta `/dev/vda` (imagen OCI rootfs `ext4` en RO) + `/dev/vdb` (disco scratch `ext4` en RW) mediante `overlayfs` en `/mnt/merged`, y monta `/opt/micro-agents/bin` (que contiene `ma-consult`) en RO (`0555`). Envía `Ready` por el puerto `5001`.
2. **`Prepare`**: si hay `/dev/vdc` (**Workspace**), lo monta en `/workspace` como `MS_RDONLY` (`read_only`) o mediante `overlayfs` sobre scratch (`read_write`). Si `egress_enabled = true`, instala la CA efímera del proxy en `/etc/micro-agents/proxy-ca.pem` (y en el bundle de CA del overlay) y levanta un proxy loopback `127.0.0.1:<puerto>` hacia el puerto `5002`.
3. **`Stage`**: abre el puerto `5005`, descarga los archivos staged en scratch, los verifica por SHA-256 y monta en modo solo lectura (`MS_RDONLY,NOSUID,NODEV,NOEXEC`, `0440`) los archivos de entrada y configuración.
4. **`Exec`**: abre el puerto `5004`, hace `chroot("/mnt/merged")`, `setsid()`, baja privilegios a `agent_uid:agent_gid` y lanza el CLI del agente con precedencia de entorno `Runtime > manifest > OCI`. Emite `Heartbeat` periódicos por `5001`.
5. **`Exited` y `Harvest`**: al terminar el proceso (o tras `Cancel`: `SIGTERM` al grupo `-pgid` → `teardown_grace` → `SIGKILL`), PID 1 cosecha el grupo completo, cierra `5004` y envía `Exited`.
   - Salida `0`: el host ejecuta `Harvest` por `5005` con apertura segura (`openat` + `O_NOFOLLOW | O_CLOEXEC`, solo archivos regulares, profundidad máx. 8).
   - Fallo o timeout: `Harvest` diagnóstico parcial acotado (`5s`); `/run/output.json` nunca se considera confiable.
   - Cancelación / crash VMM / OOM: se omite `Harvest` y se conservan logs del puerto `5004` + `DiagnosticBundle`.
6. **`Shutdown`**: PID 1 sincroniza, desmonta y apaga limpiamente la microVM (`exit_code = 0`). El host elimina cgroup, directorio temporal del Sandbox, decrementa la referencia al snapshot del Workspace y libera el lease del Scheduler.

### Contrato de `/run/` dentro del Sandbox

| Ruta | Permisos / Montaje | Cuota | Uso |
| --- | --- | --- | --- |
| `/run/input.json` | RO (`0440`, `noexec`) | `≤ 1 MiB` | JSON de entrada validado contra `input_schema`. |
| `/run/prompt.md` | RO (`0440`, `noexec`) | `≤ 1 MiB` | Prompt renderizado con MiniJinja. |
| `/run/inputs/*` | RO (`0440`, `noexec`) | `≤ 64 MiB`, `≤ 64` archivos (`≤ 32 MiB`/archivo) | Artefactos previos o archivos `--attach` de una Consultation. |
| `/run/runtime/*` | RO (`0440`, `noexec`) | Generado por el host | Archivos de soporte del perfil CLI (`mcp-config.json`, `output-schema.json`). |
| `/run/output.json` | RW (scratch) | `≤ 1 MiB` | Salida estructurada en `output_mode: file`. |
| `/run/artifacts/*` | RW (scratch) | `≤ 100 MiB`, `≤ 100` archivos (`≤ 50 MiB`/archivo) | Artefactos producidos por el agente y cosechados al Object Store. |
| `/run/consultations/<id>/artifacts/*` | RW (scratch) | Bajo demanda | Artefactos descargados de un agente consultado mediante `ma-consult fetch`. |

---

## 5. Manifiestos y Bundles Inmutables

Los manifiestos declarativos se organizan en un directorio con tres subcarpetas:

```text
mi-proyecto/
├── triggers/
│   └── *.yaml    (o *.yml)
├── agents/
│   └── *.yaml    (o *.yml)
└── flows/
    └── *.yaml    (o *.yml)
```

Todos los archivos requieren `schema_version: "v1"` y aplican deserialización estricta (`deny_unknown_fields`).

### Validación estática (`micro-agents validate`)

Antes de publicar o ejecutar, el validador (`ma-core/src/validate.rs`) verifica:

- Versiones `schema_version: "v1"` y ausencia de nombres/IDs duplicados.
- Versiones **semver** válidas en agentes y resolución de referencias `nombre@restricción` (por ejemplo `sheriff@^1.0`).
- **Pinning OCI `@sha256:<64 hex>`**: obligatorio en modo estricto (`Strict`, por defecto en `validate` y `publish`); relajado en modo desarrollo (`--dev` o `micro-agents dev`).
- Recursos de agentes (`vcpus > 0`, `memory_mib > 0`).
- Compilación válida de **JSON Schema Draft 2020-12** en `input_schema` y `output_schema`.
- Sintaxis válida de plantillas **MiniJinja** en `prompt_template`.
- Compilación válida de todas las expresiones **CEL** (`filter`, `concurrency.group`, `when`, `inputs`, `workspace.*`, `connector`, `target`, `params`).
- **Aciclicidad** del DAG de pasos en cada Flow (`cyclic_flow_dag`) y del grafo estático de Consultations (`cyclic_consultation_graph`).
- Cobertura completa de `credential_by_connector` cuando un paso o workspace usa `connector: 'event.connector'` (debe cubrir todos los conectores de los triggers enlazados al Flow).
- Si se pasa `--config runtime.toml`, valida además que todos los `Credential Profiles` referenciados existan en `runtime.toml`.

También puedes exportar JSON Schemas para autocompletado en editores:

```bash
micro-agents validate --export-schemas ./schemas
# Genera trigger.schema.json, agent.schema.json, flow.schema.json, runtime-config.schema.json
```

### Publicación y rollback de Bundles

- `micro-agents publish <dir>` valida el directorio, calcula el `BundleDigest` determinístico (`sha256:...`), lo guarda de forma inmutable en `<object_store>/manifests/bundles/<sha256>/` y actualiza atómicamente `manifests/active.json`.
- Cada **Flow Run** queda fijado al `BundleDigest` activo al momento de crearse, por lo que publicar cambios nunca altera ejecuciones en curso.
- `micro-agents bundles list` lista los digests publicados y `micro-agents bundles activate sha256:<hex>` realiza un cambio o rollback instantáneo.

---

## 6. Triggers y Connectors (`triggers/*.yaml`)

Un **Trigger** define cómo entran eventos al Runtime y cómo se autentican y filtran antes de iniciar Flows.

### Esquema de `TriggerManifest`

```yaml
schema_version: "v1"
name: github-pr                     # Nombre único referenciado por flows[].triggers[].ref
connector: github                   # "github" | "gitlab" | "http" | "cron"
mode: push_or_poll                  # "push" | "poll" | "push_or_poll"
webhook_credential: github-webhook  # Credential Profile para verificar webhooks (push)
poll_credential: github-read        # Credential Profile para polling condicional ETag (poll)
poll_interval: "60s"                # Cadencia de polling (humantime)
schedule: "*/15 * * * *"            # Expresión cron (solo para connector: cron)
repos:                              # Allowlist de repos en push Y lista de objetivos en poll (soporta globs)
  - "acme/payments"
  - "acme/core-*"
events:                             # Tipos canónicos de eventos aceptados
  - vcs.pr.opened
  - vcs.pr.synchronized
```

### Connectors soportados

1. **`github`**:
   - **Push**: verifica `X-Hub-Signature-256` contra `hmac_secret` en tiempo constante.
   - **Poll**: consulta PRs con cabeceras condicionales `ETag` usando `github_app`, guardando cursores en `runtime.db`.
   - **Eventos canónicos**: `vcs.pr.opened`, `vcs.pr.synchronized`, etc.
2. **`gitlab`**:
   - **Push**: verifica `X-Gitlab-Token` contra `static_token` en tiempo constante.
   - **Poll**: sondea Merge Requests usando `gitlab_token`.
   - Normaliza al mismo esquema `vcs.pr.*` que GitHub, permitiendo un único Flow multi-proveedor.
3. **`http`**:
   - Webhook genérico por `POST /webhooks/v1/{trigger}` (verificado por `hmac_secret` o `static_token`) o ingesta local por `POST /api/v1/triggers/{name}/events`.
4. **`cron`**:
   - Ejecutado por `CronRunner` usando `croner` en UTC. Emite eventos determinísticos en intervalos `(since, until]` manteniendo cursor en SQLite para no perder ticks entre reinicios.

### Sobre canónico `TriggerEvent` y deduplicación

Todos los conectores producen un `TriggerEvent` con esta estructura (accesible como `event` en CEL):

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
  "raw": { }
}
```

- **Seguridad de entrada**: límite de cuerpo de `1 MiB` y ventana anti-replay de `5m` para webhooks con timestamp.
- **Deduplicación transaccional**: dentro de una transacción SQLite `BEGIN IMMEDIATE`, el Runtime deduplica por `provider_delivery_id` y por `idempotency_key` semántico. Así `push_or_poll` puede operar ambos canales simultáneamente sin ejecuciones duplicadas.
- **Dead Letter Queue (DLQ)**: si un payload autenticado no puede normalizarse, se guarda como `DeadLetterRecord` (`dlq_...`) para inspección y reenvío manual con `micro-agents dlq list` y `micro-agents dlq replay <id> [--payload ...]`.

---

## 7. Micro Agents (`agents/*.yaml`)

Un **Micro Agent** define la imagen, los recursos, el CLI de programación, las políticas de red/secretos, los esquemas de entrada/salida y el prompt de un agente especializado.

### Esquema completo de `AgentManifest`

```yaml
schema_version: "v1"
name: code-reviewer
version: "1.0.0"                        # Semver obligatorio
description: "Revisa diffs de PRs."
image: "ghcr.io/acme/micro-agents-claude@sha256:<64 hex>"

resources:
  vcpus: 2                              # > 0
  memory_mib: 1024                      # > 0
  scratch_disk_mib: 1024                # Tamaño del disco ext4 efímero `/dev/vdb`

timeout: "10m"                          # Timeout máximo de ejecución del CLI

cli:
  profile: claude                       # "claude" | "codex" | "opencode" | "custom"
  output_mode: file                     # "file" (default) | "stdout_json"
  command: null                         # Opcional: sobreescribe el ejecutable del perfil
  args: []                              # Opcional: sobreescribe argumentos por defecto del perfil
  workdir: "/workspace"                 # Opcional (default: "/workspace")

secrets:                                # Ranuras lógicas -> variable de entorno que recibe `ma_sec_*`
  llm_api_key:
    env: ANTHROPIC_API_KEY

env:                                    # Variables de entorno estáticas opcionales
  LOG_LEVEL: "info"

egress:
  allow: []                             # Dominios extra (glob). Vacío = solo hosts de Credential Profiles

consults:                               # Destinos que este agente sabe/puede consultar
  - agent: "sheriff@^1.0"
    modes: [sync]                       # "sync" y/o "async"

input_schema:                           # JSON Schema Draft 2020-12 para `/run/input.json`
  type: object
  additionalProperties: false
  required: [repo, pr_number]
  properties:
    repo: { type: string }
    pr_number: { type: integer, minimum: 1 }

output_schema:                          # JSON Schema Draft 2020-12 para la salida final
  type: object
  additionalProperties: false
  required: [verdict, summary]
  properties:
    verdict: { enum: [approve, request_changes, comment] }
    summary: { type: string, minLength: 1 }

prompt_template: |                      # Plantilla MiniJinja renderizada a `/run/prompt.md`
  Revisa el PR #{{ input.pr_number }} en {{ input.repo }}.
```

### Perfiles CLI y modos de salida

| `cli.profile` | Ejecutable por defecto | Argumentos por defecto (si `args` está vacío) |
| --- | --- | --- |
| **`claude`** | `claude` | `--print --dangerously-skip-permissions --prompt-file /run/prompt.md` (y `--output-format json --json-schema /run/runtime/output-schema.json` en modo `stdout_json`) |
| **`codex`** | `codex` | `exec --json` |
| **`opencode`** | `opencode` | `run --format json` |
| **`custom`** | `/bin/sh` | Los especificados en `cli.args` |

- **`output_mode: file`** (por defecto): el agente escribe su JSON en `/run/output.json` (y artefactos opcionales en `/run/artifacts/*`). El host lo cosecha por el puerto `5005`, limpia `ma_sec_*` y lo valida contra `output_schema`.
- **`output_mode: stdout_json`**: el host extrae el JSON estructurado directamente del `stdout` recibido en el puerto `5004` (soportando JSON directo, NDJSON y sobres de Claude/Codex/OpenCode con `structured_output` o `{"type":"result","result":...}`), limpia `ma_sec_*`, valida contra `output_schema` y persiste `output.json`.

### Variables de entorno inyectadas automáticamente al agente

Con precedencia `Runtime > manifest > OCI`:

- `MICRO_AGENTS_INPUT_PATH=/run/input.json`
- `MICRO_AGENTS_PROMPT_PATH=/run/prompt.md`
- `MICRO_AGENTS_OUTPUT_PATH=/run/output.json`
- `MICRO_AGENTS_HEAD_SHA` y `MICRO_AGENTS_BASE_SHA` (cuando hay Workspace Git)
- `HTTP_PROXY`, `HTTPS_PROXY`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS` (cuando `egress_enabled = true`)
- Variables declaradas en `secrets.<slot>.env` con valores **Sentinel Token** (`ma_sec_*`).

---

## 8. Flows, DAG, CEL, Workspaces y Actions (`flows/*.yaml`)

Un **Flow** conecta Triggers con un grafo acíclico dirigido (DAG) de pasos `invocation` y `action`, vinculando secretos, workspaces, reglas de concurrencia y límites de consultas.

### Esquema completo de `FlowManifest`

```yaml
schema_version: "v1"
name: pr-review

triggers:
  - ref: github-pr
    filter: '!event.data.is_draft'      # Expresión CEL booleana opcional
  - ref: gitlab-mr
    filter: '!event.data.is_draft'

concurrency:                            # Control opcional por grupo
  group: 'event.concurrency_key'        # Expresión CEL que devuelve string
  on_conflict: cancel_in_progress       # "cancel_in_progress" | "queue" | "allow"

fail_fast: true                         # Si true, cancela ramas hermanas al fallar un paso

consultation_limits:                    # Guardrails de recursión y fan-out
  max_depth: 2
  max_per_invocation: 10
  max_concurrent_per_invocation: 4
  max_per_flow_run: 25

consultations:                          # Enlaces de Consultation habilitables por paso
  sheriff:
    agent: "sheriff@^1.0"
    modes: [sync]
    inherit_workspace: read_only_base   # "none" (default) | "read_only_base"
    timeout: "3m"                       # Override opcional
    retries: 0                          # Default: 0
    secrets:
      llm_api_key: anthropic-prod       # slot del agente -> Credential Profile en runtime.toml
    egress:                             # Override opcional de egress
      allow: []

steps:
  - id: review
    kind: invocation
    agent: "code-reviewer@^1.0"
    depends_on: []                      # IDs de pasos previos
    when: null                          # Expresión CEL booleana opcional
    retries:
      max: 2
      backoff: exponential              # "fixed" | "exponential" (default)
    allow_consult: [sheriff]            # Nombres declarados en `flow.consultations`
    secrets:
      llm_api_key: anthropic-prod
    workspace:
      source: git                       # "git" | "local_path"
      connector: 'event.connector'
      credential_by_connector:
        github: github-read
        gitlab: gitlab-read
      # credential: github-read         # Alternativa simple si el Flow usa un solo proveedor
      repo: 'event.data.repo'
      clone_url: 'event.data.clone_url'
      head_sha: 'event.data.head_sha'
      base_sha: 'event.data.base_sha'
      # path: "./mi-repo"               # Solo cuando source: local_path
      mode: read_only                   # "read_only" (default) | "read_write"
      depth: 50                         # Profundidad shallow (se profundiza al merge-base si hace falta)
      submodules: none                  # "none" (default) | "same_host_https"
      lfs: false                        # true para habilitar git-lfs smudge
      sparse_paths: []                  # Opcional: checkout parcial
    inputs:                             # Mapa clave -> expresión CEL para `/run/input.json`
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
    target:                             # Enlazado estrictamente al evento confiable (ADR-0001)
      repo: 'event.data.repo'
      pr_number: 'event.data.pr_number'
      commit_sha: 'event.data.head_sha'
    params:                             # Parámetros desde outputs validados de pasos previos
      verdict: '"approve"'
      summary: 'steps.review.output.summary'
      comments: 'steps.review.output.comments'
```

### Expresiones CEL disponibles

El evaluador CEL (`ma-flow/src/cel.rs`) expone tres variables raíz:

- `event`: el `TriggerEvent` completo (`event.connector`, `event.type`, `event.concurrency_key`, `event.data.*`, `event.raw.*`).
- `input`: el JSON de entrada manual cuando se ejecuta `micro-agents run <flow> --input ...`.
- `steps`: mapa con el estado de pasos completados (`steps.<step_id>.output.<campo>`).

### Concurrencia (`concurrency.on_conflict`)

Se evalúa **antes** de `scheduler.max_queue_depth`:

- `cancel_in_progress`: cancela inmediatamente ejecuciones activas **y** ejecuciones pausadas en `waiting_approval` del mismo grupo (cascada a Sandboxes y marca Actions pendientes como canceladas; una aprobación tardía devuelve `409 Conflict`).
- `queue`: encola la nueva ejecución detrás de la activa en ese grupo.
- `allow`: permite ejecuciones paralelas en el mismo grupo.

### Workspaces preparados en el host

- **`source: git`**: el host clona/actualiza un bare mirror en `<runtime_dir>/workspaces/mirrors/<repo_hash>.git` usando credenciales del host y opciones seguras (`core.hooksPath=/dev/null`, `protocol.ext.allow=never`), elimina hooks/credenciales, profundiza hasta el merge-base de `base_sha..head_sha` y genera un bloque `ext4` de solo lectura inmutable en `workspaces/snapshots/<key>.ext4` con conteo de referencias. El Sandbox lo monta en `/dev/vdc` (`/workspace`), por lo que el agente puede ejecutar `git diff $MICRO_AGENTS_BASE_SHA...HEAD` sin acceso a red VCS.
- **`source: local_path`**: empaqueta un directorio local en un snapshot efímero (usado en `micro-agents dev`) que se limpia al finalizar el Flow Run.

### Actions y compuertas de aprobación

- **`approval: auto`**: se ejecuta inmediatamente en el host al completarse sus dependencias.
- **`approval: require_human`**: pausa la Action y el Flow Run en `waiting_approval` y emite un evento SSE. Un operador inspecciona el `target` y `params` exactos y aprueba/rechaza explícitamente por ID (`micro-agents approve <act_id>` o `micro-agents reject <act_id> --reason ...`). **La aprobación masiva (`--all`) está prohibida**. Si una Action fue `rejected`, `timed_out` o `failed`, puede reenviarse a `waiting_approval` con `micro-agents actions resubmit <act_id>`.
- **`approval: dry_run`**: evalúa `target` y `params` y registra el resultado sin efectuar mutaciones externas.
- **Idempotencia y degradación en `vcs.pr.create_review`**: inserta un marcador oculto `<!-- micro-agents:flow_run=<id>:step=<step_id> -->` para evitar duplicados tras recuperación de crash; si el proveedor responde HTTP `422` por comentarios inline fuera del diff, los incorpora automáticamente en el cuerpo de la revisión registrando una advertencia.

### Estados del ciclo de vida

- **`FlowRunStatus`**: `queued`, `running`, `waiting_approval`, `succeeded`, `failed`, `cancelled`, `rejected_capacity`, `interrupted`.
- **`InvocationStatus`**: `queued`, `preparing`, `running`, `succeeded`, `failed`, `cancelled`, `timed_out`, `interrupted`.
- **`ActionStatus`**: `pending`, `waiting_approval`, `approved`, `rejected`, `timed_out`, `executing`, `succeeded`, `failed`, `cancelled`.

---

## 9. Consultations (Comunicación entre Agentes)

Las **Consultations** permiten que un Micro Agent en ejecución invoque a otro agente especialista bajo demanda a través del host, manteniendo aislamiento total (el agente consultado corre en su propio Sandbox).

### Reglas y autorización de doble capa

Una consulta solo se permite si:

1. El agente llamador declara el destino y modo en `agents/<caller>.yaml` (`consults:`).
2. El paso del Flow autoriza explícitamente esa consulta en `steps[].allow_consult` y define su configuración en `flows[].consultations`.
3. Se cumplen los límites de `consultation_limits` (`max_depth`, `max_per_invocation`, `max_concurrent_per_invocation`, `max_per_flow_run`) y no existe ciclo en la cadena de llamadas (`call_chain`).

### Modos y herencia de Workspace

- **`sync`**: el llamador espera en línea el JSON validado y la lista de descriptores de artefactos del hijo. El Sandbox padre permanece vivo (con heartbeats) y el timeout efectivo se acota a `min(hint_llamador, timeout_consulta, tiempo_restante_padre)`. Si se cierra la conexión `5003` o se cancela el padre, la cancelación se propaga en cascada al hijo.
- **`async`**: despacha una Invocation desacoplada bajo el mismo Flow Run y devuelve inmediatamente el `invocation_id`.
- **`inherit_workspace: read_only_base`**: el agente consultado monta el **mismo bloque RO `ext4` de `/dev/vdc`** sin copiar datos (zero-copy sharing por conteo de referencias).
- **Errores no fatales**: si el agente consultado falla o agota tiempo, el host devuelve un error estructurado (`{ status: "error", code, retryable, invocation_id }`) para que el agente padre degrade de forma controlada sin crashear.

### Uso dentro del Sandbox (`/opt/micro-agents/bin/ma-consult`)

El Runtime inyecta el binario `ma-consult` en `/opt/micro-agents/bin` (solo lectura) y, cuando hay al menos un destino autorizado, genera `/run/runtime/mcp-config.json` para que CLIs compatibles con MCP expongan automáticamente las herramientas `consult_<agent>` (sync) y `dispatch_<agent>` (async).

También puede invocarse por CLI dentro del Sandbox:

```bash
ma-consult mcp                                         # Servidor JSON-RPC 2.0 MCP sobre stdio
ma-consult list                                        # Lista destinos autorizados y sus input_schema
ma-consult sync <agent> --input '{"...":...}' [--attach <archivo>] [--timeout 30s] [--idempotency-key <k>]
ma-consult async <agent> --input @input.json [--attach <archivo>] [--idempotency-key <k>]
ma-consult cancel <inv_id>
ma-consult fetch <inv_id> <artifact_name> [--out-dir <dir>]
```

---

## 10. Seguridad: Secrets, Credential Proxy, Egress Policy y Sentinel Tokens

### Gestión de Secretos (`ma-secrets`)

- **Proveedores**:
  - `encrypted_file` (default): almacena secretos cifrados con **AES-256-GCM** en `<runtime_dir>/secrets.enc` con permisos `0600`.
  - `env_file`: lee pares clave-valor desde un archivo `.env` (útil en pruebas locales).
- **Precedencia de la Master Key** (clave de 256 bits en 64 hex, `base64:<32 bytes>` o 32 bytes crudos en un archivo de clave; se rechazan passphrases y cualquier otro formato):
  1. `secrets.master_key_file` en `runtime.toml`
  2. `CREDENTIALS_DIRECTORY/master.key` (`systemd` `LoadCredential=`)
  3. Variable `MICRO_AGENTS_MASTER_KEY_FILE`
  4. Variable `MICRO_AGENTS_MASTER_KEY`
- **Frontera estricta**: `GET /api/v1/secrets` solo expone metadatos (nombres y fechas). Las mutaciones (`secrets set`, `secrets delete`, `secrets rotate-key`) solo se aceptan por CLI local/UDS y son rechazadas con código de salida `4` contra contextos HTTP remotos.

### Credential Proxy y Egress Policy (`ma-proxy`)

El proxy corre en el host escuchando en el puerto `5002` de cada Sandbox:

1. **Default-Deny y modo Air-Gapped**: si el Sandbox no tiene ni `egress.allow` ni hosts derivados de Credential Profiles, `egress_enabled` es `false` y el puerto `5002` rechaza toda conexión.
2. **Techo global (`[egress.ceiling]`)**: los patrones en `deny_domains` (p.ej. `*.internal`, `metadata.google.internal`) siempre ganan sobre cualquier manifiesto.
3. **Protección anti-SSRF**: el dialer resuelve DNS en el host y bloquea direcciones privadas, loopback, link-local y rangos reservados al momento de conectar.
4. **Túnel ciego vs Selective TLS MITM**:
   - Destinos en `egress.allow` sin credenciales ni perfil L7: túnel HTTPS `CONNECT` ciego verificado por SNI (sin descifrar).
   - Destinos con credenciales vinculadas o perfil L7: **selective TLS MITM** usando una CA ECDSA P-256 efímera generada en memoria exclusivamente para ese Sandbox. Permite inyectar encabezados reales, auditar peticiones, observar tokens LLM en SSE sin buffering y aplicar perfiles L7:
     - `rest_read_only`: solo permite `GET` y `HEAD`.
     - `git_read_only`: solo permite smart-HTTP `git-upload-pack` (y opcionalmente acotado a repositorios permitidos); bloquea `git-receive-pack` (`git push`).
5. **Cuotas por Sandbox** (valores por defecto):
   - Máximo `32` conexiones concurrentes.
   - Máximo `256 MiB` acumulados (enviados + recibidos).
   - Máximo `600` peticiones por minuto (ventana deslizante de 60s).
   - Timeout de inactividad por conexión: `60s`.

### Sentinel Tokens (`ma_sec_*`) y detección de exfiltración

- Cada Invocation recibe un token opaco único (`ma_sec_...`) por cada secreto declarado.
- Si el Sandbox envía ese token hacia un host autorizado por su **Credential Profile**, el Credential Proxy lo sustituye en memoria por el secreto real antes de reenviar la petición.
- Si el Sandbox intenta enviar `ma_sec_*` hacia un host **no autorizado**:
  - `block_and_flag` (default): devuelve `403 Forbidden`, registra auditoría y emite una alerta crítica `sentinel_exfiltration`.
  - `terminate_sandbox`: además destruye el Sandbox inmediatamente con `(policy, sentinel_exfiltration)`.
- Todo `ma_sec_*` es reemplazado por `[REDACTED_SENTINEL]` antes de guardar logs, outputs JSON o Diagnostic Bundles.

---

## 11. Scheduler, Resiliencia y Taxonomía de Fallos

### Cómo planifica el `SandboxScheduler`

1. **Preparación single-flight pre-reserva**: antes de reservar RAM/vCPU del host, prepara la imagen OCI (`@sha256` → `images/<hex>.ext4`) y el Workspace (`workspaces/snapshots/<key>.ext4`) evitando trabajo duplicado entre invocaciones concurrentes. Los fallos transitorios de preparación consumen `max_infra_retries` sin disparar el circuit breaker del VMM.
2. **Presupuesto y reserva para Consultations**: controla RAM, disco scratch, vCPUs (con `vcpu_oversubscription`), `max_sandboxes` y límite por Flow. Las Invocations normales solo pueden usar `total - reserved_consult_floor`, garantizando que las **Consultations** (`priority: consult`) siempre tengan capacidad reservada y nunca provoquen interbloqueos.
3. **Equidad y anti-inanición**: aplica round-robin entre Flows; si una Invocation grande lleva más de `starvation_threshold` (30s) esperando, bloquea el adelantamiento (backfill) de invocaciones pequeñas.
4. **Freno de presión y Circuit Breaker**:
   - **Pressure Brake**: consulta el `ResourceProbe` del host (`cgroup v2` en Linux / `rusage` en macOS) y detiene admisiones si hay presión de memoria/CPU.
   - **`spawn_breaker`**: si ocurren `spawn_breaker_threshold` (5) fallos consecutivos de arranque VMM, abre el circuito temporalmente antes de probar en estado `HalfOpen`.
5. **Drenaje y recuperación**: al recibir `SIGTERM`, el daemon drena Sandboxes activos hasta `shutdown_drain_timeout` (30s) y marca el resto como `interrupted`. Al reiniciar, `OrphanReaper` limpia directorios/cgroups huérfanos y aplica la política de recuperación sobre colas y Actions pendientes.

### Taxonomía canónica `(FailureClass, FailureCode)`

| `FailureClass` | `FailureCode` posibles | Comportamiento típico |
| --- | --- | --- |
| `infra` | `image_prep_failed`, `boot_timeout`, `heartbeat_timeout`, `vmm_crashed`, `daemon_interrupted`, `internal_error` | Consume `max_infra_retries`; fallos VMM cuentan para `spawn_breaker`. |
| `resource` | `oom_killed`, `execution_timeout`, `artifact_quota_exceeded` | Solo reintentos del paso (`retries:`), no cuenta como fallo infra. |
| `agent` | `non_zero_exit`, `invalid_output` | Solo reintentos del paso; `/run/output.json` nunca se propaga. |
| `policy` | `sentinel_exfiltration` | Nunca se reintenta; genera alerta de seguridad. |
| `connector` | `workspace_prep_failed` | Fallo de repositorio o conector externo. |
| `cancelled` | `superseded`, `user_cancelled` | Nunca se reintenta; omite harvest de puerto `5005`. |

### Las 7 fases de tiempo (`PhaseTimings`) y `DiagnosticBundle`

Cada Invocation registra 7 métricas de duración en milisegundos:
`queue_wait_ms`, `image_prep_ms`, `workspace_prep_ms`, `boot_ms`, `exec_ms`, `harvest_ms`, `teardown_ms`.

Cuando una Invocation termina de forma anormal, el Runtime guarda un **`DiagnosticBundle`** acotado en el Object Store con: clasificación del fallo, código de salida/señal, flag y pico de memoria OOM del cgroup, cola de consola del VMM, cola redactada de logs del agente, denegaciones recientes del Credential Proxy y `PhaseTimings`.

---

## 12. Observabilidad, API HTTP y Dashboard Web

### Telemetría y métricas LLM

- **Muestras en vivo**: lecturas cada `1s`–`2s` en memoria (ring buffer) sin escrituras a disco, expuestas en `GET /api/v1/observability/live`.
- **Rollups históricos**: agregación asíncrona a `telemetry_1m_YYYY-Www.db` (7 días) y `telemetry_1h.db` (90 días) para series temporales (`GET /api/v1/observability/timeseries`) y exportación Prometheus (`/metrics`) de baja cardinalidad. También soporta exportación OTLP HTTP.
- **Contabilidad dual de tokens LLM**: reconcilia los tokens reportados por el `cli_profile` y los observados pasivamente por el `Credential Proxy` en SSE, registrando `input_tokens`, `output_tokens`, `cache_read_tokens`, `cache_creation_tokens`, `total_tokens`, `estimated_cost_usd` y una bandera `discrepancy_detected` si ambas fuentes divergen en más de `25%`.

### Rutas HTTP principales

**Operator Control API** (`runtime.sock` y opcionalmente `listeners.operator.http_bind`):

- Estado y catálogo: `GET /api/v1/status`, `GET /api/v1/openapi.json`, `GET /api/v1/flows`, `GET /api/v1/agents`, `GET /api/v1/triggers`, `GET /api/v1/secrets` (solo metadatos).
- Sesión HTTP (Dashboard): `GET|POST|DELETE /api/v1/auth/session`.
- Bundles: `GET|POST /api/v1/bundles`, `POST /api/v1/bundles/{digest}/activate`.
- Ejecuciones, invocaciones y artefactos: `POST /api/v1/flows/{name}/runs`, `GET /api/v1/flow-runs`, `GET /api/v1/flow-runs/{id}`, `POST /api/v1/flow-runs/{id}/cancel`, `GET /api/v1/invocations/{id}`, `GET /api/v1/invocations/{id}/diagnostic-bundle`, `GET /api/v1/invocations/{id}/logs[?follow=true]`, `GET /api/v1/artifacts/{id}`, `GET /api/v1/artifacts/{id}/content`, `GET /api/v1/artifacts/{id}/preview`.
- Triggers y DLQ: `POST /api/v1/triggers/{name}/events`, `GET /api/v1/dead-letters`, `POST /api/v1/dead-letters/{id}/replay`.
- Actions: `GET /api/v1/actions`, `GET /api/v1/actions/{id}`, `POST /api/v1/actions/{id}/approve`, `POST /api/v1/actions/{id}/reject`, `POST /api/v1/actions/{id}/resubmit`.
- Observabilidad, auditoría y alertas: `GET /api/v1/observability/live`, `GET /api/v1/observability/timeseries`, `GET /api/v1/events/stream` (SSE), `GET /api/v1/audit/egress`, `GET /api/v1/alerts`, `POST /api/v1/alerts/{id}/ack`.
- Solo UDS local: `POST /_local/reload`.

**Webhook Ingress** (`listeners.webhooks.http_bind`):

- `POST /webhooks/v1/{trigger}`

**Observability** (`listeners.observability.http_bind`):

- `GET /healthz`, `GET /readyz`, `GET /metrics`

### Dashboard Web embebido

Compilado dentro del binario mediante la feature `embed-ui` (activa por defecto) y servido exclusivamente en el listener HTTP del Operator API con CSP estricta (`default-src 'self'`, `frame-ancestors 'none'`) y sesiones con cookie `HttpOnly; SameSite=Strict`. En `micro-agents dev` se levanta en `http://127.0.0.1:8080` con autenticación automática local.

---

## 13. Referencia de la CLI (`micro-agents`) y `cli.toml`

### Flags globales

| Flag | Descripción |
| --- | --- |
| `--config <ruta>` | Ruta a `runtime.toml`. |
| `--runtime-dir <dir>` | Sobreescribe `runtime_dir`. |
| `--socket <ruta>` | Sobreescribe la ruta del socket IPC (`runtime.sock`). |
| `--context <nombre>` | Selecciona un perfil remoto/local de `~/.config/micro-agents/cli.toml` (o `MICRO_AGENTS_CONTEXT`). |
| `--cli-config <ruta>` | Sobreescribe la ruta de `cli.toml` (o `MICRO_AGENTS_CLI_CONFIG`). |
| `--json` | Salida estructurada en JSON (desactiva colores ANSI automáticamente; respeta `NO_COLOR`). |

### Subcomandos

| Comando | Uso y propósito |
| --- | --- |
| `init` | `micro-agents init [--service] [--platform linux\|macos] [--assets-manifest <file>] [--assets-base-url <url>] [--output-service-dir <dir>] [--force]` — Inicializa `<runtime_dir>`, `runtime.toml`, verifica/instala assets por SHA-256 y genera unidades `systemd` (`micro-agents.service`) o `launchd` (`io.micro-agents.daemon.plist`). |
| `doctor` | `micro-agents doctor [--platform linux\|macos] [--kvm-device <path>]` — Diagnóstico previo del host: `/dev/kvm`, WSL 2 DrvFs, `cgroup v2`, herramientas (`git`, `git-lfs`, `mke2fs`), checksums de assets y seguridad de `runtime.toml`. |
| `validate` | `micro-agents validate [dir] [--dev] [--export-schemas <out_dir>]` — Valida `runtime.toml` y los manifiestos YAML o exporta JSON Schemas. |
| `publish` | `micro-agents publish [dir] [--dev]` — Valida y publica atómicamente un bundle inmutable activándolo de inmediato. |
| `bundles` | `micro-agents bundles list` / `micro-agents bundles activate <sha256:...>` — Lista bundles o realiza switch/rollback. |
| `daemon` | `micro-agents daemon [--backend firecracker\|vz\|fake]` — Arranca el servicio en producción con manejo de `SIGTERM` y `SIGHUP`. |
| `dev` | `micro-agents dev [--manifests <dir>] [--http-bind 127.0.0.1:8080] [--backend fake\|firecracker\|vz] [--debounce-ms 150]` — Entorno de desarrollo local con hot-reload de manifiestos (mantiene el último bundle válido si un edit falla), relajación `@sha256` y Dashboard auto-autenticado. |
| `status` | `micro-agents status` — Consulta estado del daemon, backend, bundle activo y tamaño del WAL. |
| `secrets` | `micro-agents secrets list` / `set <name> [--value \| --value-file \| --from-env]` / `delete <name>` / `rotate-key [--new-key-file <ruta>] [--new-key-from-env <VAR>]` — Gestión local cifrada de secretos con recarga en vivo (nunca sobre HTTP remoto). |
| `run` | `micro-agents run <flow> [--input '<json>'\|@file] [--follow] [--idempotency-key <k>]` — Lanza un Flow manualmente. |
| `inspect` | `micro-agents inspect <run_...\|inv_...\|art_...>` — Inspecciona detalle completo de un Flow Run, Invocation o Artifact. |
| `trigger` | `micro-agents trigger <name> --event '<json>'\|@file [--idempotency-key <k>]` — Envía un Trigger Event local a un Trigger. |
| `cancel` | `micro-agents cancel <run_...>` — Cancela un Flow Run y sus Sandboxes/Actions en cascada. |
| `dlq` | `micro-agents dlq list [--limit N] [--cursor C]` / `replay <dlq_...> [--payload '<json>'\|@file]` — Inspecciona y reenvía eventos en cola de fallos. |
| `approve` | `micro-agents approve <act_...>` — Aprueba una Action pendiente (rechaza `--all` con código `2`). |
| `reject` | `micro-agents reject <act_...> [--reason "..."]` — Rechaza una Action pendiente (rechaza `--all` con código `2`). |
| `actions` | `micro-agents actions list [--status ...] [--flow-run run_...] [--limit N] [--cursor C]` / `resubmit <act_...>` — Lista o reenvía Actions. |
| `alerts` | `micro-agents alerts list [--limit N] [--cursor C]` / `ack <alt_...>` — Lista y reconoce alertas del Runtime. |
| `logs` | `micro-agents logs <inv_...> [-f\|--follow]` — Muestra logs archivados o sigue logs en tiempo real vía SSE. |

### Códigos de salida semánticos

| Código | Significado |
| ---: | --- |
| `0` | Éxito. |
| `1` | Error operacional, de E/S o del servidor (`5xx`). |
| `2` | Error de uso, argumentos, sintaxis o validación (`400`, `422`). |
| `3` | Daemon inalcanzable, socket ausente o servicio no listo (`503`). |
| `4` | Error de autenticación, autorización, conflicto o política (`401`, `403`, `409`, o intento remoto de `secrets set`). |

### Contextos remotos (`~/.config/micro-agents/cli.toml`)

Permite operar daemons remotos por HTTPS con `--context <nombre>`:

```toml
current_context = "prod"

[contexts.local]
socket = "/var/lib/micro-agents/run/runtime.sock"

[contexts.prod]
url = "https://agents.example.com"
token_env = "MICRO_AGENTS_PROD_TOKEN"   # Alternativas: `token_file = "..."` o `token = "..."`
ca_cert = "/etc/ssl/certs/internal-ca.pem" # Opcional
```

---

## 14. Compilación del Proyecto y Uso del Ejecutable

### Prerrequisitos

- **Rust**: toolchain **1.88 o superior** (`edition = "2024"`).
- **Node.js y npm** *(opcional si solo compilas sin cambiar el Dashboard o sin UI)*: necesarios para reconstruir el Dashboard Web en `dashboard/`.
- **Herramientas de host para Sandboxes reales**:
  - **Linux / WSL 2 (`firecracker`)**: `/dev/kvm`, `git`, `mke2fs` (paquete `e2fsprogs`) y opcionalmente `git-lfs`.
  - **macOS (`vz`)**: `codesign` (Xcode Command Line Tools) y `git`.
  - **Target `musl`** *(solo si compilas los binarios del `initramfs` guest)*: `rustup target add x86_64-unknown-linux-musl` (o `aarch64-unknown-linux-musl`).

### Binarios del workspace

El workspace de Cargo produce 4 ejecutables:

| Binario | Crate | Rol |
| --- | --- | --- |
| **`micro-agents`** | `ma-cli` | Ejecutable principal (CLI de operador, `daemon`, `dev` y Dashboard embebido). |
| **`guest-supervisor`** | `ma-guest-supervisor` | PID 1 estático (`musl`) empaquetado dentro de `initramfs.cpio.gz`. |
| **`ma-consult`** | `ma-consult-bin` | Helper estático (`musl`) montado en `/opt/micro-agents/bin/ma-consult` dentro del Sandbox. |
| **`micro-agents-vz-helper`** | `ma-vz-helper` | Subproceso auxiliar en macOS para `Virtualization.framework`. |

### 1. Compilar el Dashboard Web (cuando modificas `dashboard/`)

Por defecto `ma-cli` activa la feature `embed-ui`, que incrusta `dashboard/dist` directamente dentro del binario `micro-agents` mediante `rust-embed`. Si modificas el frontend o `dashboard/dist` no existe, compílalo primero:

```bash
cd dashboard
npm ci
npm run build
cd ..
```

### 2. Compilar el ejecutable principal `micro-agents`

```bash
# Compilación optimizada (release) con Dashboard embebido (default)
cargo build --release -p ma-cli

# Compilación de desarrollo (más rápida)
cargo build -p ma-cli

# Compilación headless (sin incrustar el Dashboard Web)
cargo build --release -p ma-cli --no-default-features

# Compilar todo el workspace completo
cargo build --release --workspace
```

El ejecutable resultante queda en:

- **Linux / macOS**: `./target/release/micro-agents` (o `./target/debug/micro-agents`)
- **Windows**: `.\target\release\micro-agents.exe` (o `.\target\debug\micro-agents.exe`)

### 3. Compilar los binarios auxiliares (Guest `initramfs` y macOS `vz`)

**Binarios estáticos para el `initramfs` Linux (`guest-supervisor` y `ma-consult`):**

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl -p ma-guest-supervisor -p ma-consult-bin
# Salida:
# target/x86_64-unknown-linux-musl/release/guest-supervisor
# target/x86_64-unknown-linux-musl/release/ma-consult
```

*(En hosts ARM64 usa `aarch64-unknown-linux-musl`.)*

**Helper para macOS (`micro-agents-vz-helper`) con firma de entitlement:**

```bash
cargo build --release -p ma-vz-helper
./target/release/micro-agents-vz-helper --print-entitlements > vz-helper.entitlements
codesign --force --sign - --entitlements vz-helper.entitlements ./target/release/micro-agents-vz-helper
```

Coloca el binario firmado junto a `micro-agents` o en `<runtime_dir>/assets/micro-agents-vz-helper`.

### 4. Instalar o ejecutar `micro-agents`

Tienes tres formas de usar el ejecutable:

1. **Instalarlo globalmente en `$PATH` (`~/.cargo/bin`)**:

   ```bash
   cargo install --path crates/ma-cli
   micro-agents --version
   micro-agents --help
   ```

2. **Ejecutar el binario compilado directamente**:

   ```bash
   # Linux / macOS / WSL 2
   ./target/release/micro-agents --help
   ./target/release/micro-agents validate examples/v1-reference-scenario

   # Windows (PowerShell)
   .\target\release\micro-agents.exe --help
   .\target\release\micro-agents.exe validate examples/v1-reference-scenario
   ```

3. **Ejecutar sin instalar vía `cargo run`** (útil durante el desarrollo):

   ```bash
   cargo run -p ma-cli -- --help
   cargo run -p ma-cli -- dev --manifests examples/v1-reference-scenario --backend fake
   ```

> **Nota para Windows**: `micro-agents.exe` funciona de forma nativa para validar manifiestos, correr `dev --backend fake` o administrar daemons remotos con `--context`. Para ejecutar Sandboxes reales con **Firecracker KVM**, compila y ejecuta `micro-agents` dentro de **WSL 2 (Linux)** apuntando `runtime_dir` a un sistema de archivos Linux nativo (por ejemplo `~/.local/share/micro-agents` o `/var/lib/micro-agents`, nunca `/mnt/c/...`).

### 5. Ejecutar pruebas

```bash
# Pruebas de todo el workspace Rust
cargo test --workspace

# Pruebas y verificación de tipos del Dashboard Web
cd dashboard && npm run typecheck && npm test
```

---

## 15. Guía Rápida (Quickstart)

### Desarrollo local rápido (sin virtualización)

```bash
# 1. Validar los manifiestos de ejemplo (modo dev permite tags OCI mutables)
micro-agents validate examples/v1-reference-scenario --dev

# 2. Arrancar el Runtime local con hot-reload y Dashboard en http://127.0.0.1:8080
micro-agents dev --manifests examples/v1-reference-scenario --backend fake

# 3. En otra terminal, consultar estado o ejecutar un Flow
micro-agents status
micro-agents run pr-review --input '{"repo":"acme/payments","pr_number":42}' --follow
```

### Despliegue en producción (Linux / WSL 2 con Firecracker o macOS con VZ)

```bash
# 1. Inicializar runtime_dir, assets verificados por SHA-256 y servicio OS
micro-agents init --runtime-dir /var/lib/micro-agents --service --assets-manifest assets.json

# 2. Verificar prerrequisitos del host (/dev/kvm, DrvFs, mke2fs, git, checksums)
micro-agents doctor --config /var/lib/micro-agents/runtime.toml

# 3. Configurar secretos locales cifrados en secrets.enc
micro-agents --config /var/lib/micro-agents/runtime.toml secrets set anthropic_api_key --from-env ANTHROPIC_API_KEY

# 4. Validar estrictamente (con @sha256) y publicar el bundle inmutable
micro-agents --config /var/lib/micro-agents/runtime.toml validate ./mi-proyecto
micro-agents --config /var/lib/micro-agents/runtime.toml publish ./mi-proyecto

# 5. Iniciar el daemon
micro-agents --config /var/lib/micro-agents/runtime.toml daemon
```

---

## Documentación de referencia en el repositorio

- Terminología oficial: [`GLOSSARY.md`](GLOSSARY.md)
- Escenario de referencia V1 de extremo a extremo: [`docs/architecture/v1-reference-scenario.md`](docs/architecture/v1-reference-scenario.md)
- Diagramas de arquitectura: [`docs/architecture/v1-diagrams.md`](docs/architecture/v1-diagrams.md)
- Decisiones de arquitectura (ADRs `0001`–`0010`): [`docs/adr/`](docs/adr/)
- Manifiestos y `runtime.toml` de ejemplo: [`examples/v1-reference-scenario/`](examples/v1-reference-scenario/)
