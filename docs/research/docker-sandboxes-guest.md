# Research: Docker Sandboxes Internals and Guest Container Runtime Tradeoffs

**Ticket:** Wayfinder Research #3 — `moige01/micro-agents`  
**Scope:** Primary-source analysis of Docker Sandboxes MicroVM internals and the architectural tradeoffs between unpacking OCI images directly into a MicroVM rootfs versus running an inner container engine (`dockerd`, rootless `podman`, or `containerd`) inside each **Sandbox**.

---

## Executive Summary & Design Guidance

1. **Docker Sandboxes uses hardware-isolated MicroVMs as its trust boundary, not containers.** Each sandbox runs a dedicated Linux guest kernel on the host's native hypervisor (KVM on Linux, Apple's Hypervisor.framework / Virtualization on macOS, Windows Hypervisor Platform on Windows), paired with a host-side credential-injecting egress proxy and direct `virtiofs` workspace passthrough (or read-only `--clone` mode) rather than a background file-sync daemon ([Docker Engineering Blog](https://www.docker.com/blog/why-microvms-the-architecture-behind-docker-sandboxes/), [Docker Sandboxes Architecture](https://docs.docker.com/ai/sandboxes/architecture/)).
2. **Every major production MicroVM platform defaults to direct OCI rootfs unpacking without an inner container daemon**—and treats nested container execution as an explicit, heavier capability. Fly Machines, E2B, and Kata Containers unpack or mount OCI layers directly into the MicroVM rootfs and boot a minimal Rust/Go guest `init` or agent daemon (`flyd` Rust `init`, E2B `envd`, Kata `kata-agent`), achieving sub-second startup and single-digit-MiB VMM/agent overhead ([Fly.io](https://fly.io/blog/docker-without-docker/), [Firecracker Specification](https://github.com/firecracker-microvm/firecracker/blob/main/SPECIFICATION.md), [E2B Runtime](https://github.com/e2b-dev/infra), [Kata Architecture](https://github.com/kata-containers/kata-containers/blob/main/docs/design/architecture_4.0/architecture.md)). Even Docker Sandboxes now separates a lightweight `shell-image` from `shell-docker-image` for workloads that require an internal Docker Engine, and Modal introduced dedicated **VM Sandboxes** alongside its default gVisor container runtime specifically for coding agents needing full kernels and nested Docker ([Docker Sandboxes Docs](https://docs.docker.com/ai/sandboxes/), [Modal VM Sandboxes](https://modal.com/blog/vm-sandboxes-full-computers-for-agents)).
3. **Recommendation for `micro-agents`:** The **Runtime** should support a **two-tier Sandbox guest architecture** using the same MicroVM hypervisor boundary and host-side security controls:
   - **Default profile (Direct OCI Rootfs + Minimal Guest Runner):** Unpack OCI images directly into a Copy-on-Write block device or EROFS + OverlayFS rootfs with a minimal static guest `init`/runner and **no inner container engine**. This serves the majority of **Micro Agents** (code editing, linting, unit tests, reviews) with sub-second boot latency, minimal per-**Sandbox** RAM overhead, and an unprivileged guest user.
   - **Opt-in nested-container profile (MicroVM + Private `dockerd`):** Enabled declaratively per **Micro Agent** when a **Flow** requires `docker compose`, Testcontainers, or `docker build`. Inside a hardware-isolated MicroVM with zero host credentials or host mounts outside the workspace, a private `dockerd` provides 100% Docker API compatibility without exposing the host kernel; rootless `podman` (`pasta` + native kernel overlayfs + `podman.socket`) is a viable secondary option if unprivileged in-guest execution is prioritized over complete Testcontainers/Compose fidelity.
   - **Non-negotiable host-side invariants (adopted from Docker Sandboxes):** Keep all API keys and cloud/git tokens outside the **Sandbox** behind a host-side credential-injecting HTTP/HTTPS proxy with default-deny egress policies, regardless of which guest runtime profile a **Micro Agent** uses.

---

## 1. Docker Sandboxes Internals

Docker Sandboxes (managed via the `sbx` CLI, which replaced earlier legacy `docker sandbox` plugin syntax) is specifically architected for running autonomous AI coding agents with broad autonomy inside disposable, isolated environments ([Docker Sandboxes Overview](https://docs.docker.com/ai/sandboxes/)).

### 1.1 Virtualization Layer and VMM Architecture

Docker explicitly rejected three alternatives before settling on MicroVMs ([Why MicroVMs: The Architecture Behind Docker Sandboxes](https://www.docker.com/blog/why-microvms-the-architecture-behind-docker-sandboxes/)):

- **Standard Linux containers:** Share the host kernel; allowing an agent to build or run project containers requires mounting the host Docker socket or running `--privileged` Docker-in-Docker (DinD), which collapses the host isolation boundary.
- **Full general-purpose VMs:** Provide strong hardware isolation, but incur heavy memory footprints and slow cold-start latencies unsuitable for ephemeral, high-churn agent sessions.
- **Wasm / V8 isolates:** Start fast, but do not expose a real Linux OS, blocking arbitrary system package installs, standard shells, and native developer toolchains.

Instead, Docker built a purpose-built lightweight Virtual Machine Monitor (VMM) that calls each host operating system's native hardware virtualization layer directly rather than emulating generic PC hardware ([Docker Engineering Blog](https://www.docker.com/blog/why-microvms-the-architecture-behind-docker-sandboxes/), [Docker Sandboxes Architecture](https://docs.docker.com/ai/sandboxes/architecture/)):

| Host OS | Native Hypervisor API | Key Requirement |
| :--- | :--- | :--- |
| **Linux** | KVM (Kernel-based Virtual Machine) | Hardware virtualization (`/dev/kvm`) |
| **macOS** | Apple Virtualization / Hypervisor.framework | Apple Silicon, macOS Sonoma 14+ |
| **Windows** | Windows Hypervisor Platform (WHP) / Hyper-V | Windows 11 64-bit with WHP enabled |

Each sandbox receives its own dedicated Linux guest kernel, isolated root filesystem, isolated network stack, and optional hardware acceleration (such as NVIDIA GPU VFIO passthrough where configured) ([Docker Sandboxes Architecture](https://docs.docker.com/ai/sandboxes/architecture/)).

### 1.2 Guest OS, Templates, Kits, and Private `dockerd`

- **Guest OS & Packaging:** Docker publishes Ubuntu-based template images (`docker/sandbox-templates:<variant>`) and Debian-based built-in agent kits (`docker.io/sbx/<name>:latest`) pre-installed with Git, Docker CLI, and language toolchains (Node.js, Python, Go, Java, and optional C/C++ toolchains) ([Docker Sandboxes Overview](https://docs.docker.com/ai/sandboxes/)). Reusable **Kits** package software, network rules, credential mappings, setup commands, and agent instructions via a YAML descriptor referencing an OCI image.
- **In-Guest Privilege Model:** Inside the MicroVM, the coding agent runs as a non-root user with `sudo` access, deliberately trading in-guest lockdown for developer ergonomics because the MicroVM hypervisor—not Linux discretionary permissions inside the guest—is the primary security boundary ([Docker Sandboxes Security](https://docs.docker.com/ai/sandboxes/security/)).
- **Why a Private `dockerd` Runs Inside the MicroVM:** Running an isolated, private `dockerd` inside each MicroVM lets autonomous coding agents execute `docker build`, `docker run`, and `docker compose` natively without sharing the host's Docker daemon or requiring host-level `--privileged` DinD ([Docker Engineering Blog](https://www.docker.com/blog/why-microvms-the-architecture-behind-docker-sandboxes/)). If the agent runs a malicious container or compromises the inner `dockerd`, the blast radius terminates at the MicroVM's guest kernel.
- **Opt-In Distinction in Base Shell Images:** Notably, Docker's own base images for custom sandboxes now separate environments that do not need nested containers (`docker.io/sbx/shell-image:latest`) from those requiring an internal Docker Engine (`docker.io/sbx/shell-docker-image:latest`), confirming that paying the inner-`dockerd` tax is unnecessary for every agent workload ([Docker Sandboxes Overview](https://docs.docker.com/ai/sandboxes/)).

### 1.3 Host-Side Credential Injection and Egress Proxies

Because an autonomous coding agent has `sudo` inside its MicroVM, any raw API key injected into guest environment variables or files can be read and exfiltrated by prompt-injected code. Docker Sandboxes solves this by keeping secrets strictly on the host side of the MicroVM boundary ([Docker Sandboxes Secrets](https://docs.docker.com/ai/sandboxes/secrets/), [Docker Sandboxes Security](https://docs.docker.com/ai/sandboxes/security/)):

1. **Host-Side Credential Storage:** Secrets are stored via `sbx secret set` in the host's native credential store (macOS Keychain, Windows Credential Manager, Linux desktop keyring, or encrypted file backend for headless Linux; or Docker's cloud secret store for cloud sandboxes). Dynamic token providers (e.g., `gh auth token`) and OAuth flows are also evaluated on the host.
2. **Sentinel-Value Proxy Rewriting:** The MicroVM only ever sees a placeholder **sentinel value** (such as `proxy-managed`) in its environment. All outbound HTTP/HTTPS requests traverse a host-side intercepting proxy; when a request targets a host matching a declared service, the proxy looks up the real credential on the host and overwrites the `Authorization` (or provider-specific) header before forwarding the request upstream ([Docker Sandboxes Secrets](https://docs.docker.com/ai/sandboxes/secrets/)).
3. **Default-Deny Egress Network Policies:** At the network layer, Docker Sandboxes enforces a default-deny posture blocking all outbound HTTP/HTTPS, raw TCP, UDP (including arbitrary DNS), ICMP, loopback, RFC 1918 private ranges, and cloud metadata endpoints ([Docker Sandboxes Network Policies](https://docs.docker.com/ai/sandboxes/network-policies/)). An internal DNS resolver enforces active policies. Users or enterprise admins apply presets (such as *Balanced* for standard package registries/code hosts, or *Open*) or explicit rules (`sbx policy allow`) matching hostnames, IP ranges, or HTTP methods/paths.
4. **Upstream Corporate Proxy & CA Separation:** Docker cleanly separates **network policies** (*where* traffic may go) from **upstream proxy routing** (*how* traffic exits corporate networks), allowing independent configuration of `proxy.sandbox` (guest workload traffic) and `proxy.daemon` (host CLI/image pulls/control traffic), including PAC files, SOCKS5, and custom corporate root CAs mapped via `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `CURL_CA_BUNDLE`, and `REQUESTS_CA_BUNDLE` ([Docker Sandboxes Network Policies](https://docs.docker.com/ai/sandboxes/network-policies/)).

### 1.4 Workspace Mounting and File-Sharing Mechanics

Contrary to assumptions that MicroVM sandboxes must run a background bidirectional file-sync daemon, local Docker Sandboxes uses **direct filesystem passthrough via `virtiofs`** with three distinct storage modes ([Docker Sandboxes Architecture](https://docs.docker.com/ai/sandboxes/architecture/)):

- **Direct Mount (Default):** The host workspace directory is mounted directly into the MicroVM via `virtiofs` passthrough at the **exact same absolute path** as on the host. Changes in either direction are visible instantaneously with no background synchronization process, and matching absolute paths prevent broken stack traces, build caches, and IDE/debugger references. To accelerate metadata-heavy workflows (`git status`, recursive directory scans), host-side **`virtiofs` read caching** is enabled by default across OSes, with a kill switch (`DOCKER_SANDBOXES_ENABLE_VIRTIOFS_CACHE=0`) if cache coherency issues occur. Docker explicitly warns against mounting network-attached or cloud-synced directories (NFS, SMB, Dropbox, iCloud) because every passthrough read/write incurs network round-trip latency.
- **Clone Mode (`--clone`):** Mounts the host Git repository read-only at `/run/sandbox/source` and lets the agent work inside an isolated private Git clone local to the MicroVM—preventing rogue edits from mutating the host working tree directly.
- **Mountless Mode:** Omits any host bind mount; files remain ephemeral or persist only inside the sandbox's internal working directory (e.g., `/home/agent/workspace`). Cloud-managed sandboxes likewise do not real-time sync to the local machine and rely on explicit Git pushes or file transfers.

---

## 2. Direct OCI Rootfs Unpacking vs. Inner Container Engines

When the `micro-agents` **Runtime** instantiates a **Sandbox** (a MicroVM) for a **Micro Agent**, it has four realistic guest execution architectures:

1. **Direct OCI Rootfs Unpacking:** Extract or mount OCI image layers on the host into a block device (`ext4` / LVM2 `devmapper` thinpool) or immutable image (`erofs` + writable `overlayfs` upper layer) and boot the MicroVM directly into a minimal static guest `init`/agent runner—**no container engine inside the guest**.
2. **Inner `dockerd`:** Boot the MicroVM with a private Docker Engine (`dockerd` + `containerd` + `runc` + BuildKit) listening on `/var/run/docker.sock` inside the guest.
3. **Inner `containerd` (Standalone):** Boot the MicroVM with `containerd` (+ `runc`, `nerdctl`, and optionally `buildkitd`), omitting the `dockerd` REST API layer.
4. **Inner Rootless `podman`:** Run `podman` inside the MicroVM as an unprivileged user using user namespaces, `conmon`, `pasta` user-space networking, native kernel overlayfs (Linux >= 5.13), and an on-demand `podman.socket` for Docker API compatibility.

### 2.1 Boot Latency and Per-Sandbox RAM / CPU Overhead

| Dimension | Direct OCI Rootfs + Minimal Guest Init | Inner `dockerd` (+ `containerd`) | Inner `containerd` (+ `nerdctl`) | Inner Rootless `podman` |
| :--- | :--- | :--- | :--- | :--- |
| **VMM + Guest Kernel Floor** | Firecracker VMM `<= 5 MiB` RAM; `<= 125 ms` to `/sbin/init` ([Firecracker Spec](https://github.com/firecracker-microvm/firecracker/blob/main/SPECIFICATION.md)). | Same VMM + kernel floor, plus heavier guest kernel config (netfilter/iptables, bridge, veth, overlayfs, cgroups v2). | Same VMM + kernel floor + overlayfs/cgroups/netns kernel modules. | Same VMM + kernel floor + `user_namespaces` + kernel overlayfs (`>= 5.13`). |
| **Guest Daemon Cold Start** | **0 ms daemon overhead.** Rust/Go minimal `init` boots directly into the **Micro Agent** entrypoint. End-to-end: **~300–400 ms** cold boot (Fly Machines) or **~150 ms** from snapshot (E2B) ([Fly.io](https://fly.io/blog/docker-without-docker/), [E2B](https://github.com/e2b-dev/infra)). | **Seconds** on cold boot: must initialize guest networking, `containerd`, `dockerd`, storage driver (`overlay2`), and Docker bridge networks before inner containers can start. (Mitigable only via VM memory snapshots.) | **Faster than `dockerd`** (skips Docker Engine REST daemon), but still requires starting `containerd` daemon (+ `buildkitd` if building images). | **Fork-exec model (no resident daemon by default).** Zero boot delay if unused; starting `podman.socket` via systemd user socket activation defers API service overhead until first Docker-API call ([Podman Service Docs](https://docs.podman.io/en/latest/markdown/podman-system-service.1.html)). |
| **Steady-State Guest RAM Overhead** | **Lowest (~1–15 MiB user-space overhead):** Rust `kata-agent` shrinks to hundreds of KiB binary / low-MiB RSS without GC ([Kata Architecture](https://github.com/kata-containers/kata-containers/blob/main/docs/design/architecture/README.md)); E2B `envd` (Go) adds minimal single-process overhead. | **Highest:** Two persistent Go daemons (`dockerd` + `containerd`) plus per-nested-container `containerd-shim-runc-v2` processes, plus double page-cache / overlay metadata if inner images are pulled inside the VM. | **Moderate:** Single persistent Go daemon (`containerd`), stateless `nerdctl` CLI (zero resident CLI overhead), plus `containerd-shim` per running inner container ([containerd](https://github.com/containerd/containerd), [nerdctl](https://github.com/containerd/nerdctl)). | **Low at idle, moderate under active containers:** No persistent engine daemon; C-based `conmon` uses only a few MiB RSS per container, but user-space networking (`pasta` / `slirp4netns`) adds a helper process per container/netns ([Podman Rootless](https://github.com/containers/podman/blob/main/docs/tutorials/rootless_tutorial.md)). |
| **I/O & CPU Tax** | Near-native block I/O with `devmapper` thinpool or `erofs` + `overlayfs`; note `virtiofs` incurs cross-VM metadata chatter on heavy operations like `bun install` unless optimized ([Modal Fast VM FS](https://modal.com/blog/building-fast-filesystems-for-vms), [containerd EROFS](https://github.com/containerd/containerd/blob/main/docs/snapshotters/erofs.md)). | Native kernel `overlay2` and kernel `veth`/bridge networking inside the guest VM (low runtime I/O/net overhead once booted), but requires storing/extracting nested OCI layers inside guest disk/tmpfs. | Native kernel `overlayfs` / `erofs` snapshotter and CNI bridge networking inside guest. | Native kernel overlayfs on Linux `>= 5.13` eliminates `fuse-overlayfs` CPU/memory amplification; however, user-space networking (`pasta`, replacing deprecated `slirp4netns`) still translates packets in user space, increasing CPU and context-switch overhead relative to kernel `veth` ([Docker Rootless](https://docs.docker.com/engine/security/rootless/), [Podman Rootless](https://github.com/containers/podman/blob/main/docs/tutorials/rootless_tutorial.md)). |

**Key takeaway on overhead:** The biggest performance gap is not just steady-state RAM, but **cold-boot latency and disk/image duplication**. Direct OCI unpacking lets the host **Runtime** maintain a shared, content-addressed layer cache (LVM2 thinpool, `erofs` blobs with optional `virtio-pmem` FSDAX page-cache sharing, or lazy FUSE/CoW overlays) across hundreds of concurrent **Sandboxes** ([containerd EROFS](https://github.com/containerd/containerd/blob/main/docs/snapshotters/erofs.md), [Fly.io](https://fly.io/blog/docker-without-docker/)). By contrast, an inner container engine inside each **Sandbox** starts with an empty local image store unless pre-baked into the VM disk snapshot or fed via a host-side pull-through registry mirror, adding multi-second pull/unpack latency on first nested `docker run`.

### 2.2 Security Isolation Boundaries and Guest Privilege Requirements

A crucial architectural distinction governs **Sandbox** security: **the MicroVM hypervisor boundary protects the host; in-guest privilege controls only protect the guest from itself.**

- **Hardware Virtualization Boundary (All Four Options):** Because every **Sandbox** runs on KVM (or native OS hypervisor) with a dedicated guest kernel and minimal virtual device surface (e.g., Firecracker's jailer + seccomp + minimal virtio devices), a guest kernel exploit or container escape inside the MicroVM does **not** grant host kernel access ([Fly.io Isolation](https://fly.io/blog/sandboxing-and-workload-isolation/), [Docker Engineering Blog](https://www.docker.com/blog/why-microvms-the-architecture-behind-docker-sandboxes/)).
- **Direct OCI Rootfs Unpacking:**
  - **Guest privileges required:** None beyond the minimal `init` (which drops privileges before exec'ing the **Micro Agent** as an unprivileged UID). No `CAP_SYS_ADMIN`, no `NET_ADMIN`, no container socket, no user-namespace attack surface needed.
  - **In-guest defense-in-depth:** Because the **Micro Agent** runs unprivileged and cannot easily modify guest kernel routing tables, `/etc/hosts`, or guest-side supervisory processes, any auxiliary guest-side controls (e.g., local process watchdog or telemetry collector) remain isolated from the agent process.
- **Inner `dockerd` / `containerd`:**
  - **Guest privileges required:** Root inside the guest (`CAP_SYS_ADMIN`, `CAP_NET_ADMIN`, `CAP_SYS_CHROOT`, cgroup management, `overlay2` mounts). Granting the coding agent access to `/var/run/docker.sock` is **security-equivalent to granting passwordless `root` inside the guest** (Docker Sandboxes acknowledges this explicitly by giving the agent `sudo` inside the MicroVM) ([Docker Sandboxes Security](https://docs.docker.com/ai/sandboxes/security/)).
  - **Security consequence:** All security policies—egress filtering, credential injection, resource quotas, audit logging, and workspace boundary enforcement—**must live strictly on the host side of the MicroVM** (never trusted to guest iptables, guest environment variables, or guest proxies).
- **Inner Rootless `podman` (or Rootless `dockerd`):**
  - **Guest privileges required:** Runs without guest `root` by mapping subordinate UID/GID ranges (`/etc/subuid`, `/etc/subgid`, typically 65,536 IDs) via Linux user namespaces (`unshare(CLONE_NEWUSER)`), `newuidmap`/`newgidmap`, and `pasta`/`RootlessKit` ([Podman Rootless](https://github.com/containers/podman/blob/main/docs/tutorials/rootless_tutorial.md), [Docker Rootless](https://docs.docker.com/engine/security/rootless/)).
  - **Nuance:** Rootless containers inside an already single-tenant ephemeral MicroVM do **not** strengthen the host boundary (which is already KVM). They only preserve an in-guest privilege boundary between the **Micro Agent** and guest `root`—at the cost of enabling unprivileged user namespaces inside the guest kernel (historically a frequent kernel privilege-escalation surface) and accepting rootless runtime quirks (no privileged ports `< 1024` by default, user-space networking quirks, cgroup v2 + systemd delegation requirements for `--memory`/`--cpus`) ([Docker Rootless](https://docs.docker.com/engine/security/rootless/)).

### 2.3 Support for Nested Project Containers vs. Language/Tool-Only Micro Agents

Coding workloads split cleanly into two classes:

1. **Language/Tool-Only Micro Agents** (majority of tasks: code generation, refactoring, static analysis, unit tests, doc generation, dependency audits): Need only a curated Linux rootfs with language toolchains (Rust, Node.js, Python, Go, compilers, `git`, CLI tools). Direct OCI rootfs unpacking satisfies 100% of these workloads with zero inner container complexity.
2. **Nested-Container Micro Agents** (full-stack integration testing, database migrations, Dockerfile debugging): Execute `docker compose up`, **Testcontainers** (Java/Go/Python/.NET spinning up ephemeral Postgres/Redis/Kafka containers during `cargo test` / `go test` / `pytest`), or `docker build`.

| Capability | Direct OCI Rootfs | Inner `dockerd` | Inner `containerd` + `nerdctl` | Inner Rootless `podman` |
| :--- | :--- | :--- | :--- | :--- |
| **Language toolchains & unit tests** | Native | Native | Native | Native |
| **`docker build` (BuildKit)** | Unsupported (unless rootless user-space builder like Buildah/Kaniko/BuildKit is installed) | **Native (`docker buildx`)** | Requires separate `buildkitd` daemon (`nerdctl build`) ([nerdctl](https://github.com/containerd/nerdctl)) | **Native (`podman build` via Buildah)** |
| **`docker compose`** | Unsupported | **Native (`docker compose`)** | Partial (`nerdctl compose` CLI; incompatible with tools calling Docker Engine HTTP API directly) | **Supported via `podman.socket` + `DOCKER_HOST`**, using `docker compose` CLI or `podman-compose` ([Podman Service Docs](https://docs.podman.io/en/latest/markdown/podman-system-service.1.html)) |
| **Testcontainers (Java/Go/Python/.NET)** | Unsupported | **100% Native** (standard `/var/run/docker.sock`, Ryuk reaper, bridge IPs, port bindings all work unchanged) | **Poor / Unsupported natively** (Testcontainers speaks the Docker Engine REST API, not `containerd`'s gRPC API) | **Supported with configuration quirks:** requires `podman.socket` / `podman system service --time=0`, `DOCKER_HOST` override (or `TESTCONTAINERS_PROVIDER=podman`), and `pasta` networking; historically sensitive to Ryuk mount/socket permissions and mapped loopback port reachability ([Testcontainers Go](https://github.com/testcontainers/testcontainers-go), [Podman Rootless](https://github.com/containers/podman/blob/main/docs/tutorials/rootless_tutorial.md)) |
| **Multi-service tests without nested Docker** | Possible if services (e.g., Postgres/Redis binaries) are pre-installed in the **Micro Agent** OCI image or run as normal processes inside the MicroVM | Full arbitrary images | Arbitrary images via `nerdctl` | Arbitrary images via `podman` |

---

## 3. Production Precedents

Production platforms converge strongly on **direct OCI rootfs unpacking into MicroVMs as the fast default**, while introducing dedicated VM + inner-daemon capabilities specifically when autonomous coding agents demand full Linux OS and nested Docker semantics.

### 3.1 Fly Machines (Fly.io)
- **Architecture:** Treats Docker/OCI images strictly as a packaging format ("Docker without Docker"). Host-side `containerd` configured with an **LVM2 thin pool (`devicemapper`)** converts pulled OCI image layers into Copy-on-Write block devices attached directly as Firecracker MicroVM root filesystems—with **no `dockerd` or container runtime inside the MicroVM** ([Docker without Docker](https://fly.io/blog/docker-without-docker/)).
- **Guest Init:** A custom Rust `init` binary is injected as PID 1 to configure mounts, networking, and environment variables, spawn the OCI `ENTRYPOINT`/`CMD`, and stream logs back to the host ([Fly.io Machines](https://fly.io/docs/machines/)).
- **Performance & Isolation:** Hardware-enforced KVM/Firecracker isolation ([Sandboxing and Workload Isolation](https://fly.io/blog/sandboxing-and-workload-isolation/)) with **~300–400 ms** cold boots. For `docker build` workloads, Fly isolates builds into dedicated remote builder Machines running BuildKit rather than putting `dockerd` in every workload VM.

### 3.2 E2B
- **Architecture:** Purpose-built for AI coding agents using **Firecracker MicroVMs** orchestrated by `e2b-dev/runtime` (formerly `e2b-dev/infra`) ([E2B Infrastructure](https://github.com/e2b-dev/infra), [E2B Docs](https://e2b.dev/docs)). Rather than running `dockerd` inside each sandbox, E2B builds template images into a MicroVM rootfs and captures a pre-booted Firecracker VM snapshot (memory + disk state) stored in object storage.
- **Guest Runner (`envd`):** A lightweight Go data-plane daemon (`envd`, listening on port `49983`) runs inside each MicroVM to serve process execution, PTY streaming, filesystem operations, watchers, and port forwarding over ConnectRPC/HTTP—supporting `FIFREEZE` quiescing before snapshots and live self-upgrades ([E2B Infrastructure](https://github.com/e2b-dev/infra)).
- **Performance:** Restoring a pre-booted snapshot with **`userfaultfd` lazy memory paging** and **Copy-on-Write block overlays** achieves **~150 ms** sandbox creation latency ([E2B Docs](https://e2b.dev/docs), [E2B Infrastructure](https://github.com/e2b-dev/infra)).

### 3.3 Modal (gVisor Sandboxes & VM Sandboxes)
- **Default Architecture (gVisor):** Modal's default Sandboxes run inside **gVisor (`runsc`)**, a user-space application kernel (Sentry) that intercepts syscalls without requiring bare-metal KVM ([Modal Sandboxes Docs](https://modal.com/docs/guide/sandbox)). Modal pairs gVisor with **ImageFS** (a custom Rust FUSE content-addressed lazy-loading filesystem) and gVisor-native **memory snapshots** (roughly 2.5x faster than standard cold starts) to deliver sub-second startup ([How We Achieved Truly Serverless GPUs](https://modal.com/blog/how-we-achieved-truly-serverless-gpus), [Memory Snapshots](https://modal.com/blog/memory-snapshots-checkpoint-restore-for-sub-second-startup)).
- **The Coding-Agent Inflection Point (VM Sandboxes, Oct 2026):** Because gVisor restricts low-level syscalls (`overlay2`, raw netfilter, nested `dockerd`, arbitrary FUSE), Modal launched GA **VM Sandboxes** ("Full computers for agents"), giving each sandbox a dedicated Linux guest kernel while keeping the same `modal.Sandbox` and `modal.Image` APIs and sub-second snapshot boot ([VM Sandboxes: Full Computers for Agents](https://modal.com/blog/vm-sandboxes-full-computers-for-agents)). Modal also documented that naive `virtiofs` + host FUSE/OverlayFS stacks suffered severe cross-VM syscall amplification on coding-agent workloads like `bun install` (e.g., `chown` triggering multiple `getxattr`/`getattr`/`setattr` VM exits), requiring custom VM filesystem optimization to move metadata handling closer to the guest ([Building Fast Filesystems for VMs](https://modal.com/blog/building-fast-filesystems-for-vms)).

### 3.4 Kata Containers
- **Architecture:** Runs OCI containers/pods inside lightweight MicroVMs (QEMU, Cloud Hypervisor, or Firecracker) controlled via `containerd` and `containerd-shim-kata-v2`—now Rust-native via `runtime-rs` in Kata 4.0 ([Kata Architecture](https://github.com/kata-containers/kata-containers/blob/main/docs/design/architecture/README.md), [Kata 4.0 Architecture](https://github.com/kata-containers/kata-containers/blob/main/docs/design/architecture_4.0/architecture.md), [runtime-rs](https://github.com/kata-containers/kata-containers/blob/main/src/runtime-rs/README.md)).
- **Guest Agent:** Runs a minimal Rust **`kata-agent`** inside the guest (rewritten from Go to eliminate GC overhead and shrink binary/RAM footprint) that executes OCI containers via ttRPC commands from the host, rather than running a full container daemon inside the VM.
- **Rootfs Delivery Lessons:** Defaults to `virtio-fs` (`virtiofsd`), which requires host shared memory (`/dev/shm` or `memfd`) sized to guest RAM—creating host tmpfs density ceilings under high concurrency—and supports `virtio-fs-nydus` (lazy chunk loading), `devicemapper` direct block passthrough (`/dev/vda`), and modern **`erofs` snapshotter** integration (`fs-verity`/`dm-verity` integrity + FSDAX via `virtio-pmem` for shared host page cache) ([Kata Architecture](https://github.com/kata-containers/kata-containers/blob/main/docs/design/architecture/README.md), [containerd EROFS Snapshotter](https://github.com/containerd/containerd/blob/main/docs/snapshotters/erofs.md), [containerd Devmapper](https://github.com/containerd/containerd/blob/main/docs/snapshotters/devmapper.md)).

### 3.5 Cross-Platform Precedent Matrix

| Platform | Isolation Layer | Rootfs Delivery | In-Guest Control Process | Nested Docker Support | Typical Startup Latency |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Fly Machines** | Firecracker (KVM) | `containerd` LVM2 thinpool CoW block device | Custom Rust `init` (PID 1) | Not default (possible in custom VM; remote builders use BuildKit) | ~300–400 ms cold boot |
| **E2B** | Firecracker (KVM) | CoW block overlay + template snapshot | Go `envd` daemon (port 49983) | Not default (focused on direct Linux execution) | ~150 ms snapshot resume (`userfaultfd`) |
| **Modal (Default)** | gVisor (`runsc`) | `ImageFS` (Rust FUSE lazy-loading) | Modal container runner | Blocked by default gVisor syscall limits | Sub-second (2.5x faster w/ memory snapshot) |
| **Modal (VM Sandboxes)** | Dedicated Linux VM | Optimized lazy VM filesystem (beyond raw `virtiofs`) | VM guest runner + `cgroups`/netns | **Yes** (full Linux kernel supports nested Docker/FUSE/multi-service) | Sub-second (with snapshots) |
| **Kata Containers 4.0** | QEMU / Cloud Hypervisor / Firecracker | `virtio-fs`, `nydus`, `devmapper`, or `erofs` | Rust `kata-agent` (ttRPC) | Only if explicitly configured inside guest; normally single-level OCI pod | Hundreds of ms |
| **Docker Sandboxes** | Custom VMM (KVM / Hypervisor.framework / WHP) | OCI template image + `virtiofs` workspace passthrough (or `--clone`) | Private `dockerd` (`shell-docker-image`) or plain shell (`shell-image`) | **Yes (first-class)** via private in-VM `dockerd` | Seconds (cold MicroVM + daemon) |

---

## 4. Architectural Recommendations for `micro-agents`

Translating these primary-source findings into concrete design choices for the `micro-agents` **Runtime**, **Micro Agent** definitions, and **Sandbox** lifecycle:

### 4.1 Adopt a Two-Tier Sandbox Guest Architecture (Do Not Run `dockerd` Unconditionally)

Running `dockerd` inside every **Sandbox** imposes multi-second boot latency, double Go-daemon RAM overhead, and nested layer-storage duplication on **Micro Agents** that never invoke `docker`. Conversely, forbidding nested containers permanently blocks coding **Micro Agents** that must run `docker compose` or Testcontainers against a repository.

The **Runtime** should therefore treat the MicroVM + host-side proxy as the universal foundation, and make the guest container engine a **declarative Micro Agent capability**:

1. **Tier 1 — Default Sandbox Profile (Direct OCI Rootfs, No Inner Engine):**
   - **How it works:** The **Runtime** pulls the **Micro Agent**'s OCI image on the host and exposes it directly to the MicroVM as an immutable `erofs` (or `devmapper` thinpool `ext4`) lower rootfs with an ephemeral CoW upper layer. A small static Rust guest `init`/runner executes as PID 1, drops privileges to an unprivileged guest user, and streams commands/I/O over `vsock`.
   - **Why:** Matches Fly Machines, E2B, and Kata `kata-agent` best practices—delivering sub-second **Sandbox** startup (and `< 200 ms` if combined with Firecracker snapshots + `userfaultfd`), low per-**Sandbox** RAM overhead, shared host layer caches, and minimal guest attack surface.
   - **Target Flows:** Code generation, PR review, linting, static analysis, unit test runs, documentation, and single-service builds.

2. **Tier 2 — Nested-Container Sandbox Profile (`capabilities: [docker]`):**
   - **How it works:** When a **Micro Agent** explicitly declares a nested-container requirement, the **Runtime** boots the same MicroVM isolation envelope using a VM image containing a private `dockerd` (optionally pre-warmed via VM snapshot and pointed at a host-side read-only OCI pull-through registry mirror to eliminate redundant internet image pulls).
   - **Why `dockerd` over `containerd` or rootless `podman` for Tier 2:**
     - **Reject standalone `containerd`/`nerdctl` for coding agents:** Repositories invoking Testcontainers or third-party Docker SDKs expect the Docker Engine HTTP API on `/var/run/docker.sock`; `containerd` alone breaks them.
     - **Prefer private `dockerd` over rootless `podman` when fidelity is primary:** Because the MicroVM hypervisor already isolates the host, running `dockerd` inside the guest introduces zero additional host risk while guaranteeing 100% compatibility with `docker compose`, Testcontainers, Ryuk, and `docker buildx` without user-space networking (`pasta`) or UID-mapping friction.
     - **Keep rootless `podman` as an optional hardened variant** only if a **Flow** requires untrusted guest processes to stay isolated from guest `root` (e.g., if guest-side instrumentation must not be tamperable by the **Micro Agent**).

### 4.2 Adopt Docker Sandboxes' Host-Side Security Invariants Across Both Tiers

Regardless of whether a **Sandbox** uses Tier 1 or Tier 2, the **Runtime** must enforce all trust boundaries **outside the MicroVM**:

- **Zero Raw Credentials in the Sandbox:** Mirror Docker Sandboxes' host-side credential-injecting HTTP/HTTPS proxy. Inject only sentinel values into **Sandbox** environment variables and rewrite auth headers on the host strictly for allowlisted upstream API endpoints (LLM providers, Git forges, private registries).
- **Default-Deny Egress Policy per Micro Agent / Flow:** Block raw TCP, UDP, ICMP, RFC 1918 private networks, loopback, and cloud metadata IPs at the host TAP/network boundary by default, permitting only allowlisted domains required by the **Micro Agent**'s policy (e.g., `crates.io`, `registry.npmjs.org`, `pypi.org`, GitHub).
- **Isolated Workspace Strategy (Avoid Raw `virtiofs` Over Network Storage and Prefer Clone/CoW for Ephemeral Flows):** For event-driven **Triggers** (where no local developer IDE needs live in-place edits during execution), prefer cloning or attaching a CoW snapshot of the repository inside the **Sandbox** (analogous to Docker Sandboxes' `--clone` mode) and extracting a Git patch/commit artifact upon completion. This avoids both `virtiofs` cross-VM metadata amplification on heavy package installs (documented by Modal) and concurrent mutation hazards across parallel **Micro Agents** in a **Flow**.

---

## 5. Primary-Source References

- **Docker Sandboxes:**
  - [Why MicroVMs: The Architecture Behind Docker Sandboxes](https://www.docker.com/blog/why-microvms-the-architecture-behind-docker-sandboxes/) — Docker Engineering Blog
  - [Docker Sandboxes Documentation](https://docs.docker.com/ai/sandboxes/)
  - [Docker Sandboxes Architecture](https://docs.docker.com/ai/sandboxes/architecture/)
  - [Docker Sandboxes Security](https://docs.docker.com/ai/sandboxes/security/)
  - [Docker Sandboxes Network Policies](https://docs.docker.com/ai/sandboxes/network-policies/)
  - [Docker Sandboxes Secrets](https://docs.docker.com/ai/sandboxes/secrets/)
- **Docker Engine Rootless Mode:**
  - [Run the Docker daemon as a non-root user (Rootless mode)](https://docs.docker.com/engine/security/rootless/)
- **Firecracker:**
  - [Firecracker Specification (`SPECIFICATION.md`)](https://github.com/firecracker-microvm/firecracker/blob/main/SPECIFICATION.md)
  - [Firecracker FAQ (`FAQ.md`)](https://github.com/firecracker-microvm/firecracker/blob/main/FAQ.md)
- **Fly Machines:**
  - [Docker without Docker](https://fly.io/blog/docker-without-docker/) — Fly.io Blog
  - [Sandboxing and Workload Isolation](https://fly.io/blog/sandboxing-and-workload-isolation/) — Fly.io Blog
  - [Fly Machines Documentation](https://fly.io/docs/machines/)
- **E2B:**
  - [E2B Infrastructure / Runtime Repository (`e2b-dev/infra`)](https://github.com/e2b-dev/infra)
  - [E2B Documentation](https://e2b.dev/docs)
- **Modal:**
  - [VM Sandboxes: Full Computers for Agents](https://modal.com/blog/vm-sandboxes-full-computers-for-agents) — Modal Blog (Oct 2026)
  - [Building Fast Filesystems for VMs](https://modal.com/blog/building-fast-filesystems-for-vms) — Modal Blog
  - [Memory Snapshots: Checkpoint/Restore for Sub-Second Startup](https://modal.com/blog/memory-snapshots-checkpoint-restore-for-sub-second-startup) — Modal Blog
  - [How We Achieved Truly Serverless GPUs](https://modal.com/blog/how-we-achieved-truly-serverless-gpus) — Modal Blog
  - [Modal Sandboxes Guide](https://modal.com/docs/guide/sandbox)
- **Kata Containers:**
  - [Kata Containers Architecture Overview](https://github.com/kata-containers/kata-containers/blob/main/docs/design/architecture/README.md)
  - [Kata Containers 4.0 Architecture](https://github.com/kata-containers/kata-containers/blob/main/docs/design/architecture_4.0/architecture.md)
  - [Kata Containers Rust Runtime (`src/runtime-rs/README.md`)](https://github.com/kata-containers/kata-containers/blob/main/src/runtime-rs/README.md)
- **containerd & nerdctl:**
  - [containerd Repository](https://github.com/containerd/containerd)
  - [containerd EROFS Snapshotter Documentation](https://github.com/containerd/containerd/blob/main/docs/snapshotters/erofs.md)
  - [containerd Devmapper Snapshotter Documentation](https://github.com/containerd/containerd/blob/main/docs/snapshotters/devmapper.md)
  - [nerdctl Repository](https://github.com/containerd/nerdctl)
- **Podman & Testcontainers:**
  - [Podman Rootless Tutorial](https://github.com/containers/podman/blob/main/docs/tutorials/rootless_tutorial.md)
  - [Podman System Service (`podman-system-service(1)`)](https://docs.podman.io/en/latest/markdown/podman-system-service.1.html)
  - [Podman Tutorials](https://docs.podman.io/en/latest/tutorials.html)
  - [Testcontainers for Go](https://github.com/testcontainers/testcontainers-go)
