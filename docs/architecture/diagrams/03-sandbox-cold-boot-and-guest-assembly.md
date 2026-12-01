# 3. Sandbox Cold-Boot, OCI Cache & Guest Assembly

Covers pre-reservation single-flight OCI digest resolution into cached RO `ext4` block images, ephemeral sparse/CoW `ext4` scratch disk allocation, 1:1 VMM child spawn, the **Guest Supervisor** (PID 1) `Ready → Prepare → Stage → Exec → Harvest → Shutdown` handshake over `virtio-vsock`, tamper-resistant read-only `/run/` mounts, privilege drop, heartbeat watchdog, and two-stage + kernel-bound reaping. Every component uses canonical terminology from [`GLOSSARY.md`](../../../GLOSSARY.md).

**Authoritative references:** [ADR-0003](../../adr/0003-per-os-vmm-backends-and-sandbox-abstraction.md), [ADR-0004](../../adr/0004-oci-rootfs-guest-supervisor-and-rootless-podman-profile.md), [ADR-0005](../../adr/0005-cold-boot-burst-scheduler-and-kernel-bound-sandbox-lifecycle.md), [ADR-0010](../../adr/0010-host-staged-workspace-blocks-and-vsock-artifact-transport.md), [`v1-reference-scenario.md`](../v1-reference-scenario.md).

---

## 3A. Host Pre-Prep, VMM Spawn & Kernel-Bound Reaping

Host-side lifecycle of a **Sandbox** from single-flight OCI block caching through VMM spawn and strict lease-until-reaped cleanup.

```mermaid
flowchart LR
    subgraph PrePrep["1. Pre-Reservation OCI Cache (Zero VM RAM Pinned)"]
        direction TB
        Ref["Micro Agent Image\n(@sha256 Pinned Digest)"]
        Hit{"Cached RO ext4 in\n{runtime_dir}/images/?"}
        Pull["Single-Flight Pull & Build\nRootless Unpack -> RO ext4\nAtomic Rename images/{digest}.ext4\n(Records image_prep_ms)"]
        Img[("Shared RO OCI Block\n/dev/vda")]
    end

    subgraph Spawn["2. Host Sandbox Setup & 1:1 VMM Spawn (Lease Held)"]
        direction TB
        Alloc["Create {runtime_dir}/sandboxes/{id}/\nSparse/CoW RW Scratch ext4 (/dev/vdb)\nEphemeral ECDSA P-256 CA + ma_sec_*"]
        Vsock["Pre-Bind 5 Host vsock Listeners\n5001 Control · 5002 Proxy · 5003 Consult\n5004 Logs · 5005 Stage/Harvest\n(100% Guest -> Host; Ready Before Boot)"]
        VMM["Spawn 1:1 SandboxBackend VMM Child\nLinux/WSL 2: Firecracker (direct seccomp L2\n  + cgroup v2 oom.group=1 + PR_SET_PDEATHSIG)\nmacOS: micro-agents-vz-helper (kqueue/pipe)"]
    end

    subgraph Guest["3. Untrusted Sandbox"]
        direction TB
        VM["Pinned vmlinux + initramfs\nGuest Supervisor (PID 1)\n(WSL 2 p50 ~224 ms Cold Start)\nZero virtio-net · Zero virtio-fs"]
    end

    subgraph Reap["4. Teardown & Lease-Until-Reaped"]
        direction TB
        Stop["Normal Shutdown (VMM exit_code=0)\nOR Fallback SIGKILL + cgroup.kill"]
        Clean["Remove cgroup Leaf\nUnlink sandboxes/{id}/\nDecrement Workspace Ref-Count"]
        Release["Release Scheduler Lease\n(RAM / Disk / vCPU)"]
    end

    Ref --> Hit
    Hit -- "Yes" --> Img
    Hit -- "No" --> Pull
    Pull --> Img
    Img --> Alloc
    Alloc --> Vsock
    Vsock --> VMM
    VMM <-->|"virtio-blk (/dev/vda, vdb, vdc)\n+ 5 Guest -> Host vsock Ports"| VM
    VM -->|"Exited / Timeout / Cancel / Crash"| Stop
    Stop --> Clean
    Clean --> Release

    classDef host fill:#dcfce7,stroke:#16a34a,color:#1f2937
    classDef store fill:#f3e8ff,stroke:#7c3aed,color:#1f2937
    classDef guest fill:#fee2e2,stroke:#dc2626,color:#1f2937
    classDef warn fill:#ffedd5,stroke:#ea580c,color:#1f2937

    class Ref,Hit,Pull,Alloc,Vsock,VMM,Clean,Release host
    class Img store
    class VM guest
    class Stop warn
```

---

## 3B. Guest Supervisor (PID 1) Handshake, Privilege Drop & Teardown

Exact sequence across the 5 Guest → Host `virtio-vsock` ports from kernel boot through unprivileged **Micro Agent** execution, heartbeat monitoring, and harvest/shutdown.

```mermaid
sequenceDiagram
    autonumber
    participant Host as Runtime: Sandbox<br/>Lifecycle Manager
    participant PID1 as Guest Supervisor (PID 1)<br/>(Static musl from initramfs)
    participant CLI as Micro Agent CLI<br/>(Unprivileged agent_uid)

    Note over PID1: Boot vmlinux + initramfs -> Mount /dev/vda (RO) + /dev/vdb (RW)<br/>via overlayfs at /mnt/merged, Bind-Mount /opt/micro-agents/bin RO (0555)

    PID1->>Host: Port 5001: Ready (protocol_version=1, uptime_ms)
    Host-->>PID1: Port 5001: Prepare (workspace_mode, egress_enabled, proxy_ca_pem, uid/gid)
    Note over PID1: Mount /dev/vdc -> /workspace (RO or overlayfs on /dev/vdb)<br/>If egress enabled: write proxy-ca.pem (0444) & bind 127.0.0.1:{port} -> Port 5002
    PID1->>Host: Port 5001: Prepared (proxy_port)

    Host-->>PID1: Port 5001: Stage (manifest)
    PID1->>Host: Port 5005: Pull /run/input.json, prompt.md, /run/inputs/*, /run/runtime/* onto /dev/vdb
    Note over PID1: Bind-mount staged inputs MS_RDONLY,NOSUID,NODEV,NOEXEC (0440)<br/>Create writable /run/output.json parent, /run/artifacts/, /run/consultations/
    PID1->>Host: Port 5001: Staged

    PID1->>Host: Port 5004: Open Isolated Log Stream (stdout / stderr)
    Host-->>PID1: Port 5001: Exec (command, args, env, workdir)
    PID1->>CLI: chroot(/mnt/merged) + setsid() + Drop Privileges -> agent_uid:agent_gid<br/>(Env: Runtime > Manifest > OCI, ma_sec_* Sentinel Tokens)

    loop Watchdog Active (5s Heartbeat Interval / 15s Timeout)
        PID1->>Host: Port 5001: Heartbeat
        CLI--)Host: Port 5004: stdout / stderr Log Frames (Live SSE + 10 MiB Spool)
    end

    alt Normal Exit OR Host Cancel / execution_timeout
        Note over PID1,CLI: On Cancel/Timeout: SIGTERM -> -pgid -> teardown_grace (5s) -> SIGKILL<br/>PID 1 Reaps ENTIRE CLI Process Tree Before Closing Port 5004
        CLI-->>PID1: Process Group Reaped (exit_code, signal)
        PID1->>Host: Port 5001: Exited (exit_code, signal)
        alt exit_code == 0
            Host-->>PID1: Port 5001: Harvest (full)
            PID1->>Host: Port 5005: Push /run/output.json & /run/artifacts/* (O_NOFOLLOW Walk)
        else failed / execution_timeout
            Host-->>PID1: Port 5001: Harvest (partial: true, 5s budget)
            PID1->>Host: Port 5005: Best-Effort Diagnostic Artifacts (output.json Untrusted)
        else cancelled
            Note over Host: Skip Port 5005 Harvest (Immediate Reclamation — Keep Port 5004 Logs)
        end
        Host-->>PID1: Port 5001: Shutdown
        Note over PID1: sync() + umount2() + reboot(RESTART) -> Firecracker Exits Cleanly (0)
    else Heartbeat Lost / VMM Crash / cgroup OOM
        Note over Host: Skip Port 5005 Harvest -> SIGKILL + cgroup.kill -> Finalize Diagnostic Bundle
    end
```

---

## Sandbox Component & Timeout Reference

| Component / Setting | Glossary Term | V1 Default & Rationale |
|---|---|---|
| RO OCI Rootfs (`/dev/vda`) | **Sandbox**, **Micro Agent** | Cached RO `ext4` block image (`@sha256`-pinned) matching stock upstream Firecracker CI kernels (`vmlinux-6.1.155`); nested containers (`podman`/`dockerd`) deferred to V2 ([ADR-0004](../../adr/0004-oci-rootfs-guest-supervisor-and-rootless-podman-profile.md)). |
| **Guest Supervisor** (PID 1) | **Guest Supervisor** | Minimal static musl Rust binary from `initramfs`; CLI profiles (`claude`/`codex`/`opencode`/`custom`) and JSON parsing stay strictly on the host **Runtime** ([ADR-0004](../../adr/0004-oci-rootfs-guest-supervisor-and-rootless-podman-profile.md)). |
| Tamper-resistant mounts | **Sandbox**, **Artifact** | Coding CLI runs unprivileged (`agent_uid:agent_gid`) and cannot modify PID 1, `/opt/micro-agents/bin`, `proxy-ca.pem`, or `MS_RDONLY` `/run/` inputs ([ADR-0004](../../adr/0004-oci-rootfs-guest-supervisor-and-rootless-podman-profile.md), [ADR-0010](../../adr/0010-host-staged-workspace-blocks-and-vsock-artifact-transport.md)). |
| Timeouts & watchdog | **Invocation**, **Diagnostic Bundle** | `boot_timeout = 10s`, `heartbeat_interval = 5s`, `heartbeat_timeout = 15s`, `teardown_grace = 5s`, `shutdown_drain_timeout = 30s` ([ADR-0005](../../adr/0005-cold-boot-burst-scheduler-and-kernel-bound-sandbox-lifecycle.md), [`v1-reference-scenario.md`](../v1-reference-scenario.md)). |
