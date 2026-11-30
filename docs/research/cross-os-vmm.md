# Cross-OS MicroVM VMMs and Rust Hypervisor Crates

> **Research Ticket:** `moige01/micro-agents#2` — Evaluate cross-OS MicroVM VMMs and Rust hypervisor crates  
> **Scope:** Production-grade open-source MicroVM Virtual Machine Monitors (VMMs) and Rust hypervisor ecosystems across Linux (`KVM` / `MSHV`), macOS (`Hypervisor.framework` / `Virtualization.framework`), and Windows (`WHPX` / `WSL 2`) for isolating **Micro Agent** **Sandboxes** managed by the **Runtime**.  
> **Sources:** Primary sources only (official GitHub repositories, specifications, architecture docs, Apple/Microsoft official API docs, and `crates.io` / `docs.rs`).

---

## Executive Summary

1. **No single production-grade open-source MicroVM VMM today delivers full-Linux-guest parity across Linux, macOS, and Windows.** Every mature VMM excels on one or two host OSes and either omits or has experimental support for the third:
   - **Linux production gold standards** — [Firecracker](https://github.com/firecracker-microvm/firecracker) and [Cloud Hypervisor](https://github.com/cloud-hypervisor/cloud-hypervisor) — are strictly Linux-host VMMs (KVM, plus Linux `/dev/mshv` for Cloud Hypervisor).
   - **macOS production options** — Apple's native [`Virtualization.framework`](https://developer.apple.com/documentation/virtualization) (callable directly from Rust via [`objc2-virtualization`](https://docs.rs/objc2-virtualization), or wrapped by [`vfkit`](https://github.com/crc-org/vfkit) / [`apple/containerization`](https://github.com/apple/containerization)) and [`libkrun`](https://github.com/containers/libkrun) (via `Hypervisor.framework`) — do not target Windows in production today.
   - **Windows native `WHPX` options** — [`crosvm`](https://github.com/google/crosvm) (`--features whpx`), [QEMU `microvm`](https://www.qemu.org/docs/master/system/i386/microvm.html) (`x86_64` only, GPL-2.0), and in-development [`libkrun` 2.0 WHP](https://github.com/containers/libkrun) — either omit macOS (`crosvm`), carry heavy GPL-2.0/footprint/transport drawbacks (QEMU), or are not yet production-stable (`libkrun` 2.0).
2. **Do not build a custom cross-OS type-2 VMM in Rust.** Implementing and maintaining three hypervisor backends (`KVM`, `Hypervisor.framework`, `WHPX`), two architectures (`x86_64` + `aarch64`), VirtIO device models, snapshot/restore, guest kernels, and VM-escape security hardening requires 6–12+ engineer-months for an initial prototype and a dedicated multi-engineer systems team thereafter.
3. **Recommended architecture for the Runtime:** Define a narrow, OS-agnostic **`SandboxBackend` trait** inside the Rust **Runtime** (lifecycle, stream transport, workspace mounting/syncing, and optional snapshot/warm-pool support), pair it with a tiny static Linux guest agent inside each **Sandbox**, and plug in proven per-OS VMM backends:
   - **Linux (Production & Local):** **Firecracker** for multi-tenant isolation, <= 125 ms cold boot, <= 5 MiB VMM memory overhead, and ~4–15 ms warm snapshot restore (or **Cloud Hypervisor** if native `virtio-fs` host-directory sharing is required over block-based rootfs isolation).
   - **macOS (Apple Silicon Dev):** **Apple `Virtualization.framework`** via [`objc2-virtualization`](https://docs.rs/objc2-virtualization) (native `vsock`, `virtio-fs`, unprivileged NAT, and macOS 14+ state save/restore) **or** **`libkrun`** (Apache-2.0, unprivileged TSI/passt networking, unified Linux+macOS API, no macOS 26 version floor, trading away live memory snapshots).
   - **Windows (Dev):** **WSL 2 on Windows 11** (`nestedVirtualization=true` exposing `/dev/kvm`) reusing the exact Linux backend on day 1; treat native `WHPX` via **`crosvm`** or stabilized **`libkrun` 2.0** as a Phase 2 native backend if non-WSL Windows hosts become a hard requirement.
4. **Why Microsoft Hyperlight is not suitable for coding Micro Agents:** Although [Hyperlight](https://github.com/hyperlight-dev/hyperlight) is an embeddable Rust crate supporting Linux (`KVM`/`MSHV`), Windows (`WHP`), and macOS (`HVF`) with ~1–2 ms cold starts, it runs **no full Linux kernel** and enforces a single-address-space execution model where `fork()` returns `ENOTSUP` even under `hyperlight-unikraft`. Coding **Micro Agents** running `bash`, `git`, `cargo`, `rustc`, `npm`, and `pytest` require full multi-process POSIX semantics inside each **Sandbox**.

---

## Master Comparison Matrix

| Project | Language & License | Linux (`KVM` / `MSHV`) | macOS (`HVF` / `VZ`) | Windows (`WHPX`) | Cold-Start Latency | VMM Memory Overhead | Snapshot / Restore | `vsock` & Networking | Filesystem (`virtio-fs` / Block) | Integration Model | Coding **Sandbox** Fit |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **[Firecracker](https://github.com/firecracker-microvm/firecracker)** | Rust · Apache-2.0 | **Production** (`KVM`, `x86_64`/`aarch64`) | No | No | **<= 125 ms** to `/sbin/init` | **<= 5 MiB** (1 vCPU, 128 MiB guest) | **Production** (full + diff, CoW `MAP_PRIVATE`, `userfaultfd`, ~4–15 ms warm restore) | `virtio-vsock` (Unix sock mux); TAP `virtio-net` (needs host net setup) | `virtio-block`, `vhost-user-blk`; **no `virtio-fs`** | External VMM process + `jailer` + HTTP/Unix OpenAPI | **Best-in-class for Linux production** |
| **[Cloud Hypervisor](https://github.com/cloud-hypervisor/cloud-hypervisor)** | Rust · Apache-2.0 / BSD-3-Clause | **Production** (`KVM` & Linux `/dev/mshv`) | No | No (`MSHV` is Linux-only) | ~100–200 ms (`MADV_POPULATE_WRITE` prefault) | Low (~10–20 MiB typical) | **Production** (major-version scoped) | `virtio-vsock` (`STREAM`/`SEQPACKET`); TAP / `vhost-user-net` | **`virtio-fs`** (via Rust `virtiofsd`) + `virtio-block` | External VMM process + HTTP/Unix API | **Strong Linux alternative when `virtio-fs` is required** |
| **[`libkrun`](https://github.com/containers/libkrun) / [`krunkit`](https://github.com/containers/krunkit)** | Rust (C ABI) · Apache-2.0 (`libkrunfw`: LGPL-2.1/GPL-2.0) | **Production** (`KVM`) | **Production** (`HVF`, Apple Silicon) | **In progress** (`libkrun` 2.0 `src/whp`, breaking ABI) | Sub-second (~100–300 ms typical) | Minimal (embedded VMM, THP support) | **No live memory snapshots** (stopped disk clone only) | `virtio-vsock`, **TSI**, `passt`/`gvproxy` (unprivileged!) | **Built-in `virtio-fs`** + `virtio-blk` | Dynamic lib (`krun_start_enter` hijacks process → 1 helper proc per **Sandbox**) | **Strong Linux+macOS dev backend; lacks memory snapshots** |
| **[`crosvm`](https://github.com/google/crosvm)** | Rust · BSD-3-Clause | **Production** (`KVM`, Gunyah, GenieZone) | No | **Supported** (`WHPX`, `x86_64`, MSVC build) | Fast (~100–300 ms) | Low (process-per-device adds modest overhead) | **Supported** (`snapshot` & `swap` crates) | `virtio-vsock` (`/dev/vhost-vsock` on Linux); TAP / slirp | **`virtio-fs`**, `virtio-9p`, `virtio-block` | External VMM binary (multiprocess sandboxed devices) | **Best native Windows `WHPX` candidate; no macOS** |
| **[Apple `Virtualization.framework`](https://developer.apple.com/documentation/virtualization)** (`objc2-virtualization`, [`vfkit`](https://github.com/crc-org/vfkit), [`apple/containerization`](https://github.com/apple/containerization)) | ObjC/Swift (Rust via `objc2-virtualization`, Go via `vfkit`) · Apple OS / Apache-2.0 wrappers | No (`apple/containerization` uses Cloud Hypervisor on Linux) | **Production** (`VZ`, Apple Silicon & Intel) | No | Sub-second (`VZLinuxBootLoader`) | Low (OS-managed VMM) | **macOS 14+** (`saveMachineStateTo`; device limits on Linux guests) | `VZVirtioSocketDevice` (`vsock`); native unprivileged `VZNAT` | **Native `virtio-fs`** (`VZVirtioFileSystemDevice`) + `virtio-blk` | In-process via `objc2-virtualization` (needs entitlement) or external (`vfkit`) | **Best macOS-native backend** |
| **[Microsoft Hyperlight](https://github.com/hyperlight-dev/hyperlight)** | Rust (`hyperlight-host`) · Apache-2.0 | **Supported** (`KVM`, `MSHV`) | **Supported** (`HVF`, Apple Silicon) | **Supported** (`WHP`) | **~1–2 ms** (microsecond calls) | **~2.8 MiB** private per restored instance | **Production** (`Snapshot::save` / `restore`) | Shared memory / host-function RPC only (no `vsock`/NIC) | None (no full OS / no `virtio-fs`) | True in-process Rust library | **Not suitable for coding agents** (no full Linux / no `fork()`) |
| **[QEMU `microvm`](https://www.qemu.org/docs/master/system/i386/microvm.html)** | C · **GPL-2.0** | **Production** (`KVM`) | **Supported** (`HVF`; `-M virt` on ARM64) | **Supported** (`WHPX`, `x86_64`) | Fast with `qboot` (~100–300 ms on KVM) | Larger (~20–50+ MiB, larger binary/attack surface) | Limited (no cross-version live migration on `microvm`) | `vhost-vsock` is **Linux-only**; `virtio-mmio` net/serial | `virtio-fs` (`vhost-user` Unix-centric), `virtio-blk` | External binary only (GPL-2.0 forbids non-GPL linking) | **Fallback only** (GPL-2.0, x86-only `microvm`, weak Windows `vsock`) |
| **[`rust-vmm`](https://github.com/rust-vmm)** | Rust crates · Apache-2.0 / BSD-3-Clause | **Production** (`kvm-ioctls`) | Partial utilities only (no HVF crate) | Partial utilities only (no WHPX crate) | Depends on VMM built | Depends on VMM built | DIY (`versionize`) | DIY (`virtio-queue`, `vhost`) | DIY (`virtiofsd`) | Modular VMM building-block crates | **Building blocks only; Linux-centric** |

---

## Detailed Evaluations

### 1. Firecracker (`firecracker-microvm/firecracker`)

- **Overview & License:** AWS's production MicroVM VMM powering AWS Lambda and AWS Fargate, written in Rust and licensed under **Apache-2.0** ([`firecracker-microvm/firecracker`](https://github.com/firecracker-microvm/firecracker)).
- **Cold-Start Latency & Memory Footprint:** Enforced in CI via [`SPECIFICATION.md`](https://github.com/firecracker-microvm/firecracker/blob/main/SPECIFICATION.md):
  - **<= 125 ms** from receiving `InstanceStart` to the start of Linux guest `/sbin/init` (1 vCPU, 128 MiB RAM, tuned minimal kernel, disabled serial console).
  - VMM process startup to API socket availability takes **<= 8 CPU ms** (typically 6–60 ms wall-clock).
  - VMM memory overhead is **<= 5 MiB** per MicroVM baseline (excluding MMDS or heavy concurrent `vsock` connection state).
- **Snapshot / Restore & Warm Starts:** First-class support documented in [`docs/snapshotting/snapshot-support.md`](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md) and [`src/firecracker/examples/uffd/`](https://github.com/firecracker-microvm/firecracker/tree/main/src/firecracker/examples/uffd):
  - Snapshots serialize guest physical RAM, vCPU/KVM/device state, and rely on host-managed disk images.
  - Restores use copy-on-write `MAP_PRIVATE` file mappings or Linux `userfaultfd` (`UFFD`) for userspace demand paging, yielding **~4–15 ms** core restore latency when host page cache is warm (and ~15–176 ms end-to-end including process/disk/network orchestration).
  - Supports diff snapshots (tracking dirty pages) for fast incremental state capture.
- **Transport, Networking, and Filesystem:**
  - **`vsock`:** Implements userspace `virtio-vsock` multiplexed over a single host Unix domain socket — no host `/dev/vhost-vsock` kernel module required. Note: pausing/snapshotting drops *active* `vsock` connections, while guest listening sockets survive restore and accept fresh connections ([`snapshot-support.md`](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md)).
  - **Networking:** Linux TAP devices (`virtio-net`), requiring host bridge/routing/NAT setup and `CAP_NET_ADMIN` (or pre-provisioned TAP pools).
  - **Filesystem:** **Does not support `virtio-fs`** (long-standing architectural stance tracked in [issue #1180](https://github.com/firecracker-microvm/firecracker/issues/1180); FUSE state machines and DAX window mappings violate Firecracker's minimal attack surface). Uses `virtio-block` and `vhost-user-blk`; lazy host-page sharing via `virtio-pmem` + `UFFD` is discussed in [issue #5740](https://github.com/firecracker-microvm/firecracker/issues/5740). For ephemeral **Micro Agent** **Sandboxes**, mounting an ext4 CoW block overlay per **Sandbox** and exporting git patches/diffs over `vsock` avoids host filesystem leakage altogether.
- **Cross-OS & Integration:** **Linux KVM only** (`x86_64` and `aarch64`). Runs as one external process per **Sandbox** wrapped by the companion [`jailer`](https://github.com/firecracker-microvm/firecracker/blob/main/docs/jailer.md) (`chroot`, `cgroups`, namespaces, `seccomp`, dropped capabilities) and driven via an OpenAPI HTTP interface over a Unix domain socket.

---

### 2. Cloud Hypervisor (`cloud-hypervisor/cloud-hypervisor`)

- **Overview & License:** A Linux Foundation Rust VMM built on `rust-vmm` crates, dual-licensed under **Apache-2.0** and **BSD-3-Clause** ([`cloud-hypervisor/cloud-hypervisor`](https://github.com/cloud-hypervisor/cloud-hypervisor)).
- **Cross-OS Support:** Supports Linux **KVM** (`x86_64`, `aarch64`, `riscv64`) and **Microsoft Hypervisor (`MSHV`)** via `/dev/mshv` ([`cloud-hypervisor` docs](https://github.com/cloud-hypervisor/cloud-hypervisor/tree/main/docs)). **Important distinction:** `MSHV` is a *Linux* host kernel driver for running inside a Hyper-V Linux root partition (e.g., Azure Linux) — it is **not** Windows `WHPX`. Cloud Hypervisor has no macOS or Windows host support.
- **Performance & Snapshots:** Typically boots in ~100–200 ms; supports parallel memory prefaulting (`MADV_POPULATE_WRITE`) and hugepages (`2M`/`1G`) to eliminate boot-time page faults ([`memory.md`](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/main/docs/memory.md)). Supports full VM snapshot and restore (compatible within the same major release line) ([`cloudhypervisor.org`](https://www.cloudhypervisor.org/docs/snapshot_restore/)).
- **Transport, Networking, and Filesystem:**
  - Full `virtio-vsock` support (`SOCK_STREAM` and `SOCK_SEQPACKET`).
  - **First-class `virtio-fs`** using the Rust [`virtiofsd`](https://gitlab.com/virtio-fs/virtiofsd) daemon — the decisive advantage over Firecracker when live host-directory sharing into a **Sandbox** is required.
  - Supports TAP `virtio-net`, `vhost-user-net`, `virtio-block`, PCIe, and device hotplug.
- **Integration:** Standalone VMM binary controlled via HTTP-over-Unix-socket REST API (or CLI/remote CLI).

---

### 3. `libkrun` & `krunkit` (`containers/libkrun`, `containers/krunkit`)

- **Overview & License:** A Rust VMM compiled as a C-ABI dynamic library (`libkrun.so` / `libkrun.dylib`) designed to embed MicroVM isolation directly into container runtimes (`crun`, `Podman --runtime=krun`, `krunvm`, `krunkit`, `Microsandbox`, `BoxLite`). Licensed under **Apache-2.0** ([`containers/libkrun`](https://github.com/containers/libkrun)); its companion prebuilt Linux kernel bundle [`libkrunfw`](https://github.com/containers/libkrunfw) wraps a minimal Linux kernel (LGPL-2.1-only / GPL-2.0).
- **Cross-OS Support:**
  - **Linux (`x86_64`, `aarch64`):** Production via **KVM**.
  - **macOS (`aarch64` / Apple Silicon):** Production via Apple's **`Hypervisor.framework` (`HVF`)** (not `Virtualization.framework`). Requires the `com.apple.security.hypervisor` entitlement on the host executable.
  - **Windows (`x86_64`):** **Active development (`libkrun 2.0` / `main` branch)** with a Windows Hypervisor Platform backend (`src/whp`, Windows `virtio-fs`, and 4 KiB-page Hyper-V-enlightened `libkrunfw`; originally tracked in [issue #147](https://github.com/containers/libkrun/issues/147)). Upstream explicitly advises production users to stay on stable `1.x` releases while `2.0` introduces breaking modular API/ABI changes ([`containers/libkrun`](https://github.com/containers/libkrun)). Community wrappers (e.g., [`a3s-libkrun-sys`](https://lib.rs/crates/a3s-libkrun-sys)) already package preview Windows `krun.dll` builds.
- **Cold-Start, Memory, and Snapshots:**
  - Sub-second cold starts (~100–300 ms typical) booting directly into `krun-init` via `libkrunfw`; supports Linux Transparent Huge Pages (`MADV_HUGEPAGE`).
  - **Major limitation: No live memory snapshot/restore API.** Downstream tools (`krunkit` / Lima) can only clone stopped disk images via filesystem CoW (e.g., APFS `clonefile`), not resume pre-warmed memory images ([`containers/libkrun/issues`](https://github.com/containers/libkrun/issues)).
- **Transport, Networking, and Filesystem:**
  - **Built-in `virtio-fs`** (including using a host directory as rootfs) and `virtio-blk`.
  - **`virtio-vsock`** plus **TSI (Transparent Socket Impersonation)**, which transparently hijacks guest POSIX sockets over `vsock` so a **Sandbox** gets outbound networking **with zero root privileges, zero TAP devices, and zero virtual NIC setup** (or full L2/L3 userspace networking via `passt` / `gvproxy`).
- **Critical Embedding Caveat:** Although `libkrun` is a dynamic library, **`krun_start_enter()` takes over the calling process and never returns on success** — it runs the VMM event loop until guest shutdown and calls `exit()` ([`libkrun` docs](https://github.com/containers/libkrun)). Furthermore, on macOS, `fork()`ing from a multi-threaded Rust/async host process before calling `Hypervisor.framework` is unsafe. A multi-**Sandbox** **Runtime** must therefore still spawn a tiny dedicated child helper binary (`Command::new`) per **Sandbox** that calls `krun_start_enter()`.

---

### 4. `crosvm` (`google/crosvm`)

- **Overview & License:** Google's security-hardened Rust VMM powering ChromeOS Crostini/ARCVM, Android Cuttlefish, and Google's Windows virtualization workloads. Licensed under **BSD-3-Clause** ([`google/crosvm`](https://github.com/google/crosvm), [The Book of `crosvm`](https://crosvm.dev/book/)).
- **Cross-OS Support:**
  - **Linux (`x86_64`, `aarch64`, `riscv64`):** Production via **KVM**, Gunyah, GenieZone, Halla.
  - **Windows (`x86_64`):** Native **WHPX** support built via MSVC (`cargo build --features all-msvc64,whpx`, documented in [`building_crosvm/windows`](https://crosvm.dev/book/building_crosvm/windows.html)).
  - **macOS:** **Not supported** upstream.
- **Security, Snapshots, and Devices:**
  - Enforces a strict **process-per-device sandbox model** (each virtio device runs in its own isolated jail on Linux).
  - Includes [`snapshot`](https://github.com/google/crosvm/tree/main/snapshot) and [`swap`](https://github.com/google/crosvm/tree/main/swap) workspace crates for VM state serialization/restore and memory swapping.
  - Supports `virtio-fs` (`--shared-dir`, [docs](https://crosvm.dev/book/devices/fs.html)), `virtio-9p`, `virtio-blk`, `virtio-net`, `virtio-gpu`, and `virtio-vsock` ([docs](https://crosvm.dev/book/devices/vsock.html)).
- **Caveats for `moige01/micro-agents`:**
  - Default `vsock` expects Linux `/dev/vhost-vsock` ([`devices/vsock`](https://crosvm.dev/book/devices/vsock.html)), meaning Windows WHPX deployments require alternative host-guest transport wiring (e.g., `virtio-console`/serial or networking).
  - Designed as a standalone binary/IPC daemon rather than a `crates.io` library, with a heavyweight build tree (git submodules, Windows MSVC dependency script).

---

### 5. Apple Virtualization Ecosystem (`Virtualization.framework`, `objc2-virtualization`, `vfkit`, `apple/containerization`)

- **`Virtualization.framework`** ([Apple Developer Documentation](https://developer.apple.com/documentation/virtualization)):
  - High-level, Apple-maintained VMM framework built into macOS (Apple Silicon & Intel). Handles GICv3, timers, virtio-blk, `virtio-fs` (`VZVirtioFileSystemDevice`), `virtio-vsock` (`VZVirtioSocketDevice`), and unprivileged NAT networking (`VZNATNetworkDeviceAttachment`) without root or custom kernel drivers.
  - Direct Linux kernel boot via [`VZLinuxBootLoader`](https://developer.apple.com/documentation/virtualization/vzlinuxbootloader) (note: Apple Silicon requires an uncompressed ARM64 kernel `Image`).
  - **Snapshots:** macOS 14.0+ provides [`VZVirtualMachine.saveMachineStateTo(url:completionHandler:)`](https://developer.apple.com/documentation/virtualization/vzvirtualmachine/savemachinestateto(url:completionhandler:)) and `restoreMachineStateFrom(url:)`. The guest must be paused first, and the configuration must pass [`validateSaveRestoreSupport()`](https://developer.apple.com/documentation/virtualization/vzvirtualmachineconfiguration/validatesaverestoresupport()) — certain attached Linux virtual devices (such as specific graphics/audio devices) can fail validation, so **Sandbox** profiles should stick strictly to headless minimal devices (`console`, `vsock`, `blk`, `fs`, `net`, `entropy`).
  - Requires signing the host binary with the `com.apple.security.virtualization` entitlement.
- **Rust Integration — [`objc2-virtualization`](https://docs.rs/objc2-virtualization):** Auto-generated, maintained Rust bindings to `Virtualization.framework` in the `objc2` ecosystem. Lets the Rust **Runtime** manage macOS **Sandboxes** directly in-process with zero Go or Swift sidecar binaries.
- **[`crc-org/vfkit`](https://github.com/crc-org/vfkit)** (Go · Apache-2.0): Minimal CLI/REST wrapper over `Virtualization.framework` (via `Code-Hex/vz`) used by Podman Machine and Red Hat CRC. Exposes `virtio-fs`, `virtio-vsock` (mapped to host Unix sockets), and `gvproxy` networking out of the box if spawning a prebuilt binary is preferred over maintaining Objective-C/Rust bindings.
- **[`apple/containerization`](https://github.com/apple/containerization)** (Swift · Apache-2.0, launched 2025): Apple's open-source Swift framework and `container` CLI that runs every OCI Linux container in its own sub-second microVM using `Virtualization.framework` on Apple Silicon (and Cloud Hypervisor on Linux), with a lightweight `vminitd` guest agent controlled via gRPC over `vsock` and `virtio-fs` volume mounts. **Caveat:** Requires **Apple Silicon** and **macOS 26+** for full networking (macOS 15 has severe networking limitations) and is Swift-native rather than Rust-native — though its **`vminitd`-over-`vsock` gRPC pattern** is a stellar reference design for our own **Sandbox** guest agent.

---

### 6. Microsoft Hyperlight (`hyperlight-dev/hyperlight`)

- **Overview & License:** CNCF Sandbox project created by Microsoft; an embeddable Rust VMM library ([`hyperlight-host` on `crates.io`](https://crates.io/crates/hyperlight-host), [`docs.rs`](https://docs.rs/hyperlight-host)), licensed under **Apache-2.0** ([`hyperlight-dev/hyperlight`](https://github.com/hyperlight-dev/hyperlight), [hyperlight.org](https://hyperlight.org/)).
- **Cross-OS Support:** Uniquely covers **all three host OSes** natively in a single Rust library: Linux (**KVM** and **MSHV**), Windows (**WHP**), and macOS Apple Silicon (**Hypervisor.framework / HVF**).
- **Performance & Snapshots:** ~1–2 ms cold start, microsecond host-to-guest function invocations, built-in `Snapshot::save` / `Snapshot::restore`, and ~2.8 MiB private memory per restored instance.
- **Why It Does NOT Fit General-Purpose Coding Micro Agents:**
  - Hyperlight achieves millisecond boots by **eliminating the guest OS kernel, emulated devices, network stack, and multi-process scheduler**. Guests execute directly in a linear memory slice and call host functions across a VM exit boundary.
  - Even with [`hyperlight-unikraft`](https://github.com/hyperlight-dev) (`hluk` CLI), which wraps Linux binaries inside a Unikraft unikernel, execution remains single-address-space and single-vCPU cooperatively scheduled: **`fork()` returns `ENOTSUP` and `clone()` without `CLONE_VM` is rejected**.
  - A coding **Micro Agent** that spawns shells (`bash`), invokes `git`, compiles code (`cargo build` → `rustc` + `lld` subprocesses), runs test runners (`pytest`, `jest`), or starts local dev servers inside a **Sandbox** cannot run under Hyperlight. Hyperlight is only a candidate for a future, separate *stateless tool / Wasm / JS policy-hook* execution tier.

---

### 7. QEMU `microvm` (`qemu-system-x86_64 -M microvm`)

- **Overview & License:** A Firecracker-inspired minimalist machine type in QEMU ([QEMU `microvm` docs](https://www.qemu.org/docs/master/system/i386/microvm.html)), licensed under **GPL-2.0** (prevents static/dynamic linking into non-GPL binaries; must be invoked as a subprocess).
- **Architecture & Limitations:**
  - Drops PCI and ACPI, uses `qboot` firmware + direct `-kernel`/`-initrd` boot, and exposes up to **8 `virtio-mmio` devices**.
  - **`x86` only:** The `microvm` machine type exists only for `i386`/`x86_64`. On `aarch64` (including Apple Silicon via HVF), QEMU requires the general-purpose `-M virt` machine type.
  - **No cross-version live migration** and no hotplugging on `microvm`.
  - **Cross-OS transport gap:** QEMU supports `KVM` (Linux), `HVF` (macOS), and `WHPX` (Windows), but `vhost-vsock` is **Linux-only** and `vhost-user-vsock` relies on Unix domain sockets; on Windows WHPX, host-guest transport falls back to `virtio-serial` or user-mode TCP/SLIRP.
  - Larger binary footprint, slower startup, and vastly wider CVE attack surface than purpose-built Rust VMMs. Suitable only as a last-resort compatibility fallback.

---

### 8. `rust-vmm` Crates, OS Hypervisor Crates, and 2024–2026 Rust MicroVM Projects

#### `rust-vmm` Building Blocks ([`github.com/rust-vmm`](https://github.com/rust-vmm))
- Core crates: [`kvm-ioctls`](https://crates.io/crates/kvm-ioctls) & `kvm-bindings` (Linux KVM only), [`vm-memory`](https://crates.io/crates/vm-memory) (guest physical memory traits; compiles on Linux and Windows), `virtio-queue`, `linux-loader`, `vmm-sys-util`, `vhost`, and [`vmm-reference`](https://github.com/rust-vmm/vmm-reference) (minimal Linux KVM reference VMM).
- **Reality check:** `rust-vmm` is **not** a cross-OS hypervisor abstraction layer. It has no upstream `Hypervisor.framework` or `WHPX` hypervisor crate; it is a Linux-KVM-first component kit used by Firecracker, Cloud Hypervisor, and Dragonball.

#### OS-Specific Rust Hypervisor Crates
- **macOS:** [`objc2-virtualization`](https://docs.rs/objc2-virtualization) (high-level `Virtualization.framework` — recommended for macOS), [`applevisor`](https://docs.rs/applevisor) / `applevisor-sys` (low-level `Hypervisor.framework` bindings for writing a custom VMM).
- **Windows:** Microsoft's official [`windows` crate (`Win32::System::Hypervisor`)](https://microsoft.github.io/windows-docs-rs/doc/windows/Win32/System/Hypervisor/index.html) (raw WHP bindings), [`libwhp`](https://github.com/insula-rs/libwhp) (safe WHP wrapper), and [`hcs-rs`](https://crates.io/crates/hcs-rs) (Windows Host Compute Service JSON-driven VM/container API).

#### Notable 2024–2026 Rust MicroVM Projects
- **[Google Alioth (`google/alioth`)](https://github.com/google/alioth)** (Apache-2.0): Experimental from-scratch Rust VMM targeting Linux KVM (`x86_64`/`aarch64`) and macOS HVF (`aarch64`), with confidential VM support (AMD SEV-SNP, Intel TDX), `vsock`, and macOS `vmnet`. Explicitly experimental and lacks Windows support.
- **[Microsandbox (`superradcompany/microsandbox`)](https://github.com/superradcompany/microsandbox)** (formerly `zerocore-ai/microsandbox`, Apache-2.0) & **[BoxLite (`boxlite-ai/boxlite`)](https://github.com/boxlite-ai/boxlite)** (Apache-2.0): 2025–2026 local-first Rust MicroVM runtimes built specifically for AI agent sandboxing, wrapping **`libkrun`** to run OCI images with sub-100 ms starts on Linux (KVM) and macOS (HVF), relying on WSL 2 or upstream `libkrun` WHP for Windows. Both validate the OCI-in-MicroVM pattern for agent **Sandboxes**, but are early-stage and inherit `libkrun`'s lack of live memory snapshots.
- **[OpenAnolis Dragonball (`openanolis/dragonball-sandbox`)](https://github.com/openanolis/dragonball-sandbox)** (Apache-2.0, Kata Containers v3 VMM crates) and **[openEuler StratoVirt (`openeuler/stratovirt`)](https://github.com/openeuler/stratovirt)** (Mulan PSL v2, <50 ms boot, <4 MB noise floor): Mature Linux-KVM-only VMMs; no macOS or Windows host support.

---

## Cross-Cutting Concerns for the Runtime

### 1. Host-Guest Transport (`vsock`) Portability
- Linux (`Firecracker` Unix-socket-muxed `vsock`, `Cloud Hypervisor`, `libkrun`, `crosvm` `/dev/vhost-vsock`) and macOS (`Virtualization.framework` `VZVirtioSocketDevice`, `libkrun` Unix-socket `vsock`) all offer clean `vsock` channels.
- **Windows `WHPX` has no standard third-party `AF_VSOCK` kernel socket family** (Hyper-V's `AF_HYPERV` applies to Hyper-V/HCS partitions, not raw WHPX VMMs).
- **Design implication:** The **Runtime** ↔ **Sandbox** guest-agent protocol must target an abstract Rust byte-stream trait (`tokio::io::AsyncRead + AsyncWrite`), binding to `vsock` on Linux/macOS and transparently falling back to `virtio-serial`/named-pipe or localhost TCP forwarding on Windows WHPX.

### 2. Networking Without Elevated Privileges
- **Firecracker** and **Cloud Hypervisor** rely on Linux TAP devices, which require `CAP_NET_ADMIN` or a privileged helper daemon to set up bridges, NAT, and egress firewall rules — ideal on Linux servers where strict egress policies per **Micro Agent** are enforced via `nftables`, but friction-heavy on developer laptops.
- **`libkrun`** (TSI / `passt` / `gvproxy`) and **Apple `Virtualization.framework`** (`VZNATNetworkDeviceAttachment`) work completely unprivileged for local developer machines.

### 3. Filesystem Sharing (`virtio-fs` vs. Block Images)
- **`virtio-fs`** (Cloud Hypervisor, `libkrun`, `crosvm`, `Virtualization.framework`) simplifies mounting a live local repository into a **Sandbox** on developer workstations, at the cost of a larger host attack surface (FUSE daemon) and host-OS path/permission leaks.
- **Block devices + CoW overlays** (Firecracker, plus supported by all others) yield stricter **Sandbox** isolation, deterministic reproducibility, and clean compatibility with VM snapshots — well-suited to ephemeral **Micro Agent** **Flows** where the **Runtime** injects a repo snapshot/bundle at start and collects a git diff/patch upon completion.

---

## Engineering Cost & Risk of Building a Custom Cross-OS Type-2 VMM in Rust

Writing a custom Rust VMM on top of `kvm-ioctls`, `applevisor` (`HVF`), and `windows::Win32::System::Hypervisor` (`WHP`) is a **trap** for an orchestration platform:

1. **Three Divergent Hypervisor Models:**
   - **Linux `KVM`** provides in-kernel LAPIC/IOAPIC/GIC, `kvmclock`, and `irqfd`/`ioeventfd` event loops.
   - **macOS `Hypervisor.framework`** (`aarch64` on Apple Silicon) exposes bare vCPUs (`hv_vcpu_run`); the VMM itself must emulate GICv3 interrupt routing, ARM generic timers, PSCI power control, and MMIO traps in userspace.
   - **Windows `WHPX`** (`x86_64`) requires manual APIC/MSR/CPUID/Hyper-V enlightenment handling, strict 4 KiB page granularity alignment, and Win32 event synchronization (no `epoll`/`eventfd`).
2. **Dual-Architecture Boot & Platform Emulation:** Maintaining both `x86_64` (`bzImage`/PVH/ELF, e820 memory maps, ACPI/MP tables) and `aarch64` (uncompressed Linux `Image`, Flattened Device Tree generation, GICv3/PSCI).
3. **Full VirtIO & Guest Kernel Maintenance:** Implementing bug-free VirtIO split/packed ring queues for `blk`, `net`, `vsock`, `console`, `rng`, and (optionally) a secure FUSE/`virtio-fs` server, plus tracking upstream Linux guest kernel builds and CVEs.
4. **Snapshot/Restore & Security Hardening:** Dirty-page tracking, deterministic device-state serialization across 3 hypervisors, and continuous auditing against VM-escape CVEs in ring-buffer/FUSE parsers.

**Realistic estimate:** **6–12+ engineer-months** to reach a fragile single-guest prototype across Linux/macOS/Windows, followed by **2–4 dedicated systems engineers indefinitely** to approach the stability and security of Firecracker, `crosvm`, or `Virtualization.framework`. That engineering budget belongs in **Flow** execution, **Trigger** routing, **Micro Agent** policy enforcement, and **Sandbox** developer experience — not reinventing a VMM.

---

## Concrete Recommendation for `moige01/micro-agents`

1. **Introduce a `SandboxBackend` Trait in the Runtime:** Keep the **Runtime** decoupled from any single VMM via a deep module boundary exposing:
   - `create` / `start` / `stop` / `destroy` (process lifecycle & resource limits)
   - `connect_agent() -> impl AsyncRead + AsyncWrite` (framed RPC to a tiny static Linux guest agent inside the **Sandbox**, inspired by `apple/containerization`'s `vminitd`)
   - `attach_workspace` (abstracting block image / overlay vs. `virtio-fs`)
   - Optional `SnapshotCapable` sub-trait (`snapshot` / `restore` for warm **Sandbox** pools where the backend supports it).
2. **Adopt a Phased Per-OS Backend Matrix:**
   - **Linux (Tier 1 — Production & CI):** **Firecracker** as the primary backend (strongest multi-tenant isolation via `jailer`, <= 5 MiB VMM overhead, ~4–15 ms warm snapshot restore, Apache-2.0). Keep **Cloud Hypervisor** as an optional secondary Linux backend if a **Micro Agent** explicitly requires live `virtio-fs` mounts.
   - **macOS Apple Silicon (Tier 1 — Local Dev):** Evaluate two strong finalists in an ADR:
     - **Option A — Apple `Virtualization.framework` via [`objc2-virtualization`](https://docs.rs/objc2-virtualization):** Native macOS 14+ `saveMachineStateTo`/`restoreMachineStateFrom`, zero C dynamic library packaging, native `vsock`/`virtio-fs`/`VZNAT`, maintained by Apple (requires `com.apple.security.virtualization` code-signing entitlement).
     - **Option B — [`libkrun`](https://github.com/containers/libkrun) (1.x stable, spawned via a small signed runner binary):** Apache-2.0, unprivileged TSI networking, identical Linux+macOS API, future path to `libkrun 2.0` WHP — at the cost of **no live memory snapshots** and shipping `libkrun` + `libkrunfw`.
   - **Windows (Tier 1 — Local Dev via WSL 2; Tier 2 — Native WHPX):**
     - **Day 1 (Recommended):** Run the Linux backend inside **WSL 2 on Windows 11** (`nestedVirtualization=true` in `%UserProfile%\.wslconfig`, exposing `/dev/kvm`, documented in [Microsoft Learn WSL config](https://learn.microsoft.com/en-us/windows/wsl/wsl-config)). Delivers identical **Sandbox** semantics, snapshots, and `vsock` with zero Windows-specific VMM code.
     - **Phase 2 (Native non-WSL Windows, if required):** Integrate **`crosvm` (`--features whpx`)** or adopt **`libkrun` 2.0 WHP** once its 2.0 API/ABI reaches stable release.

---

## Primary Sources Index

- **Firecracker:** [Repository](https://github.com/firecracker-microvm/firecracker) · [`SPECIFICATION.md`](https://github.com/firecracker-microvm/firecracker/blob/main/SPECIFICATION.md) · [`docs/snapshotting/snapshot-support.md`](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md) · [`docs/jailer.md`](https://github.com/firecracker-microvm/firecracker/blob/main/docs/jailer.md) · [UFFD examples](https://github.com/firecracker-microvm/firecracker/tree/main/src/firecracker/examples/uffd) · [`virtio-fs` issue #1180](https://github.com/firecracker-microvm/firecracker/issues/1180) · [`virtio-pmem`+UFFD issue #5740](https://github.com/firecracker-microvm/firecracker/issues/5740)
- **Cloud Hypervisor:** [Repository](https://github.com/cloud-hypervisor/cloud-hypervisor) · [Memory & prefault docs](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/main/docs/memory.md) · [Snapshot & restore docs](https://www.cloudhypervisor.org/docs/snapshot_restore/) · [`virtiofsd`](https://gitlab.com/virtio-fs/virtiofsd)
- **`libkrun` & `krunkit`:** [`containers/libkrun`](https://github.com/containers/libkrun) · [`containers/libkrunfw`](https://github.com/containers/libkrunfw) · [`containers/krunkit`](https://github.com/containers/krunkit) · [Windows host support issue #147](https://github.com/containers/libkrun/issues/147) · [`a3s-libkrun-sys`](https://lib.rs/crates/a3s-libkrun-sys)
- **`crosvm`:** [`google/crosvm`](https://github.com/google/crosvm) · [Book of `crosvm`](https://crosvm.dev/book/) · [Building on Windows (WHPX)](https://crosvm.dev/book/building_crosvm/windows.html) · [`devices/vsock`](https://crosvm.dev/book/devices/vsock.html) · [`devices/fs`](https://crosvm.dev/book/devices/fs.html)
- **Apple Virtualization Ecosystem:** [Apple `Virtualization.framework`](https://developer.apple.com/documentation/virtualization) · [`VZVirtualMachine.saveMachineStateTo`](https://developer.apple.com/documentation/virtualization/vzvirtualmachine/savemachinestateto(url:completionhandler:)) · [`VZVirtualMachineConfiguration.validateSaveRestoreSupport`](https://developer.apple.com/documentation/virtualization/vzvirtualmachineconfiguration/validatesaverestoresupport()) · [`VZLinuxBootLoader`](https://developer.apple.com/documentation/virtualization/vzlinuxbootloader) · [`objc2-virtualization` (`docs.rs`)](https://docs.rs/objc2-virtualization) · [`applevisor` (`docs.rs`)](https://docs.rs/applevisor) · [`crc-org/vfkit`](https://github.com/crc-org/vfkit) · [`apple/containerization`](https://github.com/apple/containerization)
- **Microsoft Hyperlight & Windows Virtualization:** [`hyperlight-dev/hyperlight`](https://github.com/hyperlight-dev/hyperlight) · [hyperlight.org](https://hyperlight.org/) · [`hyperlight-host` (`crates.io`)](https://crates.io/crates/hyperlight-host) · [Windows Hypervisor Platform API](https://learn.microsoft.com/en-us/virtualization/api/hypervisor-platform/hypervisor-platform) · [`windows` crate `Win32::System::Hypervisor`](https://microsoft.github.io/windows-docs-rs/doc/windows/Win32/System/Hypervisor/index.html) · [`insula-rs/libwhp`](https://github.com/insula-rs/libwhp) · [`hcs-rs` (`crates.io`)](https://crates.io/crates/hcs-rs) · [WSL `.wslconfig` (`nestedVirtualization`)](https://learn.microsoft.com/en-us/windows/wsl/wsl-config)
- **QEMU:** [QEMU `microvm` machine documentation](https://www.qemu.org/docs/master/system/i386/microvm.html)
- **`rust-vmm` & Recent Rust VMMs:** [`rust-vmm` organization](https://github.com/rust-vmm) · [`kvm-ioctls`](https://crates.io/crates/kvm-ioctls) · [`vm-memory`](https://crates.io/crates/vm-memory) · [`vmm-reference`](https://github.com/rust-vmm/vmm-reference) · [`google/alioth`](https://github.com/google/alioth) · [`superradcompany/microsandbox`](https://github.com/superradcompany/microsandbox) · [`boxlite-ai/boxlite`](https://github.com/boxlite-ai/boxlite) · [`openanolis/dragonball-sandbox`](https://github.com/openanolis/dragonball-sandbox) · [`openeuler/stratovirt`](https://github.com/openeuler/stratovirt)
