# Per-OS VMM Backends and Block-Only Sandbox Abstraction

The **Runtime** isolates every **Sandbox** behind a narrow, OS-agnostic Rust `SandboxBackend` trait backed by proven per-OS MicroVM VMMs — **Firecracker** as the sole Linux backend (production VPS/CI and Windows local dev via WSL 2 nested `/dev/kvm`) and **Apple `Virtualization.framework`** via `objc2-virtualization` as the Tier 2 macOS local-dev backend — paired with a minimal static Rust Linux guest agent over `virtio-vsock` and block-only copy-on-write storage. We chose this over a single cross-OS VMM or a custom Rust type-2 VMM because no mature open-source VMM covers Linux, macOS, and Windows with full multi-process Linux guests and snapshots, while building and securing a custom cross-OS VMM would consume years of systems engineering away from **Flow** orchestration and zero-trust controls.

## Considered Options

- **Custom cross-OS type-2 VMM in Rust (`kvm-ioctls`, `applevisor`, `WHPX`)**: Gives total control, but maintaining three divergent hypervisor APIs across `x86_64` and `aarch64`, VirtIO devices, snapshots, and VM-escape hardening is prohibitive for an orchestration platform.
- **Single cross-OS VMM (`libkrun` 1.x/2.0 or Microsoft Hyperlight)**: `libkrun` lacks live memory snapshots, ships C/kernel dynamic libraries (`libkrunfw`), and its Windows `WHP` backend (`2.0`) is still unstable; Hyperlight lacks a full Linux kernel and `fork()`, breaking multi-process coding toolchains (`bash`, `git`, `cargo`, `pytest`).
- **Cloud Hypervisor (Linux) with `virtio-fs` host-directory passthrough**: Adds live host-directory mounting (`virtiofsd`), but widens the FUSE/VM-escape attack surface and complicates deterministic snapshots, whereas our host-staged `/run/` and **Artifact** harvesting model only needs block devices.
- **Native Windows `WHPX` backend (`crosvm` / `libkrun` 2.0) in V1**: Unnecessary complexity because production **Runtimes** target Linux hosts and Windows developers can run the exact Linux Firecracker backend inside WSL 2 nested `/dev/kvm`; dropping `WHPX` from V1 keeps `virtio-vsock` and block semantics symmetric across all V1 backends.

## Consequences

- Linux production deployments require `/dev/kvm` (bare-metal servers or VPS plans with nested KVM enabled); the **Runtime** fails fast at startup if `/dev/kvm` is absent rather than falling back to weaker container-only isolation.
- Every backend spawns **one isolated OS child VMM process per Sandbox** (Firecracker on Linux — defaulting to rootless `direct` isolation with opt-in `jailer` mode per ADR-0009; a small dedicated Rust helper binary signed with `com.apple.security.virtualization` on macOS) so guest/VMM faults never crash the **Runtime** daemon and host resource accounting (`cgroups v2` / `proc_pid_rusage`) remains 1:1.
- Control, heartbeats, and `/run/` staging flow over a `virtio-vsock` byte stream (`AsyncRead + AsyncWrite`), keeping **Runtime**↔**Sandbox** control independent of guest IP networking; live host-directory mounts (`virtio-fs`) are excluded from the V1 core contract.
- `SandboxBackend` exposes a mandatory lifecycle baseline (`spawn`, `connect`, `stop`, `destroy`) plus an optional `SnapshotCapable` capability (`snapshot`, `restore`) so cold-boot works uniformly while warm-pool snapshotting opts in cleanly.
