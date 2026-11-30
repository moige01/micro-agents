# MicroVM Burst Scheduling, Warm Pooling, and Host Resource Accounting

> **Research Ticket:** `moige01/micro-agents` #4  
> **Scope:** Single-host **Sandbox** burst scheduling, host-to-guest networking/IPC, cross-OS host resource accounting (Linux, macOS, Windows), and deterministic failure/cleanup mechanics — grounded in primary sources.

## Executive Summary

Production MicroVM platforms reconcile strong hardware-level isolation with sub-second burst concurrency by combining copy-on-write (CoW) root filesystems, deferred page/block loading, and—where workload startup latency dominates—warm pools or VM snapshot/restore. For the `micro-agents` **Runtime**, which must launch ephemeral **Sandboxes** on demand in response to **Triggers** and destroy them upon **Flow** completion, four architectural findings stand out:

1. **Scheduling strategy is a three-tier ladder:** Cold boots on minimalist VMMs (Firecracker, `libkrun`) take ~125 ms to ~1 s end-to-end and are the safest default because every **Sandbox** gets fresh kernel entropy, clocks, and network state. Warm pools eliminate boot latency without shared-memory side-channels at the cost of idle RAM. Snapshot/restore achieves 5–45 ms resume latency via `MAP_PRIVATE` or `userfaultfd` (UFFD), but **multi-clone snapshots require strict mitigations** for CSPRNG uniqueness (`VMGenID` + guest reseeding), time disruption (`VMClock`/`ptp_kvm`), and network identity collisions (per-**Sandbox** network namespaces + NAT).
2. **Split control-plane IPC from egress networking:** Production platforms consistently use `AF_VSOCK` (Linux/Firecracker/macOS `VZVirtioSocketDeviceConfiguration`) or `AF_HYPERV` (Windows) for **Runtime**-to-**Sandbox** control messages, health heartbeats, and **Flow** I/O—bypassing guest TCP/IP configuration entirely. For external network access, rootful Linux hosts favor per-**Sandbox** kernel TAP devices inside ephemeral network namespaces (`CLONE_NEWNET`), whereas cross-platform and rootless deployments favor userspace proxies (`gvproxy`, `passt`/`pasta`, or Rust `smoltcp`) attached to `virtio-net` or `VZFileHandleNetworkDeviceAttachment`.
3. **Host-OS accounting requires OS-native process-group primitives plus userspace network metering:** Linux `cgroups v2` (`cpu.stat`, `memory.current`/`memory.peak`, `io.stat`, PSI) and Windows Job Objects (`QueryInformationJobObject`) give kernel-enforced, tree-wide accounting for CPU, RAM, and disk I/O. macOS lacks cgroups/Job Objects and requires querying `proc_pid_rusage(..., RUSAGE_INFO_V6, ...)` (`ri_phys_footprint`, `ri_diskio_bytesread`/`byteswritten`) on the **Sandbox** hypervisor/XPC process. Across macOS and Windows (and rootless Linux), accurate per-**Sandbox** network byte accounting is cleanest when traffic transits a **Runtime**-owned userspace network proxy (`gvproxy`/`smoltcp`), while Linux kernel TAP setups can read `/sys/class/net/<tap>/statistics/*`.
4. **Leak-free cleanup must rely on kernel-owned lifetimes, not best-effort user scripts:** Binding **Sandbox** lifetimes to Linux `pidfd_open(2)` + `cgroup.kill` + `CLONE_NEWNET` + non-persistent TAP fds, Windows `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + completion ports, and macOS `DISPATCH_SOURCE_TYPE_PROC` ensures that even a **Runtime** crash (`SIGKILL`) cannot leak orphan hypervisor processes or virtual network devices, leaving only an idempotent disk/chroot sweep on startup.

---

## 1. Burst Creation & Teardown on a Single Host

### 1.1 Cold-Boot vs. Warm Pool vs. Snapshot/Restore

Production systems choose among three lifecycle models depending on **Micro Agent** initialization cost, burst concurrency, and multi-tenancy threat model:

| Strategy | Startup Latency (Typical) | Idle Host Overhead | Isolation / Uniqueness Risk | Production Exemplars |
| :--- | :--- | :--- | :--- | :--- |
| **Cold Boot (minimalist VMM + CoW rootfs)** | ~125 ms VMM+kernel boot ([Firecracker NSDI '20](https://www.usenix.org/conference/nsdi20/presentation/agache)); ~300 ms–1+ s end-to-end with guest init ([Fly.io Machines](https://fly.io/docs/machines/overview/)) | Zero active compute; CoW base image on disk | **Strongest:** Fresh kernel boot, fresh CSPRNG, unique MAC/IP, zero cross-**Sandbox** memory sharing | AWS Lambda base path ([NSDI '20](https://www.usenix.org/conference/nsdi20/presentation/agache)), Fly.io cold starts ([Fly.io](https://fly.io/docs/machines/overview/)) |
| **Warm Pool (pre-booted idle Sandboxes)** | Sub-10 ms dispatch (hand off pre-booted guest over `vsock`) | Active RAM per idle **Sandbox** (~5 MiB Firecracker VMM overhead + guest kernel/init RSS; [NSDI '20](https://www.usenix.org/conference/nsdi20/presentation/agache)) | **Strong:** Each pooled **Sandbox** has independent memory and kernel state; no KSM/template side-channels ([Kata VMCache](https://github.com/kata-containers/kata-containers/blob/main/docs/how-to/how-to-use-vm-cache.md)) | Kata Containers `VMCache` ([Kata Docs](https://github.com/kata-containers/kata-containers/blob/main/docs/how-to/how-to-use-vm-cache.md)), AWS Lambda Provisioned Concurrency ([AWS Docs](https://docs.aws.amazon.com/lambda/latest/dg/snapstart-best-practices.html)) |
| **Single-Instance Suspend/Resume** | ~100–300 ms resume from paused state ([Fly.io Suspend](https://fly.io/docs/machines/guides-examples/machine-suspend-resume/)) | Snapshot file on storage; zero active vCPU/RAM | **High:** Resuming a snapshot into a *single* successor avoids clone collisions ([Firecracker Snapshot Support](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md)) | Fly.io `auto_stop_machines = "suspend"` ([Fly.io](https://fly.io/docs/machines/guides-examples/machine-suspend-resume/)), macOS `VZVirtualMachine.saveMachineStateTo` ([Apple Docs](https://developer.apple.com/documentation/virtualization/vzvirtualmachine/savemachinestateto(url:completionhandler:))) |
| **Multi-Clone Snapshot/Restore (+ UFFD)** | ~5–45 ms resume with `MAP_PRIVATE` or `userfaultfd` lazy paging ([Firecracker Snapshot Docs](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/handling-page-faults-on-snapshot-resume.md), [E2B Infra](https://github.com/e2b-dev/infra)) | Shared base memory file + CoW dirty pages per clone | **Requires strict hardening:** Shared entropy, stale clocks, identical MAC/IP/sockets, potential read-only page side-channels ([Firecracker Random for Clones](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/random-for-clones.md), [Kata VM Templating](https://github.com/kata-containers/kata-containers/blob/main/docs/how-to/how-to-use-vm-templating.md)) | AWS Lambda SnapStart ([AWS Docs](https://docs.aws.amazon.com/lambda/latest/dg/snapstart.html)), E2B Sandboxes ([E2B](https://github.com/e2b-dev/infra)), Modal Memory Snapshots ([Modal Docs](https://modal.com/docs/guide/memory-snapshot)) |

#### Key Primary-Source Architectural Patterns

- **Firecracker minimalist VMM (AWS Lambda / Fargate):** Strips legacy PC hardware down to four core virtio/legacy devices (`virtio-blk`, `virtio-net`, serial, keyboard/vsock/balloon/rng as needed), written in Rust on top of Linux KVM, achieving ~5 MiB per-microVM memory overhead and high host packing density ([Agache et al., USENIX NSDI '20](https://www.usenix.org/conference/nsdi20/presentation/agache)).
- **Block-level demand loading for large environments:** In AWS Lambda's container-image pipeline, images up to 10 GiB are flattened into deterministic `ext4` filesystems, split into fixed **512 KiB content-addressed chunks**, cached across three tiers (host local, regional, S3), and demand-loaded over `virtio-blk` via a host agent as the guest reads blocks—yielding cold-start latencies as low as ~50 ms for the storage path without copying whole images to the host ([Brooker et al., USENIX ATC '23](https://www.usenix.org/conference/atc23/presentation/brooker)).
- **Lazy memory paging via `userfaultfd` (UFFD):** When restoring a Firecracker snapshot (`vm.state` + `vm.mem`), mapping the memory file via `MAP_PRIVATE` relies on the host page cache, whereas registering a `userfaultfd` handler delegates guest page faults to a host userspace process ([Firecracker UFFD Docs](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/handling-page-faults-on-snapshot-resume.md); [Linux Kernel Userfaultfd Docs](https://www.kernel.org/doc/html/latest/admin-guide/mm/userfaultfd.html)). Platforms like E2B pair Firecracker snapshots with a UFFD handler to stream only the accessed working-set pages from template storage on demand, tracking startup working-set size and dirty-page stalls ([E2B Infra](https://github.com/e2b-dev/infra)).
- **CoW storage overlays per Sandbox:**
  - **Linux:** Fly.io backs `containerd` with LVM2 / Linux **device-mapper thin provisioning (`dm-thin`)** so each microVM mounts an instant CoW block snapshot of the base rootfs and writes deltas to its own thin volume ([Linux Kernel `dm-thin` Docs](https://www.kernel.org/doc/html/latest/admin-guide/device-mapper/thin-provisioning.html); [Fly.io Engineering](https://fly.io/docs/machines/overview/)).
  - **macOS:** APFS `clonefile(2)` creates instant metadata-only CoW clones of a base raw disk image per **Sandbox** without duplicating blocks until written ([Apple `clonefile` Man Page](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/clonefile.2.html)). Apple's `Virtualization.framework` (macOS 14+) also supports single-VM suspend/resume via `saveMachineStateTo(url:)` / `restoreMachineStateFrom(url:)` ([Apple Docs](https://developer.apple.com/documentation/virtualization/vzvirtualmachine/restoremachinestatefrom(url:completionhandler:))).
  - **Windows:** Virtual Hard Disk v2 (**VHDX**) differencing disks back ephemeral per-**Sandbox** write layers over a read-only parent VHDX.
- **Process/App-Kernel Checkpointing (Modal / gVisor):** Modal avoids hypervisor-level snapshotting for container/GPU workloads by combining gVisor (`runsc checkpoint`/`runsc restore`) with preloaded memory page caches and NVIDIA `cuda-checkpoint`, skipping tens of thousands of Python import syscalls (e.g., ~26,000 syscalls to import `torch`) via `@modal.enter(snap=True)` ([Modal Memory Snapshots](https://modal.com/docs/guide/memory-snapshot); [gVisor Checkpoint/Restore Docs](https://gvisor.dev/docs/user_guide/checkpoint_restore/)).
- **Kata Containers Factory (`VMCache` vs. VM Templating):** Kata explicitly separates *VM Templating* (cloning a template guest via read-only shared memory, which reduces RAM usage but introduces cross-tenant side-channel risks akin to KSM) from *`VMCache`* (a gRPC daemon maintaining a warm pool of independently booted guests with zero memory sharing) ([Kata VM Templating](https://github.com/kata-containers/kata-containers/blob/main/docs/how-to/how-to-use-vm-templating.md); [Kata VMCache](https://github.com/kata-containers/kata-containers/blob/main/docs/how-to/how-to-use-vm-cache.md)).

### 1.2 Snapshot Cloning Pitfalls and Required Mitigations

Firecracker's documentation explicitly warns that booting multiple clones from a single snapshot is **insecure by default** unless the host **Runtime** and guest image jointly address four failure modes ([Firecracker Snapshot Support](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md)):

1. **Entropy, RNG, and Uniqueness Collisions:**
   - *Failure mode:* Restoring N clones from one memory image replicates the Linux kernel CSPRNG state, userspace PRNG seeds (OpenSSL, Python `random`, JVM `SecureRandom`), UUIDs, TLS session nonces, and hostnames across all N **Sandboxes** ([Firecracker Random for Clones](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/random-for-clones.md); [AWS Lambda SnapStart Uniqueness](https://docs.aws.amazon.com/lambda/latest/dg/snapstart-uniqueness.html)).
   - *Mitigations:*
     - Expose **VMGenID** (Virtual Machine Generation ID, ACPI on x86_64 / DeviceTree+ACPI on ARM64): Firecracker writes a fresh 16-byte cryptographic ID and injects an interrupt on snapshot resume, causing the Linux kernel `vmgenid` driver to immediately reseed `/dev/urandom` and `getrandom()` ([Firecracker Snapshot Support](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md); [Firecracker Random for Clones](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/random-for-clones.md)). Snapshots must be taken *after* the guest kernel finishes booting so interrupt handling is active on resume.
     - Attach **`virtio-rng`** backed by a host CSPRNG (Firecracker uses `aws-lc-rs`) so the guest can continuously draw fresh host entropy ([Firecracker Entropy Docs](https://github.com/firecracker-microvm/firecracker/blob/main/docs/entropy.md)).
     - Enforce **post-restore lifecycle hooks** (analogous to AWS SnapStart's `org.crac` / `snapshot_restore_py` `afterRestore` hooks) to reseed userspace PRNGs, rotate hostnames/IDs, and forbid generating secrets before the checkpoint ([AWS Lambda SnapStart Runtime Hooks](https://docs.aws.amazon.com/lambda/latest/dg/snapstart-runtime-hooks.html)).
2. **Clock Drift & Time Disruption:**
   - *Failure mode:* Wall-clock timestamps, TLS certificate/JWT expirations, and timers frozen in a snapshot jump forward arbitrarily on resume—sometimes by hours or days ([AWS Lambda SnapStart Best Practices](https://docs.aws.amazon.com/lambda/latest/dg/snapstart-best-practices.html)).
   - *Mitigations:*
     - Expose **`ptp_kvm`** (`/dev/ptp0`) so guest time sync (`chrony` or init agent) can step the clock directly from the host without network NTP latency ([Linux Kernel `ptp_kvm` Docs](https://www.kernel.org/doc/html/latest/virt/kvm/arm/ptp_kvm.rst)).
     - Expose the mainline Linux **VMClock** device (supported in Firecracker), which provides wall-clock synchronization and a disruption counter that signals guest userspace when a snapshot restore or migration event has occurred ([Firecracker VMClock Docs](https://github.com/firecracker-microvm/firecracker/blob/main/docs/vmclock.md)).
     - Never cache init-time timestamps for deadline or auth logic inside a snapshotted **Micro Agent** image.
3. **Network Identity & Socket State Collisions:**
   - *Failure mode:* Every clone inherits the exact guest IP, MAC address, routing table, ARP cache, and host TAP device name baked into the snapshot; additionally, any TCP connections opened prior to snapshotting become stale or collide on 4-tuples/sequence numbers ([Firecracker Network for Clones](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/network-for-clones.md); [AWS Lambda SnapStart Best Practices](https://docs.aws.amazon.com/lambda/latest/dg/snapstart-best-practices.html)).
   - *Mitigations:*
     - Close all outbound sockets in a pre-snapshot hook before freezing the template.
     - On Linux, launch each cloned Firecracker process inside its own **network namespace** (`jailer --netns`), allowing every clone to bind the same internal TAP name (`vmtap0`) and guest IP, then connect each namespace to the host via a unique `veth` pair + `nftables` DNAT/SNAT ([Firecracker Network for Clones](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/network-for-clones.md)).
     - Alternatively, terminate guest Ethernet frames in a per-**Sandbox** userspace network proxy (`gvproxy` / `smoltcp`) over `virtio-net` or `vsock`, eliminating host-level IP/TAP collisions altogether ([gVisor TAP Vsock](https://github.com/containers/gvisor-tap-vsock)).
4. **Cross-Sandbox Memory Side-Channels:**
   - *Failure mode:* Sharing read-only base memory pages across mutually untrusted tenants (e.g., `MAP_PRIVATE` over a shared memfile or Kata VM Templating) exposes page-cache timing and speculative-execution side-channels ([Kata VM Templating](https://github.com/kata-containers/kata-containers/blob/main/docs/how-to/how-to-use-vm-templating.md); [Firecracker Production Host Setup](https://github.com/firecracker-microvm/firecracker/blob/main/docs/prod-host-setup.md)).
   - *Mitigation:* Only share snapshot memory files across **Sandboxes** within the same trust boundary (or disable KSM and fall back to cold boot / warm pool for cross-tenant isolation).

---

## 2. Host-to-Guest Networking and IPC Patterns

Production **Runtime** architectures decouple **control-plane / Flow IPC** (launching the **Micro Agent** entrypoint, streaming structured payloads, health checks) from **egress IP networking** (fetching packages, calling LLM/Git APIs) and **filesystem sharing**.

### 2.1 Pattern Comparison Matrix

| Mechanism | Primary Role | Host Privileges Required | Cross-OS Support | Throughput / Latency Profile | Primary Source |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`virtio-vsock` (`AF_VSOCK`) / `AF_HYPERV`** | Control-plane IPC, **Flow** payload streaming, guest agent RPC | None (unprivileged Unix socket or framework API) | Linux (`AF_VSOCK` / UDS mux), macOS (`VZVirtioSocketDeviceConfiguration`), Windows (`AF_HYPERV`) | Very low latency; bypasses guest TCP/IP stack & firewall completely | [Firecracker Vsock](https://github.com/firecracker-microvm/firecracker/blob/main/docs/vsock.md), [Apple VZSocket](https://developer.apple.com/documentation/virtualization/vzvirtiosocketdeviceconfiguration), [Microsoft Hyper-V Sockets](https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/user-guide/make-integration-service) |
| **Kernel `TAP` + `netns` + `nftables`** | High-throughput Linux egress/ingress IP networking | `CAP_NET_ADMIN` (root or userns+netns) | Linux only | Highest throughput, lowest CPU overhead (kernel data path; no userspace TCP stack) | [Firecracker Network Setup](https://github.com/firecracker-microvm/firecracker/blob/main/docs/network-setup.md) |
| **`gvproxy` (`gvisor-tap-vsock`)** | Rootless L2/L3/L4 egress, built-in DHCP/DNS, port forwarding | None (pure userspace) | Linux, macOS, Windows (via `vsock`, Unix/TCP socket, or `hvsock`) | Moderate throughput (Go + gVisor `netstack` packet parsing in userspace); VPN/firewall resilient | [containers/gvisor-tap-vsock](https://github.com/containers/gvisor-tap-vsock) |
| **`passt` / `pasta`** | Rootless Linux VM/container networking without full TCP stack | None (pure userspace) | Linux | Higher throughput & lower memory than `slirp4netns`; zero dynamic alloc in hot path; native IPv6 | [passt.top](https://passt.top/passt/about/) |
| **`slirp4netns`** | Legacy rootless Linux TAP-to-userspace NAT | None (userns + TAP fd) | Linux | Lowest throughput (kernel→TAP→userspace `libslirp` TCP/IP→host socket) | [passt.top](https://passt.top/passt/about/) |
| **`libkrun` TSI (Transparent Socket Impersonation)** | Zero-config host network sharing via intercepted guest syscalls over `vsock` | None (inherits host VMM network rights) | Linux, macOS (`libkrun`) | Very low overhead (no L2/L3 framing); `AF_INET`/`AF_INET6` streams only (no raw sockets); weaker network egress policy isolation | [containers/libkrun](https://github.com/containers/libkrun) |
| **`smoltcp` (embedded Rust TCP/IP stack)** | Custom in-process userspace switch/proxy inside a Rust **Runtime** | None | Linux, macOS, Windows | Event-driven, `no_std`-capable Rust stack; enables custom L4/L7 policy & byte metering in-process | [smoltcp-rs/smoltcp](https://github.com/smoltcp-rs/smoltcp) |
| **Apple `VZNATNetworkDeviceAttachment` vs. `VZFileHandleNetworkDeviceAttachment`** | Native macOS VM networking vs. custom userspace socketpair | None for NAT/FileHandle (bridged requires `com.apple.vm.networking`) | macOS only | `VZNAT` is turnkey but opaque; `VZFileHandle` passes raw `SOCK_DGRAM` frames to userspace (`gvproxy`/`smoltcp`) for metering & firewalling | [Apple VZNAT](https://developer.apple.com/documentation/virtualization/vznatnetworkdeviceattachment), [Apple VZFileHandle](https://developer.apple.com/documentation/virtualization/vzfilehandlenetworkdeviceattachment) |
| **`virtio-fs` (`virtiofsd` / `VZVirtioFileSystemDeviceConfiguration`)** | Shared host-to-guest workspace directories | Unprivileged (sandboxed `virtiofsd`) or native macOS framework | Linux (Cloud Hypervisor, `libkrun`, Kata — **not** Firecracker), macOS (`Virtualization.framework`) | High-performance POSIX file sharing; **not** included in VM snapshots (risk of host/guest cache divergence on rollback) | [virtio-fs/virtiofsd](https://gitlab.com/virtio-fs/virtiofsd), [Cloud Hypervisor FS](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/main/docs/fs.md), [Apple VZVirtioFS](https://developer.apple.com/documentation/virtualization/vzvirtiofilesystemdeviceconfiguration) |

### 2.2 Detailed Engineering Notes

- **Firecracker's `AF_VSOCK` multiplexing avoids host `vhost-vsock` kernel code:** Firecracker translates guest `AF_VSOCK` streams directly onto a host Unix domain socket (`uds_path`) using a lightweight text handshake (`CONNECT <port>\n` from host to guest; listening on `<uds_path>_<port>` for guest-to-host) ([Firecracker Vsock Docs](https://github.com/firecracker-microvm/firecracker/blob/main/docs/vsock.md)). This lets a **Runtime** speak gRPC or framed JSON directly to a tiny guest init daemon inside the **Sandbox** even when the **Sandbox** has **zero IP network interfaces** (ideal for air-gapped **Micro Agents**).
- **Why Firecracker deliberately omits `virtio-fs`:** Firecracker maintainers rejected native `virtio-fs` because FUSE control planes and DAX mapping (`SetupMapping`/`RemoveMapping`) significantly expand the VMM attack surface and stateful memory footprint ([Firecracker GitHub Design Discussions](https://github.com/firecracker-microvm/firecracker/blob/main/docs/design.md)). When using Firecracker, workspaces are delivered via CoW `virtio-blk` images, synced over `vsock`, or mounted via in-guest filesystems; when using Cloud Hypervisor, `libkrun`, or Apple `Virtualization.framework`, `virtio-fs` (`virtiofsd --cache=never` on Linux to bound host page cache) is a first-class option—with the caveat that host directories live outside VM snapshots and must be coordinated across restores ([Cloud Hypervisor FS Docs](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/main/docs/fs.md); [virtiofsd Migration Docs](https://gitlab.com/virtio-fs/virtiofsd)).
- **Userspace networking as the cross-platform policy enforcement point:** Because `gvproxy` (gVisor `netstack` in Go) or an embedded `smoltcp` proxy (in Rust) terminates every guest TCP/UDP/DNS packet inside the **Runtime**'s userspace, it simultaneously provides (1) rootless operation across Linux/macOS/Windows, (2) per-**Sandbox** domain/IP egress allowlisting (critical for coding **Micro Agents**), (3) transparent corporate VPN compatibility, and (4) exact per-**Sandbox** rx/tx byte counters without root privileges ([containers/gvisor-tap-vsock](https://github.com/containers/gvisor-tap-vsock); [smoltcp](https://github.com/smoltcp-rs/smoltcp)).

---

## 3. Accurate Host-OS Resource Accounting per Sandbox

To report operational metrics and enforce per-**Micro Agent** quotas across Linux, macOS, and Windows, the **Runtime** must measure **host-side** resource consumption (untrusted guest metrics cannot be trusted for billing, quotas, or runaway detection).

### 3.1 Cross-Platform Resource Accounting Matrix

| Metric | Linux (Primary / Production) | macOS (Apple Silicon / Intel) | Windows (Win32 + WHP / HCS) |
| :--- | :--- | :--- | :--- |
| **CPU Time & Throttling** | `cgroups v2` `cpu.stat` (`usage_usec`, `user_usec`, `system_usec`, `nr_throttled`, `throttled_usec`) ([Kernel cgroup-v2](https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html)) | `proc_pid_rusage(pid, RUSAGE_INFO_V6)` (`ri_user_time`, `ri_system_time`) on VMM/XPC PID ([Apple `sys/resource.h`](https://opensource.apple.com/source/xnu/xnu-7195.81.3/bsd/sys/resource.h.auto.html)) | `QueryInformationJobObject(JobObjectBasicAndIoAccountingInformation)` (`TotalUserTime`, `TotalKernelTime`) ([MS Learn](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_and_io_accounting_information)) + WHP `WHvGetVirtualProcessorCounters(WHvProcessorCounterSetRuntime)` ([MS Learn](https://learn.microsoft.com/en-us/virtualization/api/hypervisor-platform/funcs/whvgetvirtualprocessorcounters)) |
| **Memory (Current & Peak)** | `cgroups v2` `memory.current`, `memory.peak` (resettable), `memory.stat`; `/proc/<pid>/smaps_rollup` (`Pss_Anon`, `Pss_File`, `Pss_Shmem`) for shared-snapshot attribution ([Kernel cgroup-v2](https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html); [Kernel proc.rst](https://www.kernel.org/doc/html/latest/filesystems/proc.html)) | `proc_pid_rusage` `ri_phys_footprint` (true physical + compressed footprint; matches Activity Monitor, avoids inflated virtual `memorySize` reservations) ([Apple XNU `rusage_info_v6`](https://opensource.apple.com/source/xnu/xnu-7195.81.3/bsd/sys/resource.h.auto.html)) | `QueryInformationJobObject(JobObjectExtendedLimitInformation)` (`PeakProcessMemoryUsed`, `PeakJobMemoryUsed`) ([MS Learn](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_extended_limit_information)); HCS `HcsGetComputeSystemProperties` JSON stats ([MS Learn](https://learn.microsoft.com/en-us/virtualization/api/hcs/reference/hcsgetcomputesystemproperties)) |
| **Disk I/O** | `cgroups v2` `io.stat` (`rbytes`, `wbytes`, `rios`, `wios`, `dbytes`, `dios` per `major:minor`); fallback `/proc/<pid>/io` ([Kernel cgroup-v2](https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html)) | `proc_pid_rusage` `ri_diskio_bytesread`, `ri_diskio_byteswritten` ([Apple XNU `rusage_info_v6`](https://opensource.apple.com/source/xnu/xnu-7195.81.3/bsd/sys/resource.h.auto.html)) | `JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION.IoInfo` (`IO_COUNTERS`: `ReadTransferCount`, `WriteTransferCount`, `ReadOperationCount`, `WriteOperationCount`) ([MS Learn](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_and_io_accounting_information)) |
| **Network I/O** | Kernel TAP: `/sys/class/net/<tap>/statistics/{rx,tx}_{bytes,packets}` ([Kernel sysfs ABI](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/Documentation/ABI/testing/sysfs-class-net-statistics)) or Firecracker `metrics` FIFO (`net.rx_bytes_count`, `net.tx_bytes_count`) ([Firecracker Metrics](https://github.com/firecracker-microvm/firecracker/blob/main/docs/metrics.md)) | **Userspace proxy counters** via `VZFileHandleNetworkDeviceAttachment` (`gvproxy`/`smoltcp`); `VZNATNetworkDeviceAttachment` does not expose per-VM byte counters ([Apple VZFileHandle](https://developer.apple.com/documentation/virtualization/vzfilehandlenetworkdeviceattachment)) | **Userspace proxy counters** (`gvproxy`/`smoltcp`) or HCS network stats; Job Object `JOBOBJECT_NET_RATE_CONTROL_INFORMATION` caps egress bandwidth (`MaxBandwidth`) ([MS Learn](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_net_rate_control_information)) |
| **Contention / Stall Signals** | PSI (`cpu.pressure`, `memory.pressure`, `io.pressure` — `some` & `full`) + `memory.events` (`high`, `max`, `oom`, `oom_kill`) ([Kernel PSI](https://www.kernel.org/doc/html/latest/accounting/psi.html)) | No per-cgroup PSI; monitor host `memorystatus` / VM exit rates | WHP `WHvProcessorCounterSetIntercepts` & `WHvProcessorCounterSetEvents` (page faults, intercepts) ([MS Learn](https://learn.microsoft.com/en-us/virtualization/api/hypervisor-platform/funcs/whvgetvirtualprocessorcounters)) |

### 3.2 Platform-Specific Accounting Gotchas

- **Linux (`cgroups v2` + `procfs` + Firecracker):**
  - Place every **Sandbox** VMM process (plus any dedicated sidecar helper such as `virtiofsd` or `gvproxy`) in a dedicated leaf cgroup (e.g., `micro-agents.slice/sandbox-<id>.scope`). Firecracker's `jailer` supports cgroups v2 directly via `--cgroup-version 2 --parent-cgroup ... --cgroup <file>=<value>` ([Firecracker Jailer Docs](https://github.com/firecracker-microvm/firecracker/blob/main/docs/jailer.md)).
  - **Shared snapshot RAM attribution:** When multiple **Sandboxes** map a common snapshot file with `MAP_PRIVATE`, `memory.current` charges shared file-backed pages to the first touching cgroup or splits via kernel accounting; reading `/proc/<pid>/smaps_rollup` gives exact pre-aggregated `Pss_Anon`, `Pss_File`, and `Pss_Shmem` without the O(VMAs) parsing cost of `/proc/<pid>/smaps` ([Linux Kernel `proc.rst`](https://www.kernel.org/doc/html/latest/filesystems/proc.html)).
  - **Firecracker internal telemetry:** Firecracker exports JSON metrics (including virtio block/net byte/packet counts and rate-limiter drops) to a host-read named pipe (FIFO) configured via `PUT /metrics` or `--metrics-path` ([Firecracker Metrics Docs](https://github.com/firecracker-microvm/firecracker/blob/main/docs/metrics.md)). Because FIFOs block writers if unread, the **Runtime** must continuously drain the pipe.
  - **PSI for burst admission control:** Reading host/parent-cgroup Pressure Stall Information (`some`/`full` in `cpu.pressure`, `memory.pressure`, `io.pressure`) tells the **Runtime** scheduler when the host is thrashing so it can shed or queue new **Trigger** bursts before latency collapses ([Linux Kernel PSI Docs](https://www.kernel.org/doc/html/latest/accounting/psi.html)).
- **macOS (`Virtualization.framework` vs. `Hypervisor.framework`):**
  - Standard POSIX `getrusage()` leaves most I/O and memory fields unpopulated on macOS; `proc_pid_rusage(pid, RUSAGE_INFO_V6, &info)` from `<libproc.h>` is required for accurate `ri_phys_footprint` and `ri_diskio_bytesread`/`ri_diskio_byteswritten`.
  - **Process topology caveat:** `Virtualization.framework` runs each VM's hypervisor execution inside a system-spawned XPC helper process (`com.apple.Virtualization.VirtualMachine`) whereas `Hypervisor.framework` (used by `libkrun`) runs vCPU threads in-process inside the **Sandbox** worker process spawned by the **Runtime**. Spawning one dedicated child VMM process per **Sandbox** (whether wrapping `libkrun` or a single `VZVirtualMachine`) gives clean 1:1 PID-to-**Sandbox** accounting and crash isolation.
  - **Memory caveat:** Guest RAM configured via `VZVirtualMachineConfiguration.memorySize` reserves virtual address space upfront, but macOS backs pages lazily and compresses cold pages; `ri_phys_footprint` reflects true physical+compressed pressure rather than virtual size ([Apple `VZVirtualMachineConfiguration`](https://developer.apple.com/documentation/virtualization/vzvirtualmachineconfiguration/3656715-memorysize)).
- **Windows (Job Objects + WHP / HCS):**
  - Every **Sandbox** VMM process (and its per-**Sandbox** helpers) should be assigned to a dedicated Win32 Job Object. `JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION` cumulatively tracks CPU time and `IO_COUNTERS` for **all processes currently or previously associated with the job**, ensuring short-lived child helpers cannot escape accounting ([MS Learn](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_and_io_accounting_information)).
  - `JOBOBJECT_CPU_RATE_CONTROL_INFORMATION` (`JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP` or `WEIGHT_BASED`) enforces hard CPU ceilings per **Sandbox**, and `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` enforces `JobMemoryLimit` ([MS Learn CPU Rate](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_cpu_rate_control_information); [MS Learn Extended Limit](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_extended_limit_information)).
  - When running a custom WHP-based VMM (`WinHvPlatform.dll`), `WHvGetVirtualProcessorCounters` complements Job Object CPU time by breaking down `WHvProcessorCounterSetRuntime` (guest vs. hypervisor 100 ns ticks) and VM exit causes (`WHvProcessorCounterSetIntercepts`) ([MS Learn WHP](https://learn.microsoft.com/en-us/virtualization/api/hypervisor-platform/funcs/whvgetvirtualprocessorcounters)).

---

## 4. Failure Detection, Timeout Enforcement, and Leak-Free Cleanup

Ephemeral coding **Sandboxes** frequently encounter runaway builds, fork bombs, OOMs, hung network calls, and sudden **Runtime** restarts. Production platforms treat cleanup as a kernel-guaranteed invariant rather than a best-effort teardown sequence.

### 4.1 Failure & Hang Detection

1. **Race-free host VMM process monitoring:**
   - **Linux:** Open a process file descriptor with `pidfd_open(2)` (or `clone3` with `CLONE_PIDFD`) and monitor it in the **Runtime**'s `epoll` loop, reaping with `waitid(P_PIDFD, pidfd, ...)`. This eliminates PID-recycling races where a kill signal could hit an unrelated process ([Linux `pidfd_open(2)` Man Page](https://man7.org/linux/man-pages/man2/pidfd_open.2.html)).
   - **Linux OOM attribution:** Enable `memory.oom.group = 1` on the **Sandbox** cgroup and poll `memory.events` (via `inotify`/`poll`) to distinguish guest/VMM OOM kills (`oom_kill` / `oom_group_kill`) from normal exits ([Kernel cgroup-v2](https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html)).
   - **macOS:** Register a `DISPATCH_SOURCE_TYPE_PROC` (`DISPATCH_PROC_EXIT`) or `kqueue` `EVFILT_PROC` (`NOTE_EXIT`) watcher on each **Sandbox** child PID ([Apple `DISPATCH_SOURCE_TYPE_PROC`](https://developer.apple.com/documentation/dispatch/dispatch_source_type_proc)).
   - **Windows:** Associate an I/O Completion Port with the **Sandbox** Job Object via `SetInformationJobObject(..., JobObjectAssociateCompletionPortInformation, ...)`. The kernel asynchronously posts `JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO` when all processes exit, `JOB_OBJECT_MSG_JOB_MEMORY_LIMIT` on memory exhaustion, and `JOB_OBJECT_MSG_END_OF_JOB_TIME` on CPU-time exhaustion ([MS Learn `JOBOBJECT_ASSOCIATE_COMPLETION_PORT`](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_associate_completion_port)).
2. **Guest liveness & hang detection:**
   - A VMM process can stay alive while the guest kernel has panicked or the **Micro Agent** is deadlocked. Run a lightweight **vsock** heartbeat/RPC channel between the **Runtime** and the guest init daemon:
     - **Boot readiness timeout:** Fail fast if the guest init does not send a `READY` frame over `vsock` within a tight bound (e.g., 2–5 s for cold boot, <500 ms for snapshot resume).
     - **Execution & idle timeouts:** Enforce both a hard wall-clock **Flow** deadline and an optional heartbeat/output-inactivity watchdog in the **Runtime** (never inside the untrusted guest).

### 4.2 Timeout & Resource Quota Enforcement

- **Layered enforcement:**
  1. *Soft stop (graceful):* Send a cancellation RPC over `vsock` (or ACPI/Ctrl+Alt+Del via Firecracker `SendCtrlAltDel`) with a short grace window (e.g., 1–3 s) so the **Micro Agent** can flush structured outputs/artifacts.
  2. *Hard kill (deterministic):*
     - **Linux:** Write `1` to `<sandbox-cgroup>/cgroup.kill` (Linux 5.14+), which atomically delivers `SIGKILL` to every process and thread in the cgroup subtree and is race-free against concurrent `fork()` ([Kernel cgroup-v2](https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html)).
     - **Windows:** Call `TerminateJobObject(hJob, exitCode)` or close the last handle with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
     - **macOS:** Send `SIGKILL` to the **Sandbox** process group (`killpg`) after cancelling `VZVirtualMachine.stop()`.
- **I/O and network rate limiting:** To prevent a single noisy **Sandbox** from starving sibling **Sandboxes** on the same host, apply Firecracker's built-in token-bucket rate limiters on `virtio-blk` and `virtio-net` ([Firecracker NSDI '20](https://www.usenix.org/conference/nsdi20/presentation/agache)), Linux cgroup `io.max` / `cpu.max`, or Windows `JOBOBJECT_CPU_RATE_CONTROL_INFORMATION` / `JOBOBJECT_NET_RATE_CONTROL_INFORMATION`.
- **Syscall sandboxing of the VMM itself:** Follow Firecracker's model of applying per-thread (`vmm`, `api`, `vcpu`) default-deny `seccomp-bpf` filters compiled ahead of time (`seccompiler`) and launching inside a `chroot` with dropped capabilities via `jailer` ([Firecracker Seccomp Docs](https://github.com/firecracker-microvm/firecracker/blob/main/docs/seccomp.md); [Firecracker Jailer Docs](https://github.com/firecracker-microvm/firecracker/blob/main/docs/jailer.md)).

### 4.3 Leak-Free Cleanup of Processes, Overlays, and Network Devices

Every host resource allocated for a **Sandbox** should fall into one of two categories: **kernel auto-reaped on handle/process death** (preferred) or **tracked in a single per-Sandbox directory/registry swept on teardown and Runtime startup**:

| Resource Type | Kernel Auto-Reap Mechanism (Survives `SIGKILL` of Runtime) | Explicit Teardown + Startup Sweep |
| :--- | :--- | :--- |
| **VMM & helper processes** | **Linux:** `PR_SET_PDEATHSIG(SIGKILL)` on child creation (mind thread-death semantics: spawn from a dedicated supervisor thread or pair with cgroup; [`prctl(2)`](https://man7.org/linux/man-pages/man2/prctl.2.html)) + `cgroup.kill` on teardown.<br>**Windows:** `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (`0x2000`) automatically terminates the entire job tree if the **Runtime** crashes and its job handle closes ([MS Learn](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_limit_information)).<br>**macOS:** Parent-pipe EOF monitor in a tiny child shim (exit immediately on parent fd EOF) + `VZVirtualMachine` XPC teardown. | On **Runtime** startup, scan `micro-agents.slice/sandbox-*` cgroups and write `1` to `cgroup.kill`, then `rmdir` empty cgroups. |
| **Network devices & rules** | **Linux kernel TAP:** Open `/dev/net/tun` with `IFF_TAP` and **do NOT set `TUNSETPERSIST`**; the kernel destroys the TAP interface and its routes automatically as soon as the fd closes ([Linux Kernel `tuntap.txt`](https://www.kernel.org/doc/html/latest/networking/tuntap.html)).<br>**Linux `CLONE_NEWNET`:** Avoid bind-mounting netns files in `/var/run/netns` when possible; an unmounted network namespace (held only by open fds/processes) is automatically destroyed by the kernel—along with all inner TAPs, `veth` pairs, and `nftables` rules—when the last process/fd exits ([`clone(2)`](https://man7.org/linux/man-pages/man2/clone.2.html)).<br>**Userspace (`gvproxy`/`smoltcp`):** Lives in process memory/sockets; automatically released on process exit. | If bind-mounted netns or host-side `nftables` rules are used, tag all host rules in a dedicated `micro-agents` table/set keyed by **Sandbox** ID and flush stale entries on startup. |
| **CoW storage overlays & chroot dirs** | None (block devices and files persist across crashes). | Place all per-**Sandbox** files (jailer chroot, `vsock` UDS, API socket, metrics FIFO, APFS `clonefile` disk, VHDX diff disk) under a deterministic run directory `<state_dir>/sandboxes/<sandbox_id>/`. On teardown: unmount/remove `dm-thin` snapshot (`dmsetup remove` + thin pool delete) or delete sparse/cloned disk file, unlink sockets, and `rm -rf` the directory. On **Runtime** boot, reconcile `<state_dir>/sandboxes/` and any `dm-thin` volumes prefixed `ma-sbx-*` against active **Sandboxes** and purge orphans. |

---

## 5. Architectural Recommendations for `micro-agents`

Mapping these primary-source findings onto `micro-agents`' domain architecture (**Runtime**, **Sandbox**, **Micro Agent**, **Trigger**, **Flow**):

1. **Adopt a two-phase burst scheduling roadmap in the Runtime:**
   - **Phase 1 (Default & Cross-Platform):** Cold boot with instant CoW rootfs clones (`dm-thin` on Linux, APFS `clonefile` on macOS, VHDX differencing disks on Windows) plus an optional bounded **Warm Pool** of pre-booted idle **Sandboxes** per popular **Micro Agent** base image (Kata `VMCache` pattern: zero shared-memory side-channels, sub-10 ms dispatch on **Trigger** burst).
   - **Phase 2 (Linux Burst Optimization):** Add Firecracker snapshot/restore with `userfaultfd` lazy paging for heavy **Micro Agent** images (large toolchains/dependencies), gated on mandatory `VMGenID` + `virtio-rng` + `VMClock` + per-**Sandbox** `CLONE_NEWNET` isolation and pre-snapshot/post-restore hooks in the guest init agent.
2. **Standardize host↔guest IPC on `vsock` / `AF_HYPERV`:**
   - Every **Sandbox** boots a minimal guest init daemon that connects to the **Runtime** over `virtio-vsock` (Linux/macOS) or `AF_HYPERV` (Windows). All **Flow** inputs, outputs, cancellation signals, and liveness heartbeats travel over this channel—enabling zero-network (fully offline) **Sandboxes** by default when a **Micro Agent** policy forbids egress.
3. **Use userspace networking (`smoltcp` / `gvproxy`) as the portable egress layer, with Linux TAP+`netns` as an optional high-throughput backend:**
   - Routing egress through an in-process Rust `smoltcp` or `gvproxy` proxy gives identical rootless behavior, domain/IP egress policy enforcement, and exact rx/tx byte accounting across Linux, macOS (`VZFileHandleNetworkDeviceAttachment`), and Windows.
4. **Implement an OS-abstracted `SandboxGuard` resource & lifecycle trait in the Runtime:**
   - **Linux backend:** `pidfd_open` + dedicated `cgroup v2` leaf (`cpu.stat`, `memory.current`/`peak`, `io.stat`, `memory.events`, `cgroup.kill`, `memory.oom.group=1`) + `CLONE_NEWNET` + non-persistent TAP + PSI admission control.
   - **macOS backend:** One dedicated child VMM process per **Sandbox** + `DISPATCH_SOURCE_TYPE_PROC` + `proc_pid_rusage(RUSAGE_INFO_V6)` + APFS `clonefile` + userspace net proxy counters.
   - **Windows backend:** One Win32 Job Object per **Sandbox** (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `JOBOBJECT_ASSOCIATE_COMPLETION_PORT`, `QueryInformationJobObject` basic/IO/extended limit info, CPU/Net rate controls) + WHP counters (if custom VMM) + VHDX differencing disks + userspace net proxy counters.
   - **Startup reconciler:** Every **Runtime** start sweeps orphaned `<state_dir>/sandboxes/*` directories, stale `dm-thin` devices, and leftover cgroups before accepting new **Triggers**.

---

## 6. Primary Sources Index

- **Firecracker & AWS Lambda:**
  - Agache et al., *"Firecracker: Lightweight Virtualization for Serverless Applications"*, USENIX NSDI '20: https://www.usenix.org/conference/nsdi20/presentation/agache
  - Brooker et al., *"On-demand Container Loading in AWS Lambda"*, USENIX ATC '23: https://www.usenix.org/conference/atc23/presentation/brooker
  - Firecracker Documentation — Snapshot Support: https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md
  - Firecracker Documentation — Randomness for Clones (`VMGenID`): https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/random-for-clones.md
  - Firecracker Documentation — Network for Clones: https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/network-for-clones.md
  - Firecracker Documentation — Handling Page Faults on Snapshot Resume (`userfaultfd`): https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/handling-page-faults-on-snapshot-resume.md
  - Firecracker Documentation — Entropy (`virtio-rng`), VMClock, Vsock, Network Setup, Jailer, Metrics, Ballooning, Seccomp, Prod Host Setup:
    - https://github.com/firecracker-microvm/firecracker/blob/main/docs/entropy.md
    - https://github.com/firecracker-microvm/firecracker/blob/main/docs/vmclock.md
    - https://github.com/firecracker-microvm/firecracker/blob/main/docs/vsock.md
    - https://github.com/firecracker-microvm/firecracker/blob/main/docs/network-setup.md
    - https://github.com/firecracker-microvm/firecracker/blob/main/docs/jailer.md
    - https://github.com/firecracker-microvm/firecracker/blob/main/docs/metrics.md
    - https://github.com/firecracker-microvm/firecracker/blob/main/docs/ballooning.md
    - https://github.com/firecracker-microvm/firecracker/blob/main/docs/seccomp.md
    - https://github.com/firecracker-microvm/firecracker/blob/main/docs/prod-host-setup.md
  - AWS Lambda SnapStart Docs (Uniqueness, Runtime Hooks, Best Practices):
    - https://docs.aws.amazon.com/lambda/latest/dg/snapstart.html
    - https://docs.aws.amazon.com/lambda/latest/dg/snapstart-uniqueness.html
    - https://docs.aws.amazon.com/lambda/latest/dg/snapstart-runtime-hooks.html
    - https://docs.aws.amazon.com/lambda/latest/dg/snapstart-best-practices.html
- **Production MicroVM & Sandbox Platforms:**
  - Fly.io Machines Overview & Suspend/Resume: https://fly.io/docs/machines/overview/ | https://fly.io/docs/machines/guides-examples/machine-suspend-resume/
  - E2B Infrastructure Repository (Firecracker + UFFD): https://github.com/e2b-dev/infra
  - Modal Memory Snapshots Guide: https://modal.com/docs/guide/memory-snapshot
  - gVisor Checkpoint & Restore Guide: https://gvisor.dev/docs/user_guide/checkpoint_restore/
  - Kata Containers — VM Templating & VMCache: https://github.com/kata-containers/kata-containers/blob/main/docs/how-to/how-to-use-vm-templating.md | https://github.com/kata-containers/kata-containers/blob/main/docs/how-to/how-to-use-vm-cache.md
  - Cloud Hypervisor — Snapshot/Restore & `virtio-fs`: https://github.com/cloud-hypervisor/cloud-hypervisor/blob/main/docs/snapshot_restore.md | https://github.com/cloud-hypervisor/cloud-hypervisor/blob/main/docs/fs.md
- **Networking & Filesystem Sharing:**
  - `containers/libkrun` (TSI, `virtio-fs`, `gvproxy`): https://github.com/containers/libkrun
  - `containers/gvisor-tap-vsock` (`gvproxy`): https://github.com/containers/gvisor-tap-vsock
  - `passt` / `pasta` Project Documentation: https://passt.top/passt/about/
  - `smoltcp` Rust TCP/IP Stack: https://github.com/smoltcp-rs/smoltcp
  - `virtio-fs/virtiofsd`: https://gitlab.com/virtio-fs/virtiofsd
- **Linux Kernel & Syscall Documentation:**
  - Control Group v2 (`cgroup-v2.rst`): https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html
  - Pressure Stall Information (`psi.rst`): https://www.kernel.org/doc/html/latest/accounting/psi.html
  - Userfaultfd (`userfaultfd.rst`): https://www.kernel.org/doc/html/latest/admin-guide/mm/userfaultfd.html
  - Device Mapper Thin Provisioning (`thin-provisioning.rst`): https://www.kernel.org/doc/html/latest/admin-guide/device-mapper/thin-provisioning.html
  - Universal TUN/TAP Driver (`tuntap.txt`): https://www.kernel.org/doc/html/latest/networking/tuntap.html
  - `/proc` Filesystem (`proc.rst` — `smaps_rollup`): https://www.kernel.org/doc/html/latest/filesystems/proc.html
  - Sysfs Network Statistics ABI: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/Documentation/ABI/testing/sysfs-class-net-statistics
  - `ptp_kvm` Documentation: https://www.kernel.org/doc/html/latest/virt/kvm/arm/ptp_kvm.rst
  - Linux Man Pages (`pidfd_open(2)`, `prctl(2)`, `clone(2)`): https://man7.org/linux/man-pages/man2/pidfd_open.2.html | https://man7.org/linux/man-pages/man2/prctl.2.html | https://man7.org/linux/man-pages/man2/clone.2.html
- **macOS (Apple Developer Documentation):**
  - Virtualization Framework: https://developer.apple.com/documentation/virtualization
  - `VZVirtualMachine` Save/Restore: https://developer.apple.com/documentation/virtualization/vzvirtualmachine/savemachinestateto(url:completionhandler:) | https://developer.apple.com/documentation/virtualization/vzvirtualmachine/restoremachinestatefrom(url:completionhandler:)
  - Network, Socket, and Filesystem Devices: https://developer.apple.com/documentation/virtualization/vznatnetworkdeviceattachment | https://developer.apple.com/documentation/virtualization/vzfilehandlenetworkdeviceattachment | https://developer.apple.com/documentation/virtualization/vzvirtiosocketdeviceconfiguration | https://developer.apple.com/documentation/virtualization/vzvirtiofilesystemdeviceconfiguration
  - `DISPATCH_SOURCE_TYPE_PROC`: https://developer.apple.com/documentation/dispatch/dispatch_source_type_proc
  - `clonefile(2)` & XNU `rusage_info_v6`: https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/clonefile.2.html | https://opensource.apple.com/source/xnu/xnu-7195.81.3/bsd/sys/resource.h.auto.html
- **Windows (Microsoft Learn):**
  - Win32 Job Objects Accounting, Limits, Completion Ports, CPU/Net Rate Control:
    - https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-queryinformationjobobject
    - https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_and_io_accounting_information
    - https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_extended_limit_information
    - https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_limit_information
    - https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_associate_completion_port
    - https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_cpu_rate_control_information
    - https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_net_rate_control_information
  - Windows Hypervisor Platform (`WHvGetVirtualProcessorCounters`), HCS (`HcsGetComputeSystemProperties`), and Hyper-V Sockets (`AF_HYPERV`):
    - https://learn.microsoft.com/en-us/virtualization/api/hypervisor-platform/funcs/whvgetvirtualprocessorcounters
    - https://learn.microsoft.com/en-us/virtualization/api/hcs/reference/hcsgetcomputesystemproperties
    - https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/user-guide/make-integration-service
