# THROWAWAY PROTOTYPE — Firecracker Sandbox Boot & `virtio-vsock` Guest Supervisor in WSL 2

> **Throwaway prototype** built to resolve [Prototype Firecracker Sandbox boot and vsock guest agent in WSL 2](https://github.com/moige01/micro-agents/issues/12). Do **not** merge into `main`.

## What this validates

Matches the ADR-0003 / ADR-0004 V1 Sandbox architecture on Windows 11 WSL 2 nested `/dev/kvm` (`kvm_amd`):

1. **Nested KVM enablement**: loading `kvm_amd` inside WSL 2 (`6.6.x-microsoft-standard-WSL2`) and running Firecracker with default seccomp enabled.
2. **ADR-0004 guest boot path**: stock Firecracker `vmlinux-6.1.155` + `initramfs.cpio.gz` containing a static musl Rust PID 1 (`guest-supervisor`) that mounts a read-only `ext4` rootfs (`/dev/vda`) and ephemeral `ext4` scratch disk (`/dev/vdb`) via `overlayfs`.
3. **Bidirectional `virtio-vsock` over Firecracker UDS muxing**:
   - Guest → Host (`vsock.sock_5000`): guest-initiated `Ready` handshake + length-prefixed CBOR (`proto-wire`) command execution and shutdown.
   - Host → Guest (`vsock.sock` with `CONNECT 5001\n` → `OK <local_port>\n`): bidirectional `PING`/`PONG` probe.
4. **Rootless execution + clean teardown**: runs guest command chrooted into the merged `overlayfs` root as `uid=1000, gid=1000`, verifies `/etc` tamper is blocked while `/tmp` is writable, samples Firecracker `VmRSS`/`RssAnon`/`PSS`, and verifies clean `exit_code=0` teardown.

## One-command run (inside WSL 2)

```sh
sh ./run-proto.sh
```

Override defaults with `ITERATIONS=20 MEM_MIB=256 VCPUS=2 sh ./run-proto.sh --verbose`.
