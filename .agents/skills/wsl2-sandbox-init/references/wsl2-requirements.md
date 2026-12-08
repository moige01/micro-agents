# WSL2 Requirements for `micro-agents` (`ma-sandbox`)

Host and guest prerequisites verified by `micro-agents doctor` (`crates/ma-cli/src/cli/doctor.rs`) and `build-agent-rootfs`.

## Why Native ext4 Matters (`runtime_dir_drvfs`)

`micro-agents doctor` rejects any `runtime_dir` located on Windows DrvFs (`/mnt/<drive>/...`) because SQLite WAL locking, Unix domain sockets, and Firecracker block images require native Linux ext4 semantics.
- Provisioning creates `/var/lib/micro-agents` on the `ma-sandbox` ext4 VHDX owned by `dev:dev`.
- Provisioning performs a local `git clone --no-hardlinks` from the Windows host repository (`/mnt/<drive>/...`) into `~/src/micro-agents` on native ext4 and registers the host repo path in git `safe.directory`. This avoids remote SSH/HTTPS cloning, gives a clean Linux LF checkout without Windows build artifacts, and keeps `origin` pointed at the local host repository.

## Compiled `micro-agents` Binary

- Default provisioning compiles `crates/ma-cli` (`cargo build --release -p ma-cli`) inside `~/src/micro-agents` and installs the binary at `/usr/local/bin/micro-agents` (`0755`), so `wsl -d ma-sandbox -- micro-agents ...` works in both login and non-login shells.
- `dashboard/dist` is committed to the repository, so the default `embed-ui` feature compiles without Node.js. If `dashboard/dist` is absent, provisioning falls back to `--no-default-features` (headless) with a warning.
- Incremental rebuilds after committing changes on Windows reuse the local `origin` and Cargo cache:
  ```bash
  cd ~/src/micro-agents && git pull --ff-only && cargo build --release -p ma-cli && sudo install -m 0755 target/release/micro-agents /usr/local/bin/micro-agents
  ```

## Guest/VMM Assets & `assets.json`

Unless `-SkipAssets` is passed, provisioning stages the Linux guest/VMM assets in `~/assets/`, writes a pinned `AssetManifest` at `~/assets/assets.json`, and installs/verifies them into `/var/lib/micro-agents/assets/` via `micro-agents init --runtime-dir /var/lib/micro-agents --platform linux --assets-manifest ~/assets/assets.json`:

| Asset | Source | Executable |
| :--- | :--- | :--- |
| `firecracker` | Official Firecracker release tarball (`-FirecrackerVersion`) | `true` |
| `jailer` | Official Firecracker release tarball (`-FirecrackerVersion`) | `true` |
| `vmlinux` | Firecracker CI kernel (`vmlinux-6.1.102`, override with `-KernelUrl`) | `false` |
| `initramfs.cpio.gz` | Built from static musl `guest-supervisor` (`/init`) + `ma-consult` (`/opt/micro-agents/bin/ma-consult`) | `false` |

- `micro-agents init` verifies every SHA-256 digest in `~/assets/assets.json` and writes `/var/lib/micro-agents/assets/checksums.json`, so `micro-agents --runtime-dir /var/lib/micro-agents doctor` passes the `assets.checksums` check immediately.
- When `-SkipBuild` or `-SkipRust` is used, `initramfs.cpio.gz` is omitted from `~/assets/assets.json`; when `-SkipFirecracker` is used, `firecracker`, `jailer`, and `vmlinux` are omitted.

## Enabling `/dev/kvm` (Nested Virtualization on Windows 11)

Firecracker requires read/write access to `/dev/kvm`. If `/dev/kvm` is absent inside `ma-sandbox`:

1. Create or edit `%USERPROFILE%\.wslconfig` on Windows:
   ```ini
   [wsl2]
   nestedVirtualization=true
   ```
2. Restart the WSL2 utility VM from PowerShell:
   ```powershell
   wsl --shutdown
   wsl -d ma-sandbox -- ls -l /dev/kvm
   ```
3. Inside `ma-sandbox`, the provisioning script adds `dev` to the `kvm` group and installs a udev rule (`/etc/udev/rules.d/99-kvm.rules` with `MODE="0666"`) so `/dev/kvm` is accessible without `root`.

## Delegated `cgroup v2` Subtree

Firecracker Sandboxes use per-Sandbox `cgroup v2` leaves (`memory.max` and `memory.oom.group=1`) for memory limits and OOM detection. Because interactive WSL2 shells start in the root cgroup (`/`, owned by `root:root`) and Linux `cgroup v2` requires write access on the common ancestor's `cgroup.procs` to migrate child PIDs without `root`, provisioning configures systemd user-manager delegation statically before the post-provision `wsl --terminate` boot:

- **`/etc/systemd/system/user@.service.d/delegate.conf`** sets `Delegate=cpu cpuset io memory pids` on `user@<uid>.service`.
- **`/var/lib/systemd/linger/dev`** enables lingering so `/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service` stays active and delegated across WSL2 restarts.
- **`~/.bashrc`** exports `XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"` and aliases `micro-agents` to `systemd-run --user --scope --quiet -- /usr/local/bin/micro-agents`, so interactive shells inside `ma-sandbox` run `micro-agents` under the delegated user scope automatically. (Non-interactive invocations like `wsl -d ma-sandbox -- micro-agents ...` do not source `~/.bashrc` and should wrap with `env XDG_RUNTIME_DIR=/run/user/1000 systemd-run --user --scope --quiet --` when running `dev`, `daemon`, or `doctor`.)

## Minimal Package Inventory Installed in `ma-sandbox`

| Package / Tool | Purpose |
| :--- | :--- |
| `e2fsprogs` (`mke2fs`, `e2fsck`) | Required by `micro-agents doctor` and `oci-to-ext4.sh` to create/verify `ext4` images. |
| `podman` | Rootless OCI image build & `export` with zero Docker Desktop dependency. |
| `git`, `git-lfs` | Required/recommended by `micro-agents doctor` for host-staged Workspaces. |
| `ca-certificates`, `curl`, `jq`, `tar`, `gzip`, `cpio` | OCI download, smoke-test JSON validation, and `initramfs.cpio.gz` packaging. |
| `build-essential`, `cmake`, `pkg-config`, `musl-tools` | Compiling `micro-agents` (including `rusqlite` / `aws-lc-sys`) and static musl `ma-guest-supervisor` / `ma-consult-bin`. |
| `rustup` + `x86_64-unknown-linux-musl`, `rustfmt`, `clippy` | Building host CLI and static musl guest binaries; `just linux-wsl` runs fmt and clippy (skip with `-SkipRust`). |
| `/usr/local/bin/micro-agents` | Pre-compiled `ma-cli` binary built from `~/src/micro-agents` (skip with `-SkipBuild` or `-SkipRust`). |
| `firecracker`, `jailer` | Running real MicroVM Sandboxes (skip with `-SkipFirecracker`). |
| `~/assets/assets.json` + `/var/lib/micro-agents/assets/` | Pinned `AssetManifest`, `vmlinux`, `initramfs.cpio.gz`, and `checksums.json` verified by `micro-agents init` (skip with `-SkipAssets`). |
| `user@.service.d/delegate.conf` + `linger` | Persistent delegated `cgroup v2` subtree (`user@1000.service`, `cpu cpuset io memory pids`) enabling rootless `systemd-run --user --scope` PID enrollment. |

## Removing or Resetting `ma-sandbox`

`init-wsl2-sandbox.ps1` always aborts if `ma-sandbox` already exists. To intentionally tear down and recreate it:

```powershell
wsl --unregister ma-sandbox
```
