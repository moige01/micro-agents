---
name: wsl2-sandbox-init
description: >-
  Bootstrap a minimal WSL2 test instance named ma-sandbox on Windows with the
  compiled micro-agents binary, Firecracker, pinned guest/VMM assets (assets.json
  and checksums.json), native ext4 runtime_dir, delegated cgroup v2 subtree, and
  rootfs.ext4 build tooling. Use on Windows when setting up a fresh WSL2
  environment for micro-agents or preparing a Linux host to build OCI
  rootfs.ext4 images.
---

# Initialize WSL2 Test Sandbox (`ma-sandbox`)

Provision a clean, isolated WSL2 Ubuntu 24.04 instance named `ma-sandbox` on Windows with a compiled `/usr/local/bin/micro-agents` binary and the minimal tooling required to run `micro-agents` and create `rootfs.ext4` block images.

Consult [`references/wsl2-requirements.md`](./references/wsl2-requirements.md) for `/dev/kvm` nested-virtualization setup, delegated `cgroup v2` configuration, `micro-agents doctor` expectations, build details, and troubleshooting.

## Steps

### 1. Run Pre-Flight Guards and Bootstrap `ma-sandbox`

Execute [`scripts/init-wsl2-sandbox.ps1`](./scripts/init-wsl2-sandbox.ps1) from PowerShell on the Windows host (outside restricted sandboxes because `wsl.exe` and network downloads are required):

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .agents/skills/wsl2-sandbox-init/scripts/init-wsl2-sandbox.ps1
```

By default, provisioning locally clones the host repository onto native ext4 (`~/src/micro-agents`) via `git clone --no-hardlinks` from the local Windows path (pointing `origin` at the local host repo, with no remote network or SSH clone), compiles `micro-agents` (`cargo build --release -p ma-cli`) into `/usr/local/bin/micro-agents`, stages the guest/VMM assets (`firecracker`, `jailer`, `vmlinux`, and static-musl `initramfs.cpio.gz`) into `~/assets/`, generates `~/assets/assets.json`, and installs verified assets into `/var/lib/micro-agents/assets/` via `micro-agents init`.

Optional flags:

- `-InstallDir <path>` — override VHDX location (default: `%LOCALAPPDATA%\WSL\ma-sandbox`).
- `-RootfsTarball <path>` — use a local Ubuntu WSL rootfs `.tar.gz` instead of downloading.
- `-RepoPath <path>` — override the local `micro-agents` git repository path to clone and compile (default: auto-detected repo root).
- `-BuildProfile <release|debug>` — Cargo build profile for `micro-agents` and guest binaries (default: `release`).
- `-KernelUrl <url>` — override the guest `vmlinux` kernel download URL.
- `-SkipBuild` — keep `rustup`, skip locally cloning/compiling `micro-agents` and `initramfs.cpio.gz`.
- `-SkipRust` — skip `rustup`, `musl` target, and Rust builds when only building `rootfs.ext4` images.
- `-SkipFirecracker` — skip installing `firecracker`, `jailer`, and `vmlinux`.
- `-SkipAssets` — skip downloading `vmlinux`, packaging `initramfs.cpio.gz`, generating `~/assets/assets.json`, and running `micro-agents init`.

The script enforces pre-flight abort guards before touching the system:

1. **Windows-only check**: aborts with exit code `1` on any non-Windows OS.
2. **Clean-slate `ma-sandbox` check**: inspects `wsl.exe --list --quiet` and aborts with exit code `1` if `ma-sandbox` already exists.
3. **Repository check** (unless `-SkipBuild` or `-SkipRust`): verifies `.git`, `Cargo.toml`, and `crates/ma-cli/Cargo.toml` exist at `-RepoPath` before importing the rootfs.

**Done when:** `init-wsl2-sandbox.ps1` exits `0`, prints the post-provision summary for `ma-sandbox`, confirms rootless `cgroup v2` delegation under `/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service`, reports `micro-agents --version` (unless `-SkipBuild`/`-SkipRust`), and reports `~/assets/assets.json` (unless `-SkipAssets`).

### 2. Verify Readiness Inside `ma-sandbox`

Confirm the provisioned instance passes binary, asset, tool, filesystem, delegated cgroup v2, and KVM checks:

```powershell
wsl.exe -d ma-sandbox -- bash -lc 'whoami && df -T /var/lib/micro-agents && XDG_RUNTIME_DIR="/run/user/$(id -u)" systemd-run --user --scope --quiet -- micro-agents --runtime-dir /var/lib/micro-agents doctor && test -f ~/assets/assets.json && test -f /var/lib/micro-agents/assets/checksums.json && mke2fs -V && podman --version && git --version && ls -l /dev/kvm || true'
```

- Omit the `micro-agents` and `checksums.json` checks when `-SkipBuild` or `-SkipRust` was used; omit the `assets.json` and `checksums.json` checks when `-SkipAssets` was used.
- If `/dev/kvm` is missing, instruct the user to add `nestedVirtualization=true` under `[wsl2]` in `%USERPROFILE%\.wslconfig` and run `wsl --shutdown` (see [`references/wsl2-requirements.md`](./references/wsl2-requirements.md)).

**Done when:** `ma-sandbox` boots as user `dev`, `/var/lib/micro-agents` is on native `ext4`, `micro-agents doctor` inside `systemd-run --user --scope` passes `cgroup_v2` on `user@1000.service` (unless `-SkipBuild`/`-SkipRust`), `~/assets/assets.json` and `/var/lib/micro-agents/assets/checksums.json` exist (unless skipped), `mke2fs`, `podman`, and `git` report valid versions, and `/dev/kvm` status (ready or `.wslconfig` remediation) has been reported to the user.

### 3. Hand Off Next Actions

Report to the user:

- Installed VHDX path and WSL2 distro name (`ma-sandbox`).
- Delegated `cgroup v2` mode (`user@.service` with `Delegate=cpu cpuset io memory pids`, linger enabled, and `~/.bashrc` exporting `XDG_RUNTIME_DIR` + aliasing `micro-agents` to `systemd-run --user --scope --quiet -- /usr/local/bin/micro-agents` for interactive shells).
- Installed `micro-agents` binary path (`/usr/local/bin/micro-agents`), version, and native ext4 source path (`~/src/micro-agents`), or note that the build was skipped.
- Generated `AssetManifest` path (`~/assets/assets.json`) and verified asset inventory under `/var/lib/micro-agents/assets/` (or note `-SkipAssets`).
- Verified versions of installed tools (`mke2fs`, `podman`, `git`, `rustc`/`firecracker` if enabled) and `/dev/kvm` state.
- Exact commands to enter `ma-sandbox` (`wsl -d ma-sandbox`), run `wsl -d ma-sandbox -- micro-agents --runtime-dir /var/lib/micro-agents doctor`, or invoke `/build-agent-rootfs` inside it.
