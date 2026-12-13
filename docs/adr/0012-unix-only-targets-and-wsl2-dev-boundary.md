# Unix-Only Host Targets and WSL 2 Development Boundary

The **Runtime** and `micro-agents` CLI target Unix operating systems exclusively — Linux (including WSL 2 nested `/dev/kvm`) and macOS — and fail compilation at build time on non-Unix hosts (`#[cfg(not(unix))] compile_error!`) rather than maintaining native Windows (`x86_64-pc-windows-msvc`) compatibility shims. We chose this over keeping `FakeSandboxBackend`, a loopback TCP IPC substitute, and `windows-latest` CI because native Windows lacked real **Sandbox** isolation, `AF_UNIX` peer-credential checks, POSIX `0600` **Secret** permissions, faithful symlink unpacking for **Workspaces**, and `SIGHUP`/`SIGTERM` lifecycle signals, causing Windows tests to diverge from production semantics while demanding ongoing platform-specific workarounds.

## Considered Options

- **Keep native Windows support for `FakeSandboxBackend` and `micro-agents dev` (`WindowsRendezvous` TCP loopback, no-op `chmod`, regular-file symlink fallback)**: Lets Windows contributors compile and run non-VM tests without WSL 2, but tests unfaithful local IPC, permission, symlink, and signal behavior that never runs in Linux or macOS **Runtimes**.
- **Keep only a native Windows remote CLI client (`--context` / `validate`) while dropping the daemon**: Avoids shipping a Windows **Runtime**, but still forces cross-OS crate boundaries, Windows CI builds, and path/permission compromises across shared domain and CLI crates when Windows developers already operate a full Linux toolchain in WSL 2.

## Consequences

- **Strict compile-time boundary**: Non-Unix builds fail fast via `compile_error!`; Linux↔macOS cross-checks (`#[cfg(not(target_os = "linux"))]` / `#[cfg(not(target_os = "macos"))]`) remain for OS-specific **Sandbox** backends (`FirecrackerBackend`, **Jail Broker**, `VzBackend`), static musl guest binaries, and `mke2fs` (`ext4`) builders, while `FakeSandboxBackend` and `ArchiveBlockBuilder` remain for macOS and non-KVM Linux test suites.
- **Real Unix host invariants everywhere**: Local Operator IPC assumes `AF_UNIX` (`runtime.sock`) with `SO_PEERCRED`/`LOCAL_PEERCRED`; `secrets.enc` and installed assets enforce POSIX permissions directly; OCI/**Workspace** unpacking requires real symlinks; and `daemon`/`dev` rely on `SIGHUP`/`SIGTERM` handling without `ctrl_c()`-only fallbacks.
- **WSL 2 remains the first-class Windows developer bridge**: Windows workstations edit the repository on Windows and compile, test, and run real Firecracker **Sandboxes** inside WSL 2 (`scripts/wsl-sandbox.ps1` and `just` `*-wsl` recipes, with `just check-all-os` / `ci` / `test` delegating to WSL 2 on Windows hosts), while the Linux **Runtime** and `micro-agents doctor` retain `detect_wsl()` and `DrvFs` (`/mnt/<drive>/...`) startup guards.
