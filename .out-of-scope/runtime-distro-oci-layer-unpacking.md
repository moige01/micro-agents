# Runtime Distro OCI Layer Unpacking (`zstd` and Device Nodes/FIFOs)

This project does not expand `OciImageCache` in V1 to unpack `zstd`-compressed layers or skip device nodes and FIFOs during live **Runtime** pulls from OCI registries.

## Why this is out of scope

1. **V1 host-runtime security boundary:** Pulling and unpacking full Linux distro OCI layers (`zstd` streams, block/character device nodes, FIFOs) inside the **Runtime** daemon widens the host-side archive-parsing and outbound-network surface during execution. Keeping the live **Runtime** pull path conservative (`gzip`/uncompressed tar only, `SpecialEntryPolicy::Reject`) limits what the daemon accepts dynamically from remote registries.
2. **Offline rootfs preparation is the supported V1 path:** Real distro-based **Micro Agent** images (Debian, Ubuntu, Alpine) are converted offline into verified, read-only `ext4` **Sandbox** images via `micro-agents image convert` (which supports pure-Rust `zstd` decompression, `SpecialEntryPolicy::Skip` for device nodes/FIFOs, guest-absolute symlinks, **Guest Supervisor** mountpoint creation, and `e2fsck -fn` verification). Pre-seeding `<runtime_dir>/images/<sha256>.ext4` gives `OciImageCache` an immediate local cache hit with zero runtime registry network calls.
3. **Absolute symlinks already preserved:** Guest-absolute symlinks with multi-layer symlink-traversal protection (`validate_symlink_target` and `ensure_no_symlink_below` in `crates/ma-workspace/src/oci.rs`) are already handled safely in `unpack_tar_reader` without needing `zstd` or special-entry relaxation on the remote pull path.

Revisit only if a future version deliberately moves from offline rootfs pre-seeding to unassisted live pulling of arbitrary distro images in production.

## Prior requests

- #35: "Support zstd OCI layers and distro rootfs tar entries (device nodes, FIFOs, absolute symlinks) in OciImageCache"
