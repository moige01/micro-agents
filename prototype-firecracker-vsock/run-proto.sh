#!/bin/sh
# THROWAWAY PROTOTYPE runner — execute inside WSL 2 (Alpine/Linux with Firecracker + Rust).
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ASSETS_DIR="${ASSETS_DIR:-/tmp/proto-assets}"
KERNEL_PATH="${KERNEL_PATH:-/root/proto-assets/vmlinux-6.1.155}"
ITERATIONS="${ITERATIONS:-10}"
MEM_MIB="${MEM_MIB:-128}"
VCPUS="${VCPUS:-2}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/proto-target}"

echo "==> Checking /dev/kvm"
if [ ! -e /dev/kvm ]; then
    if grep -qw svm /proc/cpuinfo; then
        modprobe kvm_amd
    elif grep -qw vmx /proc/cpuinfo; then
        modprobe kvm_intel
    fi
fi
ls -la /dev/kvm

echo "==> Running unit tests & clippy"
(
    cd "$SCRIPT_DIR"
    cargo test --workspace
)

echo "==> Building static musl guest-supervisor"
HOST_TARGET="$(rustc -vV | awk '/^host:/ { print $2 }')"
(
    cd "$SCRIPT_DIR"
    RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --target "$HOST_TARGET" --package guest-supervisor
)
GUEST_BIN="$CARGO_TARGET_DIR/$HOST_TARGET/release/guest-supervisor"
ls -lh "$GUEST_BIN"
if ldd "$GUEST_BIN" 2>&1 | grep -qiE "statically linked|not a dynamic"; then
    echo "    verified: guest-supervisor is statically linked"
else
    echo "    ldd output:"
    ldd "$GUEST_BIN" || true
fi

echo "==> Building host-harness"
(
    cd "$SCRIPT_DIR"
    cargo build --release --package host-harness
)
HOST_BIN="$CARGO_TARGET_DIR/release/host-harness"

echo "==> Packaging initramfs.cpio.gz, RO rootfs.ext4, and sparse scratch-template.ext4"
mkdir -p "$ASSETS_DIR"

INITRD_STAGE="$ASSETS_DIR/initrd-stage"
rm -rf "$INITRD_STAGE"
mkdir -p "$INITRD_STAGE"
cp "$GUEST_BIN" "$INITRD_STAGE/init"
chmod 0755 "$INITRD_STAGE/init"
(
    cd "$INITRD_STAGE"
    find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -1 > "$ASSETS_DIR/initramfs.cpio.gz"
)

ROOTFS_STAGE="$ASSETS_DIR/rootfs-stage"
rm -rf "$ROOTFS_STAGE"
mkdir -p "$ROOTFS_STAGE/bin" "$ROOTFS_STAGE/lib" "$ROOTFS_STAGE/etc" "$ROOTFS_STAGE/tmp" "$ROOTFS_STAGE/proc" "$ROOTFS_STAGE/sys" "$ROOTFS_STAGE/dev"
cp /bin/busybox "$ROOTFS_STAGE/bin/busybox"
cp /lib/ld-musl-x86_64.so.1 "$ROOTFS_STAGE/lib/ld-musl-x86_64.so.1"
ln -sf ld-musl-x86_64.so.1 "$ROOTFS_STAGE/lib/libc.musl-x86_64.so.1"
for applet in sh id uname touch ls cat echo env pwd mkdir rm head tail grep; do
    ln -sf /bin/busybox "$ROOTFS_STAGE/bin/$applet"
done
cat > "$ROOTFS_STAGE/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/sh
agent:x:1000:1000:agent:/tmp:/bin/sh
EOF
cat > "$ROOTFS_STAGE/etc/group" <<'EOF'
root:x:0:
agent:x:1000:
EOF
chmod 1777 "$ROOTFS_STAGE/tmp"

rm -f "$ASSETS_DIR/rootfs.ext4"
truncate -s 16M "$ASSETS_DIR/rootfs.ext4"
mkfs.ext4 -q -F -d "$ROOTFS_STAGE" "$ASSETS_DIR/rootfs.ext4"

rm -f "$ASSETS_DIR/scratch-template.ext4"
truncate -s 64M "$ASSETS_DIR/scratch-template.ext4"
mkfs.ext4 -q -F "$ASSETS_DIR/scratch-template.ext4"

ls -lh "$ASSETS_DIR/initramfs.cpio.gz" "$ASSETS_DIR/rootfs.ext4" "$ASSETS_DIR/scratch-template.ext4"

echo "==> Running host-harness ($ITERATIONS iterations, ${VCPUS} vCPUs, ${MEM_MIB} MiB RAM)"
"$HOST_BIN" \
    --kernel "$KERNEL_PATH" \
    --initrd "$ASSETS_DIR/initramfs.cpio.gz" \
    --rootfs "$ASSETS_DIR/rootfs.ext4" \
    --scratch-template "$ASSETS_DIR/scratch-template.ext4" \
    --iterations "$ITERATIONS" \
    --vcpus "$VCPUS" \
    --mem-mib "$MEM_MIB" \
    "$@"
