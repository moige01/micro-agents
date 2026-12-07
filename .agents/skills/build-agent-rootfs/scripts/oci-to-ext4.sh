#!/usr/bin/env bash
# Exports a flattened rootfs from an OCI image and builds a micro-agents read-only ext4 block image.
# Requires Linux or WSL 2 with docker/podman and e2fsprogs (mke2fs).
set -euo pipefail

IMAGE=""
PLATFORM=""
RUNTIME_DIR="/var/lib/micro-agents"
OUTPUT_FILE=""
HEADROOM_PERCENT=35
MIN_OVERHEAD_KIB=8192
CONTAINER_CLI="${CONTAINER_CLI:-}"

usage() {
  cat <<'EOF'
Usage: oci-to-ext4.sh --image <ref> [options]

Options:
  --image <ref>           Local OCI image tag (e.g. local/opencode:dev) [required]
  --platform <plat>       Target platform (e.g. linux/amd64, linux/arm64)
  --runtime-dir <dir>     Install <dir>/images/<sha256>.ext4 (default: /var/lib/micro-agents)
  --output <path>         Write ext4 image to explicit path instead of <runtime-dir>/images/<sha256>.ext4
  --headroom <pct>        Extra ext4 size headroom percentage (default: 35)
  -h, --help              Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --image) IMAGE="$2"; shift 2 ;;
    --platform) PLATFORM="$2"; shift 2 ;;
    --runtime-dir) RUNTIME_DIR="$2"; shift 2 ;;
    --output) OUTPUT_FILE="$2"; shift 2 ;;
    --headroom) HEADROOM_PERCENT="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ -z "$IMAGE" ]]; then
  echo "Error: --image is required." >&2
  usage
  exit 2
fi

if [[ -z "$CONTAINER_CLI" ]]; then
  DOCKER_BIN="$(command -v docker 2>/dev/null || true)"
  PODMAN_BIN="$(command -v podman 2>/dev/null || true)"
  # In WSL2, ignore Windows DrvFs Docker Desktop interop (/mnt/*) when native podman is available.
  if [[ -n "$DOCKER_BIN" && "$DOCKER_BIN" != /mnt/* ]]; then
    CONTAINER_CLI="docker"
  elif [[ -n "$PODMAN_BIN" ]]; then
    CONTAINER_CLI="podman"
  elif [[ -n "$DOCKER_BIN" ]]; then
    CONTAINER_CLI="docker"
  else
    echo "Error: neither docker nor podman found in PATH." >&2
    exit 1
  fi
fi

MKE2FS_BIN="$(command -v mke2fs || command -v /sbin/mke2fs || command -v /usr/sbin/mke2fs || true)"
if [[ -z "$MKE2FS_BIN" ]]; then
  echo "Error: mke2fs not found. Install e2fsprogs (e.g. sudo apt install e2fsprogs)." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
CID=""
cleanup() {
  if [[ -n "$CID" ]]; then
    "$CONTAINER_CLI" rm -f "$CID" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

ROOTFS_DIR="$TMP_DIR/rootfs"
mkdir -p "$ROOTFS_DIR"

echo "==> Exporting flattened rootfs from '$IMAGE'..."
CREATE_ARGS=(create)
if [[ -n "$PLATFORM" ]]; then
  CREATE_ARGS+=(--platform "$PLATFORM")
fi
CREATE_ARGS+=("$IMAGE")

# Some scratch images without CMD require a dummy command for `docker create`
if ! CID="$("$CONTAINER_CLI" "${CREATE_ARGS[@]}" 2>/dev/null)"; then
  CID="$("$CONTAINER_CLI" "${CREATE_ARGS[@]}" /bin/true)"
fi

"$CONTAINER_CLI" export "$CID" | tar --no-same-owner -x -C "$ROOTFS_DIR"
"$CONTAINER_CLI" rm -f "$CID" >/dev/null
CID=""

# Ensure required guest mountpoint directories exist
mkdir -p \
  "$ROOTFS_DIR/workspace" \
  "$ROOTFS_DIR/run" \
  "$ROOTFS_DIR/tmp" \
  "$ROOTFS_DIR/etc/micro-agents" \
  "$ROOTFS_DIR/opt/micro-agents/bin"
chmod 1777 "$ROOTFS_DIR/tmp"

if [[ ! -f "$ROOTFS_DIR/etc/ssl/certs/ca-certificates.crt" ]]; then
  echo "WARN: /etc/ssl/certs/ca-certificates.crt not found in rootfs; HTTPS egress via proxy CA may fail." >&2
fi

# Remove any container-runtime artifacts or stray device nodes/FIFOs
rm -f "$ROOTFS_DIR/.dockerenv" "$ROOTFS_DIR/run/.containerenv"
find "$ROOTFS_DIR" \( -type b -o -type c -o -type p \) -delete 2>/dev/null || true

USED_KIB="$(du -sk "$ROOTFS_DIR" | awk '{print $1}')"
SIZE_KIB=$(( USED_KIB + (USED_KIB * HEADROOM_PERCENT / 100) + MIN_OVERHEAD_KIB ))
if [[ "$SIZE_KIB" -lt 4096 ]]; then
  SIZE_KIB=4096
fi

RAW_EXT4="$TMP_DIR/rootfs.ext4"
echo "==> Building ext4 block image (${SIZE_KIB}K from ${USED_KIB}K rootfs)..."
"$MKE2FS_BIN" \
  -d "$ROOTFS_DIR" \
  -t ext4 \
  -O ^has_journal \
  -E root_owner=0:0 \
  -q \
  "$RAW_EXT4" \
  "${SIZE_KIB}K"

E2FSCK_BIN="$(command -v e2fsck || command -v /sbin/e2fsck || command -v /usr/sbin/e2fsck || true)"
if [[ -n "$E2FSCK_BIN" ]]; then
  "$E2FSCK_BIN" -fn "$RAW_EXT4" >/dev/null
fi

DIGEST="$(sha256sum "$RAW_EXT4" | awk '{print $1}')"
SIZE_BYTES="$(stat -c '%s' "$RAW_EXT4" 2>/dev/null || stat -f '%z' "$RAW_EXT4")"

if [[ -n "$OUTPUT_FILE" ]]; then
  DEST_PATH="$OUTPUT_FILE"
  mkdir -p "$(dirname "$DEST_PATH")"
else
  mkdir -p "$RUNTIME_DIR/images"
  DEST_PATH="$RUNTIME_DIR/images/${DIGEST}.ext4"
fi

TMP_DEST="${DEST_PATH}.tmp.$$"
cp "$RAW_EXT4" "$TMP_DEST"
mv -f "$TMP_DEST" "$DEST_PATH"

REPO_SLUG="$(printf '%s' "$IMAGE" | sed -E 's/:[^:\/]+$//' | tr '[:upper:]' '[:lower:]')"
if [[ "$REPO_SLUG" != */* ]]; then
  REPO_SLUG="local/${REPO_SLUG}"
fi

echo ""
echo "=== rootfs.ext4 ready ==="
echo "Path      : $DEST_PATH"
echo "Size      : $SIZE_BYTES bytes"
echo "SHA-256   : $DIGEST"
echo "Manifest  : image: \"${REPO_SLUG}@sha256:${DIGEST}\""
