#!/usr/bin/env bash
# Provisions a minimal micro-agents test & rootfs.ext4 build environment inside WSL2 (Ubuntu 24.04).
set -euo pipefail

GUEST_USER="dev"
# Pinned Firecracker release matching ma-vmm::firecracker::isolation::PINNED_FIRECRACKER_VERSION.
# Upgrade manually after reviewing Firecracker CLI deprecations and behavior changes.
FIRECRACKER_VERSION="v1.10.1"
KERNEL_URL=""
REPO_PATH=""
BUILD_PROFILE="release"
SKIP_RUST=0
SKIP_FIRECRACKER=0
SKIP_BUILD=0
SKIP_ASSETS=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --user) GUEST_USER="$2"; shift 2 ;;
    --firecracker-version) FIRECRACKER_VERSION="$2"; shift 2 ;;
    --kernel-url) KERNEL_URL="$2"; shift 2 ;;
    --repo-path) REPO_PATH="$2"; shift 2 ;;
    --build-profile) BUILD_PROFILE="$2"; shift 2 ;;
    --skip-rust) SKIP_RUST=1; shift ;;
    --skip-firecracker) SKIP_FIRECRACKER=1; shift ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --skip-assets) SKIP_ASSETS=1; shift ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

case "$BUILD_PROFILE" in
  release|debug) ;;
  *) echo "Invalid --build-profile '${BUILD_PROFILE}' (expected 'release' or 'debug')." >&2; exit 2 ;;
esac

export DEBIAN_FRONTEND=noninteractive

echo "==> [1/8] Installing minimal OS packages for micro-agents and rootfs.ext4..."
apt-get update -qq
apt-get install -y --no-install-recommends \
  ca-certificates \
  curl \
  e2fsprogs \
  git \
  git-lfs \
  jq \
  tar \
  gzip \
  cpio \
  podman \
  uidmap \
  slirp4netns \
  fuse-overlayfs \
  sudo \
  build-essential \
  cmake \
  pkg-config \
  musl-tools
rm -rf /var/lib/apt/lists/*

echo "==> [2/8] Configuring unprivileged user '${GUEST_USER}' and /etc/wsl.conf..."
groupadd -f kvm
if ! id -u "$GUEST_USER" >/dev/null 2>&1; then
  # Reuse UID 1000 cleanly if ubuntu base image ships with default ubuntu user at UID 1000
  if id -u ubuntu >/dev/null 2>&1 && [[ "$GUEST_USER" != "ubuntu" ]]; then
    userdel -r ubuntu >/dev/null 2>&1 || true
  fi
  useradd -m -s /bin/bash -G sudo,kvm "$GUEST_USER"
else
  usermod -aG sudo,kvm "$GUEST_USER"
fi

printf '%s ALL=(ALL) NOPASSWD:ALL\n' "$GUEST_USER" > "/etc/sudoers.d/90-${GUEST_USER}"
chmod 0440 "/etc/sudoers.d/90-${GUEST_USER}"

cat <<EOF > /etc/wsl.conf
[boot]
systemd=true

[user]
default=${GUEST_USER}

[interop]
enabled=true
appendWindowsPath=true
EOF

# Allow rootless /dev/kvm access when nested virtualization is active
mkdir -p /etc/udev/rules.d
printf 'KERNEL=="kvm", GROUP="kvm", MODE="0666"\n' > /etc/udev/rules.d/99-kvm.rules
if [[ -e /dev/kvm ]]; then
  chgrp kvm /dev/kvm || true
  chmod 0666 /dev/kvm || true
fi

# Ensure subuid/subgid mappings exist for rootless podman
if ! grep -q "^${GUEST_USER}:" /etc/subuid 2>/dev/null; then
  printf '%s:100000:65536\n' "$GUEST_USER" >> /etc/subuid
fi
if ! grep -q "^${GUEST_USER}:" /etc/subgid 2>/dev/null; then
  printf '%s:100000:65536\n' "$GUEST_USER" >> /etc/subgid
fi

# Delegate writable cgroup v2 controllers to the operator user's systemd user manager
# (applied statically before systemd boots on the post-provision WSL restart).
# Launching `micro-agents` inside `systemd-run --user --scope` places it under
# `/sys/fs/cgroup/user.slice/user-<uid>.slice/user@<uid>.service/`, satisfying the
# Linux cgroup v2 common-ancestor and no-internal-processes rules for rootless PID enrollment.
mkdir -p /etc/systemd/system/user@.service.d /var/lib/systemd/linger
cat <<'EOF' > /etc/systemd/system/user@.service.d/delegate.conf
[Service]
Delegate=cpu cpuset io memory pids
EOF
touch "/var/lib/systemd/linger/${GUEST_USER}"

GUEST_HOME="$(getent passwd "$GUEST_USER" | cut -d: -f6)"
BASHRC_PATH="${GUEST_HOME}/.bashrc"
touch "$BASHRC_PATH"
if ! grep -q '^# micro-agents delegated cgroup v2$' "$BASHRC_PATH" 2>/dev/null; then
  cat <<'EOF' >> "$BASHRC_PATH"

# micro-agents delegated cgroup v2
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
alias micro-agents='systemd-run --user --scope --quiet -- /usr/local/bin/micro-agents'
EOF
  chown "${GUEST_USER}:${GUEST_USER}" "$BASHRC_PATH"
fi

echo "==> [3/8] Creating native ext4 runtime directory (/var/lib/micro-agents)..."
mkdir -p /var/lib/micro-agents/{state,telemetry,objects,images,workspaces/mirrors,workspaces/snapshots,sandboxes,assets,run}
chown -R "${GUEST_USER}:${GUEST_USER}" /var/lib/micro-agents

ASSETS_STAGE_DIR="${GUEST_HOME}/assets"
sudo -u "$GUEST_USER" -H mkdir -p "$ASSETS_STAGE_DIR"

ARCH="$(uname -m)"
if [[ "$SKIP_FIRECRACKER" -eq 0 ]]; then
  echo "==> [4/8] Installing Firecracker ${FIRECRACKER_VERSION}..."
  FC_TMP="$(mktemp -d)"
  FC_TGZ="firecracker-${FIRECRACKER_VERSION}-${ARCH}.tgz"
  FC_URL="https://github.com/firecracker-microvm/firecracker/releases/download/${FIRECRACKER_VERSION}/${FC_TGZ}"
  curl -fsSL "$FC_URL" -o "${FC_TMP}/${FC_TGZ}"
  tar -xzf "${FC_TMP}/${FC_TGZ}" -C "$FC_TMP"
  install -m 0755 "${FC_TMP}/release-${FIRECRACKER_VERSION}-${ARCH}/firecracker-${FIRECRACKER_VERSION}-${ARCH}" /usr/local/bin/firecracker
  install -m 0755 "${FC_TMP}/release-${FIRECRACKER_VERSION}-${ARCH}/jailer-${FIRECRACKER_VERSION}-${ARCH}" /usr/local/bin/jailer
  if [[ "$SKIP_ASSETS" -eq 0 ]]; then
    install -m 0755 -o "$GUEST_USER" -g "$GUEST_USER" /usr/local/bin/firecracker "${ASSETS_STAGE_DIR}/firecracker"
    install -m 0755 -o "$GUEST_USER" -g "$GUEST_USER" /usr/local/bin/jailer "${ASSETS_STAGE_DIR}/jailer"
  fi
  rm -rf "$FC_TMP"
else
  echo "==> [4/8] Skipping Firecracker installation (--skip-firecracker)."
fi

if [[ "$SKIP_ASSETS" -eq 0 && "$SKIP_FIRECRACKER" -eq 0 ]]; then
  if [[ -z "$KERNEL_URL" ]]; then
    KERNEL_URL="https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.10/${ARCH}/vmlinux-6.1.102"
  fi
  echo "    Downloading guest kernel vmlinux from ${KERNEL_URL}..."
  curl -fsSL "$KERNEL_URL" -o "${ASSETS_STAGE_DIR}/vmlinux"
  chmod 0644 "${ASSETS_STAGE_DIR}/vmlinux"
  chown "${GUEST_USER}:${GUEST_USER}" "${ASSETS_STAGE_DIR}/vmlinux"
fi

if [[ "$SKIP_RUST" -eq 0 ]]; then
  echo "==> [5/8] Installing Rust toolchain + musl target for '${GUEST_USER}'..."
  MUSL_TARGET="${ARCH}-unknown-linux-musl"
  su - "$GUEST_USER" -c "
    set -euo pipefail
    if [ ! -x \"\$HOME/.cargo/bin/rustup\" ]; then
      curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable
    fi
    \"\$HOME/.cargo/bin/rustup\" target add '${MUSL_TARGET}'
    \"\$HOME/.cargo/bin/rustup\" component add rustfmt clippy
  "
else
  echo "==> [5/8] Skipping Rust installation (--skip-rust)."
fi

SRC_ROOT="${GUEST_HOME}/src"
DEST_DIR="${SRC_ROOT}/micro-agents"
sudo -u "$GUEST_USER" -H mkdir -p "$SRC_ROOT"

if [[ "$SKIP_BUILD" -eq 0 && "$SKIP_RUST" -eq 0 && -n "$REPO_PATH" ]]; then
  WIN_PATH_RE='^([A-Za-z]):[/\](.*)$'
  if [[ "$REPO_PATH" =~ $WIN_PATH_RE ]]; then
    if command -v wslpath >/dev/null 2>&1; then
      REPO_WSL_PATH="$(wslpath -u "$REPO_PATH")"
    else
      DRIVE_LOWER="$(printf '%s' "${BASH_REMATCH[1]}" | tr '[:upper:]' '[:lower:]')"
      REL_PATH="${BASH_REMATCH[2]//\\//}"
      REPO_WSL_PATH="/mnt/${DRIVE_LOWER}/${REL_PATH}"
    fi
  else
    REPO_WSL_PATH="$REPO_PATH"
  fi

  REPO_WSL_PATH="${REPO_WSL_PATH%/}"

  if [[ ! -e "${REPO_WSL_PATH}/.git" || ! -f "${REPO_WSL_PATH}/Cargo.toml" || ! -f "${REPO_WSL_PATH}/crates/ma-cli/Cargo.toml" ]]; then
    echo "Error: micro-agents git repository not found at '${REPO_WSL_PATH}' (missing .git, Cargo.toml, or crates/ma-cli/Cargo.toml)." >&2
    exit 1
  fi

  echo "==> [6/8] Cloning micro-agents repository locally to native ext4 (${DEST_DIR})..."
  rm -rf "$DEST_DIR"
  sudo -u "$GUEST_USER" -H git config --global --add safe.directory "$REPO_WSL_PATH"
  sudo -u "$GUEST_USER" -H git clone --no-hardlinks "$REPO_WSL_PATH" "$DEST_DIR"

  echo "==> [7/8] Compiling micro-agents (${BUILD_PROFILE}) and installing to /usr/local/bin/micro-agents..."
  CARGO_ARGS=(build -p ma-cli)
  if [[ "$BUILD_PROFILE" == "release" ]]; then
    CARGO_ARGS+=(--release)
    BIN_SUBPATH="target/release/micro-agents"
    GUEST_PROFILE_DIR="release"
  else
    BIN_SUBPATH="target/debug/micro-agents"
    GUEST_PROFILE_DIR="debug"
  fi
  if [[ ! -d "${DEST_DIR}/dashboard/dist" ]]; then
    echo "    Warning: dashboard/dist not found; building ma-cli headless (--no-default-features)." >&2
    CARGO_ARGS+=(--no-default-features)
  fi

  sudo -u "$GUEST_USER" -H env \
    "HOME=${GUEST_HOME}" \
    "PATH=${GUEST_HOME}/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    bash -c 'set -euo pipefail; cd "$1"; shift; exec cargo "$@"' _ "$DEST_DIR" "${CARGO_ARGS[@]}"

  BUILT_BIN="${DEST_DIR}/${BIN_SUBPATH}"
  if [[ ! -x "$BUILT_BIN" ]]; then
    echo "Error: compiled binary not found at '${BUILT_BIN}'." >&2
    exit 1
  fi
  install -m 0755 "$BUILT_BIN" /usr/local/bin/micro-agents
  echo "    Installed: $(/usr/local/bin/micro-agents --version) (/usr/local/bin/micro-agents)"

  if [[ "$SKIP_ASSETS" -eq 0 ]]; then
    echo "    Compiling static musl guest binaries and packaging initramfs.cpio.gz..."
    MUSL_TARGET="${ARCH}-unknown-linux-musl"
    GUEST_CARGO_ARGS=(build --target "$MUSL_TARGET" -p ma-guest-supervisor -p ma-consult-bin)
    if [[ "$BUILD_PROFILE" == "release" ]]; then
      GUEST_CARGO_ARGS+=(--release)
    fi
    sudo -u "$GUEST_USER" -H env \
      "HOME=${GUEST_HOME}" \
      "PATH=${GUEST_HOME}/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
      bash -c 'set -euo pipefail; cd "$1"; shift; exec cargo "$@"' _ "$DEST_DIR" "${GUEST_CARGO_ARGS[@]}"

    GUEST_BIN_DIR="${DEST_DIR}/target/${MUSL_TARGET}/${GUEST_PROFILE_DIR}"
    INITRAMFS_STAGE="$(mktemp -d)"
    mkdir -p \
      "${INITRAMFS_STAGE}/dev" \
      "${INITRAMFS_STAGE}/proc" \
      "${INITRAMFS_STAGE}/sys" \
      "${INITRAMFS_STAGE}/mnt/lower" \
      "${INITRAMFS_STAGE}/mnt/scratch" \
      "${INITRAMFS_STAGE}/mnt/merged" \
      "${INITRAMFS_STAGE}/mnt/workspace_lower" \
      "${INITRAMFS_STAGE}/opt/micro-agents/bin"
    install -m 0755 "${GUEST_BIN_DIR}/guest-supervisor" "${INITRAMFS_STAGE}/init"
    install -m 0555 "${GUEST_BIN_DIR}/ma-consult" "${INITRAMFS_STAGE}/opt/micro-agents/bin/ma-consult"
    (
      cd "$INITRAMFS_STAGE"
      find . -print0 | cpio --null -o --format=newc --owner=0:0 --quiet | gzip -9 > "${ASSETS_STAGE_DIR}/initramfs.cpio.gz"
    )
    rm -rf "$INITRAMFS_STAGE"
    chmod 0644 "${ASSETS_STAGE_DIR}/initramfs.cpio.gz"
    chown "${GUEST_USER}:${GUEST_USER}" "${ASSETS_STAGE_DIR}/initramfs.cpio.gz"
  fi
else
  echo "==> [6/8] Ensured user workspace directory ${SRC_ROOT} exists."
  if [[ "$SKIP_RUST" -eq 1 ]]; then
    echo "==> [7/8] Skipping micro-agents build (--skip-rust)."
  elif [[ "$SKIP_BUILD" -eq 1 ]]; then
    echo "==> [7/8] Skipping micro-agents build (--skip-build)."
  else
    echo "==> [7/8] Skipping micro-agents build (--repo-path not provided)."
  fi
fi

if [[ "$SKIP_ASSETS" -eq 0 ]]; then
  echo "==> [8/8] Generating AssetManifest (${ASSETS_STAGE_DIR}/assets.json) and installing verified assets..."
  ASSETS_JSON='[]'
  add_asset_spec() {
    local name="$1"
    local executable="$2"
    local file_path="${ASSETS_STAGE_DIR}/${name}"
    if [[ -f "$file_path" ]]; then
      local sha
      sha="$(sha256sum "$file_path" | awk '{print $1}')"
      ASSETS_JSON="$(jq -c \
        --arg name "$name" \
        --arg sha "$sha" \
        --arg url "$name" \
        --argjson exec "$executable" \
        '. + [{name: $name, sha256: $sha, url: $url, platform: "linux", executable: $exec}]' \
        <<< "$ASSETS_JSON")"
    fi
  }

  add_asset_spec "firecracker" true
  add_asset_spec "jailer" true
  add_asset_spec "vmlinux" false
  add_asset_spec "initramfs.cpio.gz" false

  ASSETS_MANIFEST_PATH="${ASSETS_STAGE_DIR}/assets.json"
  jq -n \
    --arg version "wsl2-sandbox-${FIRECRACKER_VERSION}" \
    --argjson assets "$ASSETS_JSON" \
    '{version: $version, assets: $assets}' > "$ASSETS_MANIFEST_PATH"
  chmod 0644 "$ASSETS_MANIFEST_PATH"
  chown -R "${GUEST_USER}:${GUEST_USER}" "$ASSETS_STAGE_DIR"

  ASSET_COUNT="$(jq '.assets | length' "$ASSETS_MANIFEST_PATH")"
  echo "    Generated ${ASSETS_MANIFEST_PATH} with ${ASSET_COUNT} asset(s)."

  if [[ "$ASSET_COUNT" -gt 0 && -x /usr/local/bin/micro-agents ]]; then
    sudo -u "$GUEST_USER" -H /usr/local/bin/micro-agents init \
      --runtime-dir /var/lib/micro-agents \
      --platform linux \
      --assets-manifest "$ASSETS_MANIFEST_PATH"
  fi
else
  echo "==> [8/8] Skipping AssetManifest generation (--skip-assets)."
fi

echo "Provisioning complete."
