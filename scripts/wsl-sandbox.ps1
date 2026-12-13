<#
.SYNOPSIS
Deterministic Windows -> WSL2 ma-sandbox helper for syncing the workspace,
rebuilding the Linux CLI binary or static-musl guest initramfs, running real
Firecracker /dev/kvm integration tests, and running Miri natively on Linux
without ad-hoc PowerShell quoting.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("sync", "linux", "check-all-os", "rebuild-cli", "rebuild-guest", "test-kvm", "test-kvm-jailer", "miri")]
    [string]$Action,

    [Parameter(Mandatory = $false)]
    [string]$Distro = "ma-sandbox",

    # Used only by -Action miri.
    [Parameter(Mandatory = $false)]
    [string]$MiriToolchain = "nightly",

    [Parameter(Mandatory = $false)]
    [string]$MiriFlags = "-Zmiri-disable-isolation",

    # Space-separated `cargo miri test` arguments (crate selection and test filters).
    [Parameter(Mandatory = $false)]
    [string]$MiriArgs = ""
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$RepoForward = $RepoRoot -replace '\\', '/'
$WslRepo = (wsl.exe -d $Distro -- wslpath -a -u $RepoForward).Trim()
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($WslRepo)) {
    Write-Error "Failed to resolve WSL path for '$RepoRoot' in distro '$Distro'."
    exit 1
}

$Script = @'
set -euo pipefail
export PATH="$HOME/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
ACTION="$1"
REPO_WIN="$2"
MIRI_TOOLCHAIN="${3:-nightly}"
MIRI_FLAGS="${4:-}"
MIRI_ARGS="${5:-}"
REPO_WSL="$HOME/src/micro-agents"
ASSETS_STAGE="$HOME/assets"
ARCH="$(uname -m)"
MUSL_TARGET="${ARCH}-unknown-linux-musl"

resolve_kvm_env() {
  export MICRO_AGENTS_KVM_TESTS=1
  export MICRO_AGENTS_KVM_ASSETS_DIR="${MICRO_AGENTS_KVM_ASSETS_DIR:-/var/lib/micro-agents/assets}"
  if [[ -z "${MICRO_AGENTS_KVM_ROOTFS:-}" && ! -f "${MICRO_AGENTS_KVM_ASSETS_DIR}/rootfs.ext4" ]]; then
    local discovered_rootfs
    discovered_rootfs="$(find /var/lib/micro-agents/images -maxdepth 1 -type f -name '*.ext4' 2>/dev/null | head -n 1 || true)"
    if [[ -n "$discovered_rootfs" ]]; then
      export MICRO_AGENTS_KVM_ROOTFS="$discovered_rootfs"
    fi
  fi
}

sync_workspace() {
  echo "==> Syncing workspace (Cargo.toml, Cargo.lock, rust-toolchain.toml, crates/, .agents/) to ${REPO_WSL}..."
  mkdir -p "$REPO_WSL"
  # rust-toolchain.toml pins the CI toolchain; .agents/ holds docs that ma-cli tests read.
  cp "$REPO_WIN/Cargo.toml" "$REPO_WIN/Cargo.lock" "$REPO_WIN/rust-toolchain.toml" "$REPO_WSL/"
  rm -rf "$REPO_WSL/crates" "$REPO_WSL/.agents"
  cp -R "$REPO_WIN/crates" "$REPO_WSL/crates"
  cp -R "$REPO_WIN/.agents" "$REPO_WSL/.agents"
  find "$REPO_WSL/crates" "$REPO_WSL/.agents" "$REPO_WSL/Cargo.toml" "$REPO_WSL/Cargo.lock" "$REPO_WSL/rust-toolchain.toml" \
    -type f \( -name '*.rs' -o -name '*.toml' -o -name '*.lock' -o -name '*.sql' -o -name '*.md' \) \
    -exec sed -i 's/\r$//' {} +
}

sync_workspace
cd "$REPO_WSL"

case "$ACTION" in
  sync)
    echo "Workspace synced to ${REPO_WSL}."
    ;;
  linux)
    rustup component add rustfmt clippy >/dev/null
    echo "==> cargo fmt --check"
    cargo fmt --all -- --check
    echo "==> cargo clippy (Linux, all targets and features)"
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
    echo "==> cargo test (Linux)"
    cargo test --workspace --all-features --locked
    ;;
  check-all-os)
    rustup component add rustfmt clippy >/dev/null
    rustup target add "${ARCH}-unknown-linux-musl" aarch64-apple-darwin >/dev/null
    echo "==> cargo fmt --check"
    cargo fmt --all -- --check
    echo "==> cargo check (default features)"
    cargo check --workspace --all-targets --locked
    echo "==> cargo clippy (Linux, all targets and features)"
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
    echo "==> cargo clippy (static Linux musl guest binaries)"
    cargo clippy --target "${ARCH}-unknown-linux-musl" --all-targets --all-features --locked -p ma-guest-supervisor -- -D warnings
    cargo clippy --target "${ARCH}-unknown-linux-musl" --bins --all-features --locked -p ma-consult-bin -- -D warnings
    echo "==> cargo clippy (macOS cross-check)"
    cargo clippy --target aarch64-apple-darwin --all-targets --all-features --locked -p ma-proto -p ma-core -p ma-vmm -p ma-vz-helper -p ma-guest-supervisor -- -D warnings
    cargo clippy --target aarch64-apple-darwin --bins --all-features --locked -p ma-consult-bin -- -D warnings
    ;;
  rebuild-cli)
    echo "==> Running Linux tests (ma-vmm, ma-scheduler, ma-guest-supervisor)..."
    cargo test -p ma-vmm -p ma-scheduler -p ma-guest-supervisor --all-features --locked
    echo "==> Building release micro-agents..."
    CARGO_ARGS=(build -p ma-cli --release --locked)
    if [[ ! -d "$REPO_WSL/dashboard/dist" ]]; then
      CARGO_ARGS+=(--no-default-features)
    fi
    cargo "${CARGO_ARGS[@]}"
    sudo install -m 0755 "$REPO_WSL/target/release/micro-agents" /usr/local/bin/micro-agents.new
    sudo mv -f /usr/local/bin/micro-agents.new /usr/local/bin/micro-agents
    echo "Installed: $(/usr/local/bin/micro-agents --version) (/usr/local/bin/micro-agents)"
    ;;
  rebuild-guest)
    echo "==> Testing ma-guest-supervisor..."
    cargo test -p ma-guest-supervisor --all-features --locked
    echo "==> Building static musl guest binaries (${MUSL_TARGET}, release)..."
    cargo build --release --target "$MUSL_TARGET" -p ma-guest-supervisor -p ma-consult-bin --locked
    GUEST_BIN_DIR="$REPO_WSL/target/${MUSL_TARGET}/release"
    INITRAMFS_STAGE="$(mktemp -d)"
    trap 'rm -rf "$INITRAMFS_STAGE"' EXIT
    mkdir -p \
      "$INITRAMFS_STAGE/dev" "$INITRAMFS_STAGE/proc" "$INITRAMFS_STAGE/sys" \
      "$INITRAMFS_STAGE/mnt/lower" "$INITRAMFS_STAGE/mnt/scratch" \
      "$INITRAMFS_STAGE/mnt/merged" "$INITRAMFS_STAGE/mnt/workspace_lower" \
      "$INITRAMFS_STAGE/opt/micro-agents/bin"
    install -m 0755 "$GUEST_BIN_DIR/guest-supervisor" "$INITRAMFS_STAGE/init"
    install -m 0555 "$GUEST_BIN_DIR/ma-consult" "$INITRAMFS_STAGE/opt/micro-agents/bin/ma-consult"
    (
      cd "$INITRAMFS_STAGE"
      find . -print0 | cpio --null -o --format=newc --owner=0:0 --quiet | gzip -9 > "$ASSETS_STAGE/initramfs.cpio.gz"
    )
    chmod 0644 "$ASSETS_STAGE/initramfs.cpio.gz"
    NEW_SHA="$(sha256sum "$ASSETS_STAGE/initramfs.cpio.gz" | awk '{print $1}')"
    jq --arg sha "$NEW_SHA" \
      '.assets = (.assets | map(if .name == "initramfs.cpio.gz" then .sha256 = $sha else . end))' \
      "$ASSETS_STAGE/assets.json" > "$ASSETS_STAGE/assets.json.tmp"
    mv "$ASSETS_STAGE/assets.json.tmp" "$ASSETS_STAGE/assets.json"
    /usr/local/bin/micro-agents init \
      --runtime-dir /var/lib/micro-agents \
      --platform linux \
      --assets-manifest "$ASSETS_STAGE/assets.json"
    echo "Installed verified initramfs.cpio.gz (sha256=${NEW_SHA})."
    ;;
  test-kvm)
    echo "==> Running real Firecracker /dev/kvm integration tests..."
    resolve_kvm_env
    cargo test -p ma-vmm --test firecracker_kvm --all-features --locked -- --ignored --nocapture
    ;;
  test-kvm-jailer)
    echo "==> Running real Firecracker /dev/kvm jailer integration tests as root..."
    resolve_kvm_env
    KVM_ENV=(
      "RUSTUP_HOME=$HOME/.rustup"
      "CARGO_HOME=$HOME/.cargo"
      "MICRO_AGENTS_KVM_TESTS=1"
      "MICRO_AGENTS_KVM_ASSETS_DIR=$MICRO_AGENTS_KVM_ASSETS_DIR"
    )
    if [[ -n "${MICRO_AGENTS_KVM_ROOTFS:-}" ]]; then
      KVM_ENV+=("MICRO_AGENTS_KVM_ROOTFS=$MICRO_AGENTS_KVM_ROOTFS")
    fi
    sudo env "${KVM_ENV[@]}" "$HOME/.cargo/bin/cargo" test -p ma-vmm --test firecracker_kvm --all-features --locked real_firecracker_jailer_ -- --ignored --nocapture
    ;;
  miri)
    if ! cargo "+${MIRI_TOOLCHAIN}" miri --version >/dev/null 2>&1; then
      echo "==> Installing ${MIRI_TOOLCHAIN} toolchain with Miri..."
      rustup toolchain install "$MIRI_TOOLCHAIN" --profile minimal --component miri,rust-src
    fi
    cargo "+${MIRI_TOOLCHAIN}" miri setup
    echo "==> Running Miri (${MIRI_TOOLCHAIN}, MIRIFLAGS='${MIRI_FLAGS}')..."
    # MIRI_ARGS is word-split on purpose: it carries `-p <crate>` pairs and test filters.
    # shellcheck disable=SC2086
    MIRIFLAGS="$MIRI_FLAGS" cargo "+${MIRI_TOOLCHAIN}" miri test --locked $MIRI_ARGS
    ;;
esac
'@

$ScriptLf = $Script -replace "`r`n", "`n"
$TmpScript = [System.IO.Path]::GetTempFileName()
try {
    [System.IO.File]::WriteAllText($TmpScript, $ScriptLf, [System.Text.UTF8Encoding]::new($false))
    $TmpForward = $TmpScript -replace '\\', '/'
    $WslTmpScript = (wsl.exe -d $Distro -- wslpath -a -u $TmpForward).Trim()
    & wsl.exe -d $Distro -- bash $WslTmpScript $Action $WslRepo $MiriToolchain $MiriFlags $MiriArgs
    exit $LASTEXITCODE
} finally {
    Remove-Item -LiteralPath $TmpScript -Force -ErrorAction SilentlyContinue
}
