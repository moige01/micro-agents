#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Creates and provisions a minimal WSL2 test instance named "ma-sandbox" on Windows
    for testing micro-agents and building rootfs.ext4 images.

.DESCRIPTION
    Hard guards:
      1. Aborts immediately if not running on Windows.
      2. Aborts immediately if a WSL2 instance named "ma-sandbox" already exists.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "WSL\ma-sandbox"),
    [string]$RootfsTarball = "",
    [string]$RootfsUrl = "https://cloud-images.ubuntu.com/wsl/releases/24.04/current/ubuntu-noble-wsl-amd64-wsl.rootfs.tar.gz",
    [string]$ChecksumsUrl = "https://cloud-images.ubuntu.com/wsl/releases/24.04/current/SHA256SUMS",
    [string]$GuestUser = "dev",
    [string]$FirecrackerVersion = "v1.10.1",
    [string]$KernelUrl = "",
    [string]$RepoPath = "",
    [ValidateSet("release", "debug")]
    [string]$BuildProfile = "release",
    [switch]$SkipChecksum,
    [switch]$SkipRust,
    [switch]$SkipFirecracker,
    [switch]$SkipBuild,
    [switch]$SkipAssets
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$DistroName = "ma-sandbox"

# ---------------------------------------------------------------------------
# Guard 1: Verify we are running on Windows; abort otherwise.
# ---------------------------------------------------------------------------
$isWindowsHost = if (Test-Path variable:IsWindows) {
    [bool]$IsWindows
} else {
    [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT
}

if (-not $isWindowsHost) {
    Write-Error "Aborting: this script can only run on Windows (non-Windows OS detected)."
    exit 1
}

if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    Write-Error "Aborting: wsl.exe not found in PATH. Enable WSL2 first (wsl --install --no-distribution)."
    exit 1
}

# ---------------------------------------------------------------------------
# Guard 2: Verify WSL2 instance "ma-sandbox" does NOT already exist; abort otherwise.
# ---------------------------------------------------------------------------
$prevWslUtf8 = $env:WSL_UTF8
$env:WSL_UTF8 = "1"
try {
    $rawDistros = & wsl.exe --list --quiet 2>&1
    $wslListExit = $LASTEXITCODE
} finally {
    $env:WSL_UTF8 = $prevWslUtf8
}

# Exit code 0 = distros listed; some fresh systems with zero distros return non-zero with empty/info text.
$existingDistros = @()
foreach ($line in $rawDistros) {
    $clean = ([string]$line -replace "\0", "").Trim()
    if ($clean.Length -gt 0) {
        $existingDistros += $clean
    }
}

if ($wslListExit -eq 0) {
    foreach ($name in $existingDistros) {
        if ($name.Equals($DistroName, [System.StringComparison]::OrdinalIgnoreCase)) {
            Write-Error "Aborting: WSL2 instance '$DistroName' already exists. Remove it explicitly with 'wsl --unregister $DistroName' if you want a fresh rebuild."
            exit 1
        }
    }
}

$vhdxPath = Join-Path $InstallDir "ext4.vhdx"
if (Test-Path -LiteralPath $vhdxPath) {
    Write-Error "Aborting: target VHDX already exists at '$vhdxPath'. Choose a clean -InstallDir or remove it manually."
    exit 1
}

# ---------------------------------------------------------------------------
# Guard 3: Resolve and validate micro-agents repository when building binary
# ---------------------------------------------------------------------------
$shouldBuild = (-not $SkipBuild) -and (-not $SkipRust)
if ($SkipRust -and (-not $SkipBuild)) {
    Write-Host "==> Skipping micro-agents build because -SkipRust was specified."
}

$resolvedRepoPath = ""
if ($shouldBuild) {
    if ([string]::IsNullOrWhiteSpace($RepoPath)) {
        $resolvedRepoPath = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\..\..\.."))
    } else {
        $resolvedRepoPath = [System.IO.Path]::GetFullPath($RepoPath)
    }

    if (-not (Test-Path -LiteralPath (Join-Path $resolvedRepoPath ".git")) -or
        -not (Test-Path -LiteralPath (Join-Path $resolvedRepoPath "Cargo.toml")) -or
        -not (Test-Path -LiteralPath (Join-Path $resolvedRepoPath "crates\ma-cli\Cargo.toml"))) {
        Write-Error "Aborting: micro-agents git repository not found at '$resolvedRepoPath' (missing .git, Cargo.toml, or crates\ma-cli\Cargo.toml). Pass -RepoPath <dir> or -SkipBuild."
        exit 1
    }
}

# ---------------------------------------------------------------------------
# Advisory check: .wslconfig nestedVirtualization=true for Firecracker /dev/kvm
# ---------------------------------------------------------------------------
$wslConfigPath = Join-Path $env:USERPROFILE ".wslconfig"
$nestedVirtEnabled = $false
if (Test-Path -LiteralPath $wslConfigPath) {
    $wslConfigContent = Get-Content -LiteralPath $wslConfigPath -Raw
    if ($wslConfigContent -match "(?im)^\s*nestedVirtualization\s*=\s*true\s*$") {
        $nestedVirtEnabled = $true
    }
}
if (-not $nestedVirtEnabled) {
    Write-Warning "nestedVirtualization=true was not detected in '$wslConfigPath'. Firecracker /dev/kvm inside WSL2 requires it (followed by 'wsl --shutdown'). Continuing setup..."
}

# ---------------------------------------------------------------------------
# Step 1: Acquire Ubuntu 24.04 minimal WSL rootfs tarball
# ---------------------------------------------------------------------------
$cacheDir = Join-Path $env:LOCALAPPDATA "WSL\.cache"
New-Item -ItemType Directory -Force -Path $cacheDir | Out-Null
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

if ([string]::IsNullOrWhiteSpace($RootfsTarball)) {
    $tarballFileName = Split-Path -Leaf ([System.Uri]$RootfsUrl).AbsolutePath
    $RootfsTarball = Join-Path $cacheDir $tarballFileName

    if (-not (Test-Path -LiteralPath $RootfsTarball)) {
        Write-Host "==> Downloading minimal Ubuntu 24.04 WSL rootfs..."
        Invoke-WebRequest -Uri $RootfsUrl -OutFile $RootfsTarball -UseBasicParsing
    } else {
        Write-Host "==> Using cached rootfs tarball: $RootfsTarball"
    }

    if (-not $SkipChecksum) {
        Write-Host "==> Verifying SHA-256 checksum against upstream SHA256SUMS..."
        $sumsResponse = Invoke-WebRequest -Uri $ChecksumsUrl -UseBasicParsing
        $sumsText = if ($sumsResponse.Content -is [byte[]]) {
            [System.Text.Encoding]::UTF8.GetString($sumsResponse.Content)
        } else {
            [string]$sumsResponse.Content
        }
        $escapedName = [regex]::Escape($tarballFileName)
        $match = [regex]::Match($sumsText, "(?im)^([0-9a-f]{64})\s+\*?.*$escapedName\s*$")
        if (-not $match.Success) {
            Write-Error "Aborting: could not locate SHA-256 entry for '$tarballFileName' in '$ChecksumsUrl'."
            exit 1
        }
        $expectedHash = $match.Groups[1].Value.ToLowerInvariant()
        $actualHash = (Get-FileHash -LiteralPath $RootfsTarball -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $expectedHash) {
            Remove-Item -LiteralPath $RootfsTarball -Force -ErrorAction SilentlyContinue
            Write-Error "Aborting: rootfs checksum mismatch (expected $expectedHash, got $actualHash)."
            exit 1
        }
        Write-Host "    SHA-256 verified: $actualHash"
    }
} else {
    if (-not (Test-Path -LiteralPath $RootfsTarball)) {
        Write-Error "Aborting: specified -RootfsTarball '$RootfsTarball' does not exist."
        exit 1
    }
    Write-Host "==> Using local rootfs tarball: $RootfsTarball"
}

# ---------------------------------------------------------------------------
# Step 2: Import WSL2 instance "ma-sandbox"
# ---------------------------------------------------------------------------
Write-Host "==> Importing WSL2 instance '$DistroName' into '$InstallDir'..."
& wsl.exe --import $DistroName $InstallDir $RootfsTarball --version 2
if ($LASTEXITCODE -ne 0) {
    Write-Error "Aborting: 'wsl --import $DistroName' failed with exit code $LASTEXITCODE."
    exit 1
}

# ---------------------------------------------------------------------------
# Step 3: Run guest provisioning script inside ma-sandbox
# ---------------------------------------------------------------------------
$provisionScriptPath = Join-Path $PSScriptRoot "provision-guest.sh"
if (-not (Test-Path -LiteralPath $provisionScriptPath)) {
    Write-Error "Aborting: missing guest provisioning script at '$provisionScriptPath'."
    exit 1
}

$provisionArgs = @(
    "--user", $GuestUser,
    "--firecracker-version", $FirecrackerVersion,
    "--build-profile", $BuildProfile
)
if (-not [string]::IsNullOrWhiteSpace($KernelUrl)) {
    $provisionArgs += @("--kernel-url", $KernelUrl)
}
if ($SkipRust) { $provisionArgs += "--skip-rust" }
if ($SkipFirecracker) { $provisionArgs += "--skip-firecracker" }
if ($SkipAssets) { $provisionArgs += "--skip-assets" }
if ($shouldBuild) {
    $provisionArgs += @("--repo-path", ($resolvedRepoPath -replace '\\', '/'))
} else {
    $provisionArgs += "--skip-build"
}

# Write LF-only temp script so PowerShell/wsl.exe never mangles quotes or appends CRLF
$scriptBody = (Get-Content -LiteralPath $provisionScriptPath -Raw) -replace "`r`n", "`n"
$tmpProvision = [System.IO.Path]::GetTempFileName()
try {
    [System.IO.File]::WriteAllText($tmpProvision, $scriptBody, [System.Text.UTF8Encoding]::new($false))
    $tmpProvisionFwd = $tmpProvision -replace '\\', '/'
    $wslTmpProvision = (wsl.exe -d $DistroName -u root -- wslpath -a -u $tmpProvisionFwd).Trim()
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($wslTmpProvision)) {
        Write-Error "Aborting: failed resolving WSL path for temporary provisioning script."
        exit 1
    }

    Write-Host "==> Provisioning minimal micro-agents & rootfs.ext4 environment inside '$DistroName'..."
    & wsl.exe -d $DistroName -u root -- bash $wslTmpProvision @provisionArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Aborting: guest provisioning inside '$DistroName' failed with exit code $LASTEXITCODE."
        exit 1
    }
} finally {
    Remove-Item -LiteralPath $tmpProvision -Force -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------------------
# Step 4: Restart distro so /etc/wsl.conf (systemd=true, default user) applies
# ---------------------------------------------------------------------------
Write-Host "==> Restarting '$DistroName' to apply /etc/wsl.conf..."
& wsl.exe --terminate $DistroName
if ($LASTEXITCODE -ne 0) {
    Write-Warning "wsl --terminate returned exit code $LASTEXITCODE; continuing verification..."
}

Write-Host "==> Verifying '$DistroName'..."
$verifyCmd = @'
set -eu
EXPECT_MICRO_AGENTS="${1:-0}"
EXPECT_ASSETS="${2:-0}"
echo "User         : $(whoami)"
echo "Runtime dir  : $(df -T /var/lib/micro-agents | awk 'NR==2 {print $7 " (" $2 ")"}')"
echo "mke2fs       : $(mke2fs -V 2>&1 | head -n 1)"
echo "podman       : $(podman --version)"
echo "git          : $(git --version)"
if command -v firecracker >/dev/null 2>&1; then
  echo "firecracker  : $(firecracker --version | head -n 1)"
fi
if [ -x "$HOME/.cargo/bin/rustc" ]; then
  echo "rustc        : $("$HOME/.cargo/bin/rustc" --version)"
fi
if command -v micro-agents >/dev/null 2>&1; then
  echo "micro-agents : $(micro-agents --version) ($(command -v micro-agents))"
elif [ "${EXPECT_MICRO_AGENTS:-0}" = "1" ]; then
  echo "micro-agents : MISSING (expected /usr/local/bin/micro-agents)" >&2
  exit 1
fi
if [ -f "$HOME/assets/assets.json" ]; then
  ASSET_LIST="$(jq -r '.assets | map(.name) | join(", ")' "$HOME/assets/assets.json")"
  echo "assets.json  : $HOME/assets/assets.json [${ASSET_LIST}]"
elif [ "${EXPECT_ASSETS:-0}" = "1" ]; then
  echo "assets.json  : MISSING (expected $HOME/assets/assets.json)" >&2
  exit 1
fi
if [ -f /var/lib/micro-agents/assets/checksums.json ]; then
  echo "checksums    : /var/lib/micro-agents/assets/checksums.json"
elif [ "${EXPECT_ASSETS:-0}" = "1" ] && [ "${EXPECT_MICRO_AGENTS:-0}" = "1" ] && [ "$(jq '.assets | length' "$HOME/assets/assets.json")" -gt 0 ]; then
  echo "checksums    : MISSING (expected /var/lib/micro-agents/assets/checksums.json)" >&2
  exit 1
fi
if [ -e /dev/kvm ]; then
  if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
    echo "/dev/kvm     : AVAILABLE (rw)"
  else
    echo "/dev/kvm     : PRESENT (needs rw permission)"
  fi
else
  echo "/dev/kvm     : NOT FOUND (enable nestedVirtualization=true in %USERPROFILE%\.wslconfig and run wsl --shutdown)"
fi
USER_UID="$(id -u)"
CGROUP_DELEGATE_ROOT="/sys/fs/cgroup/user.slice/user-${USER_UID}.slice/user@${USER_UID}.service"
for _ in $(seq 1 20); do
  if [ -f "${CGROUP_DELEGATE_ROOT}/cgroup.subtree_control" ] && grep -qw memory "${CGROUP_DELEGATE_ROOT}/cgroup.subtree_control" 2>/dev/null; then
    break
  fi
  sleep 0.25
done
if [ -d "$CGROUP_DELEGATE_ROOT" ] && env XDG_RUNTIME_DIR="/run/user/${USER_UID}" systemd-run --user --scope --quiet -- sh -c '
  set -eu
  LEAF="$1/ma-sbx_verify"
  mkdir "$LEAF"
  trap "rmdir \"$LEAF\" 2>/dev/null || true" EXIT
  echo 536870912 > "$LEAF/memory.max"
  echo 1 > "$LEAF/memory.oom.group"
  sleep 0.2 &
  CHILD_PID=$!
  echo "$CHILD_PID" > "$LEAF/cgroup.procs"
  wait "$CHILD_PID"
' _ "$CGROUP_DELEGATE_ROOT"; then
  echo "cgroup v2    : ${CGROUP_DELEGATE_ROOT} [$(cat "${CGROUP_DELEGATE_ROOT}/cgroup.subtree_control")]"
else
  echo "cgroup v2    : UNAVAILABLE (expected rootless systemd-run --user --scope delegation at ${CGROUP_DELEGATE_ROOT})" >&2
  exit 1
fi
'@ -replace "`r`n", "`n"

$expectMicroAgents = if ($shouldBuild) { "1" } else { "0" }
$expectAssets = if (-not $SkipAssets) { "1" } else { "0" }
$tmpVerify = [System.IO.Path]::GetTempFileName()
try {
    [System.IO.File]::WriteAllText($tmpVerify, $verifyCmd, [System.Text.UTF8Encoding]::new($false))
    $tmpVerifyFwd = $tmpVerify -replace '\\', '/'
    $wslTmpVerify = (wsl.exe -d $DistroName -- wslpath -a -u $tmpVerifyFwd).Trim()
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($wslTmpVerify)) {
        Write-Error "Failed resolving WSL path for temporary verification script."
        exit 1
    }
    & wsl.exe -d $DistroName -- bash -l $wslTmpVerify $expectMicroAgents $expectAssets
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Verification inside '$DistroName' failed with exit code $LASTEXITCODE."
        exit 1
    }
} finally {
    Remove-Item -LiteralPath $tmpVerify -Force -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Host "=== WSL2 sandbox '$DistroName' is ready ==="
Write-Host "Install dir : $InstallDir"
Write-Host "Cgroup mode : systemd-run --user --scope (user@.service delegated)"
if ($shouldBuild) {
    Write-Host "Binary      : /usr/local/bin/micro-agents ($BuildProfile)"
    Write-Host "Source dir  : ~/src/micro-agents"
}
if (-not $SkipAssets) {
    Write-Host "Assets      : ~/assets/assets.json"
}
Write-Host "Enter shell : wsl -d $DistroName"
