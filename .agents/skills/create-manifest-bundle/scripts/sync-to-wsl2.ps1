<#
.SYNOPSIS
Syncs a micro-agents manifest bundle folder from Windows onto native Linux ext4
inside a WSL2 distro (default: ma-sandbox), normalizes YAML/TOML line endings to LF,
and optionally runs `micro-agents validate`.

.PARAMETER SourceDir
Windows path to the local manifest bundle directory containing triggers/, agents/,
flows/, and/or runtime.toml.

.PARAMETER TargetDir
Destination directory inside the WSL2 distro on native ext4 (default: ~/manifests/<leaf>).
Must not start with /mnt/ (WSL2 DrvFs).

.PARAMETER Distro
WSL2 distribution name (default: ma-sandbox).

.PARAMETER Validate
Run `micro-agents --config <target>/runtime.toml validate <target>` inside WSL2 after syncing.

.PARAMETER Dev
Pass `--dev` to `micro-agents validate` (allows unpinned dev OCI tags).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SourceDir,

    [Parameter(Mandatory = $false)]
    [string]$TargetDir = "",

    [Parameter(Mandatory = $false)]
    [string]$Distro = "ma-sandbox",

    [Parameter(Mandatory = $false)]
    [switch]$Validate,

    [Parameter(Mandatory = $false)]
    [switch]$Dev
)

$ErrorActionPreference = "Stop"

# 1. Windows-only guard
if (-not ($IsWindows -or [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)) {
    Write-Error "sync-to-wsl2.ps1 is only supported on Windows hosts."
    exit 1
}

# 2. Verify source directory exists
if (-not (Test-Path -LiteralPath $SourceDir -PathType Container)) {
    Write-Error "SourceDir not found or not a directory: $SourceDir"
    exit 1
}
$ResolvedSource = (Resolve-Path -LiteralPath $SourceDir).Path
$LeafName = Split-Path -Path $ResolvedSource -Leaf

if ([string]::IsNullOrWhiteSpace($TargetDir)) {
    $TargetDir = "~/manifests/$LeafName"
}

if ($TargetDir -match '^/mnt/') {
    Write-Error "TargetDir '$TargetDir' resides on WSL2 DrvFs (/mnt/*). Choose a native Linux ext4 path such as ~/manifests/$LeafName."
    exit 1
}

# 3. Verify WSL2 distro exists
$env:WSL_UTF8 = "1"
$ExistingDistros = @((wsl.exe --list --quiet) -replace "`0", "" | ForEach-Object { $_.Trim() } | Where-Object { $_ })
if ($ExistingDistros -notcontains $Distro) {
    Write-Error "WSL2 instance '$Distro' does not exist. Provision it first using the wsl2-sandbox-init skill."
    exit 1
}

# 4. Convert Windows source path to WSL path
$WslSource = (wsl.exe -d $Distro -- wslpath -a -u $ResolvedSource).Trim()
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($WslSource)) {
    Write-Error "Failed to resolve WSL path for '$ResolvedSource'."
    exit 1
}

# 5. Copy bundle onto native ext4 and normalize YAML/TOML line endings to LF
$CopyScript = @'
set -euo pipefail
SRC="$1"
RAW_DST="$2"
case "$RAW_DST" in
  "~/"*) DST="$HOME/${RAW_DST#~/}" ;;
  *) DST="$RAW_DST" ;;
esac
DST="${DST%/}"
if [ -z "$DST" ] || [ "$DST" = "/" ] || [ "$DST" = "$HOME" ] || [ "$DST" = "~" ]; then
  echo "ERROR: Refusing unsafe target directory '$RAW_DST'." >&2
  exit 1
fi

mkdir -p "$(dirname "$DST")"
rm -rf "$DST"
mkdir -p "$DST"

for sub in triggers agents flows; do
  if [ -d "$SRC/$sub" ]; then
    cp -R "$SRC/$sub" "$DST/$sub"
  fi
done
if [ -f "$SRC/runtime.toml" ]; then
  cp "$SRC/runtime.toml" "$DST/runtime.toml"
fi

find "$DST" -type f \( -name '*.yaml' -o -name '*.yml' -o -name '*.toml' \) -exec sed -i 's/\r$//' {} +

FS_TYPE="$(df -T "$DST" | awk 'NR==2 {print $2}')"
echo "Synced to: $DST (filesystem: $FS_TYPE)"
find "$DST" -maxdepth 2 -type f | sort
'@

$CopyScriptLf = $CopyScript -replace "`r`n", "`n"
& wsl.exe -d $Distro -- bash -lc $CopyScriptLf -- $WslSource $TargetDir
if ($LASTEXITCODE -ne 0) {
    Write-Error "Failed syncing manifest bundle into '${Distro}:$TargetDir'."
    exit $LASTEXITCODE
}

# 6. Optional validation inside WSL2
if ($Validate) {
    $DevFlag = if ($Dev) { "--dev" } else { "" }
    $ValidateScript = @'
set -euo pipefail
RAW_DST="$1"
DEV_FLAG="$2"
case "$RAW_DST" in
  "~") DST="$HOME" ;;
  "~/"*) DST="$HOME/${RAW_DST#~/}" ;;
  *) DST="$RAW_DST" ;;
esac

if ! command -v micro-agents >/dev/null 2>&1; then
  echo "ERROR: micro-agents binary not found in PATH inside WSL2." >&2
  exit 1
fi

ARGS=()
if [ -f "$DST/runtime.toml" ]; then
  ARGS+=(--config "$DST/runtime.toml")
fi
ARGS+=(validate "$DST")
if [ -n "$DEV_FLAG" ]; then
  ARGS+=("$DEV_FLAG")
fi

micro-agents "${ARGS[@]}"
'@
    $ValidateScriptLf = $ValidateScript -replace "`r`n", "`n"
    & wsl.exe -d $Distro -- bash -lc $ValidateScriptLf -- $TargetDir $DevFlag
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}
