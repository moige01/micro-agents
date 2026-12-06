#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Runs Cargo on Windows with the MSVC build environment initialized and
    CARGO_INCREMENTAL=0 by default (avoiding sandbox hard-link cache warnings).
.EXAMPLE
    pwsh -NoProfile -File scripts/cargo-win.ps1 clippy --workspace --all-targets --all-features -- -D warnings
#>

$ErrorActionPreference = "Stop"
$CargoArgs = $args

if (-not $env:CARGO_INCREMENTAL) {
    $env:CARGO_INCREMENTAL = "0"
}

function Find-VcVars64 {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        try {
            $installPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
            if ($installPath) {
                $candidate = Join-Path $installPath "VC\Auxiliary\Build\vcvars64.bat"
                if (Test-Path $candidate) {
                    return $candidate
                }
            }
        } catch {
            # Fall through to direct filesystem scan when COM/vswhere is unavailable.
        }
    }

    $roots = @(
        (Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio"),
        (Join-Path ${env:ProgramFiles} "Microsoft Visual Studio")
    ) | Where-Object { $_ -and (Test-Path $_) }

    foreach ($root in $roots) {
        $matches = Get-ChildItem -Path $root -Filter "vcvars64.bat" -Recurse -Depth 5 -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending
        if ($matches) {
            return $matches[0].FullName
        }
    }

    return $null
}

$NoMsvcSubcommands = @(
    "fmt",
    "help",
    "locate-project",
    "metadata",
    "pkgid",
    "tree",
    "update",
    "verify-project",
    "version"
)
$FirstSubcommand = $CargoArgs | Where-Object { $_ -notlike "+*" -and $_ -notlike "-*" } | Select-Object -First 1
$NeedsMsvc = -not ($FirstSubcommand -and ($NoMsvcSubcommands -contains $FirstSubcommand))

if ($NeedsMsvc -and -not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
    $vcvars = Find-VcVars64
    if (-not $vcvars) {
        Write-Error "Could not locate MSVC vcvars64.bat. Install Visual Studio Build Tools with the C++ workload."
        exit 1
    }

    $env:__MA_VCVARS = $vcvars
    try {
        $envLines = cmd.exe /d /c 'call "%__MA_VCVARS%" >nul && set'
        $initExit = $LASTEXITCODE
    } finally {
        Remove-Item Env:__MA_VCVARS -ErrorAction SilentlyContinue
    }

    if ($initExit -ne 0) {
        Write-Error "Failed to initialize MSVC environment via $vcvars"
        exit $initExit
    }

    foreach ($line in $envLines) {
        $idx = $line.IndexOf("=")
        if ($idx -gt 0) {
            $name = $line.Substring(0, $idx)
            $value = $line.Substring($idx + 1)
            [Environment]::SetEnvironmentVariable($name, $value, "Process")
        }
    }
}

& cargo @CargoArgs
exit $LASTEXITCODE
