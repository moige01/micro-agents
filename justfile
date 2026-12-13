# Cross-platform task runner for micro-agents (Windows, Linux, macOS).
# Install just: https://github.com/casey/just
#
# Quick start:
#   just                  List all recipes
#   just setup            Wire git pre-push hook and install cross-OS Rust targets
#   just ci               Run full local CI (fmt, clippy, build, test, dashboard)
#   just check-all-os     Run fmt + clippy across Windows, Linux, and macOS targets
#   just windows          Build, check, and test for Windows
#   just linux            Build, check, and test for Linux
#   just macos            Build, check, and test for macOS
#   just all-os           Full host CI + cross-OS clippy checks for the other OSes
#   just miri             Run unsafe-bearing crates' tests under Miri (UB detector; via WSL on Windows)

set shell := ["sh", "-eu", "-c"]
set windows-shell := ["pwsh", "-NoProfile", "-Command"]

cargo := if os() == "windows" { "pwsh -NoProfile -File scripts/cargo-win.ps1" } else { "cargo" }
just_cmd := if os() == "windows" { "& '" + just_executable() + "'" } else { "'" + just_executable() + "'" }

# Pure-Rust workspace crates (no C compiler / native SDK build scripts) that can be
# cross-checked with `cargo clippy --target <triple>` from any host OS. This covers
# all OS-specific VMM, Virtualization.framework, kqueue, rusage, and guest crates.
pure_rust_crates := "-p ma-proto -p ma-core -p ma-vmm -p ma-vz-helper -p ma-guest-supervisor"

target_windows := "x86_64-pc-windows-msvc"
target_linux := "x86_64-unknown-linux-gnu"
target_linux_musl := "x86_64-unknown-linux-musl"
target_macos := "aarch64-apple-darwin"

# Crates whose tests run under Miri. ma-guest-supervisor holds the unsafe fd/ioctl code Miri
# can reach; ma-proto covers the wire framing. Skipped on purpose: ma-vmm, ma-vz-helper and
# ma-consult-bin (their unsafe is process/kqueue/vsock FFI Miri cannot execute) and crates
# without unsafe that link C (rusqlite/ring). Tag tests Miri cannot run with
# `#[cfg_attr(miri, ignore = "<reason>")]`.
miri_crates := "-p ma-proto -p ma-guest-supervisor"
miri_toolchain := env("MA_MIRI_TOOLCHAIN", "nightly")

# Tests use real temp dirs, so Miri needs host filesystem access. Override via MIRIFLAGS.
export MIRIFLAGS := env("MIRIFLAGS", "-Zmiri-disable-isolation")

# Optional WSL 2 distro overrides on Windows.
wsl_sandbox_distro := env("MA_WSL_SANDBOX_DISTRO", "ma-sandbox")

# List available recipes
default:
    @{{just_cmd}} --list

# Configure git to use repo-tracked hooks (.githooks/pre-push)
setup-hooks:
    git config core.hooksPath .githooks

# Point Claude Code's .claude/skills at the tracked .agents/skills (replaces a stale copy)
[windows]
link-skills:
    if (Test-Path .claude/skills) { if ((Get-Item .claude/skills).LinkType) { (Get-Item .claude/skills).Delete() } else { Remove-Item -Recurse -Force .claude/skills } }
    New-Item -ItemType Directory -Force .claude | Out-Null
    New-Item -ItemType Junction -Path .claude/skills -Target (Resolve-Path .agents/skills) | Out-Null

[unix]
link-skills:
    rm -rf .claude/skills && mkdir -p .claude && ln -s ../.agents/skills .claude/skills

# One-time local developer setup (git pre-push hook, skills link, cross-OS Rust std targets)
setup: setup-hooks link-skills install-targets

# ---------------------------------------------------------------------------
# Core host recipes (native on Windows, Linux, and macOS)
# ---------------------------------------------------------------------------

# Check agent skills: links resolve, line endings, rust-code-writer rules and index
check-skills:
    {{ if os() == "windows" { "python" } else { "python3" } }} scripts/check_skills.py

# Check test conventions clippy cannot express (daemon tests must use the fake resource probe)
check-tests:
    {{ if os() == "windows" { "python" } else { "python3" } }} scripts/check_tests.py

# Format all Rust code
fmt:
    {{cargo}} fmt --all

# Check Rust formatting without modifying files
fmt-check:
    {{cargo}} fmt --all -- --check

# Typecheck entire workspace (all targets & features, locked Cargo.lock)
check:
    {{cargo}} check --workspace --all-targets --all-features --locked

# Typecheck with default features only (catches missing `#[cfg(feature = "test-util")]` gates)
check-default-features:
    {{cargo}} check --workspace --all-targets --locked
    {{ if os() != "linux" { cargo + " check --target " + target_linux + " --all-targets --locked " + pure_rust_crates } else { "true" } }}

# Run Clippy with all warnings denied across the entire workspace
clippy:
    {{cargo}} clippy --workspace --all-targets --all-features --locked -- -D warnings

# Build entire workspace (all targets & features)
build:
    {{cargo}} build --workspace --all-targets --all-features --locked

# Build release binaries
build-release:
    {{cargo}} build --workspace --release --locked

# Run full workspace test suite
test:
    {{cargo}} test --workspace --all-features --locked

# Run tests for a single crate with optional cargo test args (e.g. `just test-crate ma-cli --test assets_init_e2e`)
test-crate crate *args:
    {{cargo}} test -p {{crate}} --all-features --locked {{args}}

# ---------------------------------------------------------------------------
# Dashboard recipes
# ---------------------------------------------------------------------------

# Install dashboard npm dependencies
dashboard-install:
    npm --prefix dashboard ci

# Typecheck dashboard TypeScript sources
dashboard-check:
    npm --prefix dashboard run typecheck

# Run dashboard unit tests
dashboard-test:
    npm --prefix dashboard test

# Build dashboard production bundle
dashboard-build:
    npm --prefix dashboard run build

# Run dashboard typecheck, tests, and build
dashboard: dashboard-check dashboard-test dashboard-build

# ---------------------------------------------------------------------------
# Cross-OS target setup and verification (Windows, Linux, macOS)
# ---------------------------------------------------------------------------

# Install Rust std targets for Windows, Linux (gnu + musl), and macOS cross-checking
install-targets:
    rustup target add {{target_windows}} {{target_linux}} {{target_linux_musl}} {{target_macos}}

# Cross-check pure-Rust & OS-specific crates for a given Rust target triple
check-target target:
    {{cargo}} clippy --target {{target}} --all-targets --all-features --locked {{pure_rust_crates}} -- -D warnings
    {{cargo}} clippy --target {{target}} --bins --all-features --locked -p ma-consult-bin -- -D warnings

# Cross-check static-musl Linux guest binaries (catches musl vs glibc libc type drift, e.g. ioctl)
check-musl:
    {{cargo}} clippy --target {{target_linux_musl}} --all-targets --all-features --locked -p ma-guest-supervisor -- -D warnings
    {{cargo}} clippy --target {{target_linux_musl}} --bins --all-features --locked -p ma-consult-bin -- -D warnings

# Check Windows code paths (full native workspace clippy on Windows; cross-target elsewhere)
check-windows:
    @{{just_cmd}} {{ if os() == "windows" { "clippy" } else { "check-target " + target_windows } }}

# Check Linux code paths (full native workspace clippy on Linux; cross-target elsewhere)
check-linux:
    @{{just_cmd}} {{ if os() == "linux" { "clippy" } else { "check-target " + target_linux } }}

# Check macOS code paths (full native workspace clippy on macOS; cross-target elsewhere)
check-macos:
    @{{just_cmd}} {{ if os() == "macos" { "clippy" } else { "check-target " + target_macos } }}

# Run fmt + clippy across Windows, Linux (gnu + musl), and macOS plus default-features check (use `just linux-wsl` on Windows for #[cfg(unix)] in ma-cli)
check-all-os: fmt-check check-skills check-default-features check-windows check-linux check-musl check-macos

# ---------------------------------------------------------------------------
# Per-OS build, check, and test recipes
# ---------------------------------------------------------------------------

# Build, check, and test for Windows (native on Windows; cross-check elsewhere)
windows:
    @{{just_cmd}} {{ if os() == "windows" { "_native-full" } else { "_windows-cross" } }}

# Build, check, and test for Linux (native on Linux; cross-check elsewhere)
linux:
    @{{just_cmd}} {{ if os() == "linux" { "_native-full" } else if os() == "windows" { "_linux-from-windows" } else { "_linux-cross" } }}

# Build, check, and test for macOS (native on macOS; cross-check elsewhere)
macos:
    @{{just_cmd}} {{ if os() == "macos" { "_native-full" } else { "_macos-cross" } }}

# Full native Linux fmt, clippy, and test on a synced ext4 copy inside WSL2 ma-sandbox (Windows host only)
[windows]
linux-wsl distro=wsl_sandbox_distro:
    pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/wsl-sandbox.ps1 -Action linux -Distro "{{distro}}"

# Sync current Windows workspace (Cargo.toml, Cargo.lock, rust-toolchain.toml, crates/, .agents/) onto native ext4 inside WSL2 ma-sandbox
[windows]
wsl-sync distro=wsl_sandbox_distro:
    pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/wsl-sandbox.ps1 -Action sync -Distro "{{distro}}"

# Sync, test Linux crates, and atomically reinstall /usr/local/bin/micro-agents inside WSL2 ma-sandbox
[windows]
wsl-rebuild-cli distro=wsl_sandbox_distro:
    pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/wsl-sandbox.ps1 -Action rebuild-cli -Distro "{{distro}}"

# Sync, build musl guest binaries, repack initramfs.cpio.gz, and install verified assets inside WSL2 ma-sandbox
[windows]
wsl-rebuild-guest distro=wsl_sandbox_distro:
    pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/wsl-sandbox.ps1 -Action rebuild-guest -Distro "{{distro}}"

# Sync and run real Firecracker /dev/kvm integration tests inside WSL2 ma-sandbox
[windows]
test-kvm-wsl distro=wsl_sandbox_distro:
    pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/wsl-sandbox.ps1 -Action test-kvm -Distro "{{distro}}"

# Sync and run real Firecracker /dev/kvm jailer integration tests (as root) inside WSL2 ma-sandbox
[windows]
test-kvm-jailer-wsl distro=wsl_sandbox_distro:
    pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/wsl-sandbox.ps1 -Action test-kvm-jailer -Distro "{{distro}}"

# ---------------------------------------------------------------------------
# Miri: undefined-behavior detection for unsafe code (nightly toolchain)
# ---------------------------------------------------------------------------

# Install the nightly toolchain with Miri and build its sysroot (Linux/macOS host)
miri-setup:
    rustup toolchain install {{miri_toolchain}} --profile minimal --component miri,rust-src
    cargo +{{miri_toolchain}} miri setup

# Run unsafe-bearing crates' tests under Miri; extra args go to `cargo miri test` (e.g. `just miri -- harvest`)
miri *args:
    @{{just_cmd}} {{ if os() == "windows" { "miri-wsl" } else { "_miri-native" } }} {{args}}

# Run Miri natively inside WSL2 ma-sandbox: Linux-only unsafe code and real /tmp paths need a Linux host
[windows]
miri-wsl *args:
    pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/wsl-sandbox.ps1 -Action miri -Distro "{{wsl_sandbox_distro}}" -MiriToolchain "{{miri_toolchain}}" -MiriFlags "{{MIRIFLAGS}}" -MiriArgs "{{miri_crates}} {{args}}"

# ---------------------------------------------------------------------------
# Combined & remote CI workflows
# ---------------------------------------------------------------------------

# Full local CI pipeline on the current host OS (mirrors .github/workflows/ci.yml)
ci: fmt-check check-skills check-tests clippy build test dashboard

# Full local CI on host OS plus cross-OS clippy checks for Windows, Linux, and macOS
all-os: ci check-windows check-linux check-macos

# Every check the CI runs, locally, before a release: host CI, cross-OS clippy, musl, Miri,
# and on Windows the native Linux suite in WSL2. macOS-only code still needs the GitHub run.
[windows]
release-check: ci check-all-os miri linux-wsl

[unix]
release-check: ci check-all-os miri

# List recent GitHub Actions CI runs (ubuntu-latest, macos-latest, windows-latest)
ci-status:
    gh run list --workflow ci.yml --limit 5

# Watch the latest GitHub Actions CI run across Windows, Linux, and macOS
ci-watch:
    @{{just_cmd}} {{ if os() == "windows" { "_ci-watch-windows" } else { "_ci-watch-unix" } }}

# ---------------------------------------------------------------------------
# Internal helpers (hidden from `just --list`)
# ---------------------------------------------------------------------------

_native-full: fmt-check clippy build test

_miri-native *args:
    cargo +{{miri_toolchain}} miri test --locked {{miri_crates}} {{args}}

_windows-cross: check-windows
    @echo 'Note: Windows cross-check passed. Full native Windows build/test (with rusqlite/ring) runs on Windows or GitHub Actions (just ci-watch).'

_linux-from-windows: check-linux
    @echo 'Note: Linux cross-check passed. Run "just linux-wsl" for full native Linux build/test via WSL 2, or "just ci-watch" for GitHub Actions.'

_linux-cross: check-linux
    @echo 'Note: Linux cross-check passed. Full native Linux build/test (with rusqlite/ring) runs on Linux or GitHub Actions (just ci-watch).'

_macos-cross: check-macos
    @echo 'Note: macOS cross-check passed. Full native macOS build/test (with rusqlite/ring) runs on macOS or GitHub Actions (just ci-watch).'

_ci-watch-unix:
    run_id="$(gh run list --workflow ci.yml --limit 1 --json databaseId --jq '.[0].databaseId')" && gh run watch "$run_id" --compact --interval 15 --exit-status

_ci-watch-windows:
    $runId = gh run list --workflow ci.yml --limit 1 --json databaseId --jq '.[0].databaseId'; gh run watch $runId --compact --interval 15 --exit-status
