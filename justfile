# Cross-platform task runner for micro-agents (Linux and macOS, plus WSL 2 bridge from Windows).
# Install just: https://github.com/casey/just
#
# Quick start:
#   just                  List all recipes
#   just setup            Wire git pre-push hook, skills link, and cross-OS Rust targets
#   just ci               Run full local CI (fmt, clippy, build, test, dashboard; via WSL 2 on Windows)
#   just check-all-os     Run fmt + clippy across Linux (gnu + musl) and macOS targets
#   just linux            Build, check, and test for Linux (via WSL 2 on Windows)
#   just macos            Build, check, and test for macOS
#   just all-os           Full host CI + cross-OS clippy checks for the other OSes
#   just miri             Run unsafe-bearing crates' tests under Miri (UB detector; via WSL on Windows)

set shell := ["sh", "-eu", "-c"]
set windows-shell := ["pwsh", "-NoProfile", "-Command"]

just_cmd := if os() == "windows" { "& '" + just_executable() + "'" } else { "'" + just_executable() + "'" }
cargo_gc := if os() == "windows" { "cargo" } else { if `command -v cargo-gc >/dev/null 2>&1 && echo yes || echo no` == "yes" { "cargo gc" } else { "cargo" } }

# Pure-Rust / Unix-abstracted workspace crates (no macOS-only or Linux-only C/Framework
# blockers) that can be cross-checked with `cargo clippy --target <triple>` from any Unix host.
pure_rust_crates := "-p ma-proto -p ma-core -p ma-vmm -p ma-vz-helper -p ma-guest-supervisor"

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
[unix]
setup: setup-hooks link-skills install-targets

[windows]
setup: setup-hooks link-skills

# ---------------------------------------------------------------------------
# Core host recipes (native on Linux and macOS; Rust steps delegate to WSL 2 on Windows)
# ---------------------------------------------------------------------------

# Check agent skills: links resolve, line endings, rust-code-writer rules and index
check-skills:
    {{ if os() == "windows" { "python" } else { "python3" } }} scripts/check_skills.py

# Check test conventions clippy cannot express (daemon tests must use the fake resource probe)
check-tests:
    {{ if os() == "windows" { "python" } else { "python3" } }} scripts/check_tests.py

# Format all Rust code
fmt:
    cargo fmt --all

# Check Rust formatting without modifying files
fmt-check:
    cargo fmt --all -- --check

# Typecheck entire workspace (all targets & features, locked Cargo.lock)
[unix]
check:
    {{cargo_gc}} check --workspace --all-targets --all-features --locked

[windows]
check: check-all-os

# Typecheck with default features only (catches missing `#[cfg(feature = "test-util")]` gates)
[unix]
check-default-features:
    {{cargo_gc}} check --workspace --all-targets --locked
    {{ if os() != "linux" { cargo_gc + " check --target " + target_linux + " --all-targets --locked " + pure_rust_crates } else { "true" } }}

# Run Clippy with all warnings denied across the entire workspace
[unix]
clippy:
    {{cargo_gc}} clippy --workspace --all-targets --all-features --locked -- -D warnings

[windows]
clippy: check-all-os

# Build entire workspace (all targets & features)
[unix]
build:
    {{cargo_gc}} build --workspace --all-targets --all-features --locked

[windows]
build: linux-wsl

# Build release binaries
[unix]
build-release:
    {{cargo_gc}} build --workspace --release --locked

# Build release micro-agents binary and install atomically (dest may be a file or directory)
[unix]
install dest="/usr/local/bin":
    if [ -d dashboard/dist ]; then \
        {{cargo_gc}} build -p ma-cli --release --locked; \
    else \
        {{cargo_gc}} build -p ma-cli --release --locked --no-default-features; \
    fi
    dest_raw="{{dest}}"; \
    case "$dest_raw" in \
        */) target="${dest_raw%/}/micro-agents" ;; \
        *) if [ -d "$dest_raw" ]; then target="$dest_raw/micro-agents"; else target="$dest_raw"; fi ;; \
    esac; \
    parent="$(dirname "$target")"; \
    staged="$target.new.$$"; \
    if [ -w "$parent" ] || { [ ! -e "$parent" ] && mkdir -p "$parent" 2>/dev/null; }; then \
        install -m 0755 target/release/micro-agents "$staged"; \
        mv -f "$staged" "$target"; \
    else \
        sudo mkdir -p "$parent"; \
        sudo install -m 0755 target/release/micro-agents "$staged"; \
        sudo mv -f "$staged" "$target"; \
    fi; \
    echo "Installed: $("$target" --version) ($target)"

# Run full workspace test suite
[unix]
test:
    {{cargo_gc}} test --workspace --all-features --locked

[windows]
test: linux-wsl

# Run tests for a single crate with optional cargo test args (e.g. `just test-crate ma-cli --test assets_init_e2e`)
[unix]
test-crate crate *args:
    {{cargo_gc}} test -p {{crate}} --all-features --locked {{args}}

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
# Cross-OS target setup and verification (Linux and macOS)
# ---------------------------------------------------------------------------

# Install Rust std targets for Linux (gnu + musl) and macOS cross-checking
[unix]
install-targets:
    rustup target add {{target_linux}} {{target_linux_musl}} {{target_macos}}

# Cross-check pure-Rust & OS-specific crates for a given Rust target triple
[unix]
check-target target:
    {{cargo_gc}} clippy --target {{target}} --all-targets --all-features --locked {{pure_rust_crates}} -- -D warnings
    {{cargo_gc}} clippy --target {{target}} --bins --all-features --locked -p ma-consult-bin -- -D warnings

# Cross-check static-musl Linux guest binaries (catches musl vs glibc libc type drift, e.g. ioctl)
[unix]
check-musl:
    {{cargo_gc}} clippy --target {{target_linux_musl}} --all-targets --all-features --locked -p ma-guest-supervisor -- -D warnings
    {{cargo_gc}} clippy --target {{target_linux_musl}} --bins --all-features --locked -p ma-consult-bin -- -D warnings

# Check Linux code paths (full native workspace clippy on Linux; cross-target on macOS)
[unix]
check-linux:
    @{{just_cmd}} {{ if os() == "linux" { "clippy" } else { "check-target " + target_linux } }}

# Check macOS code paths (full native workspace clippy on macOS; cross-target on Linux)
[unix]
check-macos:
    @{{just_cmd}} {{ if os() == "macos" { "clippy" } else { "check-target " + target_macos } }}

# Run fmt + clippy across Linux (gnu + musl) and macOS plus default-features check
[unix]
check-all-os: fmt-check check-skills check-default-features check-linux check-musl check-macos

[windows]
check-all-os distro=wsl_sandbox_distro: check-skills check-tests
    pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/wsl-sandbox.ps1 -Action check-all-os -Distro "{{distro}}"

# ---------------------------------------------------------------------------
# Per-OS build, check, and test recipes
# ---------------------------------------------------------------------------

# Build, check, and test for Linux (native on Linux; WSL 2 on Windows; cross-check on macOS)
[unix]
linux:
    @{{just_cmd}} {{ if os() == "linux" { "_native-full" } else { "_linux-cross" } }}

[windows]
linux: linux-wsl

# Build, check, and test for macOS (native on macOS; cross-check elsewhere)
[unix]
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
[unix]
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
[unix]
ci: fmt-check check-skills check-tests clippy build test dashboard

[windows]
ci: check-skills check-tests dashboard linux-wsl

# Full local CI on host OS plus cross-OS clippy checks for the other OS
[unix]
all-os: ci check-linux check-macos

[windows]
all-os: check-skills check-tests dashboard check-all-os linux-wsl

# Every check the CI runs, locally, before a release: host CI, cross-OS clippy, musl, Miri,
# and on Windows the native Linux suite in WSL2. macOS-only code still needs the GitHub run.
[windows]
release-check: check-skills check-tests dashboard check-all-os miri linux-wsl

[unix]
release-check: ci check-all-os miri

# List recent GitHub Actions CI runs (ubuntu-latest, macos-latest)
ci-status:
    gh run list --workflow ci.yml --limit 5

# Watch the latest GitHub Actions CI run across Linux and macOS
ci-watch:
    @{{just_cmd}} {{ if os() == "windows" { "_ci-watch-windows" } else { "_ci-watch-unix" } }}

# ---------------------------------------------------------------------------
# Internal helpers (hidden from `just --list`)
# ---------------------------------------------------------------------------

[unix]
_native-full: fmt-check clippy build test

[unix]
_miri-native *args:
    {{cargo_gc}} +{{miri_toolchain}} miri test --locked {{miri_crates}} {{args}}

[unix]
_linux-cross: check-linux
    @echo 'Note: Linux cross-check passed. Full native Linux build/test (with rusqlite/ring) runs on Linux or GitHub Actions (just ci-watch).'

[unix]
_macos-cross: check-macos
    @echo 'Note: macOS cross-check passed. Full native macOS build/test (with rusqlite/ring) runs on macOS or GitHub Actions (just ci-watch).'

_ci-watch-unix:
    run_id="$(gh run list --workflow ci.yml --limit 1 --json databaseId --jq '.[0].databaseId')" && gh run watch "$run_id" --compact --interval 15 --exit-status

_ci-watch-windows:
    $runId = gh run list --workflow ci.yml --limit 1 --json databaseId --jq '.[0].databaseId'; gh run watch $runId --compact --interval 15 --exit-status
