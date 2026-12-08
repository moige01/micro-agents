---
name: bump-version
description: >-
  Bump the workspace version in root Cargo.toml ([workspace.package]) and
  create a local annotated git tag (vX.Y.Z) using SemVer 2.0.0 rules from git
  changes since the last tag. Use when bumping the version, cutting a release,
  creating a version tag, or graduating to 1.0.0.
---

# Bump Workspace Version (SemVer 2.0.0)

Determine the next [Semantic Versioning 2.0.0](https://semver.org/lang/en/) version from git changes since the last version tag, update `[workspace.package].version` in root `Cargo.toml` (plus `Cargo.lock`), commit the bump, and create a local annotated `vX.Y.Z` git tag.

Consult [`references/semver-classification.md`](./references/semver-classification.md) when classifying borderline API changes across `micro-agents` surfaces (CLI, HTTP API, manifests/`runtime.toml`, `ma-proto`, Rust crates) or when handling pre-releases and build metadata.

## Steps

### 1. Check Repository State and Baseline Version

1. Verify the working tree is clean:

   ```bash
   git status --porcelain
   ```

   If uncommitted changes exist, stop and ask the user to commit or stash them before bumping.
2. Run every check the CI runs, locally:

   ```bash
   just release-check
   ```

   On failure, stop and report the failing step; a release starts from a green tree.
3. Confirm the latest CI run on the remote default branch is green:

   ```bash
   gh run list --workflow ci.yml --branch main --limit 1 --json databaseId,headSha,conclusion
   ```

   If its `conclusion` is `failure`, read `gh run view <databaseId> --log-failed`, stop, and report the failures: a red `main` means a test is already broken or flaky, and tagging on top of it publishes that.
4. Read the current `version` under `[workspace.package]` in root `Cargo.toml`.
5. Find the latest SemVer tag reachable from `HEAD`:

   ```bash
   git tag -l "v*" --merged HEAD --sort=-v:refname
   ```

   - If no `v*` tag exists, record **initial tag** mode.
   - If a tag exists and its version differs from `[workspace.package].version`, flag the drift to the user before proposing a version.

**Done when:** Working tree is clean, `just release-check` passed, the latest `main` CI run is green, current `[workspace.package].version` is read, and the baseline tag (or initial-tag state) is confirmed.

### 2. Inspect Git Changes Since the Last Version Tag

1. Collect every commit since the baseline tag:
   - With a baseline tag `<last_tag>`:

     ```bash
     git log <last_tag>..HEAD --oneline --stat
     ```

     If zero commits exist in `<last_tag>..HEAD`, stop and report that nothing has changed since `<last_tag>`.
   - Without any prior `v*` tag (initial tag):

     ```bash
     git log --oneline
     ```

2. Inspect diffs (`git show <sha>` or `git diff <last_tag>..HEAD -- <paths>`) whenever commit messages are insufficient to determine API compatibility.
3. Classify every unreleased commit into one of three SemVer categories:
   - **Breaking** — incompatible API, CLI, HTTP, wire-protocol, or manifest/config schema changes.
   - **Feature** — backward-compatible new functionality or deprecations.
   - **Fix** — backward-compatible bug fixes, performance/security fixes, refactors, docs, or tooling chores.

Consult [`references/semver-classification.md`](./references/semver-classification.md) if any change touches public surfaces and its compatibility impact is unclear.

**Done when:** Every commit in the release range is accounted for and assigned to Breaking, Feature, or Fix with concrete evidence from commit messages or diffs.

### 3. Compute the Next SemVer 2.0.0 Version

Apply SemVer 2.0.0 rules with the pre-1.0 guard to the current `MAJOR.MINOR.PATCH`:

| Current Version | Highest-Impact Change | Next Version |
| :--- | :--- | :--- |
| Initial tag (no prior `v*` tag) | Initial release of current version | `<current>` (e.g., `0.1.0`), unless the user requests a bump or `1.0.0` graduation |
| Pre-1.0 (`0.y.z`, Rule 4) | Breaking change or backward-compatible feature/deprecation | `0.(y+1).0` |
| Pre-1.0 (`0.y.z`, Rule 4) | Backward-compatible bug fix or internal-only release | `0.y.(z+1)` |
| Pre-1.0 (`0.y.z`, Rule 5) | Explicit user request to graduate to stable API | `1.0.0` |
| Stable (`>= 1.0.0`, Rule 8) | Breaking / incompatible API change | `(X+1).0.0` |
| Stable (`>= 1.0.0`, Rule 7) | Backward-compatible feature or deprecation | `X.(Y+1).0` |
| Stable (`>= 1.0.0`, Rule 6) | Backward-compatible bug fix or internal-only release | `X.Y.(Z+1)` |

- Apply pre-release (`-alpha.1`, `-rc.1`) or build metadata (`+...`) suffixes only when requested, following Rules 9–11 in [`references/semver-classification.md`](./references/semver-classification.md).
- Verify the target tag does not already exist:

  ```bash
  git tag -l "v<next>"
  ```

**Done when:** Next version `<next>`, target tag `v<next>`, and the SemVer rule justifying the bump are settled and `v<next>` does not exist.

### 4. Confirm the Proposed Version with the User

Present a concise proposal and wait for explicit user approval before modifying files, committing, or tagging (skip re-asking only when the user already confirmed the exact target version in the current turn):

- Current `[workspace.package].version` and baseline tag (or "none — initial tag")
- Categorized list of changes since the baseline tag (Breaking / Features / Fixes)
- Proposed version `<next>` and tag `v<next>` with the SemVer rationale

**Done when:** The user explicitly approves `<next>` and `v<next>` (or specifies an override such as `1.0.0` or a pre-release).

### 5. Update `Cargo.toml`, Refresh `Cargo.lock`, Commit, and Tag Locally

1. **When `<next>` differs from `[workspace.package].version`**:
   - Edit ONLY `version = "<next>"` inside `[workspace.package]` in root `Cargo.toml` (leave `[workspace.dependencies]` unchanged).
   - Refresh `Cargo.lock` so every member crate using `version.workspace = true` matches `<next>`:

     ```bash
     cargo update --workspace --offline
     ```

     (If offline resolution fails, run `cargo update --workspace`.)
   - Verify all workspace packages report `<next>` and inspect the diff:

     ```bash
     cargo metadata --no-deps --format-version 1
     git diff Cargo.toml Cargo.lock
     ```

   - Stage and commit both files:

     ```bash
     git add Cargo.toml Cargo.lock
     git commit -m "chore(release): bump version to v<next>"
     ```

2. **When `<next>` equals `[workspace.package].version`** (initial tag for an already-set version):
   - Verify `cargo update --workspace --offline` leaves `git status --porcelain` clean; skip creating a redundant bump commit.
3. Create a **local annotated git tag** `v<next>` with a concise categorized summary:

   ```bash
   git tag -a v<next> -m "Release v<next>" -m "<concise categorized summary>"
   ```

4. Keep the commit and tag local; output the exact push commands in Step 6 for the user to run when ready.

**Done when:** Every workspace crate in `cargo metadata --no-deps` reports `<next>`, `git status --porcelain` is clean, and `git tag -n9 v<next>` + `git rev-parse 'v<next>^{commit}'` match `HEAD`.

### 6. Publish Branch First, Tag After CI

The tag push reruns CI and a published tag should never need `--force`, so the tag goes out only after the bump commit is green on the remote. Push only when the user asks; otherwise print these commands in order:

1. `git push origin <branch>`
2. `just ci-watch`, and wait for the run on the bump commit to finish green. macOS-only code is checked only there.
3. On a red run: fix forward on `<branch>`, push, re-tag locally with `git tag -d v<next>` and `git tag -a v<next> ...` (the tag is still unpublished), and repeat from 2.
4. `git push origin v<next>`

**Done when:** The CI run on the tagged commit is green and `git ls-remote --tags origin 'v<next>^{}'` points at it, or the user has the ordered commands.

### 7. Report Summary

Report concisely:

1. Version transition (`<old>` -> `<next>`) and tag (`v<next>`) with target commit SHA.
2. Files updated (`Cargo.toml`, `Cargo.lock`, or none for an initial tag) and verification results.
3. Publish state: pushed and CI-green, or the ordered commands from Step 6.
