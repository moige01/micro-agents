# SemVer 2.0.0 Classification Reference (`micro-agents`)

Authoritative specification: [Semantic Versioning 2.0.0](https://semver.org/lang/en/).

## Core SemVer 2.0.0 Rules

- **Format (Rule 2):** `MAJOR.MINOR.PATCH` as non-negative integers without leading zeros (e.g., `1.9.0`, never `01.9.0`).
- **Immutability (Rule 3):** Once a version tag is published, never move or overwrite that tag; ship fixes as a new version.
- **Pre-1.0 development (Rule 4):** Major version `0` (`0.y.z`) is for initial development. Under this repository's policy:
  - Breaking changes and backward-compatible features/deprecations bump **MINOR** (`0.(y+1).0`).
  - Backward-compatible bug fixes and internal-only releases bump **PATCH** (`0.y.(z+1)`).
  - Never auto-bump from `0.y.z` to `1.0.0`; graduate to `1.0.0` only when explicitly requested.
- **Public API definition (Rule 5):** `1.0.0` declares the public API stable.
- **PATCH (Rule 6):** `X.Y.(Z+1)` for backward-compatible bug fixes (and internal refactors, docs, CI, or test-only changes when cutting a release).
- **MINOR (Rule 7):** `X.(Y+1).0` (resetting PATCH to `0`) for backward-compatible new functionality or marking existing public API as deprecated. May also include patch-level changes.
- **MAJOR (Rule 8):** `(X+1).0.0` (resetting MINOR and PATCH to `0`) for any backward-incompatible public API change. May also include minor and patch-level changes.
- **Pre-release (Rule 9):** Append `-<id>.<id>...` using ASCII alphanumerics and hyphens (`[0-9A-Za-z-]`), non-empty, numeric identifiers without leading zeros (e.g., `1.0.0-alpha.1`, `1.0.0-rc.1`). Pre-release versions have lower precedence than the associated normal version (`1.0.0-rc.1 < 1.0.0`).
- **Build metadata (Rule 10):** Append `+<id>.<id>...` (`[0-9A-Za-z-]`). Build metadata MUST be ignored when determining version precedence.
- **Precedence (Rule 11):** Compare MAJOR, MINOR, PATCH numerically; normal > pre-release; compare dot-separated pre-release identifiers left-to-right (numeric numerically, alphanumeric lexically, numeric < alphanumeric, shorter < longer).

## Classifying `micro-agents` Changes

Evaluate every commit against all public surfaces of `micro-agents`:

| Surface | Breaking (MAJOR on `>=1.0`, MINOR on `0.y.z`) | Feature (MINOR) | Fix (PATCH) |
| :--- | :--- | :--- | :--- |
| **CLI (`ma-cli`)** | Removing/renaming subcommands or flags; changing default semantics incompatibly; changing `--json` output schema fields incompatibly; changing documented exit codes. | Adding new subcommands, optional flags, or additive JSON output fields; deprecating a flag while keeping it working. | Fixing command bugs, error messages, help text, or internal CLI plumbing without changing contracts. |
| **HTTP / Operator / Webhook API** | Removing/renaming routes; removing/renaming response fields; adding required request fields; tightening auth or status codes incompatibly. | Adding new endpoints, optional query/body parameters, or additive response fields. | Fixing status/handling bugs, performance, logging, or internal middleware without altering contracts. |
| **Manifests & `runtime.toml`** | Removing/renaming keys; adding new required fields; changing field types/defaults incompatibly; breaking `schema_version` compatibility (note `#[serde(deny_unknown_fields)]`). | Adding new optional fields with backward-compatible defaults; adding new trigger/connector/VMM variants. | Fixing validation edge cases, error diagnostics, or documentation. |
| **Wire Protocol (`ma-proto`)** | Incompatible CBOR framing/tag/field changes between host and guest supervisor or `ma-consult`. | Adding backward-compatible optional fields or new message variants negotiated safely. | Fixing serialization/framing bugs without altering wire compatibility. |
| **Rust Workspace Crates (`crates/*`)** | Removing/renaming public items; changing function signatures, trait bounds, enum variants (without `#[non_exhaustive]`), or error predicate contracts. | Adding new public types, methods, optional config fields, or features. | Internal refactors, bug fixes, clippy/lint fixes, test additions, CI/doc/skill updates. |

## Edge Cases

- **Multiple commits in one release:** The highest-impact category across the entire `<last_tag>..HEAD` range wins (`Breaking > Feature > Fix`).
- **Reverted commits:** If commit B cleanly reverts commit A within the same release range, ignore both when classifying (net diff is empty).
- **Merge commits:** Use `git log <last_tag>..HEAD --oneline` (or inspect `git diff <last_tag>..HEAD --stat`) so both squashed PRs and merge-commit histories are evaluated on net code changes rather than commit noise alone.
- **Internal-only changes (docs, CI, skills, refactors):** Classify under **Fix** (PATCH) if the user explicitly asks to cut a release; note in the proposal that only internal/non-functional changes exist so the user can choose to skip or proceed with a PATCH bump.
- **Pre-release transitions:**
  - Starting a pre-release from `1.2.3`: bump the target base version first (e.g., `1.3.0-rc.1` or `2.0.0-alpha.1`).
  - Incrementing an active pre-release: `1.3.0-rc.1` -> `1.3.0-rc.2`, or promote to `1.3.0-rc.1` -> `1.3.0`.
  - Never decrement a version (e.g., `1.3.0-rc.1` cannot become `1.2.4`).
