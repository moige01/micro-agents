# Host-Only Output-Driven Actions

Mutating external **Actions** (such as posting pull request reviews, approving PRs, or adding labels) execute exclusively on the trusted host **Runtime** from schema-validated `/run/output.json` outputs produced by **Invocations**, never from inside a **Sandbox**. We chose this to preserve a strict zero-trust boundary where untrusted coding agent CLIs never hold VCS write credentials or access live write proxies, containing prompt-injection blast radius while enabling trusted target binding, human-approval gates, and deterministic idempotency.

## Considered Options

- **Policy-enforced live write proxy inside Sandboxes**: Would allow coding agent CLIs to mutate external systems mid-run, but expands the prompt-injection attack surface, complicates retry and crash-recovery idempotency, and couples **Sandbox** guest tooling to provider-specific write APIs.

## Consequences

- Every **Micro Agent** that drives external side effects must declare a strict JSON Schema (`output_schema`) and write its final structured result to `/run/output.json`.
- Target scope (such as repository and PR number) is bound on the host from trusted **Trigger Event** / **Flow** context rather than untrusted **Micro Agent** output.
- Interactive mid-run mutations (if ever needed in a future version) will require an explicit, separately audited policy extension rather than bypassing the output-driven default.
