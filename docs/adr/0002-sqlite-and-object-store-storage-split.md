# SQLite and Pluggable Object Store Storage Split

The **Runtime** stores small transactional state (deduplicated **Trigger Events**, **Flow Run** and step state machines, polling cursors, dead-letter records, and **Artifact** metadata references) in embedded SQLite (WAL mode), while storing versioned manifest bundles, immutable **Flow Run** definition snapshots, and harvested **Artifacts** in a pluggable **Object Store** (the `ObjectStore` trait in `ma-core`, whose only V1 implementation is the zero-dependency local `file://` backend; S3-compatible stores are deferred, and `runtime.toml` rejects other URL schemes at startup). We chose this split to keep SQLite small, fast, and crash-safe while cleanly supporting large **Artifacts** and giving single-host V1 a direct migration path to multi-node V2.

## Considered Options

- **SQLite-only storage (manifests and blobs in SQLite)**: Simpler initial footprint, but bloats the transactional database with large diffs, logs, and reports, and creates a hard rewrite boundary when scaling to multi-node **Runtimes**.
- **Raw local POSIX directories without an Object Store abstraction**: Easy on a single host, but leaks filesystem assumptions into manifest loading and **Artifact** passing between steps.

## Consequences

- **Sandboxes** never receive Object Store credentials or network access; the host **Runtime** stages declared inputs into `/run/` before boot and harvests `/run/output.json`, `/run/artifacts/*`, and logs into the Object Store after exit.
- Manifests are authored in Git or locally, strictly validated via `micro-agents validate`, and published as immutable content-addressed bundles so every **Flow Run** stays permanently reproducible.
