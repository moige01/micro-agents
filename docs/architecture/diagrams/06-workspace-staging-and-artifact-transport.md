# 6. Workspace Staging & Physical Artifact Transport

Covers host-staged repository **Workspaces** (cached bare git mirrors + immutable UID-normalized RO `ext4` block images attached at `/dev/vdc`), pre-`Exec` `/run/` input and `/run/runtime/*` staging over native `virtio-vsock` Port `5005`, and post-reap two-sided zero-trust harvesting of `/run/output.json` and `/run/artifacts/*` directly into the pluggable **Object Store**. Every component uses canonical terminology from [`GLOSSARY.md`](../../../GLOSSARY.md).

**Authoritative references:** [ADR-0004](../../adr/0004-oci-rootfs-guest-supervisor-and-rootless-podman-profile.md), [ADR-0010](../../adr/0010-host-staged-workspace-blocks-and-vsock-artifact-transport.md), [`v1-reference-scenario.md`](../v1-reference-scenario.md).

---

## 6A. Host-Staged Workspace Blocks (`/dev/vdc`)

Pre-reservation single-flight preparation of immutable RO `ext4` **Workspace** images, letting repo-reading **Micro Agents** inspect diffs offline with zero VCS network egress.

```mermaid
flowchart LR
    subgraph Sources["1. Trusted Flow Workspace Binding"]
        direction TB
        Git["Git Repository Source\nHost git fetch via Read Credential Profile\n(-c core.hooksPath=/dev/null\n -c protocol.ext.allow=never)\nDeepen to merge-base(base_sha..head_sha)"]
        Local["Local Dev Source (micro-agents dev)\nSnapshot local_path (.gitignore Respected)\nEphemeral Block Unlinked at Flow Run End"]
    end

    subgraph Cache["2. Host Workspace Cache ({runtime_dir}/workspaces/)"]
        direction TB
        Mirror[("Bare Git Mirror Cache\nmirrors/{repo_hash}.git\n(10 GiB LRU)")]
        Build["Build Sanitized RO ext4 Block\nDetached head_sha + Offline base_sha Ref\nStrip .git/hooks & Credentials\nNormalize UID/GID (≤ 2048 MiB)\nOpt-In Submodules / LFS / Sparse"]
        Snap[("Immutable RO Workspace Block\nsnapshots/{snapshot_key}.ext4\n(10 GiB LRU / 24h Idle TTL)\nRef-Counted While Mounted")]
    end

    subgraph Mount["3. Sandbox /workspace Mount (/dev/vdc)"]
        direction TB
        Mode{"Flow Workspace Mode?"}
        RO["read_only OR\ninherit_workspace: read_only_base\nDirect MS_RDONLY Mount at /workspace\n(Zero Copy-Up — Shared Across Steps & Consults)"]
        RW["read_write\nGuest overlayfs at /workspace\nLower = /dev/vdc (RO)\nUpper/Work = /dev/vdb (Ephemeral Scratch)"]
    end

    Git --> Mirror
    Mirror --> Build
    Local --> Build
    Build --> Snap
    Snap -->|"Attach /dev/vdc"| Mode
    Mode -- "Read-Only" --> RO
    Mode -- "Read-Write" --> RW

    classDef host fill:#dcfce7,stroke:#16a34a,color:#1f2937
    classDef store fill:#f3e8ff,stroke:#7c3aed,color:#1f2937
    classDef guest fill:#fee2e2,stroke:#dc2626,color:#1f2937

    class Git,Local,Build,Mode host
    class Mirror,Snap store
    class RO,RW guest
```

---

## 6B. Pre-Exec `/run/` Staging & Post-Reap Artifact Harvest (Port `5005`)

Scratch-disk-backed `/run/` staging before **Micro Agent** launch and two-sided zero-trust **Artifact** harvesting after PID 1 reaps the guest process tree — with **zero** host `ext4` parsing.

```mermaid
flowchart LR
    subgraph StagePhase["1. Pre-Exec Staging (Port 5005 — 256 KiB CBOR Chunks)"]
        direction TB
        HStage["Host Issues Stage (Port 5001)\nStreams Staged Inputs & CLI Profile Config"]
        GPull["Guest Supervisor (PID 1) Pulls on Port 5005\nWrites to Scratch Disk /dev/vdb (Never tmpfs)\nBind-Mounts MS_RDONLY,NOSUID,NODEV,NOEXEC (0440):\n- /run/input.json & /run/prompt.md\n- /run/inputs/* & /run/runtime/*\nCreates Writable /run/output.json, /run/artifacts/"]
    end

    subgraph ReapPhase["2. Post-Reap Outcome Routing"]
        direction TB
        Reap["PID 1 Reaps ENTIRE Unprivileged\nMicro Agent Process Tree First\n(Eliminates Harvest TOCTOU Races)"]
        Mode{"Outcome &\ncli.output_mode?"}
        FileHarv["Exit 0 (output_mode: file)\nPort 5005 Push: /run/output.json + /run/artifacts/*\nopenat + O_NOFOLLOW | O_CLOEXEC + fstat\n(Regular Files, Scratch st_dev, nlink == 1, Depth ≤ 8)"]
        StdoutHarv["Exit 0 (output_mode: stdout_json)\nHost CLI Profile Extracts JSON Directly\nfrom Port 5004 stdout (Zero Guest Writes)"]
        PartHarv["failed / execution_timeout\nBounded 5s partial: true Diagnostic Harvest\n(/run/output.json NEVER Trusted)"]
        SkipHarv["cancelled / VMM Crash / OOM\nSkip Port 5005 Harvest Completely\n(Keep Port 5004 Logs + Diagnostic Bundle)"]
    end

    subgraph VerifyPhase["3. Host Zero-Trust Verify & Persist"]
        direction TB
        Verify["Host Verification (Zero Host ext4 Parsing)\n- Re-Validate Relative Paths & Wire Caps\n- Scrub ma_sec_* Sentinel Tokens\n- Validate output.json vs. output_schema\n- Compute Content-Addressed SHA-256"]
        Store[("Object Store + state/runtime.db\nobjects/runs/{flow_run}/{inv}/output.json\nobjects/runs/{flow_run}/{inv}/artifacts/*\n+ Artifact Metadata & SHA-256 Digests")]
    end

    HStage --> GPull
    GPull -->|"Exec -> Exit"| Reap
    Reap --> Mode
    Mode -- "file" --> FileHarv
    Mode -- "stdout_json" --> StdoutHarv
    Mode -- "fail / timeout" --> PartHarv
    Mode -- "cancel / crash" --> SkipHarv
    FileHarv & StdoutHarv & PartHarv --> Verify
    Verify --> Store

    classDef host fill:#dcfce7,stroke:#16a34a,color:#1f2937
    classDef guest fill:#fee2e2,stroke:#dc2626,color:#1f2937
    classDef store fill:#f3e8ff,stroke:#7c3aed,color:#1f2937
    classDef warn fill:#ffedd5,stroke:#ea580c,color:#1f2937

    class HStage,Mode,StdoutHarv,Verify host
    class GPull,Reap,FileHarv guest
    class Store store
    class PartHarv,SkipHarv warn
```

---

## Scratch-Backed `/run/` Quotas & Mount Policy

| Path inside **Sandbox** | Mount / Permissions | V1 Quota | Purpose |
|---|---|---|---|
| `/run/input.json` | `MS_RDONLY,NOSUID,NODEV,NOEXEC` (`0440`) | `≤ 1 MiB` | Validated step or **Consultation** input JSON. |
| `/run/prompt.md` | `MS_RDONLY,NOSUID,NODEV,NOEXEC` (`0440`) | `≤ 1 MiB` | MiniJinja-rendered prompt. |
| `/run/inputs/*` | `MS_RDONLY,NOSUID,NODEV,NOEXEC` (`0440`) | `≤ 64 MiB`, `≤ 64` files (`≤ 32 MiB`/file) | Upstream **Artifacts** or **Consultation** `--attach` files. |
| `/run/runtime/*` | `MS_RDONLY,NOSUID,NODEV,NOEXEC` (`0440`) | Host-generated | Isolated CLI-profile config (`mcp-config.json`, `output-schema.json`) preventing collisions with `/run/inputs/*`. |
| `/run/output.json` | Writable on scratch `/dev/vdb` | `≤ 1 MiB` | Structured output in `output_mode: file` (host-materialized from Port `5004` in `output_mode: stdout_json`). |
| `/run/artifacts/*` | Writable on scratch `/dev/vdb` | `≤ 100 MiB`, `≤ 100` files (`≤ 50 MiB`/file) | Explicit **Artifacts** harvested over Port `5005` (no automatic PID 1 `git diff`). |
| `/run/consultations/{id}/artifacts/*` | Writable on scratch `/dev/vdb` | Bounded by scratch disk | Callee **Artifacts** downloaded on demand via `ma-consult` Port `5003` `FetchArtifact`. |
