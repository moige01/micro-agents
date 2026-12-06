---
name: codebase-explorer
description: >-
  Explore and explain how features or processes work inside the micro-agents
  codebase. Use when the user asks how something works in the source code (for
  example: "how do secrets work in the code?", "how does a sandbox make
  requests to external resources?", "trace flow execution", "how do crates
  interact for consultations?", or in Spanish: "cómo funcionan los secretos en
  el código", "explícame el flujo en el código", "traza cómo interactúan los
  módulos"). Traces live Rust and TypeScript files to produce a friendly
  walkthrough with a step-by-step call graph, cross-boundary interactions, edge
  cases, and clickable source links. For purely functional/operator usage or
  configuration questions without source code, use micro-agents-guide instead.
---

# Micro Agents Codebase Explorer

Trace live source code across the `micro-agents` repository and deliver a warm, clear **walkthrough** that explains how the pieces collaborate end-to-end—covering the mental model, step-by-step call graph, cross-boundary **seams**, and edge cases.

## Procedure

### 1. Scope the Question and Map Starting Points

1. Identify the exact end-to-end process the user is asking about (where it starts, what trust or process boundaries it crosses, and where it finishes).
2. Read [`references/crate-map.md`](references/crate-map.md) to locate the participating crates, trait seams (`crates/ma-core/src/traits.rs`), `virtio-vsock` ports (`5001`–`5005`), and relevant ADRs (`docs/adr/`).
3. If the question is genuinely ambiguous between two very different scopes (e.g., high-level runtime overview vs. one internal algorithm), pick the most useful end-to-end scope, state it briefly, and proceed.

**Done when:** Every crate, entrypoint, and cross-boundary seam involved in the user's question is identified.

### 2. Trace the Live Code End-to-End

Read the real source files before explaining anything—treat the live codebase as the single source of truth.

1. **Follow the execution spine**: start at the entrypoint (CLI command, HTTP route, webhook/poller, Flow runner, or guest binary) and trace calls forward until the process completes or persists its result.
2. **Cross every seam explicitly**:
   - **Trait dispatch**: connect trait definitions in `crates/ma-core/src/traits.rs` to their concrete implementations and where they are wired (`crates/ma-cli/src/server/` or `crates/ma-flow/src/`).
   - **Host ↔ Guest boundaries**: trace both sides of each `virtio-vsock` port defined in `crates/ma-proto/src/lib.rs` (e.g., `ma-guest-supervisor` or `ma-consult-bin` on the guest side, `ma-vmm` / `ma-vz-helper` bridge, and the host handler crate).
   - **Async & UI boundaries**: note spawned tasks, channels, SQLite/object-store handoffs, and HTTP/SSE links between `dashboard/src/` and `crates/ma-cli/src/server/`.
3. **Collect edge cases and guards directly from code**: inspect error variants, validation checks, timeouts, quotas/caps, anti-SSRF or zeroization guards, fail-closed paths, cancellation/cleanup logic, and backend differences (`firecracker`, `vz`, `fake`).
4. **Capture exact citations**: record concrete symbol names (structs, traits, functions, message variants) and exact file paths with line numbers as you read.
5. **Check the ADR if design intent matters**: skim the matching file in `docs/adr/` when explaining *why* a boundary or restriction exists.

**Done when:** Every hop in the main execution path and every notable guard or edge case is backed by files actually read in this turn, with verified symbol names and line ranges.

### 3. Present a Human-Friendly Walkthrough

Match the user's language and use canonical terminology from [`GLOSSARY.md`](../../../GLOSSARY.md) (`Micro Agent`, `Sandbox`, `Runtime`, `Flow`, `Invocation`, `Consultation`, `Action`, `Artifact`, `Guest Supervisor`, `Credential Proxy`, `Egress Policy`, `Secret`, `Credential Profile`, `Sentinel Token`, `Workspace`).

Organize the explanation in this order so the reader builds intuition before diving into details:

1. **Big-Picture Mental Model**
   - Explain the process in 2–4 friendly, plain-language sentences (use a quick everyday analogy when it clarifies a tricky security or isolation concept).
   - State the key invariant or trust boundary up front (e.g., *"the guest never sees raw secrets"*).

2. **The Cast of Characters (Participating Pieces)**
   - Give a compact table or list of the crates/modules involved, each piece's single responsibility, and a clickable link to its entry file.

3. **Step-by-Step Call Graph & Interactions**
   - Open with a visual **call/interaction diagram** showing the end-to-end flow across components and trust boundaries:
     - Use a clean Mermaid `sequenceDiagram` or `flowchart` (quoting node labels with parentheses/brackets), or a concise ASCII call graph when the user is reading in a plain terminal and an indented tree reads even more clearly.
   - Follow with **numbered walkthrough steps** matching the diagram. For each step:
     - Name the exact `Caller -> Callee` hop with clickable `[filename.rs](file:///abs/path#Lstart-Lend)` links.
     - Explain **what happens**, **what data crosses the seam**, and **why it happens here**.
     - Keep code excerpts surgical (2–6 lines or a key type/signature only when it makes a mechanism click); narrate the rest in approachable prose.

4. **Edge Cases, Guards & Failure Paths**
   - Group the real-world corner cases you found in the code (e.g., security checks, denied requests, timeouts, partial failures, backend differences, redaction/cleanup).
   - For each one, state: **trigger condition → what the code does → exact `[file.rs](file:///abs/path#Lstart-Lend)` location**.

5. **Where to Look Next** *(1–3 concise bullets)*
   - Point to the best integration/unit tests (e.g., `crates/<crate>/tests/`) or an adjacent subsystem to explore next.

**Done when:** A reader can understand the full flow without reading raw code first, see every component interaction and trust boundary clearly, recognize the key edge cases, and click straight to every cited file and line range.

## Quality Standards

- **Verify every symbol and line range** in files read during the current turn; link every referenced file with `[basename](file:///absolute/path#Lstart-Lend)` using forward slashes.
- **Spotlight interactions over raw dumps**: explain *how* module A hands off to module B and *what contract* connects them, keeping inline code short and purposeful.
- **Scale depth to the prompt**: for broad questions ("how do secrets work?"), trace the complete lifecycle end-to-end across crates; for focused questions ("how does anti-SSRF DNS rebinding protection work?"), zoom into every branch of that mechanism.
- **Stay strictly read-only**: this skill explores and explains code without modifying repository files.
