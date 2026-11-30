---
name: rust-code-review
description: Reviews Rust source code against Microsoft's Pragmatic Rust Guidelines and delivers a structured report where every finding states what is wrong, why it is wrong, and the change (suggested or applied). Two modes - review only (no edits) and review + fixes (applies the changes, verifies the build, then reports). Use this skill whenever the user asks to review, audit, check, critique or assess the quality of Rust code (.rs files, a crate, a workspace, a diff or a PR that contains Rust), or asks to fix, correct or clean up what such a review finds, even if they never mention guidelines. Triggers in Spanish too - "revisa este código Rust", "haz un code review del crate", "audita este módulo", "revisa y corrige", "aplica las correcciones del review". Not for writing new Rust features from scratch or debugging one specific runtime error.
---

# Rust code review

Review Rust code against the [Pragmatic Rust Guidelines](https://microsoft.github.io/rust-guidelines/)
and report every finding as: **what is wrong, why it is wrong, and the change**.

The guidelines are bundled with this skill:

- `references/checklist.md`: all 90 guidelines condensed into one table per area (rule, red flags,
  exceptions the documentation grants). Read it at the start of every review.
- `references/guidelines/<ID>.md`: the full text of one guideline per file (for example
  `references/guidelines/M-PANIC-IS-STOP.md`), with its rationale and examples.

## Two modes

| Mode | When | What you do |
| --- | --- | --- |
| **Review only** | The user asks to review, audit, check, "tell me what is wrong". | Do not modify any source file. Report each finding with a **suggested change**. |
| **Review + fixes** | The user asks to review *and* fix, correct, apply, clean up. | Review first, apply the changes, verify the build, then report each finding with the **applied change**. |

If the request does not make the mode clear, use review only: it is the mode that cannot surprise anyone.
Close the report by offering to apply the changes.

## Workflow

### 1. Establish scope and context

Scope is what the user pointed at: files, a directory, a crate, a diff or a PR. With no explicit target,
review the pending diff if the repository has one, otherwise the whole crate. State the scope in the report.

Many guidelines only apply to one kind of crate, so find out what you are looking at before judging it:

- **Library or application?** `src/lib.rs` vs `src/main.rs`, `[lib]` / `[[bin]]`, whether other crates
  depend on it, whether it is published. Library rules (error structs, `Send`, mockable I/O, no statics)
  are relaxed or irrelevant for applications, and the application rules do not apply to libraries.
- **Special areas present?** `unsafe`, FFI (`extern "C"`, `#[repr(C)]`), macros, `async`, logging.
  Skip the checklist areas that have no counterpart in the code.
- **Hot paths?** Only benchmarks, comments, docs or the user can tell you. Most performance guidelines
  apply to hot paths alone; without evidence of one, do not report them.

If a fact you cannot infer would change many findings (typically "is this crate consumed by other
crates?"), ask once. Otherwise pick the most plausible reading and write the assumption in the report.

### 2. Collect mechanical evidence

When `cargo` is available and the crate builds, run `cargo check --all-targets` and
`cargo clippy --all-targets`, plus `cargo test` when the tests are fast. The output gives you facts the
reading alone does not, and in fix mode it is the baseline that tells pre-existing failures apart from
ones your changes introduce. If the tools cannot run, continue and note it in the report.

In review-only mode, reading the code is the evidence. Do not build throwaway crates or tests to
reproduce each finding or to compile the code you suggest: that work roughly doubles the cost of a
review and rarely changes a conclusion. Run an experiment only when reading cannot settle whether a
critical finding is real, and say in the report which findings were confirmed that way.

### 3. Review

Read `references/checklist.md`, then read the code in scope completely. Review order follows impact:
Correctness first (soundness, `unsafe`, panics), then API design, then the rest.

From the checklist, shortlist the rules this code may break, then read their full texts in one batch
(`references/guidelines/<ID>.md`, read in parallel). Load only the shortlisted rules: everything read
stays in context for the rest of the review, so loading all 90 texts makes a review several times more
expensive without changing what it finds.

For each candidate finding:

1. Confirm in the full guideline text that the rule really covers this code. The checklist is an index;
   the guideline text carries the scope and nuance that prevent false positives.
2. Check whether the documentation itself grants an exception here (see "When a change may be skipped").
3. Work out the concrete change for this code, not generic advice. If you cannot say what should be
   written instead, the finding is not ready.

Report real bugs you notice that no guideline covers as well (logic errors, races, resource leaks).
Label them `GENERAL` instead of a guideline ID. A review that ignores an obvious bug because it has no
ID would fail the user.

When the same problem repeats (twelve public types without `Debug`), write one finding that lists every
location. The reader needs the pattern once, with all places to act on.

### 4. Severity

- **Critical**: can cause undefined behavior, crashes on valid input, data loss or a security leak.
  Typically M-UNSOUND, M-UNSAFE, M-PANIC-IS-STOP, sensitive data in logs.
- **Important**: other `must`-level rules, and API design problems that get expensive once callers
  depend on them (error types, public signatures, leaked types).
- **Minor**: `should`-level style, naming, documentation and performance hints.

### 5. Fix mode: apply and verify

Skip this step in review-only mode.

1. Apply the changes in severity order, each as the smallest edit that resolves the finding while
   preserving behavior. Update every call site, test and doc comment the change touches.
2. Changes must follow the guidelines themselves: a new panic needs a message, a new lint override uses
   `#[expect(..., reason = "...")]`, a new `unsafe` block needs safety reasoning.
3. Keep the review out of the code. No `// fixed per M-XXX` comments and no summary of applied rules in
   module docs: the guidelines call that meta documentation (M-NO-META-DESIGN-DOCUMENTATION). The
   report is where the review lives.
4. Re-run the commands from step 2. The build and tests must be at least as green as the baseline. If a
   change breaks something you cannot repair, revert that one change and report it as pending with the
   reason.
5. Do not commit, push or reformat unrelated code. The user reviews the diff.

Some changes reach beyond the reviewed code: breaking the public API of a crate others consume, adding a
dependency (mimalloc, a logging crate, a fast hasher), moving crates or restructuring the workspace,
raising the edition or MSRV. These are the user's call. Ask before applying them, all in one batch,
with your recommendation. Apply everything else without asking.

## When a change may be skipped

Every finding gets its change: suggested in review mode, applied in fix mode. A change may be left out
only when there is a justification for it, and there are exactly two valid sources:

1. **The documentation grants it.** The guideline itself describes this situation as acceptable. The
   "Exceptions in the doc" column of the checklist lists them, and the full text has the wording. For
   example: `println!` in a CLI whose stdout is its interface (M-LOG-NOT-PRINT), anyhow in an
   application (M-APP-ERROR), a `static` used purely as a performance cache (M-AVOID-STATICS), glob
   re-exports of `#[cfg]` platform modules (M-NO-GLOB-REEXPORTS), a panic without message inside a test
   (M-PANIC-MESSAGE), `lock().unwrap()` on a poisoned lock (M-PANIC-IS-STOP).
2. **The user grants it.** When the code deviates and whether that is acceptable depends on intent or
   on facts outside the code, ask. Their answer is the justification.

That a fix is large, tedious or touches many files is not a justification. M-UNSOUND has no exceptions
at all: unsound code is always a finding and always gets its change.

Do not silently drop a skipped change. List it under "Skipped changes" with its justification and
source, so the user can see the deviation was noticed and judged rather than missed. Only list real
deviations (the code does what a rule advises against); guidelines that simply do not apply to this
code are not mentioned.

If you need the user's decision and cannot ask (non-interactive run), do not guess: leave that code
untouched, mark the finding as pending, and put the exact question and your recommendation under
"Pending decisions".

## Report

The report is the final message of the review, written in the language the user is using (guideline
IDs, code and identifiers stay as they are). Write it to a file as well only when the user asks for one.

Both modes use the same structure. Only the third field of each finding changes: **Suggested change**
in review mode, **Applied change** in fix mode.

```markdown
# Rust code review: <crate or scope>

- **Mode:** Review only | Review + fixes
- **Scope:** <files, crate or diff reviewed>
- **Context:** <library / application / ..., and any assumption made>
- **Result:** <N> findings: <n> critical, <n> important, <n> minor
  (fix mode adds: <n> applied, <n> pending) (when any: plus <n> deviations skipped with justification)
- **Verification:** <cargo check / clippy / test results; in fix mode before → after; or why not run>

## Findings

### 1. <Short title> · `M-GUIDELINE-ID` · Critical | Important | Minor (fix mode adds: · Applied | Pending)

**Where:** `src/file.rs:42` (list every location when the problem repeats)

**What is wrong:** <the concrete problem in this code, quoting the offending lines>

**Why it is wrong:** <the guideline's reasoning applied to this code: what can go wrong, and for whom>

**Suggested change:** | **Applied change:** <the replacement code, as a before/after snippet or diff>

### 2. ...

### Minor findings

| # | Where | Guideline | What is wrong | Why it is wrong | Suggested change / Applied change |
| --- | --- | --- | --- | --- | --- |
| 7 | `src/store.rs:12` | M-PUBLIC-DEBUG | `pub struct Parcel` has no `Debug` | Callers cannot log it or use it in `assert_eq!` | Add `#[derive(Debug)]` |

## Skipped changes

| Where | Guideline | Deviation | Justification | Source |
| --- | --- | --- | --- | --- |
| `src/main.rs:18` | M-LOG-NOT-PRINT | `println!` for results | CLI writing to stdout as its user interface | Documentation |
| `src/api.rs:7` | M-SHORT-NAMES | `LegacyPaymentGatewayClient` | Name fixed by an external contract | User |

## Pending decisions

<Only when something awaits the user. One line per question: the finding number it belongs to,
the question, your recommendation.>
```

Order findings by severity, then by file. Omit "Skipped changes" and "Pending decisions" when empty.

Critical and important findings each get a full section. Minor findings go in the "Minor findings"
table, one row each, numbered in the same sequence: the reader's attention belongs on the findings that
can hurt them, and a page of prose per naming or doc nit buries those. A row still carries all three
fields, each in a short phrase, with the change as inline code. In fix mode the table gets a Status
column (Applied | Pending). Give a minor finding a full section only when its change cannot be
understood without a multi-line snippet.

The reader must be able to check the numbers in **Result** by counting, so keep these in step:

- Every finding is a numbered entry under "Findings" (a section or a table row), including the ones waiting for a decision. A
  pending finding keeps all three fields; its third field is **Suggested change**, since nothing was
  applied. N equals the number of entries, and the severity counts and the applied + pending counts
  each add up to N.
- Skipped deviations are not findings. They live only in the "Skipped changes" table and are counted
  separately.
- "Pending decisions" holds questions, not findings. A question about a finding that was applied (for
  example, the unknown reason behind a constant you just named) does not make that finding pending.

What makes each field useful:

- **What is wrong** names the specific code, not the rule. "`load()` calls `parse().unwrap()` on file
  content" is useful; "panics are misused" is not.
- **Why it is wrong** gives the consequence in this codebase. Use the guideline's rationale and make it
  concrete: "a malformed line in a user-supplied file aborts the whole process, and callers compiled
  with `panic = "abort"` cannot recover".
- **The change** is code the user could paste. In fix mode, describe what was actually changed,
  including call sites and tests that had to follow.

In Spanish the three fields are **Qué está mal**, **Por qué está mal** and **Cambio sugerido** /
**Cambio aplicado**; translate the remaining headings the same way for other languages.

## Keeping the guidelines current

`python scripts/update_guidelines.py` downloads the latest guideline text, regenerates
`references/guidelines/` and lists any guideline IDs missing from `references/checklist.md`. Run it only
when the user asks to update the guidelines.
