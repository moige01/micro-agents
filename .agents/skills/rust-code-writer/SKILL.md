---
name: rust-code-writer
description: >-
  Implement, fix or refactor Rust in a Cargo project test-first (TDD), shaped
  by Microsoft's Pragmatic Rust Guidelines and the Rust API Guidelines.
---

# Rust Code Writer

Turn a description of behavior into Rust that looks like the best of the ecosystem, with every behavior proven by a test that was written first.

- **The tests say what the code does.** They are the executable form of the user's description, so they come first.
- **The rules say how the code is shaped.** 90 guidelines in `rules/`, each with an ID like `M-STRONG-TYPES` and its rationale, complement the [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/checklist.html).

## Workflow

1. Orient: where does this code live, and is it a library or an application?
2. Design: the public signature and a list of behaviors to test.
3. Red, green, refactor: one behavior at a time.
4. Verify: format, lint, test.
5. Report.

### 1. Orient

Done when you know the crate kind, the edition and lints in force, and where the tests live.

**Inside an existing Cargo project**, read the manifest (edition, dependencies, lints, features), the module you will touch, the existing error type, and how the existing tests are written. Where the project's conventions and this skill disagree, the project wins, because code that matches its surroundings is worth more than code that matches a guideline. Keep the edition and lint configuration as found, and add a dependency only when it clearly beats a few lines of `std`, naming it in the report.

**With no project**, create one with `cargo new --lib <name>`:

- Put the logic in a library even when the deliverable is a CLI (`src/lib.rs` plus a thin `src/main.rs`). Integration tests cannot import a binary crate, so logic left in `main.rs` cannot be driven by tests.
- Append `assets/lints.toml` to `Cargo.toml` (M-STATIC-VERIFICATION). Its `clippy::cargo` group demands package metadata, so either fill in `description`, `license`, `repository`, `readme`, `keywords` and `categories`, or set `publish = false` when the crate is not meant for crates.io.

**Library or application?** It changes error handling (see below) and how much API polish is due. A crate other crates depend on is a library.

**When the description is ambiguous**, ask one short question only if the answer changes the public API. Otherwise pick what `std` or the wider ecosystem would do, say so in the report, and pin the choice with a test. An assumption written as a test is easy to find and cheap to change.

### 2. Design: signature and test list

Done when the public signature is written down and every happy path, edge and failure is a line on the test list, simplest first. Shape the API so tests never need the outside world: take `impl Read` or `&str` instead of paths (M-IMPL-IO), and pass in time, randomness and environment (M-MOCKABLE-SYSCALLS). Read [references/tdd-workflow.md](references/tdd-workflow.md) before writing the list.

### 3. Red, green, refactor

Done when every behavior on the list has gone red, then green, and the full suite is green after the last refactor.

- **Red.** Write the test, add a `todo!()` signature if needed, run `cargo test`, and watch it fail for the expected reason. A test you have not seen fail may never run at all.
- **Green.** Least code that passes; run the whole suite.
- **Refactor.** Apply the rules below while green; run the suite again.

Take one test at a time, and write production logic only for a failing test. A bug fix starts with a failing reproduction. Read [references/tdd-workflow.md](references/tdd-workflow.md) for test placement and what makes a test good (M-TAUTOLOGICAL-TESTS).

### 4. Verify

Done when `cargo fmt`, `cargo clippy --all-targets --all-features -- -D warnings` and `cargo test --all-features` (or the repo's `just` recipes) have each been seen to pass. Override a lint with `#[expect(..., reason = "...")]` (M-LINT-OVERRIDE-EXPECT). Run Miri if you wrote `unsafe`. Report any check that could not run as skipped.

### 5. Report

Reply with **What was built**, **TDD log**, **Assumptions** and **Verification**. Copy the shape from [references/verification-and-report.md](references/verification-and-report.md). Source files and doc comments describe what the code does now (M-NO-META-DESIGN-DOCUMENTATION).

## Shaping the code

The rules that apply to almost any Rust you write. Each names its guideline; the full text with examples is in `rules/`.

### Solve it the Rust way (M-RUST-SHAPED)

Write Rust-shaped code: enums and pattern matching, `Option` and `Result` combinators, iterators and `collect()`, borrowing in and returning owned values, and plain traits only where more than one implementation exists. If the code would look at home in Java, C#, Python or C++, rethink it.

### Types and signatures

- **Make invalid states unrepresentable.** Prefer a type that cannot hold a bad value over a runtime check. A newtype that encodes an invariant (a percentage, a non-empty name) keeps its field private and validates in a fallible constructor (`TryFrom`, `FromStr`, or `fn from_x(..) -> Result<Self, _>`), with no infallible `From` (M-STRONG-TYPES-GUARD). Anything that names a file is a `Path` (M-STRONG-TYPES).
- **Be liberal in what functions accept:** `impl AsRef<str>`, `impl AsRef<Path>`, `impl AsRef<[u8]>` when ownership is not needed (M-IMPL-ASREF); `impl Read` / `impl Write` instead of files (M-IMPL-IO); `impl RangeBounds<T>` instead of a `(low, high)` pair (M-IMPL-RANGEBOUNDS). Put these bounds on functions, not struct definitions.
- **Keep signatures plain.** Public signatures use owned and borrowed values; `Arc`, `Rc`, `Box`, `RefCell` and `Mutex` stay inside (M-AVOID-WRAPPERS), and callers never spell out nested type parameters (M-SIMPLE-ABSTRACTIONS). When a dependency must vary, prefer a concrete type, then a generic, then `dyn Trait` (M-DI-HIERARCHY).
- **Functionality lives where callers look for it.** Core operations are inherent methods; trait impls forward to them (M-ESSENTIAL-FN-INHERENT). A function with no natural receiver is a free function (M-REGULAR-FN).
- **Construction scales with complexity.** `new` plus up to two `with_x` variants; four or more parameters get grouped into helper types (M-INIT-CASCADED); four or more optional permutations get a builder reached through `Foo::builder()`, with setters named `x()` and validation in a `Result`-returning `build()` (M-INIT-BUILDER, M-BUILD-RESULT).
- **Derive eagerly.** Every public type is `Debug` (M-PUBLIC-DEBUG), and gets `Clone`, `Copy`, `PartialEq`, `Eq`, `Hash`, `PartialOrd`, `Ord` and `Default` wherever they make sense (C-COMMON-TRAITS). Types meant to be read by people implement `Display` (M-PUBLIC-DISPLAY). A type holding a secret gets a hand-written `Debug` that redacts it, with a test proving it.

### Names

Short and specific: at most two words (`AppConfig`, not `GlobalApplicationConfig`), with the module name left out of the item (`cart::Item`) (M-SHORT-NAMES). Say what the thing is or does, in place of `Service`, `Manager`, `Factory`, `Helper` or `Util` (M-WEASEL-WORDS). Conversions follow `as_` (free borrow), `to_` (costly copy), `into_` (consuming) (C-CONV); getters drop the `get_` prefix (C-GETTER). The same parameters appear in the same order everywhere (M-PARAMETER-CONSISTENCY).

### Errors and panics

- **Bad input is an error; a bug is a panic.** Anything that can fail because of what the caller or the world supplied returns `Result`. A broken internal invariant or contract violation panics, with a message that names what went wrong and the values involved (M-PANIC-ON-BUG, M-PANIC-MESSAGE). Panics mean stop; ordinary failure travels as `Result` (M-PANIC-IS-STOP). Outside tests, `unwrap()` is reserved for cases that truly cannot fail, written as `expect("why this cannot fail")`.
- **In a library**, an error is a situation-specific struct (`ParseError`, or just `Error` for a small crate), not one enum for the whole crate. It holds a private kind and a `Backtrace`, exposes `is_xxx()` predicates rather than the kind enum itself, and implements `Display` and `std::error::Error` (M-ERRORS-CANONICAL-STRUCTS). Read `rules/ux-errors-canonical-structs.md` before writing the first error type in a crate. Implement `From<Upstream>` once so `?` does the conversion (M-FROM-ERROR).
- **In an application**, `anyhow` or `eyre` is fine, used consistently (M-APP-ERROR).

### Documentation

Every public item gets a doc comment whose first sentence fits on one line, about fifteen words (M-FIRST-DOC-SENTENCE). Add `# Examples`, and `# Errors`, `# Panics` or `# Safety` whenever they apply (M-CANONICAL-DOCS). Explain parameters in prose. Public modules get `//!` docs (M-MODULE-DOCS). A hard-coded number or string that is not self-evident becomes a named `const` with a comment on why that value (M-DOCUMENTED-MAGIC).

### Modules and state

Each public item is reachable by exactly one path (M-SINGLE-ITEM-PATH); export items by name and skip globs and `prelude` (M-NO-GLOB-REEXPORTS, M-NO-PRELUDE). State that correctness depends on travels through values, not `static` or thread-locals (M-AVOID-STATICS). Library code reports through return values and logging; only a CLI writes to stdout (M-LOG-NOT-PRINT).

### Unsafe

Reach for safe Rust. The valid reasons for `unsafe` are a novel abstraction, a measured performance need, or FFI; every `unsafe` block carries a `// SAFETY:` comment; a safe function can never cause undefined behavior (M-UNSAFE, M-UNSOUND). If the task seems to need `unsafe`, read `rules/safe-unsafe.md` and `rules/safe-unsound.md` first.

### Performance that costs nothing

Build collections with `collect()` or `with_capacity` when the size is known (M-INITIAL-CAPACITY). Restructure the borrow instead of cloning to satisfy it. Keep allocation and formatting out of loops. Anything beyond that needs a benchmark first (M-HOTPATH).

## Rules

Each guideline is one file in `rules/`, named `<prefix>-<slug>.md` after its category (`M-ERRORS-CANONICAL-STRUCTS` lives in `rules/ux-errors-canonical-structs.md`). List the directory to find a rule by name, and read only the rules the task touches.

| Prefix | Open these when the task involves |
|---|---|
| `ux-` | A public library API, error types, builders, traits for injection |
| `resil-` | I/O, clocks, randomness, mocking, test utilities, newtypes |
| `interop-` | Third-party types in signatures, `Send` futures, native handles |
| `build-` | Cargo features, `-sys` crates, platform support |
| `app-` | A binary: error crate, allocator, target CPU |
| `safe-` | `unsafe`, panics, soundness |
| `uni-` | Logging and telemetry, lint setup, naming questions |
| `doc-` | Doc comments and module docs |
| `perf-` | Hot paths, async, allocation, throughput |
| `macro-` | Declarative or procedural macros |
| `ffi-` | C bindings or exporting a C API |
| `proj-` | A workspace, several crates, MSRV |
| `ai-` | Porting from another language, test quality |

## References

| File | Open it when |
|---|---|
| [tdd-workflow.md](references/tdd-workflow.md) | Writing the test list, placing tests, judging test quality |
| [verification-and-report.md](references/verification-and-report.md) | Writing the final report |
| [rule-index.md](references/rule-index.md) | You need a rule's ID but not its category |
| [sources.md](references/sources.md) | Updating the skill: upstream sources, rule file format, `scripts/sync_guidelines.py` |

`assets/lints.toml` is the lint table for new projects.
