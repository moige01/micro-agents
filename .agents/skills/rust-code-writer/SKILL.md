---
name: rust-code-writer
description: Writes idiomatic, clean Rust from a description of what the code should do, test-first (TDD, red-green-refactor), following Microsoft's Pragmatic Rust Guidelines and the Rust API Guidelines. Use this skill whenever the user asks to write, implement, create, add or extend Rust code (a function, type, module, crate, CLI or library) or describes a behavior they want inside a Cargo project, even if they never mention tests, TDD or guidelines. Also use it for behavior changes and bug fixes in Rust, which start with a failing regression test. Triggers in Spanish too, e.g. "escribe/implementa/crea ... en Rust", "agrega una función al crate", "código Rust idiomático", "hazlo con TDD". Not for explaining Rust concepts, reviewing code without changing it, or build and CI configuration on its own.
---

# Rust Code Writer

Turn a description of behavior into Rust that looks like the best of the ecosystem, with every behavior proven by a test that was written first.

Two things decide whether the result is good:

- **The tests say what the code does.** They are the executable form of the user's description, so they come first.
- **The guidelines say how the code is shaped.** The bundled [Pragmatic Rust Guidelines](references/INDEX.md) (90 rules with IDs like `M-STRONG-TYPES`, each with its rationale) complement the upstream [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/checklist.html).

Reply in the language the user wrote in. Code, identifiers and doc comments stay in English unless the project already does otherwise.

## Workflow

1. Orient: where does this code live, and is it a library or an application?
2. Design: the public signature and a list of behaviors to test.
3. Red, green, refactor: one behavior at a time.
4. Verify: format, lint, test.
5. Report.

### 1. Orient

**Inside an existing Cargo project**, read before writing: the manifest (edition, dependencies, lints, features), the module you will touch, the existing error type, and how the existing tests are written. Where the project's conventions and this skill disagree, the project wins, because code that matches its surroundings is worth more than code that matches a guideline. Leave the edition and lint configuration alone, and add a dependency only when it clearly beats a few lines of `std`, naming it in the report.

**With no project**, create one with `cargo new --lib <name>`:

- Put the logic in a library even when the deliverable is a CLI (`src/lib.rs` plus a thin `src/main.rs`). Integration tests cannot import a binary crate, so logic left in `main.rs` cannot be driven by tests.
- Keep the edition `cargo new` picks, which is the latest stable one (M-LATEST-EDITION).
- Append `assets/lints.toml` to `Cargo.toml` (M-STATIC-VERIFICATION). Its `clippy::cargo` group demands package metadata, so either fill in `description`, `license`, `repository`, `readme`, `keywords` and `categories`, or set `publish = false` when the crate is not meant for crates.io.

**Library or application?** It changes error handling (see below) and how much API polish is due. A crate other crates depend on is a library.

**When the description is ambiguous**, ask one short question only if the answer changes the public API. Otherwise pick what `std` or the wider ecosystem would do, say so in the report, and pin the choice with a test. An assumption written as a test is easy to find and cheap to change.

### 2. Design: signature and test list

Before any code, write down (in your reply or your head, not in the source) the public signature and the behaviors it must have: the happy path, the edges (empty, boundary, overflow, non-ASCII, duplicates), and each way it can fail. Each line becomes one test. Order them simplest first, so each cycle forces a little more of the implementation.

Shape the API so that tests never need the outside world. This is the same shape the guidelines ask for anyway:

- Parsing or processing data: take `impl std::io::Read` or `&str`, not a file path (M-IMPL-IO). Tests pass a string literal.
- Time, randomness, environment, network: pass the dependency in, so tests control it (M-MOCKABLE-SYSCALLS). A test that calls `sleep` or reads the real clock is slow and flaky.

### 3. Red, green, refactor

Take the next behavior from the list and go around once:

**Red.** Write the test, run `cargo test`, and watch it fail for the reason you expect. The first failure is usually a compile error because the item does not exist yet; that counts. Then add just the signature with a `todo!()` body and run again, so the test compiles, is discovered, and fails at run time. Seeing the failure matters in Rust specifically: a test file that is not part of the module tree, or a function missing `#[test]`, never runs and never complains, and a test you have not seen fail may be one of those, or may pass for the wrong reason.

**Green.** Write the least code that makes the test pass. Run the whole suite, not just the new test.

**Refactor.** With everything green, clean up: names, duplication, types, docs. This is where the guidelines below are applied. Run the suite again.

Do not write several tests ahead, and do not write production logic that no failing test asked for. Derives, doc comments, and conventional trait impls (`Debug`, `Display`, `From`) are shape rather than logic and can be added while refactoring.

For a **bug fix**, the first step is a test that reproduces the bug and fails. Then fix it.

#### Where tests live

- `tests/*.rs` for anything reachable through the public API (M-INTEGRATION-TESTS). Prefer these: they exercise the crate the way a user does and keep `src/` readable.
- `#[cfg(test)] mod tests` inside the module only for private internals that cannot be reached from outside.
- A `# Examples` block on each public item. Doc examples run under `cargo test`, so they are documentation that cannot go stale.

Match the project's existing test layout when it has one.

#### What a good test looks like

- The name states the behavior: `rejects_empty_input`, `rounds_half_to_even`. Not `test_parse_2`.
- It asserts observable behavior through the public API against expected values you worked out by hand. A test that recomputes the answer with the same logic as the implementation, or that restates a constant, passes by construction and proves nothing (M-TAUTOLOGICAL-TESTS). Prefer asserting a property the result must have.
- For failures, assert which error it is (`err.is_empty_input()`, `matches!`), not the text of its message. Messages get reworded; kinds are API.
- It is deterministic and fast: no sleeping, no real clock, no network, no shared files.
- `unwrap()` and `expect()` are fine in tests, and assertion messages are optional there.

### 4. Verify

```bash
cargo fmt
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

Fix what the tools report in the code. When a lint is genuinely wrong for a spot, override it with `#[expect(clippy::name, reason = "...")]`, not `#[allow]`, so the override complains once it is no longer needed (M-LINT-OVERRIDE-EXPECT). If you wrote `unsafe`, also run the tests under Miri. If a tool is missing or a command could not run, say so in the report; never report a check you did not see pass.

### 5. Report

Keep it short, in this shape:

```markdown
## What was built
One or two sentences and the files touched.

## TDD log
| # | Test | Red (why it failed) | Green |
|---|------|---------------------|-------|
| 1 | `parses_plain_seconds` | `todo!()` panic in `parse` | split number and unit |

## Assumptions
Choices the description left open, each with the test that pins it.

## Verification
The commands run and their results, plus anything skipped and why.
```

The log belongs in the reply only. Source files and doc comments describe what the code does now, never how it came to be or which guidelines it follows (M-NO-META-DESIGN-DOCUMENTATION).

## Shaping the code

These are the rules that apply to almost any Rust you will write. Each names its guideline; the full text with examples is in `references/`.

### Solve it the Rust way (M-RUST-SHAPED)

Do not carry patterns over from Java, C#, Python or C++. No interface per type, no trait with a single implementation "for testability", no getter and setter pair per field, no null-style sentinel values, no inheritance emulated with `Deref`. Reach for enums and pattern matching, `Option` and `Result` combinators, iterators and `collect()` rather than index loops and `push`, and borrowing in while returning owned values. If the code would look at home in another language, rethink it.

### Types and signatures

- **Make invalid states unrepresentable.** Prefer a type that cannot hold a bad value over a runtime check. A newtype that encodes an invariant (a percentage, a non-empty name) keeps its field private and validates in a fallible constructor (`TryFrom`, `FromStr`, or `fn from_x(..) -> Result<Self, _>`), and offers no infallible `From` (M-STRONG-TYPES-GUARD). Anything that names a file is a `Path`, not a `String` (M-STRONG-TYPES).
- **Be liberal in what functions accept:** `impl AsRef<str>`, `impl AsRef<Path>`, `impl AsRef<[u8]>` when ownership is not needed (M-IMPL-ASREF); `impl Read` / `impl Write` instead of files (M-IMPL-IO); `impl RangeBounds<T>` instead of a `(low, high)` pair (M-IMPL-RANGEBOUNDS). Keep these bounds on functions, not on struct definitions.
- **Keep signatures plain.** No `Arc`, `Rc`, `Box`, `RefCell` or `Mutex` in public signatures (M-AVOID-WRAPPERS), and no nested type parameters for callers to spell out (M-SIMPLE-ABSTRACTIONS). When a dependency must vary, prefer a concrete type, then a generic, then `dyn Trait` (M-DI-HIERARCHY).
- **Functionality lives where callers look for it.** Core operations are inherent methods; trait impls forward to them (M-ESSENTIAL-FN-INHERENT). A function with no natural receiver is a free function, not an associated one (M-REGULAR-FN).
- **Construction scales with complexity.** `new` plus up to two `with_x` variants; four or more parameters get grouped into helper types (M-INIT-CASCADED); four or more optional permutations get a builder reached through `Foo::builder()`, with setters named `x()` and validation in a `Result`-returning `build()` (M-INIT-BUILDER, M-BUILD-RESULT).
- **Derive eagerly.** Every public type is `Debug` (M-PUBLIC-DEBUG), and gets `Clone`, `Copy`, `PartialEq`, `Eq`, `Hash`, `PartialOrd`, `Ord` and `Default` wherever they make sense (C-COMMON-TRAITS). Types meant to be read by people implement `Display` (M-PUBLIC-DISPLAY). A type holding a secret gets a hand-written `Debug` that redacts it, with a test proving it.

### Names

Short and specific: at most two words (`AppConfig`, not `GlobalApplicationConfig`), no module name repeated in the item (`cart::Item`, not `cart::CartItem`) (M-SHORT-NAMES). No `Service`, `Manager`, `Factory`, `Helper` or `Util`; say what the thing is or does (M-WEASEL-WORDS). Conversions follow `as_` (free borrow), `to_` (costly copy), `into_` (consuming) (C-CONV); getters have no `get_` prefix (C-GETTER). The same parameters appear in the same order everywhere (M-PARAMETER-CONSISTENCY).

### Errors and panics

- **Bad input is an error; a bug is a panic.** Anything that can fail because of what the caller or the world supplied returns `Result`. A broken internal invariant or contract violation panics, with a message that names what went wrong and the values involved (M-PANIC-ON-BUG, M-PANIC-MESSAGE). Panics are never used to signal ordinary failure, and never assumed to be caught (M-PANIC-IS-STOP). Outside tests, `unwrap()` is reserved for cases that truly cannot fail, written as `expect("why this cannot fail")`.
- **In a library**, an error is a situation-specific struct (`ParseError`, or just `Error` for a small crate), not one enum for the whole crate. It holds a private kind and a `Backtrace`, exposes `is_xxx()` predicates rather than the kind enum itself, and implements `Display` and `std::error::Error` (M-ERRORS-CANONICAL-STRUCTS). Read that guideline in `references/libraries-ux.md` before writing the first error type in a crate. Implement `From<Upstream>` once so `?` does the conversion, instead of `map_err` at every call site (M-FROM-ERROR).
- **In an application**, `anyhow` or `eyre` is fine, used consistently (M-APP-ERROR).

### Documentation

Every public item gets a doc comment whose first sentence fits on one line, about fifteen words (M-FIRST-DOC-SENTENCE). Add `# Examples`, and `# Errors`, `# Panics` or `# Safety` whenever they apply (M-CANONICAL-DOCS). Explain parameters in prose, not in a parameter table. Public modules get `//!` docs (M-MODULE-DOCS). A hard-coded number or string that is not self-evident becomes a named `const` with a comment on why that value (M-DOCUMENTED-MAGIC).

### Modules and state

Each public item is reachable by exactly one path (M-SINGLE-ITEM-PATH). No glob re-exports, no `prelude` (M-NO-GLOB-REEXPORTS, M-NO-PRELUDE). No `static` or thread-local holding state that correctness depends on (M-AVOID-STATICS). Library code does not `println!` or `dbg!`; a CLI writing its output to stdout is the exception (M-LOG-NOT-PRINT).

### Unsafe

Avoid it. The only valid reasons are a novel abstraction, a measured performance need, or FFI; every `unsafe` block carries a `// SAFETY:` comment; a safe function must never be able to cause undefined behavior, with no exceptions (M-UNSAFE, M-UNSOUND). If the task seems to need `unsafe`, read `references/correctness.md` first.

### Performance that costs nothing

Build collections with `collect()` or `with_capacity` when the size is known (M-INITIAL-CAPACITY). Do not clone to quiet the borrow checker; restructure the borrow. Keep allocation and formatting out of loops. Anything beyond that needs a benchmark first (M-HOTPATH).

## When to read more

`references/INDEX.md` lists every guideline in one line each. Open a full file when the task enters its territory:

| The task involves | Read |
|---|---|
| A public library API, error types, builders, traits for injection | `references/libraries-ux.md` |
| I/O, clocks, randomness, mocking, test utilities, newtypes | `references/libraries-resilience.md` |
| Third-party types in signatures, `Send` futures, native handles | `references/libraries-interoperability.md` |
| Cargo features, `-sys` crates, platform support | `references/libraries-building.md` |
| A binary: error crate, allocator, target CPU | `references/application.md` |
| `unsafe`, panics, soundness | `references/correctness.md` |
| Logging and telemetry, lint setup, naming questions | `references/universal.md` |
| Doc comments and module docs | `references/documentation.md` |
| Hot paths, async, allocation, throughput | `references/performance.md` |
| Declarative or procedural macros | `references/macros.md` |
| C bindings or exporting a C API | `references/ffi.md` |
| A workspace, several crates, MSRV | `references/project.md` |
| Porting from another language, test quality | `references/ai.md` |

`scripts/sync_guidelines.py` regenerates `references/` from the upstream guide when it changes.
