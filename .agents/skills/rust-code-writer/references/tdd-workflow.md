# TDD workflow for Rust

Detail behind steps 2 and 3 of [SKILL.md](../SKILL.md).

## Design: signature and test list

Before any code, write down (in your reply or your head, not in the source) the public signature and the behaviors it must have: the happy path, the edges (empty, boundary, overflow, non-ASCII, duplicates), and each way it can fail. Each line becomes one test. Order them simplest first, so each cycle forces a little more of the implementation.

Shape the API so that tests never need the outside world:

- Parsing or processing data: take `impl std::io::Read` or `&str`, not a file path ([M-IMPL-IO](../rules/interop-impl-io.md)). Tests pass a string literal.
- Time, randomness, environment, network: pass the dependency in, so tests control it ([M-MOCKABLE-SYSCALLS](../rules/resil-mockable-syscalls.md)). A test that calls `sleep` or reads the real clock is slow and flaky.

## Red, green, refactor

Take the next behavior from the list and go around once.

**Red.** Write the test, run `cargo test`, and watch it fail for the reason you expect. The first failure is usually a compile error because the item does not exist yet; that counts. Then add just the signature with a `todo!()` body and run again, so the test compiles, is discovered, and fails at run time. Seeing the failure matters in Rust specifically: a test file that is not part of the module tree, or a function missing `#[test]`, never runs and never complains, and a test you have not seen fail may be one of those, or may pass for the wrong reason.

**Green.** Write the least code that makes the test pass. Run the whole suite, not just the new test.

**Refactor.** With everything green, clean up: names, duplication, types, docs. This is where the rules in `rules/` are applied. Run the suite again.

Do not write several tests ahead, and do not write production logic that no failing test asked for. Derives, doc comments, and conventional trait impls (`Debug`, `Display`, `From`) are shape rather than logic and can be added while refactoring.

For a **bug fix**, the first step is a test that reproduces the bug and fails. Then fix it.

## Where tests live

- `tests/*.rs` for anything reachable through the public API ([M-INTEGRATION-TESTS](../rules/resil-integration-tests.md)). Prefer these: they exercise the crate the way a user does and keep `src/` readable.
- `#[cfg(test)] mod tests` inside the module only for private internals that cannot be reached from outside.
- A `# Examples` block on each public item. Doc examples run under `cargo test`, so they are documentation that cannot go stale.

Match the project's existing test layout when it has one.

## What a good test looks like

- The name states the behavior: `rejects_empty_input`, `rounds_half_to_even`. Not `test_parse_2`.
- It asserts observable behavior through the public API against expected values you worked out by hand. A test that recomputes the answer with the same logic as the implementation, or that restates a constant, passes by construction and proves nothing ([M-TAUTOLOGICAL-TESTS](../rules/ai-tautological-tests.md)). Prefer asserting a property the result must have.
- For failures, assert which error it is (`err.is_empty_input()`, `matches!`), not the text of its message. Messages get reworded; kinds are API.
- It is deterministic and fast: no sleeping, no real clock, no network, no shared files.
- `unwrap()` and `expect()` are fine in tests, and assertion messages are optional there.
