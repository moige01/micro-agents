<!-- Copyright (c) Microsoft Corporation. Licensed under the MIT license.
     Source: https://microsoft.github.io/rust-guidelines/agents/all.txt -->


# Guideline index

Every guideline, the file that holds its full text, and why it exists.


## AI Guidelines (`ai.md`)

- **M-DESIGN-FOR-AI** Design with AI use in mind. Why: maximum utility from agents working in your codebase.
- **M-NO-META-DESIGN-DOCUMENTATION** Avoid meta design documentation. Why: docs focused on what is relevant to users.
- **M-RUST-SHAPED** Rust code solves Rust problems. Why: idiomatic code.
- **M-SINGLE-ITEM-PATH** Items are only visible through one path. Why: a single, clutter-free path to each type.
- **M-TAUTOLOGICAL-TESTS** Tests do not assert ground truth. Why: tests that add value, not noise.

## Application Guidelines (`application.md`)

- **M-APP-ERROR** Applications may use Anyhow or derivatives. Why: simple application-level error handling.
- **M-MIMALLOC-APPS** Use mimalloc for apps. Why: significant performance at no cost.
- **M-TARGET-CPU** Applications target highest viable target-cpu. Why: fleet performance.

## Correctness Guidelines (`correctness.md`)

- **M-PANIC-CONTINUATION** Panic continuation is last resort. Why: state integrity and freedom from subtle bugs.
- **M-PANIC-IS-STOP** Panic means 'stop the program'. Why: soundness and predictability.
- **M-PANIC-MESSAGE** Custom panics have a helpful message. Why: faster bug diagnosis.
- **M-PANIC-ON-BUG** Detected programming bugs are panics, not errors. Why: tractable error handling and runtime consistency.
- **M-UNSAFE-IMPLIES-UB** Unsafe implies undefined behavior. Why: semantic consistency without warning fatigue.
- **M-UNSAFE** Unsafe needs reason, should be avoided. Why: memory safety and a minimal attack surface.
- **M-UNSOUND** All code must be sound. Why: predictable runtime behavior free of bugs and incompatibilities.

## Documentation (`documentation.md`)

- **M-CANONICAL-DOCS** Documentation has canonical sections. Why: established Rust documentation practices.
- **M-DOC-INLINE** Mark `pub use` items with `#[doc(inline)]`. Why: re-exported items that fit in with their siblings.
- **M-FIRST-DOC-SENTENCE** First sentence is one line; approx. 15 words. Why: easily skimmable API docs.
- **M-MODULE-DOCS** Has comprehensive module documentation. Why: easy API docs navigation.

## FFI Guidelines (`ffi.md`)

- **M-FFI-NAMING** FFI crates follow established naming conventions. Why: immediately recognizable crate roles across projects.
- **M-FFI-TRANSLATES** Business logic belongs in core crates, FFI only translates. Why: maximal safe code and a clean separation of concerns.
- **M-ISOLATE-DLL-STATE** Isolate DLL state between FFI libraries. Why: data integrity and defined behavior across DLL boundaries.

## Macros Guidelines (`macros.md`)

- **M-EXAMPLE-OVER-PROC** Prefer 'macros by example' over proc macros. Why: easy macro inspection and fast compilation.
- **M-MACRO-HELPERS** Third party items come from hidden `_private` module. Why: predictable compilation.
- **M-MACRO-LAST-RESORT** Macros are a last resort. Why: minimal complexity.
- **M-MACRO-MAIN-CRATE** Macros assume main crate. Why: simple macro logic.
- **M-MACRO-VERSION-PIN** Pin supporting proc macro crates. Why: keep generated code compatible with its library
- **M-MACROS-DONT-LIE** Macros don't lie about signatures. Why: clarity for users and LLMs.
- **M-PROC-IMPL** Proc macros should have separate impl crate incl. tests. Why: thoroughly testable proc macros.
- **M-PROC-IMPLIED-ITEMS** Proc macros don't produce implied or hidden items. Why: clear errors and correct hygiene and visibility.

## Performance Guidelines (`performance.md`)

- **M-ASYNC-STACK-SIZE** Hot `async` functions reduce stack size. Why: small async stack sizes and low memcpy overhead.
- **M-AVOID-INDIRECTION** Nested type hierarchies should avoid needless indirection. Why: fast, cache-friendly memory access.
- **M-BOX-DST** Use boxed slices and strings for immutable owned sequences. Why: low memory consumption and good cache utilization.
- **M-FAST-HASHER** Use a fast hasher where possible. Why: hashing performance.
- **M-HOTPATH** Identify, profile, optimize the hot path early. Why: high-performance code.
- **M-INITIAL-CAPACITY** Collections are created with sufficient initial capacity. Why: efficient collection creation.
- **M-LOG-OVERHEAD** Library telemetry does not tank performance. Why: low-overhead telemetry during diagnosis.
- **M-MEM-REUSE** Reuse allocations where possible. Why: low allocation overhead and fast hot paths.
- **M-SHRINK-TO-FIT** Shrink collections to fit after building. Why: a minimal memory footprint.
- **M-THROUGHPUT** Optimize for throughput, avoid empty cycles. Why: COGS savings at scale.
- **M-YIELD-POINTS** Long-running tasks should have yield points. Why: fair CPU time for all tasks.

## Project Guidelines (`project.md`)

- **M-CARGO-WORKSPACE** Common settings come from the workspace Cargo.toml. Why: consistent, maintainable project configuration.
- **M-CRATES-FLAT-FOLDER** All crates are siblings in one folder. Why: simple project navigation and a standard Rust layout.
- **M-CRATES-IN-WORKSPACE** The workspace lists and versions all crates. Why: simple inter-crate dependencies and debugging.
- **M-LATEST-EDITION** New crates target latest edition. Why: access to the latest Rust features.
- **M-MSRV** MSRV is conservatively updated. Why: modern features with stability for users.

## Universal Guidelines (`universal.md`)

- **M-DOCUMENTED-MAGIC** Magic values are documented. Why: maintainability and safe refactoring.
- **M-LINT-OVERRIDE-EXPECT** Lint overrides should use `#[expect]`. Why: a current, tidy lint set.
- **M-LOG-STRUCTURED** Use structured logging with message templates. Why: low-cost logging with strong filtering.
- **M-PUBLIC-DEBUG** Public types are Debug. Why: easy debugging without leaking sensitive data.
- **M-PUBLIC-DISPLAY** Public types meant to be read are Display. Why: usability.
- **M-REGULAR-FN** Prefer regular over associated functions. Why: readability.
- **M-SHORT-NAMES** Names of items are short. Why: idiomatic code.
- **M-SMALLER-CRATES** If in doubt, split the crate. Why: fast compile times and good modularity.
- **M-STATIC-VERIFICATION** Use static verification. Why: consistency and freedom from common issues.
- **M-UPSTREAM-GUIDELINES** Follow the upstream guidelines. Why: a codebase that reflects community lessons and does not surprise users or contributors.
- **M-WEASEL-WORDS** Names are free of weasel words. Why: readability.

## Libraries / Building Guidelines (`libraries-building.md`)

- **M-FEATURES-ADDITIVE** Features are additive. Why: reliable compilation in large, complex projects.
- **M-OOBE** Libraries work out of the box. Why: easy adoption across the Rust ecosystem.
- **M-SYS-CRATES** Native `-sys` crates compile without dependencies. Why: libraries that just work on all platforms.

## Libraries / Interoperability Guidelines (`libraries-interoperability.md`)

- **M-DONT-LEAK-TYPES** Don't leak external types. Why: stable APIs and low long-term maintenance cost.
- **M-ESCAPE-HATCHES** Native escape hatches. Why: workarounds for unsupported use cases until alternatives exist.
- **M-FOREIGN-REEXPORTS** Items come from their original crate. Why: unambiguous type identity.
- **M-IMPL-ASREF** Accept `impl AsRef<>` where feasible. Why: flexibility for callers to use their own types.
- **M-IMPL-IO** Accept `impl 'IO'` where feasible ('sans IO'). Why: business logic untangled from I/O, with N*M composability.
- **M-IMPL-RANGEBOUNDS** Accept `impl RangeBounds<>` where feasible. Why: flexibility and clarity when specifying ranges.
- **M-TYPES-SEND** Types are Send. Why: use in Tokio and behind runtime abstractions.

## Libraries / Resilience Guidelines (`libraries-resilience.md`)

- **M-AVOID-STATICS** Avoid statics. Why: consistency and correctness across crate versions.
- **M-BUILD-RESULT** Builders validate in final `.build()`. Why: clean builder error handling.
- **M-INTEGRATION-TESTS** Integration tests live under `tests/`. Why: clean code files.
- **M-LOG-NOT-PRINT** Production code uses telemetry, not println. Why: diagnostics available where they are needed.
- **M-MOCKABLE-SYSCALLS** I/O and system calls are mockable. Why: testable edge cases that are otherwise hard to evoke.
- **M-NO-GLOB-REEXPORTS** Don't glob re-export items. Why: a deliberate public surface.
- **M-STRONG-TYPES-GUARD** Newtypes guard their invariants. Why: centralized correctness invariants.
- **M-STRONG-TYPES** Use the proper type family. Why: the right data and safety invariants, at the right time.
- **M-TEST-UTIL** Test utilities are feature gated. Why: production builds that cannot bypass safety checks.

## Libraries / UX Guidelines (`libraries-ux.md`)

- **M-ASYNC-FN** Functions are `async` over returning a Future. Why: simpler code and easier-to-understand APIs.
- **M-AVOID-WRAPPERS** Avoid smart pointers and wrappers in APIs. Why: low cognitive load and ergonomic APIs.
- **M-BALANCED-MODULES** Modules are balanced in size and scope. Why: discoverable functionality and clear API usage.
- **M-COLLECTION-TRAITS** Collections implement the appropriate iter traits. Why: composable collections.
- **M-DI-HIERARCHY** Prefer types over generics, generics over dyn traits. Why: composable patterns and freedom from design lock-in.
- **M-ERRORS-CANONICAL-STRUCTS** Errors are canonical structs. Why: harmonized error types and consistent error handling.
- **M-ESSENTIAL-FN-INHERENT** Essential functionality should be inherent. Why: easily discoverable essential functionality.
- **M-FROM-ERROR** Canonical error conversion uses `From`, not `map_err`. Why: idiomatic error handling.
- **M-INIT-BUILDER** Complex type construction has builders. Why: future-proof type construction in complex scenarios.
- **M-INIT-CASCADED** Complex type initialization hierarchies are cascaded. Why: construction free of parameter mix-ups.
- **M-NO-PRELUDE** Don't define preludes. Why: a clean namespace and reliable downstream builds.
- **M-PARAMETER-CONSISTENCY** Parameter ordering is consistent. Why: low development friction.
- **M-SERVICES-CLONE** Services are Clone. Why: composable sharing of common services.
- **M-SIMPLE-ABSTRACTIONS** Abstractions don't visibly nest. Why: low cognitive load and a good out-of-the-box UX.
