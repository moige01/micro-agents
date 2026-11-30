# Review checklist — Pragmatic Rust Guidelines

Condensed index of all 90 guidelines. Use it to scan code quickly; before reporting a finding, open the
full text in `guidelines/<ID>.md` (one file per guideline) and confirm the rule, its scope and its exceptions.

How to read the tables:

- **Level** — `must`: the guideline says must / never / not acceptable. `should`: recommended practice.
  `may`: a relaxation of another rule.
- **Red flags** — what a violation typically looks like in code.
- **Exceptions in the doc** — the only reasons to skip a change that the documentation itself provides.
  `—` means the doc lists none: skipping then needs the user's decision.

Contents: [Correctness](#correctness) · [Universal](#universal) · [Documentation](#documentation) ·
[Libraries / UX](#libraries--ux) · [Libraries / Resilience](#libraries--resilience) ·
[Libraries / Interoperability](#libraries--interoperability) · [Libraries / Building](#libraries--building) ·
[Applications](#applications) · [Performance](#performance) · [AI](#ai) · [Macros](#macros) · [FFI](#ffi) ·
[Project](#project)

Two IDs are referenced by the guidelines but not defined in them: `M-ABSTRACTIONS-DONT-NEST` (it is
`M-SIMPLE-ABSTRACTIONS`) and `M-RUNTIME-ABSTRACTED` (no text available; do not cite it as a finding).

## Correctness

Applies to all code. Highest priority.

| ID | Level | Rule | Red flags | Exceptions in the doc |
| --- | --- | --- | --- | --- |
| M-UNSOUND | must | A safe function must never be able to cause undefined behavior. | Safe `fn` wrapping `get_unchecked`, raw pointer deref, `transmute`, `from_utf8_unchecked`… on caller-controlled input; `unsafe impl Send/Sync` used to silence the compiler. | **None, ever.** (A safe fn may rely on invariants guaranteed elsewhere in the *same module*; that is not a violation.) |
| M-UNSAFE | must | `unsafe` needs a valid reason and written safety reasoning. | `unsafe` to shorten code (enum casts via `transmute`), to bypass `Send`/lifetimes; `unsafe` block without a `// SAFETY:` explanation; perf-motivated `unsafe` with no benchmark; no Miri run. | Valid reasons: novel abstraction, performance (after benchmarking), FFI / platform calls. Each still needs safety reasoning. |
| M-UNSAFE-IMPLIES-UB | must | `unsafe` marks risk of UB only. | `unsafe fn delete_database()`: dangerous, but no UB possible. | — |
| M-PANIC-IS-STOP | must | Panics mean "stop the program"; they are not exceptions. | `unwrap()` / `expect()` / `panic!` on recoverable conditions (I/O, parsing, user input, missing config); code that relies on a panic being caught. | Valid panics: programming errors, const contexts, user-requested (e.g. your own `unwrap()`-style method), lock poisoning (`lock().unwrap()`). |
| M-PANIC-ON-BUG | must | Detected programming bugs and contract violations panic; they are not `Error`s. | Error variants such as `InternalError` / `InvariantViolated` / `Bug`; `Result` returned for a condition no caller could act on. | Inherently fallible operations (parsing, I/O) must return `Result`. APIs need not go out of their way to detect violations. Prefer "correct by construction" types where possible. |
| M-PANIC-MESSAGE | must | Intentional panics carry a helpful message with relevant values. | `assert!(cond)`, `panic!()`, `unreachable!()`, `todo!()`, `expect("")` with no explanation in production code. | Messages are not needed in tests. |
| M-PANIC-CONTINUATION | must | `catch_unwind` is a last resort, followed by a controlled restart. | Library catching a panic and carrying on; retry loops around `catch_unwind`. | Per-request `catch_unwind` in servers, so other requests finish, when a restart is still promoted. |

## Universal

Applies to all crates.

| ID | Level | Rule | Red flags | Exceptions in the doc |
| --- | --- | --- | --- | --- |
| M-DOCUMENTED-MAGIC | must | Hardcoded magic values in production code carry a comment: why this value, side effects of changing it, external systems involved. Prefer named constants. | Bare timeouts, limits, sizes, retry counts, ports, thresholds; comments that restate the value ("wait a day") instead of the reason. | Scope is production code. |
| M-LINT-OVERRIDE-EXPECT | should | Lint overrides use `#[expect(..., reason = "...")]`, not `#[allow]`. | `#[allow(...)]` on items or modules; overrides without `reason`. | `#[allow]` is still fine on generated code and inside macros. |
| M-LOG-STRUCTURED | should | Structured events: named properties, message templates, named events (`component.operation.state`), OTel attribute names, redacted sensitive data. | `info!("opened {}", path)`; `format!` inside a log call; unnamed events; emails, tokens, user paths logged in plain. | Applies to logging APIs that support structured logging. |
| M-PUBLIC-DEBUG | should | Every public type implements `Debug`; sensitive types use a custom impl plus a test proving nothing leaks. | `pub struct` / `pub enum` without `Debug`; derived `Debug` on a type holding secrets. | — |
| M-PUBLIC-DISPLAY | should | Public types meant to be read implement `Display`. | Error types or string-like wrappers without `Display`. | Only types expected to be read by consumers. |
| M-REGULAR-FN | should | Associated functions are for instance creation; unrelated computation is a free function. | `impl Db { fn check_parameters(p: &str) }`: no `self`, no `Self`, not a constructor. | Constructors; associated functions of traits. |
| M-SHORT-NAMES | should | Identifiers are short. | More than 2 compounded words (`GlobalApplicationConfig`); module or crate name repeated as prefix (`foo::FooId`); unabbreviated (`CallbackFunction`). | "Can be broken where it makes local sense", but such cases must be exceptional and well motivated. |
| M-WEASEL-WORDS | should | Names carry no weasel words. | Types named `*Service`, `*Manager`, `*Factory`; functions that accept a factory/builder parameter instead of `impl Fn() -> Foo`. | Rare cases; "factory" concept is spelled `Builder`. |
| M-UPSTREAM-GUIDELINES | should | Follow the Rust API Guidelines, style guide and design patterns. | `get_x()` getters (C-GETTER); conversions not named `as_` / `to_` / `into_` (C-CONV); missing common traits `Clone`, `PartialEq`, `Eq`, `Hash`, `Default`… (C-COMMON-TRAITS); `Default` without `new()` (C-CTOR); placeholder feature names (C-FEATURE). | — |
| M-STATIC-VERIFICATION | should | Projects enable the recommended compiler and clippy lints and use rustfmt, cargo-audit, cargo-hack, cargo-udeps, miri. | No `[lints.rust]` / `[lints.clippy]` (or `[workspace.lints]`) in `Cargo.toml`. | Individual lints may be opted out case by case. |
| M-SMALLER-CRATES | should | If in doubt, split the crate; features are for functionality that cannot live on its own. | A submodule usable independently (client vs server) locked inside one crate; features used to switch whole subsystems. | Umbrella crates re-joining split crates (proc macros, runtimes). |

## Documentation

Applies to public items of libraries.

| ID | Level | Rule | Red flags | Exceptions in the doc |
| --- | --- | --- | --- | --- |
| M-CANONICAL-DOCS | must | Public items have a summary sentence, plus `# Errors`, `# Panics`, `# Safety`, `# Abort` sections when applicable. No parameter tables. | Undocumented `pub` item; `Result`-returning fn without `# Errors`; panicking fn without `# Panics`; `unsafe fn` without `# Safety`; `# Parameters` / `# Arguments` lists. | Sections only when applicable. Examples and extended docs are encouraged, not mandatory. |
| M-MODULE-DOCS | must | Every public module has `//!` documentation. | `pub mod x` with no `//!`; crate root without docs. | — |
| M-FIRST-DOC-SENTENCE | should | The first doc sentence fits one line, about 15 words. | Long or multi-line opening sentence. | — |
| M-DOC-INLINE | should | `pub use` of the crate's own items is marked `#[doc(inline)]`. | `pub use foo::Foo;` without the attribute. | Not for `std` or third-party items: those stay un-inlined. |

## Libraries / UX

Applies to library crates (public API design).

| ID | Level | Rule | Red flags | Exceptions in the doc |
| --- | --- | --- | --- | --- |
| M-ERRORS-CANONICAL-STRUCTS | should | Errors are situation-specific structs with a `Backtrace`, optional cause, `is_xxx()` helpers; they implement `Display` and `std::error::Error`. | Public catch-all error enum; exposed `ErrorKind`; error without `Display` / `Error` impl; `String` or `Box<dyn Error>` as a library error. | Applications may use anyhow/eyre instead (M-APP-ERROR). Not every function needs its own error type. |
| M-FROM-ERROR | should | Owned error types convert via `impl From<Other>`, letting `?` do the work. | Repeated `.map_err(\|e\| MyError::Io(e))` / `.map_err(MyError::Io)`. | `map_err` is fine for foreign error types or when contextual information must be added. |
| M-ESSENTIAL-FN-INHERENT | should | Core functionality is inherent; trait impls forward to it. | A type whose essential methods exist only in a trait impl. | — |
| M-ASYNC-FN | should | `async fn foo()` over `fn foo() -> impl Future`. | Hand-written `-> impl Future<Output = …> { async { … } }`. | When required: inside traits, or hot and heavy async functions (M-ASYNC-STACK-SIZE). |
| M-AVOID-WRAPPERS | should | No smart pointers or wrappers in public APIs. | `Arc<Mutex<T>>`, `Rc<RefCell<T>>`, `Box<T>` in public signatures. | The pointer is fundamental to the API's purpose (container lib), or benchmarks justify it. |
| M-SIMPLE-ABSTRACTIONS | should | Public service-like types do not expose nested type parameters. | `Service<Backend<Store>>` in the primary API; generics with complex crate-specific bounds users must name. | Containers and smart pointers (`List<T>`); user-supplied nesting; deliberate ecosystem-level type design (high bar). |
| M-DI-HIERARCHY | should | For dependencies: concrete types over generics, generics over `dyn Trait`. | `Rc<dyn Database>` / `Arc<dyn Trait>` parameters; one fat interface-like trait mirroring a C#/Java interface. | `dyn Trait` once generics cause nesting problems, then hidden behind a custom wrapper type. |
| M-INIT-BUILDER | should | Types with 4+ initialization permutations (3+ optional params) offer a builder: `Foo::builder()`, chainable `x()` setters, `.build()`. | Many `with_a_b_c` constructors; `FooBuilder::new()` public; setters named `set_x()`; required params as setters. | Up to 2 optional parameters: inherent constructors are fine. |
| M-INIT-CASCADED | should | Constructors needing 4+ parameters group them into helper types. | `new(bank: &str, customer: &str, currency: &str, amount: u64)`. | — |
| M-SERVICES-CLONE | should | Heavyweight service types are cheaply `Clone` via `Arc<Inner>`. | Service types callers must wrap in `Arc` themselves; `Clone` that deep-copies a service. | Only service-like types and thread singletons. |
| M-NO-PRELUDE | must | Crates do not define a `prelude` or any module meant for `use foo::*`. | `pub mod prelude`. | — |
| M-PARAMETER-CONSISTENCY | should | The same conceptual parameters appear in the same order everywhere; ubiquitous ones last; closures last, at most one. | `(logger, user, tenant)` in one fn and `(tenant, user, logger)` in another. | — |
| M-BALANCED-MODULES | should | Essential items live in the crate root, the rest in semantic modules. | Dozens of items in a flat root; everything buried in submodules; modules named `traits`, `errors`, `utils`. | Generated `-sys` crates; umbrella crates such as `std` / `tokio`. |
| M-COLLECTION-TRAITS | should | Custom collections implement `IntoIterator` (owned, `&`, `&mut`), `FromIterator`, `Extend`, `iter()` / `iter_mut()`, truthful `size_hint()`. | Public collection type with only ad-hoc accessors. | Only collections meant for third-party consumption. |

## Libraries / Resilience

Applies to library crates.

| ID | Level | Rule | Red flags | Exceptions in the doc |
| --- | --- | --- | --- | --- |
| M-AVOID-STATICS | should | No `static` / thread-local state whose consistency matters for correctness. | Global counters, ID generators, registries, config singletons in a library. | Statics used only as a performance optimization are OK. |
| M-NO-GLOB-REEXPORTS | should | Re-export items individually. | `pub use foo::*;`. | Technical reasons such as platform-specific re-exports from HAL modules behind `#[cfg(...)]`. |
| M-LOG-NOT-PRINT | should | Production code emits diagnostics through the telemetry framework. | `println!`, `eprintln!`, `dbg!` in library or service code. | CLIs that intentionally write to stdout as their user interface. |
| M-STRONG-TYPES | should | Use the strongest fitting `std` type as early as possible. | `String` / `&str` for file system paths instead of `PathBuf` / `Path`. | Plain numbers at API boundaries stay plain numbers (no `Saturating`, `NonZero`). |
| M-STRONG-TYPES-GUARD | must | A newtype that encodes an invariant enforces it. | `pub struct Month(pub u8)`; infallible `new` / `From` for a non-total newtype; public inner field. | Additional panicking constructors are allowed (preferably `const`) when a fallible one exists. |
| M-BUILD-RESULT | should | Builder setters never fail; validation happens in `.build()`, which returns `Result`. | `.name("x")?` style fallible setters. | Individual settings may use strong types that validate themselves. |
| M-MOCKABLE-SYSCALLS | should | User-facing types doing I/O, clock, randomness or other syscalls are mockable. | Ad-hoc `std::fs::read("foo.txt")`, `SystemTime::now()`, `rand` calls inside library logic; `MyIoLibrary::default()` constructors. | Allocations are not covered. |
| M-TEST-UTIL | must | Mocks, fakes, data inspection and safety overrides sit behind a feature (`test-util`). | Public `bypass_checks()` / `new_mocked()` compiled unconditionally. | — |
| M-INTEGRATION-TESTS | should | Tests touching only the public API live under `tests/`. | `mod tests {}` in `src/` exercising only public items. | Unit tests needing private access stay in `src/`. |

## Libraries / Interoperability

Applies to library crates.

| ID | Level | Rule | Red flags | Exceptions in the doc |
| --- | --- | --- | --- | --- |
| M-IMPL-ASREF | should | Functions accept `impl AsRef<str \| Path \| [u8]>` when ownership is not needed. | `fn read_file(p: &PathBuf)`, `fn print(s: &String)`, `fn f(p: String)` used only by reference. | Functions that need ownership on hot paths may take `String` / `Vec<u8>`. Struct type parameters should not carry these bounds. |
| M-IMPL-IO | should | One-shot I/O is "sans-io": accept `impl Read` / `impl Write`. | `fn parse_data(file: File)`; function taking a path only to read and parse it. | Types doing continuous, runtime-specific I/O. |
| M-IMPL-RANGEBOUNDS | must | Ranges are passed as range types, ideally `impl RangeBounds<T>`. | `fn select(low: usize, high: usize)`; `(usize, usize)` tuples. | `Range<T>` when arbitrary ranges cannot be supported. |
| M-TYPES-SEND | should | Public types, and all futures, are `Send`. | `Rc` / `RefCell` held across `.await`; public types containing `Rc`. | Types whose use is instantaneous and never held across `.await` may be `!Send`. |
| M-DONT-LEAK-TYPES | should | Prefer `std` types in public APIs over third-party types. | Third-party types in public signatures without a feature gate. | Umbrella-crate siblings; behind a relevant feature (`serde`); substantial ecosystem interoperability benefit. |
| M-FOREIGN-REEXPORTS | should | Do not re-export items from other crates. | `pub use bar::Url;`. | Umbrella crates; crates split for technical reasons; hidden `__private` module for macros. |
| M-ESCAPE-HATCHES | should | Types wrapping native handles offer `unsafe fn from_native`, `into_native`, `to_native`. | Handle wrapper with no way in or out. | Only types wrapping native handles. |

## Libraries / Building

Applies to library crates.

| ID | Level | Rule | Red flags | Exceptions in the doc |
| --- | --- | --- | --- | --- |
| M-FEATURES-ADDITIVE | must | Features are additive; any combination compiles. | `no-std` feature; a feature that removes or changes a public item; features that require another feature to be enabled by hand; `compile_error!` on feature combinations. | Adding enum variants is fine on `#[non_exhaustive]` enums. |
| M-OOBE | must | Libraries build on all Tier 1 platforms with only `cargo` and `rust`. | `build.rs` invoking external tools (`protoc`, `perl`, `make`); required environment variables; un-gated platform-specific dependencies. | Expressly platform-specific crates; "not yet supported" platforms if a HAL abstraction exists. |
| M-SYS-CRATES | should | `-sys` crates build the native library themselves via `cc`, embed verifiable sources, pre-generate bindings, support static and dynamic linking. | `build.rs` running Makefiles; sources downloaded without hash verification. | Deviations case by case: an OOBE build-system crate; hash-verified downloads from highly available servers. |

## Applications

Applies to binary / application crates only.

| ID | Level | Rule | Red flags | Exceptions in the doc |
| --- | --- | --- | --- | --- |
| M-APP-ERROR | may | Applications may use anyhow / eyre / `ohno::AppError` instead of custom error structs. | Mixing several application-level error types; a library used by more than one crate exposing anyhow. | This guideline *is* the exception to M-ERRORS-CANONICAL-STRUCTS for applications. |
| M-MIMALLOC-APPS | should | Applications set mimalloc as the global allocator. | Binary crate without `#[global_allocator]`. | Applications only. |
| M-TARGET-CPU | should | Server applications compile for the highest `target-cpu` the fleet guarantees. | No `target-cpu` in `.cargo/config.toml`. | Server applications only; libraries ignore the setting. The right value depends on the deployment environment. |

## Performance

Most of these apply to **hot paths** only. Report them when the code,
its docs, benchmarks or the user indicate the path is hot or the collection is large; otherwise do not
speculate. M-INITIAL-CAPACITY is cheap and applies generally.

| ID | Level | Rule | Red flags | Exceptions in the doc |
| --- | --- | --- | --- | --- |
| M-INITIAL-CAPACITY | should | Collections with a known size use `with_capacity`, or better, `collect()`. | `Vec::new()` followed by a `push` loop over a sized source. | Size unknown at construction time. |
| M-SHRINK-TO-FIT | should | Large, long-lived collections built without exact reservation are shrunk before being stored. | Long-lived `Vec` / `String` grown by pushes and stored as is. | Conversions via `into_boxed_*` shrink already. |
| M-BOX-DST | should | Frequently instantiated, immutable, internal sequences use `Box<[T]>`, `Box<str>`, `Arc<str>`. | Thousands of immutable `String` / `Vec` fields. | All three preconditions needed: many instances, immutable, not user-visible. |
| M-FAST-HASHER | should | Trusted internal keys use a fast hasher (`foldhash`, `FxHash`). | Default `HashMap` in a hot lookup with keys the program controls. | Untrusted input keeps the DoS-resistant default. |
| M-MEM-REUSE | should | APIs let callers reuse allocations (`get_in(id, &mut value)`, `.clear()`). | Fresh allocation per iteration in a hot loop; API forcing an allocation per call. | Convenience APIs may exist as auxiliaries. |
| M-AVOID-INDIRECTION | should | Hot types avoid nested heap indirection; lift hot fields. | `Arc<Config>` holding `Arc<Feature>` read on every call. | Wide or heavyweight types that really need shared ownership. |
| M-ASYNC-STACK-SIZE | should | Hot `async` functions track and reduce future size. | Large arguments or locals held across `.await` in a hot async fn. | Most async functions: cost negligible. |
| M-LOG-OVERHEAD | should | Library telemetry stays cheap on hot paths. | Logging plus `format!` per item inside an inner loop. | — |
| M-THROUGHPUT | should | Optimize for throughput: batch, avoid empty cycles. | Hot spinning; per-item work where batching is possible; contended locks. | Latency still matters. |
| M-YIELD-POINTS | should | Long CPU-bound async work yields (`yield_now().await`) every 10–100 µs. | CPU-heavy loop in an `async fn` with no `.await` inside. | Tasks doing regular I/O already yield. |
| M-HOTPATH | should | Performance-relevant crates identify hot paths, benchmark and profile them. | Performance-critical crate with no benchmarks. | Crates that are not performance relevant. |

## AI

Applies to all crates; especially relevant for agent-written code.

| ID | Level | Rule | Red flags | Exceptions in the doc |
| --- | --- | --- | --- | --- |
| M-RUST-SHAPED | must | Ported code uses Rust idioms, not 1:1 copies of C#/Java/C++ constructs. | `throw_if_null()`; `IFoo` interface traits; class-hierarchy emulation; null-style sentinel checks. | Business logic may look alike across languages. |
| M-NO-META-DESIGN-DOCUMENTATION | must | Crate and module docs describe the end state, not the design journey. | "Why we picked X over Y" essays; tables of applied rules; change journals in docs. | An enduring "Design Principles" section in the README. |
| M-SINGLE-ITEM-PATH | should | A public item is reachable through one path only. | `pub mod db { pub struct Connection; }` together with `pub use db::Connection;`. | Re-exports from private or `pub(crate)` modules; foreign items (M-FOREIGN-REEXPORTS); hidden `_private` modules for macros. |
| M-TAUTOLOGICAL-TESTS | should | Tests verify behavior, not definitions. | `assert_eq!(CHECKPOINTS, [0, 90, 180, 270])`; tests mirroring the implementation's branches. | — (skip the mutation test instead of adding such tests). |
| M-DESIGN-FOR-AI | should | Idiomatic APIs, thorough docs and examples, strong types, testable APIs, test coverage. | Primitive obsession; undocumented public API; untestable design. | — |

## Macros

Applies when the code defines macros.

| ID | Level | Rule | Red flags | Exceptions in the doc |
| --- | --- | --- | --- | --- |
| M-MACRO-LAST-RESORT | should | Macros only when the language runs out. | Macro where a function, generic or trait works. | — |
| M-EXAMPLE-OVER-PROC | should | `macro_rules!` over proc macros when sufficient. | Attribute/derive proc macro for a trivial expansion. | The versatility of proc macros is really needed. |
| M-MACROS-DONT-LIE | must | Macros do not alter signatures or the shape of items. | Attribute adding parameters, changing `async`-ness, turning a struct into an enum. | — |
| M-PROC-IMPLIED-ITEMS | should | Macros do not generate hidden types. | Expansion defining extra named types next to the user's item. | Same-name type in another namespace (Rocket-style `struct foo` for `fn foo`). |
| M-MACRO-HELPERS | should | Third-party items used by expansions come from a `#[doc(hidden)] pub mod _private`. | Expansion referring to `::serde::…` directly. | — |
| M-MACRO-MAIN-CRATE | should | Proc macros assume use through their main crate. | Machinery to support renamed crates or direct use of `foo_proc`. | — |
| M-MACRO-VERSION-PIN | must | Companion proc macro crates are pinned with `=x.y.z`. | `foo_macros = "1.2"` in the main crate. | Independently consumed macro libraries. |
| M-PROC-IMPL | should | Proc macro logic lives in a `foo_proc_impl` library crate with tests. | Token transformation and tests inside the `proc-macro = true` crate. | — |

## FFI

Applies when the code crosses a C / DLL boundary.

| ID | Level | Rule | Red flags | Exceptions in the doc |
| --- | --- | --- | --- | --- |
| M-FFI-TRANSLATES | should | Business logic lives in a core crate; the `-ffi` crate only translates. | `#[repr(C)]`, raw pointers or `extern "C"` in the core crate; logic inside FFI entry points. | — |
| M-FFI-NAMING | should | `-sys` for importing C libraries, `-ffi` for exporting to C. | FFI crate with another suffix. | Slight variations (`-sys2`, `_` vs `-`). |
| M-ISOLATE-DLL-STATE | must | Only portable data crosses between Rust DLLs. | `String`, `Vec`, `Box`, non-`#[repr(C)]` structs, or anything touching statics / `TypeId` shared across DLLs. | — |

## Project

Applies to `Cargo.toml` and repository layout.

| ID | Level | Rule | Red flags | Exceptions in the doc |
| --- | --- | --- | --- | --- |
| M-CARGO-WORKSPACE | should | Two or more related crates share a workspace; members inherit metadata, dependencies and lints. | Sibling crates without a workspace; versions duplicated per crate; workspace deps enabling non-basic features. | — |
| M-CRATES-IN-WORKSPACE | should | Every crate is a workspace member, versioned in `[workspace.dependencies]`. | `sibling.path = "../sibling"`. | — |
| M-CRATES-FLAT-FOLDER | must | Crates are siblings in one folder (`crates/`); never nested inside another crate. | Crate under another crate's `src/`. | Folder hierarchy for very large workspaces; dummy crates used as UI-test fixtures. |
| M-LATEST-EDITION | should | New crates use the latest stable edition (2024 or later). | `edition = "2018"` / `"2021"` in a new crate. | Applies to new crates and workspaces. |
| M-MSRV | should | Libraries declare `rust-version`, kept a few releases behind stable. | Library without `rust-version`. | Libraries. |
