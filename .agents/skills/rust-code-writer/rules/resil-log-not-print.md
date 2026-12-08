<!-- Copyright (c) Microsoft Corporation. Licensed under the MIT license.
     Source: https://microsoft.github.io/rust-guidelines/agents/all.txt -->

# Production code uses telemetry, not println (M-LOG-NOT-PRINT)

**Category:** Library Resilience
**Why:** diagnostics available where they are needed.

Production code paths should emit diagnostics through the project's telemetry framework rather than via `println!` or `dbg!`. Console output is reserved for CLIs that intentionally write to stdout as their user interface.
