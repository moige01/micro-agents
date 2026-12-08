<!-- Copyright (c) Microsoft Corporation. Licensed under the MIT license.
     Source: https://microsoft.github.io/rust-guidelines/agents/all.txt -->

# FFI crates follow established naming conventions (M-FFI-NAMING)

**Category:** FFI
**Why:** immediately recognizable crate roles across projects.

Crates used for FFI should follow established naming practices:

- `-sys` for crates defining items to call into existing (C-style) libraries
- `-ffi` for crates defining (C-style) items when called from existing applications

There are slight variations of this scheme (e.g., `-sys2` when a previous `-sys` crate was abandoned and using `-` vs `_`), but overall `-ffi` clearly defines 'export' libraries, and `-sys` 'import' ones.
