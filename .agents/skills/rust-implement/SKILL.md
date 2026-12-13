---
name: rust-implement
description: "Implement a piece of Rust work based on a spec or set of tickets."
disable-model-invocation: true
---

Implement the work described by the user in the spec or tickets.

If the user passes a ticket reference, fetch it (and its spec, if any) from the issue tracker and state its title before starting. If the reference is ambiguous, ask.

Call the Skill tool with "rust-code-writer" to write the code.

Run typechecking regularly, single test files regularly, and the full test suite once at the end.

Commit your work to the current branch, then call the Skill tool with "rust-code-review" to review the work. Commit any fixes on top.

Then call the Skill tool with "check-spec" against the ticket and its spec, using the commit before your work as the fixed point. Commit any fixes on top.

Once all work and fixes are committed, call the Skill tool with "bump-version".
