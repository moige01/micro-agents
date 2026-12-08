# Verification and report

Detail behind steps 4 and 5 of [SKILL.md](../SKILL.md).

## Verify

```bash
cargo fmt
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

Fix what the tools report in the code. When a lint is genuinely wrong for a spot, override it with `#[expect(clippy::name, reason = "...")]`, not `#[allow]`, so the override complains once it is no longer needed ([M-LINT-OVERRIDE-EXPECT](../rules/uni-lint-override-expect.md)). If you wrote `unsafe`, also run the tests under Miri. If a tool is missing or a command could not run, say so in the report; never report a check you did not see pass.

In a repo that provides `just` recipes, prefer those over raw cargo commands.

## Report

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

The log belongs in the reply only. Source files and doc comments describe what the code does now, never how it came to be or which guidelines it follows ([M-NO-META-DESIGN-DOCUMENTATION](../rules/ai-no-meta-design-documentation.md)).
