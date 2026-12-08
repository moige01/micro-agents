# Sources

- [Pragmatic Rust Guidelines](https://microsoft.github.io/rust-guidelines/) (Microsoft, MIT license). The 90 files in `../rules/` are generated from the upstream agent file by `../scripts/sync_guidelines.py`; do not edit them by hand.
- [Rust API Guidelines checklist](https://rust-lang.github.io/api-guidelines/checklist.html). IDs like `C-COMMON-TRAITS` and `C-CONV` refer to it.

## Rule file format

```markdown
# <Title> (<M-ID>)

**Category:** <category>
**Why:** <one-line rationale>.

<guideline text with good/bad examples>
```

Category prefixes are listed in the Rules table of `SKILL.md`; `scripts/sync_guidelines.py` holds the mapping (`CATEGORIES`).
