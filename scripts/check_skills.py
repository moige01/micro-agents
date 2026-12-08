"""Check the repo's agent skills under .agents/skills.

Fails when a skill has a markdown link that does not resolve, a file with mixed
line endings, or (for rust-code-writer) a rule ID that is cited but has no rule
file, or an index that disagrees with rules/.

Usage: python scripts/check_skills.py
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILLS = ROOT / ".agents" / "skills"
WRITER = SKILLS / "rust-code-writer"
# Upstream guideline text copied verbatim; its site-relative links and images are not bundled.
GENERATED = SKILLS / "rust-code-review" / "references" / "guidelines"

FENCE = re.compile(r"^(```|~~~).*?^\1", re.M | re.S)
INLINE = re.compile(r"`[^`\n]*`")
LINK = re.compile(r"\]\(([^)\s]+)\)")
RULE_ID = re.compile(r"\bM-[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+\b")
RULE_TITLE = re.compile(r"^# .+ \((M-[A-Z0-9-]+)\)\s*$", re.M)


def rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def check_links(path: Path, text: str, errors: list[str]) -> None:
    prose = INLINE.sub("", FENCE.sub("", text))
    for target in LINK.findall(prose):
        if re.match(r"^[a-z][a-z0-9+.-]*:", target) or target.startswith("#"):
            continue
        file_part = target.split("#", 1)[0]
        if file_part and not (path.parent / file_part).exists():
            errors.append(f"{rel(path)}: broken link ({target})")


def check_line_endings(path: Path, errors: list[str]) -> None:
    data = path.read_bytes()
    crlf = data.count(b"\r\n")
    lf = data.count(b"\n") - crlf
    if crlf and lf:
        errors.append(f"{rel(path)}: mixed line endings ({crlf} CRLF, {lf} LF)")


def check_writer_rules(errors: list[str]) -> None:
    rules = WRITER / "rules"
    if not rules.is_dir():
        return
    ids = {}
    for rule in sorted(rules.glob("*.md")):
        m = RULE_TITLE.search(rule.read_text(encoding="utf-8"))
        if not m:
            errors.append(f"{rel(rule)}: title must end with (M-ID)")
            continue
        if not rule.stem.endswith(m.group(1).removeprefix("M-").lower()):
            errors.append(f"{rel(rule)}: file name does not match {m.group(1)}")
        ids[m.group(1)] = rule.name

    for doc in [WRITER / "SKILL.md", *sorted((WRITER / "references").glob("*.md"))]:
        for rule_id in sorted(set(RULE_ID.findall(doc.read_text(encoding="utf-8")))):
            if rule_id not in ids:
                errors.append(f"{rel(doc)}: cites {rule_id}, which has no file in rules/")

    index = WRITER / "references" / "rule-index.md"
    listed = set(re.findall(r"\(\.\./rules/([^)]+\.md)\)", index.read_text(encoding="utf-8")))
    if listed != set(ids.values()):
        errors.append(f"{rel(index)}: out of sync with rules/ (run scripts/sync_guidelines.py)")


def check_claude_link(errors: list[str]) -> None:
    """Claude Code loads .claude/skills; it must be a link to .agents/skills, not a copy."""
    claude = ROOT / ".claude" / "skills"
    if claude.exists() and claude.resolve() != SKILLS.resolve():
        errors.append(".claude/skills: is a copy, not a link to .agents/skills (run `just link-skills`)")


def main() -> int:
    errors: list[str] = []
    check_claude_link(errors)
    for path in sorted(SKILLS.rglob("*.md")):
        if GENERATED in path.parents:
            continue
        check_line_endings(path, errors)
        check_links(path, path.read_text(encoding="utf-8"), errors)
    check_writer_rules(errors)
    for error in errors:
        print(error)
    print(f"{len(errors)} problem(s) found" if errors else "skills ok")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
