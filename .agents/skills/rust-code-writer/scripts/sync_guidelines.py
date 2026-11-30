"""Split Microsoft's Pragmatic Rust Guidelines into one reference file per section.

Usage: python sync_guidelines.py [all.txt]

Without an argument the upstream file is downloaded. Rewrites ../references/*.md,
including INDEX.md (every guideline ID, its title and its one-line rationale).
"""

import re
import sys
import urllib.request
from pathlib import Path

URL = "https://microsoft.github.io/rust-guidelines/agents/all.txt"
OUT = Path(__file__).resolve().parent.parent / "references"
LICENSE = f"<!-- Copyright (c) Microsoft Corporation. Licensed under the MIT license.\n     Source: {URL} -->\n\n"
RULE = re.compile(r"^## (.+) \((M-[A-Z0-9-]+)\)(?:\n+<why>(.+?)</why>)?", re.M)


def main() -> None:
    if len(sys.argv) > 1:
        text = Path(sys.argv[1]).read_text(encoding="utf-8")
    else:
        text = urllib.request.urlopen(URL).read().decode("utf-8")
    text = text.replace("\r\n", "\n")

    # Sections are top-level headings that directly follow a `---` rule; this keeps
    # `# comment` lines inside code blocks from being mistaken for headings.
    parts = re.split(r"^---\n+# (.+)\n", text, flags=re.M)[1:]
    OUT.mkdir(exist_ok=True)
    index = [LICENSE, "# Guideline index\n\nEvery guideline, the file that holds its full text, and why it exists.\n"]
    total = 0
    for title, body in zip(parts[::2], parts[1::2]):
        body = re.sub(r"\n---\s*$", "", body.strip())
        body = re.sub(r"^(## .+?) \{ #M-[A-Z0-9-]+ \}$", r"\1", body, flags=re.M)
        rules = RULE.findall(body)
        if not rules:  # upstream has a few empty placeholder sections
            continue
        name = re.sub(r"[^a-z]+", "-", title.lower().replace("guidelines", "")).strip("-") + ".md"
        toc = "\n".join(f"- {rule_id}: {rule_title}" for rule_title, rule_id, _ in rules)
        (OUT / name).write_text(f"{LICENSE}# {title}\n\n## Contents\n\n{toc}\n\n{body}\n", encoding="utf-8")
        index.append(f"\n## {title} (`{name}`)\n")
        index += [f"- **{rule_id}** {rule_title}. Why: {why or 'n/a'}" for rule_title, rule_id, why in rules]
        total += len(rules)
    (OUT / "INDEX.md").write_text("\n".join(index) + "\n", encoding="utf-8")
    print(f"wrote {total} guidelines to {OUT}")


if __name__ == "__main__":
    main()
