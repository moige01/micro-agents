"""Refresh references/guidelines/ from the upstream Pragmatic Rust Guidelines.

Usage:
    python update_guidelines.py            # download the current upstream text
    python update_guidelines.py all.txt    # split a local copy instead

Splits the concatenated guideline text into one file per guideline, named after
its ID (M-PANIC-IS-STOP.md), so a review loads only the rules it needs. Then
lists guideline IDs that references/checklist.md does not mention yet, so the
checklist can be brought up to date by hand.
"""

import re
import sys
import urllib.request
from pathlib import Path

SOURCE_URL = "https://microsoft.github.io/rust-guidelines/agents/all.txt"
REFERENCES = Path(__file__).resolve().parent.parent / "references"
GUIDELINE_HEADING = re.compile(r"^## .*\((M-[A-Z0-9-]+)\)")


def split_guidelines(text: str) -> dict[str, tuple[str, list[str]]]:
    """Map each guideline ID to (area title, lines), ignoring headings inside code fences."""
    guidelines: dict[str, tuple[str, list[str]]] = {}
    area = ""
    current = None
    in_fence = False
    for line in text.splitlines():
        if line.startswith("```"):
            in_fence = not in_fence
        if not in_fence and line.startswith("# "):
            area = line[2:].strip()
            current = None
            continue
        match = None if in_fence else GUIDELINE_HEADING.match(line)
        if match:
            current = match.group(1)
            guidelines[current] = (area, [])
        if current:
            guidelines[current][1].append(line)
    return guidelines


def main() -> None:
    if len(sys.argv) > 1:
        text = Path(sys.argv[1]).read_text(encoding="utf-8")
    else:
        with urllib.request.urlopen(SOURCE_URL, timeout=30) as response:
            text = response.read().decode("utf-8")

    guidelines = split_guidelines(text)
    assert guidelines, "no guideline headings found: upstream format changed?"

    out_dir = REFERENCES / "guidelines"
    out_dir.mkdir(parents=True, exist_ok=True)
    for old in out_dir.glob("*.md"):
        old.unlink()

    for guideline_id, (area, lines) in guidelines.items():
        body = "\n".join(lines).rstrip("-\n ") + "\n"
        header = f"<!-- {area}. Source: {SOURCE_URL} (c) Microsoft Corporation, MIT license. -->\n\n"
        (out_dir / f"{guideline_id}.md").write_text(header + body, encoding="utf-8")

    sizes = sorted((len("\n".join(lines)), gid) for gid, (_, lines) in guidelines.items())
    print(f"{len(guidelines)} guidelines written to {out_dir}")
    print(f"size in characters: median {sizes[len(sizes) // 2][0]}, largest {sizes[-1][1]} ({sizes[-1][0]})")

    checklist = REFERENCES / "checklist.md"
    known = set(re.findall(r"M-[A-Z0-9-]+", checklist.read_text(encoding="utf-8"))) if checklist.exists() else set()
    missing = sorted(set(guidelines) - known)
    if missing:
        print("Not in checklist.md yet:", ", ".join(missing))


if __name__ == "__main__":
    main()
