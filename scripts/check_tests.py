"""Check repo-wide test conventions that clippy cannot express.

Daemon tests must start the daemon through `crates/ma-cli/tests/common/daemon.rs`, which injects a
`FakeResourceProbe`. A direct `start_daemon*` call uses the real host probe, so `/readyz` and
scheduler admission follow the CI runner's load and the test turns flaky.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DAEMON_HELPER = ROOT / "crates" / "ma-cli" / "tests" / "common" / "daemon.rs"
DIRECT_DAEMON_START = re.compile(
    r"\bstart_daemon(?:_with_env|_with_connectors|_with_options|_with_wsl)?\s*\("
)
# `is_wsl = true` fails on the DrvFs runtime_dir guard before any resource probe is built.
WSL_GUARD_START = re.compile(r"\bstart_daemon_with_wsl\s*\([^)]*,\s*true\s*\)")


def main() -> int:
    errors: list[str] = []
    for path in sorted(ROOT.glob("crates/*/tests/**/*.rs")):
        if path == DAEMON_HELPER:
            continue
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if DIRECT_DAEMON_START.search(line) and not WSL_GUARD_START.search(line):
                rel = path.relative_to(ROOT).as_posix()
                errors.append(
                    f"{rel}:{lineno}: start the daemon through tests/common/daemon.rs "
                    "(it injects FakeResourceProbe)"
                )
    for error in errors:
        print(error)
    print(f"{len(errors)} problem(s) found" if errors else "tests ok")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
