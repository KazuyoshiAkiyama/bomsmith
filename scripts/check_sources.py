#!/usr/bin/env python3
"""Reject banned source tokens.

Lean files may not contain native_decide, decide +native, or an axiom
declaration. Rust files outside xtask may not contain unwrap, expect,
panic!, or unsafe. Pass paths to scan those files instead of git ls-files.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

LEAN_BANS = (
    ("native_decide", re.compile(r"native_decide")),
    ("decide +native", re.compile(r"decide \+native")),
    ("axiom declaration", re.compile(r"(?m)^\s*(?:@\[[^\]]*\]\s*)?(?:(?:public|private|protected|meta|noncomputable|unsafe|partial|nonrec)\s+)*axiom\s")),
)
RUST_BANS = (
    ("unwrap", re.compile(r"\.unwrap\(")),
    ("expect", re.compile(r"\.expect\(")),
    ("panic!", re.compile(r"panic!")),
    ("unsafe", re.compile(r"\bunsafe\b")),
)


def tracked_files() -> list[str]:
    out = subprocess.check_output(["git", "ls-files", "-z"])
    return [p.decode() for p in out.split(b"\0") if p]


def hits_for(path: Path) -> list[str]:
    if path.suffix == ".lean":
        rules = LEAN_BANS
    elif path.suffix == ".rs" and not path.as_posix().startswith("xtask/"):
        rules = RUST_BANS
    else:
        return []
    text = path.read_text(encoding="utf-8")
    found = []
    for name, pattern in rules:
        if pattern.search(text):
            found.append(name)
    return found


def main(argv: list[str]) -> int:
    files = [Path(p) for p in argv] if argv else [Path(p) for p in tracked_files()]
    file_count = 0
    total = 0
    for path in files:
        found = hits_for(path)
        if not found:
            continue
        file_count += 1
        total += len(found)
        print(f"{path}: {', '.join(found)}")
    print(f"files {file_count} bans {total}")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
