#!/usr/bin/env python3
"""Reject banned source tokens.

Lean files may not contain native_decide, decide +native, or an axiom
declaration. Rust files outside xtask may not contain unwrap, expect,
panic!, or unsafe. No file may use a name of the column "Not" of the terms in
docs/conversion-rules.md. Pass paths to scan those files instead of git ls-files.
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
TERMS = Path(__file__).resolve().parent.parent / "docs/conversion-rules.md"
TERM_SUFFIXES = {".lean", ".md", ".py", ".rs", ".sh"}
TERM_EXEMPT = ("docs/worklog.md", "docs/inherited/", "docs/p0/", "spec-sources/", "tests/regression/", "LICENSES/")


def replaced_names() -> list[tuple[str, re.Pattern[str]]]:
    section = TERMS.read_text(encoding="utf-8").split("\n## 12. Terms\n", 1)[1]
    tables = re.findall(r"(?m)^\| Term \| Meaning \| Not \|\n\|[ |-]+\|\n((?:\|.*\n)+)", section)
    if len(tables) != len(re.findall(r"(?m)^\| Term \|", section)):
        raise SystemExit(f"{TERMS}: a table of terms has no column Not")
    cells = [row.strip("| ").split(" | ")[2:] for table in tables for row in table.splitlines()]
    names = [n.strip() for cell in cells for c in cell for n in c.split(";") if n.strip()]
    if not names:
        raise SystemExit(f"{TERMS}: no replaced name in section 12")
    return [(n, re.compile(r"(?<![^\W_])" + re.escape(n).replace(r"\ ", "[ _-]").replace(r"\-", "[ _-]") + r"(?![^\W_])", re.I)) for n in names]


def tracked_files() -> list[str]:
    out = subprocess.check_output(["git", "ls-files", "-z"])
    return [p.decode() for p in out.split(b"\0") if p]


def term_hits(path: Path, names: list[tuple[str, re.Pattern[str]]]) -> list[str]:
    root = TERMS.parent.parent
    name = path.resolve().relative_to(root).as_posix() if path.resolve().is_relative_to(root) else ""
    if path.suffix not in TERM_SUFFIXES or name.startswith(TERM_EXEMPT) or not path.is_file():
        return []
    text = re.sub(r"(?m)^\s*(?:--|///?|#)\s", "", path.read_text(encoding="utf-8"))
    if name == "docs/mapping/spdx2-spdx3.md":
        text = re.sub("`stand.in`", "", text)
    if path.resolve() == TERMS:
        text = text.split("\n## 12. Terms\n", 1)[0]
    return [f"replaced name '{n}'" for n, pattern in names if pattern.search(" ".join(text.split()))]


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
    names = replaced_names()
    file_count = 0
    total = 0
    for path in files:
        found = hits_for(path) + term_hits(path, names)
        if not found:
            continue
        file_count += 1
        total += len(found)
        print(f"{path}: {', '.join(found)}")
    print(f"files {file_count} bans {total}")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
