#!/usr/bin/env python3
"""Fail if a tracked text file outside docs/ja/, .suikou/, and *.ja.md contains Japanese script.

Hiragana, katakana (including halfwidth), and CJK unified ideographs.
Prints file, line, and a short excerpt. Exit 1 on any hit, 0 when clean.
Pass extra paths to scan those files instead of `git ls-files`.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

# Hiragana, katakana, halfwidth katakana, CJK unified, extension A.
JAPANESE = set()
for start, end in (
    (0x3040, 0x309F),
    (0x30A0, 0x30FF),
    (0x31F0, 0x31FF),
    (0xFF66, 0xFF9D),
    (0x3400, 0x4DBF),
    (0x4E00, 0x9FFF),
):
    for cp in range(start, end + 1):
        JAPANESE.add(chr(cp))

SKIP_EXT = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".pdf",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".ico",
    ".zip",
    ".gz",
    ".bin",
}


def tracked_files() -> list[str]:
    out = subprocess.check_output(["git", "ls-files", "-z"])
    return [p.decode() for p in out.split(b"\0") if p and not p.startswith((b"docs/ja/", b".suikou/")) and not p.endswith(b".ja.md")]


def scan(path: Path) -> list[tuple[int, str]]:
    if path.suffix.lower() in SKIP_EXT or not path.is_file():
        return []
    data = path.read_bytes()
    if b"\0" in data[:8000]:
        return []
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return []
    hits = []
    for i, line in enumerate(text.splitlines(), 1):
        if any(ch in JAPANESE for ch in line):
            excerpt = line.strip().replace("\t", " ")
            if len(excerpt) > 140:
                excerpt = excerpt[:140] + "..."
            hits.append((i, excerpt))
    return hits


def main(argv: list[str]) -> int:
    if argv:
        files = [Path(p) for p in argv]
    else:
        files = [Path(p) for p in tracked_files()]
    total = 0
    file_count = 0
    for path in files:
        hits = scan(path)
        if not hits:
            continue
        file_count += 1
        total += len(hits)
        print(f"{path}: {len(hits)}")
        for n, excerpt in hits[:8]:
            print(f"  {n}: {excerpt}")
        if len(hits) > 8:
            print(f"  ... {len(hits) - 8} more")
    print(f"files {file_count} lines {total}")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
