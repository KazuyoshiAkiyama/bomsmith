#!/usr/bin/env python3
"""Compare the enumeration tables of the Lean mapping (P1 E0) with those of
bomsmith 0.1 (crates/bomsmith-fmt-spdx2/src/maps.rs).

Usage:
  (cd formal && lake exe oracle tables) > lean.tsv
  python3 -I scripts/compare_tables.py lean.tsv ../bomsmith-0.1/crates/bomsmith-fmt-spdx2/src/maps.rs
"""

import re
import sys
from pathlib import Path


def lean_rows(path):
    return {tuple(line.split("\t")) for line in Path(path).read_text().splitlines() if line}


def old_rows(maps_rs):
    src = Path(maps_rs).read_text()
    flat = re.sub(r"\s+", " ", src)
    rows = set()
    rel = re.search(r"pub const RELATIONSHIPS[^=]*= &\[(.*?)\];", flat).group(1)
    for t2, t3, swap, scope in re.findall(
            r'\( ?"([A-Z_]+)", "(\w+)", (true|false), (None|Some\("\w+"\)),? ?\)', rel):
        scope = "-" if scope == "None" else re.search(r'"(\w+)"', scope).group(1)
        rows.add(("rel", t2, t3, swap, scope))
    pur = re.search(r"pub const PURPOSES[^=]*= &\[(.*?)\];", flat).group(1)
    for t2, t3 in re.findall(r'\("([A-Z_-]+)", "(\w+)"\)', pur):
        rows.add(("purpose", t2, t3))
    ref = re.search(r"pub fn external_ref_2to3.*?match ref_type \{(.*?)_ =>", flat).group(1)
    categories = {}
    for fn in ("identifier_3to2", "reference_3to2"):
        body = re.search(rf"pub fn {fn}.*?match t \{{(.*?)_ =>", flat).group(1)
        for _, cat, t2 in re.findall(r'"(\w+)" => \("([A-Z-]+)", "([\w-]+)"\)', body):
            categories[t2] = cat
    for t2, kind, t3 in re.findall(r'"([\w-]+)" => RefTarget::(\w+)\("(\w+)"\)', ref):
        kind = {"Identifier": "identifier", "Content": "content", "Reference": "reference"}[kind]
        rows.add(("ref", t2, categories.get(t2, "?"), kind, t3))
    ft = re.search(r"pub fn file_type_2to3.*?match t \{(.*?)_ =>", flat).group(1)
    for t2, purpose, content in re.findall(
            r'"([A-Z]+)" => \((None|Some\("[\w]+"\)), (None|Some\("[\w/*.+-]+"\))\)', ft):
        if purpose != "None":
            rows.add(("file", t2, "purpose", re.search(r'"(.*)"', purpose).group(1)))
        else:
            rows.add(("file", t2, "content", re.search(r'"(.*)"', content).group(1)))
    hashes = re.search(r"pub const HASHES[^=]*= &\[(.*?)\];", flat).group(1)
    for t2, t3 in re.findall(r'\("([\w-]+)", "(\w+)"\)', hashes):
        rows.add(("hash", t2, t3))
    # 0.1 writes OTHER (and unknown types) in the default arm
    default = re.search(r'pub fn file_type_2to3.*?_ => \(Some\("(\w+)"\), None\)', flat)
    if default:
        rows.add(("file", "OTHER", "purpose", default.group(1)))
    return rows


def main(argv):
    lean, old = lean_rows(argv[0]), old_rows(argv[1])
    only_lean = sorted(lean - old)
    only_old = sorted(old - lean)
    for r in only_lean:
        print("only in Lean:", "\t".join(r))
    for r in only_old:
        print("only in 0.1: ", "\t".join(r))
    kinds = {}
    for r in lean & old:
        kinds[r[0]] = kinds.get(r[0], 0) + 1
    print(f"same: {kinds}; Lean {len(lean)} rows, 0.1 {len(old)} rows, "
          f"{len(only_lean) + len(only_old)} differences")
    return 1 if only_lean or only_old else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
