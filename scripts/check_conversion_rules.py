#!/usr/bin/env python3
"""Check (or with --write, regenerate) the generated blocks of docs/conversion-rules.md.

The blocks are rendered from the output of `bomsmith rules`, `bomsmith tables`, and `bomsmith rules-to-spdx2`.
Row formats: docs/development/p1/e3-contract.md C13 and the rules specification, section 8, and R15 of
docs/development/p1/e4-contract.md for `bomsmith rules-to-spdx2`.
"""

import argparse
import difflib
import re
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple

from binary import BOMSMITH, ROOT

DOC = ROOT / "docs" / "conversion-rules.md"

OWNERS = ("document", "creationInfo", "license", "package", "file", "snippet", "relationship")

BLOCK_RE = re.compile(r"<!-- generated: (.+?) -->\n(.*?)<!-- /generated -->\n", re.S)


class TableShape(NamedTuple):
    columns: int
    header: list


class Rules(NamedTuple):
    fields: dict
    noinfo: list
    patterns: list


class RulesToSpdx2(NamedTuple):
    props: dict
    rels: list
    patterns: list


TABLES = {
    "rel": TableShape(4, ["SPDX 2.3", "SPDX 3.0.1", "Swap", "Lifecycle scope"]),
    "purpose": TableShape(2, ["SPDX 2.3", "SPDX 3.0.1"]),
    "file": TableShape(3, ["fileTypes member", "Becomes", "SPDX 3.0.1"]),
    "hash": TableShape(2, ["SPDX 2.3", "SPDX 3.0.1"]),
    "ref": TableShape(4, ["referenceType", "referenceCategory", "SPDX 3.0.1", "Type"]),
}


def cell(text, code=False):
    text = text.replace("|", "\\|")
    if code and text:
        return "`" + text + "`"
    return text


def table(header, rows):
    lines = ["| " + " | ".join(header) + " |", "| " + " | ".join("---" for _ in header) + " |"]
    lines += ["| " + " | ".join(r) + " |" for r in rows]
    return lines


def bomsmith(args):
    proc = subprocess.run(
        [BOMSMITH, *args], capture_output=True, text=True
    )
    if proc.returncode != 0:
        sys.exit(f"error: `bomsmith {' '.join(args)}` exited {proc.returncode}\n{proc.stderr}")
    return proc.stdout


def split_rows(text, source):
    rows = []
    for n, line in enumerate(text.splitlines(), 1):
        if line.strip():
            rows.append((n, line.split("\t")))
    if not rows:
        sys.exit(f"error: {source} has no rows")
    return rows


def parse_rules(text):
    fields, noinfo, patterns = {}, [], []
    for n, row in split_rows(text, "bomsmith rules"):
        kind = row[0]
        if kind == "field" and len(row) == 5:
            if row[1] not in OWNERS:
                sys.exit(f"error: bomsmith rules line {n}: unknown owner {row[1]!r}")
            owner = "creationInfo" if row[1] == "document" and row[2].startswith("creationInfo/") else row[1]
            fields.setdefault(owner, []).append(row[2:])
        elif kind == "noinfo" and len(row) == 5:
            noinfo.append(row[1:])
        elif kind == "pattern" and len(row) == 3:
            patterns.append(row[1:])
        else:
            sys.exit(f"error: bomsmith rules line {n}: row kind {kind!r} with {len(row)} columns is not known")
    return Rules(fields, noinfo, patterns)


def parse_tables(text):
    tables = {}
    for n, row in split_rows(text, "bomsmith tables"):
        kind = row[0]
        if kind not in TABLES or len(row) != TABLES[kind].columns + 1:
            sys.exit(f"error: bomsmith tables line {n}: row kind {kind!r} with {len(row)} columns is not known")
        tables.setdefault(kind, []).append(row[1:])
    return tables


def parse_rules_to_spdx2(text):
    props, rels, patterns = {}, [], []
    for n, row in split_rows(text, "bomsmith rules-to-spdx2"):
        kind = row[0]
        if kind == "prop" and len(row) == 5:
            props.setdefault(row[1], []).append(row[2:])
        elif kind == "rel" and len(row) == 5:
            rels.append(row[1:])
        elif kind == "pattern" and len(row) == 3:
            patterns.append(row[1:])
        else:
            sys.exit(f"error: bomsmith rules-to-spdx2 line {n}: row kind {kind!r} with {len(row)} columns is not known")
    return RulesToSpdx2(props, rels, patterns)


def render_to_spdx2(rules_to_spdx2_text):
    props, rels, patterns = parse_rules_to_spdx2(rules_to_spdx2_text)
    out = {}
    for node, rows in props.items():
        body = []
        for term, target, losses in rows:
            names = ", ".join(cell(x, True) for x in losses.split(",") if x not in ("", "-"))
            body.append([cell(term, True), cell(target), names])
        out[f"back props {node}"] = table(["SPDX 3.0.1 property", "SPDX 2.3 field", "Losses"], body)
    out["back rel"] = table(
        ["SPDX 3.0.1 type", "Lifecycle scope", "SPDX 2.3 type", "Swap"],
        [[cell(c, True) for c in r] for r in rels],
    )
    out["back patterns"] = table(["Pattern", "Meaning"], [[cell(p, True), cell(m)] for p, m in patterns])
    return out


def render_all(rules_text, tables_text, rules_to_spdx2_text):
    fields, noinfo, patterns = parse_rules(rules_text)
    tables = parse_tables(tables_text)
    out = {}
    for owner, rows in fields.items():
        body = []
        for key, target, losses in rows:
            names = ", ".join(cell(x, True) for x in losses.split(",") if x not in ("", "-"))
            body.append([cell(key, True), cell(target), names])
        out[f"fields {owner}"] = table(["SPDX 2.3 field", "SPDX 3.0.1 output", "Losses"], body)
    out["noinfo"] = table(
        ["Location", "Condition", "Reason"],
        [[cell(f"{o}:{k}", True), cell(c), cell(r)] for o, k, c, r in noinfo],
    )
    out["patterns"] = table(
        ["Pattern", "Meaning"], [[cell(p, True), cell(m)] for p, m in patterns]
    )
    for kind, rows in tables.items():
        out[f"table {kind}"] = table(
            TABLES[kind].header, [[cell(c, True) for c in r] for r in rows]
        )
    out.update(render_to_spdx2(rules_to_spdx2_text))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="rewrite the generated blocks")
    ap.add_argument("--rules", help="saved output of `bomsmith rules`")
    ap.add_argument("--tables", help="saved output of `bomsmith tables`")
    ap.add_argument("--rules-to-spdx2", help="saved output of `bomsmith rules-to-spdx2`")
    ap.add_argument("--doc", default=str(DOC), help="the document to check")
    args = ap.parse_args()

    rules_text = Path(args.rules).read_text() if args.rules else bomsmith(["rules"])
    tables_text = Path(args.tables).read_text() if args.tables else bomsmith(["tables"])
    rules_to_spdx2_text = Path(args.rules_to_spdx2).read_text() if args.rules_to_spdx2 else bomsmith(["rules-to-spdx2"])
    expected = render_all(rules_text, tables_text, rules_to_spdx2_text)

    doc_path = Path(args.doc)
    text = doc_path.read_text()
    failures = []
    seen = set()

    def regenerate(m):
        name = m.group(1).strip()
        seen.add(name)
        if name not in expected:
            failures.append(f"block `{name}` is unknown: bomsmith prints no rows for it")
            return m.group(0)
        want = "\n".join(expected[name]) + "\n"
        if m.group(2) != want:
            diff = difflib.unified_diff(
                m.group(2).splitlines(), want.splitlines(), "document", "generated", lineterm="", n=0
            )
            failures.append(f"block `{name}` differs from the generated table\n" + "\n".join(diff))
        return f"<!-- generated: {m.group(1)} -->\n{want}<!-- /generated -->\n"

    new_text = BLOCK_RE.sub(regenerate, text)
    opened = text.count("<!-- generated:")
    if opened != text.count("<!-- /generated -->") or opened != len(BLOCK_RE.findall(text)):
        failures.append("a generated block is not closed")
    for name in expected:
        if name not in seen:
            failures.append(f"bomsmith prints rows for `{name}`, and the document has no such block")

    if args.write:
        unknown = [f for f in failures if "is unknown" in f or "no such block" in f or "not closed" in f]
        if unknown:
            print("\n".join(unknown))
            return 1
        doc_path.write_text(new_text)
        print(f"wrote {len(seen)} blocks to {doc_path}")
        return 0
    if failures:
        print("\n\n".join(failures))
        print(f"FAIL: {len(failures)} problem(s); {len(seen)} blocks in the document, {len(expected)} expected")
        return 1
    print(f"ok: {len(seen)} blocks equal the output of bomsmith rules, bomsmith tables, and bomsmith rules-to-spdx2")
    return 0


if __name__ == "__main__":
    sys.exit(main())
