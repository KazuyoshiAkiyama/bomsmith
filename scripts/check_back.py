#!/usr/bin/env python3
"""Compare the result of `oracle convert spdx3` with the expected files of tests/convert.

  check_back.py losses REPORT.json EXPECTED.tsv
  check_back.py synthesized REPORT.json EXPECTED.tsv
  check_back.py document OUTPUT.spdx.json EXPECTED.spdx.json

losses: the set of (pattern, node id, detail) rows of the report equals the rows of the TSV file.
synthesized: the set of synthesized locations of the report, written `document:<field>` or
`<kind>:<id>:<field>`, equals the lines of the file.
document: the two JSON documents are equal when the order and the repetition of array members
are ignored.

Each mode prints every difference and exits 1 when there is one. Exit 2: a file cannot be read.
"""

from __future__ import annotations

import json
import sys


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def load_lines(path):
    with open(path, encoding="utf-8") as f:
        return [line.rstrip("\n") for line in f if line.strip()]


def loss_rows(report):
    rows = set()
    for loss in report["losses"]:
        rows.add((loss["pattern"], loss["location"]["id"], loss["detail"]))
    return rows


def expected_loss_rows(lines):
    rows = set()
    for line in lines:
        parts = line.split("\t")
        if len(parts) == 2:
            parts.append("")
        if len(parts) != 3:
            raise ValueError(f"not a (pattern, node, detail) row: {line!r}")
        rows.add(tuple(parts))
    return rows


def location_text(loc):
    if loc["kind"] == "document":
        return f"document:{loc['field']}"
    return f"{loc['kind']}:{loc['id']}:{loc['field']}"


def diff_sets(want, got, show):
    problems = 0
    for item in sorted(want - got):
        print(f"missing\t{show(item)}")
        problems += 1
    for item in sorted(got - want):
        print(f"extra\t{show(item)}")
        problems += 1
    return problems


def freeze(value):
    """A hashable form of a JSON value that ignores array order and repetition."""
    if isinstance(value, dict):
        return ("object", frozenset((k, freeze(v)) for k, v in value.items()))
    if isinstance(value, list):
        return ("array", frozenset(freeze(v) for v in value))
    return ("scalar", type(value).__name__, value)


def thaw_path(want, got, path, out):
    """Collect the paths where two JSON values differ, ignoring array order and repetition."""
    if isinstance(want, dict) and isinstance(got, dict):
        for key in sorted(set(want) | set(got)):
            if key not in want:
                out.append((f"{path}/{key}", "extra", json.dumps(got[key], sort_keys=True)))
            elif key not in got:
                out.append((f"{path}/{key}", "missing", json.dumps(want[key], sort_keys=True)))
            else:
                thaw_path(want[key], got[key], f"{path}/{key}", out)
    elif isinstance(want, list) and isinstance(got, list):
        want_keys = {freeze(v): v for v in want}
        got_keys = {freeze(v): v for v in got}
        for k in sorted(set(want_keys) - set(got_keys), key=repr):
            out.append((path, "missing member", json.dumps(want_keys[k], sort_keys=True)))
        for k in sorted(set(got_keys) - set(want_keys), key=repr):
            out.append((path, "extra member", json.dumps(got_keys[k], sort_keys=True)))
    elif freeze(want) != freeze(got):
        out.append((path, "different", f"want {json.dumps(want)} got {json.dumps(got)}"))


def main(argv):
    if len(argv) != 4 or argv[1] not in ("losses", "synthesized", "document"):
        print(__doc__, file=sys.stderr)
        return 2
    mode, actual_path, expected_path = argv[1:]
    try:
        if mode == "losses":
            want = expected_loss_rows(load_lines(expected_path))
            got = loss_rows(load_json(actual_path))
            problems = diff_sets(want, got, lambda r: "\t".join(r))
        elif mode == "synthesized":
            want = set(load_lines(expected_path))
            got = {location_text(s["location"]) for s in load_json(actual_path)["synthesized"]}
            problems = diff_sets(want, got, lambda r: r)
        else:
            diffs = []
            thaw_path(load_json(expected_path), load_json(actual_path), "", diffs)
            for path, kind, text in diffs:
                print(f"{kind}\t{path or '/'}\t{text}")
            problems = len(diffs)
    except (OSError, ValueError, KeyError) as e:
        print(f"check_back.py: {e}", file=sys.stderr)
        return 2
    print(f"{mode}: {problems} difference(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
