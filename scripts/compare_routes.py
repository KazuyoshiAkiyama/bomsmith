#!/usr/bin/env python3

import collections
import concurrent.futures
import json
import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
ORACLE = ROOT / "formal/.lake/build/bin/oracle"
CONTEXT = ROOT / "spec-sources/spdx-context.jsonld"
DIRECT = ("spdx3-to-cdx",)
THROUGH_SPDX2 = ("spdx3", "json", "spdx3-to-cdx")


def losses(source, steps, work):
    kinds = collections.Counter()
    for i, step in enumerate(steps):
        output, listed = work / f"{len(steps)}-{i}", work / f"{len(steps)}-{i}.losses"
        p = subprocess.run([ORACLE, "convert", step, CONTEXT, source, output, work / "report", "--loss-list", listed], capture_output=True)
        if p.returncode:
            return None
        kinds.update(json.loads(listed.read_text(encoding="utf-8"))["summary"]["byKind"])
        source = output
    kinds.pop("other-form", None)
    return kinds


def compare(source):
    with tempfile.TemporaryDirectory() as work:
        return [losses(source, steps, pathlib.Path(work)) for steps in (DIRECT, THROUGH_SPDX2)]


def main():
    sources = sorted(p for d in ("tests", "examples") for p in (ROOT / d).rglob("*.spdx3.json") if "judgments" not in p.parts)
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        pairs = [pair for pair in pool.map(compare, sources) if None not in pair]
    totals = [(direct.total(), route.total()) for direct, route in pairs]
    print(f"documents={len(pairs)}\tdirect-loses-less={sum(d < r for d, r in totals)}\tequal={sum(d == r for d, r in totals)}"
          f"\troute-loses-less={sum(d > r for d, r in totals)}")
    for name, column in (("direct", 0), ("route", 1)):
        kinds = sum((pair[column] for pair in pairs), collections.Counter())
        print(name, kinds.total(), *(f"{k}={n}" for k, n in sorted(kinds.items())), sep="\t")


if __name__ == "__main__":
    main()
