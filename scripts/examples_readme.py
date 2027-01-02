#!/usr/bin/env python3
"""Write README.md and README.ja.md of the examples from the converted examples.

The argument is an index file with one line per example: the directory name,
a tab, and the path of the input in the repository.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

JAPANESE_HEAD = Path(__file__).resolve().parent.parent / "docs" / "ja" / "examples-head.md"

PREFIX = "spdx2-to-spdx3/"
PREFIX_TO_SPDX2 = "spdx3-to-spdx2/"

HEAD = """# Conversion examples: SPDX 2.3 to SPDX 3.0.1 to SPDX 2.3

[Japanese](README.ja.md)

Each directory in the table below holds one conversion by bomsmith, and the conversion of its output to SPDX 2.3. `conversions/` holds the files of the [conversion examples](https://kazuyoshiakiyama.github.io/bomsmith/conversion-examples/) of the site, and `commands/` holds those of the [command examples](https://kazuyoshiakiyama.github.io/bomsmith/command-examples/).

- `input.spdx.json` is the SPDX 2.3 input.
- `output.spdx3.json` is the SPDX 3.0.1 JSON-LD output.
- `report.json` is the report. It lists every field that is not in the output, and every node that the conversion made.
- `roundtrip.spdx.json` is the SPDX 2.3 JSON document that the conversion of `output.spdx3.json` to SPDX 2.3 with `--keep-dependency-scope` gives.
- `roundtrip.report.json` is the report of that conversion to SPDX 2.3. It lists every part of `output.spdx3.json` that SPDX 2.3 cannot hold, and every value of `roundtrip.spdx.json` that is not in `output.spdx3.json`.

[The conversion rules](../docs/conversion-rules.md) explain each line of an output and each entry of a report.

## Where the inputs come from

The bomsmith project wrote every input. No input comes from a third party. `lossy` is malformed on purpose, so its output is not valid SPDX 3.0.1. bomsmith produced `roundtrip.spdx.json` and `roundtrip.report.json` from the outputs. The inputs, the outputs, the reports, and the converted SPDX 2.3 documents are under the license of this repository, Apache-2.0.

## The examples

| Example | Input | Elements in the output | Losses | Loss patterns | Losses to SPDX 2.3 | Loss patterns to SPDX 2.3 | Synthesized to SPDX 2.3 |
| --- | --- | --- | --- | --- | --- | --- | --- |
"""


def patterns(report: dict, prefix: str) -> str:
    counts = Counter(loss["pattern"].removeprefix(prefix) for loss in report["losses"])
    return ", ".join(f"`{p}` {n}" for p, n in sorted(counts.items())) or "none"


def row(root: Path, name: str, source: str) -> str:
    output = json.loads((root / name / "output.spdx3.json").read_text(encoding="utf-8"))
    report = json.loads((root / name / "report.json").read_text(encoding="utf-8"))
    elements = sum(1 for node in output["@graph"] if "spdxId" in node)
    back = json.loads((root / name / "roundtrip.report.json").read_text(encoding="utf-8"))
    return (
        f"| [`{name}`]({name}/) | `{source}` | {elements} | {len(report['losses'])} | {patterns(report, PREFIX)} "
        f"| {len(back['losses'])} | {patterns(back, PREFIX_TO_SPDX2)} | {len(back['synthesized'])} |\n"
    )


def main() -> int:
    index = Path(sys.argv[1])
    root = index.parent
    rows = "".join(row(root, *line.split("\t")) for line in index.read_text(encoding="utf-8").splitlines())
    (root / "README.md").write_text(HEAD + rows, encoding="utf-8")
    (root / "README.ja.md").write_text(JAPANESE_HEAD.read_text(encoding="utf-8") + rows, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
