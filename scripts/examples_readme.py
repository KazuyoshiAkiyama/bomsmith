#!/usr/bin/env python3
"""Write examples/README.md from the converted examples.

The argument is an index file with one line per example: the directory name,
a tab, and the path of the input in the repository.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

PREFIX = "spdx2-to-spdx3/"

HEAD = """# Conversion examples: SPDX 2.3 to SPDX 3.0.1

Each directory holds one conversion by bomsmith.

- `input.spdx.json` is the SPDX 2.3 input.
- `output.spdx3.json` is the SPDX 3.0.1 JSON-LD output.
- `report.json` is the loss report. It lists every field that is not in the output, and every node that the conversion made.

[The conversion rules](../docs/conversion-rules.md) explain each line of an output and each entry of a report.

## Where the inputs come from

The bomsmith project wrote every input. No input comes from a third party. The first seven are test inputs of bomsmith 0.1, kept under `tests/regression/`. The last two are test inputs of the conversion. `lossy` is malformed on purpose, so its output is not valid SPDX 3.0.1. The inputs, the outputs, and the reports are under the license of this repository, Apache-2.0.

## The examples

| Example | Input | Elements in the output | Losses | Loss patterns |
| --- | --- | --- | --- | --- |
"""

TAIL = """
## How to regenerate

```sh
scripts/gen_examples.sh
```

`scripts/check_convert.sh` runs the same command and fails when a file under `examples/` changes.
"""


def row(root: Path, name: str, source: str) -> str:
    output = json.loads((root / name / "output.spdx3.json").read_text(encoding="utf-8"))
    report = json.loads((root / name / "report.json").read_text(encoding="utf-8"))
    elements = sum(1 for node in output["@graph"] if "spdxId" in node)
    counts = Counter(loss["pattern"].removeprefix(PREFIX) for loss in report["losses"])
    patterns = ", ".join(f"`{p}` {n}" for p, n in sorted(counts.items())) or "none"
    return f"| [`{name}`]({name}/) | `{source}` | {elements} | {len(report['losses'])} | {patterns} |\n"


def main() -> int:
    index = Path(sys.argv[1])
    root = index.parent
    sys.stdout.write(HEAD)
    for line in index.read_text(encoding="utf-8").splitlines():
        name, source = line.split("\t")
        sys.stdout.write(row(root, name, source))
    sys.stdout.write(TAIL)
    return 0


if __name__ == "__main__":
    sys.exit(main())
