#!/usr/bin/env python3
"""Build the GitHub Pages site into a directory.

The site holds the conversion rules (docs/conversion-rules.md) and one
read-only spdx3tohtml page per conversion example. Jekyll on GitHub
Pages renders the Markdown; the example pages are static HTML.

Usage: scripts/build_pages.py <output-dir>
The spdx3tohtml command comes from $SPDX3TOHTML, default `spdx3tohtml`.
"""

import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
RULES = ROOT / "docs" / "conversion-rules.md"

INDEX = """---
title: bomsmith
---

# bomsmith

bomsmith models the SPDX 3 specification in Lean 4 and builds tools on
that model. This site publishes the SPDX 2.3 to SPDX 3.0.1 conversion:
its rules and its examples.

- [Conversion rules](conversion-rules.html) state exactly what the
  conversion writes for every input field, what it drops, and what is
  proved.
- The examples below are conversions of SPDX 2.3 documents. Each page
  shows the SPDX 3.0.1 output in
  [spdx3tohtml](https://github.com/KazuyoshiAkiyama/spdx3tohtml),
  read-only. The inputs, outputs, and loss reports live in
  [`examples/`](https://github.com/KazuyoshiAkiyama/bomsmith/tree/main/examples)
  in the repository.

## Examples

{links}

`lossy` is malformed on purpose. Its output is not valid SPDX 3.0.1,
and the page shows the validation errors.
"""

CONFIG = """title: bomsmith
description: SPDX 2.3 to SPDX 3.0.1 conversion rules and examples
theme: minima
"""


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    out = Path(sys.argv[1])
    if out.exists():
        shutil.rmtree(out)
    (out / "examples").mkdir(parents=True)

    tool = shlex.split(os.environ.get("SPDX3TOHTML", "spdx3tohtml"))
    names = sorted(
        d.name for d in EXAMPLES.iterdir() if (d / "output.spdx3.json").exists()
    )
    for name in names:
        subprocess.run(
            tool
            + [
                str(EXAMPLES / name / "output.spdx3.json"),
                "--no-edit",
                "--title",
                f"bomsmith example: {name}",
                "-o",
                str(out / "examples" / f"{name}.html"),
            ],
            check=True,
        )

    rules = RULES.read_text(encoding="utf-8")
    # Generated tables follow HTML comments with no blank line; kramdown
    # then swallows the table into the comment block. Drop the markers.
    rules = "\n".join(
        line for line in rules.splitlines() if not line.startswith("<!--")
    )
    (out / "conversion-rules.md").write_text(
        "---\ntitle: Conversion rules\n---\n\n" + rules, encoding="utf-8"
    )
    links = "\n".join(f"- [{name}](examples/{name}.html)" for name in names)
    (out / "index.md").write_text(INDEX.format(links=links), encoding="utf-8")
    (out / "_config.yml").write_text(CONFIG, encoding="utf-8")
    print(f"built {out} with {len(names)} examples")
    return 0


if __name__ == "__main__":
    sys.exit(main())
