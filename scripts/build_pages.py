#!/usr/bin/env python3
"""Build the GitHub Pages site into a directory.

The site holds the conversion rules (docs/conversion-rules.md) and one
comparison page per conversion example: the SPDX 2.3 input, the SPDX
3.0.1 output, the losses, and the synthesized nodes, each as a table.
Each example also gets a read-only spdx3tohtml viewer page. Jekyll on
GitHub Pages renders the Markdown; the viewer pages are static HTML.

Usage: scripts/build_pages.py <output-dir>
The spdx3tohtml command comes from $SPDX3TOHTML, default `spdx3tohtml`.
"""

import json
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
- Each example page compares the SPDX 2.3 input, the SPDX 3.0.1
  output, the losses, and the synthesized nodes in tables. The inputs,
  outputs, and loss reports live in
  [`examples/`](https://github.com/KazuyoshiAkiyama/bomsmith/tree/main/examples)
  in the repository.

## Examples

{links}

`lossy` is malformed on purpose. Its output is not valid SPDX 3.0.1.
"""

CONFIG = """title: bomsmith
description: SPDX 2.3 to SPDX 3.0.1 conversion rules and examples
theme: minima
"""

INPUT_FIELDS = (
    "versionInfo",
    "supplier",
    "originator",
    "downloadLocation",
    "filesAnalyzed",
    "licenseConcluded",
    "licenseDeclared",
    "copyrightText",
    "fileTypes",
    "checksums",
)


def cell(value) -> str:
    if isinstance(value, (dict, list)):
        text = json.dumps(value, ensure_ascii=False)
    else:
        text = str(value)
    if len(text) > 120:
        text = text[:117] + "..."
    return text.replace("|", "\\|").replace("\n", " ")


def table(headers, rows) -> str:
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    lines += ["| " + " | ".join(cell(c) for c in row) + " |" for row in rows]
    return "\n".join(lines)


def short_id(spdx_id: str) -> str:
    return spdx_id.rsplit("#", 1)[-1].rsplit("/", 1)[-1]


def input_rows(doc):
    rows = [
        (
            "document",
            doc.get("SPDXID", ""),
            doc.get("name", ""),
            f"namespace {doc.get('documentNamespace', '')}",
        )
    ]
    for kind, key in (("package", "packages"), ("file", "files"), ("snippet", "snippets")):
        for item in doc.get(key, []):
            fields = ", ".join(
                f"{f}={cell(item[f])}" for f in INPUT_FIELDS if f in item
            )
            rows.append((kind, item.get("SPDXID", ""), item.get("name", ""), fields))
    for rel in doc.get("relationships", []):
        rows.append(
            (
                "relationship",
                rel.get("spdxElementId", ""),
                rel.get("relationshipType", ""),
                rel.get("relatedSpdxElement", ""),
            )
        )
    return rows


def output_rows(doc):
    rows = []
    for node in doc.get("@graph", []):
        props = ", ".join(
            f"{k}={cell(v)}"
            for k, v in node.items()
            if k not in ("type", "spdxId", "name", "creationInfo")
        )
        rows.append(
            (
                node.get("type", ""),
                node.get("name", ""),
                short_id(node.get("spdxId", "")),
                props,
            )
        )
    return rows


def location_text(loc) -> str:
    parts = [loc.get("kind", "")]
    if loc.get("id"):
        parts.append(loc["id"])
    if loc.get("field"):
        parts.append(loc["field"])
    return " ".join(parts)


def example_page(name: str) -> str:
    base = EXAMPLES / name
    doc_in = json.loads((base / "input.spdx.json").read_text(encoding="utf-8"))
    doc_out = json.loads((base / "output.spdx3.json").read_text(encoding="utf-8"))
    report = json.loads((base / "report.json").read_text(encoding="utf-8"))
    losses = report.get("losses", [])
    synthesized = report.get("synthesized", [])
    return f"""---
title: "Example: {name}"
---

# Example: {name}

SPDX 2.3 in, SPDX 3.0.1 out. {len(doc_out.get("@graph", []))} elements
in the output, {len(losses)} losses, {len(synthesized)} synthesized
nodes. The [conversion rules](../conversion-rules.html) explain each
row.

## The output, embedded

The SPDX 3.0.1 output rendered by
[spdx3tohtml](https://github.com/KazuyoshiAkiyama/spdx3tohtml) with
`--edit off --view table`, embedded as generated. Open the
[standalone page]({name}-viewer.html) for the full size.

<iframe src="{name}-viewer.html" title="spdx3tohtml: {name}"
  style="width:100%;height:640px;border:1px solid #ccc"></iframe>

## Input (SPDX 2.3)

{table(["Kind", "SPDXID", "Name", "Fields"], input_rows(doc_in))}

## Output (SPDX 3.0.1)

{table(["Type", "Name", "spdxId", "Properties"], output_rows(doc_out))}

## Losses

What the conversion dropped, and why. No field is dropped silently:
every loss is listed here.

{table(
    ["Pattern", "Location", "Detail"],
    [
        (
            loss["pattern"].removeprefix("spdx2-to-spdx3/"),
            location_text(loss["location"]),
            loss.get("detail", ""),
        )
        for loss in losses
    ],
) if losses else "No losses."}

## Synthesized nodes

Nodes the conversion made, and the input they came from.

{table(
    ["Node", "Type", "From"],
    [
        (
            short_id(node["node"]),
            ", ".join(node.get("type", [])),
            "; ".join(location_text(src) for src in node.get("from", [])),
        )
        for node in synthesized
    ],
) if synthesized else "No synthesized nodes."}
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
        (out / "examples" / f"{name}.md").write_text(
            example_page(name), encoding="utf-8"
        )
        subprocess.run(
            tool
            + [
                str(EXAMPLES / name / "output.spdx3.json"),
                "--edit",
                "off",
                "--view",
                "table",
                "--title",
                f"bomsmith example: {name}",
                "-o",
                str(out / "examples" / f"{name}-viewer.html"),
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
