#!/usr/bin/env python3
"""Build the GitHub Pages site into a directory.

The site holds the conversion rules (docs/conversion-rules.md) and one
comparison page per conversion example: where each SPDX 2.3 element
went in the SPDX 3.0.1 output, and the losses. Each example also gets
a read-only spdx3tohtml viewer page, embedded in the comparison page. Jekyll on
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
- Each example page shows where each SPDX 2.3 element went in the
  SPDX 3.0.1 output, with the output embedded as a table. The inputs,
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

def cell(value) -> str:
    if isinstance(value, (dict, list)):
        text = json.dumps(value, ensure_ascii=False)
    else:
        text = str(value)
    if len(text) > 400:
        text = text[:397] + "..."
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


def node_label(node) -> str:
    label = node.get("type", "")
    if isinstance(label, list):
        label = ", ".join(label)
    if node.get("name"):
        label += f' "{node["name"]}"'
    return label


def mapping_rows(doc_in, doc_out, report):
    """One row per SPDX 2.3 element: what it became, what else it
    produced, and what was dropped from it."""
    nodes = {n.get("spdxId", ""): n for n in doc_out.get("@graph", [])}
    by_fragment = {}
    for spdx_id, node in nodes.items():
        by_fragment.setdefault(short_id(spdx_id), node)

    def produced(kind, element_id=None, triple=None, exclude=None):
        groups = {}
        for synth in report.get("synthesized", []):
            if synth["node"] == exclude:
                continue
            for src in synth.get("from", []):
                if src.get("kind") != kind:
                    continue
                if triple is not None:
                    if (src.get("spdxElementId"), src.get("relationshipType"),
                            src.get("relatedSpdxElement")) != triple:
                        continue
                elif kind != "document" and src.get("id") != element_id:
                    continue
                node = nodes.get(synth["node"], {"type": synth.get("type", [])})
                field = src.get("field", "")
                groups.setdefault(field, [])
                label = node_label(node)
                if label not in groups[field]:
                    groups[field].append(label)
        return "; ".join(
            f"{field} -> {', '.join(labels)}" if field else ", ".join(labels)
            for field, labels in groups.items()
        )

    def dropped(kind, element_id=None, triple=None):
        items = []
        for loss in report.get("losses", []):
            loc = loss["location"]
            if loc.get("kind") != kind:
                continue
            if triple is not None:
                if (loc.get("spdxElementId"), loc.get("relationshipType"),
                        loc.get("relatedSpdxElement")) != triple:
                    continue
            elif kind != "document" and loc.get("id") != element_id:
                continue
            pattern = loss["pattern"].removeprefix("spdx2-to-spdx3/")
            field = loc.get("field", "")
            items.append(f"{field} ({pattern})" if field else pattern)
        return "; ".join(items)

    def row(element, became, kind, element_id=None, triple=None, exclude=None):
        return (
            element,
            became,
            produced(kind, element_id, triple, exclude),
            dropped(kind, element_id, triple),
        )

    rows = []
    doc_node = by_fragment.get(doc_in.get("SPDXID", ""), {})
    rows.append(row(
        f'document {doc_in.get("SPDXID", "")} "{doc_in.get("name", "")}"',
        node_label(doc_node) if doc_node else "",
        "document",
    ))
    for kind, key in (("package", "packages"), ("file", "files"),
                      ("snippet", "snippets")):
        for item in doc_in.get(key, []):
            node = by_fragment.get(item.get("SPDXID", ""), {})
            rows.append(row(
                f'{kind} {item.get("SPDXID", "")} "{item.get("name") or item.get("fileName", "")}"',
                node_label(node) if node else "",
                kind,
                item.get("SPDXID", ""),
            ))
    for item in doc_in.get("hasExtractedLicensingInfos", []):
        node = by_fragment.get(item.get("licenseId", ""), {})
        rows.append(row(
            f'extracted license {item.get("licenseId", "")} "{item.get("name", "")}"',
            node_label(node) if node else "",
            "extracted-license",
            item.get("licenseId", ""),
        ))
    for rel in doc_in.get("relationships", []):
        triple = (rel.get("spdxElementId"), rel.get("relationshipType"),
                  rel.get("relatedSpdxElement"))
        became = ""
        became_id = None
        for synth in report.get("synthesized", []):
            if any(
                src.get("kind") == "relationship"
                and (src.get("spdxElementId"), src.get("relationshipType"),
                     src.get("relatedSpdxElement")) == triple
                for src in synth.get("from", [])
            ):
                node = nodes.get(synth["node"], {})
                became_id = synth["node"]
                if node:
                    became = (
                        f'{node.get("type", "")} {node.get("relationshipType", "")}'
                        f' from {short_id(node.get("from", ""))}'
                        f' to {", ".join(short_id(t) for t in node.get("to", []))}'
                    )
                break
        rows.append(row(
            f"relationship {triple[0]} {triple[1]} {triple[2]}",
            became,
            "relationship",
            triple=triple,
            exclude=became_id,
        ))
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
    return f"""---
title: "Example: {name}"
---

# Example: {name}

SPDX 2.3 in, SPDX 3.0.1 out. {len(losses)} losses. The
[conversion rules](../conversion-rules.html) explain each row.
[Standalone viewer]({name}-viewer.html).

<iframe src="{name}-viewer.html" title="spdx3tohtml: {name}"
  style="width:100%;height:640px;border:1px solid #ccc"></iframe>

## Where each SPDX 2.3 element went

{table(
    ["SPDX 2.3 element", "Became (SPDX 3.0.1)", "Also produced", "Dropped"],
    mapping_rows(doc_in, doc_out, report),
)}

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
