#!/usr/bin/env python3
"""Build the GitHub Pages site into a directory.

The site holds the conversion rules, the specification of the loss list,
the conversion examples in English and in Japanese (the texts of
tests/conversions/cases.json and docs/ja/pages.json, with the files of
examples/conversions/), and one comparison page per whole document: where each SPDX 2.3 element
went in the SPDX 3.0.1 output, and the losses. Each example also gets
a read-only spdx3tohtml viewer page, embedded in the comparison page. Jekyll on
GitHub Pages renders the Markdown; the viewer pages are static HTML.

Usage: scripts/build_pages.py <output-dir>
The spdx3tohtml command comes from $SPDX3TOHTML, default `spdx3tohtml`.
"""

import html
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"

CONVERSIONS = EXAMPLES / "conversions"
CASES = ROOT / "tests" / "conversions" / "cases.json"
RECORD = "docs/development/open-questions.md"
TRANSLATIONS = ROOT / "docs" / "ja" / "pages.json"
REPOSITORY = "https://github.com/KazuyoshiAkiyama/bomsmith/blob/main"
PUBLISHED = {"docs/usage.md": "usage.html", "docs/conversion-rules.md": "conversion-rules.html", "docs/loss-list.md": "loss-list.html"}

INDEX = """---
title: bomsmith
---

# bomsmith

bomsmith converts between SPDX 2.3, SPDX 3.0.1, and CycloneDX, and checks SPDX 3 documents. Each conversion can write a loss list of the values that the output cannot give back. `bomsmith restore` uses the loss list to restore the input.

- [Usage](usage.html) describes each command, its files, and its exit codes.
- [Conversion examples](conversion-examples/index.html) show with real files how bomsmith converts each kind of value ({japanese}).
- [Conversion rules](conversion-rules.html) are the reference for SPDX 2.3 and SPDX 3.0.1.
- [Loss list and restoration](loss-list.html) specifies the loss list for programs that read or write one.

## Examples of SPDX 2.3 to SPDX 3.0.1

Each page shows where each SPDX 2.3 element went in the output. The files are in [`examples/`](https://github.com/KazuyoshiAkiyama/bomsmith/tree/main/examples) of the repository.

{links}

`lossy` is malformed on purpose. Its output is not valid SPDX 3.0.1.
"""

CONFIG = """title: bomsmith
description: Conversions between SBOM formats, with a list of every loss
theme: minima
header_pages:
  - conversion-examples/index.md
  - conversion-examples/ja/index.md
  - usage.md
  - conversion-rules.md
  - loss-list.md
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


class Language:
    def __init__(self, tag, texts=None):
        self.tag = tag
        self.translation_by_english = texts
        self.used = set()

    def __call__(self, english: str) -> str:
        if self.translation_by_english is None:
            return english
        if english not in self.translation_by_english:
            raise SystemExit(f"{TRANSLATIONS.relative_to(ROOT)} has no text for: {english}")
        self.used.add(english)
        return self.translation_by_english[english]


def raw(text: str) -> str:
    return "{% raw %}" + text + "{% endraw %}"


def file_block(folder: Path, name: str, title: str, opened=False) -> str:
    text = html.escape((folder / name).read_text(encoding="utf-8"))
    link = f"{REPOSITORY}/examples/conversions/{folder.name}/{name}"
    return (f'<details{" open" if opened else ""}><summary>{title} (<a href="{link}"><code>{name}</code></a>)</summary>\n'
            f'<pre style="max-height:32em;overflow:auto">{raw(text)}</pre></details>\n')


def code(value) -> str:
    if value is None:
        return ""
    text = json.dumps(value, ensure_ascii=False)
    if len(text) > 300:
        text = text[:297] + "..."
    return f"<code>{html.escape(text)}</code>"


def loss_rows(tr, entries) -> str:
    """An HTML table, because the values hold characters that Markdown reads."""
    head = "".join(f"<th>{tr(h)}</th>" for h in ("Kind", "Place", "Value of the input", "Value after the reverse conversion"))
    rows = "".join(
        "<tr>" + "".join(f"<td>{c}</td>" for c in (
            html.escape(e["kind"]),
            f'<code>{html.escape(short_id(e["location"]["element"]) or "document")}</code> <code>{html.escape(e["location"]["field"])}</code>',
            code(e.get("original", e.get("originalElement"))),
            code(e.get("converted", e.get("convertedElement"))),
        )) + "</tr>\n" for e in entries)
    return raw(f"<table><thead><tr>{head}</tr></thead>\n<tbody>\n{rows}</tbody></table>") + "\n"


def loss_section(tr, folder: Path, step) -> str:
    if not step["losses"]:
        return tr("This run writes no loss list.") + "\n"
    data = json.loads((folder / step["losses"]).read_text(encoding="utf-8"))
    parts = [tr("Losses: {count}. `givesInputBack` is `{value}`.").format(
        count=data["summary"]["total"], value=str(data["givesInputBack"]).lower()) + "\n"]
    lost = [e for e in data["losses"] if "original" in e or "originalElement" in e]
    if lost:
        parts.append(loss_rows(tr, lost))
    if data["unread"]:
        parts.append(tr("Parts of the input that the conversion does not read:") + "\n")
        parts += [f'- `{u["kind"]}`: `{u.get("location") or "/"}`' for u in data["unread"]] + [""]
    parts.append(file_block(folder, step["losses"], tr("The whole loss list")))
    return "\n".join(parts)


def restore_section(tr, folder: Path, step) -> str:
    done = step.get("restore")
    if not done:
        return ""
    if "restored" not in step:
        return tr("`bomsmith restore` exits with {code}:").format(code=done["exit"]) + f'\n\n```\n{done["message"]}\n```\n'
    report = json.loads((folder / step["restoreReport"]).read_text(encoding="utf-8"))
    said = tr("The restored document has the content of the input.") if report["givesInputBack"] else tr(
        "The restored document does not have the content of the input.")
    parts = [said + "\n"]
    if report["notApplied"]:
        parts += [tr("Entries that were not applied:") + "\n", loss_rows(tr, report["notApplied"])]
    parts.append(file_block(folder, step["restored"], tr("Restored document")))
    return "\n".join(parts)


FORMATS = {"json": ("SPDX 2.3 JSON", "SPDX 3.0.1"), "tv": ("SPDX 2.3 tag-value", "SPDX 3.0.1"), "cdx": ("CycloneDX", "SPDX 3.0.1"),
           "spdx3": ("SPDX 3.0.1", "SPDX 2.3 JSON"), "spdx3-to-cdx": ("SPDX 3.0.1", "CycloneDX 1.6")}


def step_title(tr, direction: str) -> str:
    if direction == "check":
        return tr("Results of the rule packs")
    return tr("{before} to {after}").format(before=FORMATS[direction][0], after=FORMATS[direction][1])


def page_head(tr, title: str, links) -> str:
    return f"---\ntitle: {json.dumps(title, ensure_ascii=False)}\nlang: {tr.tag}\n---\n\n# {title}\n\n{' | '.join(links)}\n"


def example_of_conversion(tr, case, other_language: str) -> str:
    parts = [page_head(tr, tr(case["title"]), [f'[{tr("Conversion examples")}](index.html)', other_language]),
             f'- **{tr("Input.")}** {tr(case["situation"])}\n- **{tr("Conversion.")}** {tr(case["result"])}\n- **{tr("Reason.")}** {tr(case["reason"])}\n',
             f'## {tr("What to look at")}\n\n{tr(case["look"])}\n']
    folder = CONVERSIONS / case["id"]
    run = json.loads((folder / "run.json").read_text(encoding="utf-8"))
    parts.append(f'## {tr("Input")}\n\n' + file_block(folder, run["input"], tr("Input"), opened=True))
    several = len(run["steps"]) > 1
    for i, step in enumerate(run["steps"], 1):
        number = tr("Step {number}: ").format(number=i) if several else ""
        parts.append(f'## {number}{step_title(tr, step["direction"])}\n')
        if step["message"] and not step["losses"]:
            parts.append(tr("The command exits with {code}:").format(code=step["exit"]) + f'\n\n```\n{step["message"]}\n```\n')
        if not step["output"]:
            continue
        parts.append(file_block(folder, step["output"], tr("Output"), opened=True))
        if step["direction"] == "check":
            continue
        if i == case.get("change", {}).get("after", -1) + 1:
            parts.append(tr("A change by hand: {change}").format(change=tr(run["change"])) + "\n")
        parts.append(f'### {tr("Loss list")}\n\n{loss_section(tr, folder, step)}')
        if "restore" in step:
            parts.append(f'### {tr("Restoration")}\n\n{restore_section(tr, folder, step)}')
    parts.append(tr("Decision {record} in the [decision record]({link}) lists the other options.").format(record=case["record"], link=f"{REPOSITORY}/{RECORD}") + "\n")
    return "\n".join(parts)


def index_of_conversions(tr, cases, other_language: str) -> str:
    parts = [page_head(tr, tr("Conversion examples"), [other_language]),
             tr("SPDX 2.3, SPDX 3.0.1, and CycloneDX hold different data. Each page shows with real files how bomsmith converts one kind of value: the input, the output, the loss list, and the restored document.") + "\n",
             tr("The loss list holds each value that the output cannot give back, and `bomsmith restore` uses it to restore the input.") + "\n"]
    groups = {}
    for case in cases:
        groups.setdefault(case["group"], []).append(case)
    for group, members in groups.items():
        parts.append(f'## {tr(group)}\n\n| {tr("Example")} | {tr("What bomsmith does")} |\n| --- | --- |\n' + "\n".join(
            f'| [{tr(c["title"])}]({c["id"]}.html) | {tr(c["result"]).replace("|", chr(92) + "|")} |' for c in members) + "\n")
    return "\n".join(parts)


def build_conversions(out: Path) -> int:
    cases = json.loads(CASES.read_text(encoding="utf-8"))["cases"]
    english, japanese = Language("en"), Language("ja", json.loads(TRANSLATIONS.read_text(encoding="utf-8")))
    (out / "ja").mkdir(parents=True)
    for name, page in [("index", index_of_conversions), *((c["id"], example_of_conversion) for c in cases)]:
        content = cases if name == "index" else next(c for c in cases if c["id"] == name)
        to_japanese = f'<a href="ja/{name}.html" lang="ja" hreflang="ja">{japanese("Japanese")}</a>'
        to_english = f'<a href="../{name}.html" lang="en" hreflang="en">English</a>'
        (out / f"{name}.md").write_text(page(english, content, to_japanese), encoding="utf-8")
        (out / "ja" / f"{name}.md").write_text(page(japanese, content, to_english), encoding="utf-8")
    unused = sorted(set(japanese.translation_by_english) - japanese.used)
    if unused:
        raise SystemExit(f"{TRANSLATIONS.relative_to(ROOT)} has texts that no page uses: {unused}")
    return len(cases)


def redirect(target: str) -> str:
    return (f'<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8"><title>bomsmith</title>'
            f'<link rel="canonical" href="{target}"><meta http-equiv="refresh" content="0; url={target}"></head>'
            f'<body><a href="{target}">{target}</a></body></html>\n')


def page_with_site_links(path: str) -> str:
    # Generated tables follow HTML comments with no blank line; kramdown
    # then swallows the table into the comment block. Drop the markers.
    text = "\n".join(line for line in (ROOT / path).read_text(encoding="utf-8").splitlines() if not line.startswith("<!--"))

    def link(m):
        target, _, anchor = m.group(1).partition("#")
        if not target or ":" in target:
            return m.group(0)
        file = os.path.normpath(os.path.join(os.path.dirname(path), target))
        return "](" + PUBLISHED.get(file, f"{REPOSITORY}/{file}") + ("#" + anchor if anchor else "") + ")"
    title = next(line[2:] for line in text.splitlines() if line.startswith("# "))
    return f"---\ntitle: {json.dumps(title)}\n---\n\n" + raw(re.sub(r"\]\(([^)\s]+)\)", link, text)) + "\n"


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

    for path, name in PUBLISHED.items():
        (out / name.replace(".html", ".md")).write_text(page_with_site_links(path), encoding="utf-8")
    conversions = build_conversions(out / "conversion-examples")
    (out / "judgments").mkdir()
    (out / "judgments" / "index.html").write_text(redirect("../conversion-examples/"), encoding="utf-8")
    links = "\n".join(f"- [{name}](examples/{name}.html)" for name in names)
    (out / "index.md").write_text(INDEX.format(links=links, japanese='<a href="conversion-examples/ja/index.html" lang="ja" hreflang="ja">' + json.loads(TRANSLATIONS.read_text(encoding="utf-8"))["Japanese"] + "</a>"), encoding="utf-8")
    (out / "_config.yml").write_text(CONFIG, encoding="utf-8")
    print(f"built {out} with {len(names)} examples and {conversions} conversion examples in each language")
    return 0


if __name__ == "__main__":
    sys.exit(main())
