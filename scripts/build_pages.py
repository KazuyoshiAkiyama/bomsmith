#!/usr/bin/env python3
"""Build the GitHub Pages site into a directory.

Usage: scripts/build_pages.py <output-dir> <sbom-dir>
scripts/self_sbom.py writes the files of <sbom-dir>.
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

import excerpts
import self_sbom

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"

CONVERSIONS = EXAMPLES / "conversions"
CASES = ROOT / "tests" / "conversions" / "cases.json"
COMMANDS = EXAMPLES / "commands"
COMMAND_CASES = ROOT / "tests" / "commands" / "cases.json"
RECORD = "docs/development/open-questions.md"
TRANSLATIONS = ROOT / "docs" / "ja" / "pages.json"
REPOSITORY = "https://github.com/KazuyoshiAkiyama/bomsmith/blob/main"
DOCUMENTS = {"usage": "Usage", "converting": "How convert and restore keep values", "comparing": "How diff and drift compare SBOMs", "merging": "How merge combines SBOMs", "slicing": "How slice selects components", "vex": "How the vex commands decide about claims", "conversion-rules": "Conversion rules", "loss-list": "Loss list and restoration", "custom-packs": "Custom rule packs", "roadmap": "Roadmap"}
MENU = {
    "Use": {"usage.html": "Usage", "converting.html": "How convert and restore keep values", "comparing.html": "How diff and drift compare SBOMs", "merging.html": "How merge combines SBOMs", "slicing.html": "How slice selects components", "vex.html": "How the vex commands decide about claims", "custom-packs.html": "Custom rule packs"},
    "Examples": {"conversion-examples/index.html": "Conversion examples", "command-examples/index.html": "Command examples"},
    "Rules": {"conversion-rules.html": "Conversion rules", "loss-list.html": "Loss list and restoration"},
    "Project": {"roadmap.html": "Roadmap", "sbom.html": "SBOM of bomsmith"},
}
PUBLISHED = {f"docs/{folder}{name}.md": f"{folder}{name}.html" for folder in ("", "ja/") for name in DOCUMENTS}
JAPANESE_INDEX = ROOT / "docs" / "ja" / "start-page.md"
JAPANESE_SBOM = ROOT / "docs" / "ja" / "sbom-page.md"

INDEX = """# bomsmith

<img src="assets/logo-512.png" alt="The bomsmith logo: a blacksmith at an anvil hammers a dependency graph, and sparks fly" width="240">

bomsmith converts SBOMs between SPDX 2.3, SPDX 3.0.1, and CycloneDX, validates them, and checks them against rule packs. It also compares, merges, slices, and signs SBOMs, and writes third-party notices. Each conversion can write a loss list of the values that the output cannot give back. `bomsmith restore` uses the loss list to restore the input.

## Use

- [Usage](usage.html) describes each command, its files, and its exit codes.
  - [How convert and restore keep values](converting.html) specifies where a value of the input goes, and what `bomsmith restore` does with an edited output.
  - [How diff and drift compare SBOMs](comparing.html) specifies what `bomsmith diff` and `bomsmith drift` compare, and how a policy decides.
  - [How merge combines SBOMs](merging.html) specifies which components, values, and relationships of the inputs `bomsmith merge` joins.
  - [How slice selects components](slicing.html) specifies which relationships `bomsmith slice` follows, and where it stops.
  - [How the vex commands decide about claims](vex.html) specifies which claim `bomsmith vex merge` chooses, and which claims `bomsmith vex drift` reports.
  - [Custom rule packs](custom-packs.html) shows how to add the rules of your organization to `bomsmith check`.

## Examples

- [Conversion examples](conversion-examples/index.html) show with real files how bomsmith converts each kind of value.
- [Command examples](command-examples/index.html) show with real files how to compare, merge, slice, and sign SBOMs.

### Whole documents from SPDX 2.3 to SPDX 3.0.1

Each page shows where each SPDX 2.3 element went in the output. The files are in [`examples/`](https://github.com/KazuyoshiAkiyama/bomsmith/tree/main/examples) of the repository.

{links}

`lossy` is malformed on purpose. Its output is not valid SPDX 3.0.1.

## Rules

[Conversion rules](conversion-rules.html) are the reference for SPDX 2.3 and SPDX 3.0.1. [Loss list and restoration](loss-list.html) specifies the loss list for programs that read or write one.

## Project

[Roadmap](roadmap.html) describes the functions that build on conversion and validation, and their state. [SBOM of bomsmith](sbom.html) has the SBOM of bomsmith itself, as files and in a viewer.
"""

SBOM = """# SBOM of bomsmith

This SBOM lists the crates that bomsmith {version} is built from, their known vulnerabilities, and the files of the bomsmith repository. You can [open it in the viewer](sbom/viewer.html). These files are available for download.

- [`bomsmith.spdx3.json`](sbom/bomsmith.spdx3.json) in SPDX 3.0.1
- [`bomsmith.cdx.json`](sbom/bomsmith.cdx.json) in CycloneDX 1.6

## Vulnerabilities

| Item | Value |
| --- | --- |
| Known vulnerabilities | {count} |
| Time of the scan | {scanned} |
| Source | [OSV](https://osv.dev), which includes the RustSec advisories |

| Vulnerability | Crate | Fixed in |
| --- | --- | --- |
{findings}

The scan covers every crate in this SBOM. It compares names and versions only, so a listed vulnerability does not always affect bomsmith. The list leaves out notices without a vulnerability, such as the notice that a crate is no longer maintained. Both files contain the vulnerabilities and a note with the time of the scan. The viewer shows the vulnerabilities on the **Vulnerabilities** tab.

## Origin

| Item | Value |
| --- | --- |
| Source code | Commit [`{short_commit}`](https://github.com/KazuyoshiAkiyama/bomsmith/tree/{commit}) |
| Time of the commit | {created} |
| Generator of the CycloneDX file | [cargo-cyclonedx](https://github.com/CycloneDX/cyclonedx-rust-cargo) {generator} (Apache-2.0) |
| Conversion to SPDX 3.0.1 | bomsmith, built from the same commit (Apache-2.0) |
| Viewer | [spdx3tohtml](https://github.com/KazuyoshiAkiyama/spdx3tohtml) {viewer} (MIT) |

Each change of the `main` branch builds this page and the SBOM again, and so does a daily run, which repeats the scan. Each time, the site gets the newest version of the viewer. If OSV does not answer, the site keeps the last version of this page. The creation time in the SBOM is the time of the commit.

[`scripts/self_sbom.py`](https://github.com/KazuyoshiAkiyama/bomsmith/blob/main/scripts/self_sbom.py) makes both files. It removes the optional crates that bomsmith does not use from the output of cargo-cyclonedx, and replaces the local folder names with the address of the commit.

## Build

The SPDX file describes how the product is made with a Build element, which has the name of the product. Its input is the source package, and its outputs are the product and the binary. The parameter `command` is the command that you can run in the source code of the commit:

```sh
{command}
```

`scripts/self_sbom.py` adds this element after the conversion. The Build element names only the source as input. The crates that the build also reads are the dependencies of the product. The element has no time, no computer, no version of the Rust compiler, and no hash of the binary. It therefore does not prove how a downloaded binary was built.

## Content

| Crates | Count |
| --- | --- |
| Crates of the bomsmith repository | {own} |
| Crates from crates.io | {external} |
| Of these, build dependencies | {build} |

The list covers every platform that Rust supports, so one build uses fewer crates. It leaves out the crates that only the tests use, and the Rust standard library.

The SBOM has no suppliers, because cargo-cyclonedx does not write them.

| Files | Count |
| --- | --- |
| Files that Git tracks in the commit | {files} |
| With a declared license | {licensed} |
| Without a declared license | {unlicensed} |

The SPDX file has these packages with the name `bomsmith`: the product and its binary, both with the version {version}, and the source, with the commit hash as the version. The [Build element](#build) joins them, so the package tree of the viewer shows them on one card. The table on the **Packages** tab has a row for each package.

The CycloneDX file has the source as a component of the same name, without the Build element.

Each file has its path and its SHA-256 hash. The files belong to the source package `bomsmith`, whose version is the commit hash, and the viewer shows them on the **Files** tab. To list them in the package tree, select the card `bomsmith`, and press **Files: {files}** below the source in the list of source code. For a symbolic link, the hash and the license are those of the file that it points to. Build outputs that Git does not track are not in the list.

The license and the copyright holder of a file come from [`REUSE.toml`](https://github.com/KazuyoshiAkiyama/bomsmith/blob/main/REUSE.toml), as the [REUSE tool](https://reuse.software) reads it. The tool leaves out SPDX documents such as `*.spdx.json`, the license texts, and `REUSE.toml` itself, so these files have no license in the SBOM. The JSON Schemas and the SPDX model that bomsmith contains are in the list of files, and [`THIRD-PARTY.md`](https://github.com/KazuyoshiAkiyama/bomsmith/blob/main/THIRD-PARTY.md) describes where they come from.
"""

CONFIG = """title: bomsmith
description: Conversions between SBOM formats, with a list of every loss
theme: minima
twitter:
  card: summary
defaults:
  - scope:
      path: ""
    values:
      image: /assets/logo-512.png
kramdown:
  toc_levels: 2..3
"""

HEAD = """<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  {% seo %}
  <link rel="icon" type="image/png" href="{{ "/assets/favicon.png" | relative_url }}">
  <link rel="stylesheet" href="{{ "/assets/main.css" | relative_url }}">
  <link rel="stylesheet" href="{{ "/assets/site.css" | relative_url }}">
  {% feed_meta %}
</head>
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


def mapping_rows(tr, doc_in, doc_out, report):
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
        f'{tr("document")} {doc_in.get("SPDXID", "")} "{doc_in.get("name", "")}"',
        node_label(doc_node) if doc_node else "",
        "document",
    ))
    for kind, key in (("package", "packages"), ("file", "files"),
                      ("snippet", "snippets")):
        for item in doc_in.get(key, []):
            node = by_fragment.get(item.get("SPDXID", ""), {})
            rows.append(row(
                f'{tr(kind)} {item.get("SPDXID", "")} "{item.get("name") or item.get("fileName", "")}"',
                node_label(node) if node else "",
                kind,
                item.get("SPDXID", ""),
            ))
    for item in doc_in.get("hasExtractedLicensingInfos", []):
        node = by_fragment.get(item.get("licenseId", ""), {})
        rows.append(row(
            f'{tr("extracted license")} {item.get("licenseId", "")} "{item.get("name", "")}"',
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
                    became = tr("{relationship} from {source} to {targets}").format(
                        relationship=f'{node.get("type", "")} {node.get("relationshipType", "")}',
                        source=short_id(node.get("from", "")), targets=", ".join(short_id(t) for t in node.get("to", [])))
                break
        rows.append(row(
            f"{tr('relationship')} {triple[0]} {triple[1]} {triple[2]}",
            became,
            "relationship",
            triple=triple,
            exclude=became_id,
        ))
    return rows


def detail_text(tr, detail: str) -> str:
    """A detail is a value of the input or a sentence of bomsmith."""
    return tr(detail) if detail.startswith("the conversion ") else detail


def location_text(tr, loc) -> str:
    parts = [tr(loc.get("kind", "").replace("-", " "))]
    if loc.get("id"):
        parts.append(loc["id"])
    if loc.get("field"):
        parts.append(loc["field"])
    return " ".join(parts)


def example_page(tr, name: str, other_language: str) -> str:
    base = EXAMPLES / name
    doc_in, doc_out, report = (json.loads((base / file).read_text(encoding="utf-8")) for file in ("input.spdx.json", "output.spdx3.json", "report.json"))
    losses = report["losses"]
    rules = "../../ja/conversion-rules.html" if tr.tag == "ja" else "../conversion-rules.html"
    viewer = f"{name}-viewer.html"
    mapping = table([tr(h) for h in ("SPDX 2.3 element", "Became (SPDX 3.0.1)", "Also produced", "Dropped")], mapping_rows(tr, doc_in, doc_out, report))
    lost = table([tr(h) for h in ("Pattern", "Location", "Detail")],
                 [(loss["pattern"].removeprefix("spdx2-to-spdx3/"), location_text(tr, loss["location"]), detail_text(tr, loss.get("detail", ""))) for loss in losses])
    return f"""{page_head(tr, tr("Example: {name}").format(name=name), [other_language])}
{tr("The input is SPDX 2.3, and the output is SPDX 3.0.1. Losses: {count}. The [conversion rules]({link}) explain each row.").format(count=len(losses), link=rules)}
[{tr("Standalone viewer")}]({viewer})

<iframe src="{viewer}" title="spdx3tohtml: {name}"
  style="width:100%;height:640px;border:1px solid #ccc"></iframe>

## {tr("Where each SPDX 2.3 element went")}

{mapping}

## {tr("Losses")}

{tr("The table lists everything that the conversion dropped, and why.")}

{lost}
"""


STYLE = """<style>
pre.excerpt mark { display: inline-block; min-width: 100%; background: #fff3b0; color: #111; font-weight: bold; }
p.look { background: #fff3b0; color: #111; padding: 0.6em 0.8em; border-left: 4px solid #d9a400; font-weight: bold; }
pre.excerpt .number, pre.excerpt .gap { color: #6a6a6a; font-weight: normal; user-select: none; }
pre.file { max-height: 32em; overflow: auto; }
table.examples { table-layout: fixed; width: 100%; overflow-wrap: anywhere; }
table.examples th:first-child { width: 30%; }
</style>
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


def file_link(folder: Path, name: str) -> str:
    return f'<a href="{REPOSITORY}/{folder.relative_to(ROOT)}/{name}"><code>{name}</code></a>'


def excerpt_and_whole_file(tr, folder: Path, name: str, marks) -> str:
    text = (folder / name).read_text(encoding="utf-8")
    whole = (f'<details><summary>{tr("The whole file")} ({file_link(folder, name)})</summary>\n'
             f'<pre class="file">{raw(html.escape(text))}</pre></details>\n')
    if not marks:
        return whole
    lines = text.splitlines()
    try:
        marked = excerpts.marked_lines(lines, marks)
    except ValueError as error:
        raise SystemExit(f"{folder.name}/{name}: {error}")
    rows = []
    for i in excerpts.excerpt(lines, marked):
        if i is excerpts.LEFT_OUT:
            rows.append('<span class="gap">   ⋮</span>')
        else:
            line = f'<span class="number">{i + 1:4}</span> {html.escape(lines[i])}'
            rows.append(f"<mark>{line}</mark>" if i in marked else line)
    return f'<pre class="excerpt">{raw(chr(10).join(rows))}</pre>\n\n{whole}'


def code(value) -> str:
    if value is None:
        return ""
    text = json.dumps(value, ensure_ascii=False)
    if len(text) > 300:
        text = text[:297] + "..."
    return f"<code>{html.escape(text)}</code>"


def loss_rows(tr, entries, marks=()) -> str:
    """An HTML table, because the values hold characters that Markdown reads."""
    head = "".join(f"<th>{tr(h)}</th>" for h in ("Kind", "Place", "Value of the input", "Value after the reverse conversion"))
    texts = [json.dumps(e, ensure_ascii=False) for e in entries]
    for mark in marks:
        if not any(mark in text for text in texts):
            raise SystemExit(f"no loss for the mark {mark}")
    shown = [e for e, text in zip(entries, texts) if not marks or any(mark in text for mark in marks)]
    rows = "".join(
        "<tr>" + "".join(f"<td>{c}</td>" for c in (
            html.escape(e["kind"]),
            f'<code>{html.escape(short_id(e["location"]["element"]) or "document")}</code> <code>{html.escape(e["location"]["field"])}</code>',
            code(e.get("original", e.get("originalElement"))),
            code(e.get("converted", e.get("convertedElement"))),
        )) + "</tr>\n" for e in shown)
    return raw(f"<table><thead><tr>{head}</tr></thead>\n<tbody>\n{rows}</tbody></table>") + "\n" + (
        "\n" + tr("Entries that this table leaves out: {count}.").format(count=len(entries) - len(shown)) + "\n\n" if len(shown) < len(entries) else "")


def loss_section(tr, folder: Path, step, marks) -> str:
    if not step["losses"]:
        return tr("This run writes no loss list.") + "\n"
    data = json.loads((folder / step["losses"]).read_text(encoding="utf-8"))
    parts = [tr("Losses: {count}. `givesInputBack` is `{value}`.").format(
        count=data["summary"]["total"], value=str(data["givesInputBack"]).lower()) + "\n"]
    lost = [e for e in data["losses"] if "original" in e or "originalElement" in e]
    if lost:
        parts.append(loss_rows(tr, lost, marks.get("lossRows", ())))
    if data["unread"]:
        parts.append(tr("Parts of the input that the conversion does not read:") + "\n")
        parts += [f'- `{u["kind"]}`: `{u.get("location") or "/"}`' for u in data["unread"]] + [""]
    parts.append(excerpt_and_whole_file(tr, folder, step["losses"], marks.get("losses")))
    return "\n".join(parts)


def restore_section(tr, folder: Path, step, marks) -> str:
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
        parts += [tr("Entries that were not applied:") + "\n", loss_rows(tr, report["notApplied"], marks.get("notApplied", ()))]
    parts.append(excerpt_and_whole_file(tr, folder, step["restored"], marks.get("restored")))
    if "restoreReport" in marks:
        parts.append(tr("The report of the restoration:") + "\n\n" + excerpt_and_whole_file(tr, folder, step["restoreReport"], marks["restoreReport"]))
    return "\n".join(parts)


EXCERPTS = "The files below are excerpts. The colored lines are the lines to look at, and `⋮` stands for lines that are left out."
FORMATS = {"json": ("SPDX 2.3 JSON", "SPDX 3.0.1"), "tv": ("SPDX 2.3 tag-value", "SPDX 3.0.1"), "cdx": ("CycloneDX", "SPDX 3.0.1"),
           "spdx3": ("SPDX 3.0.1", "SPDX 2.3 JSON"), "spdx3-to-cdx": ("SPDX 3.0.1", "CycloneDX 1.6")}


def step_title(tr, direction: str) -> str:
    if direction == "check":
        return tr("Results of the rule packs")
    return tr("{before} to {after}").format(before=FORMATS[direction][0], after=FORMATS[direction][1])


def page_head(tr, title: str, links) -> str:
    return f"---\ntitle: {json.dumps(title, ensure_ascii=False)}\nlang: {tr.tag}\n---\n\n{' · '.join(links)}\n"


def path_in_language(tr, target: str) -> str:
    if tr.tag == "en":
        return target
    folder, name = os.path.split(target)
    return f"{folder}/ja/{name}" if folder else f"ja/{name}"


def site_header(english, japanese) -> str:
    """The theme lists every page in one row."""
    def menus(tr):
        return "\n".join(
            f'      <details name="menu"><summary>{tr(part)}</summary><div>'
            + "".join(f'<a href="{{{{ "/{path_in_language(tr, target)}" | relative_url }}}}">{tr(title)}</a>' for target, title in pages.items())
            + "</div></details>" for part, pages in MENU.items())
    return f"""<header class="site-header" role="banner">
  <div class="wrapper">
    <a class="site-title" rel="author" href="{{{{ "/" | relative_url }}}}{{% if page.lang == "ja" %}}ja/{{% endif %}}">bomsmith</a>
    <nav class="menus">
{{% if page.lang == "ja" %}}
{menus(japanese)}
{{% else %}}
{menus(english)}
{{% endif %}}
    </nav>
  </div>
</header>
"""


def decision(tr, record: str) -> str:
    return tr("Decision {record} in the [decision record]({link}) lists the other options.").format(record=record, link=f"{REPOSITORY}/{RECORD}") + "\n"


def example_of_conversion(tr, case, other_language: str) -> str:
    parts = [page_head(tr, tr(case["title"]), [f'[{tr("Conversion examples")}](index.html)', other_language]),
             f'- **{tr("Input:")}** {tr(case["situation"])}\n- **{tr("Conversion:")}** {tr(case["result"])}\n- **{tr("Reason:")}** {tr(case["reason"])}\n',
             f'## {tr("What to look at")}\n\n{tr(case["look"])}\n{{: .look}}\n\n'
             + tr(EXCERPTS) + f"\n\n{STYLE}"]
    folder = CONVERSIONS / case["id"]
    run = json.loads((folder / "run.json").read_text(encoding="utf-8"))
    marks = case["marks"]
    parts.append(f'## {tr("Input")}\n\n' + excerpt_and_whole_file(tr, folder, run["input"], marks["input"]))
    several = len(run["steps"]) > 1
    for i, (step, marks_of_step) in enumerate(zip(run["steps"], marks["steps"], strict=True), 1):
        number = tr("Step {number}: ").format(number=i) if several else ""
        parts.append(f'## {number}{step_title(tr, step["direction"])}\n')
        if step["message"] and not step["losses"]:
            parts.append(tr("The command exits with {code}:").format(code=step["exit"]) + f'\n\n```\n{step["message"]}\n```\n')
        if not step["output"]:
            continue
        change = case.get("change", {})
        change_note = tr("A change by hand: {change}").format(change=tr(run["change"])) + "\n" if change.get("after") == i - 1 else ""
        if change_note and change["part"] == "output":
            parts.append(change_note)
        if not marks_of_step["output"]:
            parts.append(tr("No line of the output is about this example.") + "\n")
        parts.append(excerpt_and_whole_file(tr, folder, step["output"], marks_of_step["output"]))
        if "report" in marks_of_step:
            parts.append(tr("The conversion report:") + "\n\n" + excerpt_and_whole_file(tr, folder, step["report"], marks_of_step["report"]))
        if step["direction"] == "check":
            continue
        if change_note and change["part"] == "losses":
            parts.append(change_note)
        parts.append(f'### {tr("Loss list")}\n\n{loss_section(tr, folder, step, marks_of_step)}')
        if "restore" in step:
            parts.append(f'### {tr("Restoration")}\n\n{restore_section(tr, folder, step, marks_of_step)}')
    parts.append(decision(tr, case["record"]))
    return "\n".join(parts)


def table_of_examples(tr, cases) -> str:
    return f'| {tr("Example")} | {tr("What bomsmith does")} |\n| --- | --- |\n' + "\n".join(
        f'| [{tr(c["title"])}]({c["id"]}.html) | {tr(c["result"]).replace("|", chr(92) + "|")} |' for c in cases) + "\n{: .examples}\n"


def index_of_conversions(tr, cases, other_language: str) -> str:
    parts = [page_head(tr, tr("Conversion examples"), [other_language]),
             tr("SPDX 2.3, SPDX 3.0.1, and CycloneDX hold different data. Each page shows with real files how bomsmith converts one kind of value: the input, the output, the loss list, and the restored document.") + "\n",
             tr("The loss list holds each value that the output cannot give back, and `bomsmith restore` uses it to restore the input.") + "\n", STYLE]
    groups = {}
    for case in cases:
        groups.setdefault(case["group"], []).append(case)
    for group, members in groups.items():
        parts.append(f"## {tr(group)}\n\n{table_of_examples(tr, members)}")
    return "\n".join(parts)


def example_of_command(tr, case, other_language: str) -> str:
    folder = COMMANDS / case["id"]
    run = json.loads((folder / "run.json").read_text(encoding="utf-8"))
    parts = [page_head(tr, tr(case["title"]), [f'[{tr("Command examples")}](index.html)', other_language]),
             f'- **{tr("Input:")}** {tr(case["situation"])}\n- **{tr("Result:")}** {tr(case["result"])}\n- **{tr("Reason:")}** {tr(case["reason"])}\n',
             f'## {tr("What to look at")}\n\n{tr(case["look"])}\n{{: .look}}\n\n'
             + tr(EXCERPTS) + f"\n\n{STYLE}"]

    def files(marks_by_name):
        return [f"### `{name}`\n\n{excerpt_and_whole_file(tr, folder, name, marks)}" for name, marks in marks_by_name.items()]
    parts += [f'## {tr("Input")}\n', *files(case["inputs"])]
    for i, (step, ran) in enumerate(zip(case["steps"], run["steps"], strict=True), 1):
        number = tr("Step {number}: ").format(number=i) if len(case["steps"]) > 1 else ""
        command = ran["command"].replace(" --", " \\\n  --")
        parts.append(f'## {number}`bomsmith {command.split()[0]}`\n\n```sh\nbomsmith {command}\n```\n')
        parts.append(tr("The command exits with {code}:").format(code=ran["exit"]) + f'\n\n```\n{ran["message"]}\n```\n')
        parts += files(step["outputs"])
    usage = f'{"../../ja/" if tr.tag == "ja" else "../"}usage.html'
    parts.append(tr("[Usage]({link}) describes every option.").format(link=usage) + "\n")
    parts.append(decision(tr, case["record"]))
    return "\n".join(parts)


def index_of_commands(tr, cases, other_language: str) -> str:
    return "\n".join([
        page_head(tr, tr("Command examples"), [other_language]),
        tr("bomsmith also compares, merges, slices, and signs SBOMs, writes third-party notices, and converts VEX documents. Each page shows one command with real files: the input, the command line, the printed text, and the output.") + "\n", STYLE,
        table_of_examples(tr, cases)])


def languages():
    return Language("en"), Language("ja", json.loads(TRANSLATIONS.read_text(encoding="utf-8")))


def language_link(japanese, target: str, tag: str) -> str:
    return f'<a href="{target}" lang="{tag}" hreflang="{tag}">{japanese("Japanese") if tag == "ja" else "English"}</a>'


def whole_examples() -> list[str]:
    return sorted(d.name for d in EXAMPLES.iterdir() if (d / "output.spdx3.json").exists())


def build_examples(site: Path) -> int:
    english, japanese = languages()
    count = 0
    for folder, path, index, example in (("conversion-examples", CASES, index_of_conversions, example_of_conversion),
                                         ("command-examples", COMMAND_CASES, index_of_commands, example_of_command)):
        cases = json.loads(path.read_text(encoding="utf-8"))["cases"]
        count += len(cases)
        out = site / folder
        (out / "ja").mkdir(parents=True)
        for name, page, content in [("index", index, cases), *((c["id"], example, c) for c in cases)]:
            to_japanese = language_link(japanese, f"ja/{name}.html", "ja")
            to_english = language_link(japanese, f"../{name}.html", "en")
            (out / f"{name}.md").write_text(page(english, content, to_japanese), encoding="utf-8")
            (out / "ja" / f"{name}.md").write_text(page(japanese, content, to_english), encoding="utf-8")
    names = whole_examples()
    (site / "examples" / "ja").mkdir(parents=True)
    for name in names:
        (site / "examples" / f"{name}.md").write_text(example_page(english, name, language_link(japanese, f"ja/{name}.html", "ja")), encoding="utf-8")
        (site / "examples" / "ja" / f"{name}.md").write_text(example_page(japanese, name, language_link(japanese, f"../{name}.html", "en")), encoding="utf-8")
    contents(japanese)
    (site / "_includes").mkdir()
    (site / "_includes" / "header.html").write_text(site_header(english, japanese), encoding="utf-8")
    unused = sorted(set(japanese.translation_by_english) - japanese.used)
    if unused:
        raise SystemExit(f"{TRANSLATIONS.relative_to(ROOT)} has texts that no page uses: {unused}")
    return count + len(names)


def redirect(target: str) -> str:
    return (f'<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8"><title>bomsmith</title>'
            f'<link rel="canonical" href="{target}"><meta http-equiv="refresh" content="0; url={target}"></head>'
            f'<body><a href="{target}">{target}</a></body></html>\n')


def document_head(heading: str, target: str) -> str:
    english, japanese = languages()
    name = os.path.basename(target)
    title = heading.removeprefix("# ")
    if target.startswith("ja/"):
        return page_head(japanese, title, [language_link(japanese, f"../{name}", "en")])
    return page_head(english, title, [language_link(japanese, f"ja/{name}", "ja")])


def contents(tr) -> str:
    return f'<details class="contents" markdown="1"><summary>{tr("Contents")}</summary>\n\n* {tr("Contents")}\n{{:toc}}\n\n</details>\n'


CHOICE = r"\*\*(.+)\*\*\n\n!\[.+\]\((\S+\.svg)\)\n\n(.+)\n\n"


def switchable_figures(text: str, folder: Path) -> str:
    def code(line):
        return re.sub(r"`([^`]+)`", r"<code>\1</code>", html.escape(line, quote=False))

    def one_figure(run):
        choices = re.findall(CHOICE, run[0])
        name = Path(choices[0][1]).stem.rsplit("-", 1)[0]
        buttons, panels = [], []
        for i, (label, path, caption) in enumerate(choices):
            buttons.append(f'<input type="radio" name="{name}" id="{name}-{i}"{" checked" * (not i)}><label for="{name}-{i}">{code(label)}</label>')
            svg = (folder / path).read_text(encoding="utf-8").replace("\n", "")
            panels.append(f'<figure><div tabindex="0">{svg}</div><figcaption>{code(caption)}</figcaption></figure>')
        return f'<div class="switch">{"".join(buttons)}{"".join(panels)}</div>\n\n'
    return re.sub(f"(?:{CHOICE})" + "{2,}", one_figure, text)


def page_with_site_links(path: str) -> str:
    # Generated tables follow HTML comments with no blank line; kramdown
    # then swallows the table into the comment block. Drop the markers.
    text = "\n".join(line for line in (ROOT / path).read_text(encoding="utf-8").splitlines() if not line.startswith("<!--"))
    page = PUBLISHED[path]

    def link(m):
        target, _, anchor = m.group(1).partition("#")
        if not target or ":" in target:
            return m.group(0)
        file = os.path.normpath(os.path.join(os.path.dirname(path), target))
        url = os.path.relpath(PUBLISHED[file], os.path.dirname(page) or ".") if file in PUBLISHED else f"{REPOSITORY}/{file}"
        return f"]({url}" + ("#" + anchor if anchor else "") + ")"
    heading, text = re.fullmatch(r"(# .+)\n\n\[(?:Japanese|English)\]\(\S+\)\n?(.*)", text, re.S).groups()
    text = switchable_figures(text, (ROOT / path).parent)
    tr = languages()[page.startswith("ja/")]
    return document_head(heading, page) + "\n" + contents(tr) + "\n" + raw(re.sub(r"\]\(([^)\s]+)\)", link, text)) + "\n"


def index_page(text: str, target: str, names) -> str:
    heading, text = text.split("\n", 1)
    to_examples = "../examples/ja/" if target.startswith("ja/") else "examples/"
    links = "\n".join(f"- [{name}]({to_examples}{name}.html)" for name in names)
    return document_head(heading, target) + text.format(links=links)


def rows_of_findings(document) -> str:
    crates = {c["bom-ref"]: f"`{c['name']}` {c['version']}" for c in [document["metadata"]["component"], *document["components"]]}
    rows = [f"| [{v['id']}]({v['source']['url']}) | {', '.join(crates[a['ref']] for a in v['affects'])} | {v.get('recommendation', '').removeprefix('Fixed in ')} |"
            for v in document.get("vulnerabilities", [])]
    return "\n".join(rows)


def sbom_page(text: str, target: str, document, viewer: str) -> str:
    heading, text = text.split("\n", 1)
    findings = rows_of_findings(document)
    if not findings:
        text = re.sub(r"\|.+\|\n\| --- \| --- \| --- \|\n\{findings\}\n\n", "", text)
    metadata = document["metadata"]
    root = metadata["component"]
    commit = re.search(r"%40([0-9a-f]{40})#", root["purl"])[1]
    crates = self_sbom.crates_of(document)[1:]
    files = self_sbom.files_of(document)
    licensed = sum("licenses" in f for f in files)
    own = [c for c in crates if commit in c["purl"]]
    return document_head(heading, target) + text.format(
        version=root["version"], commit=commit, short_commit=commit[:7], created=metadata["timestamp"][:16].replace("T", " ") + " UTC",
        generator=metadata["tools"][0]["version"], own=len(own) + 1, external=len(crates) - len(own),
        count=self_sbom.count(document.get("vulnerabilities", [])), scanned=document["annotations"][0]["timestamp"][:16].replace("T", " ") + " UTC",
        command=self_sbom.BUILD_COMMAND, viewer=viewer, findings=findings, files=len(files), licensed=licensed, unlicensed=len(files) - licensed,
        build=sum(c.get("scope") == "excluded" for c in crates))


def build_sbom(site: Path, sbom: Path, viewer) -> None:
    document = json.loads((sbom / self_sbom.CYCLONEDX).read_text(encoding="utf-8"))
    version = subprocess.run([*viewer, "--version"], check=True, capture_output=True, text=True).stdout.strip()
    (site / "sbom.md").write_text(sbom_page(SBOM, "sbom.html", document, version), encoding="utf-8")
    (site / "ja" / "sbom.md").write_text(sbom_page(JAPANESE_SBOM.read_text(encoding="utf-8"), "ja/sbom.html", document, version), encoding="utf-8")
    (site / "sbom").mkdir()
    for name in (self_sbom.CYCLONEDX, self_sbom.SPDX3):
        shutil.copy(sbom / name, site / "sbom" / name)
    for language, name in (("en", "viewer.html"), ("ja", "viewer-ja.html")):
        subprocess.run([*viewer, str(sbom / self_sbom.SPDX3), "--edit", "off", "--lang", language, "--title", "SBOM of bomsmith",
                        "--icon", str(ROOT / "docs" / "assets" / "favicon.png"), "-o", str(site / "sbom" / name)], check=True)


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    out = Path(sys.argv[1])
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)

    tool = shlex.split(os.environ.get("SPDX3TOHTML", "spdx3tohtml"))
    examples = build_examples(out)
    names = whole_examples()
    for tr in languages():
        for name in names:
            subprocess.run([*tool, str(EXAMPLES / name / "output.spdx3.json"), "--edit", "off", "--lang", tr.tag, "--view", "table",
                            "--title", tr("Example: {name}").format(name=name), "-o", str(out / path_in_language(tr, f"examples/{name}-viewer.html"))], check=True)

    (out / "ja").mkdir()
    for path, name in PUBLISHED.items():
        (out / name.replace(".html", ".md")).write_text(page_with_site_links(path), encoding="utf-8")
    build_sbom(out, Path(sys.argv[2]), tool)
    (out / "judgments").mkdir()
    (out / "judgments" / "index.html").write_text(redirect("../conversion-examples/"), encoding="utf-8")
    (out / "index.md").write_text(index_page(INDEX, "index.html", names), encoding="utf-8")
    (out / "ja" / "index.md").write_text(index_page(JAPANESE_INDEX.read_text(encoding="utf-8"), "ja/index.html", names), encoding="utf-8")
    (out / "_config.yml").write_text(CONFIG, encoding="utf-8")
    (out / "_includes" / "head.html").write_text(HEAD, encoding="utf-8")
    (out / "assets").mkdir()
    for name in ("logo-512.png", "favicon.png", "site.css"):
        shutil.copy(ROOT / "docs" / "assets" / name, out / "assets" / name)
    print(f"built {out} with {examples} examples in each language, {len(names)} of them whole documents")
    return 0


if __name__ == "__main__":
    sys.exit(main())
