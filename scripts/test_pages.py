#!/usr/bin/env python3
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

import build_pages
import conversion_examples
import excerpts
import figures
import self_sbom
from excerpts import LEFT_OUT


class Examples(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.site = Path(temporary.name) / "site"
        self.count = build_pages.build_examples(self.site)
        self.folders = [self.site / name / tag for name in ("conversion-examples", "command-examples") for tag in ("", "ja")]
        self.pages = sorted(self.site.rglob("*.md"))

    def test_each_page_links_to_the_same_page_in_the_other_language(self):
        self.assertEqual(len(self.pages), 2 * self.count + len(self.folders))
        for page in self.pages:
            is_japanese = page.parent.name == "ja"
            other = page.parent.parent / page.name if is_japanese else page.parent / "ja" / page.name
            links = re.findall(r'href="([^":]+)\.html" lang="(\w+)"', page.read_text(encoding="utf-8"))
            with self.subTest(page=page):
                self.assertEqual([((page.parent / f"{path}.md").resolve(), tag) for path, tag in links], [(other.resolve(), "en" if is_japanese else "ja")])

    def test_no_page_repeats_the_title_that_the_theme_writes(self):
        documents = [build_pages.page_with_site_links(path) for path in build_pages.PUBLISHED]
        for text in [build_pages.index_page(build_pages.INDEX, "index.html", []), *documents, *(page.read_text(encoding="utf-8") for page in self.pages)]:
            title = re.search(r'(?m)^title: "?(.*?)"?$', text)[1]
            with self.subTest(title=title):
                self.assertNotIn(f"\n# {title}\n", text)

    def test_each_index_lists_each_example(self):
        for folder in self.folders:
            listed = re.findall(r"\]\(([\w-]+)\.html\)", (folder / "index.md").read_text(encoding="utf-8"))
            self.assertEqual(sorted(listed), sorted(p.stem for p in folder.glob("*.md") if p.stem != "index"))

    def test_each_table_of_the_index_has_the_same_columns(self):
        for page in (folder / "index.md" for folder in self.folders):
            text = page.read_text(encoding="utf-8")
            with self.subTest(page=page):
                self.assertEqual(text.count("| --- | --- |"), text.count("|\n{: .examples}\n"))
                self.assertIn("table.examples { table-layout: fixed;", text)

    def test_the_section_of_a_conversion_has_only_its_direction(self):
        directions = {"SPDX 2.3 to SPDX 3": {"json", "tv"}, "SPDX 3 to SPDX 2.3": {"spdx3"},
                      "CycloneDX to SPDX 3": {"cdx"}, "SPDX 3 to CycloneDX": {"spdx3-to-cdx"}}
        cases = json.loads((conversion_examples.CASES / "cases.json").read_text(encoding="utf-8"))["cases"]
        self.assertLessEqual(set(directions), {case["group"] for case in cases})
        for case in cases:
            if case["group"] in directions:
                with self.subTest(case["id"]):
                    self.assertIn(case["steps"][-1], directions[case["group"]])

    def test_each_example_colors_lines_of_its_input_in_both_languages(self):
        for page in self.pages:
            if page.stem != "index" and "examples" not in page.relative_to(self.site).parts:
                text = page.read_text(encoding="utf-8")
                with self.subTest(page=page):
                    self.assertIn("<mark>", text[text.index('<pre class="excerpt">'):text.index("</pre>")])

    def test_each_example_colors_the_text_that_says_what_to_look_at(self):
        for page in self.pages:
            if page.stem != "index" and "examples" not in page.relative_to(self.site).parts:
                with self.subTest(page=page):
                    self.assertRegex(page.read_text(encoding="utf-8"), r"\n\n## .+\n\n.+\n\{: \.look\}\n\n")

    def test_a_loss_table_shows_only_the_marked_entries(self):
        entries = [{"kind": kind, "location": {"element": "e", "field": "/f"}, "original": 1} for kind in ("one", "two")]
        table = build_pages.loss_rows(build_pages.Language("en"), entries, ["two"])
        self.assertIn("two", table)
        self.assertNotIn("one", table)
        self.assertIn("leaves out: 1.", table)
        with self.assertRaisesRegex(SystemExit, "no loss for the mark three"):
            build_pages.loss_rows(build_pages.Language("en"), entries, ["three"])

    def test_an_english_text_without_a_translation_stops_the_build(self):
        with self.assertRaisesRegex(SystemExit, "no text for: A new text"):
            build_pages.Language("ja", {"An old text": "x"})("A new text")


def sections(text: str):
    """The heading level, the title, and what a translation keeps, for each section."""
    found = [{"level": 0, "title": "the start", "code blocks": [], "table rows": [], "code spans": set()}]
    fence, in_table = None, False
    for line in text.splitlines():
        section = found[-1]
        if fence:
            section["code blocks"][-1] += line + "\n"
            if line.strip() == fence:
                fence = None
            continue
        if opening := re.match(r"\s*(`{3,}|~{3,})", line):
            fence = opening[1]
            section["code blocks"].append(line + "\n")
            in_table = False
            continue
        if heading := re.match(r"(#+) (.+)", line):
            section = {"level": len(heading[1]), "title": heading[2], "code blocks": [], "table rows": [], "code spans": set()}
            found.append(section)
        is_row = line.startswith("|")
        if is_row and not in_table:
            section["table rows"].append(0)
        if is_row:
            section["table rows"][-1] += 1
        in_table = is_row
        section["code spans"].update(m[2] for m in re.finditer(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)", line))
    return found


def differences(english: str, japanese: str) -> list[str]:
    before, after = sections(english), sections(japanese)
    levels = [[s["level"] for s in document] for document in (before, after)]
    if levels[0] != levels[1]:
        i = next((i for i, (a, b) in enumerate(zip(*levels)) if a != b), min(map(len, levels)))
        titles = [f"{'#' * d[i]['level']} {d[i]['title']}" if i < len(d) else "no heading" for d in (before, after)]
        return [f"heading {i} is '{titles[0]}' in English and '{titles[1]}' in Japanese"]
    found = []
    for a, b in zip(before, after):
        where = f"section '{a['title']}' ('{b['title']}')"
        for part in ("code blocks", "table rows"):
            if a[part] != b[part]:
                found.append(f"{where}: the {part} are {a[part]} in English and {b[part]} in Japanese")
        if a["code spans"] != b["code spans"]:
            found.append(f"{where}: code spans only in English {sorted(a['code spans'] - b['code spans'])}, only in Japanese {sorted(b['code spans'] - a['code spans'])}")
    return found


class JapaneseDocuments(unittest.TestCase):
    PAIRS = {"README.md": "README.ja.md", "CHANGELOG.md": "CHANGELOG.ja.md", "examples/README.md": "examples/README.ja.md", "spec-sources/packs/README.md": "spec-sources/packs/README.ja.md",
             **{f"docs/{name}.md": f"docs/ja/{name}.md" for name in build_pages.DOCUMENTS}}

    def assert_same_structure(self, english: str, japanese: str):
        found = differences(english, japanese)
        self.assertFalse(found, "The Japanese version does not match the English one:\n" + "\n".join(found))

    def test_each_japanese_document_has_the_structure_of_the_english_one(self):
        for pair in self.PAIRS.items():
            with self.subTest(pair):
                self.assert_same_structure(*((build_pages.ROOT / path).read_text(encoding="utf-8") for path in pair))
        for name, english, japanese in (("start page", build_pages.INDEX, build_pages.JAPANESE_INDEX), ("SBOM", build_pages.SBOM, build_pages.JAPANESE_SBOM)):
            with self.subTest(name):
                self.assert_same_structure(english, japanese.read_text(encoding="utf-8"))

    def test_the_tables_name_every_rule_pack(self):
        packs = build_pages.ROOT / "spec-sources/packs"
        ids = {tomllib.loads(f.read_text(encoding="utf-8"))["pack"]["id"] for f in packs.glob("*/pack.toml")}
        for path, header, others in ((packs / "README.md", "| ID | Directory | Rules |", set()), (build_pages.ROOT / "docs/usage.md", "| Pack | Rules |", {"spdx-3.0.1"})):
            with self.subTest(path.name):
                _, table = path.read_text(encoding="utf-8").split(header, 1)
                self.assertEqual(set(re.findall(r"(?m)^\| `([^`]+)` \|", table.split("\n\n", 1)[0])), ids | others)

    def test_the_version_of_a_product_pack_is_the_day_of_its_sources(self):
        for purl_types in (build_pages.ROOT / "spec-sources/packs").glob("*/sets/*-purl-types.txt"):
            with self.subTest(purl_types.stem):
                version = tomllib.loads((purl_types.parent.parent / "pack.toml").read_text(encoding="utf-8"))["pack"]["version"]
                self.assertIn(f"# Read on {version}.", purl_types.read_text(encoding="utf-8").splitlines())

    def test_each_document_links_to_the_other_language_near_the_top(self):
        for english, japanese in self.PAIRS.items():
            for path, other, name in ((english, japanese, "Japanese"), (japanese, english, "English")):
                link = f"[{name}]({'/' + other if path == 'README.md' else os.path.relpath(other, os.path.dirname(path) or '.')})"
                with self.subTest(path):
                    self.assertIn(link, (build_pages.ROOT / path).read_text(encoding="utf-8").splitlines()[:6])

    def test_no_link_between_the_files_is_broken(self):
        for path in (path for pair in self.PAIRS.items() for path in pair):
            for link in link_targets((build_pages.ROOT / path).read_text(encoding="utf-8")):
                target, _, anchor = link.partition("#")
                if ":" in target:
                    continue
                file = build_pages.ROOT / target[1:] if target.startswith("/") else (build_pages.ROOT / path).parent / target if target else build_pages.ROOT / path
                with self.subTest(path=path, link=link):
                    self.assertTrue(file.exists())
                    if anchor:
                        self.assertIn(anchor, anchors(file.read_text(encoding="utf-8")))

    def test_the_readme_in_the_package_has_links_from_the_root_of_the_repository(self):
        """crates.io resolves a relative link from the folder of the crate."""
        targets = [t for t in link_targets((build_pages.ROOT / "README.md").read_text(encoding="utf-8")) if not t.startswith("https://")]
        self.assertGreater(len(targets), 5)
        for target in targets:
            with self.subTest(target):
                self.assertTrue(target.startswith("/") and (build_pages.ROOT / target[1:]).is_file())

    def test_a_changed_document_is_a_difference(self):
        text = "# T\n\n`a`\n\n## S\n\n| `b` |\n| --- |\n| c |\n\n```sh\nrun # d\n```\n"
        self.assertEqual(differences(text, text.replace("| c |", "| x |")), [])
        for old, new, message in (("## S", "### S", "heading 2"), ("`a`", "`a` `x`", "code spans"), ("| c |\n", "| c |\n| d |\n", "table rows"), ("run", "walk", "code blocks")):
            with self.subTest(message):
                found = differences(text, text.replace(old, new))
                self.assertEqual(len(found), 1)
                self.assertIn(message, found[0])


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.targets = []

    def handle_starttag(self, tag, attrs):
        self.targets += [value for name, value in attrs if name in ("href", "src")]


def link_targets(text: str) -> list[str]:
    text = re.sub(r"(?ms)^```.*?^```$|<pre.*?</pre>|<code>.*?</code>|`[^`\n]+`", "", text)
    links = Links()
    links.feed(text)
    return links.targets + re.findall(r"\]\(([^)\s]+)\)", text)


def anchors(text: str) -> set[str]:
    """The identifiers that kramdown gives the headings with its GFM parser."""
    found = set()
    for heading in re.findall(r"(?m)^#+ (.+)$", re.sub(r"(?ms)^```.*?^```$", "", text)):
        name = base = re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-")
        number = 0
        while name in found:
            number += 1
            name = f"{base}-{number}"
        found.add(name)
    return found


COMMIT = "0123456789" * 4


def generated_sbom(tree: str):
    return {
        "metadata": {
            "timestamp": "2026-01-02T03:04:05.000000000Z",
            "tools": [{"name": "cargo-cyclonedx", "version": "9.8.7"}],
            "component": {"bom-ref": f"path+file://{tree}/bomsmith#1.2.3", "name": "bomsmith", "version": "1.2.3", "purl": "pkg:cargo/bomsmith@1.2.3?download_url=file://.",
                          "components": [{"purl": "pkg:cargo/bomsmith@1.2.3?download_url=file://.#src/main.rs"}]},
        },
        "components": [
            {"bom-ref": f"path+file://{tree}/crates/a#1.2.3", "name": "a", "version": "1.2.3", "purl": "pkg:cargo/a@1.2.3?download_url=file://../crates/a"},
            *({"bom-ref": f"registry+x#{name}@1.0.0", "name": name, "version": "1.0.0", "purl": f"pkg:cargo/{name}@1.0.0+x", "scope": scope} for name, scope in (("b", "required"), ("c", "required"), ("d", "excluded"))),
        ],
        "dependencies": [{"ref": f"path+file://{tree}/bomsmith#1.2.3", "dependsOn": [f"path+file://{tree}/crates/a#1.2.3"]}],
    }


class SelfSbom(unittest.TestCase):
    def test_a_crate_of_the_repository_has_the_address_of_the_commit(self):
        document = self_sbom.with_portable_names(generated_sbom("/tmp/x"), "/tmp/x", COMMIT)
        self.assertNotIn("file://", json.dumps(document))
        source = f"git+https://github.com/KazuyoshiAkiyama/bomsmith@{COMMIT}"
        purl = f"?vcs_url=git%2Bhttps://github.com/KazuyoshiAkiyama/bomsmith%40{COMMIT}#"
        root = document["metadata"]["component"]
        self.assertEqual([root["bom-ref"], root["purl"], root["components"][0]["purl"]],
                         [f"{source}/bomsmith#1.2.3", f"pkg:cargo/bomsmith@1.2.3{purl}bomsmith", f"pkg:cargo/bomsmith@1.2.3{purl}bomsmith/src/main.rs"])
        self.assertEqual(document["components"][0]["purl"], f"pkg:cargo/a@1.2.3{purl}crates/a")
        self.assertEqual(document["components"][1]["purl"], "pkg:cargo/b@1.0.0%2Bx")
        self.assertEqual(document["dependencies"], [{"ref": f"{source}/bomsmith#1.2.3", "dependsOn": [f"{source}/crates/a#1.2.3"]}])

    def test_the_edges_of_cargo_tree_follow_the_depth(self):
        lines = ["0a v1.0.0 (/x/a)", "1b v2.0.0", "2c v3.0.0+x (proc-macro)", "1c v3.0.0+x (proc-macro)"]
        a, b, c = ("a", "1.0.0"), ("b", "2.0.0"), ("c", "3.0.0+x")
        self.assertEqual(self_sbom.edges_of_cargo_tree(lines), {(a, b), (b, c), (a, c)})

    def test_only_the_crates_and_dependencies_in_use_stay(self):
        crates = {name: {"bom-ref": f"ref-{name}", "name": name, "version": "1"} for name in "abcd"}
        document = {"metadata": {"component": crates["a"]}, "components": [crates[n] for n in "bcd"],
                    "dependencies": [{"ref": "ref-a", "dependsOn": ["ref-b", "ref-c"]}, {"ref": "ref-b", "dependsOn": ["ref-c", "ref-d"]}, {"ref": "ref-c"}, {"ref": "ref-d"}]}
        edges = {(("a", "1"), ("b", "1")), (("b", "1"), ("c", "1"))}
        kept = self_sbom.with_used_crates(document, edges)
        self.assertEqual([c["name"] for c in kept["components"]], ["b", "c"])
        self.assertEqual(kept["dependencies"], [{"ref": "ref-a", "dependsOn": ["ref-b"]}, {"ref": "ref-b", "dependsOn": ["ref-c"]}, {"ref": "ref-c"}])
        with self.assertRaisesRegex(SystemExit, "left out a dependency"):
            self_sbom.with_used_crates(document, edges | {(("c", "1"), ("d", "1"))})
        with self.assertRaisesRegex(SystemExit, "left out .*'e'"):
            self_sbom.with_used_crates(document, edges | {(("c", "1"), ("e", "1"))})


    def test_the_sbom_has_each_vulnerability_and_the_time_of_the_scan(self):
        document = {"metadata": {"component": {"bom-ref": "r", "name": "bomsmith", "version": "1"}}, "components": [{"bom-ref": f"b-{version}", "name": "b", "version": version} for version in ("1.0.0+x", "0.9.0")]}
        finding = {"id": "RUSTSEC-1", "names": ["CVE-1", "RUSTSEC-1", "TROVE-1"], "is_notice": False, "name": "b", "version": "1.0.0+x", "fixed": "1.0.1", "title": "t"}
        merged = self_sbom.with_vulnerabilities(document, [finding, {**finding, "version": "0.9.0"}, {**finding, "id": "RUSTSEC-2", "is_notice": True}], "2026-01-02T03:04:05Z")
        [vulnerability], [note] = merged["vulnerabilities"], merged["annotations"]
        self.assertEqual([vulnerability["id"], vulnerability["affects"], [r["id"] for r in vulnerability["references"]], vulnerability["recommendation"]],
                         ["RUSTSEC-1", [{"ref": "b-1.0.0+x"}, {"ref": "b-0.9.0"}], ["CVE-1"], "Fixed in 1.0.1"])
        self.assertTrue(note["text"].endswith("the 3 crates of this SBOM: 1"))
        row = "| [RUSTSEC-1](https://osv.dev/vulnerability/RUSTSEC-1) | `b` 1.0.0+x, `b` 0.9.0 | 1.0.1 |"
        self.assertEqual(build_pages.rows_of_findings(merged), row)
        clean = self_sbom.with_vulnerabilities(document, [], "2026-01-02T03:04:05Z")
        self.assertNotIn("vulnerabilities", clean)
        self.assertEqual((clean["annotations"][0]["timestamp"], clean["annotations"][0]["text"][-3:]), ("2026-01-02T03:04:05Z", ": 0"))
        site = self_sbom.with_portable_names(generated_sbom("/tmp/x"), "/tmp/x", COMMIT)
        for text in (build_pages.SBOM, build_pages.JAPANESE_SBOM.read_text(encoding="utf-8")):
            pages = [build_pages.sbom_page(text, "sbom.html", self_sbom.with_vulnerabilities(site, found, "2026-01-02T03:04:05Z"), "7.6.5") for found in ([{**finding, "version": "1.0.0"}], [])]
            self.assertEqual([page.count("| --- | --- | --- |\n| [RUSTSEC-1]") for page in pages], [1, 0])
            self.assertEqual([page.count("| --- | --- | --- |") for page in pages], [1, 0])


    def test_a_file_has_its_hash_and_only_a_declared_license(self):
        def entry(value, source="reuse-toml"):
            return {"value": value, "source_type": source}

        licenses = self_sbom.declared_licenses({"files": [
            {"path": "schemas/a.json", "spdx_expressions": [entry("MIT OR Apache-2.0"), entry("CC0-1.0")], "copyrights": [entry("SPDX-FileCopyrightText: 2026 A"), entry("Copyright of a test", "file-header")]},
            {"path": "b.txt", "spdx_expressions": [entry("MIT")], "copyrights": [entry("SPDX-FileCopyrightText: NOASSERTION")]},
        ]})
        with tempfile.TemporaryDirectory() as temporary:
            tree = Path(temporary).resolve()
            (tree / "schemas").mkdir()
            for name in ("schemas/a.json", "b.txt", "c.spdx.json"):
                (tree / name).write_text("x", encoding="utf-8")
            (tree / "link").symlink_to("schemas/a.json")
            a, b, c, link = self_sbom.file_components(tree, ["schemas/a.json", "b.txt", "c.spdx.json", "link"], licenses)
        self.assertEqual((a["licenses"][0]["expression"], a["copyright"]), ("(MIT OR Apache-2.0) AND (CC0-1.0)", "2026 A"))
        self.assertEqual((b["licenses"][0]["expression"], "copyright" in b), ("MIT", False))
        self.assertEqual(set(c), {"type", "bom-ref", "name", "hashes"})
        self.assertEqual(c["hashes"], [{"alg": "SHA-256", "content": "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881"}])
        self.assertEqual((link["licenses"], link["hashes"], link["description"]), (a["licenses"], a["hashes"], "Symbolic link to schemas/a.json"))

    def test_the_build_leads_from_the_source_to_the_product_and_the_source_has_the_commit_as_its_version(self):
        root = {"name": "bomsmith", "purl": "pkg:cargo/bomsmith@1", "components": [{"purl": "pkg:cargo/bomsmith@1#src/main.rs"}]}
        document = self_sbom.with_files({"metadata": {"component": root}, "components": []}, [{"type": "file", "name": "a"}], COMMIT)
        [source] = document["components"]
        self.assertEqual((source["name"], source["version"], source["purl"]), ("bomsmith", COMMIT, f"pkg:github/kazuyoshiakiyama/bomsmith@{COMMIT}"))
        purls = [root["purl"], root["components"][0]["purl"], source["purl"], "pkg:cargo/other@1"]
        packages = [{"type": "software_Package", "spdxId": f"urn:x#{at}", "software_packageUrl": purl, "software_primaryPurpose": "application"} for at, purl in enumerate(purls)]
        converted = {"@graph": [{"type": "SpdxDocument", "spdxId": "urn:x#d", "element": ["urn:x#0"]}, *packages]}
        listing, *others, build, takes, makes = self_sbom.with_build(converted, document, COMMIT)["@graph"]
        self.assertEqual((takes["from"], takes["relationshipType"], takes["to"]), (build["spdxId"], "hasInput", ["urn:x#2"]))
        self.assertEqual((makes["from"], makes["relationshipType"], makes["to"]), (build["spdxId"], "hasOutput", ["urn:x#0", "urn:x#1"]))
        self.assertEqual((build["name"], build["build_buildType"], [(p["key"], p["value"]) for p in build["build_parameter"]]),
                         ("bomsmith", self_sbom.BUILD_TYPE, [("command", self_sbom.BUILD_COMMAND)]))
        self.assertEqual((takes["scope"], takes["completeness"], makes["scope"]), ("build", "incomplete", "build"))
        self.assertEqual(listing["element"], ["urn:x#0", *(e["spdxId"] for e in (build, takes, makes))])
        self.assertEqual([p["software_primaryPurpose"] for p in others], ["application", "application", "source", "application"])


class Site(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.site = Path(temporary.name).resolve() / "site"
        viewer = Path(temporary.name) / "viewer.py"
        viewer.write_text("import sys\nprint('7.6.5') if sys.argv[1:] == ['--version'] else open(sys.argv[-1], 'w').close()\n", encoding="utf-8")
        sbom = Path(temporary.name) / "sbom"
        sbom.mkdir()
        document = self_sbom.with_vulnerabilities(self_sbom.with_portable_names(generated_sbom("/tmp/x"), "/tmp/x", COMMIT), [], "2026-02-03T04:05:06Z")
        files = [{"type": "file", "name": "a", "licenses": []}, *({"type": "file", "name": name} for name in "bcdef")]
        (sbom / self_sbom.CYCLONEDX).write_text(json.dumps(self_sbom.with_files(document, files, COMMIT)), encoding="utf-8")
        (sbom / self_sbom.SPDX3).write_text("{}", encoding="utf-8")
        with mock.patch.dict(os.environ, SPDX3TOHTML=f"{sys.executable} {viewer}"):
            subprocess.run([sys.executable, build_pages.__file__, str(cls.site), str(sbom)], check=True, stdout=subprocess.DEVNULL)

    def file_of(self, page: Path, target: str) -> Path:
        for prefix in (f"{build_pages.REPOSITORY}/", build_pages.REPOSITORY.replace("/blob/", "/tree/") + "/"):
            if target.startswith(prefix):
                return build_pages.ROOT / target.removeprefix(prefix)
        file = (page.parent / target).resolve() if target else page
        if target.endswith("/"):
            file /= "index.html"
        return file if file.exists() else file.with_suffix(".md")

    def test_the_sbom_pages_state_the_origin_and_the_counts(self):
        for page in (self.site / "sbom.md", self.site / "ja" / "sbom.md"):
            text = page.read_text(encoding="utf-8")
            with self.subTest(page=page):
                for value in ("bomsmith 1.2.3", f"/tree/{COMMIT}", "| 2026-01-02 03:04 UTC |", "| 2026-02-03 04:05 UTC |", "9.8.7", "7.6.5"):
                    self.assertIn(value, text)
                self.assertEqual(re.findall(r"(?m)^\| .+ \| (\d+) \|$", text), ["0", "2", "3", "1", "6", "1", "5"])

    def test_the_site_uses_the_newest_viewer(self):
        workflow = (build_pages.ROOT / ".github/workflows/pages.yml").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"spdx3tohtml@(\S+)", workflow), ["latest"])
        self.assertRegex(workflow, r"\n  schedule:\n    - cron: \S")

    def test_the_build_in_the_sbom_is_the_one_of_the_workflow_and_of_the_page(self):
        workflow = (build_pages.ROOT / ".github/workflows/pages.yml").read_text(encoding="utf-8")
        self.assertIn(f"- run: {self_sbom.BUILD_COMMAND}\n", workflow)
        for page in (self.site / "sbom.md", self.site / "ja" / "sbom.md"):
            self.assertIn(self_sbom.BUILD_COMMAND, page.read_text(encoding="utf-8"))
        page, _, anchor = self_sbom.BUILD_TYPE.rpartition("/")[2].partition("#")
        self.assertIn(anchor, anchors((self.site / page).with_suffix(".md").read_text(encoding="utf-8")))

    def test_the_images_of_every_page_exist(self):
        paths = re.findall(r"/(assets/[\w-]+\.png)", build_pages.CONFIG + build_pages.HEAD)
        self.assertEqual(len(paths), 2)
        for path in paths:
            with self.subTest(path):
                self.assertTrue((self.site / path).is_file())

    def test_no_link_is_broken(self):
        checked = 0
        for page in [*self.site.rglob("*.md"), *self.site.rglob("*.html")]:
            if page.parent.name == "_includes":
                continue
            for link in link_targets(page.read_text(encoding="utf-8")):
                target, _, anchor = link.partition("#")
                if target.endswith(f"/tree/{COMMIT}"):
                    continue
                if ":" in target and not target.startswith(build_pages.REPOSITORY.rsplit("/blob/", 1)[0] + "/"):
                    continue
                checked += 1
                file = self.file_of(page, target)
                with self.subTest(page=str(page.relative_to(self.site)), link=link):
                    self.assertTrue(file.exists(), "the target does not exist")
                    if anchor:
                        self.assertIn(anchor, anchors(file.read_text(encoding="utf-8")))
        self.assertGreater(checked, 100)

    def test_each_document_and_start_page_links_to_the_other_language(self):
        for name in ("index", "sbom", *build_pages.DOCUMENTS):
            for page, tag, target, other in ((self.site / f"{name}.md", "en", f"ja/{name}.html", "ja"), (self.site / "ja" / f"{name}.md", "ja", f"../{name}.html", "en")):
                text = page.read_text(encoding="utf-8")
                with self.subTest(page=page):
                    self.assertIn(f"\nlang: {tag}\n---\n", text)
                    self.assertIn(f'<a href="{target}" lang="{other}" hreflang="{other}">', text)

    def test_a_japanese_page_leads_only_to_japanese_pages(self):
        def is_japanese(file):
            return file.parent.name == "ja" or file.stem.endswith("-ja")
        checked = 0
        for page in [*self.site.rglob("ja/*.md"), *self.site.rglob("ja/*.html")]:
            text = re.sub(r'<a href="[^"]+" lang="en".*?</a>', "", page.read_text(encoding="utf-8"))
            for target in {link.partition("#")[0] for link in link_targets(text)}:
                file = self.file_of(page, target) if target and ":" not in target else None
                if file and file.suffix in (".md", ".html"):
                    checked += 1
                    with self.subTest(page=str(page.relative_to(self.site)), link=target):
                        self.assertTrue(is_japanese(file))
        self.assertGreater(checked, 100)

    def test_the_menu_of_each_language_has_every_document_and_the_examples(self):
        header = (self.site / "_includes" / "header.html").read_text(encoding="utf-8")
        japanese, english = header.split("{% if page.lang == \"ja\" %}\n")[1].split("{% else %}")
        names = [*build_pages.DOCUMENTS, "sbom"]
        for menus, documents, examples in ((english, "", ""), (japanese, "ja/", "ja/")):
            links = re.findall(r'href="\{\{ "/(\S+)" \| relative_url \}\}"', menus)
            self.assertEqual(sorted(links), sorted([*(f"{documents}{name}.html" for name in names), *(f"{folder}/{examples}index.html" for folder in ("conversion-examples", "command-examples"))]))
            for link in links:
                with self.subTest(link=link):
                    self.assertTrue((self.site / link).with_suffix(".md").is_file())

    def test_the_figures_are_up_to_date(self):
        drawn = figures.files()
        self.assertEqual({path.name: path.read_text(encoding="utf-8") for path in figures.FOLDER.iterdir()}, drawn, "run scripts/figures.py")

    def test_the_figures_of_a_document_have_a_button_for_each_choice(self):
        for path in ("vex.md", "ja/vex.md", "converting.md", "ja/converting.md", "slicing.md", "ja/slicing.md", "merging.md", "ja/merging.md", "comparing.md", "ja/comparing.md"):
            text = (self.site / path).read_text(encoding="utf-8")
            switches = re.findall(r'<div class="switch">.+</div>', text)
            self.assertEqual([(s.count("<label"), s.count("<svg"), s.count(" checked>")) for s in switches], [(3, 3, 1)] * 2)
            self.assertNotIn(".svg)", text)


class Excerpts(unittest.TestCase):
    LINES = """{
  "packages": [
    {
      "name": "a",
      "comment": "x"
    },
    {
      "name": "b",
      "comment": "x"
    }
  ],
  "tail": 1
}""".splitlines()

    def excerpt(self, *marks):
        marked = excerpts.marked_lines(self.LINES, marks)
        return sorted(marked), excerpts.excerpt(self.LINES, marked)

    def test_a_marked_line_comes_with_the_objects_that_hold_it(self):
        self.assertEqual(self.excerpt('"b"'), ([7], [0, 1, LEFT_OUT, 6, 7, 8, 9, 10, LEFT_OUT, 12]))

    def test_a_pair_marks_only_the_object_with_its_first_text(self):
        self.assertEqual(self.excerpt(['"b"', '"comment"'])[0], [8])

    def test_a_mark_of_an_opening_line_covers_the_whole_value(self):
        self.assertEqual(self.excerpt('"packages"')[0], list(range(1, 11)))

    def test_a_mark_that_fits_no_line_is_an_error(self):
        with self.assertRaisesRegex(ValueError, "no line for the mark missing"):
            self.excerpt("missing")

    def test_plain_text_comes_with_the_lines_around(self):
        lines = [f"line {i}" for i in range(9)]
        self.assertEqual(excerpts.excerpt(lines, excerpts.marked_lines(lines, ["line 4"])), [LEFT_OUT, 2, 3, 4, 5, 6, LEFT_OUT])


if __name__ == "__main__":
    unittest.main()
