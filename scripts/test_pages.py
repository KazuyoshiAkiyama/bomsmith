#!/usr/bin/env python3
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

import build_pages
import conversion_examples
import excerpts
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
            if page.stem != "index":
                text = page.read_text(encoding="utf-8")
                with self.subTest(page=page):
                    self.assertIn("<mark>", text[text.index('<pre class="excerpt">'):text.index("</pre>")])

    def test_each_example_colors_the_text_that_says_what_to_look_at(self):
        for page in self.pages:
            if page.stem != "index":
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
    PAIRS = {"README.md": "README.ja.md", "examples/README.md": "examples/README.ja.md", "spec-sources/packs/README.md": "spec-sources/packs/README.ja.md",
             **{f"docs/{name}.md": f"docs/ja/{name}.md" for name in build_pages.DOCUMENTS}}

    def assert_same_structure(self, english: str, japanese: str):
        found = differences(english, japanese)
        self.assertFalse(found, "The Japanese version does not match the English one:\n" + "\n".join(found))

    def test_each_japanese_document_has_the_structure_of_the_english_one(self):
        for pair in self.PAIRS.items():
            with self.subTest(pair):
                self.assert_same_structure(*((build_pages.ROOT / path).read_text(encoding="utf-8") for path in pair))
        with self.subTest("start page"):
            self.assert_same_structure(build_pages.INDEX, build_pages.JAPANESE_INDEX.read_text(encoding="utf-8"))

    def test_each_document_links_to_the_other_language_near_the_top(self):
        for english, japanese in self.PAIRS.items():
            for path, other, name in ((english, japanese, "Japanese"), (japanese, english, "English")):
                link = f"[{name}]({'/' + other if path == 'README.md' else os.path.relpath(other, os.path.dirname(path) or '.')})"
                with self.subTest(path):
                    self.assertIn(link, (build_pages.ROOT / path).read_text(encoding="utf-8").splitlines()[:6])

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


class Site(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.site = Path(temporary.name).resolve() / "site"
        viewer = Path(temporary.name) / "viewer.py"
        viewer.write_text("import sys\nopen(sys.argv[-1], 'w').close()\n", encoding="utf-8")
        with mock.patch.dict(os.environ, SPDX3TOHTML=f"{sys.executable} {viewer}"):
            subprocess.run([sys.executable, build_pages.__file__, str(cls.site)], check=True, stdout=subprocess.DEVNULL)

    def file_of(self, page: Path, target: str) -> Path:
        for prefix in (f"{build_pages.REPOSITORY}/", build_pages.REPOSITORY.replace("/blob/", "/tree/") + "/"):
            if target.startswith(prefix):
                return build_pages.ROOT / target.removeprefix(prefix)
        file = (page.parent / target).resolve() if target else page
        if target.endswith("/"):
            file /= "index.html"
        return file if file.exists() else file.with_suffix(".md")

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
        for name in ("index", *build_pages.DOCUMENTS):
            for page, tag, target, other in ((self.site / f"{name}.md", "en", f"ja/{name}.html", "ja"), (self.site / "ja" / f"{name}.md", "ja", f"../{name}.html", "en")):
                text = page.read_text(encoding="utf-8")
                with self.subTest(page=page):
                    self.assertIn(f"\nlang: {tag}\n---\n", text)
                    self.assertIn(f'<a href="{target}" lang="{other}" hreflang="{other}">', text)

    def test_each_japanese_page_links_to_the_japanese_documents(self):
        pages = [*(self.site / "ja").glob("*.md"), *(self.site / "conversion-examples" / "ja").glob("*.md")]
        documents = {(self.site / "ja" / f"{name}.md").resolve() for name in ("index", *build_pages.DOCUMENTS)}
        for page in pages:
            with self.subTest(page=page):
                self.assertLessEqual(documents, {self.file_of(page, link.partition("#")[0]) for link in link_targets(page.read_text(encoding="utf-8"))})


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
