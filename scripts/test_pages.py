#!/usr/bin/env python3
import json
import re
import tempfile
import unittest
from pathlib import Path

import build_pages
import conversion_examples
import excerpts
from excerpts import LEFT_OUT


class ConversionExamples(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.site = Path(temporary.name) / "site"
        self.count = build_pages.build_conversions(self.site)
        self.pages = sorted(self.site.rglob("*.md"))

    def test_each_page_links_to_the_same_page_in_the_other_language(self):
        self.assertEqual(len(self.pages), 2 * (self.count + 1))
        for page in self.pages:
            is_japanese = page.parent.name == "ja"
            other = page.parent.parent / page.name if is_japanese else page.parent / "ja" / page.name
            links = re.findall(r'href="([^":]+)\.html" lang="(\w+)"', page.read_text(encoding="utf-8"))
            with self.subTest(page=page):
                self.assertEqual([((page.parent / f"{path}.md").resolve(), tag) for path, tag in links], [(other.resolve(), "en" if is_japanese else "ja")])

    def test_no_page_repeats_the_title_that_the_theme_writes(self):
        documents = [build_pages.page_with_site_links(path) for path in build_pages.PUBLISHED]
        for text in [build_pages.INDEX, *documents, *(page.read_text(encoding="utf-8") for page in self.pages)]:
            title = re.search(r'(?m)^title: "?(.*?)"?$', text)[1]
            with self.subTest(title=title):
                self.assertNotIn(f"\n# {title}\n", text)

    def test_each_index_lists_each_example(self):
        for folder in (self.site, self.site / "ja"):
            listed = re.findall(r"\]\((\w+)\.html\)", (folder / "index.md").read_text(encoding="utf-8"))
            self.assertEqual(sorted(listed), sorted(p.stem for p in folder.glob("*.md") if p.stem != "index"))

    def test_each_table_of_the_index_has_the_same_columns(self):
        for page in (self.site / "index.md", self.site / "ja" / "index.md"):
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
