#!/usr/bin/env python3
import re
import tempfile
import unittest
from pathlib import Path

import build_pages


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

    def test_an_english_text_without_a_translation_stops_the_build(self):
        with self.assertRaisesRegex(SystemExit, "no text for: A new text"):
            build_pages.Language("ja", {"An old text": "x"})("A new text")


if __name__ == "__main__":
    unittest.main()
