#!/usr/bin/env python3
import csv
import html.parser
import io
import json
import pathlib
import subprocess
import tempfile
import unittest

from binary import BOMSMITH
from test_diff import CONTEXT, cyclonedx, package, spdx2

TEXTS = {"MIT.txt": "mit text", "Apache-2.0.txt": "apache text", "deprecated_GPL-2.0.txt": "gpl text", "Classpath-exception-2.0.txt": "classpath text"}


def run(document, *options, texts=True):
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d)
        (d / "texts").mkdir()
        for name, text in TEXTS.items():
            (d / "texts" / name).write_text(text, encoding="utf-8")
        (d / "secret.txt").write_text("secret", encoding="utf-8")
        (d / "in").write_text(json.dumps(document), encoding="utf-8")
        options = [*options, *(["--license-texts", d / "texts"] if texts else [])]
        p = subprocess.run([BOMSMITH, "notice", CONTEXT, d / "in", d / "out", d / "report", *options], capture_output=True, text=True, timeout=60)
        out = {path.suffix[1:]: path.read_bytes().decode() for path in d.glob("out.*")}
        return p, out, json.loads((d / "report").read_text(encoding="utf-8")) if out else None


def spdx3(*elements):
    elements = [{"type": "Person", "spdxId": "urn:a", "name": "A"}, *elements]
    return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
        {"type": "CreationInfo", "@id": "_:c", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z", "createdBy": ["urn:a"]},
        *({**element, "creationInfo": "_:c"} for element in elements)]}


class Notice(unittest.TestCase):
    def notice(self, document, *options, form="txt", **more):
        p, out, report = run(document, *options, **more)
        self.assertEqual(p.returncode, 0, p.stderr)
        return out[form], report

    def test_a_component_with_everything(self):
        document = spdx2(package("a", "1", licenseDeclared="ISC", licenseConcluded="MIT", copyrightText="Copyright X\nCopyright Y", attributionTexts=["Thanks to Z"]))
        out, report = self.notice(document)
        for text in ("Third-party notices for d", "a 1\n---\n", "License: MIT\n", "Copyright X\nCopyright Y\n", "Thanks to Z\n", "MIT\n---\n\nmit text\n"):
            self.assertIn(text, out)
        self.assertEqual(report, {"components": 1, "licenseTexts": 1, "missing": {"license": [], "copyright": [], "licenseText": []}})

    def test_what_is_missing(self):
        document = spdx2(package("a", "1", licenseDeclared="NOASSERTION"), package("b", "2", licenseDeclared="ISC AND LicenseRef-x", copyrightText="NONE"), package("c", licenseDeclared="NONE", copyrightText="c"))
        out, report = self.notice(document)
        self.assertEqual(report["missing"], {"license": ["a 1"], "copyright": ["a 1"], "licenseText": ["ISC", "LicenseRef-x"]})
        self.assertIn("License: not stated", out)
        self.assertEqual([run(document, "--fail-on-missing")[0].returncode, run(spdx2(), "--fail-on-missing")[0].returncode], [3, 0])

    def test_the_text_of_each_part_of_an_expression(self):
        out, report = self.notice(spdx2(package("a", licenseDeclared="(MIT OR GPL-2.0+ WITH Classpath-exception-2.0) AND Apache-2.0", copyrightText="x"), package("b", licenseDeclared="MIT", copyrightText="x")))
        self.assertEqual([out.count(text) for text in TEXTS.values()], [1] * 4)
        self.assertEqual(report["missing"]["licenseText"], [])

    def test_a_custom_license(self):
        document = spdx2(package("a", licenseDeclared="LicenseRef-1", copyrightText="x"))
        document["hasExtractedLicensingInfos"] = [{"licenseId": "LicenseRef-1", "extractedText": "own text"}]
        out, report = self.notice(document, texts=False)
        self.assertIn("LicenseRef-1\n------------\n\nown text\n", out)
        self.assertEqual(report["missing"]["licenseText"], [])

    def test_two_texts_of_one_identifier(self):
        def of(i):
            return [{"type": "software_Package", "spdxId": f"urn:p{i}", "name": f"p{i}"},
                    {"type": "simplelicensing_SimpleLicensingText", "spdxId": f"urn:t{i}", "simplelicensing_licenseText": f"text {i}"},
                    {"type": "simplelicensing_LicenseExpression", "spdxId": f"urn:e{i}", "simplelicensing_licenseExpression": "LicenseRef-1",
                     "simplelicensing_customIdToUri": [{"type": "DictionaryEntry", "key": "LicenseRef-1", "value": f"urn:t{i}"}]},
                    {"type": "Relationship", "spdxId": f"urn:r{i}", "from": f"urn:p{i}", "relationshipType": "hasDeclaredLicense", "to": [f"urn:e{i}"]}]
        document = spdx3(*of(1), *of(2))
        out, _ = self.notice(document)
        self.assertEqual([out.count(f"text {i}\n") for i in (1, 2)], [1, 1])
        self.assertEqual(out.count("LicenseRef-1 (2)"), 2)

    def test_two_texts_of_one_identifier_in_one_package(self):
        elements = [{"type": "software_Package", "spdxId": "urn:p", "name": "p"}]
        for i in (1, 2):
            elements += [
                {"type": "simplelicensing_SimpleLicensingText", "spdxId": f"urn:t{i}", "simplelicensing_licenseText": f"text {i}"},
                {"type": "simplelicensing_LicenseExpression", "spdxId": f"urn:e{i}", "simplelicensing_licenseExpression": "licenseref-1",
                 "simplelicensing_customIdToUri": [{"type": "DictionaryEntry", "key": "LicenseRef-1", "value": f"urn:t{i}"}]},
                {"type": "Relationship", "spdxId": f"urn:r{i}", "from": "urn:p", "relationshipType": "hasDeclaredLicense", "to": [f"urn:e{i}"]}]
        out, _ = self.notice(spdx3(*elements))
        self.assertEqual([out.count(f"text {i}\n") for i in (1, 2)], [1, 1])

    def test_an_expanded_license_shows_each_part(self):
        listed = "https://spdx.org/licenses/"
        out, report = self.notice(spdx3(
            {"type": "software_Package", "spdxId": "urn:p", "name": "p", "software_copyrightText": "x"},
            {"type": "expandedlicensing_CustomLicenseAddition", "spdxId": "https://e.org/MIT", "name": "Own exception", "expandedlicensing_additionText": "addition text"},
            {"type": "expandedlicensing_WithAdditionOperator", "spdxId": "https://e.org/Zlib", "expandedlicensing_subjectExtendableLicense": listed + "GPL-2.0", "expandedlicensing_subjectAddition": "https://e.org/MIT"},
            {"type": "expandedlicensing_DisjunctiveLicenseSet", "spdxId": "urn:either", "expandedlicensing_member": [listed + "Apache-2.0", "https://e.org/unknown/ISC"]},
            {"type": "expandedlicensing_ConjunctiveLicenseSet", "spdxId": "urn:both", "expandedlicensing_member": ["https://e.org/Zlib", "urn:either"]},
            {"type": "Relationship", "spdxId": "urn:r", "from": "urn:p", "relationshipType": "hasDeclaredLicense", "to": ["urn:both"]}))
        for text in ("GPL-2.0 WITH ", " AND (", "Own exception", "addition text\n", "gpl text\n", "apache text\n"):
            self.assertIn(text, out)
        self.assertNotIn("mit text", out)
        self.assertEqual(report["missing"]["licenseText"], ["https://e.org/unknown/ISC"])

    def test_the_text_in_the_sbom_goes_first(self):
        def of(name, license):
            return {"bom-ref": name, "name": name, "copyright": "x", "licenses": [{"license": license}]}
        out, _ = self.notice(cyclonedx(
            of("a", {"id": "MIT", "text": {"content": "Copyright (c) Ann"}}),
            of("b", {"name": "Own license", "text": {"encoding": "base64", "content": "ZGVjb2RlZCB0ZXh0"}})))
        for text in ("Copyright (c) Ann\n", "decoded text\n", "Own license"):
            self.assertIn(text, out)
        for text in ("mit text", "ZGVj"):
            self.assertNotIn(text, out)
        _, report = self.notice(cyclonedx(of("c", {"name": "Packed", "text": {"encoding": "base64", "content": "/w=="}})))
        self.assertEqual(len(report["missing"]["licenseText"]), 1)

    def test_a_license_that_is_no_expression_has_no_text(self):
        out, report = self.notice(spdx2(*(package(name, licenseDeclared=name, copyrightText="x") for name in ("MIT/X11", "Not MIT licensed", "mit"))))
        self.assertEqual(report["missing"]["licenseText"], ["MIT/X11", "Not MIT licensed"])
        self.assertEqual(out.count("mit text"), 1)

    def test_packages_that_only_the_package_url_tells_apart(self):
        out, report = self.notice(spdx2(*(package("a", "1", url, id=i, licenseDeclared="MIT", copyrightText="x") for i, url in (("1", "pkg:npm/a@1"), ("2", "pkg:pypi/a@1"), ("3", "pkg:pypi/a@1")))))
        for text in ("pkg:npm/a@1", "pkg:pypi/a@1", "Components: 2"):
            self.assertIn(text, out)
        self.assertEqual(report["components"], 3)

    def test_hidden_characters_are_left_out(self):
        for form in ("txt", "csv", "html", "md"):
            out, _ = self.notice(spdx2(package("a\u061c\u202egpj\u200b", licenseDeclared="MIT", copyrightText="x\u202ey\u2028z")), "--format", form, form=form)
            self.assertIn("agpj", out)
            self.assertIn("xy\nz", out)

    def test_equal_components_are_one_entry_of_a_page(self):
        own = {"bom-ref": "1", "name": "a", "version": "1", "copyright": "x", "licenses": [{"license": {"id": "MIT", "text": {"content": "mit text"}}}]}
        listed = {**own, "bom-ref": "2", "licenses": [{"license": {"id": "MIT"}}]}
        for form in ("txt", "html", "md"):
            self.assertIn("Components: 2", self.notice(cyclonedx(own, listed), form=form)[0])
            self.assertIn("Components: 2", self.notice(spdx2(package("lib 1", licenseDeclared="MIT"), package("lib", "1", id="2", licenseDeclared="MIT")), form=form)[0])

    def test_files_only_when_asked(self):
        document = spdx2(package("a", licenseDeclared="MIT", copyrightText="x"), files=[
            {"SPDXID": "SPDXRef-f", "fileName": "./f", "checksums": [{"algorithm": "SHA1", "checksumValue": "1" * 40}], "copyrightText": "of the file", "licenseConcluded": "MIT"}])
        self.assertNotIn("of the file", self.notice(document)[0])
        self.assertIn("of the file", self.notice(document, "--files")[0])

    def test_cyclonedx(self):
        out, _ = self.notice(cyclonedx({"bom-ref": "1", "name": "a", "version": "1", "copyright": "Copyright C", "licenses": [{"license": {"id": "MIT"}}]}))
        for text in ("License: MIT", "Copyright C", "mit text"):
            self.assertIn(text, out)

    def test_a_text_cannot_change_the_page(self):
        evil = "</pre><script>x</script>\n```\n# heading\n\x1b[31m"
        document = spdx2(package("<b>*a*", licenseDeclared="MIT", copyrightText=evil))
        page = self.notice(document, form="html")[0]
        self.assertNotIn("<script", page)
        self.assertNotIn("<b>", page)
        tags = []
        parser = html.parser.HTMLParser()
        parser.handle_starttag = lambda tag, _: tags.append(tag)
        parser.feed(page)
        self.assertEqual(set(tags), {"html", "head", "meta", "title", "body", "h1", "h2", "h3", "p", "pre"})
        page = self.notice(document, form="md")[0]
        self.assertIn(r"### \<b\>\*a\*", page)
        self.assertIn("````text\n</pre>", page)
        self.assertNotIn("\x1b", page + self.notice(document)[0])

    def test_every_format_unless_some_are_chosen(self):
        every = run(spdx2())[1]
        self.assertEqual(set(every), {"txt", "csv", "html", "md"})
        self.assertEqual(run(spdx2(), "--format", "csv")[1], {"csv": every["csv"]})
        self.assertEqual(run(spdx2(), "--format", "html", "--format", "txt")[1], {"html": every["html"], "txt": every["txt"]})

    def test_an_output_that_would_replace_a_file_or_has_no_name(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "in.txt").write_text(json.dumps(spdx2()), encoding="utf-8")
            (d / "hard.md").hardlink_to(d / "in.txt")
            before = {path.name: path.read_bytes() for path in d.iterdir()}
            for output, report in (("NOTICE.html", "report"), ("in", "report"), ("hard", "report"), ("NOTICE", "./NOTICE.csv"), ("./", "report"), (".", "report"), ("", "report")):
                with self.subTest(output):
                    p = subprocess.run([BOMSMITH, "notice", CONTEXT, "in.txt", output, report], cwd=d, capture_output=True, text=True, timeout=60)
                    self.assertEqual((p.returncode, {path.name: path.read_bytes() for path in d.iterdir()}), (2, before), p.stderr)

    def rows(self, document, *options, **more):
        out, _ = self.notice(document, *options, form="csv", **more)
        self.assertEqual(out[0], "\ufeff")
        return list(csv.DictReader(io.StringIO(out[1:], newline=""), strict=True))

    def test_csv_has_a_row_for_each_component_and_each_license_text(self):
        document = spdx2(package("a", "1", "pkg:npm/a@1", licenseDeclared="LicenseRef-1 AND MIT", copyrightText='"X", 2026\r\nY', attributionTexts=["Thanks, Z", "And W"]),
                         package("b", licenseDeclared="NOASSERTION"), *(package("c", "2", id=i, licenseDeclared="MIT", copyrightText="x") for i in "de"))
        document["hasExtractedLicensingInfos"] = [{"licenseId": "LicenseRef-1", "name": "Own", "extractedText": "own\ntext"}]
        empty = dict.fromkeys(("kind", "name", "version", "count", "license", "licenseTexts", "packageUrl", "copyright", "attribution", "text"), "")
        self.assertEqual(self.rows(document), [
            {**empty, "kind": "document", "name": "d"},
            {**empty, "kind": "component", "name": "a", "version": "1", "count": "1", "license": "LicenseRef-1 AND MIT", "licenseTexts": "LicenseRef-1: Own\nMIT",
             "packageUrl": "pkg:npm/a@1", "copyright": '"X", 2026\nY', "attribution": "And W\n\nThanks, Z"},
            {**empty, "kind": "component", "name": "b", "count": "1"},
            {**empty, "kind": "component", "name": "c", "version": "2", "count": "2", "license": "MIT", "licenseTexts": "MIT", "copyright": "x"},
            {**empty, "kind": "licenseText", "name": "LicenseRef-1: Own", "text": "own\ntext"},
            {**empty, "kind": "licenseText", "name": "MIT", "text": "mit text"}])

    def test_no_cell_of_csv_is_a_formula(self):
        for start in ("=", "+", "-", "@", "＝", "＋", "－", "＠", "\t=", "\u200b=", "\n="):
            with self.subTest(start):
                row = self.rows(spdx2(package(start + "1", start + "2", licenseDeclared="MIT", copyrightText=start + "3")))[1]
                for cell in (row["name"], row["version"], row["copyright"]):
                    self.assertNotIn(cell.lstrip(" ")[0], "=+-@＝＋－＠\t")
                    self.assertIn(start[-1], cell)

    def test_a_mistake_exits_with_2(self):
        for options in (["--format", "pdf"], ["--format", "text"], ["--license-texts"], ["--license-texts", "/nonexistent"], ["--other"]):
            p, out, _ = run(spdx2(), *options, texts=False)
            self.assertEqual((p.returncode, out), (2, {}))


if __name__ == "__main__":
    unittest.main()
