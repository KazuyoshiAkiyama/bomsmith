#!/usr/bin/env python3
import json
import os
import pathlib
import re
import subprocess
import tempfile
import unittest

from binary import BOMSMITH, ROOT

CONTEXT = ROOT / "spec-sources/spdx-context.jsonld"
URL = "pkg:npm/a@1"


def spdx2(*urls, **fields):
    references = [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": url, **fields} for url in urls]
    return {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": "d", "documentNamespace": "https://e.org/d",
            "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: t"]}, "documentDescribes": ["SPDXRef-a"],
            "packages": [{"SPDXID": "SPDXRef-a", "name": "a", "downloadLocation": "NOASSERTION", "externalRefs": references}]}


CYCLONEDX = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": {"timestamp": "2026-01-01T00:00:00Z"},
             "components": [{"type": "library", "name": "a", "bom-ref": "a", "purl": URL}]}


class RepeatPurl(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = pathlib.Path(folder.name)

    def run_bomsmith(self, *arguments):
        return subprocess.run([BOMSMITH, *arguments], capture_output=True, text=True, timeout=60, env={**os.environ, "SOURCE_DATE_EPOCH": "0"})

    def convert(self, format, source, *options):
        (self.folder / "in.json").write_text(json.dumps(source), encoding="utf-8")
        done = self.run_bomsmith("convert", format, CONTEXT, self.folder / "in.json", self.folder / "out.json", self.folder / "report.json", *options)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads((self.folder / "out.json").read_text(encoding="utf-8"))

    def places(self, format, source, *options):
        [package] = [n for n in self.convert(format, source, *options)["@graph"] if n["type"] == "software_Package"]
        return package.get("software_packageUrl"), [i["identifier"] for i in package.get("externalIdentifier", []) if i["externalIdentifierType"] == "packageUrl"]

    def test_the_option_adds_the_identifier_and_the_default_does_not(self):
        for format, source in (("json", spdx2(URL)), ("cdx", CYCLONEDX)):
            with self.subTest(format):
                self.assertEqual(self.places(format, source), (URL, []))
                self.assertEqual(self.places(format, source, "--repeat-purl", "--verify"), (URL, [URL]))

    def test_a_package_url_that_is_already_an_identifier_is_not_repeated(self):
        for source in (spdx2(URL, "pkg:npm/b@1"), spdx2(URL, comment="c"), spdx2()):
            with self.subTest(source["packages"]):
                self.assertEqual(self.places("json", source, "--repeat-purl"), self.places("json", source))

    def test_the_result_of_converting_back_and_the_restored_input_do_not_change(self):
        for format, back, source in (("json", "spdx3", spdx2(URL)), ("cdx", "spdx3-to-cdx", CYCLONEDX)):
            found = []
            for options in ((), ("--repeat-purl",)):
                self.convert(format, source, *options, "--loss-list", self.folder / "losses.json")
                for arguments in (("convert", back, CONTEXT, self.folder / "out.json"), ("restore", CONTEXT, self.folder / "out.json", self.folder / "losses.json")):
                    done = self.run_bomsmith(*arguments, self.folder / "result.json", self.folder / "report.json", *(["--fail-on-loss"] if arguments[0] == "convert" else []))
                    self.assertEqual(done.returncode, 0, done.stderr)
                    found.append((self.folder / "result.json").read_text(encoding="utf-8"))
            with self.subTest(format):
                self.assertEqual(found[:2], found[2:])

    def test_converting_back_gives_the_spdx3_input_back(self):
        for format, back, source in (("json", "spdx3", spdx2(URL)), ("cdx", "spdx3-to-cdx", CYCLONEDX)):
            with self.subTest(format):
                self.convert(format, source, "--repeat-purl")
                losses, output = self.folder / "losses.json", self.folder / "back.json"
                self.run_bomsmith("convert", back, CONTEXT, self.folder / "out.json", output, self.folder / "report.json", "--loss-list", losses)
                self.assertEqual(json.loads(losses.read_text(encoding="utf-8"))["summary"]["total"], 0)
                done = self.run_bomsmith("restore", CONTEXT, output, losses, self.folder / "restored.json", self.folder / "report.json")
                self.assertIn("givesInputBack=true", done.stdout + done.stderr)

    def test_an_identifier_that_says_more_is_a_loss_in_cyclonedx(self):
        document = self.convert("cdx", CYCLONEDX, "--repeat-purl")
        [package] = [n for n in document["@graph"] if n["type"] == "software_Package"]
        package["externalIdentifier"][0]["comment"] = "c"
        (self.folder / "more.json").write_text(json.dumps(document), encoding="utf-8")
        done = self.run_bomsmith("convert", "spdx3-to-cdx", CONTEXT, self.folder / "more.json", self.folder / "back.json", self.folder / "report.json", "--fail-on-loss")
        self.assertEqual(done.returncode, 3)

    def test_the_n_triples_have_valid_labels(self):
        for format, source in (("json", spdx2(URL)), ("cdx", CYCLONEDX)):
            self.convert(format, source, "--repeat-purl", "--nt", self.folder / "out.nt")
            labels = re.findall(r"_:\S+", (self.folder / "out.nt").read_text(encoding="utf-8"))
            self.assertTrue(labels)
            self.assertEqual([label for label in labels if not re.fullmatch(r"_:[A-Za-z0-9-]+", label)], [])

    def test_a_conversion_from_spdx3_refuses_the_option(self):
        for format in ("spdx3", "spdx3-to-cdx"):
            done = self.run_bomsmith("convert", format, CONTEXT, "in", "out", "report", "--repeat-purl")
            self.assertEqual(done.returncode, 2)


if __name__ == "__main__":
    unittest.main()
