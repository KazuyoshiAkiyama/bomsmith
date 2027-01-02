#!/usr/bin/env python3
import json
import pathlib
import subprocess
import tempfile
import unittest

from binary import BOMSMITH, ROOT

CONTEXT = ROOT / "spec-sources/spdx-context.jsonld"


def element(name, type="software_Package", **fields):
    return {"type": type, "spdxId": f"https://e.org/{name}", "creationInfo": "_:c", "name": name, **fields}


def with_url(name, **fields):
    return element(name, software_packageUrl=f"pkg:npm/{name}@1", **fields)


PACKAGES = {"library": [with_url("plain")],
            "application": [element("no-url"), element("blank-url", software_packageUrl=" "), with_url("more", software_additionalPurpose=["application"]), with_url("app", software_primaryPurpose="application"), with_url("archive", software_primaryPurpose="archive"),
                            with_url("model", type="ai_AIPackage")],
            "framework": [with_url("framework", software_primaryPurpose="framework")]}
ELEMENTS = [with_url("root"), *(p for packages in PACKAGES.values() for p in packages)]
SPDX3 = {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
    {"type": "CreationInfo", "@id": "_:c", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z", "createdBy": ["https://e.org/ann"]},
    {"type": "Person", "spdxId": "https://e.org/ann", "creationInfo": "_:c", "name": "Ann"},
    element("document", "SpdxDocument", rootElement=["https://e.org/sbom"]),
    element("sbom", "software_Sbom", rootElement=["https://e.org/root"], element=[p["spdxId"] for p in ELEMENTS]), *ELEMENTS]}


class AssumeLibrary(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = pathlib.Path(folder.name)
        (self.folder / "in").write_text(json.dumps(SPDX3), encoding="utf-8")

    def run_bomsmith(self, *arguments):
        return subprocess.run([BOMSMITH, *arguments], capture_output=True, text=True, timeout=60)

    def convert(self, *options):
        done = self.run_bomsmith("convert", "spdx3-to-cdx", CONTEXT, self.folder / "in", self.folder / "out", self.folder / "report", "--loss-list", self.folder / "losses", *options)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads((self.folder / "out").read_text(encoding="utf-8"))

    def test_only_a_package_with_a_package_url_and_no_purpose_becomes_a_library(self):
        for options, plain in (((), "application"), (("--assume-library",), "library")):
            document = self.convert(*options)
            wanted = {p["name"]: kind for kind, packages in PACKAGES.items() for p in packages} | {"plain": plain}
            with self.subTest(options):
                self.assertEqual({c["name"]: c["type"] for c in document["components"]}, wanted)
                self.assertEqual(document["metadata"]["component"]["type"], "application")

    def test_the_option_adds_no_loss_and_restore_gives_the_input_back(self):
        found = []
        for options in ((), ("--assume-library",)):
            self.convert(*options)
            done = self.run_bomsmith("restore", CONTEXT, self.folder / "out", self.folder / "losses", self.folder / "restored", self.folder / "restore-report")
            self.assertIn("givesInputBack=true", done.stdout + done.stderr)
            found.append((json.loads((self.folder / "losses").read_text(encoding="utf-8"))["summary"]["total"], (self.folder / "report").read_text(encoding="utf-8")))
        self.assertEqual(*found)

    def test_other_formats_refuse_the_option(self):
        for format in ("json", "tv", "cdx", "spdx3"):
            self.assertEqual(self.run_bomsmith("convert", format, CONTEXT, "in", "out", "report", "--assume-library").returncode, 2)


if __name__ == "__main__":
    unittest.main()
