#!/usr/bin/env python3
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ORACLE = ROOT / "formal" / ".lake" / "build" / "bin" / "oracle"
EVERY_FIELD = ROOT / "tests" / "cdx" / "every-field.cdx.json"


def bom(**fields):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", **fields}


def check(text):
    with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
        f.write(text if isinstance(text, str) else json.dumps(text))
        f.flush()
        p = subprocess.run([ORACLE, "cdx-json", f.name], capture_output=True, text=True, check=False,
                           timeout=20)
    return p.returncode, p.stdout.rstrip("\n").split("\t")[1:]


class CdxJson(unittest.TestCase):
    def assert_kept(self, text):
        code, row = check(text)
        self.assertEqual((code, row[0], row[-2:]), (0, "OK", ["sameAsInput=true", "notRead=[]"]), row)

    def test_every_field_is_written_back(self):
        self.assert_kept(EVERY_FIELD.read_text())

    def test_an_empty_array_is_not_an_absent_field(self):
        library = {"type": "library", "name": "a"}
        self.assert_kept(bom(components=[], dependencies=[{"ref": "a", "dependsOn": []}]))
        self.assert_kept(bom(components=[{**library, "components": [], "licenses": []}]))
        self.assert_kept(bom(metadata={"tools": []}))

    def test_the_tools_of_1_4_are_an_array(self):
        tool = {"vendor": "v", "name": "n", "version": "1", "hashes": [{"alg": "MD5", "content": "0"}],
                "externalReferences": [{"type": "vcs", "url": "u"}]}
        self.assert_kept(bom(metadata={"tools": [tool, {}]}))

    def test_nested_components_and_services_keep_their_place(self):
        component, service = {"type": "file", "name": "leaf"}, {"name": "leaf"}
        for i in range(10):
            component = {"type": "library", "name": str(i), "components": [component, component]} if i < 5 else {
                "type": "library", "name": str(i), "components": [component]}
            service = {"name": str(i), "services": [service]}
        self.assert_kept(bom(components=[component], services=[service], metadata={"component": component}))

    def test_a_number_keeps_its_value(self):
        for number in ["0.1", "9.8", "10.0", "0.0", "-0.50", "1e-7", "100", "12345678901234567890.5",
                       "0e-1000000000000"]:
            with self.subTest(number):
                text = json.dumps(bom(vulnerabilities=[{"ratings": [{"score": "N"}]}]))
                self.assert_kept(text.replace('"N"', number))

    def test_a_key_that_the_model_does_not_hold_is_listed(self):
        library = {"type": "library", "name": "a"}
        code, row = check(bom(components=[library, {**library, "components": [{**library, "isExternal": True}]}]))
        self.assertEqual((code, row[0]), (0, "OK"))
        self.assertEqual(row[-2], "sameAsInput=false")
        self.assertIn("/components/1/components/0/isExternal", row[-1])

    def test_a_value_of_another_type_is_an_error_that_names_the_field(self):
        library = {"type": "library", "name": "a"}
        for fields, place in [
            ({"components": [{"type": "library"}]}, "components: missing name"),
            ({"components": [{**library, "components": [{**library, "version": 1}]}]},
             "components: components: version: expected a string"),
            ({"components": {}}, "components: expected an array"),
            ({"metadata": {"tools": "x"}}, "metadata: tools: expected an object"),
        ]:
            with self.subTest(place):
                self.assertEqual(check(bom(**fields)), (1, ["ERROR", place]))


if __name__ == "__main__":
    unittest.main()
