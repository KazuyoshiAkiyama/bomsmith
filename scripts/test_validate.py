#!/usr/bin/env python3
"""Tests of `bomsmith validate`."""

import copy
import json
import pathlib
import subprocess
import tempfile
import unittest

from binary import BOMSMITH, ROOT

CONTEXT = ROOT / "spec-sources/spdx-context.jsonld"
SPDX2 = json.loads((ROOT / "examples/full/input.spdx.json").read_text(encoding="utf-8"))
SPDX3 = json.loads((ROOT / "examples/conversions/D24/output.spdx3.json").read_text(encoding="utf-8"))
CYCLONEDX = json.loads((ROOT / "examples/conversions/D24/input.cdx.json").read_text(encoding="utf-8"))


def validate(format, document):
    with tempfile.TemporaryDirectory() as d:
        source, report = pathlib.Path(d, "in.json"), pathlib.Path(d, "report.json")
        source.write_text(document if isinstance(document, str) else json.dumps(document), encoding="utf-8")
        p = subprocess.run([BOMSMITH, "validate", format, CONTEXT, source, report], capture_output=True, text=True, timeout=60)
        checks = json.loads(report.read_text(encoding="utf-8"))["checks"] if report.exists() else []
        return p, {c["id"]: c["results"] for c in checks}


def changed(document, change):
    document = copy.deepcopy(document)
    change(document)
    return document


def node(document, kind):
    return next(n for n in document["@graph"] if n["type"] == kind)


class Validate(unittest.TestCase):
    def test_a_valid_document_exits_with_0(self):
        for format, document, checks in (("json", SPDX2, ["json-schema"]), ("cdx", CYCLONEDX, ["json-schema"]),
                                         ("spdx3", SPDX3, ["json-schema", "spdx-3.0.1", "core"])):
            with self.subTest(format):
                p, found = validate(format, document)
                self.assertEqual((p.returncode, found), (0, {c: [] for c in checks}), p.stderr)
                self.assertEqual(p.stdout, "".join(f"{c}\tviolations=0\twarnings=0\n" for c in checks))

    def test_a_violation_gives_its_place_and_exits_with_1(self):
        for format, document, change, expected in (
                ("json", SPDX2, lambda d: d.pop("documentNamespace"), ("required", "", None)),
                ("json", SPDX2, lambda d: d["packages"][0].update(SPDXID="a b"), ("pattern", "/packages/0/SPDXID", "a b")),
                ("json", SPDX2, lambda d: d.update(note=1), ("additionalProperties", "", None)),
                ("cdx", CYCLONEDX, lambda d: d["components"][0].pop("name"), ("required", "/components/0", None)),
                ("cdx", CYCLONEDX, lambda d: d["metadata"].update(timestamp="yesterday"), ("format", "/metadata/timestamp", "yesterday")),
                ("cdx", CYCLONEDX, lambda d: d["components"][0].update(licenses=[{"license": {"id": "Nope"}}]), ("enum", "/components/0/licenses/0/license/id", "Nope"))):
            with self.subTest(format, expected=expected):
                p, found = validate(format, changed(document, change))
                self.assertEqual(p.returncode, 1, p.stderr)
                self.assertEqual([(r["component"], r["location"], r.get("value")) for r in found["json-schema"]], [expected])

    def test_an_error_in_an_spdx_3_element_names_the_property_and_not_all_classes(self):
        at = next(i for i, n in enumerate(SPDX3["@graph"]) if n["type"] == "Annotation")
        for change, expected in (
                (lambda n: n.pop("annotationType"), ("required", "", None)),
                (lambda n: n.update(annotationType="nice"), ("enum", "/annotationType", "nice")),
                (lambda n: n.update(notAName=1), ("unevaluatedProperties", "", None)),
                (lambda n: n.update(type="Note"), ("anyOf", "", None)),
                (lambda n: n["creationInfo"].update(created="yesterday"), ("pattern", "/creationInfo/created", "yesterday"))):
            with self.subTest(expected):
                p, found = validate("spdx3", changed(SPDX3, lambda d: change(node(d, "Annotation"))))
                component, inner, value = expected
                self.assertEqual(p.returncode, 1, p.stderr)
                self.assertEqual([(r["component"], r["location"], r.get("value")) for r in found["json-schema"]], [(component, f"/@graph/{at}{inner}", value)])

    def test_a_document_of_one_spdx_3_element_needs_no_graph(self):
        info = {"type": "CreationInfo", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z", "createdBy": ["urn:x:a"]}
        ann = {"@context": SPDX3["@context"], "type": "Person", "spdxId": "urn:x:a", "name": "Ann", "creationInfo": info}
        self.assertEqual(validate("spdx3", ann)[1], {"json-schema": [], "spdx-3.0.1": [], "core": []})
        info.pop("created")
        found = validate("spdx3", ann)[1]
        self.assertEqual([r["location"] for r in found["json-schema"]], ["/creationInfo"])
        self.assertNotEqual(found["spdx-3.0.1"], [])

    def test_the_email_of_a_cyclonedx_contact_needs_an_at_sign(self):
        for email, expected in (("ann@example.com", []), ("δ@δδ.gr", []), ("ann", ["format"]), ("a b@e.org", ["format"])):
            document = changed(CYCLONEDX, lambda d: d["metadata"].update(authors=[{"email": email}]))
            self.assertEqual([r["component"] for r in validate("cdx", document)[1]["json-schema"]], expected, email)

    def test_another_version_gives_a_warning(self):
        for format, document, field, version in (("cdx", CYCLONEDX, "specVersion", "1.5"), ("json", SPDX2, "spdxVersion", "SPDX-2.2")):
            p, found = validate(format, changed(document, lambda d: d.update({field: version})))
            [r] = found["json-schema"]
            self.assertEqual((p.returncode, r["severity"], r["location"], r["value"]), (0, "warning", "/" + field, version))

    def test_a_message_names_the_forms_that_are_allowed(self):
        for format, document, change, location, text in (
                ("spdx3", SPDX3, lambda d: node(d, "SpdxDocument").update(rootElement="urn:x:a"), "/rootElement", 'not of type "array"'),
                ("spdx3", SPDX3, lambda d: d["@graph"].__setitem__(0, "urn:x:a"), "/@graph/0", 'not of type "object"'),
                ("cdx", CYCLONEDX, lambda d: d["components"][0].update(licenses=["MIT"]), "/components/0/licenses", 'none of the allowed forms (/0: ')):
            with self.subTest(text):
                [r] = validate(format, changed(document, change))[1]["json-schema"]
                self.assertIn(text, r["message"])
                self.assertTrue(r["location"].endswith(location), r["location"])

    def test_a_rule_names_the_file_that_has_it(self):
        document = changed(CYCLONEDX, lambda d: d["components"][0].update(licenses=[{"license": {"id": "Nope"}}]))
        self.assertEqual([r["rule"] for r in validate("cdx", document)[1]["json-schema"]], ["cyclonedx-spdx.schema.json#/enum"])

    def test_packs_that_cannot_run_are_named(self):
        p, found = validate("spdx3", changed(SPDX3, lambda d: node(d, "software_Package").update(summary=None)))
        self.assertEqual((p.returncode, list(found)), (1, ["json-schema"]))
        self.assertIn("spdx-3.0.1 and core did not run", p.stderr)

    def test_an_integer_of_any_size_is_an_integer(self):
        def with_end(offset):
            ends = {"startPointer": {"reference": "SPDXRef-File", "offset": 1}, "endPointer": {"reference": "SPDXRef-File", "offset": offset}}
            return changed(SPDX2, lambda d: d.update(snippets=[{"SPDXID": "SPDXRef-Snippet", "snippetFromFile": "SPDXRef-File", "ranges": [ends]}]))
        for offset, expected in ((int("7" * 40), []), (1.5, ["type"])):
            _, found = validate("json", with_end(offset))
            self.assertEqual([r["component"] for r in found["json-schema"]], expected)

    def test_the_rules_of_the_model_also_apply_to_spdx_3(self):
        def cut_relationship(document):
            node(document, "SpdxDocument")["rootElement"] = ["urn:x:nowhere"]
        p, found = validate("spdx3", changed(SPDX3, cut_relationship))
        self.assertEqual((p.returncode, found["json-schema"]), (1, []))
        self.assertTrue(any(r.get("value") == "urn:x:nowhere" for r in found["spdx-3.0.1"] + found["core"]))

    def test_a_document_with_no_graph_gets_the_results_of_the_schema(self):
        p, found = validate("spdx3", {"@context": SPDX3["@context"], "@graph": 3})
        self.assertEqual((p.returncode, list(found)), (1, ["json-schema"]), p.stderr)

    def test_a_text_that_is_no_json_and_a_wrong_format_exit_with_2(self):
        for format, document in (("cdx", "{"), ("xml", CYCLONEDX)):
            p, found = validate(format, document)
            self.assertEqual((p.returncode, found), (2, {}))
            self.assertNotEqual(p.stderr, "")


if __name__ == "__main__":
    unittest.main()
