#!/usr/bin/env python3

import copy
import json
import pathlib
import subprocess
import tempfile
import unittest

from binary import BOMSMITH, ROOT

CONTEXT = ROOT / "spec-sources/spdx-context.jsonld"
SPDX2 = json.loads((ROOT / "examples/full/input.spdx.json").read_text(encoding="utf-8"))
SPDX2["files"][0].pop("fileDependencies")
SPDX3 = json.loads((ROOT / "examples/conversions/D24/output.spdx3.json").read_text(encoding="utf-8"))
TAG_VALUE = (ROOT / "tests/conversions/j30.spdx").read_text(encoding="utf-8")
CYCLONEDX = json.loads((ROOT / "examples/conversions/D24/input.cdx.json").read_text(encoding="utf-8"))


def validate(format, document, sarif=False):
    with tempfile.TemporaryDirectory() as d:
        source, report, log = (pathlib.Path(d, name) for name in ("in.json", "report.json", "log.sarif"))
        source.write_text(document if isinstance(document, str) else json.dumps(document), encoding="utf-8")
        p = subprocess.run([BOMSMITH, "validate", format, CONTEXT, source, report, *(("--sarif", log) if sarif else ())], capture_output=True, text=True, timeout=60)
        checks = json.loads(report.read_text(encoding="utf-8"))["checks"] if report.exists() else []
        found = {c["id"]: c["results"] for c in checks}
        return (p, found, json.loads(log.read_text(encoding="utf-8"))) if sarif else (p, found)


def changed(document, change):
    document = copy.deepcopy(document)
    change(document)
    return document


def node(document, kind):
    return next(n for n in document["@graph"] if n["type"] == kind)


class Validate(unittest.TestCase):
    def test_a_valid_document_exits_with_0(self):
        for format, document, checks in (("json", SPDX2, ["json-schema", "core"]), ("cdx", CYCLONEDX, ["json-schema", "core"]),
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

    def test_each_name_of_the_license_list_is_allowed(self):
        names = json.loads((ROOT / "spec-sources/spdx-license-ids.json").read_text())
        schema = json.loads((ROOT / "spec-sources/schemas/cyclonedx-spdx.schema.json").read_text())
        self.assertEqual({*names["licenses"], *names["exceptions"]}, set(schema["enum"]))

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

    def assertFinds(self, change, *expected):
        _, found = validate("json", changed(SPDX2, change))
        self.assertEqual([(r["rule"].removeprefix("spdx2/"), r["severity"], r["location"], r["value"]) for r in found["core"]], list(expected))

    def test_an_spdx_2_identifier_is_unique_and_a_reference_has_a_target(self):
        first = SPDX2["packages"][0]["SPDXID"]
        def add(d):
            d["packages"].append(d["packages"][0])
            d["documentDescribes"] = [first, "SPDXRef-Nowhere"]
            d["packages"][0]["hasFiles"] = ["SPDXRef-NoFile"]
            d["relationships"] = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "OTHER", "relatedSpdxElement": to}
                                  for to in ("NONE", "NOASSERTION", first, "DocumentRef-known:SPDXRef-x", "DocumentRef-other:SPDXRef-x", "SPDXRef-Gone", "DocumentRef-known:", "")]
            d["files"][0]["fileDependencies"] = ["./name", "SPDXRef-NoDependency"]
            d["externalDocumentRefs"] = [{"externalDocumentId": "DocumentRef-known", "spdxDocument": "https://e.org/d", "checksum": {"algorithm": "SHA1", "checksumValue": "a" * 40}}]
            d["snippets"] = [{"SPDXID": "SPDXRef-Snippet", "snippetFromFile": "SPDXRef-Cut",
                              "ranges": [{"startPointer": {"reference": "SPDXRef-Start", "offset": 1}, "endPointer": {"reference": d["files"][0]["SPDXID"], "offset": 2}}]}]
        n = len(SPDX2["packages"])
        shared = changed(SPDX2, lambda d: d["packages"][0].update(hasFiles=["SPDXRef-NoFile"]))["packages"][0]
        expected = [("duplicate-id", f"/packages/{n}/SPDXID", shared["SPDXID"]), ("undefined-reference", "/documentDescribes/1", "SPDXRef-Nowhere"),
                    ("undefined-reference", "/packages/0/hasFiles/0", "SPDXRef-NoFile"), ("undefined-reference", f"/packages/{n}/hasFiles/0", "SPDXRef-NoFile"),
                    ("undefined-reference", "/files/0/fileDependencies/1", "SPDXRef-NoDependency"),
                    ("undefined-reference", "/snippets/0/snippetFromFile", "SPDXRef-Cut"), ("undefined-reference", "/snippets/0/ranges/0/startPointer/reference", "SPDXRef-Start"),
                    ("undefined-reference", "/relationships/4/relatedSpdxElement", "DocumentRef-other:SPDXRef-x"), ("undefined-reference", "/relationships/5/relatedSpdxElement", "SPDXRef-Gone"),
                    ("undefined-reference", "/relationships/6/relatedSpdxElement", "DocumentRef-known:"), ("undefined-reference", "/relationships/7/relatedSpdxElement", "")]
        self.assertFinds(add, *((rule, "violation", at, value) for rule, at, value in expected))

    def test_the_licenses_of_spdx_2_are_valid_and_defined(self):
        for license, expected in (("MIT OR Apache-2.0+", None), ("NOASSERTION", None), ("NONE", None), ("", None), ("LicenseRef-known AND MIT", None),
                                  ("GPL-2.0-only WITH AdditionRef-x", "license-expression"), ("LicenseRef-gone OR LicenseRef-gone", "undefined-license"),
                                  ("MIT OR", "license-expression"), ("Not-A-License", "license-expression"), ("(LicenseRef-gone)", "undefined-license"),
                                  ("DocumentRef-gone:LicenseRef-known", "undefined-license")):
            with self.subTest(license):
                def change(d):
                    d["hasExtractedLicensingInfos"] = [{"licenseId": "LicenseRef-known", "extractedText": "text"}]
                    d["packages"][0]["licenseConcluded"] = license
                self.assertFinds(change, *([(expected, "violation", "/packages/0/licenseConcluded", license)] if expected else []))

    def test_the_identifiers_of_an_spdx_2_package_have_their_syntax(self):
        for kind, locator, expected in (("purl", "pkg:npm/a@1", None), ("purl", "npm/a", "package-url"), ("cpe23Type", "cpe:2.3:a:b:c:1:*:*:*:*:*:*:*", None),
                                        ("cpe23Type", "cpe:/a:b:c", "cpe"), ("cpe22Type", "cpe:/a:b:c", None), ("other", "npm/a", None)):
            with self.subTest(kind, locator=locator):
                change = lambda d: d["packages"][0].update(externalRefs=[{"referenceCategory": "OTHER", "referenceType": kind, "referenceLocator": locator}])
                self.assertFinds(change, *([(expected, "violation", "/packages/0/externalRefs/0/referenceLocator", locator)] if expected else []))

    def test_the_checksums_of_spdx_2_give_warnings(self):
        def change(d):
            d["files"].append({"SPDXID": "SPDXRef-F", "fileName": "f", "checksums": [{"algorithm": "SHA256", "checksumValue": "ab"}, {"algorithm": "SHA3-256", "checksumValue": "a" * 64}]})
        n = len(SPDX2["files"])
        self.assertFinds(change, ("checksum-length", "warning", f"/files/{n}/checksums/0/checksumValue", "ab"), ("file-checksum", "warning", f"/files/{n}", "f"))
        self.assertEqual(validate("json", changed(SPDX2, change))[0].returncode, 0)

    def test_a_result_has_the_line_and_the_column_of_its_place(self):
        text = """{"bomFormat": "CycloneDX", "specVersion": "1.6", "x\\"}{y": ["]", {"a": -1.5e3}],\r
  "components": [ {"type": "library", "name": "\u5b89\\\\\U0001f600", "purl": "bad"},\r
\t{"type": "library", "name": "n", "version": null, "purl":
"worse"}]}""".encode().decode("utf-8")
        _, found = validate("cdx", text)
        places = {r["location"]: (r["line"], r["column"]) for check in found.values() for r in check}
        lines = text.split("\n")
        for location, line, token in (("/components/0/purl", 2, '"bad"'), ("/components/1/version", 3, "null"), ("/components/1/purl", 4, '"worse"')):
            self.assertEqual(places[location], (line, lines[line - 1].index(token) + 1))
        self.assertEqual(places[""], (1, 1))

    def test_a_focus_node_has_the_place_of_its_object(self):
        def change(d):
            node(d, "SpdxDocument")["rootElement"] = ["urn:x:nowhere"]
            node(d, "software_Package")["software_packageUrl"] = "bad"
        document = changed(SPDX3, change)
        at = next(i for i, n in enumerate(document["@graph"]) if n["type"] == "software_Package")
        [r] = [r for r in validate("spdx3", document)[1]["core"] if r.get("value") == "bad"]
        self.assertEqual((r["location"], r["line"]), (f"/@graph/{at}", 1))

    def test_sarif_has_the_same_results(self):
        p, found, log = validate("json", changed(SPDX2, lambda d: d["packages"][0].update(licenseDeclared="No", checksums=[{"algorithm": "MD5", "checksumValue": "ab"}])), sarif=True)
        [run] = log["runs"]
        self.assertEqual((log["version"], run["tool"]["driver"]["name"]), ("2.1.0", "bomsmith"))
        results = [(r["ruleId"], r["level"], r["locations"][0]["logicalLocations"][0]["fullyQualifiedName"], r["locations"][0]["physicalLocation"]["region"]["startColumn"]) for r in run["results"]]
        self.assertEqual(results, [(r["rule"], {"violation": "error", "warning": "warning"}[r["severity"]], r["location"], r["column"]) for r in found["core"]])
        self.assertEqual({r["id"] for r in run["tool"]["driver"]["rules"]}, {"spdx2/license-expression", "spdx2/checksum-length"})
        self.assertTrue(run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith("file:///"))

    def test_the_rules_of_cyclonedx(self):
        known = CYCLONEDX["components"][0].setdefault("bom-ref", "known")
        hash = {"alg": "SHA-256", "content": "a" * 32}
        for change, expected in (
                ({"components": [{"type": "library", "name": "n", "bom-ref": known}]}, ("duplicate-id", "violation", "/components/0/components/0/bom-ref", known)),
                ({"purl": "npm/a"}, ("package-url", "violation", "/components/0/purl", "npm/a")),
                ({"purl": "pkg:npm/a@1", "cpe": "cpe:/a:b:c"}, None),
                ({"cpe": "a:b"}, ("cpe", "violation", "/components/0/cpe", "a:b")),
                ({"licenses": [{"expression": "MIT OR LicenseRef-x"}]}, None),
                ({"licenses": [{"expression": "MIT OR"}]}, ("license-expression", "violation", "/components/0/licenses/0/expression", "MIT OR")),
                ({"evidence": {"licenses": [{"expression": "No"}]}}, ("license-expression", "violation", "/components/0/evidence/licenses/0/expression", "No")),
                ({"hashes": [hash]}, ("checksum-length", "warning", "/components/0/hashes/0/content", "a" * 32)),
                ({"hashes": [dict(hash, content="a" * 64)]}, None)):
            with self.subTest(change):
                p, found = validate("cdx", changed(CYCLONEDX, lambda d: d["components"][0].update(change)))
                results = [(r["rule"].removeprefix("cyclonedx/"), r["severity"], r["location"], r["value"]) for r in found["core"]]
                self.assertEqual((results, found["json-schema"]), ([expected] if expected else [], []))
                self.assertEqual(p.returncode, int(bool(expected) and expected[1] == "violation"))

    def test_a_cyclonedx_reference_without_a_target_is_a_warning(self):
        known = CYCLONEDX["components"][0].setdefault("bom-ref", "known")
        other_bom = "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#x"
        def change(d):
            d["dependencies"] = [{"ref": known, "dependsOn": ["a/b"]}]
            d["compositions"] = [{"aggregate": "complete", "assemblies": [known, other_bom, "gone"], "vulnerabilities": ["cve"]}]
        p, found = validate("cdx", changed(CYCLONEDX, change))
        self.assertEqual((p.returncode, sorted((r["severity"], r["location"], r["value"]) for r in found["core"])),
                         (0, [("warning", "/compositions/0/assemblies/2", "gone"), ("warning", "/compositions/0/vulnerabilities/0", "cve"), ("warning", "/dependencies/0/dependsOn/0", "a/b")]))

    def test_a_tag_value_line_that_is_not_read_is_a_violation(self):
        one_comment = TAG_VALUE.replace("DocumentComment: first\n", "")
        self.assertNotEqual(one_comment, TAG_VALUE)
        p, found = validate("tv", one_comment)
        self.assertEqual((p.returncode, found), (0, {"tag-value": [], "json-schema": [], "core": []}))
        p, found = validate("tv", one_comment + "no tag\n" + "Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-Gone\n")
        self.assertEqual((p.returncode, [r["line"] for r in found["tag-value"]]), (1, [one_comment.count("\n") + 1]))
        self.assertEqual([r["value"] for r in found["core"]], ["SPDXRef-Gone"])
        self.assertEqual([(r["severity"], r["line"]) for r in validate("tv", TAG_VALUE)[1]["tag-value"]], [("warning", 8)])

    def test_an_annotation_of_an_external_element_is_no_violation(self):
        def annotated(target):
            return TAG_VALUE + f"Annotator: Person: Ann\nAnnotationDate: 2026-01-01T00:00:00Z\nAnnotationType: OTHER\nSPDXREF: {target}\nAnnotationComment: note\n"
        for target, code in (("DocumentRef-x:SPDXRef-y", 0), ("SPDXRef-Gone", 1)):
            p, found = validate("tv", annotated(target))
            self.assertEqual(p.returncode, code, found)

    def test_the_range_of_a_snippet_can_stand_before_its_file(self):
        document = TAG_VALUE + "".join(line + "\n" for line in (
            "FileName: ./f", "SPDXID: SPDXRef-F", "FileChecksum: SHA1: " + "a" * 40,
            "SnippetSPDXID: SPDXRef-S", "SnippetByteRange: 1:2", "SnippetFromFileSPDXID: SPDXRef-F"))
        self.assertEqual(validate("tv", document)[1]["core"], [])

    def test_a_mandatory_field_that_tag_value_leaves_out_is_a_violation(self):
        for tag, name in (("DataLicense", "dataLicense"), ("DocumentName", "name"), ("DocumentNamespace", "documentNamespace"), ("SPDXVersion", "spdxVersion")):
            document = "".join(line for line in TAG_VALUE.splitlines(True) if not line.startswith(tag + ":"))
            _, found = validate("tv", document)
            self.assertEqual([(r["component"], r["message"]) for r in found["json-schema"]], [("required", f'"{name}" is a required property')])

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
