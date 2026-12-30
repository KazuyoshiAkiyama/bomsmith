#!/usr/bin/env python3
import json
import os
import pathlib
import subprocess
import tempfile
import unittest

from binary import BOMSMITH
from test_diff import CONTEXT, package, spdx2

ID = "https://example.org/vex/1"
RUN = "2026-02-01T00:00:00Z"


def run(*arguments):
    environment = {**os.environ, "SOURCE_DATE_EPOCH": "1769904000"}
    return subprocess.run([BOMSMITH, "vex", *arguments], capture_output=True, text=True, timeout=60, env=environment)


def statement(status="fixed", products=("pkg:npm/a@1.0",), name="CVE-2026-0001", **more):
    products = [p if isinstance(p, dict) else {"@id": p} for p in products]
    return {"vulnerability": {"name": name}, "products": products, "status": status, **more}


def openvex(*statements, **more):
    return {"@context": "https://openvex.dev/ns/v0.2.0", "@id": ID, "author": "Ann <ann@example.org>",
            "timestamp": "2026-01-01T09:00:00+09:00", "version": 1, "statements": list(statements), **more}


class Converted:
    def __init__(self, document, report):
        self.elements = document["@graph"]
        self.report = report
        self.by_id = {e.get("spdxId", e.get("@id")): e for e in self.elements}

    def of(self, kind):
        return [e for e in self.elements if e["type"] == kind]

    def statements(self):
        return [e for e in self.elements if "Vex" in e["type"]]


class ToSpdx3(unittest.TestCase):
    def convert(self, document, expect=0):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "in").write_text(document if isinstance(document, str) else json.dumps(document), encoding="utf-8")
            p = run("to-spdx3", CONTEXT, d / "in", d / "out", d / "report")
            self.assertEqual(p.returncode, expect, p.stderr)
            if expect:
                self.assertFalse((d / "out").exists())
                return p.stderr
            checked = subprocess.run([BOMSMITH, "validate", "spdx3", CONTEXT, d / "out", d / "checked"], capture_output=True, text=True, timeout=60)
            self.assertEqual(checked.returncode, 0, checked.stdout)
            self.assertNotIn("warnings=1", checked.stdout)
            return Converted(json.loads((d / "out").read_text(encoding="utf-8")), json.loads((d / "report").read_text(encoding="utf-8")))

    def test_the_document_says_that_it_is_no_sbom_and_who_said_what(self):
        c = self.convert(openvex(statement(), tooling="vexctl"))
        [document] = c.of("SpdxDocument")
        self.assertEqual(document["spdxId"], ID + "#document")
        self.assertEqual(document["profileConformance"], ["security"])
        self.assertIn("This is not an SBOM", document["comment"])
        self.assertEqual(document["externalRef"][0]["locator"], [ID])
        self.assertEqual(c.of("software_Sbom") + c.of("Bundle"), [])
        [vex] = c.statements()
        self.assertEqual(document["rootElement"], [vex["spdxId"]])
        names = lambda info, key: sorted(c.by_id[x]["name"] for x in info[key])
        info = lambda e: e["creationInfo"] if isinstance(e["creationInfo"], dict) else c.by_id[e["creationInfo"]]
        made, converted = info(vex), info(document)
        self.assertEqual((made["created"], converted["created"]), ("2026-01-01T00:00:00Z", RUN))
        self.assertEqual((names(made, "createdBy"), names(converted, "createdBy")), (["Ann"], ["Ann", "bomsmith"]))
        self.assertEqual(names(made, "createdUsing"), ["bomsmith", "vexctl"])
        self.assertIn(ID, made["comment"])
        [ann] = [e for e in c.of("Agent") if e["name"] == "Ann"]
        self.assertEqual(ann["externalIdentifier"][0]["identifier"], "ann@example.org")

    def test_each_status_keeps_its_texts(self):
        c = self.convert(openvex(
            statement("not_affected", justification="component_not_present", impact_statement="gone", status_notes="n", timestamp="2026-01-02T00:00:00Z", last_updated="2026-01-03T00:00:00Z"),
            statement("affected", action_statement="update", action_statement_timestamp="2026-01-04T00:00:00Z"),
            statement("fixed", action_statement="none"), statement("under_investigation", version=3, supplier="Sup")))
        no, yes, fixed, unknown = sorted(c.statements(), key=lambda e: e["spdxId"])
        self.assertEqual([e["relationshipType"] for e in (no, yes, fixed, unknown)], ["doesNotAffect", "affects", "fixedIn", "underInvestigationFor"])
        self.assertEqual([no[f"security_{k}"] for k in ("justificationType", "impactStatement", "statusNotes", "publishedTime", "modifiedTime")],
                         ["componentNotPresent", "gone", "n", "2026-01-02T00:00:00Z", "2026-01-03T00:00:00Z"])
        self.assertEqual((yes["security_actionStatement"], yes["security_actionStatementTime"]), ("update", "2026-01-04T00:00:00Z"))
        self.assertEqual(fixed["security_publishedTime"], "2026-01-01T00:00:00Z")
        self.assertIn("bomsmith:openvex:action_statement", json.dumps(fixed))
        self.assertEqual((unknown["security_vexVersion"], c.by_id[unknown["suppliedBy"]]["name"]), ("3", "Sup"))

    def test_products_become_packages_or_references(self):
        package = {"@id": "https://example.org/b", "identifiers": {"purl": "pkg:npm/%40x/b@2.0", "cpe23": "cpe:2.3:a:x:b:2.0:*:*:*:*:*:*:*"}, "hashes": {"sha-256": "a" * 64, "blake2s-256": "b" * 64}}
        c = self.convert(openvex(statement(products=["pkg:npm/a@1.0", package, "https://example.org/sbom#c"]), statement(products=["pkg:npm/a@1.0"], name="CVE-2026-0002")))
        a, b = sorted(c.of("software_Package"), key=lambda e: e["name"])
        self.assertEqual((a["name"], a["software_packageVersion"], a["software_packageUrl"]), ("a", "1.0", "pkg:npm/a@1.0"))
        self.assertEqual((b["spdxId"], b["name"], b["software_packageVersion"]), (package["@id"], "b", "2.0"))
        self.assertEqual([(h["algorithm"], h["hashValue"]) for h in b["verifiedUsing"]], [("sha256", "a" * 64)])
        self.assertIn("blake2s-256", json.dumps(b["extension"]))
        self.assertEqual([w["pattern"] for w in c.report["warnings"]], ["openvex/unsupported-hash"])
        self.assertEqual([i["externalSpdxId"] for i in c.of("SpdxDocument")[0]["import"]], ["https://example.org/sbom#c"])

    def test_one_statement_for_each_part_of_a_product(self):
        product = lambda name, *parts: {"@id": name, "subcomponents": [{"@id": p} for p in parts]}
        c = self.convert(openvex(statement(products=[product("pkg:npm/a@1.0", "pkg:npm/x@1", "pkg:npm/y@1"), product("pkg:npm/b@1.0", "pkg:npm/x@1")])))
        name = lambda iri: c.by_id[iri]["name"]
        found = {name(e["security_assessedElement"]): sorted(map(name, e["to"])) for e in c.statements()}
        self.assertEqual(found, {"x": ["a", "b"], "y": ["a"]})

    def test_one_vulnerability_for_each_name(self):
        first = statement()
        first["vulnerability"].update({"@id": "https://example.org/v", "aliases": ["GHSA-1"], "description": "d"})
        second = statement("under_investigation", ["pkg:npm/b@1"])
        second["vulnerability"]["description"] = "other"
        c = self.convert(openvex(first, second))
        [v] = c.of("security_Vulnerability")
        self.assertEqual((v["spdxId"], v["description"]), ("https://example.org/v", "d"))
        self.assertEqual({(i["externalIdentifierType"], i["identifier"]) for i in v["externalIdentifier"]}, {("cve", "CVE-2026-0001"), ("securityOther", "GHSA-1")})
        self.assertEqual([(loss["location"], loss["detail"]) for loss in c.report["losses"]], [("/statements/1/vulnerability/description", "other")])

    def test_two_statements_with_one_id_stay_two(self):
        c = self.convert(openvex(statement(**{"@id": "https://example.org/s"}), statement("under_investigation", ["pkg:npm/b@1"], **{"@id": "https://example.org/s"})))
        self.assertEqual(sorted(e["relationshipType"] for e in c.statements()), ["fixedIn", "underInvestigationFor"])
        self.assertEqual([w["pattern"] for w in c.report["warnings"]], ["openvex/id-used-twice"])

    def test_a_document_id_without_a_place_for_parts(self):
        for name in ("vex-1", "https://example.org/a#b"):
            c = self.convert(openvex(statement(), **{"@id": name}))
            self.assertTrue(c.of("SpdxDocument")[0]["spdxId"].startswith("urn:bomsmith:openvex:"))
            self.assertEqual(c.of("SpdxDocument")[0]["externalRef"][0]["locator"], [name])

    def test_an_unknown_field_is_a_loss(self):
        c = self.convert(openvex(statement(severity="high")))
        self.assertEqual([(loss["location"], loss["detail"]) for loss in c.report["losses"]], [("/statements/0/severity", '"high"')])

    def test_what_cannot_be_read_is_an_error_with_its_place(self):
        no_name = statement()
        no_name["vulnerability"] = {}
        for document, message in (
                (openvex(statement(products=[])), "/statements/0: no product"),
                (openvex(statement(), statement("safe")), '/statements/1: the status "safe" is unknown'),
                (openvex(no_name), "the vulnerability has no name"),
                (openvex(statement(products=[{}])), "/statements/0/products/0: the component has no @id"),
                (openvex(statement(timestamp="soon")), "/statements/0: timestamp"),
                (openvex(), "no statement"),
                (openvex(statement(), **{"@context": "https://openvex.dev/ns/v0.0.1"}), "OpenVEX 0.2"),
                ("{", "in: "), ({"a": 1}, "neither OpenVEX")):
            self.assertIn(message, self.convert(document, expect=2))


class Merge(unittest.TestCase):
    def merge(self, vex, vex_first=False):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "in").write_text(json.dumps(vex), encoding="utf-8")
            self.assertEqual(run("to-spdx3", CONTEXT, d / "in", d / "vex", d / "report").returncode, 0)
            (d / "spdx2").write_text(json.dumps(spdx2(package("a", "1.0", "pkg:npm/a@1.0"), package("app", "1"))), encoding="utf-8")
            converted = subprocess.run([BOMSMITH, "convert", "json", CONTEXT, d / "spdx2", d / "sbom", d / "report"], capture_output=True, timeout=60)
            self.assertEqual(converted.returncode, 0)
            sbom = json.loads((d / "sbom").read_text(encoding="utf-8"))
            [document] = [e for e in sbom["@graph"] if e["type"] == "SpdxDocument"]
            document["profileConformance"] = ["core", "software"]
            (d / "sbom").write_text(json.dumps(sbom), encoding="utf-8")
            inputs = [d / "sbom", d / "vex"]
            p = subprocess.run([BOMSMITH, "merge", CONTEXT, d / "out", d / "report", *(reversed(inputs) if vex_first else inputs)], capture_output=True, text=True, timeout=60)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            read = lambda name: json.loads((d / name).read_text(encoding="utf-8"))
            return Converted(read("out"), read("report")), p.stdout

    def test_the_statements_join_the_component_and_the_sbom_stays_an_sbom(self):
        for vex_first in (False, True):
            c, printed = self.merge(openvex(statement(products=["pkg:npm/a@1.0"])), vex_first)
            [a] = [e for e in c.of("software_Package") if e["name"] == "a"]
            [vex] = c.statements()
            self.assertEqual(vex["to"], [a["spdxId"]])
            self.assertEqual(sorted(c.of("SpdxDocument")[0]["profileConformance"]), ["core", "software"])
            self.assertNotIn(vex["spdxId"], c.of("software_Sbom")[0].get("rootElement", []))
            info = vex["creationInfo"]
            info = c.by_id[info] if isinstance(info, str) else info
            self.assertIn(ID, info["comment"])
            self.assertEqual(c.report["onlyInVex"], [])
            self.assertNotIn("warning", printed)

    def test_a_product_that_no_sbom_has_is_added_with_a_warning(self):
        for vex_first in (False, True):
            c, printed = self.merge(openvex(statement(products=["pkg:npm/new@3"])), vex_first)
            self.assertIn("new", [e["name"] for e in c.of("software_Package")])
            self.assertEqual(c.report["onlyInVex"], ["new 3"])
            self.assertIn("warning: only a VEX document has new 3", printed)


class Validate(unittest.TestCase):
    def validate(self, document, expect):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "in").write_text(json.dumps(document, indent=1), encoding="utf-8")
            p = run("validate", CONTEXT, d / "in", d / "report", "--sarif", d / "sarif")
            self.assertEqual(p.returncode, expect, p.stdout + p.stderr)
            if expect < 2:
                self.assertEqual(json.loads((d / "sarif").read_text())["version"], "2.1.0")
                return json.loads((d / "report").read_text())["checks"]
            return p.stderr

    def test_only_the_schema_of_the_format_that_the_content_has(self):
        [check] = self.validate(openvex(statement()), 0)
        self.assertEqual(check["results"], [])
        [check] = self.validate({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                                 "dependencies": [{"ref": "missing"}]}, 0)
        self.assertEqual(check["results"], [])

    def test_a_violation_has_its_line(self):
        [check] = self.validate(openvex(statement(), statement("affected")), 1)
        self.assertTrue(all(r["location"].startswith("/statements/1") and r["line"] > 1 for r in check["results"]))

    def test_a_file_with_the_marks_of_two_formats_is_an_error(self):
        self.assertIn("more than one format", self.validate({**openvex(statement()), "bomFormat": "CycloneDX"}, 2))


if __name__ == "__main__":
    unittest.main()
