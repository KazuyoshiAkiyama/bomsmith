#!/usr/bin/env python3
import itertools
import json
import os
import pathlib
import pty
import re
import subprocess
import tempfile
import unittest
from unittest import mock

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

    def test_one_id_for_two_products_gives_two_packages(self):
        one, other = ({"@id": "https://example.org/p", "identifiers": {"cpe23": f"cpe:2.3:a:x:{name}:1:*:*:*:*:*:*:*"}} for name in "ab")
        c = self.convert(openvex(statement(products=[one]), statement("affected", [other], action_statement="u"), statement("under_investigation", [other], name="CVE-2026-0002")))
        self.assertEqual([len(p["externalIdentifier"]) for p in c.of("software_Package")], [1, 1])
        self.assertEqual([w["pattern"] for w in c.report["warnings"]], ["openvex/id-used-twice"])

    def test_ids_of_other_things_are_not_taken_again(self):
        own = "https://example.org/x"
        for first, second in [({"@id": own}, {}), ({}, {"@id": own}), ({}, {"@id": f"{ID}#author"}), ({}, {"@id": f"{ID}#document"})]:
            c = self.convert(openvex(statement(products=[{"@id": own}], **first), statement("fixed", **second)))
            for node in c.elements:
                self.assertIsInstance(node["type"], str, node)
            [package] = [p for p in c.of("software_Package") if p["spdxId"] == own] or [None]
            self.assertIsNone(package)
            self.assertEqual([w["pattern"] for w in c.report["warnings"]], ["openvex/id-used-twice"])

    def test_the_parts_of_a_statement_do_not_share_an_id(self):
        two = [{"@id": "pkg:npm/a@1", "subcomponents": [{"@id": "pkg:npm/p@1"}, {"@id": "pkg:npm/q@1"}]}]
        c = self.convert(openvex(statement(**{"@id": "https://example.org/x-1"}), statement(name="CVE-2026-0002", **{"@id": "https://example.org/x-2"}),
                                 statement("fixed", two, **{"@id": "https://example.org/x"})))
        self.assertEqual(len(c.statements()), 4)

    def test_one_package_url_is_one_package(self):
        purl = "pkg:npm/web@2.1.0"
        c = self.convert(openvex(statement(products=[{"@id": purl}]), statement("fixed", [{"@id": purl, "identifiers": {"purl": purl}, "hashes": {"sha1": "a" * 40}}], name="CVE-2026-0002")))
        [package] = c.of("software_Package")
        self.assertEqual(package["verifiedUsing"][0]["hashValue"], "a" * 40)

    def test_an_invalid_identifier_is_kept_beside_the_model(self):
        c = self.convert(openvex(statement(products=[{"@id": "https://example.org/p", "identifiers": {"cpe23": "nonsense"}}, {"@id": "pkg:a"}])))
        self.assertEqual([w["pattern"] for w in c.report["warnings"]], ["openvex/invalid-identifier"])
        self.assertIn("nonsense", json.dumps(c.of("software_Package")))

    def test_a_status_without_its_reason_is_an_error(self):
        self.assertIn("/statements/0: the status \"affected\" needs an action_statement", self.convert(openvex(statement("affected")), expect=2))
        self.assertIn("/statements/0: the status \"not_affected\" needs", self.convert(openvex(statement("not_affected")), expect=2))

    def test_a_part_of_a_part_is_a_loss(self):
        part = {"@id": "pkg:npm/p@1", "subcomponents": [{"@id": "pkg:npm/deep@1"}]}
        c = self.convert(openvex(statement(products=[{"@id": "pkg:npm/a@1", "subcomponents": [part]}])))
        self.assertEqual([loss["location"] for loss in c.report["losses"]], ["/statements/0/products/0/subcomponents/0/subcomponents/0"])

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


ACME = pathlib.Path(__file__).parent.parent / "tests/regression/files/bomsmith-fmt-csaf/acme.csaf.json"


class FromCsaf(unittest.TestCase):
    convert = ToSpdx3.convert

    def acme(self, change=lambda of: None):
        document = json.loads(ACME.read_text(encoding="utf-8"))
        change(document)
        return document

    def kept(self, element):
        return {p["extension_cdxPropName"]: p.get("extension_cdxPropValue") for e in element.get("extension", []) for p in e["extension_cdxProperty"]}

    def test_the_document_and_its_publisher(self):
        c = self.convert(self.acme())
        [document] = c.of("SpdxDocument")
        base = "https://psirt.acme.example/csaf/6e0c25f8d71f2a1b/acme-vex-2026-0007.json"
        self.assertEqual((document["spdxId"], document["name"]), (base + "#document", "Acme Router VEX"))
        self.assertEqual(document["externalRef"][0]["locator"], [base])
        self.assertEqual((document["profileConformance"], c.of("software_Sbom")), (["security"], []))
        self.assertIn("Acme PSIRT", [e["name"] for e in c.of("Organization")])
        self.assertIn("acme-vex-tool 0.3", [e["name"] for e in c.of("Tool")])
        self.assertEqual(json.loads(self.kept(document)["bomsmith:csaf:document"]), self.acme()["document"])

    def test_products_have_the_values_of_their_branches(self):
        c = self.convert(self.acme())
        packages = {e["name"] + " " + e["software_packageVersion"]: e for e in c.of("software_Package")}
        self.assertEqual(sorted(packages), ["Router 2.0", "Router 2.1", "openssl 3.0.15"])
        openssl = packages["openssl 3.0.15"]
        self.assertEqual(openssl["software_packageUrl"], "pkg:generic/openssl@3.0.15")
        self.assertEqual(openssl["verifiedUsing"][0]["comment"], "libssl.so.3")
        self.assertEqual(c.by_id[openssl["suppliedBy"]]["name"], "OpenSSL Project")
        self.assertEqual(self.kept(openssl)["bomsmith:csaf:relationship_id"], "ROUTER-2.0:OPENSSL")
        self.assertEqual(packages["Router 2.0"]["externalIdentifier"][0]["externalIdentifierType"], "cpe23")

    def test_each_product_of_a_list_gets_a_statement(self):
        c = self.convert(self.acme())
        name = lambda id: c.by_id[id]["name"] + " " + c.by_id[id]["software_packageVersion"]
        rows = {(c.by_id[s["from"]]["name"], s["relationshipType"], name(s["to"][0])): s for s in c.statements()}
        self.assertEqual(sorted(rows), [
            ("CVE-2026-1111", "affects", "Router 2.0"), ("CVE-2026-1111", "fixedIn", "Router 2.1"),
            ("CVE-2026-2222", "doesNotAffect", "Router 2.0"), ("CVE-2026-2222", "doesNotAffect", "Router 2.1"),
            ("CVE-2026-2222", "underInvestigationFor", "openssl 3.0.15")])
        affected = rows["CVE-2026-1111", "affects", "Router 2.0"]
        self.assertEqual(name(affected["security_assessedElement"]), "openssl 3.0.15")
        self.assertEqual(affected["security_actionStatement"], "vendor_fix: Upgrade to Acme Router 2.1.")
        self.assertEqual((affected["security_vexVersion"], affected["security_publishedTime"], affected["security_modifiedTime"]), ("2", "2026-11-01T00:00:00Z", "2026-11-02T00:00:00Z"))
        with_flag, without = (rows["CVE-2026-2222", "doesNotAffect", f"Router 2.{n}"] for n in (0, 1))
        self.assertEqual(with_flag["security_justificationType"], "componentNotPresent")
        self.assertNotIn("security_justificationType", without)
        self.assertEqual(without["security_impactStatement"], "The web interface is disabled at build time.")
        [score] = c.of("security_CvssV3VulnAssessmentRelationship")
        self.assertEqual((float(score["security_score"]), score["security_severity"], name(score["to"][0])), (9.8, "critical", "Router 2.0"))
        self.assertEqual(c.report["losses"], [])

    def test_a_list_that_spdx_does_not_have(self):
        def change(of):
            of["vulnerabilities"][0]["product_status"] = {"first_fixed": ["ROUTER-2.1"], "recommended": ["ROUTER-2.1", "ROUTER-2.0"], "fixed": ["ROUTER-2.1"]}
            del of["vulnerabilities"][0]["remediations"], of["vulnerabilities"][0]["scores"]
        c = self.convert(self.acme(change))
        fixed = [s for s in c.statements() if s["relationshipType"] == "fixedIn"]
        self.assertEqual(sorted(s.get("security_statusNotes", "") for s in fixed), ["", "CSAF product status: recommended"])
        self.assertEqual([loss["pattern"] for loss in c.report["losses"]], ["csaf-to-spdx3/second-list"] * 2)

    def test_a_reason_that_no_statement_has_is_a_loss(self):
        def change(of):
            of["vulnerabilities"][1]["flags"][0].update(date="2026-11-01T00:00:00Z", product_ids=["ROUTER-2.0", "OPENSSL-3.0.15"])
            of["vulnerabilities"][1]["flags"].append({"label": "vulnerable_code_not_present", "product_ids": ["ROUTER-2.0"]})
            of["vulnerabilities"][0]["scores"][0]["cvss_v3"]["temporalScore"] = 9.1
            of["x"] = 1
        patterns = [loss["pattern"] for loss in self.convert(self.acme(change)).report["losses"]]
        self.assertEqual(sorted(patterns), [f"csaf-to-spdx3/{p}" for p in ("date-of-flag", "second-flag", "unknown-field", "unsupported", "unused-reason")])

    def test_what_cannot_be_read_is_an_error_with_its_place(self):
        vulnerability = lambda n, **more: lambda of: of["vulnerabilities"][n].update(more)
        def nested(of):
            of["product_tree"]["relationships"].append({"category": "installed_on", "product_reference": "ROUTER-2.0:OPENSSL", "relates_to_product_reference": "ROUTER-2.1",
                                                        "full_product_name": {"name": "x", "product_id": "X"}})
        for change, message in [
            (lambda of: of["document"].update(csaf_version="2.1"), "csaf_version"),
            (vulnerability(0, product_status={"fixed": ["NONE"]}), '/vulnerabilities/0/product_status/fixed: the product tree has no product "NONE"'),
            (vulnerability(0, product_status={"mended": ["ROUTER-2.1"]}), "/product_status/mended: the list is unknown"),
            (vulnerability(0, product_status={"fixed": "ROUTER-2.1"}), "/product_status/fixed: expected an array"),
            (lambda of: of["vulnerabilities"][0]["scores"][0]["cvss_v3"].update(baseScore="9.8"), "/scores/0/cvss_v3: expected a number as baseScore"),
            (vulnerability(0, remediations=[]), "an affected product needs a remediation"),
            (vulnerability(1, flags=[], threats=[]), "a product that is not affected needs a flag"),
            (vulnerability(1, flags=[{"label": "safe", "product_ids": ["ROUTER-2.0"]}]), '/flags/0: the label "safe" is unknown'),
            (vulnerability(1, threats=[{"category": "impact", "details": "x", "group_ids": ["G"]}]), 'no product group "G"'),
            (lambda of: of["product_tree"].update(full_product_names=[{"name": "x", "product_id": "ROUTER-2.0"}]), 'the product id "ROUTER-2.0" occurs twice'),
            (nested, "a part of a part"),
        ]:
            with self.subTest(message):
                self.assertIn(message, self.convert(self.acme(change), expect=2))

    def test_an_identifier_that_ends_like_a_number_is_no_other_vulnerability(self):
        def change(of):
            [first, *_] = of["vulnerabilities"]
            entry = {"notes": first["notes"], "product_status": {"fixed": ["ROUTER-2.1"]}}
            of["vulnerabilities"] = [{**entry, "ids": [{"system_name": "Acme", "text": text}]} for text in ("BUG-1", "BUG-1-3", "BUG-1")]
        names = [e["name"] for e in self.convert(self.acme(change)).of("security_Vulnerability")]
        self.assertEqual(sorted(names), ["BUG-1", "BUG-1", "BUG-1-3"])

    def test_a_value_that_spdx_has_no_place_for_is_a_loss(self):
        def change(of):
            affected, other = of["vulnerabilities"]
            [score] = affected["scores"]
            score["cvss_v3"].update(exploitCodeMaturity="PROOF_OF_CONCEPT", attackVector="NETWORK", x="CVSSX")
            affected["scores"] += [{"products": ["ROUTER-2.0"], "cvss_v4": {"baseScore": 9}}, {"products": [], "cvss_v3": score["cvss_v3"]}]
            other["flags"][0]["x"] = "FLAGX"
            other["threats"] = [{"category": "impact", "details": day, "date": f"2024-03-0{day}T00:00:00Z", "product_ids": ["ROUTER-2.1"], "x": "THREATX"} for day in "12"]
        losses = {(loss["location"].removeprefix("/vulnerabilities/"), loss["detail"]) for loss in self.convert(self.acme(change)).report["losses"]}
        self.assertEqual(losses, {
            ("0/scores/0/cvss_v3/exploitCodeMaturity", '"PROOF_OF_CONCEPT"'), ("0/scores/0/cvss_v3/x", '"CVSSX"'), ("0/scores/1/cvss_v4", '{"baseScore":9}'),
            ("0/scores/2", "a score that names no product"), ("1/flags/0/x", '"FLAGX"'), ("1/threats/0/x", '"THREATX"'), ("1/threats/1/x", '"THREATX"'),
            ("1/threats/0", "2024-03-01T00:00:00Z: a later impact is for ROUTER-2.1")})

    def test_a_branch_below_a_branch_of_its_category(self):
        def change(of):
            tree = of["product_tree"]
            tree["branches"] = [{"category": "vendor", "name": "Outer", "branches": tree["branches"]}]
        packages = self.convert(self.acme(change)).of("software_Package")
        self.assertEqual({self.kept(e)["bomsmith:csaf:branch:vendor"] for e in packages}, {"Outer"})

    def test_a_product_that_is_named_twice_has_one_text(self):
        def change(of):
            of["product_tree"]["product_groups"].append({"group_id": "G", "product_ids": ["ROUTER-2.1", "ROUTER-2.0"]})
            of["vulnerabilities"][1]["threats"][0].update(group_ids=["G"], product_ids=["ROUTER-2.1"])
        impacts = {s.get("security_impactStatement") for s in self.convert(self.acme(change)).statements()}
        self.assertEqual(impacts, {None, "The web interface is disabled at build time."})

    def test_two_documents_can_give_one_product_different_ids(self):
        def change(of):
            text = json.dumps(of).replace("ROUTER-2", "R-2").replace("OPENSSL-3", "O-3").replace("CVE-2026-", "CVE-2025-").replace("acme-vex-2026", "acme-vex-2025").replace("ACME-VEX-2026", "ACME-VEX-2025")
            of.update(json.loads(text))
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            for name, document in [("a", self.acme()), ("b", self.acme(change))]:
                (d / name).write_text(json.dumps(document), encoding="utf-8")
                self.assertEqual(run("to-spdx3", CONTEXT, d / name, d / f"{name}3", d / "report").returncode, 0)
            merged = subprocess.run([BOMSMITH, "merge", CONTEXT, d / "out", d / "report", d / "a3", d / "b3"], capture_output=True, text=True, timeout=60)
            self.assertEqual(merged.returncode, 0, merged.stdout + merged.stderr)

    def test_openvex_reports_what_only_csaf_has(self):
        def change(of):
            of["vulnerabilities"][0]["notes"].append({"category": "faq", "text": "FAQTEXT"})
            of["vulnerabilities"][0]["remediations"][0]["url"] = "https://remedy.example"
            of["vulnerabilities"][0]["references"] = [{"summary": "x", "url": "https://reference.example"}]
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "a").write_text(json.dumps(self.acme(change)), encoding="utf-8")
            p = run("merge", CONTEXT, d / "out", d / "report", "--to", "openvex", d / "a", d / "a")
            self.assertEqual(p.returncode, 0, p.stderr)
            report = (d / "report").read_text(encoding="utf-8")
        for lost in ("FAQTEXT", "https://remedy.example", "externalRef: https://reference.example"):
            self.assertIn(lost, report)

    def test_another_category_is_ignored_with_a_warning(self):
        advisory = self.acme(lambda of: of["document"].update(category="csaf_security_advisory"))
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "advisory").write_text(json.dumps(advisory), encoding="utf-8")
            (d / "a").write_text(json.dumps(openvex(statement())), encoding="utf-8")
            (d / "b").write_text(json.dumps(self.acme()), encoding="utf-8")
            alone = run("to-spdx3", CONTEXT, d / "advisory", d / "out", d / "report")
            self.assertEqual((alone.returncode, (d / "out").exists()), (2, False))
            merged = run("merge", CONTEXT, d / "out", d / "report", "--to", "spdx3", d / "a", d / "advisory", d / "b")
            self.assertEqual(merged.returncode, 0, merged.stderr)
            names = {e.get("name") for e in json.loads((d / "out").read_text(encoding="utf-8"))["@graph"]}
            self.assertLessEqual({"a", "Router"}, names)
            for p in (alone, merged):
                self.assertIn("warning", p.stderr)
                self.assertIn("csaf_security_advisory", p.stderr)

    def test_the_schema_is_checked_and_nothing_else(self):
        contradiction = self.acme(lambda of: of["vulnerabilities"][0]["product_status"].update(known_not_affected=["ROUTER-2.1"]))
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            for document, expect in [(contradiction, 0), (self.acme(lambda of: of["document"].pop("title")), 1),
                                     (self.acme(lambda of: of["vulnerabilities"][0]["scores"][0]["cvss_v3"].update(baseScore=11)), 1)]:
                (d / "in").write_text(json.dumps(document), encoding="utf-8")
                p = run("validate", CONTEXT, d / "in", d / "report")
                self.assertEqual(p.returncode, expect, p.stdout + p.stderr)
                self.assertIn("section 6 of CSAF 2.0", (d / "report").read_text(encoding="utf-8"))


CSAF_OPTIONS = {
    "--publisher-name": "Acme PSIRT", "--publisher-namespace": "https://acme.example", "--publisher-category": "vendor", "--title": "VEX of a",
    "--tracking-id": "ACME-1", "--tracking-status": "final", "--revision-summary": "Initial version", "--default-note": "See the CVE record."}


class ToCsaf(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.d = pathlib.Path(directory.name)

    def graph(self, document, name="graph"):
        (self.d / "in").write_text(json.dumps(document), encoding="utf-8")
        self.assertEqual(run("to-spdx3", CONTEXT, self.d / "in", self.d / name, self.d / "report").returncode, 0)
        return self.d / name

    def arguments(self, document, options, output="acme-1.json"):
        return ["extract", CONTEXT, self.graph(document), self.d / "report", "--csaf", self.d / output, *(part for option in options.items() for part in option)]

    def write(self, document, options=CSAF_OPTIONS, expect=0, more=()):
        p = run(*self.arguments(document, options), *more)
        self.assertEqual(p.returncode, expect, p.stderr)
        if expect:
            self.assertFalse((self.d / "acme-1.json").exists())
            return p.stderr
        self.assertEqual(run("validate", CONTEXT, self.d / "acme-1.json", self.d / "checked").returncode, 0)
        self.report = json.loads((self.d / "report").read_text(encoding="utf-8"))["csaf"]
        return json.loads((self.d / "acme-1.json").read_text(encoding="utf-8"))

    def test_what_csaf_does_not_carry_is_the_only_change_of_a_round_trip(self):
        text = ACME.read_text(encoding="utf-8").replace("2026-11-0", "2026-01-0")
        written = self.write(json.loads(text), {"--revision-summary": "Again"})
        expected = json.loads(re.sub(r'"group_ids": \[\s*"ALL-ROUTERS"\s*\]', '"product_ids": ["ROUTER-2.0", "ROUTER-2.1"]', text))
        del expected["product_tree"]["product_groups"], expected["document"]["tracking"]
        tracking = written["document"].pop("tracking")
        self.assertEqual(written, expected)
        self.assertEqual(self.report["losses"], [])
        self.assertEqual((tracking["version"], tracking["revision_history"][-1]), ("3", {"date": "2026-02-01T00:00:00Z", "number": "3", "summary": "Again"}))

    def test_the_statuses_and_their_reasons(self):
        written = self.write(openvex(
            statement("not_affected", ["pkg:npm/a@1.0", "pkg:npm/b@1.0"], justification="component_not_present", impact_statement="It is not there."),
            statement("affected", name="CVE-2026-0002", action_statement="Update to 1.1."),
            statement("fixed", name="GHSA-aaaa-bbbb-cccc"), statement("under_investigation", name="CVE-2026-0003")))
        ids = {name["name"]: name["branches"][0]["product"]["product_id"] for name in written["product_tree"]["branches"]}
        by_name = {v.get("cve") or v["ids"][0]["text"]: v for v in written["vulnerabilities"]}
        first = by_name["CVE-2026-0001"]
        both = [ids["a"], ids["b"]]
        self.assertEqual(first["product_status"], {"known_not_affected": both})
        self.assertEqual(first["flags"], [{"label": "component_not_present", "product_ids": both}])
        self.assertEqual([(t["category"], t["details"], t["product_ids"]) for t in first["threats"]], [("impact", "It is not there.", both)])
        [remediation] = by_name["CVE-2026-0002"]["remediations"]
        self.assertEqual((remediation["category"], remediation["details"], remediation["product_ids"]), ("mitigation", "Update to 1.1.", [ids["a"]]))
        self.assertEqual(by_name["GHSA-aaaa-bbbb-cccc"]["ids"], [{"system_name": "GHSA", "text": "GHSA-aaaa-bbbb-cccc"}])
        self.assertEqual({k: v["product_status"] for k, v in by_name.items()}["CVE-2026-0003"], {"under_investigation": [ids["a"]]})
        self.assertIn("Ann", " ".join(w["detail"] for w in self.report["warnings"] if w["pattern"] == "spdx3-to-csaf/authors"))

    def test_a_part_becomes_a_relationship(self):
        written = self.write(openvex(statement(products=[{"@id": "pkg:npm/a@1.0", "subcomponents": [{"@id": "pkg:npm/b@2.0"}]}])))
        [relationship] = written["product_tree"]["relationships"]
        names = {b["product"]["product_id"]: b["product"]["name"] for name in written["product_tree"]["branches"] for b in name["branches"]}
        self.assertEqual([names[relationship[end]] for end in ("product_reference", "relates_to_product_reference")], ["b 2.0", "a 1.0"])
        self.assertEqual(written["vulnerabilities"][0]["product_status"]["fixed"], [relationship["full_product_name"]["product_id"]])

    def test_absent_values_are_listed_without_a_terminal(self):
        message = self.write(openvex(statement()), {"--title": "x"}, expect=2)
        self.assertEqual({option for option in CSAF_OPTIONS if option in message}, set(CSAF_OPTIONS) - {"--title"})

    def test_a_terminal_is_asked_and_the_answers_are_shown_as_options(self):
        arguments = [str(part) for part in self.arguments(openvex(statement(), statement(name="CVE-2026-0002")), {"--title": "x"})]
        controller, terminal = pty.openpty()
        answers = ["Acme's PSIRT", "no IRI", "https://acme.example", "", "ACME-1", "", "", "Same note"]
        os.write(controller, "".join(answer + "\n" for answer in answers).encode())
        environment = {**os.environ, "SOURCE_DATE_EPOCH": "1769904000"}
        p = subprocess.run([BOMSMITH, "vex", *arguments], stdin=terminal, stderr=terminal, stdout=subprocess.PIPE, text=True, timeout=60, env=environment)
        os.close(terminal)
        shown = b""
        try:
            while part := os.read(controller, 65536):
                shown += part
        except OSError:
            pass
        os.close(controller)
        shown = shown.decode()
        self.assertEqual(p.returncode, 0, shown)
        first = (self.d / "acme-1.json").read_text(encoding="utf-8")
        document = json.loads(first)
        self.assertEqual(document["document"]["publisher"], {"category": "vendor", "name": "Acme's PSIRT", "namespace": "https://acme.example"})
        self.assertEqual([v["notes"][0]["text"] for v in document["vulnerabilities"]], ["Same note"] * 2)
        self.assertIn("--publisher-namespace needs an IRI", shown)
        [options] = [line.strip() for line in shown.splitlines() if line.strip().startswith("--publisher-name '")]
        again = subprocess.run(["sh", "-c", 'program=$0; "$program" "$@" ' + options, BOMSMITH, "vex", *arguments], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, env=environment)
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual((self.d / "acme-1.json").read_text(encoding="utf-8"), first)

    def test_a_note_for_one_vulnerability(self):
        options = {**CSAF_OPTIONS, "--note": "CVE-2026-0002=Only this one."}
        written = self.write(openvex(statement(), statement(name="CVE-2026-0002")), options)
        notes = {v["cve"]: v["notes"][0]["text"] for v in written["vulnerabilities"]}
        self.assertEqual(notes, {"CVE-2026-0001": "See the CVE record.", "CVE-2026-0002": "Only this one."})
        self.assertIn("CVE-2026-0009", self.write_again(openvex(statement()), {**CSAF_OPTIONS, "--note": "CVE-2026-0009=x"}))

    def write_again(self, document, options):
        (self.d / "acme-1.json").unlink()
        return self.write(document, options, expect=2)

    def test_the_previous_document_gives_its_values_and_history(self):
        self.write(openvex(statement()))
        previous = self.d / "previous"
        (self.d / "acme-1.json").rename(previous)
        written = self.write(openvex(statement(), statement(name="CVE-2026-0002")), {"--previous": previous, "--revision-summary": "One more", "--default-note": "x"})
        tracking = written["document"]["tracking"]
        self.assertEqual((written["document"]["title"], tracking["id"], tracking["version"]), ("VEX of a", "ACME-1", "2"))
        self.assertEqual([entry["summary"] for entry in tracking["revision_history"]], ["Initial version", "One more"])
        message = self.write_again(openvex(statement()), {"--previous": previous, "--revision-summary": "x", "--default-note": "x", "--tracking-id": "OTHER"})
        self.assertIn("--tracking-id", message)

    def test_a_statement_that_csaf_cannot_have_stops_the_command(self):
        self.assertIn("vex merge", self.write(openvex(statement("fixed"), statement("under_investigation")), expect=2))
        arguments = self.arguments(openvex(statement("affected", action_statement="Update.")), CSAF_OPTIONS)
        graph = json.loads(arguments[2].read_text(encoding="utf-8"))
        for element in graph["@graph"]:
            element.pop("security_actionStatement", None)
        arguments[2].write_text(json.dumps(graph), encoding="utf-8")
        p = run(*arguments)
        self.assertEqual((p.returncode, (self.d / "acme-1.json").exists()), (2, False))
        self.assertIn("an action statement for affects", p.stderr)
        self.assertIn("CVE-2026-0001", p.stderr)

    def test_a_file_name_that_is_not_the_one_of_csaf(self):
        p = run(*self.arguments(openvex(statement()), CSAF_OPTIONS, "other.json"))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("acme-1.json", (self.d / "report").read_text(encoding="utf-8"))

    def test_both_formats_and_the_options_that_do_not_fit(self):
        self.write(openvex(statement()), more=("--openvex", self.d / "openvex"))
        self.assertTrue((self.d / "openvex").exists())
        for arguments in (["--openvex", self.d / "o", "--title", "x"], ["--title", "x"], [], ["--csaf", self.d / "c", "--titel", "x"]):
            with self.subTest(arguments):
                p = run("extract", CONTEXT, self.d / "graph", self.d / "report", *arguments)
                self.assertEqual((p.returncode, "vex extract CONTEXT" in p.stderr), (2, True))

    def test_merge_writes_csaf(self):
        for name, document in [("a", openvex(statement())), ("b", json.loads(ACME.read_text(encoding="utf-8")))]:
            (self.d / name).write_text(json.dumps(document), encoding="utf-8")
        options = [part for option in CSAF_OPTIONS.items() for part in option]
        p = run("merge", CONTEXT, self.d / "acme-1.json", self.d / "report", "--to", "csaf", *options, self.d / "a", self.d / "b")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(run("validate", CONTEXT, self.d / "acme-1.json", self.d / "checked").returncode, 0)
        written = json.loads((self.d / "acme-1.json").read_text(encoding="utf-8"))
        self.assertEqual({v["cve"] for v in written["vulnerabilities"]}, {"CVE-2026-0001", "CVE-2026-1111", "CVE-2026-2222"})
        self.assertEqual((written["document"]["title"], written["document"]["tracking"]["version"]), ("VEX of a", "1"))
        wrong = run("merge", CONTEXT, self.d / "o", self.d / "report", "--to", "openvex", *options, self.d / "a", self.d / "b")
        self.assertEqual(wrong.returncode, 2)

    def csaf(self, products, *vulnerabilities):
        """A CSAF document whose products are Package URLs by product id."""
        document = json.loads(ACME.read_text(encoding="utf-8"))["document"]
        document["tracking"] = {**document["tracking"], "version": "1", "initial_release_date": "2026-01-01T00:00:00Z", "current_release_date": "2026-01-01T00:00:00Z", "revision_history": [{"date": "2026-01-01T00:00:00Z", "number": "1", "summary": "x"}]}
        names = [{"name": purl, "product_id": id, "product_identification_helper": {"purl": purl}} for id, purl in products.items()]
        notes = [{"category": "description", "text": "x"}]
        return {"document": document, "product_tree": {"full_product_names": names}, "vulnerabilities": [{"notes": notes, **v} for v in vulnerabilities]}

    def test_a_merge_does_not_move_a_fix_or_a_threat_to_another_product(self):
        fix = {"category": "vendor_fix", "details": "Update."}
        first = self.csaf({"P1": "pkg:npm/a@1", "P2": "pkg:npm/b@1"}, {"cve": "CVE-2026-0001", "product_status": {"fixed": ["P1", "P2"]}})
        second = self.csaf({"P1": "pkg:npm/b@1", "P2": "pkg:npm/c@1"}, {
            "cve": "CVE-2026-0002", "product_status": {"known_affected": ["P1", "P2"]},
            "remediations": [{**fix, "product_ids": ["P1"], "url": "https://acme.example/b"}, {**fix, "product_ids": ["P2"], "url": "https://acme.example/c"}],
            "threats": [{"category": "exploit_status", "details": "Exploited", "product_ids": ["P1"]}]})
        second["document"]["tracking"]["id"] = "ACME-2"
        for name, document in [("a", first), ("b", second)]:
            (self.d / name).write_text(json.dumps(document), encoding="utf-8")
        options = [part for option in CSAF_OPTIONS.items() for part in option]
        merged = run("merge", CONTEXT, self.d / "graph", self.d / "report", "--to", "spdx3", self.d / "a", self.d / "b")
        self.assertEqual(merged.returncode, 0, merged.stderr)
        for arguments in (["extract", CONTEXT, self.d / "graph", self.d / "report", "--csaf", self.d / "acme-1.json"], ["merge", CONTEXT, self.d / "acme-1.json", self.d / "report", "--to", "csaf", self.d / "a", self.d / "b"]):
            with self.subTest(arguments[0]):
                p = run(*arguments, *options)
                self.assertEqual(p.returncode, 0, p.stderr)
                written = json.loads((self.d / "acme-1.json").read_text(encoding="utf-8"))
                of = next(v for v in written["vulnerabilities"] if v["cve"] == "CVE-2026-0002")
                self.assertEqual(of["remediations"], [{**fix, "product_ids": of["product_status"]["known_affected"]}])
                self.assertNotIn("threats", of)
                report = (self.d / "report").read_text(encoding="utf-8")
                for lost in ("acme.example/b", "acme.example/c", "Exploited"):
                    self.assertIn(lost, report)

    def test_entries_that_look_alike_stay(self):
        source = self.csaf({"P1": "pkg:npm/a@1"}, {
            "cve": "CVE-2026-0001", "product_status": {"fixed": ["P1"]},
            "ids": [{"system_name": "Bugzilla", "text": "12345"}, {"system_name": "Tracker", "text": "12345"}],
            "references": [{"category": "self", "summary": "Ours", "url": "https://a.example/x"}, {"category": "external", "summary": "Other", "url": "https://a.example/x"}]})
        source["product_tree"] = {"branches": [{"category": "product_name", "name": "Router", "branches": [{"category": "product_version", "name": "2.0", "product": {"name": "Router", "product_id": "P1"}}]}]}
        written = self.write(source, {"--revision-summary": "x"})
        for field in ("ids", "references"):
            self.assertCountEqual(written["vulnerabilities"][0][field], source["vulnerabilities"][0][field])
        self.assertEqual(written["product_tree"], source["product_tree"])
        self.assertEqual(self.report["losses"], [])

    def test_two_products_that_are_one_component_are_reported(self):
        source = self.csaf({"P1": "pkg:npm/a@1", "P2": "pkg:npm/a@1"}, {"cve": "CVE-2026-0001", "product_status": {"fixed": ["P1", "P2"]}})
        self.write(source, {"--revision-summary": "x"})
        self.assertIn("product P2: it is the same component as P1", [loss["detail"] for loss in self.report["losses"]])

    def test_an_assessment_that_no_longer_holds(self):
        score = {"baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "version": "3.1"}
        source = self.csaf({"P1": "pkg:npm/a@1"}, {"cve": "CVE-2026-0001", "product_status": {"fixed": ["P1"]}, "scores": [{"cvss_v3": score, "products": ["P1"]}]})
        graph = json.loads(self.graph(source).read_text(encoding="utf-8"))
        [of_score] = [e for e in graph["@graph"] if e["type"] == "security_CvssV3VulnAssessmentRelationship"]
        catalog = {k: v for k, v in of_score.items() if k in ("creationInfo", "from", "to", "relationshipType")}
        catalog |= {"type": "security_ExploitCatalogVulnAssessmentRelationship", "spdxId": "https://a.example/kev", "security_catalogType": "kev", "security_locator": "https://kev.example/1"}
        cases = [
            ([of_score], [{"cvss_v3": score, "products": ["P1"]}], [], []),
            ([of_score, {**of_score, "spdxId": "https://a.example/again"}], [{"cvss_v3": score, "products": ["P1"]}], [], []),
            ([{**of_score, "security_withdrawnTime": "2026-01-02T00:00:00Z"}], [], [], ["withdrawn"]),
            ([{**catalog, "security_exploited": True}], [], ["exploit_status"], []),
            ([{**catalog, "security_exploited": False}], [], [], ["exploited is false"])]
        for elements, scores, threats, losses in cases:
            with self.subTest(losses=losses, threats=threats, count=len(elements)):
                changed = {**graph, "@graph": [e for e in graph["@graph"] if e != of_score] + elements}
                (self.d / "graph").write_text(json.dumps(changed), encoding="utf-8")
                p = run("extract", CONTEXT, self.d / "graph", self.d / "report", "--csaf", self.d / "acme-1.json", "--revision-summary", "x")
                self.assertEqual(p.returncode, 0, p.stderr)
                [of] = json.loads((self.d / "acme-1.json").read_text(encoding="utf-8"))["vulnerabilities"]
                self.assertEqual((of.get("scores", []), [t["category"] for t in of.get("threats", [])]), (scores, threats))
                found = [loss["detail"] for loss in json.loads((self.d / "report").read_text(encoding="utf-8"))["csaf"]["losses"]]
                self.assertEqual([len(found), all(text in found[0] for text in losses)] if losses else found, [1, True] if losses else [])

    def merged(self, *documents, to="csaf", expect=0):
        names = []
        for place, document in enumerate(documents):
            names.append(self.d / f"input-{place}")
            names[-1].write_text(json.dumps(document), encoding="utf-8")
        options = [part for option in CSAF_OPTIONS.items() for part in option] if to == "csaf" else []
        output = self.d / "acme-1.json"
        output.unlink(missing_ok=True)
        p = run("merge", CONTEXT, output, self.d / "report", "--to", to, *options, *names)
        self.assertEqual(p.returncode, expect, p.stderr)
        if expect:
            self.assertFalse(output.exists())
            return p.stderr
        self.assertEqual(run("validate", CONTEXT, output, self.d / "checked").returncode, 0)
        self.report = json.loads((self.d / "report").read_text(encoding="utf-8"))
        return json.loads(output.read_text(encoding="utf-8"))

    def scored(self, id, status, scores, day=1, products=None):
        entry = {"cve": "CVE-2026-0001", "scores": [{"cvss_v3": {
            "baseScore": base, "baseSeverity": "HIGH", "vectorString": f"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:{c}/I:H/A:H", "version": "3.1"}, "products": [product]} for product, base, c in scores]}
        products = products or {"P1": "pkg:npm/a@1"}
        entry["product_status"] = {status: [next(iter(products))]}
        document = self.csaf(products, entry)
        document["document"]["tracking"].update(id=id, current_release_date=f"2026-01-0{day}T00:00:00Z")
        return document

    def test_a_supplier_whose_kind_only_one_input_gives_is_no_difference(self):
        def document(number, kind):
            base, info = f"https://e.org/{number}#", {"creationInfo": "_:c"}
            return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
                {"type": "CreationInfo", "@id": "_:c", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z", "createdBy": [base + "s"]},
                {"type": kind, "spdxId": base + "s", "name": "Ann", **info},
                {"type": "software_Package", "spdxId": base + "p", "name": "a", "software_packageVersion": "1", "software_packageUrl": "pkg:npm/a@1", "suppliedBy": base + "s", **info},
                {"type": "security_Vulnerability", "spdxId": base + "v", "name": f"CVE-2026-000{number}", **info},
                {"type": "security_VexFixedVulnAssessmentRelationship", "spdxId": base + "r", "from": base + "v", "to": [base + "p"], "relationshipType": "fixedIn", **info},
                {"type": "software_Sbom", "spdxId": base + "b", "rootElement": [base + "p"], "element": [base + "p", base + "v", base + "r"], **info},
                {"type": "SpdxDocument", "spdxId": base + "d", "rootElement": [base + "b"], **info}]}
        for one, two, fields in (("Agent", "Person", []), ("Person", "Agent", []), ("Person", "Organization", ["supplier"])):
            with self.subTest(one=one, two=two):
                self.merged(document(1, one), document(2, two), to="spdx3")
                self.assertEqual([d["field"] for d in self.report["differences"]], fields)

    def test_a_merge_keeps_the_scores_of_the_products_in_it(self):
        of = lambda written: [(s["products"], s["cvss_v3"]["baseScore"]) for v in written["vulnerabilities"] for s in v.get("scores", [])]
        ids = lambda written: written["vulnerabilities"][0]["product_status"]["fixed"]
        old, new = self.scored("A-1", "under_investigation", [("P1", 8.1, "L")]), self.scored("A-2", "fixed", [], day=2)
        for documents in ((old, new), (new, old)):
            with self.subTest("only the losing claim has a score"):
                written = self.merged(*documents)
                self.assertEqual(of(written), [(ids(written), 8.1)])
        rescored = self.scored("A-2", "fixed", [("P1", 7.5, "H")], day=2)
        for documents, lost in (((old, rescored), 0), ((rescored, old), 1)):
            with self.subTest("the score of the claim that counts wins", lost=lost):
                written = self.merged(*documents)
                self.assertEqual(of(written), [(ids(written), 7.5)])
                self.assertIn("another score counts", json.dumps(self.report["inputs"][lost]["losses"]))
                self.assertEqual(self.report["inputs"][1 - lost]["losses"], [])
        with self.subTest("the claim that counts has no score"):
            others = [self.scored(id, "under_investigation", [("P1", base, c)]) for id, base, c in (("A-1", 8.1, "L"), ("A-3", 7.5, "H"))]
            for first, last, expected in ((*others, 7.5), (*reversed(others), 8.1)):
                written = self.merged(new, first, last)
                self.assertEqual(of(written), [(ids(written), expected)])
        with self.subTest("one score in both inputs"):
            written = self.merged(self.scored("A-1", "fixed", [("P1", 7.5, "H")]), rescored)
            self.assertEqual(of(written), [(ids(written), 7.5)])
            self.assertEqual([i["losses"] for i in self.report["inputs"]], [[], []])
        with self.subTest("a product without a statement"):
            other = self.scored("A-2", "fixed", [("P2", 7.5, "H")], day=2, products={"P1": "pkg:npm/a@1", "P2": "pkg:npm/b@1"})
            self.assertEqual(of(self.merged(old, other)), [([mock.ANY], 8.1)])
            self.assertIn("vex-merge/score", json.dumps(self.report["inputs"][1]["losses"]))

    def scores_by_purl(self, written):
        products = [b["product"] for name in written["product_tree"].get("branches", []) for b in name["branches"]] + written["product_tree"].get("full_product_names", [])
        purls = {p["product_id"]: p["product_identification_helper"]["purl"] for p in products}
        return {(v.get("cve") or v["ids"][0]["text"], purls[id]): s["cvss_v3"]["baseScore"] for v in written["vulnerabilities"] for s in v.get("scores", []) for id in s["products"]}

    def test_a_merge_does_not_move_a_score(self):
        a, b = {"P1": "pkg:npm/a@1"}, {"P1": "pkg:npm/b@1"}
        other = self.scored("C-1", "fixed", [("P1", 9.8, "H")], day=3, products=a)
        first, second = self.scored("A-1", "under_investigation", [("P1", 8.1, "L")], products=a), self.scored("A-1", "fixed", [("P1", 6.5, "N")], day=2, products=b)
        for documents in itertools.permutations([other, first, second]):
            with self.subTest("one product id with two meanings", order=[d["document"]["tracking"]["current_release_date"] for d in documents]):
                self.assertEqual(self.scores_by_purl(self.merged(*documents)), {("CVE-2026-0001", "pkg:npm/a@1"): 9.8, ("CVE-2026-0001", "pkg:npm/b@1"): 6.5})
        both = self.scored("A-1", "under_investigation", [], products=a)
        both["vulnerabilities"][0]["ids"] = [{"system_name": "GHSA", "text": "GHSA-aaaa-bbbb-cccc"}]
        alias = self.scored("A-2", "fixed", [("P1", 8.1, "L")], day=2, products=a)
        del alias["vulnerabilities"][0]["cve"]
        alias["vulnerabilities"][0]["ids"] = both["vulnerabilities"][0]["ids"]
        with self.subTest("only the losing claim has both names"):
            written = self.merged(both, alias, self.scored("A-3", "fixed", [("P1", 7.5, "H")], products=b))
            self.assertEqual(self.scores_by_purl(written), {("GHSA-aaaa-bbbb-cccc", "pkg:npm/a@1"): 8.1, ("CVE-2026-0001", "pkg:npm/b@1"): 7.5})
        with self.subTest("the statement about the product is in another input"):
            written = self.merged(self.scored("A-1", "fixed", [("P1", 8.1, "L"), ("P2", 8.1, "L")], products={**a, "P2": "pkg:npm/b@1"}), self.scored("A-2", "fixed", [], products=b))
            self.assertEqual(self.scores_by_purl(written), {("CVE-2026-0001", "pkg:npm/a@1"): 8.1, ("CVE-2026-0001", "pkg:npm/b@1"): 8.1})
            self.assertEqual([i["losses"] for i in self.report["inputs"]], [[], []])

    def test_a_score_of_a_claim_that_lost_brings_no_text_with_it(self):
        old, new = self.scored("A-1", "under_investigation", [("P1", 8.1, "L")]), self.scored("A-1", "fixed", [], day=2)
        for document, text in ((old, "Old"), (new, "New")):
            [vulnerability] = document["vulnerabilities"]
            vulnerability.update(title=text, notes=[{"category": "description", "text": text}], threats=[{"category": "impact", "details": text, "product_ids": ["P1"]}])
        for documents in ((old, new), (new, old)):
            with self.subTest(first=documents[0]["vulnerabilities"][0]["title"]):
                written = self.merged(*documents)
                [vulnerability] = written["vulnerabilities"]
                self.assertEqual((vulnerability["title"], vulnerability["notes"][0]["text"], vulnerability["scores"][0]["cvss_v3"]["baseScore"]), ("New", "New", 8.1))
                self.assertNotIn("Old", json.dumps(written))

    def test_a_score_is_on_the_product_that_a_bom_link_names(self):
        document = json.loads(self.graph(self.scored("A-1", "fixed", [("P1", 8.1, "L")])).read_text(encoding="utf-8"))
        [package] = [e["spdxId"] for e in document["@graph"] if e["type"] == "software_Package"]
        link = "urn:cdx:11111111-3333-4333-8333-333333333333/1#a"
        document = json.loads(json.dumps({**document, "@graph": [e for e in document["@graph"] if e["type"] != "software_Package"]}).replace(json.dumps(package), json.dumps(link)))
        for element in document["@graph"]:
            if element["type"] == "SpdxDocument" and "element" in element:
                element["element"].remove(link)
        written = self.merged(document, self.scored("A-2", "fixed", [], day=2, products={"P1": "pkg:npm/b@1"}))
        [vulnerability] = written["vulnerabilities"]
        [score] = vulnerability["scores"]
        self.assertEqual(len(written["product_tree"]["full_product_names"]), 1)
        self.assertLess(set(score["products"]), set(vulnerability["product_status"]["fixed"]))

    def test_the_iri_of_a_copied_score_is_new(self):
        source = self.scored("A-1", "fixed", [("P1", 8.1, "L")], products={"P1": "pkg:npm/a@1", "P2": "pkg:npm/b@1"})
        source["vulnerabilities"][0]["product_status"]["fixed"].append("P2")
        document = json.loads(self.graph(source).read_text(encoding="utf-8"))
        [score] = [e["spdxId"] for e in document["@graph"] if "Cvss" in e["type"]]
        statement, *others = [e for e in document["@graph"] if "Vex" in e["type"]]
        for other in others:
            statement["to"] += other["to"]
            document["@graph"].remove(other)
        gone = {other["spdxId"] for other in others}
        for element in document["@graph"]:
            if element["type"] == "SpdxDocument" and "element" in element:
                element["element"] = [id for id in element["element"] if id not in gone]
        document = json.loads(json.dumps(document).replace(json.dumps(statement["spdxId"]), json.dumps(score + "-1")))
        written = self.merged(document, self.scored("A-2", "fixed", [], day=2, products={"P1": "pkg:npm/c@1"}))
        self.assertEqual(self.scores_by_purl(written), {("CVE-2026-0001", "pkg:npm/a@1"): 8.1})

    def test_a_score_of_several_products_follows_each_of_their_statements(self):
        ghsa = [{"system_name": "GHSA", "text": "GHSA-aaaa-bbbb-cccc"}]
        a, b = {"P1": "pkg:npm/a@1"}, {"P2": "pkg:npm/b@1"}
        both = self.scored("A-1", "under_investigation", [("P1", 8.1, "L"), ("P2", 8.1, "L")], products={**a, **b})
        both["vulnerabilities"][0]["ids"] = ghsa
        both["vulnerabilities"][0]["product_status"] = {"under_investigation": ["P1", "P2"]}
        document = json.loads(self.graph(both).read_text(encoding="utf-8"))
        first, second = [e for e in document["@graph"] if "Cvss" in e["type"]]
        first["to"] += second["to"]
        document["@graph"].remove(second)
        for element in document["@graph"]:
            if element["type"] == "SpdxDocument" and "element" in element:
                element["element"] = [id for id in element["element"] if id != second["spdxId"]]
        of_a, of_b = self.scored("A-2", "fixed", [], day=2, products=a), self.scored("A-3", "fixed", [], day=2, products=b)
        del of_a["vulnerabilities"][0]["cve"]
        of_a["vulnerabilities"][0]["ids"] = ghsa
        self.assertEqual(self.scores_by_purl(self.merged(document, of_a, of_b)), {("GHSA-aaaa-bbbb-cccc", "pkg:npm/a@1"): 8.1, ("CVE-2026-0001", "pkg:npm/b@1"): 8.1})
        self.assertEqual([i["losses"] for i in self.report["inputs"]], [[], [], []])

    def test_a_merge_keeps_the_score_of_a_product_that_another_input_describes(self):
        full = json.loads(self.graph(self.scored("A-1", "fixed", [("P1", 8.1, "L")])).read_text(encoding="utf-8"))
        scored = {**full, "@graph": [e for e in full["@graph"] if e["type"] != "software_Package"]}
        plain = {**full, "@graph": [e for e in full["@graph"] if "Cvss" not in e["type"]]}
        [package] = [e["spdxId"] for e in full["@graph"] if e["type"] == "software_Package"]
        for document, gone in ((scored, {package}), (plain, {e["spdxId"] for e in full["@graph"] if "Cvss" in e["type"]})):
            for element in document["@graph"]:
                if element["type"] == "SpdxDocument" and "element" in element:
                    element["element"] = [id for id in element["element"] if id not in gone]
        for documents in ((scored, plain), (plain, scored)):
            with self.subTest(first="score" if documents[0] is scored else "package"):
                [vulnerability] = self.merged(*documents)["vulnerabilities"]
                [score] = vulnerability["scores"]
                self.assertEqual((score["cvss_v3"]["baseScore"], score["products"]), (8.1, vulnerability["product_status"]["fixed"]))

    def test_a_merge_reports_the_ratings_of_a_claim_that_lost(self):
        def cyclonedx(serial, state, score, day):
            return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{serial * 8}-3333-4333-8333-333333333333", "version": 1,
                    "metadata": {"timestamp": f"2026-01-0{day}T00:00:00Z"}, "components": [{"type": "library", "bom-ref": "a", "name": "a", "version": "1", "purl": "pkg:npm/a@1"}],
                    "vulnerabilities": [{"id": "CVE-2026-0001", "analysis": {"state": state}, "ratings": [{"method": "CVSSv31", "score": score}], "affects": [{"ref": "a"}]}]}
        for to in ("csaf", "openvex"):
            with self.subTest(to):
                self.merged(cyclonedx("1", "resolved", 8.1, 2), cyclonedx("2", "in_triage", 7.5, 1), to=to)
                self.assertIn("7.5", json.dumps(self.report["inputs"][1]["losses"]))
        with self.subTest("no statement about the vulnerability"):
            document = cyclonedx("2", "in_triage", 7.5, 1)
            document["vulnerabilities"].append({"id": "CVE-2026-0002", "ratings": [{"method": "CVSSv31", "score": 3.3}], "affects": [{"ref": "a"}]})
            self.merged(cyclonedx("1", "resolved", 8.1, 2), document)
            self.assertIn("3.3", json.dumps(self.report["inputs"][1]["losses"]))

    def test_other_formats_of_a_merge_report_the_scores(self):
        self.merged(self.scored("A-1", "fixed", [("P1", 7.5, "H")]), self.scored("A-2", "fixed", [], day=2), to="openvex")
        self.assertIn("CvssV3", json.dumps(self.report["inputs"][0]["losses"]))

    def test_documents_with_one_file_name_merge(self):
        first = self.scored("αβγ", "fixed", [], products={"P1": "pkg:npm/a@1"})
        second = self.scored("δεζηθ", "fixed", [], products={"P1": "pkg:npm/b@1"})
        written = self.merged(first, second)
        self.assertEqual(len(written["vulnerabilities"][0]["product_status"]["fixed"]), 2)

    def test_a_withdrawal_counts_in_every_input(self):
        two = openvex(statement(**{"@id": "https://a.example/s1"}), statement(name="CVE-2026-0002", **{"@id": "https://a.example/s2"}))
        graph = json.loads(self.graph(two).read_text(encoding="utf-8"))
        [gone, _] = sorted((e for e in graph["@graph"] if e["type"].startswith("security_Vex")), key=lambda e: e["spdxId"])
        gone["security_withdrawnTime"] = "2026-03-01T00:00:00Z"
        for documents, place in (((graph, two), 1), ((two, graph), 0)):
            with self.subTest(place=place):
                written = self.merged(*documents)
                self.assertEqual([v["cve"] for v in written["vulnerabilities"]], ["CVE-2026-0002"])
                losses = self.report["inputs"][place]["losses"]
                self.assertIn((gone["spdxId"], f"the statement was withdrawn in {self.d / f'input-{1 - place}'}"), [(l["location"], l["detail"]) for l in losses])
        only = openvex(statement(**{"@id": "https://a.example/s1"}))
        withdrawal = json.loads(self.graph(only).read_text(encoding="utf-8"))
        for element in withdrawal["@graph"]:
            if element["type"].startswith("security_Vex"):
                element["security_withdrawnTime"] = "2026-03-01T00:00:00Z"
        with self.subTest("an input with only a withdrawal"):
            self.assertEqual([v["cve"] for v in self.merged(two, withdrawal)["vulnerabilities"]], ["CVE-2026-0002"])
        with self.subTest("nothing is left"):
            self.assertIn("withdrawn", self.merged(only, withdrawal, expect=2))

    def test_a_note_that_replaces_a_description_is_a_loss(self):
        source = self.csaf({"P1": "pkg:npm/a@1"}, {"cve": "CVE-2026-0001", "product_status": {"fixed": ["P1"]}, "notes": [{"category": "description", "text": "The old text"}]})
        written = self.write(source, {"--revision-summary": "x", "--note": "CVE-2026-0001=The new text"})
        self.assertEqual(written["vulnerabilities"][0]["notes"], [{"category": "description", "text": "The new text"}])
        self.assertIn("The old text", json.dumps(self.report["losses"]))

    def test_an_output_never_replaces_an_input(self):
        graph = self.graph(openvex(statement()))
        (self.d / "b").write_text(json.dumps(openvex(statement(name="CVE-2026-0002"))), encoding="utf-8")
        (self.d / "link").symlink_to(graph)
        (self.d / "sub").mkdir()
        options = [part for option in CSAF_OPTIONS.items() for part in option]
        contents = {name: (self.d / name).read_text(encoding="utf-8") for name in ("graph", "b", "in")}
        for arguments in (
            ["extract", CONTEXT, graph, self.d / "r", "--csaf", self.d / "link", *options],
            ["extract", CONTEXT, graph, self.d / "r", "--csaf", self.d / "sub" / ".." / "graph", *options],
            ["merge", CONTEXT, self.d / "b", self.d / "r", "--to", "csaf", *options, graph, self.d / "b"],
            ["merge", CONTEXT, self.d / "o", self.d / "o", "--to", "csaf", *options, graph, self.d / "b"],
            ["to-spdx3", CONTEXT, self.d / "in", self.d / "in", self.d / "r"],
            ["diff", CONTEXT, graph, self.d / "b", graph],
            ["drift", CONTEXT, self.d / "b", graph, self.d / "b"],
            ["validate", CONTEXT, graph, graph],
        ):
            with self.subTest([str(part) for part in arguments[:5]]):
                p = run(*arguments)
                self.assertEqual((p.returncode, "no other argument" in p.stderr), (2, True), p.stderr)
                self.assertEqual({name: (self.d / name).read_text(encoding="utf-8") for name in contents}, contents)
                self.assertFalse((self.d / "o").exists())


class Merge(unittest.TestCase):
    def test_the_name_in_a_package_url_does_not_contradict_the_sbom(self):
        for vex_first in (False, True):
            of_sbom = package("@angular/core", "1.0", "pkg:npm/%40angular/core@1.0")
            c, _ = self.merge(openvex(statement(products=["pkg:npm/%40angular/core@1.0"])), vex_first, of_sbom)
            self.assertEqual(sorted(e["name"] for e in c.of("software_Package")), ["@angular/core", "app"])

    def test_one_statement_id_of_two_authors_is_an_error(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            for name, more in (("Ann", {}), ("Bob", {"status_notes": "Bob tested it"})):
                document = openvex(statement(**{"@id": "https://example.org/s", **more}), author=name, **{"@id": f"https://example.org/{name}"})
                (d / "in").write_text(json.dumps(document), encoding="utf-8")
                self.assertEqual(run("to-spdx3", CONTEXT, d / "in", d / name, d / "report").returncode, 0)
            p = subprocess.run([BOMSMITH, "merge", CONTEXT, d / "out", d / "report", d / "Ann", d / "Bob"], capture_output=True, text=True, timeout=60)
            self.assertEqual(p.returncode, 2, p.stdout)
            self.assertIn("https://example.org/s is another element", p.stderr)

    def merge(self, vex, vex_first=False, of_sbom=package("a", "1.0", "pkg:npm/a@1.0")):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "in").write_text(json.dumps(vex), encoding="utf-8")
            self.assertEqual(run("to-spdx3", CONTEXT, d / "in", d / "vex", d / "report").returncode, 0)
            (d / "spdx2").write_text(json.dumps(spdx2(of_sbom, package("app", "1"))), encoding="utf-8")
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
            c, printed = self.merge(openvex(statement(products=["pkg:npm/new@3", "https://example.org/nothing"])), vex_first)
            self.assertIn("new", [e["name"] for e in c.of("software_Package")])
            self.assertEqual(sorted(c.report["onlyInVex"]), ["https://example.org/nothing", "new 3"])
            self.assertIn("warning: only a VEX document has new 3", printed)


class MergeVex(unittest.TestCase):
    def merge(self, *documents, to="openvex", policy=None, expect=0):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            for place, document in enumerate(documents):
                (d / str(place)).write_text(json.dumps(document), encoding="utf-8")
            options = []
            if policy is not None:
                (d / "policy").write_text(policy, encoding="utf-8")
                options = ["--policy", d / "policy"]
            p = run("merge", CONTEXT, d / "out", d / "report", "--to", to, *options, *(d / str(place) for place in range(len(documents))))
            self.assertEqual(p.returncode, expect, p.stdout + p.stderr)
            if expect == 2:
                return p.stderr
            report = json.loads((d / "report").read_text(encoding="utf-8"))
            if expect == 1:
                self.assertFalse((d / "out").exists())
                return p.stdout, report
            checked = run("validate", CONTEXT, d / "out", d / "x") if to == "openvex" else subprocess.run(
                [BOMSMITH, "validate", "spdx3", CONTEXT, d / "out", d / "x"], capture_output=True, text=True, timeout=60)
            self.assertEqual(checked.returncode, 0, checked.stdout)
            return json.loads((d / "out").read_text(encoding="utf-8")), report

    def said(self, document):
        return sorted((s["vulnerability"]["name"], s["status"], *(p["@id"] for p in s["products"])) for s in document["statements"])

    def by(self, author, *statements, **more):
        return openvex(*statements, author=author, **{"@id": f"https://example.org/{author.split()[0]}", **more})

    def test_the_newest_claim_of_one_author_counts(self):
        old = openvex(statement("under_investigation"), statement("fixed", name="CVE-2026-0002"))
        new = openvex(statement("fixed", name="CVE-2026-0003"), statement("not_affected", justification="component_not_present"), timestamp="2026-01-05T00:00:00Z", version=2)
        for documents in ((old, new), (new, old)):
            merged, report = self.merge(*documents)
            self.assertEqual(self.said(merged), [("CVE-2026-0001", "not_affected", "pkg:npm/a@1.0"), ("CVE-2026-0002", "fixed", "pkg:npm/a@1.0"), ("CVE-2026-0003", "fixed", "pkg:npm/a@1.0")])
            self.assertEqual([(lost["status"], lost["reason"]) for lost in report["lost"]], [("underInvestigationFor", "the author has a newer claim")])
            self.assertNotEqual(merged["@id"], ID)

    def test_the_policy_decides_between_authors(self):
        ann = self.by("Ann <ann@example.org>", statement("affected", ["pkg:npm/a@1.0", "pkg:npm/b@1.0"], action_statement="update"))
        bob = self.by("Bob", statement("fixed", ["pkg:npm/a@1.0", "pkg:npm/b@1.0"]))
        printed, report = self.merge(ann, bob, expect=1)
        self.assertIn("! a 1.0: CVE-2026-0001: affects (Ann, 2026-01-01T00:00:00Z", printed)
        self.assertEqual([len(claims) for claims in report["conflicts"]], [2, 2])
        policy = 'authors = ["ann@example.org", "Bob"]\n[[exception]]\nproduct = "pkg:npm/b"\nauthor = "Bo*"\nreason = "tested"\n'
        merged, report = self.merge(ann, bob, policy=policy)
        self.assertEqual(self.said(merged), [("CVE-2026-0001", "affected", "pkg:npm/a@1.0"), ("CVE-2026-0001", "fixed", "pkg:npm/b@1.0")])
        self.assertEqual({lost["reason"] for lost in report["lost"]}, {"the policy prefers another author"})

    def test_a_policy_does_not_decide_between_claims_of_one_author_and_time(self):
        documents = openvex(statement("fixed")), openvex(statement("under_investigation"))
        self.merge(*documents, policy='authors = ["Ann"]\n', expect=1)

    def test_a_wrong_policy_is_an_error(self):
        for policy, message in [("autors = []", "unknown key autors"), ('[[exception]]\nproduct = "a"\nauthor = "b"', "exception entry 1: reason is absent"),
                                ('[[exception]]\nauthor = "b"\nreason = "c"', "vulnerability and product are absent")]:
            self.assertIn(message, self.merge(openvex(statement()), openvex(statement()), policy=policy, expect=2))

    def test_the_output_in_spdx3_is_no_sbom_and_keeps_the_origins(self):
        ann, bob = self.by("Ann", statement()), self.by("Bob", statement("fixed", name="CVE-2026-0002"))
        merged, _ = self.merge(ann, bob, to="spdx3")
        c = Converted(merged, {})
        self.assertEqual(c.of("software_Sbom"), [])
        [document] = c.of("SpdxDocument")
        self.assertEqual(document["profileConformance"], ["security"])
        self.assertIn("This is not an SBOM", document["comment"])
        self.assertEqual(sorted(document["rootElement"]), sorted(v["spdxId"] for v in c.statements()))
        self.assertEqual(len(c.of("software_Package")), 1)
        self.assertEqual(sorted(r["locator"][0] for r in document["externalRef"]), ["https://example.org/Ann", "https://example.org/Bob"])

    def test_the_statements_of_an_sbom_merge_with_openvex(self):
        sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"timestamp": "2025-01-01T00:00:00Z", "authors": [{"name": "Ann"}]},
                "components": [{"type": "library", "name": "a", "bom-ref": "a", "version": "1.0", "purl": "pkg:npm/a@1.0"}, {"type": "library", "name": "z", "bom-ref": "z"}],
                "vulnerabilities": [{"id": "CVE-2026-0001", "affects": [{"ref": "a"}], "analysis": {"state": "in_triage"}}, {"id": "CVE-2026-0009", "affects": [{"ref": "z"}]}]}
        merged, report = self.merge(sbom, self.by("Ann", statement("fixed")))
        self.assertEqual(self.said(merged), [("CVE-2026-0001", "fixed", "pkg:npm/a@1.0")])
        self.assertTrue(any("CVE-2026-0009" in loss["detail"] for loss in report["inputs"][0]["losses"]))
        merged, _ = self.merge(sbom, self.by("Ann", statement("fixed", name="CVE-2026-0002")), to="spdx3")
        self.assertNotIn('"z"', json.dumps(merged))

    def test_every_order_of_the_inputs_gives_the_same_claims(self):
        twice = {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"timestamp": "2026-01-01T00:00:00Z", "authors": [{"name": "Ann"}]},
                 "components": [{"type": "library", "name": "a", "version": "1.0", "bom-ref": ref, "purl": "pkg:npm/a@1.0"} for ref in ("a1", "a2")],
                 "vulnerabilities": [{"id": "CVE-2026-0001", "affects": [{"ref": "a1"}, {"ref": "a2"}], "analysis": {"state": "exploitable", "detail": "d"}}]}
        newer = self.by("Ann", statement("fixed"), timestamp="2026-02-01T00:00:00Z")
        for documents in itertools.permutations((twice, newer)):
            merged, _ = self.merge(*documents)
            self.assertEqual(self.said(merged), [("CVE-2026-0001", "fixed", "pkg:npm/a@1.0")])
        alias = lambda name: statement("fixed", vulnerability={"name": name, "aliases": ["GHSA-1"]})
        for documents in itertools.permutations((self.by("Ann", statement("under_investigation", name="GHSA-1")), self.by("Bob", alias("CVE-2026-0001")), self.by("Cy", alias("CVE-2026-0002")))):
            merged, _ = self.merge(*documents)
            self.assertEqual([name for name, *_ in self.said(merged)], ["CVE-2026-0001", "CVE-2026-0002", "GHSA-1"])

    def test_a_chain_of_evidence_makes_one_product(self):
        digest = "ab" * 32
        package = lambda **more: {"type": "library", "name": "a", "version": "1.0", "bom-ref": "a", **more}
        by = lambda name, state, cve, component: {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"timestamp": "2026-01-01T00:00:00Z", "authors": [{"name": name}]}, "components": [component],
                                                  "vulnerabilities": [{"id": cve, "affects": [{"ref": "a"}], "analysis": {"state": state, "detail": "d"}}]}
        hashes = [{"alg": "SHA-256", "content": digest}]
        documents = (by("Ann", "exploitable", "CVE-2026-0001", package(purl="pkg:npm/a@1.0")), by("Cy", "resolved", "CVE-2026-0002", package(purl="pkg:npm/a@1.0", hashes=hashes)), by("Bob", "resolved", "CVE-2026-0001", package(hashes=hashes)))
        policy = '[[exception]]\nproduct = "pkg:npm/a@1.0"\nauthor = "Bob"\nreason = "tested"\n'
        for order in itertools.permutations(documents):
            _, report = self.merge(*order, expect=1)
            self.assertEqual([len(claims) for claims in report["conflicts"]], [2])
            merged, _ = self.merge(*order, policy=policy)
            self.assertEqual([said[:2] for said in self.said(merged)], [("CVE-2026-0001", "fixed"), ("CVE-2026-0002", "fixed")])

    def test_a_withdrawn_statement_is_in_the_report(self):
        graph, _ = self.merge(self.by("Ann", statement()), self.by("Ann", statement("fixed", name="CVE-2026-0002")), to="spdx3")
        gone = next(e for e in graph["@graph"] if "Vex" in e["type"])
        gone["security_withdrawnTime"] = "2026-03-01T00:00:00Z"
        merged, report = self.merge(graph, self.by("Bob", statement("fixed", name="CVE-2026-0003")))
        self.assertEqual(len(merged["statements"]), 2)
        self.assertIn((gone["spdxId"], "the statement was withdrawn"), [(loss["location"], loss["detail"]) for loss in report["inputs"][0]["losses"]])

    def test_a_document_without_a_statement_is_an_error(self):
        sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "library", "name": "a", "bom-ref": "a"}]}
        self.assertIn("no VEX statement", self.merge(sbom, openvex(statement()), expect=2))


class Differ(unittest.TestCase):
    def diff(self, old, new):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "old").write_text(json.dumps(old), encoding="utf-8")
            (d / "new").write_text(json.dumps(new), encoding="utf-8")
            p = run("diff", CONTEXT, d / "old", d / "new", d / "report")
            self.assertEqual((p.returncode, p.stderr), (0, ""))
            return p.stdout.splitlines(), json.loads((d / "report").read_text(encoding="utf-8"))

    def test_what_the_claims_say_is_compared(self):
        later = {"timestamp": "2026-02-01T00:00:00Z", "version": 2}
        reason = lambda text: statement("not_affected", name="CVE-2026-0003", justification=text)
        lines, report = self.diff(
            openvex(statement(), statement("under_investigation", name="CVE-2026-0002"), reason("component_not_present"), statement(name="CVE-2026-0004")),
            openvex(statement(), statement("affected", name="CVE-2026-0002", action_statement="update"), reason("vulnerable_code_not_present"), statement(name="CVE-2026-0005"), **later))
        self.assertEqual([line[0] for line in lines], ["-", "+", "~", "~", "c"])
        self.assertIn("status underInvestigationFor -> affects; actionStatement (none) -> update", lines[2])
        self.assertIn("justification componentNotPresent -> vulnerableCodeNotPresent", lines[3])
        self.assertEqual((report["removed"][0]["vulnerability"], report["added"][0]["vulnerability"]), ("CVE-2026-0004", "CVE-2026-0005"))
        self.assertEqual((report["onlyTimeChanged"], report["equal"]), (1, 0))

    def test_the_newest_claim_of_an_author_is_compared(self):
        old = openvex(statement("under_investigation", timestamp="2025-01-01T00:00:00Z"), statement())
        _, report = self.diff(old, openvex(statement()))
        self.assertEqual((report["changed"], report["equal"]), ([], 1))

    def test_a_product_without_a_version_is_the_same_in_a_new_document(self):
        cpe = {"identifiers": {"cpe23": "cpe:2.3:a:e:a:1.0:*:*:*:*:*:*:*"}}
        for product in ("pkg:npm/a", cpe):
            old, new = (openvex(statement(products=[product]), **{"@id": id}) for id in ("https://e.org/1", "https://e.org/2"))
            self.assertEqual(self.diff(old, new)[1]["equal"], 1)


class Drift(unittest.TestCase):
    def sbom(self, *packages, depends=(), vulnerabilities=(), hashes={}):
        def component(text):
            name, _, version = text.partition("@")
            digest = [{"alg": "SHA-256", "content": hashes[text] * 32}] if text in hashes else []
            return {"type": "library", "bom-ref": text, "name": name, "version": version, "purl": f"pkg:npm/{text}", "hashes": digest}
        return {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"timestamp": "2026-01-01T00:00:00Z"}, "components": [component(p) for p in packages],
                "dependencies": [{"ref": a, "dependsOn": [b]} for a, b in depends],
                "vulnerabilities": [{"id": name, "affects": [{"ref": ref}]} for name, ref in vulnerabilities]}

    def drift(self, vex, sbom, approved=None, detected=(), policy=None, expect=0):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            def write(name, document):
                (d / name).write_text(json.dumps(document), encoding="utf-8")
                return d / name
            options = ["--approved", write("approved", approved)] if approved else []
            for place, document in enumerate(detected):
                options += ["--detected", write(f"detected{place}", document)]
            if policy:
                (d / "policy").write_text(policy, encoding="utf-8")
                options += ["--policy", d / "policy"]
            p = run("drift", CONTEXT, write("vex", vex), write("sbom", sbom), d / "report", *options)
            self.assertEqual((p.returncode, p.stderr), (expect, ""), p.stdout)
            return [line.removeprefix("vex-drift/") for line in p.stdout.splitlines() if line.startswith("vex-drift/") and "not-checked" not in line]

    not_affected = statement("not_affected", justification="vulnerable_code_not_in_execute_path")

    def test_another_version_and_an_absent_product(self):
        other = openvex(statement(), statement(products=["pkg:npm/gone@1"]))
        lines = self.drift(other, self.sbom("a@2.0"), expect=1)
        self.assertEqual(lines, ["version-changed: a 1.0: CVE-2026-0001: fixedIn (the SBOM has only a 2.0)", "product-gone: gone 1: CVE-2026-0001: fixedIn (the SBOM does not have gone 1)"])
        self.assertEqual(self.drift(other, self.sbom("a@1.0", "a@2.0", "gone@1")), [])
        self.assertEqual(self.drift(openvex(statement(products=["pkg:npm/a"])), self.sbom("a@2.0")), [])

    def test_a_scanner_still_finds_a_fixed_vulnerability(self):
        found = self.sbom("a@1.0", vulnerabilities=[("CVE-2026-0001", "a@1.0"), ("CVE-2026-0009", "a@1.0")])
        lines = self.drift(openvex(statement()), self.sbom("a@1.0"), detected=[found, found], expect=1)
        self.assertEqual(lines, ["fixed-but-detected: a 1.0: CVE-2026-0001: fixedIn (a scanner finds it in a 1.0)", "undecided: a 1.0: CVE-2026-0009 has no claim"])
        by_trowl = openvex(statement("under_investigation"))
        self.assertEqual(len(self.drift(openvex(statement()), self.sbom("a@1.0"), detected=[by_trowl], expect=1)), 1)
        self.assertEqual(self.drift(openvex(statement()), self.sbom("a@1.0"), detected=[openvex(statement())]), [])

    def test_a_claim_about_a_product_covers_what_is_in_it(self):
        sbom = self.sbom("a@1.0", "b@1.0", "c@1.0", depends=[("a@1.0", "b@1.0")])
        found = self.sbom("b@1.0", "c@1.0", vulnerabilities=[("CVE-2026-0001", "b@1.0"), ("CVE-2026-0001", "c@1.0")])
        self.assertEqual(self.drift(openvex(self.not_affected), sbom, detected=[found]), ["undecided: c 1.0: CVE-2026-0001 has no claim"])

    def test_the_basis_is_every_dependency(self):
        chain = [("a@1.0", "b@1.0"), ("b@1.0", "c@1.0")]
        approved = self.sbom("a@1.0", "b@1.0", "c@1.0", "x@1.0", depends=chain, hashes={"b@1.0": "aa"})
        self.assertEqual(self.drift(openvex(self.not_affected), approved, approved), [])
        now = self.sbom("a@1.0", "b@1.0", "c@2.0", "x@2.0", depends=[chain[0], ("b@1.0", "c@2.0")], hashes={"b@1.0": "bb"})
        (line,) = self.drift(openvex(self.not_affected), now, approved, expect=1)
        self.assertEqual(line, "basis-changed: a 1.0: CVE-2026-0001: doesNotAffect (pkg:npm/b 1.0 has another hash; pkg:npm/c 1.0 -> 2.0)")
        self.assertEqual(self.drift(openvex(statement()), now, approved), [])
        cut = self.sbom("a@1.0", "b@1.0", "c@1.0", depends=[chain[0]])
        self.assertIn("pkg:npm/c 1.0 is gone", self.drift(openvex(self.not_affected), cut, approved, expect=1)[0])
        self.assertIn("the approved SBOM does not have a 1.0", self.drift(openvex(self.not_affected), now, self.sbom("a@0.9"), expect=1)[0])

    def test_the_tool_and_the_update_decide_the_qualifiers(self):
        def sbom(*purls):
            sbom = self.sbom()
            sbom["components"] = [{"type": "library", "bom-ref": purl, "name": "z", "purl": purl} for purl in purls]
            return sbom
        for claimed, now, expect in [
            ("pkg:apk/alpine/z@1-r1?arch=x86_64&distro=3.21.10", "pkg:apk/alpine/z@1-r2?arch=x86_64&distro=3.21.11", "version-changed"),
            ("pkg:apk/alpine/z@1-r1?distro=3.21.10", "pkg:apk/alpine/z@1-r1?distro=alpine-3.21.10", None),
            ("pkg:apk/alpine/z?distro=3.21.10", "pkg:apk/alpine/z@1-r2?distro=3.21.11", None),
            ("pkg:deb/debian/z@1.2?epoch=1", "pkg:deb/debian/z@1%3A1.2", None),
            ("pkg:rpm/fedora/z@1.2?epoch=1", "pkg:rpm/fedora/z@1.2?epoch=2", "version-changed"),
            ("pkg:apk/alpine/z@1?arch=x86_64", "pkg:apk/alpine/z@2?arch=aarch64", "product-gone"),
        ]:
            with self.subTest(claimed=claimed, now=now):
                lines = self.drift(openvex(statement(products=[claimed])), sbom(now), expect=int(expect == "version-changed"))
                self.assertEqual([line.partition(":")[0] for line in lines], [expect] if expect else [])

    def test_a_part_that_is_gone(self):
        def about_part(status, **more):
            return openvex(dict(statement(status, **more), products=[{"@id": "pkg:npm/a@1.0", "subcomponents": [{"@id": "pkg:npm/b@1.0"}]}]))
        approved = self.sbom("a@1.0", "b@1.0", "c@1.0", depends=[("a@1.0", "b@1.0"), ("a@1.0", "c@1.0")])
        now = self.sbom("a@1.0", "c@2.0", depends=[("a@1.0", "c@2.0")])
        lines = self.drift(about_part("not_affected", justification="vulnerable_code_not_in_execute_path"), now, approved, expect=1)
        self.assertEqual([line.partition(":")[0] for line in lines], ["product-gone", "basis-changed"])
        self.assertIn("(pkg:npm/b 1.0 is gone; pkg:npm/c 1.0 -> 2.0)", lines[1])
        found = about_part("affected", action_statement="update")
        lines = self.drift(about_part("fixed"), now, detected=[found], expect=1)
        self.assertEqual([line.partition(":")[0] for line in lines], ["product-gone", "fixed-but-detected"])
        lines = self.drift(openvex(statement()), now, detected=[found], expect=1)
        self.assertEqual(lines, ["fixed-but-detected: a 1.0: CVE-2026-0001: fixedIn (a scanner finds it in b 1.0)"])
        other = openvex(dict(statement("affected", action_statement="update"), products=[{"@id": "pkg:npm/c@2.0", "subcomponents": [{"@id": "pkg:npm/b@1.0"}]}]))
        lines = self.drift(about_part("fixed"), now, detected=[other])
        self.assertIn("undecided: b 1.0: CVE-2026-0001 has no claim", lines)

    def test_a_scan_that_refers_to_the_sbom(self):
        sbom = dict(self.sbom("a@1.0"), serialNumber="urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79")
        link = "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#a%401.0"
        scan = self.sbom(vulnerabilities=[("CVE-2026-0001", link), ("CVE-2026-0009", link)])
        scan["vulnerabilities"].append({"id": "CVE-2026-0010"})
        lines = self.drift(openvex(statement()), sbom, detected=[scan], expect=1)
        self.assertEqual(lines[0], "fixed-but-detected: a 1.0: CVE-2026-0001: fixedIn (a scanner finds it in a 1.0)")
        self.assertEqual(sorted(lines[1:]), ["undecided: a 1.0: CVE-2026-0009 has no claim", "undecided: a component that the scan does not name: CVE-2026-0010 has no claim"])

    def test_an_alias_that_only_the_scan_has(self):
        def element(type, id, **more):
            return {"type": type, "spdxId": f"urn:{id}", "creationInfo": "_:c", **more}
        ghsa = {"type": "ExternalIdentifier", "externalIdentifierType": "securityOther", "identifier": "GHSA-xxxx-xxxx-xxxx"}
        scan = {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
            {"type": "CreationInfo", "@id": "_:c", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z", "createdBy": ["urn:ann"]},
            element("Person", "ann", name="ann"), element("software_Package", "a", name="a", software_packageUrl="pkg:npm/a@1.0"),
            element("security_Vulnerability", "v", name="CVE-2026-0001", externalIdentifier=[ghsa]),
            element("Relationship", "r", **{"from": "urn:a", "relationshipType": "hasAssociatedVulnerability", "to": ["urn:v"]})]}
        claim = openvex(dict(statement(), vulnerability={"name": "GHSA-xxxx-xxxx-xxxx"}))
        self.assertEqual([line.partition(":")[0] for line in self.drift(claim, self.sbom("a@1.0"), detected=[scan], expect=1)], ["fixed-but-detected"])

    def test_the_newest_statement_of_a_scan_counts(self):
        old = statement("affected", action_statement="update", timestamp="2026-01-01T00:00:00Z")
        scan = openvex(old, statement(timestamp="2026-02-01T00:00:00Z"))
        self.assertEqual(self.drift(openvex(statement()), self.sbom("a@1.0"), detected=[scan]), [])

    def test_the_approved_sbom_tells_what_an_iri_named(self):
        def spdx(version, id):
            package = {"type": "software_Package", "spdxId": id, "creationInfo": "_:c", "name": "firmware", "software_packageVersion": version}
            return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
                {"type": "CreationInfo", "@id": "_:c", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z", "createdBy": ["urn:ann"]},
                {"type": "Person", "spdxId": "urn:ann", "creationInfo": "_:c", "name": "ann"}, package]}
        claim = openvex(dict(self.not_affected, products=[{"@id": "https://e.org/fw"}]))
        for id in ("https://e.org/fw", "https://e.org/new"):
            lines = self.drift(claim, spdx("2.0", id), spdx("1.0", "https://e.org/fw"), expect=1)
            self.assertEqual(lines, ["version-changed: firmware 1.0: CVE-2026-0001: doesNotAffect (the SBOM has only firmware 2.0)"])
        self.assertEqual(self.drift(claim, spdx("1.0", "https://e.org/new"), spdx("1.0", "https://e.org/fw")), [])

    def test_a_tool_of_the_build_is_no_basis(self):
        def spdx(version, scope):
            package = lambda name, version: {"type": "software_Package", "spdxId": f"urn:{name}", "creationInfo": "_:c", "name": name, "software_packageVersion": version, "software_packageUrl": f"pkg:npm/{name}@{version}"}
            needs = {"type": "LifecycleScopedRelationship", "spdxId": "urn:r", "creationInfo": "_:c", "from": "urn:a", "relationshipType": "dependsOn", "scope": scope, "to": ["urn:b"]}
            return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
                {"type": "CreationInfo", "@id": "_:c", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z", "createdBy": ["urn:ann"]},
                {"type": "Person", "spdxId": "urn:ann", "creationInfo": "_:c", "name": "ann"}, package("a", "1.0"), package("b", version), needs]}
        self.assertEqual(self.drift(openvex(self.not_affected), spdx("2", "test"), spdx("1", "test")), [])
        self.assertEqual(len(self.drift(openvex(self.not_affected), spdx("2", "runtime"), spdx("1", "runtime"), expect=1)), 1)

    def test_a_conflict_needs_the_policy(self):
        of = Extract()
        vex = of.sbom(of.vex("Fixed", "fixedIn"), of.vex("Affected", "affects", id="urn:other", creationInfo="_:other", security_actionStatement="update"))
        vex["@graph"] += [{"type": "CreationInfo", "@id": "_:other", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z", "createdBy": ["urn:bob"]},
                          {"type": "Person", "spdxId": "urn:bob", "creationInfo": "_:other", "name": "bob"}]
        (line,) = self.drift(vex, vex, expect=1)
        self.assertTrue(line.startswith("conflict: "), line)
        self.assertEqual(self.drift(vex, vex, policy='authors = ["bob"]'), [])

    def test_a_document_without_a_statement_is_an_error(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "sbom").write_text(json.dumps(self.sbom("a@1.0")), encoding="utf-8")
            p = run("drift", CONTEXT, d / "sbom", d / "sbom", d / "report")
            self.assertEqual((p.returncode, "no VEX statement" in p.stderr, (d / "report").exists()), (2, True, False))


class DetailDocument(unittest.TestCase):
    def setUp(self):
        self.text = (pathlib.Path(__file__).resolve().parent.parent / "docs/vex.md").read_text(encoding="utf-8")
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = pathlib.Path(folder.name)

    def write(self, name, document):
        (self.folder / name).write_text(document if isinstance(document, str) else json.dumps(document), encoding="utf-8")
        return self.folder / name

    def rows(self, heading):
        return [row.strip("| ").split(" | ") for row in re.search(rf"^\| {heading} .+?\n\n", self.text, re.M | re.S)[0].strip().splitlines()[2:]]

    def claim(self, author, status, date="2026-01-15", part=None):
        more = {"not_affected": {"justification": "vulnerable_code_not_in_execute_path"}, "affected": {"action_statement": "Update"}}.get(status, {})
        product = {"@id": "pkg:npm/shop@1.0", **({"subcomponents": [{"@id": part}]} if part else {})}
        time = f"{date}T00:00:00Z"
        return openvex(statement(status, [product], timestamp=time, **more), author=author, timestamp=time, **{"@id": f"https://example.org/{author}/{date}/{status}"})

    def test_the_table_of_vex_merge(self):
        policy, exception = re.findall(r"```toml\n(.+?)```", self.text, re.S)
        acme, upstream = self.claim("Acme", "not_affected"), self.claim("Upstream", "affected")
        cases = [([self.claim("Acme", "affected", "2026-01-01"), self.claim("Acme", "not_affected", "2026-02-01")], None),
                 ([self.claim("Acme", status, "2026-01-01") for status in ("affected", "not_affected")], None),
                 ([acme, self.claim("Upstream", "not_affected", "2026-01-20")], None), ([acme, upstream], None), ([acme, upstream], policy),
                 ([acme, upstream], policy + exception), ([acme, self.claim("Upstream", "affected", part="pkg:npm/log@2.0")], None)]
        rows = self.rows("Claims")
        self.assertEqual(len(rows), len(cases))
        for (claims, _, result), (documents, rules) in zip(rows, cases):
            with self.subTest(claims=claims):
                inputs = [self.write(f"in{place}", document) for place, document in enumerate(documents)]
                options = ["--policy", self.write("policy", rules)] if rules else []
                (self.folder / "out").unlink(missing_ok=True)
                p = run("merge", CONTEXT, self.folder / "out", self.folder / "report", "--to", "openvex", *options, *inputs)
                self.assertEqual(p.returncode, 1 if result.startswith("None") else 0, p.stderr)
                written = json.loads((self.folder / "out").read_text(encoding="utf-8"))["statements"] if p.returncode == 0 else []
                self.assertEqual(sorted(s["status"] for s in written), re.findall(r"`(\w+)`", result))

    def test_the_table_of_vex_drift(self):
        def sbom(shop="1.0", log="2.0", linter="3.0"):
            packages = [package(name, version, f"pkg:npm/{name}@{version}") for name, version in (("shop", shop), ("log", log), ("linter", linter))]
            return spdx2(*packages, relationships=[("DOCUMENT", "DESCRIBES", "shop"), ("shop", "DEPENDS_ON", "log"), ("linter", "DEV_DEPENDENCY_OF", "shop")])
        scan = lambda name, version: openvex(statement("affected", [f"pkg:npm/{name}@{version}"], action_statement="Update"), author="Scanner")
        rows = self.rows("Claim about")
        for claim, today, finding in rows:
            with self.subTest(claim=claim, today=today):
                found = re.match(r"`(\w+)` (\d\.\d)$", today)
                current = spdx2(package("other", "1", "pkg:npm/other@1")) if today == "No `shop`" else sbom(**dict([found.groups()] if found else []))
                named = re.match(r"The scanner names `(\w+)`$", today)
                options = ["--detected", self.write("scan", scan(named[1], {"shop": "1.0", "log": "2.0"}[named[1]]))] if named else []
                self.assertTrue(found or named or today in ("No change", "No `shop`"), today)
                p = run("drift", CONTEXT, self.write("vex", self.claim("Acme", claim.strip("`"))), self.write("sbom", current), self.folder / "report",
                        "--approved", self.write("approved", sbom()), *options)
                reported = set(re.findall(r"^vex-drift/([\w-]+):", p.stdout + p.stderr, re.M)) - {"not-checked"}
                self.assertEqual(reported, set(re.findall(r"`(.+?)`", finding)))
                self.assertEqual(p.returncode, int(bool(reported - {"product-gone"})))


class Extract(unittest.TestCase):
    def extract(self, sbom, *formats, expect=0):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "in").write_text(json.dumps(sbom), encoding="utf-8")
            p = run("extract", CONTEXT, d / "in", d / "report", "--openvex", d / "vex", "--sbom", d / "rest")
            self.assertEqual(p.returncode, expect, p.stderr)
            if expect:
                self.assertFalse((d / "vex").exists() or (d / "rest").exists())
                return p.stderr
            self.assertEqual(run("validate", CONTEXT, d / "vex", d / "x").returncode, 0)
            checked = subprocess.run([BOMSMITH, "validate", "spdx3", CONTEXT, d / "rest", d / "x"], capture_output=True, text=True, timeout=60)
            self.assertEqual(checked.returncode, 0, checked.stdout)
            read = lambda name: json.loads((d / name).read_text(encoding="utf-8"))
            return read("vex"), read("rest"), read("report")

    def sbom(self, *elements, **document):
        vulnerability = {"type": "security_Vulnerability", "spdxId": "urn:v", "name": "CVE-2026-0001",
                         "externalIdentifier": [{"type": "ExternalIdentifier", "externalIdentifierType": "securityOther", "identifier": "GHSA-1"}]}
        packages = [{"type": "software_Package", "spdxId": "urn:p", "name": "p", "software_packageUrl": "pkg:npm/p@1", "suppliedBy": "urn:maker"},
                    {"type": "software_Package", "spdxId": "urn:q", "name": "q", "externalIdentifier": [
                        {"type": "ExternalIdentifier", "externalIdentifierType": "cpe23", "identifier": "cpe:2.3:a:x:q:1:*:*:*:*:*:*:*"}],
                     "externalRef": [{"type": "ExternalRef", "externalRefType": "securityAdvisory", "locator": ["https://example.org/advisories"]}]}]
        agents = [{"type": "Person", "spdxId": f"urn:{name}", "name": name} for name in ("maker", "tester", "ann")]
        elements = [*agents, *packages, vulnerability, *elements]
        ids = [e["spdxId"] for e in elements]
        info = lambda name, who: {"type": "CreationInfo", "@id": name, "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z", "createdBy": [who]}
        of_ann = [vulnerability, *(e for e in elements if "Vex" in e["type"])]
        return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
            info("_:c", "urn:maker"), info("_:ann", "urn:ann"),
            {"type": "SpdxDocument", "spdxId": "urn:d", "creationInfo": "_:c", "element": [*ids, "urn:s"], "rootElement": ["urn:s"], "profileConformance": ["core", "software", "security"], **document},
            {"type": "software_Sbom", "spdxId": "urn:s", "creationInfo": "_:c", "element": ids, "rootElement": ["urn:p"]},
            *({"creationInfo": "_:ann" if e in of_ann else "_:c", **e} for e in elements)]}

    def vex(self, kind, status, to=("urn:p",), id="urn:vex", **more):
        return {"type": f"security_Vex{kind}VulnAssessmentRelationship", "spdxId": id, "from": "urn:v", "relationshipType": status, "to": list(to), **more}

    def details(self, report):
        return sorted(loss["detail"] for loss in report["openvex"]["losses"])

    def test_values_of_the_cyclonedx_analysis_are_losses(self):
        entry = lambda number, state, **analysis: {"bom-ref": f"v{number}", "id": f"CVE-2026-{number}", "analysis": {"state": state, **analysis}, "affects": [{"ref": "a"}]}
        old = entry(3, "exploitable", detail="update")
        old["affects"][0]["versions"] = [{"version": "1.0", "status": "affected"}]
        annotation = {"subjects": ["v1"], "annotator": {"individual": {"name": "Z"}}, "timestamp": "2026-01-01T00:00:00Z", "text": "secret"}
        sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "library", "name": "a", "bom-ref": "a", "purl": "pkg:npm/a@1.0"}],
                "vulnerabilities": [entry(1, "resolved", detail="backported"), entry(2, "exploitable", response=["update"], firstIssued="2025-03-01T00:00:00Z"), old],
                "annotations": [annotation], "compositions": [{"aggregate": "complete", "vulnerabilities": ["v1"]}, {"aggregate": "complete", "assemblies": ["a"]}]}
        _, rest, report = self.extract(sbom)
        lost = self.details(report)
        self.assertIn('affects/versions: [{"status":"affected","version":"1.0"}]', lost)
        self.assertEqual([loss for loss in lost if loss.startswith("analysis")], ['analysis/detail: "backported"', 'analysis/firstIssued: "2025-03-01T00:00:00Z"'])
        self.assertNotIn("secret", json.dumps(rest))
        self.assertNotIn("v1", json.dumps(rest))

    def test_what_is_about_a_statement_is_a_loss(self):
        note = {"type": "Annotation", "spdxId": "urn:note", "annotationType": "other", "subject": "urn:v", "statement": "look here"}
        patch = {"type": "Relationship", "spdxId": "urn:patch", "from": "urn:vex", "relationshipType": "patchedBy", "to": ["urn:q"]}
        found = {"type": "Relationship", "spdxId": "urn:has", "from": "urn:q", "relationshipType": "hasAssociatedVulnerability", "to": ["urn:v"]}
        tagged = self.vex("Fixed", "fixedIn", extension=[{"type": "extension_CdxPropertiesExtension", "extension_cdxProperty": [
            {"type": "extension_CdxPropertyEntry", "extension_cdxPropName": "ticket", "extension_cdxPropValue": "SEC-1"}]}])
        _, _, report = self.extract(self.sbom(tagged, note, patch, found))
        self.assertEqual(self.details(report), ["Annotation look here", "Relationship hasAssociatedVulnerability urn:v", "Relationship patchedBy urn:q", "extension: ticket: SEC-1"])

    def test_an_author_without_a_name_counts(self):
        sbom = self.sbom(self.vex("Fixed", "fixedIn"), self.vex("Fixed", "fixedIn", id="urn:other", creationInfo="_:other"))
        sbom["@graph"].append({"type": "CreationInfo", "@id": "_:other", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z", "createdBy": ["https://example.com/bob"]})
        vex, _, report = self.extract(sbom)
        self.assertEqual(vex["author"], "ann, https://example.com/bob")
        self.assertIn("spdx3-to-openvex/several-authors", [w["pattern"] for w in report["openvex"]["warnings"]])

    def test_a_document_without_an_sbom_leaves_no_sbom(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "in").write_text(json.dumps(openvex(statement())), encoding="utf-8")
            self.assertEqual(run("to-spdx3", CONTEXT, d / "in", d / "graph", d / "report").returncode, 0)
            self.assertIn("no SBOM is left", self.extract(json.loads((d / "graph").read_text(encoding="utf-8")), expect=2))
            p = run("extract", CONTEXT, d / "graph", d / "report", "--openvex", d / "graph")
            self.assertEqual((p.returncode, "no other argument" in p.stderr), (2, True))

    def test_two_packages_with_one_package_url_are_one_product(self):
        same = {"type": "software_Package", "spdxId": "urn:same", "name": "p-dev", "software_packageUrl": "pkg:npm/p@1"}
        vex, _, _ = self.extract(self.sbom(same, self.vex("Fixed", "fixedIn", ["urn:p", "urn:same"])))
        self.assertEqual([p["@id"] for p in vex["statements"][0]["products"]], ["pkg:npm/p@1"])

    def test_a_creator_that_another_creator_needs_stays(self):
        idle = {"type": "Person", "spdxId": "urn:idle", "name": "idle", "creationInfo": "_:ann"}
        _, rest, _ = self.extract(self.sbom(idle, self.vex("Fixed", "fixedIn")))
        self.assertIn("urn:ann", [e.get("spdxId") for e in rest["@graph"]])

    def test_an_external_vulnerability_leaves_too(self):
        found = {"type": "Relationship", "spdxId": "urn:has", "from": "urn:p", "relationshipType": "hasAssociatedVulnerability", "to": ["https://example.org/vuln"]}
        _, rest, _ = self.extract(self.sbom(self.vex("Fixed", "fixedIn"), found, **{"import": [{"type": "ExternalMap", "externalSpdxId": "https://example.org/vuln"}]}))
        self.assertNotIn("https://example.org/vuln", json.dumps(rest))

    def test_the_statements_leave_the_sbom(self):
        affects = self.vex("Affected", "affects", ["urn:p", "urn:q"], security_actionStatement="update", security_vexVersion="2", suppliedBy="urn:tester")
        score = {"type": "security_CvssV3VulnAssessmentRelationship", "spdxId": "urn:cvss", "from": "urn:v", "relationshipType": "hasAssessmentFor", "to": ["urn:p"],
                 "security_score": 9.8, "security_severity": "critical", "security_vectorString": "CVSS:3.1/AV:N"}
        found = {"type": "Relationship", "spdxId": "urn:has", "from": "urn:p", "relationshipType": "hasAssociatedVulnerability", "to": ["urn:v"]}
        vex, rest, report = self.extract(self.sbom(affects, score, found))
        [statement] = vex["statements"]
        self.assertEqual((vex["author"], vex["timestamp"], vex["version"]), ("ann", "2026-01-01T00:00:00Z", 1))
        self.assertTrue(vex["@id"].startswith("urn:uuid:"))
        self.assertEqual((statement["status"], statement["action_statement"], statement["version"], statement["supplier"]), ("affected", "update", 2, "tester"))
        self.assertEqual(statement["vulnerability"], {"@id": "urn:v", "name": "CVE-2026-0001", "aliases": ["GHSA-1"]})
        self.assertEqual([p["@id"] for p in statement["products"]], ["pkg:npm/p@1", "urn:q"])
        [warning] = report["openvex"]["warnings"]
        self.assertEqual((warning["pattern"], warning["location"]), ("spdx3-to-openvex/no-purl", "urn:q"))
        self.assertIn("cpe:2.3:a:x:q", warning["detail"])
        self.assertEqual([loss["location"] for loss in report["openvex"]["losses"]], ["urn:cvss"])
        c = Converted(rest, {})
        self.assertNotIn("security_", json.dumps(rest))
        self.assertEqual(sorted(c.of("SpdxDocument")[0]["profileConformance"]), ["core", "software"])
        self.assertEqual(sorted(e["name"] for e in c.of("Person")), ["maker"])
        self.assertIn("https://example.org/advisories", json.dumps(rest))
        self.assertEqual(c.of("Relationship"), [])
        self.assertEqual(report["removed"]["security_Vulnerability"], 1)

    def test_a_part_and_the_losses_of_a_statement(self):
        part = self.vex("NotAffected", "doesNotAffect", security_justificationType="componentNotPresent", security_assessedElement="urn:q", security_vexVersion="1.2", security_impactStatementTime="2026-01-02T00:00:00Z")
        gone = self.vex("Fixed", "fixedIn", id="urn:gone", security_withdrawnTime="2026-01-03T00:00:00Z")
        vex, _, report = self.extract(self.sbom(part, gone))
        [statement] = vex["statements"]
        self.assertEqual([p["@id"] for p in statement["products"][0]["subcomponents"]], ["urn:q"])
        self.assertNotIn("version", statement)
        self.assertEqual(sorted((loss["location"], loss["detail"].split(":")[0]) for loss in report["openvex"]["losses"]),
                         [("urn:gone", "the statement was withdrawn"), ("urn:vex", "impactStatementTime"), ("urn:vex", "vexVersion")])

    def test_the_statements_are_in_the_order_of_time(self):
        late = self.vex("Fixed", "fixedIn", id="urn:a", security_publishedTime="2026-03-01T00:00:00Z")
        early = self.vex("UnderInvestigation", "underInvestigationFor", id="urn:b", security_publishedTime="2026-02-01T00:00:00Z")
        vex, _, _ = self.extract(self.sbom(late, early))
        self.assertEqual([s["@id"] for s in vex["statements"]], ["urn:b", "urn:a"])

    def test_the_rating_of_cyclonedx_is_a_loss(self):
        sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "library", "name": "a", "bom-ref": "a", "purl": "pkg:npm/a@1"}],
                "vulnerabilities": [{"id": "CVE-2026-1", "affects": [{"ref": "a"}], "ratings": [{"score": 9.8}], "analysis": {"state": "not_affected", "justification": "code_not_reachable"}},
                                    {"id": "CVE-2026-2", "affects": [{"ref": "a"}]}]}
        vex, _, report = self.extract(sbom)
        self.assertEqual([s["vulnerability"]["name"] for s in vex["statements"]], ["CVE-2026-1"])
        self.assertEqual(sorted(loss["detail"].split(":")[0] for loss in report["openvex"]["losses"]), ["CVE-2026-2", "ratings"])

    def test_an_sbom_without_a_statement_is_an_error(self):
        self.assertIn("no VEX statement", self.extract(self.sbom(), expect=2))

    def test_openvex_comes_back(self):
        document = openvex(
            statement("not_affected", [{"@id": "pkg:npm/a@1.0", "hashes": {"sha-256": "a" * 64, "blake2s-256": "b" * 64}, "subcomponents": [{"@id": "pkg:npm/x@1"}]}, "https://example.org/b"],
                      justification="component_not_present", impact_statement="gone", timestamp="2026-01-02T00:00:00Z", **{"@id": "https://example.org/s1"}),
            statement("fixed", ["pkg:npm/b@1.0"], action_statement="none", timestamp="2026-01-03T00:00:00Z", supplier="Sup <s@example.org>"),
            role="r", tooling="vexctl", version=3, last_updated="2026-01-05T00:00:00Z", timestamp="2026-01-01T00:00:00Z")
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "in").write_text(json.dumps(document), encoding="utf-8")
            self.assertEqual(run("to-spdx3", CONTEXT, d / "in", d / "spdx3", d / "x").returncode, 0)
            self.assertEqual(run("extract", CONTEXT, d / "spdx3", d / "report", "--openvex", d / "out").returncode, 0)
            back = json.loads((d / "out").read_text(encoding="utf-8"))
            self.assertEqual(json.loads((d / "report").read_text(encoding="utf-8"))["openvex"]["losses"], [])
        said = lambda d: sorted((s["status"], v["name"], p["@id"], json.dumps(p.get("hashes"), sort_keys=True), [q["@id"] for q in p.get("subcomponents", [])],
                                 *(s.get(k) for k in ("justification", "impact_statement", "action_statement", "timestamp", "supplier")))
                                for s in d["statements"] for v in [s["vulnerability"]] for p in s["products"])
        self.assertEqual(said(back), said(document))
        self.assertEqual({k: v for k, v in back.items() if k != "statements"}, {k: v for k, v in document.items() if k != "statements"})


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
