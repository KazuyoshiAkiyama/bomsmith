#!/usr/bin/env python3
import json
import pathlib
import subprocess
import tempfile
import time
import unittest

from binary import BOMSMITH, ROOT

CONTEXT = ROOT / "spec-sources/spdx-context.jsonld"
NS = "https://e.org/t#"
CORE = "https://spdx.org/rdf/3.0.1/terms/Core/"


def document(*nodes, **fields):
    package = {"type": "software_Package", "spdxId": NS + "p", "creationInfo": "_:c", "name": "p", **fields}
    return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
        {"type": "CreationInfo", "@id": "_:c", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z", "createdBy": [NS + "a"]},
        {"type": "Organization", "spdxId": NS + "a", "creationInfo": "_:c", "name": "A"},
        {k: v for k, v in package.items() if v is not None}, *({"creationInfo": "_:c", **n} for n in nodes)]}


def relationship(*to, name="r", **fields):
    return {"type": "Relationship", "spdxId": NS + name, "from": NS + "p", "relationshipType": "dependsOn", "to": list(to), **fields}


def expression(text):
    return document({"type": "simplelicensing_LicenseExpression", "spdxId": NS + "l", "simplelicensing_licenseExpression": text})


def bomsmith(doc, *options, format="spdx3"):
    with tempfile.TemporaryDirectory() as d:
        source, report = pathlib.Path(d, "in.json"), pathlib.Path(d, "report.json")
        source.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding="utf-8")
        p = subprocess.run([BOMSMITH, "check", format, CONTEXT, source, report, *options], capture_output=True, text=True, timeout=60)
        packs = json.loads(report.read_text(encoding="utf-8"))["checks"] if report.exists() else None
        return p.returncode, packs


def results(doc, *packs):
    _, found = bomsmith(doc, *(x for p in packs for x in ("--pack", p)))
    return [(r["component"].rsplit(":", 1)[-1], r["focus"].removeprefix(NS), "/".join(p.rsplit("/", 1)[-1] for p in r["path"]),
             r.get("value", "").removeprefix(NS)) for p in found for r in p["results"]]


class Command(unittest.TestCase):
    def test_a_valid_document_exits_with_0_after_two_packs(self):
        code, packs = bomsmith(document())
        self.assertEqual((code, [p["id"] for p in packs]), (0, ["spdx-3.0.1", "core"]))

    def test_a_violation_exits_with_1(self):
        self.assertEqual(bomsmith(document(name=5, software_packageUrl="x"))[0], 1)

    def test_a_rule_of_the_model_says_what_is_wrong(self):
        _, packs = bomsmith(document(name=["a", "b"], verifiedUsing=[{"type": "Hash", "algorithm": "sha256"}]))
        self.assertEqual({(r["component"], r["message"]) for r in packs[0]["results"]}, {
            ("maxCount", "the number of values is 2, and the rule allows at most 1"),
            ("minCount", "the number of values is 0, and the rule needs at least 1")})

    def test_the_other_formats_need_a_pack(self):
        for format in ("json", "tv", "cdx"):
            self.assertEqual(bomsmith("{}", format=format), (2, None))

    def test_a_pack_finds_what_an_input_of_another_format_does_not_state(self):
        def ntia(format, doc):
            _, [pack] = bomsmith(doc, "--pack", "ntia", format=format)
            return sorted(r["rule"].rsplit(":", 1)[-1] for r in pack["results"])
        missing = ["AuthorOfSbomData", "ComponentVersion", "DependencyRelationship", "OtherUniqueIdentifiers", "SupplierName", "Timestamp"]
        document = {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": "d", "documentNamespace": "https://e.org/d",
                    "creationInfo": {"creators": ["Tool: t"]}, "packages": [{"SPDXID": "SPDXRef-a", "name": "a", "downloadLocation": "NONE"}]}
        self.assertEqual(ntia("json", document), missing)
        lines = ("SPDXVersion: SPDX-2.3", "DataLicense: CC0-1.0", "SPDXID: SPDXRef-DOCUMENT", "DocumentName: d", "DocumentNamespace: https://e.org/d",
                 "Creator: Tool: t", "PackageName: a", "SPDXID: SPDXRef-a", "PackageDownloadLocation: NONE", "")
        self.assertEqual(ntia("tv", "\n".join(lines)), missing)
        bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "library", "name": "a"}]}
        self.assertEqual(ntia("cdx", bom), missing)
        _, [pack] = bomsmith(document, "--pack", "ntia", format="json")
        self.assertEqual({r["location"] for r in pack["results"]}, {"", "/packages/0"})
        author = {"timestamp": "2026-01-01T00:00:00Z", "authors": [{"name": "Ann"}]}
        component = {"type": "library", "name": "a", "bom-ref": "a", "version": "1", "purl": "pkg:npm/a@1", "supplier": {"name": "S"}}
        self.assertEqual(ntia("cdx", dict(bom, metadata=author, components=[component, dict(component, **{"bom-ref": "b", "name": "b"})],
                                          dependencies=[{"ref": "a", "dependsOn": ["b"]}])), [])

    def test_a_line_that_is_not_read_gives_a_warning(self):
        with tempfile.TemporaryDirectory() as d:
            source = pathlib.Path(d, "in.spdx")
            source.write_text("no tag\n", encoding="utf-8")
            p = subprocess.run([BOMSMITH, "check", "tv", CONTEXT, source, pathlib.Path(d, "r.json"), "--pack", "core"], capture_output=True, text=True)
            self.assertIn("did not read each line", p.stderr)

    def test_the_hash_of_the_distribution_file_is_a_hash_of_the_package(self):
        def rules(**fields):
            package = {"SPDXID": "SPDXRef-a", "name": "a", "downloadLocation": "NONE", **fields}
            document = {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": "d", "documentNamespace": "https://e.org/d",
                        "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: t"]}, "packages": [package]}
            _, packs = bomsmith(document, "--pack", "cisa", "--pack", "bsi-tr-03183-2", format="json")
            return [r["rule"].rsplit(":", 1)[-1] for p in packs for r in p["results"] if r["rule"].endswith("Hash")]
        checksums = [{"algorithm": "SHA512", "checksumValue": "a" * 128}]
        self.assertEqual(rules(packageFileName="a.tgz"), ["ComponentHash", "Hash"])
        self.assertEqual(rules(checksums=checksums), [])
        self.assertEqual(rules(checksums=checksums, packageFileName="a.tgz"), [])

    def test_a_result_has_the_place_of_the_element_and_not_of_a_reference(self):
        doc = document({**relationship(NS + "a"), "from": {"@id": NS + "p"}})
        doc["@graph"].reverse()
        _, [pack] = bomsmith(doc, "--pack", "ntia")
        at = next(i for i, n in enumerate(doc["@graph"]) if n["type"] == "software_Package")
        self.assertEqual({r["location"] for r in pack["results"] if r["focus"] == NS + "p"}, {f"/@graph/{at}"})
        refs = ["a b", "a%20b", "pkg:npm/l@1#x"]
        bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "library", "name": "n", "bom-ref": ref} for ref in refs]}
        _, [pack] = bomsmith(bom, "--pack", "ntia", format="cdx")
        found = {r["focus"].rsplit("#", 1)[-1]: r["location"] for r in pack["results"] if r["rule"].endswith("ComponentVersion")}
        self.assertEqual(found, {"a%20b": "/components/0", "a%2520b": "/components/1", "pkg%3Anpm%2Fl%401%23x": "/components/2"})

    def test_an_option_that_is_given_twice(self):
        _, packs = bomsmith(document(), "--pack", "core", "--pack", "core")
        self.assertEqual([p["id"] for p in packs], ["core"])
        self.assertEqual(bomsmith(document(), "--sarif", "a", "--sarif", "b"), (2, None))

    def test_a_document_of_one_element_needs_no_graph(self):
        whole = document()
        [info, agent, _] = whole["@graph"]
        doc = {"@context": whole["@context"], **agent, "creationInfo": {k: v for k, v in info.items() if k != "@id"}}
        self.assertEqual(bomsmith(doc)[0], 0)

    def test_the_report_does_not_depend_on_the_folder_of_the_input(self):
        bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "library", "name": "a"}]}
        self.assertEqual(*(bomsmith(bom, "--pack", "ntia", format="cdx") for _ in range(2)))

    def test_a_warning_alone_exits_with_0(self):
        person = {"type": "Person", "spdxId": NS + "b", "name": "B",
                  "externalIdentifier": [{"type": "ExternalIdentifier", "externalIdentifierType": "email", "identifier": "no address"}]}
        code, packs = bomsmith(document(person), "--pack", "core")
        self.assertEqual((code, packs[0]["violations"], packs[0]["warnings"]), (0, 0, 1))

    def test_a_wrong_argument_or_input_exits_with_2_and_writes_nothing(self):
        self.assertEqual(bomsmith(document(), "--pack", "other"), (2, None))
        self.assertEqual(bomsmith("{"), (2, None))


class Model(unittest.TestCase):
    def test_required_and_repeated_properties(self):
        self.assertEqual(results(document(creationInfo=None), "spdx-3.0.1"), [("minCount", "p", "creationInfo", "")])
        self.assertEqual(results(document(name=["a", "b"]), "spdx-3.0.1"), [("maxCount", "p", "name", "")])

    def test_the_class_of_a_value(self):
        self.assertEqual(results(document(suppliedBy=NS + "p"), "spdx-3.0.1"), [("class", "p", "suppliedBy", "p")])

    def test_a_subclass_is_enough(self):
        self.assertEqual(results(document(suppliedBy=NS + "a"), "spdx-3.0.1"), [])

    def test_an_element_that_an_external_map_declares(self):
        other = "https://e.org/other#x"
        self.assertEqual(results(document(relationship(other)), "spdx-3.0.1"), [("class", "r", "to", other)])
        declared = {"type": "SpdxDocument", "spdxId": NS + "d", "rootElement": [NS + "p"],
                    "import": [{"type": "ExternalMap", "externalSpdxId": other}]}
        self.assertEqual(results(document(relationship(other), declared), "spdx-3.0.1"), [])

    def test_a_declaration_drops_only_results_about_the_class(self):
        other = "https://e.org/other#x"
        declared = {"type": "SpdxDocument", "spdxId": NS + "d", "rootElement": [NS + "p"],
                    "import": [{"type": "ExternalMap", "externalSpdxId": other}]}
        self.assertIn(("datatype", "p", "name", other), results(document(declared, name={"@id": other}), "spdx-3.0.1"))

    def test_an_individual_of_the_model_has_a_class_and_is_not_checked(self):
        self.assertEqual(results(document(relationship(CORE + "NoneElement")), "spdx-3.0.1"), [])

    def test_a_declaration_does_not_drop_a_wrong_class_in_the_document(self):
        doc = document({"type": "SpdxDocument", "spdxId": NS + "d", "rootElement": [NS + "p"],
                        "import": [{"type": "ExternalMap", "externalSpdxId": NS + "p"}]}, suppliedBy=NS + "p")
        self.assertIn(("class", "p", "suppliedBy", "p"), results(doc, "spdx-3.0.1"))

    def test_an_abstract_class_is_no_type_of_an_element(self):
        for name in ("Artifact", "simplelicensing_AnyLicenseInfo", "expandedlicensing_ExtendableLicense"):
            with self.subTest(name):
                found = results(document({"type": name, "spdxId": NS + "z"}), "spdx-3.0.1")
                self.assertTrue([r for r in found if r[1:3] == ("z", "22-rdf-syntax-ns#type")], found)

    def test_a_day_that_no_calendar_has(self):
        for day, count in (("2026-02-29", 1), ("2028-02-29", 0), ("2100-02-29", 1), ("2026-04-31", 1), ("2026-11-31", 1), ("2026-12-31", 0)):
            with self.subTest(day):
                self.assertEqual(len(results(document(builtTime=day + "T00:00:00Z"), "spdx-3.0.1")), count)

    def test_thousands_of_external_references_take_little_time(self):
        there = [f"https://e.org/x#{i}" for i in range(16000)]
        doc = document(relationship(*there), {"type": "SpdxDocument", "spdxId": NS + "d", "rootElement": [NS + "p"],
                                              "import": [{"type": "ExternalMap", "externalSpdxId": i} for i in there]})
        start = time.monotonic()
        self.assertEqual(results(doc, "core"), [])
        self.assertLess(time.monotonic() - start, 20)

    def test_an_hour_of_24_is_not_compared(self):
        def times(first, last):
            return results(document({"type": "security_VexNotAffectedVulnAssessmentRelationship", "spdxId": NS + "v", "from": NS + "p",
                                     "relationshipType": "doesNotAffect", "to": [NS + "p"], "security_publishedTime": first,
                                     "security_modifiedTime": last}), "cisa-vex")
        found = lambda *t: [r for r in times(*t) if r[0] == "lessThanOrEquals"]
        self.assertEqual(found("2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"), [])
        self.assertEqual(len(found("2026-01-02T00:00:00Z", "2026-01-01T00:00:00Z")), 1)
        self.assertEqual(len(found("2026-01-01T00:00:00Z", "2026-01-01T24:00:00Z")), 1)

    def test_thousands_of_relationships_of_one_element_take_little_time(self):
        doc = document(*(relationship(NS + "p", name=f"r{i}") for i in range(32000)))
        start = time.monotonic()
        self.assertEqual(results(doc, "spdx-3.0.1"), [])
        self.assertLess(time.monotonic() - start, 6)

    def test_too_many_pairs_of_a_relationship_are_an_input_error(self):
        ends = [f"{NS}n{i}" for i in range(3000)]
        self.assertEqual(bomsmith(document(relationship(*ends, **{"from": ends}))), (2, None))

    def test_the_form_of_a_time(self):
        self.assertEqual(results(document(builtTime="2026-01-01T00:00:00+09:00"), "spdx-3.0.1"),
                         [("pattern", "p", "builtTime", "2026-01-01T00:00:00+09:00")])


class HostFunctions(unittest.TestCase):
    def accepted(self, doc):
        return not results(doc, "core")

    def test_license_expressions(self):
        for text, valid in (("MIT", True), ("mit", True), ("GPL-2.0", True), ("GPL-2.0-only+", True), ("MIT AND (Apache-2.0 OR 0BSD)", True),
                            ("(MIT)OR(0BSD)", True), ("GPL-2.0-only WITH Classpath-exception-2.0", True), ("DocumentRef-a:LicenseRef-b", True),
                            ("GPL-2.0-only with AdditionRef-x", True), ("", False), ("MIT and 0BSD or Zlib", True), ("MIT AND", False), ("MIT 0BSD", False), ("(MIT", False),
                            ("MIT)", False), ("MIT And 0BSD", False), ("MIT WITH MIT", False), ("(MIT) WITH Classpath-exception-2.0", False),
                            ("licenseref-a", False), ("NOASSERTION", False), ("MIT +", False)):
            with self.subTest(text):
                self.assertEqual(self.accepted(expression(text)), valid)

    def test_a_component_gives_its_message(self):
        _, found = bomsmith(document(software_packageUrl="x"), "--pack", "core")
        self.assertEqual([r["message"] for r in found[0]["results"]], ["'x' is not a valid Package URL"])

    def test_package_urls(self):
        for text, valid in (("pkg:npm/a@1.0", True), ("pkg:npm/%40s/a", True), ("pkg:npm/@s/a@1", True), ("pkg://npm/a", True),
                            ("pkg:deb/debian/a@1?arch=x&b=#sub/dir", True), ("npm/a", False), ("pkg:npm", False), ("pkg:npm/", False),
                            ("pkg:3n/a", False), ("PKG:npm/a", False), ("pkg:npm/a?1=b", False)):
            with self.subTest(text):
                self.assertEqual(self.accepted(document(software_packageUrl=text)), valid)

    def test_hash_values_have_the_length_of_their_algorithm(self):
        for algorithm, value, valid in (("sha256", "aF" * 32, True), ("sha256", "0" * 63, False), ("sha1", "0" * 40, True),
                                        ("md5", "g" * 32, False), ("other", "xyz", True)):
            with self.subTest(algorithm=algorithm, value=value):
                self.assertEqual(self.accepted(document(verifiedUsing=[{"type": "Hash", "algorithm": algorithm, "hashValue": value}])), valid)

    def test_two_equal_hashes_give_one_result(self):
        wrong = {"type": "Hash", "algorithm": "sha256", "hashValue": "0"}
        self.assertEqual(len(results(document(verifiedUsing=[{**wrong, "comment": "a"}, {**wrong, "comment": "b"}]), "core")), 1)

    def test_cpe_names(self):
        for kind, text, valid in (("cpe23", "cpe:2.3:a:b:c:1.0:*:*:en-us:*:*:*:*", True), ("cpe23", "cpe:2.3:a:b:c\\!:1:*:*:*:*:*:*:*", True),
                                  ("cpe23", "cpe:2.3:a:b", False), ("cpe22", "cpe:/a:b:c", True), ("cpe22", "cpe:a:b", False)):
            with self.subTest(text):
                doc = document(externalIdentifier=[{"type": "ExternalIdentifier", "externalIdentifierType": kind, "identifier": text}])
                self.assertEqual(self.accepted(doc), valid)


class Packs(unittest.TestCase):
    def test_ntia_requires_a_supplier_and_a_version(self):
        missing = results(document(), "ntia")
        self.assertIn(("qualifiedMinCount", "p", "suppliedBy", ""), missing)
        self.assertIn(("qualifiedMinCount", "p", "packageVersion", ""), missing)
        complete = results(document(suppliedBy=NS + "a", software_packageVersion="1"), "ntia")
        self.assertFalse([r for r in complete if r[2]])

    def test_bsi_requires_a_hash_from_its_list(self):
        def with_hash(algorithm):
            message = "hash"
            _, packs = bomsmith(document(verifiedUsing=[{"type": "Hash", "algorithm": algorithm, "hashValue": "0" * 128}]), "--pack", "bsi-tr-03183-2")
            return [r for r in packs[0]["results"] if message in r["message"].lower() and r["focus"] == NS + "p"]
        self.assertTrue(with_hash("md5"))
        self.assertFalse(with_hash("sha512"))

    def test_bsi_finds_the_file_name_through_a_relationship(self):
        def without_file_name(*nodes):
            _, packs = bomsmith(document(*nodes), "--pack", "bsi-tr-03183-2")
            return [r.get("value") for r in packs[0]["results"] if "file name" in r["message"].lower() or "filename" in r["message"].lower()]
        self.assertEqual(without_file_name(), [NS + "p"])
        file = {"type": "software_File", "spdxId": NS + "f", "name": "p.so"}
        self.assertEqual(without_file_name(file, relationship(NS + "f", relationshipType="contains")), [])

    def rules_that_fail(self, pack, *nodes, **fields):
        _, [result] = bomsmith(document(*nodes, **fields), "--pack", pack)
        return {r["rule"].rsplit(":", 1)[-1] for r in result["results"] if r["focus"] == NS + "p"}

    def test_a_blank_text_and_noassertion_state_nothing(self):
        agent = {"type": "Organization", "spdxId": NS + "s"}
        license = {"type": "simplelicensing_LicenseExpression", "spdxId": NS + "l"}
        of_license = relationship(NS + "l", relationshipType="hasDeclaredLicense")
        def fails(rule, pack, text):
            identifier = {"type": "ExternalIdentifier", "externalIdentifierType": "other", "identifier": text}
            nodes, fields = {
                "ComponentName": ([], {"name": text}),
                "ComponentVersion": ([], {"software_packageVersion": text}),
                "SupplierName": ([{**agent, "name": text}], {"suppliedBy": NS + "s"}),
                "ComponentProducer": ([{**agent, "name": text}], {"originatedBy": [NS + "s"]}),
                "ComponentLicense": ([{**license, "simplelicensing_licenseExpression": text}, of_license], {}),
                "ComponentHash": ([], {"verifiedUsing": [{"type": "Hash", "algorithm": "sha256", "hashValue": text}]}),
                "ComponentIdentifiers": ([], {"externalIdentifier": [identifier]}),
            }[rule]
            return rule in self.rules_that_fail(pack, *nodes, **fields)
        for rule, pack in (("ComponentName", "ntia"), ("ComponentVersion", "ntia"), ("SupplierName", "ntia"), ("ComponentProducer", "cisa"),
                           ("ComponentLicense", "cisa"), ("ComponentHash", "cisa"), ("ComponentIdentifiers", "cisa")):
            for text, says_nothing in (("", True), (" \n", True), ("NOASSERTION", True), ("NOASSERTION\n", True), ("NONE", False), (" a\n", False)):
                with self.subTest(rule, text=text):
                    self.assertEqual(fails(rule, pack, text), says_nothing)

    def test_the_license_individual_for_no_assertion_states_no_license(self):
        for name, says_nothing in (("NoAssertionLicense", True), ("NoneLicense", False)):
            to = relationship("https://spdx.org/rdf/3.0.1/terms/ExpandedLicensing/" + name, relationshipType="hasConcludedLicense")
            for pack, rule in (("cisa", "ComponentLicense"), ("bsi-tr-03183-2", "DistributionLicences")):
                self.assertEqual(rule in self.rules_that_fail(pack, to), says_nothing)

    def test_a_license_expression_of_only_noassertion_states_no_license(self):
        for text, says_nothing in (("(NOASSERTION)", True), ("NOASSERTION AND NOASSERTION", True), ("NOASSERTION AND MIT", False)):
            nodes = [{"type": "simplelicensing_LicenseExpression", "spdxId": NS + "l", "simplelicensing_licenseExpression": text}, relationship(NS + "l", relationshipType="hasDeclaredLicense")]
            self.assertEqual("ComponentLicense" in self.rules_that_fail("cisa", *nodes), says_nothing)

    def test_a_supplier_has_a_name_or_an_identifier_or_is_in_another_document(self):
        email = [{"type": "ExternalIdentifier", "externalIdentifierType": "email", "identifier": "a@e.org"}]
        for fields, to, says_nothing in (({}, NS + "s", True), ({"externalIdentifier": email}, NS + "s", False), ({"name": "S"}, NS + "s", False),
                                         ({}, "https://e.org/other#s", False), ({}, CORE + "NoAssertionElement", True)):
            with self.subTest(fields, to=to):
                supplier = {"type": "Organization", "spdxId": NS + "s", **fields}
                self.assertEqual("SupplierName" in self.rules_that_fail("ntia", supplier, suppliedBy=to), says_nothing)
                vex = {"type": "security_VexFixedVulnAssessmentRelationship", "spdxId": NS + "v", "from": NS + "w", "to": [NS + "p"], "relationshipType": "fixedIn", "suppliedBy": to}
                found = results(document(vex, supplier, {"type": "security_Vulnerability", "spdxId": NS + "w"}), "cisa-vex")
                self.assertEqual(any(r[0] == "sparql" and r[1] == "v" for r in found), says_nothing)

    def test_a_relationship_to_no_assertion_states_no_dependency(self):
        for target, says_nothing in (("NoAssertionElement", True), ("NoneElement", False)):
            for pack, rule in (("ntia", "DependencyRelationship"), ("cisa", "ComponentDependencyRelationship")):
                self.assertEqual(rule in self.rules_that_fail(pack, relationship(CORE + target)), says_nothing)
        for completeness, says_nothing in (("noAssertion", True), ("incomplete", False)):
            failed = self.rules_that_fail("bsi-tr-03183-2", relationship(NS + "a", completeness=completeness))
            self.assertEqual("DependenciesWithCompleteness" in failed, says_nothing)

    def test_the_bsi_rules_read_no_assertion_as_the_other_packs_do(self):
        for text, says_nothing in (("NOASSERTION", True), ("", True), ("a", False)):
            failed = self.rules_that_fail("bsi-tr-03183-2", verifiedUsing=[{"type": "Hash", "algorithm": "sha512", "hashValue": text}])
            self.assertEqual("Hash" in failed, says_nothing)

    def test_the_text_that_the_conversion_writes_for_an_analysis_is_no_reason(self):
        def failed(state, **analysis):
            bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "library", "bom-ref": "p", "name": "p"}],
                   "vulnerabilities": [{"id": "CVE-2026-1", "analysis": {"state": state, **analysis}, "affects": [{"ref": "p"}]}]}
            _, [found] = bomsmith(bom, "--pack", "cisa-vex", format="cdx")
            return {r["rule"].rsplit(":", 1)[-1] for r in found["results"]}
        for state, rule in (("exploitable", "AffectedAction"), ("not_affected", "NotAffectedReason")):
            self.assertIn(rule, failed(state))
            self.assertIn(rule, failed(state, detail=""))
            self.assertNotIn(rule, failed(state, detail="Update to 2."))

    def test_a_cyclonedx_license_and_tool_without_a_real_name(self):
        def failed(name):
            component = {"type": "library", "bom-ref": "p", "name": "p", "licenses": [{"license": {"name": name}}]}
            bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"tools": [{"name": name, "version": "1"}]}, "components": [component]}
            _, [found] = bomsmith(bom, "--pack", "cisa", format="cdx")
            return {r["rule"].rsplit(":", 1)[-1] for r in found["results"]} & {"ComponentLicense", "SbomToolName"}
        self.assertEqual((failed(""), failed("Own")), ({"ComponentLicense", "SbomToolName"}, set()))
        self.assertIn("ComponentLicense", failed("NOASSERTION"))

    def test_a_vex_supplier_without_a_name_in_its_text_is_no_supplier(self):
        def warnings(name):
            vex = {"type": "security_VexFixedVulnAssessmentRelationship", "spdxId": NS + "v", "from": NS + "w", "to": [NS + "p"], "relationshipType": "fixedIn", "suppliedBy": NS + "s"}
            nodes = [vex, {"type": "security_Vulnerability", "spdxId": NS + "w"}, {"type": "Organization", "spdxId": NS + "s", "name": name}]
            return [r for r in results(document(*nodes), "cisa-vex") if r[0] == "sparql" and r[1] == "v"]
        self.assertTrue(warnings(" "))
        self.assertFalse(warnings("S"))

    def test_the_packs_read_the_publisher_the_author_and_the_swid_tag_of_cyclonedx(self):
        def failed(pack, **fields):
            component = {"type": "library", "bom-ref": "p", "name": "p", **fields}
            _, [found] = bomsmith({"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"authors": [{"email": "a@e.org"}]}, "components": [component]},
                                  "--pack", pack, format="cdx")
            return {r["rule"].rsplit(":", 1)[-1] for r in found["results"]}
        for pack, rule, fields in (("ntia", "SupplierName", {"publisher": "P"}), ("cisa", "ComponentProducer", {"author": "A"}),
                                   ("cisa", "ComponentIdentifiers", {"swid": {"tagId": "t", "name": "n"}})):
            with self.subTest(rule):
                self.assertIn(rule, failed(pack))
                self.assertNotIn(rule, failed(pack, **fields))
                self.assertIn(rule, failed(pack, **{k: {"tagId": "", "name": "n"} if k == "swid" else "" for k in fields}))
        self.assertNotIn("AuthorOfSbomData", failed("ntia"))
        self.assertNotIn("SbomCreator", failed("bsi-tr-03183-2"))

    def test_a_link_is_a_dependency_relationship(self):
        library = {"type": "software_Package", "spdxId": NS + "q", "name": "q"}
        for kind, is_dependency in (("hasStaticLink", True), ("hasDynamicLink", True), ("hasOptionalDependency", True), ("hasExample", False)):
            with self.subTest(kind):
                failed = self.rules_that_fail("ntia", library, relationship(NS + "q", relationshipType=kind))
                self.assertEqual("DependencyRelationship" not in failed, is_dependency)

    def test_a_reference_of_a_package_manager_is_an_identifier(self):
        for kind, locator, is_identifier in (("npm", "a@1", True), ("npm", "", False), ("vcs", "a@1", False)):
            with self.subTest(kind, locator=locator):
                failed = self.rules_that_fail("ntia", externalRef=[{"type": "ExternalRef", "externalRefType": kind, "locator": [locator]}])
                self.assertEqual("OtherUniqueIdentifiers" not in failed, is_identifier)

    def test_an_external_id_that_is_a_blank_node_declares_no_element(self):
        spdx_document = {"type": "SpdxDocument", "spdxId": NS + "d", "import": [{"type": "ExternalMap", "externalSpdxId": {"@id": "_:b"}}]}
        self.assertIn(("class", "r", "to", ""), results(document(spdx_document, relationship("")), "spdx-3.0.1"))

    def test_the_name_of_an_edge_starts_after_the_first_separator(self):
        kind = "https://x.org/RelationshipType/RelationshipType/contains"
        found = results(document({"type": "software_Package", "spdxId": NS + "q", "name": "q"}, relationship(NS + "q", relationshipType=kind)), "ntia")
        self.assertIn(("sparql", "p", "", "p"), found)

    def test_many_concluded_licenses_take_little_time(self):
        spdx_document = {"type": "SpdxDocument", "spdxId": NS + "d", "profileConformance": ["lite"]}
        licenses = [relationship(NS + "a", name=f"r{i}", relationshipType="hasConcludedLicense") for i in range(4000)]
        start = time.monotonic()
        self.assertTrue(results(document(spdx_document, *licenses), "core"))
        self.assertLess(time.monotonic() - start, 5)

    def test_each_pack_reports_on_an_almost_empty_document(self):
        for pack in ("ntia", "cisa", "bsi-tr-03183-2"):
            with self.subTest(pack):
                self.assertTrue(results(document(), pack))


class ProductPacks(unittest.TestCase):
    PACKS = ("blackduck", "checkmarx", "gitlab", "mend", "snyk")

    def failed(self, pack, *nodes, **fields):
        package = {"software_packageUrl": "pkg:npm/a@1", "software_packageVersion": "1", "software_primaryPurpose": "library", **fields}
        _, [found] = bomsmith(document(*nodes, **package), "--pack", pack)
        return {(r["rule"].rsplit(":", 1)[-1], r["severity"]) for r in found["results"] if r["focus"].startswith(NS)}

    def test_a_library_with_a_package_url_passes_every_pack(self):
        for pack in self.PACKS:
            with self.subTest(pack):
                self.assertEqual(self.failed(pack), set())

    def test_a_package_url_in_an_external_identifier_counts(self):
        identifier = [{"type": "ExternalIdentifier", "externalIdentifierType": "packageUrl", "identifier": "pkg:npm/a@1"}]
        for pack in self.PACKS:
            with self.subTest(pack):
                self.assertEqual(self.failed(pack, software_packageUrl=None, externalIdentifier=identifier), set())

    def test_a_package_url_in_both_places_gives_one_result(self):
        url = "pkg:generic/a@1"
        package = document(software_packageUrl=url, externalIdentifier=[{"type": "ExternalIdentifier", "externalIdentifierType": "packageUrl", "identifier": url}])
        self.assertEqual(len(bomsmith(package, "--pack", "blackduck")[1][0]["results"]), 1)

    def test_a_component_without_a_package_url(self):
        for pack, rule in (("blackduck", "PackageUrl"), ("checkmarx", "PackageUrl"), ("snyk", "PackageUrl"), ("mend", "Identifier")):
            with self.subTest(pack):
                self.assertEqual(self.failed(pack, software_packageUrl=None), {(rule, "violation")})
        self.assertEqual(self.failed("gitlab", software_packageUrl=None), set())

    def test_the_types_of_package_urls(self):
        skipped, unlisted = {("PackageUrlType", "violation")}, {("UnlistedPackageUrlType", "warning")}
        for url, expected in (("pkg:apk/alpine/a@1", {"checkmarx": skipped}),
                              ("pkg:github/a/b@1", {"checkmarx": skipped, "gitlab": skipped, "snyk": skipped}),
                              ("pkg:GOLANG/e.org/b@1", {"blackduck": unlisted}),
                              ("pkg:oci/a@1", {"checkmarx": skipped, "gitlab": skipped, "snyk": skipped, "blackduck": unlisted}),
                              ("pkg:generic/a@1", {"checkmarx": skipped, "gitlab": skipped, "blackduck": skipped}),
                              ("pkg:rpm/a@1", {"checkmarx": skipped, "blackduck": skipped}), ("pkg:rpm/fedora/a@1", {"checkmarx": skipped}),
                              ("npm/a@1", {"checkmarx": skipped, "gitlab": skipped, "snyk": skipped, "blackduck": skipped, "mend": {("Identifier", "violation")}})):
            for pack in self.PACKS:
                with self.subTest(url, pack=pack):
                    self.assertEqual(self.failed(pack, software_packageUrl=url), expected.get(pack, set()))

    def test_the_form_of_a_package_url(self):
        for pack, url, expected in (("checkmarx", "pkg:npm/@s/a@1", {("PackageUrlScope", "violation")}), ("checkmarx", "pkg:npm/%40s/a@1", set()),
                                    ("checkmarx", "pkg:npm/a", {("PackageUrlVersion", "warning")}), ("checkmarx", "pkg:npm/a?x=b@1", {("PackageUrlVersion", "warning")}),
                                    ("checkmarx", "pkg:golang/e.org/a@b/v1", set()), ("checkmarx", "pkg:apk/a", {("PackageUrlType", "violation")}),
                                    ("blackduck", "pkg:deb/debian/a@1?arch=amd64", {("PackageUrlQualifiers", "warning")}), ("blackduck", "pkg:deb/debian/a@1#b?c", set())):
            with self.subTest(url, pack=pack):
                self.assertEqual(self.failed(pack, software_packageUrl=url), expected)

    def test_the_type_of_a_component(self):
        for pack in ("gitlab", "mend"):
            for purpose, expected in ((None, {("ComponentType", "violation")}), ("application", {("ComponentType", "violation")}), ("framework", {("Framework", "warning")})):
                with self.subTest(pack, purpose=purpose):
                    self.assertEqual(self.failed(pack, software_primaryPurpose=purpose), expected)

    def test_the_only_root_of_an_sbom_is_the_product(self):
        def sbom(*roots):
            return {"type": "software_Sbom", "spdxId": NS + "s", "rootElement": [NS + r for r in roots]}
        other = {"type": "software_Package", "spdxId": NS + "q", "name": "q"}
        bundle = {"type": "Bundle", "spdxId": NS + "b", "rootElement": [NS + "q"]}
        nothing = {"software_packageUrl": None, "software_packageVersion": None}
        for pack in self.PACKS:
            with self.subTest(pack):
                self.assertEqual(self.failed(pack, sbom("p"), software_primaryPurpose="application", **nothing), set())
                self.assertEqual(self.failed(pack, sbom("p", "a"), software_primaryPurpose="application", **nothing), set())
                self.assertTrue(self.failed(pack, other, sbom("p", "q"), software_primaryPurpose="application", **nothing))
                self.assertTrue(self.failed(pack, other, sbom("p"), bundle, software_primaryPurpose="application", **nothing))
        self.assertEqual(self.failed("mend", sbom("p")), {("Project", "warning")})

    def test_mend_reads_other_identifiers_and_needs_a_version(self):
        cpe = [{"type": "ExternalIdentifier", "externalIdentifierType": "cpe23", "identifier": "cpe:2.3:a:x:a:1:*:*:*:*:*:*:*"}]
        self.assertEqual(self.failed("mend", software_packageUrl=None, externalIdentifier=cpe), {("OnlyCpe", "warning")})
        for text, version, expected in (("cpe:2.3:a:x:a:*:*:*:*:*:*:*:*", None, {("OnlyCpe", "warning"), ("Version", "violation")}), (cpe[0]["identifier"], None, {("OnlyCpe", "warning")}),
                                        ("no cpe", "1", {("Identifier", "violation")})):
            found = self.failed("mend", software_packageUrl=None, software_packageVersion=version, externalIdentifier=[{**cpe[0], "identifier": text}])
            self.assertEqual(found, expected)
        self.assertEqual(self.failed("mend", software_packageUrl="pkg:npm/a", software_packageVersion=None), {("Version", "violation")})
        self.assertEqual(self.failed("mend", software_packageVersion=None), set())
        for algorithm, expected in (("sha1", set()), ("sha256", {("Identifier", "violation")})):
            file = {"type": "software_File", "spdxId": NS + "f", "name": "a.jar", "verifiedUsing": [{"type": "Hash", "algorithm": algorithm, "hashValue": "1" * 40}]}
            found = self.failed("mend", file, relationship(NS + "f", relationshipType="hasDistributionArtifact"), software_packageUrl=None)
            self.assertEqual(found, expected)

    def test_black_duck_reads_its_own_identifiers_after_a_conversion(self):
        uuid, packs = "5f0a1c2e-0000-4000-8000-000000000001", ("--pack", "blackduck")
        reference = {"referenceCategory": "OTHER", "referenceType": "BlackDuck-ComponentVersion", "referenceLocator": uuid}
        root, package = ({"SPDXID": "SPDXRef-" + n, "name": n, "downloadLocation": "NOASSERTION"} for n in "rp")
        purl = {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:docker/a@1?arch=x"}
        generic = {**purl, "referenceLocator": "pkg:generic/a@1"}
        unknown = {**reference, "referenceType": "other"}
        url = {**reference, "referenceLocator": "https://e.org/api/components/" + uuid}
        prose, longer = {**unknown, "comment": "BlackDuck-Component is unknown"}, {**reference, "referenceType": "BlackDuck-ComponentFoo"}
        rules = ["PackageUrl"], [], ["Reference"], ["PackageUrlQualifiers", "UnlistedPackageUrlType"], [], ["PackageUrlType"], [], ["Reference"], [], [], ["Reference"], ["Reference"]
        cases = [], [reference], [unknown], [purl], [reference, purl], [generic], [reference, generic], [unknown, generic], [url], [url, generic], [prose], [longer]
        for references, expected in zip(cases, rules, strict=True):
            spdx = {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": "d", "documentNamespace": "https://e.org/d",
                    "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: t"]}, "documentDescribes": ["SPDXRef-r"],
                    "packages": [root, {**package, "externalRefs": references}]}
            found = bomsmith(spdx, *packs, format="json")[1][0]["results"]
            self.assertEqual(sorted(r["rule"].rsplit(":", 1)[-1] for r in found), expected)
        for properties, count in (([], 1), ([{"name": "BlackDuck-ComponentVersion", "value": uuid}], 0)):
            bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": {"component": {"type": "application", "name": "r", "bom-ref": "r"}},
                   "components": [{"type": "library", "name": "p", "bom-ref": "p", "properties": properties}]}
            self.assertEqual(len(bomsmith(bom, *packs, format="cdx")[1][0]["results"]), count)

    def test_black_duck_drops_vex_statements(self):
        def statement(status, kind, name="v", vulnerability="x", **fields):
            return {"type": f"security_Vex{status}VulnAssessmentRelationship", "spdxId": NS + name, "from": NS + vulnerability, "relationshipType": kind, "to": [NS + "p"], **fields}
        cve = {"type": "ExternalIdentifier", "externalIdentifierType": "cve", "identifier": "CVE-2026-1"}
        affected = statement("Affected", "affects", security_actionStatement="Update")
        for statements, expected in (([affected], set()), ([statement("Affected", "affects")], {("VexAction", "violation")}),
                                     ([statement("NotAffected", "doesNotAffect")], {("VexJustification", "violation")}),
                                     ([statement("NotAffected", "doesNotAffect", security_justificationType="componentNotPresent")], set()),
                                     ([affected, statement("Fixed", "fixedIn", "w")], {("VexConflict", "violation")}),
                                     ([affected, statement("Fixed", "fixedIn", "w", "y")], set()), ([affected, {**affected, "spdxId": NS + "w"}], set()),
                                     ([affected, statement("Fixed", "fixedIn", "w", security_withdrawnTime="2026-01-01T00:00:00Z")], set()),
                                     ([affected, statement("Fixed", "fixedIn", "w", "y"), *({"type": "security_Vulnerability", "spdxId": NS + v, "externalIdentifier": [cve]} for v in "xy")],
                                      {("VexConflict", "violation")})):
            with self.subTest([s["type"] for s in statements]):
                self.assertEqual(self.failed("blackduck", *statements), expected)

    def test_a_cyclonedx_service_is_no_component(self):
        bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": {"component": {"type": "application", "name": "r", "bom-ref": "r"}},
               "services": [{"name": "s", "bom-ref": "s", "services": [{"name": "n", "bom-ref": "n"}]}]}
        for pack in ("blackduck", "checkmarx", "gitlab", "snyk"):
            with self.subTest(pack):
                self.assertEqual(bomsmith(bom, "--pack", pack, format="cdx")[1][0]["results"], [])


if __name__ == "__main__":
    unittest.main()
