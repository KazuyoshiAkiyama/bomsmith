#!/usr/bin/env python3
import json
import resource
import subprocess
import unittest

from binary import BOMSMITH, ROOT

CONTEXT = str(ROOT / "spec-sources/spdx-context.jsonld")
WORK = ROOT / "target/large-sbom-tests"
SIZE = 2500
SECONDS = 40
NO_EXPRESSION = {"SPDX 2.3": None, "CycloneDX": []}


def document(size=SIZE):
    packages = [{"SPDXID": f"SPDXRef-p{i}", "name": f"p{i}", "downloadLocation": "NOASSERTION", "supplier": "Organization: o",
                 "licenseConcluded": "MIT", "licenseDeclared": "MIT", "filesAnalyzed": False} for i in range(size)]
    files = [{"SPDXID": f"SPDXRef-f{i}", "fileName": f"./{i}", "licenseConcluded": "MIT",
              "checksums": [{"algorithm": "SHA1", "checksumValue": f"{i:040x}"}]} for i in range(size)]
    relationships = [{"spdxElementId": f"SPDXRef-p{i}", "relationshipType": "CONTAINS", "relatedSpdxElement": f"SPDXRef-f{i}"}
                     for i in range(size)]
    return {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": "large",
            "documentNamespace": "https://e.org/large", "documentDescribes": ["SPDXRef-p0"],
            "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: t"]},
            "packages": packages, "files": files, "relationships": relationships}


class LargeSbom(unittest.TestCase):
    def bomsmith(self, *args, memory=resource.RLIM_INFINITY):
        p = subprocess.run([str(BOMSMITH), *map(str, args)], capture_output=True, text=True, timeout=SECONDS,
                           preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_AS, (memory, memory)))
        self.assertEqual(p.returncode, 0, p.stderr[:500])

    def test_each_direction_ends_in_time(self):
        WORK.mkdir(parents=True, exist_ok=True)
        f = {n: WORK / n for n in ("in.json", "3.json", "3.losses", "2.json", "2.spdx", "2.losses", "back.json", "back3.json", "tv3.json", "report")}
        f["in.json"].write_text(json.dumps(document()))
        self.bomsmith("convert", "json", CONTEXT, f["in.json"], f["3.json"], f["report"], "--loss-list", f["3.losses"])
        self.bomsmith("convert", "spdx3", CONTEXT, f["3.json"], f["2.json"], f["report"], "--tv", f["2.spdx"], "--verify",
                    "--loss-list", f["2.losses"])
        self.bomsmith("convert", "tv", CONTEXT, f["2.spdx"], f["tv3.json"], f["report"])
        self.bomsmith("restore", CONTEXT, f["3.json"], f["3.losses"], f["back.json"], f["report"])
        self.bomsmith("restore", CONTEXT, f["2.json"], f["2.losses"], f["back3.json"], f["report"])
        for name in ("2.json", "back.json"):
            d = json.loads(f[name].read_text())
            self.assertEqual((len(d["packages"]), len(d["files"])), (SIZE, SIZE))
        self.assertEqual(f["2.spdx"].read_text().count("FileName: "), SIZE)

    def test_a_loss_list_when_the_system_refuses_a_thread(self):
        WORK.mkdir(parents=True, exist_ok=True)
        files = [WORK / f"no-thread.{name}" for name in ("out", "report", "losses")]
        source = ROOT / "tests/conversions/d10.spdx3.json"
        for form in ("spdx3", "spdx3-to-cdx"):
            written = []
            for limits in ((), ((resource.RLIMIT_NPROC, (1, 1)),)):
                p = subprocess.run([str(BOMSMITH), "convert", form, CONTEXT, str(source), *map(str, files[:2]), "--loss-list", str(files[2])],
                                   capture_output=True, text=True, timeout=SECONDS,
                                   preexec_fn=lambda: [resource.setrlimit(*limit) for limit in limits])
                self.assertEqual(p.returncode, 0, p.stderr[:500])
                written.append((p.stdout, p.stderr, [f.read_bytes() for f in files]))
                [f.unlink() for f in files]
            self.assertEqual(*written)

    def test_a_report_that_the_disk_cannot_hold_is_an_error(self):
        WORK.mkdir(parents=True, exist_ok=True)
        source = WORK / "one.json"
        source.write_text(json.dumps(document(1)))
        p = subprocess.run([str(BOMSMITH), "convert", "json", CONTEXT, str(source), str(WORK / "one.3.json"), "/dev/full"],
                           capture_output=True, text=True, timeout=SECONDS)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("/dev/full: No space left on device", p.stderr)

    def written_expressions_with_input_given_back(self, elements):
        iri = "https://e.org/l#".__add__
        info = {"@id": "_:c", "type": "CreationInfo", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z", "createdBy": [iri("a")]}
        graph = [{"type": "Person", "spdxId": iri("a"), "name": "A"}, {"type": "software_Package", "spdxId": iri("p"), "name": "p"},
                 {"type": "Relationship", "spdxId": iri("r"), "from": iri("p"), "relationshipType": "hasDeclaredLicense", "to": [iri("top")]},
                 {"type": "SpdxDocument", "spdxId": iri("d"), "name": "d", "rootElement": [iri("p")]},
                 *({**e, "spdxId": iri(e["spdxId"])} for e in elements)]
        source, losses = WORK / "license.3.json", WORK / "license.losses"
        WORK.mkdir(parents=True, exist_ok=True)
        source.write_text(json.dumps({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                                      "@graph": [info, *({**e, "creationInfo": "_:c"} for e in graph)]}))
        written = {}
        for form in ("spdx3", "spdx3-to-cdx"):
            converted = WORK / f"license.{form}"
            self.bomsmith("convert", form, CONTEXT, source, converted, WORK / "report", "--loss-list", losses)
            self.assertTrue(json.loads(losses.read_text())["givesInputBack"])
            self.bomsmith("restore", CONTEXT, converted, losses, WORK / "license.back", WORK / "report")
            written[form] = json.loads(converted.read_text())
        [package] = written["spdx3"]["packages"]
        of_cdx = [entry["expression"] for entry in written["spdx3-to-cdx"]["metadata"]["component"].get("licenses", [])]
        return {"SPDX 2.3": package.get("licenseDeclared"), "CycloneDX": of_cdx}

    def test_a_license_expression_is_no_longer_than_a_string_of_the_input(self):
        limit, separator = 4 << 20, " AND "
        for excess, more in ((0, []), (1, []), (0, ["c"])):
            sizes = (limit // 2, limit - limit // 2 - len(separator) + excess)
            texts = [*(letter * size for letter, size in zip("ab", sizes)), *more]
            members = [{"type": "simplelicensing_LicenseExpression", "spdxId": text[0] + "1", "simplelicensing_licenseExpression": text}
                       for text in texts]
            top = {"type": "expandedlicensing_ConjunctiveLicenseSet", "spdxId": "top",
                   "expandedlicensing_member": [f"https://e.org/l#{m['spdxId']}" for m in members]}
            expression = separator.join(texts)
            expected = NO_EXPRESSION if excess or more else {"SPDX 2.3": expression, "CycloneDX": [expression]}
            self.assertTrue(self.written_expressions_with_input_given_back([*members, top]) == expected, f"excess {excess}, more {more}")

    def test_nested_license_sets_that_share_members(self):
        for texts, expected in ((("a", "b"), NO_EXPRESSION), (("A OR B", "A OR B"), {"SPDX 2.3": "A OR B", "CycloneDX": ["A OR B"]})):
            elements = [{"type": "simplelicensing_LicenseExpression", "spdxId": f"{side}0", "simplelicensing_licenseExpression": text}
                        for side, text in zip("xy", texts)]
            for level in range(1, 61):
                for side, kind in (("x", "Conjunctive"), ("y", "Disjunctive")):
                    elements.append({"type": f"expandedlicensing_{kind}LicenseSet", "spdxId": f"{side}{level}",
                                     "expandedlicensing_member": [f"https://e.org/l#{member}{level - 1}" for member in "xy"]})
            elements += [{"type": "expandedlicensing_ConjunctiveLicenseSet", "spdxId": name, "expandedlicensing_member": ["https://e.org/l#x60"]}
                         for name in ("top", *(f"other{i}" for i in range(200)))]
            self.assertEqual(self.written_expressions_with_input_given_back(elements), expected)

    def test_license_sets_of_more_than_64_levels(self):
        for sets, expected in ((63, {"SPDX 2.3": "A OR B", "CycloneDX": ["A OR B"]}), (64, NO_EXPRESSION)):
            leaf = {"type": "simplelicensing_LicenseExpression", "spdxId": "s0", "simplelicensing_licenseExpression": "A OR B"}
            chain = [{"type": "expandedlicensing_ConjunctiveLicenseSet", "spdxId": "top" if i == sets else f"s{i}",
                      "expandedlicensing_member": [f"https://e.org/l#s{i - 1}"]} for i in range(1, sets + 1)]
            self.assertEqual(self.written_expressions_with_input_given_back([leaf, *chain]), expected, sets)

    def test_a_license_that_a_set_above_64_levels_holds_too(self):
        leaf = {"type": "simplelicensing_LicenseExpression", "spdxId": "s0", "simplelicensing_licenseExpression": "A OR B"}
        names = ["s0", *(f"s{i}" for i in range(1, 63)), "top", "outer"]
        chain = [{"type": "expandedlicensing_ConjunctiveLicenseSet", "spdxId": name, "expandedlicensing_member": [f"https://e.org/l#{member}"]}
                 for member, name in zip(names, names[1:])]
        self.assertEqual(self.written_expressions_with_input_given_back([leaf, *chain]), {"SPDX 2.3": "A OR B", "CycloneDX": ["A OR B"]})

    def test_license_sets_that_share_a_member_that_the_document_does_not_have(self):
        members = [{"type": "simplelicensing_LicenseExpression", "spdxId": f"m{i}", "simplelicensing_licenseExpression": f"L{i}"} for i in range(250)]
        conjunctive = lambda name, *of: {"type": "expandedlicensing_ConjunctiveLicenseSet", "spdxId": name, "expandedlicensing_member": [f"https://e.org/l#{m}" for m in of]}
        sets = [conjunctive("top" if i == 0 else f"s{i}", *(m["spdxId"] for m in members), f"s{i + 1}") for i in range(60)]
        others = [conjunctive(f"other{i}", "top") for i in range(30_000)]
        self.assertEqual(self.written_expressions_with_input_given_back([*members, *sets, *others]), NO_EXPRESSION)

    def test_licenses_that_share_one_long_expression(self):
        iri = "https://e.org/s#".__add__
        long = [{"type": "simplelicensing_LicenseExpression", "spdxId": iri(letter), "simplelicensing_licenseExpression": letter * (1 << 20)}
                for letter in "xy"]
        shared = [{"type": "expandedlicensing_ConjunctiveLicenseSet", "spdxId": iri(f"s{i}"), "expandedlicensing_member": [iri("x"), iri("y")]}
                  for i in range(2000)]
        shared += [{"type": "expandedlicensing_OrLaterOperator", "spdxId": iri(f"o{i}"), "expandedlicensing_subjectLicense": iri("x")}
                   for i in range(2000)]
        info = {"@id": "_:c", "type": "CreationInfo", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z", "createdBy": [iri("a")]}
        graph = [{"type": "Person", "spdxId": iri("a"), "name": "A"}, {"type": "software_Package", "spdxId": iri("p"), "name": "p"},
                 {"type": "SpdxDocument", "spdxId": iri("d"), "name": "d", "rootElement": [iri("p")]},
                 {"type": "Relationship", "spdxId": iri("r"), "from": iri("p"), "relationshipType": "hasDeclaredLicense", "to": [iri("s0")]},
                 {"type": "Relationship", "spdxId": iri("q"), "from": iri("p"), "relationshipType": "hasConcludedLicense", "to": [iri("o0")]}]
        WORK.mkdir(parents=True, exist_ok=True)
        source, converted = WORK / "long-license.3.json", WORK / "long-license.out"
        source.write_text(json.dumps({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                                      "@graph": [info, *({**e, "creationInfo": "_:c"} for e in graph + long + shared)]}))
        both, later = f"{'x' * (1 << 20)} AND {'y' * (1 << 20)}", "x" * (1 << 20) + "+"
        for form in ("spdx3", "spdx3-to-cdx"):
            self.bomsmith("convert", form, CONTEXT, source, converted, WORK / "report", memory=1 << 30)
            output = json.loads(converted.read_text())
            if form == "spdx3":
                [package] = output["packages"]
                written = [package["licenseDeclared"], package["licenseConcluded"]]
            else:
                written = [entry["expression"] for entry in output["metadata"]["component"]["licenses"]]
            self.assertTrue(both in written, form)
            self.assertTrue(form == "spdx3-to-cdx" or later in written, form)

    def test_a_long_chain_of_blank_nodes(self):
        WORK.mkdir(parents=True, exist_ok=True)
        info = {"@id": "_:c", "type": "CreationInfo", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z",
                "createdBy": ["https://e.org/c#a"]}
        nodes = [{"@id": f"_:n{i}", "type": "Hash", "https://e.org/next": {"@id": f"_:n{i + 1}"}} for i in range(20_000)]
        source = WORK / "chain.3.json"
        source.write_text(json.dumps({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
            info, {"type": "Person", "spdxId": "https://e.org/c#a", "name": "A", "creationInfo": "_:c"},
            {"type": "SpdxDocument", "spdxId": "https://e.org/c#d", "name": "d", "creationInfo": "_:c"}, *nodes]}))
        self.bomsmith("convert", "spdx3", CONTEXT, source, WORK / "chain.2.json", WORK / "chain.report")
        whole = json.loads(source.read_text())
        names = [{"@id": f"_:n{i}"} for i in range(20_000)]
        whole["@graph"] += [{"@id": f"_:t{i}", "type": "Hash", "https://e.org/all": names} for i in range(2)]
        source.write_text(json.dumps(whole))
        self.bomsmith("convert", "spdx3", CONTEXT, source, WORK / "chain.2.json", WORK / "chain.report", "--loss-list", WORK / "chain.losses")
        self.assertTrue(json.loads((WORK / "chain.losses").read_text())["givesInputBack"])

    def test_a_build_with_many_parameters(self):
        WORK.mkdir(parents=True, exist_ok=True)
        parameters = [{"type": "DictionaryEntry", "key": f"CONFIG_{i}", "value": "y"} for i in range(40_000)]
        element = lambda kind, id, **fields: {"type": kind, "spdxId": f"https://e.org/b#{id}", "creationInfo": "_:c", **fields}
        source, output, losses = WORK / "build.json", WORK / "build.cdx.json", WORK / "build.losses"
        source.write_text(json.dumps({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
            {"@id": "_:c", "type": "CreationInfo", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z", "createdBy": ["https://e.org/b#a"]},
            element("Person", "a", name="A"), element("software_Package", "p", name="p"),
            element("SpdxDocument", "d", name="d", rootElement=["https://e.org/b#p"]),
            element("build_Build", "b", build_buildType="urn:b", build_parameter=parameters)]}))
        self.bomsmith("convert", "spdx3-to-cdx", CONTEXT, source, output, WORK / "build.report", "--loss-list", losses)
        self.assertTrue(json.loads(losses.read_text())["givesInputBack"])

    def test_a_package_with_many_vex_statements(self):
        WORK.mkdir(parents=True, exist_ok=True)
        element = lambda kind, id, **fields: {"type": kind, "spdxId": f"https://e.org/v#{id}", "creationInfo": "_:c", **fields}
        graph = [
            {"@id": "_:c", "type": "CreationInfo", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z", "createdBy": ["https://e.org/v#a"]},
            element("Person", "a", name="A"), element("software_Package", "p", name="p"),
            element("SpdxDocument", "d", name="d", rootElement=["https://e.org/v#p"])]
        for i in range(8000):
            cve = f"CVE-2026-{i:05}"
            graph.append(element("security_Vulnerability", f"v{i}", name=cve, externalIdentifier=[
                {"type": "ExternalIdentifier", "externalIdentifierType": "cve", "identifier": cve}]))
            graph.append(element(
                "security_VexFixedVulnAssessmentRelationship", f"x{i}", relationshipType="fixedIn",
                **{"from": f"https://e.org/v#v{i}"}, to=["https://e.org/v#p"], security_vexVersion="1"))
        graph.append(element("Relationship", "r", relationshipType="hasAssociatedVulnerability",
                             **{"from": "https://e.org/v#p"}, to=[f"https://e.org/v#v{i}" for i in range(8000)]))
        source, output, losses = WORK / "vex.json", WORK / "vex.cdx.json", WORK / "vex.losses"
        source.write_text(json.dumps({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": graph}))
        self.bomsmith("convert", "spdx3-to-cdx", CONTEXT, source, output, WORK / "vex.report", "--loss-list", losses,
                      memory=600 << 20)
        self.assertTrue(json.loads(losses.read_text())["givesInputBack"])

    def test_packages_with_no_file(self):
        WORK.mkdir(parents=True, exist_ok=True)
        source = WORK / "shared.json"
        source.write_text(json.dumps({**document(12_000), "files": [], "relationships": []}))
        self.bomsmith("convert", "json", CONTEXT, source, WORK / "shared.3.json", WORK / "shared.report")
        self.bomsmith("convert", "spdx3", CONTEXT, WORK / "shared.3.json", WORK / "shared.2.json", WORK / "shared.report")

    def test_external_documents(self):
        WORK.mkdir(parents=True, exist_ok=True)
        count = 8000
        for name, namespaces, retreated, source_id, kind in (
                ("external", count, 0, "SPDXRef-DOCUMENT", "DESCRIBES"),
                ("shared-namespace", count // 2, count, "SPDXRef-p0", "DEPENDS_ON"),
                ("one-namespace", 1, count, "SPDXRef-p0", "DEPENDS_ON")):
            refs = [{"externalDocumentId": f"DocumentRef-{i}", "spdxDocument": f"https://e.org/x{i % namespaces}",
                     "checksum": {"algorithm": "SHA1", "checksumValue": f"{i % namespaces:040x}"}} for i in range(count)]
            relationships = [{"spdxElementId": source_id, "relationshipType": kind,
                              "relatedSpdxElement": f"DocumentRef-{i}:SPDXRef-r"} for i in range(count)]
            relationships.append({"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                                  "relatedSpdxElement": "SPDXRef-p0"})
            source, spdx3, back, losses, restored = (
                WORK / f"{name}{suffix}" for suffix in (".json", ".3.json", ".2.json", ".losses", ".restored.json"))
            original = {**document(1), "files": [], "externalDocumentRefs": refs, "relationships": relationships}
            source.write_text(json.dumps(original))
            self.bomsmith("convert", "json", CONTEXT, source, spdx3, WORK / "report")
            self.assertEqual(spdx3.read_text().count('"bomsmith:spdx2:relationship"'), retreated)
            self.bomsmith("convert", "spdx3", CONTEXT, spdx3, back, WORK / "report", "--loss-list", losses)
            self.bomsmith("restore", CONTEXT, back, losses, restored, WORK / "report")
            self.assertTrue(json.loads((WORK / "report").read_text())["givesInputBack"])
            result = json.loads(back.read_text())
            for key, by in ("externalDocumentRefs", "externalDocumentId"), ("relationships", "relatedSpdxElement"):
                self.assertEqual(sorted(result[key], key=lambda x: x[by]), sorted(original[key], key=lambda x: x[by]))

    def test_files_with_the_identifiers_of_one_actor(self):
        WORK.mkdir(parents=True, exist_ok=True)
        source, result = WORK / "actors.json", WORK / "actors.3.json"
        actor = "SPDXRef-Actor-Person-f7e2c2a7"
        count = 30_000
        files = [{"SPDXID": actor + (f"-{i}" if i else ""), "fileName": f"./{i}", "fileContributors": ["Bob"]} for i in range(count)]
        source.write_text(json.dumps({**document(1), "files": files, "relationships": []}))
        self.bomsmith("convert", "json", CONTEXT, source, result, WORK / "report")
        people = [n["spdxId"] for n in json.loads(result.read_text())["@graph"] if n["type"] == "Person"]
        self.assertEqual(people, [f"https://e.org/large#{actor}-{count}"])

    def test_services_with_no_name_in_one_service(self):
        WORK.mkdir(parents=True, exist_ok=True)
        source, result = WORK / "services.json", WORK / "services.3.json"
        count = 30_000
        source.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                                      "services": [{"name": "top", "services": [{"name": "s"}] * count}]}))
        self.bomsmith("convert", "cdx", CONTEXT, source, result, WORK / "report")
        packages = {n["spdxId"] for n in json.loads(result.read_text())["@graph"] if n["type"] == "software_Package"}
        self.assertEqual(len(packages), count + 1)

    def test_annotations_that_share_many_creators(self):
        WORK.mkdir(parents=True, exist_ok=True)
        source, report = WORK / "creators.json", WORK / "creators.report"
        count = 1000
        def element(kind, label, creation="_:c", **more):
            return {"type": kind, "spdxId": f"urn:a#{label}", "creationInfo": creation, **more}
        def creation(label, people):
            return {"type": "CreationInfo", "@id": label, "specVersion": "3.0.1", "created": "2024-01-01T00:00:00Z",
                    "createdBy": [f"urn:a#a{i}" for i in range(people)]}
        graph = [creation("_:c", 1), creation("_:n", count), element("software_Package", "p", name="p"),
                 element("SpdxDocument", "d", name="d", rootElement=["urn:a#p"])]
        graph += [element("Person", f"a{i}", name=f"A{i}") for i in range(count)]
        graph += [element("Annotation", f"n{i}", "_:n", annotationType="other", subject="urn:a#p", statement=f"s{i}") for i in range(count)]
        source.write_text(json.dumps({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": graph}))
        self.bomsmith("convert", "spdx3", CONTEXT, source, WORK / "creators.2.json", report, memory=100 << 20)
        groups = [l for l in json.loads(report.read_text())["losses"] if l["location"]["kind"] == "nodes"]
        self.assertEqual([(len(l["location"]["ids"]), len(l["details"])) for l in groups], [(count, count - 1)])


if __name__ == "__main__":
    unittest.main()
