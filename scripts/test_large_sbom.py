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

    def test_a_report_that_the_disk_cannot_hold_is_an_error(self):
        WORK.mkdir(parents=True, exist_ok=True)
        source = WORK / "one.json"
        source.write_text(json.dumps(document(1)))
        p = subprocess.run([str(BOMSMITH), "convert", "json", CONTEXT, str(source), str(WORK / "one.3.json"), "/dev/full"],
                           capture_output=True, text=True, timeout=SECONDS)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("/dev/full: No space left on device", p.stderr)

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
        self.bomsmith("convert", "spdx3", CONTEXT, source, WORK / "creators.2.json", report, memory=800 << 20)
        self.assertEqual(report.read_text().count('"detail": "createdBy '), count * (count - 1))


if __name__ == "__main__":
    unittest.main()
