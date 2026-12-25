#!/usr/bin/env python3
import json
import pathlib
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
ORACLE = ROOT / "formal/.lake/build/bin/oracle"
CONTEXT = str(ROOT / "spec-sources/spdx-context.jsonld")
WORK = ROOT / "target/large-sbom-tests"
SIZE = 2500
SECONDS = 20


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
    def oracle(self, *args):
        p = subprocess.run([str(ORACLE), *map(str, args)], capture_output=True, text=True, timeout=SECONDS)
        self.assertEqual(p.returncode, 0, p.stderr[:500])

    def test_each_direction_ends_in_time(self):
        WORK.mkdir(parents=True, exist_ok=True)
        f = {n: WORK / n for n in ("in.json", "3.json", "3.losses", "2.json", "2.spdx", "2.losses", "back.json", "back3.json", "tv3.json", "report")}
        f["in.json"].write_text(json.dumps(document()))
        self.oracle("convert", "json", CONTEXT, f["in.json"], f["3.json"], f["report"], "--loss-list", f["3.losses"])
        self.oracle("convert", "spdx3", CONTEXT, f["3.json"], f["2.json"], f["report"], "--tv", f["2.spdx"], "--verify",
                    "--loss-list", f["2.losses"])
        self.oracle("convert", "tv", CONTEXT, f["2.spdx"], f["tv3.json"], f["report"])
        self.oracle("restore", CONTEXT, f["3.json"], f["3.losses"], f["back.json"], f["report"])
        self.oracle("restore", CONTEXT, f["2.json"], f["2.losses"], f["back3.json"], f["report"])
        for name in ("2.json", "back.json"):
            d = json.loads(f[name].read_text())
            self.assertEqual((len(d["packages"]), len(d["files"])), (SIZE, SIZE))
        self.assertEqual(f["2.spdx"].read_text().count("FileName: "), SIZE)

    def test_packages_with_no_file(self):
        WORK.mkdir(parents=True, exist_ok=True)
        source = WORK / "shared.json"
        source.write_text(json.dumps({**document(12_000), "files": [], "relationships": []}))
        self.oracle("convert", "json", CONTEXT, source, WORK / "shared.3.json", WORK / "shared.report")
        self.oracle("convert", "spdx3", CONTEXT, WORK / "shared.3.json", WORK / "shared.2.json", WORK / "shared.report")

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
            self.oracle("convert", "json", CONTEXT, source, spdx3, WORK / "report")
            self.assertEqual(spdx3.read_text().count('"bomsmith:spdx2:relationship"'), retreated)
            self.oracle("convert", "spdx3", CONTEXT, spdx3, back, WORK / "report", "--loss-list", losses)
            self.oracle("restore", CONTEXT, back, losses, restored, WORK / "report")
            self.assertEqual(json.loads(restored.read_text()), json.loads(spdx3.read_text()))
            result = json.loads(back.read_text())
            for key, by in ("externalDocumentRefs", "externalDocumentId"), ("relationships", "relatedSpdxElement"):
                self.assertEqual(sorted(result[key], key=lambda x: x[by]), sorted(original[key], key=lambda x: x[by]))


if __name__ == "__main__":
    unittest.main()
