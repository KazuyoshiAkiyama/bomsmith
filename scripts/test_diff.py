#!/usr/bin/env python3
import copy
import json
import pathlib
import random
import subprocess
import tempfile
import unittest

from binary import BOMSMITH, ROOT
from random_spdx2 import random_document

CONTEXT = ROOT / "spec-sources/spdx-context.jsonld"
NOTHING = {"components": {"added": [], "removed": [], "changed": [], "ambiguous": []},
           "relationships": {"added": [], "removed": []}, "notCompared": {"fields": [], "relationships": 0}}


def package(name, version=None, purl=None, id=None, **fields):
    p = {"SPDXID": f"SPDXRef-{id or name}", "name": name, "downloadLocation": "NOASSERTION", "versionInfo": version, **fields}
    if purl:
        p["externalRefs"] = [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": purl}]
    return {k: v for k, v in p.items() if v is not None}


def spdx2(*packages, namespace="https://e.org/1", relationships=(), files=()):
    return {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": "d", "documentNamespace": namespace,
            "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: t"]}, "packages": list(packages), "files": list(files),
            "relationships": [{"spdxElementId": f"SPDXRef-{a}", "relationshipType": t, "relatedSpdxElement": f"SPDXRef-{b}"} for a, t, b in relationships]}


def cyclonedx(*components):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "library", **c} for c in components]}


def run(old, new):
    with tempfile.TemporaryDirectory() as d:
        paths = [pathlib.Path(d, name) for name in ("old", "new")]
        for path, doc in zip(paths, (old, new)):
            path.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding="utf-8")
        report = pathlib.Path(d, "report.json")
        p = subprocess.run([BOMSMITH, "diff", CONTEXT, *paths, report], capture_output=True, text=True, timeout=60)
        return p, json.loads(report.read_text(encoding="utf-8")) if report.exists() else None


def names(components):
    return [(c.get("name"), c.get("version")) for c in components]


def changes(report):
    return [(c["old"]["name"], {x["field"]: (x["old"], x["new"]) for x in c["changes"]}) for c in report["components"]["changed"]]


class Diff(unittest.TestCase):
    def diff(self, old, new):
        p, report = run(old, new)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.stdout = p.stdout
        return report

    def test_a_document_has_no_difference_from_itself(self):
        for seed in range(40):
            document = random_document(seed)
            with self.subTest(seed=seed):
                self.assertEqual(self.diff(document, document), NOTHING)

    def test_a_new_namespace_order_time_and_identifier_are_no_difference(self):
        a, b = package("a", "1", "pkg:npm/a@1"), package("b", "2", licenseDeclared="MIT")
        old = spdx2(a, b, relationships=[("a", "DEPENDS_ON", "b"), ("DOCUMENT", "DESCRIBES", "a")])
        new = spdx2({**b, "SPDXID": "SPDXRef-7"}, {**a, "SPDXID": "SPDXRef-8"}, namespace="https://e.org/2",
                    relationships=[("DOCUMENT", "DESCRIBES", "8"), ("8", "DEPENDS_ON", "7")])
        new["creationInfo"]["created"] = "2026-02-02T00:00:00Z"
        self.assertEqual(self.diff(old, new), NOTHING)

    def test_added_removed_and_changed_components(self):
        old = spdx2(package("gone", "1"), package("a", "1", "pkg:npm/a@1", licenseConcluded="MIT", supplier="Organization: X",
                                                  checksums=[{"algorithm": "SHA256", "checksumValue": "0" * 64}]))
        new = spdx2(package("fresh", "1"), package("a", "2", "pkg:npm/a@2", licenseConcluded="ISC", supplier="Organization: Y",
                                                   checksums=[{"algorithm": "SHA256", "checksumValue": "1" * 64}]), namespace="https://e.org/2")
        report = self.diff(old, new)
        self.assertEqual((names(report["components"]["added"]), names(report["components"]["removed"])), ([("fresh", "1")], [("gone", "1")]))
        self.assertEqual(changes(report), [("a", {
            "version": (["1"], ["2"]), "purl": (["pkg:npm/a@1"], ["pkg:npm/a@2"]), "supplier": (["X"], ["Y"]),
            "concludedLicense": (["MIT"], ["ISC"]), "hashes": (["sha256:" + "0" * 64], ["sha256:" + "1" * 64])})])
        self.assertIn("- gone 1\n+ fresh 1\n~ a 1: version: 1 -> 2; supplier: X -> Y;", self.stdout)

    def test_the_other_order_of_the_files_gives_the_opposite(self):
        old = spdx2(package("gone"), package("a", "1"), relationships=[("a", "DEPENDS_ON", "gone")])
        new = spdx2(package("a", "2"), namespace="https://e.org/2")
        there, back = self.diff(old, new), self.diff(new, old)
        self.assertEqual(there["components"]["removed"], back["components"]["added"])
        self.assertEqual(there["relationships"]["removed"], back["relationships"]["added"])
        self.assertEqual([(c["old"], c["new"]) for c in there["components"]["changed"]],
                         [(c["new"], c["old"]) for c in back["components"]["changed"]])

    def test_the_same_version_stays_the_same_beside_a_new_version(self):
        old = spdx2(package("a", "1", "pkg:npm/a@1", id="1"), package("a", "2", "pkg:npm/a@2", id="2"))
        new = spdx2(package("a", "2", "pkg:npm/a@2", id="8"), package("a", "3", "pkg:npm/a@3", id="9"), namespace="https://e.org/2")
        self.assertEqual([c["version"] for c in changes(self.diff(old, new))[0:1] for c in [c[1]]], [(["1"], ["3"])])

    def test_several_candidates_are_ambiguous_and_not_a_guess(self):
        old = spdx2(package("a", "1", "pkg:npm/a@1", id="1"), package("a", "2", "pkg:npm/a@2", id="2"), package("r"),
                    relationships=[("DOCUMENT", "DESCRIBES", "r"), ("r", "DEPENDS_ON", "1")])
        new = spdx2(package("a", "3", "pkg:npm/a@3", id="3"), package("a", "4", "pkg:npm/a@4", id="4"), package("r"), namespace="https://e.org/2",
                    relationships=[("DOCUMENT", "DESCRIBES", "r")])
        report = self.diff(old, new)
        found = report["components"]
        self.assertEqual([(names(g["old"]), names(g["new"])) for g in found["ambiguous"]], [([("a", "1"), ("a", "2")], [("a", "3"), ("a", "4")])])
        self.assertEqual((found["added"], found["removed"], found["changed"]), ([], [], []))
        self.assertEqual(report["notCompared"]["relationships"], 1)

    def test_one_name_with_different_package_urls_is_two_packages(self):
        report = self.diff(spdx2(package("a", "1", "pkg:npm/a@1")), spdx2(package("a", "1", "pkg:pypi/a@1"), namespace="https://e.org/2"))
        self.assertEqual((len(report["components"]["added"]), len(report["components"]["removed"])), (1, 1))

    def test_a_cpe_is_no_evidence(self):
        cpe = [{"referenceCategory": "SECURITY", "referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a:x:x:1:*:*:*:*:*:*:*"}]
        report = self.diff(spdx2(package("a", externalRefs=cpe)), spdx2(package("b", externalRefs=cpe), namespace="https://e.org/2"))
        self.assertEqual((names(report["components"]["added"]), names(report["components"]["removed"])), ([("b", None)], [("a", None)]))

    def test_a_relationship_to_a_new_component(self):
        old, new = spdx2(package("a")), spdx2(package("a"), package("b"), relationships=[("DOCUMENT", "DESCRIBES", "a"), ("a", "DEPENDS_ON", "b")], namespace="https://e.org/2")
        rows = self.diff(old, new)["relationships"]["added"]
        self.assertEqual([(r["from"]["name"], r["type"], r["to"]["name"]) for r in rows], [("a", "dependsOn", "b")])

    def test_noassertion_is_no_value(self):
        old = spdx2(package("a", licenseConcluded="NOASSERTION", licenseDeclared="NOASSERTION", supplier="NOASSERTION"))
        self.assertEqual(self.diff(old, spdx2(package("a"))), NOTHING)

    def test_a_value_that_one_format_does_not_have_is_not_compared(self):
        old = spdx2(package("a", "1", "pkg:npm/a@1", supplier="Person: Ann", licenseConcluded="MIT"))
        new = cyclonedx({"name": "a", "version": "1", "purl": "pkg:npm/a@1", "publisher": "Ann <ann@example.org>"})
        report = self.diff(old, new)
        self.assertEqual((report["components"], report["notCompared"]["fields"]),
                         (NOTHING["components"], [{"field": "concludedLicense", "components": 1}]))
        old["packages"][0]["licenseConcluded"] = "NOASSERTION"
        self.assertEqual(self.diff(old, new), NOTHING)

    def test_a_value_that_is_gone_in_one_format_is_a_change(self):
        report = self.diff(spdx2(package("a", "1", licenseDeclared="MIT")), spdx2(package("a", "1")))
        self.assertEqual(changes(report), [("a", {"declaredLicense": (["MIT"], [])})])

    def test_files_match_by_hash_and_by_name(self):
        def file(name, digit):
            return {"SPDXID": f"SPDXRef-{name.strip('./')}{digit}", "fileName": name, "checksums": [{"algorithm": "SHA1", "checksumValue": str(digit) * 40}]}
        old = spdx2(files=[file("./a", 1), file("./b", 2)])
        new = spdx2(files=[file("./a", 3), file("./moved", 2)], namespace="https://e.org/2")
        self.assertEqual(changes(self.diff(old, new)), [("a", {"hashes": (["sha1:" + "1" * 40], ["sha1:" + "3" * 40])}), ("b", {"name": (["b"], ["moved"])})])

    def test_many_files_with_one_content_are_not_ambiguous(self):
        def file(name):
            return {"SPDXID": f"SPDXRef-{name}", "fileName": f"./{name}", "checksums": [{"algorithm": "SHA1", "checksumValue": "d" * 40}]}
        report = self.diff(spdx2(files=[file("a"), file("b"), file("c")]), spdx2(files=[file("a"), file("x"), file("y")], namespace="https://e.org/2"))
        found = report["components"]
        self.assertEqual((names(found["added"]), names(found["removed"]), found["ambiguous"]), ([("x", None), ("y", None)], [("b", None), ("c", None)], []))

    def test_a_random_edit_is_found(self):
        for seed in range(40):
            old = random_document(seed)
            if not old.get("packages"):
                continue
            new = copy.deepcopy(old)
            chosen = random.Random(seed).choice(new["packages"])
            chosen["versionInfo"] = "a new version"
            with self.subTest(seed=seed):
                found = self.diff(old, new)["components"]["changed"]
                self.assertEqual([c["new"]["version"] for c in found], ["a new version"])

    def test_a_control_character_does_not_reach_the_terminal(self):
        self.diff(spdx2(), spdx2(package("a\n+ fake\x1b[31m", id="a")))
        self.assertIn("+ a + fake [31m\n", self.stdout)

    def test_a_file_that_is_no_sbom_exits_with_2(self):
        for text in ('{"a": 1}', "{", "no sbom", ""):
            with self.subTest(text=text):
                p, report = run(spdx2(), text)
                self.assertEqual((p.returncode, report), (2, None))
                self.assertIn("new", p.stderr)


if __name__ == "__main__":
    unittest.main()
