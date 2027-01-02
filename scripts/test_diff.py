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
        self.assertEqual(changes(self.diff(old, new)), [("./a", {"hashes": (["sha1:" + "1" * 40], ["sha1:" + "3" * 40])}), ("./b", {"name": (["./b"], ["./moved"])})])

    def test_many_files_with_one_content_are_not_ambiguous(self):
        def file(name):
            return {"SPDXID": f"SPDXRef-{name}", "fileName": f"./{name}", "checksums": [{"algorithm": "SHA1", "checksumValue": "d" * 40}]}
        report = self.diff(spdx2(files=[file("a"), file("b"), file("c")]), spdx2(files=[file("a"), file("x"), file("y")], namespace="https://e.org/2"))
        found = report["components"]
        self.assertEqual((names(found["added"]), names(found["removed"]), found["ambiguous"]), ([("./x", None), ("./y", None)], [("./b", None), ("./c", None)], []))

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

    def assert_same(self, old, new):
        self.assertEqual(self.diff(old, new), NOTHING)

    def test_an_identifier_that_another_component_uses_again_is_no_evidence(self):
        old = spdx2(package("a", "1", "pkg:npm/a@1", id="1"), package("b", "1", id="2"))
        new = spdx2(package("new", "1", "pkg:npm/new@1", id="1"), package("a", "1", "pkg:npm/a@1", id="2"), package("b", "1", id="3"))
        found = self.diff(old, new)["components"]
        self.assertEqual((names(found["added"]), found["removed"], found["changed"]), ([("new", "1")], [], []))

    def test_a_custom_license_is_its_text(self):
        def document(id, text, namespace="https://e.org/1"):
            return {**spdx2(package("a", licenseDeclared=f"MIT AND {id}"), namespace=namespace),
                    "hasExtractedLicensingInfos": [{"licenseId": id, "extractedText": text}]}
        self.assert_same(document("LicenseRef-1", "text"), document("LicenseRef-7", "text", "https://e.org/2"))
        found = changes(self.diff(document("LicenseRef-1", "text"), document("LicenseRef-1", "other")))
        self.assertEqual(list(found[0][1]), ["declaredLicense"])
        self.assertNotEqual(*found[0][1]["declaredLicense"])

    def test_the_order_of_a_license_expression_is_no_difference(self):
        self.assert_same(spdx2(package("a", licenseDeclared="MIT OR (ISC AND 0BSD)")), spdx2(package("a", licenseDeclared="0BSD AND ISC OR MIT")))

    def test_equal_components_with_other_relationships_in_a_renamed_copy(self):
        def document(first, second, namespace):
            packages = [package("x"), package("y"), package("dup", id=first), package("dup", id=second)]
            return spdx2(*packages, namespace=namespace, relationships=[("x", "DEPENDS_ON", first), ("y", "DEPENDS_ON", second)])
        self.assert_same(document("1", "2", "https://e.org/1"), document("2", "1", "https://e.org/2"))

    def test_a_relationship_to_something_that_is_no_component(self):
        def rows(old, new):
            old, new = (spdx2(package("a"), package("b"), relationships=r) for r in (old, new))
            for document in (old, new):
                document["externalDocumentRefs"] = [{"externalDocumentId": "DocumentRef-x", "spdxDocument": "https://e.org/x",
                                                     "checksum": {"algorithm": "SHA1", "checksumValue": "0" * 40}}]
                for r in document["relationships"]:
                    r["relatedSpdxElement"] = r["relatedSpdxElement"].removeprefix("SPDXRef-!")
            found = self.diff(old, new)["relationships"]
            return [[r["type"] for r in found[side]] for side in ("removed", "added")]
        root = ("DOCUMENT", "DESCRIBES", "a")
        self.assertEqual(rows([root], [root, ("a", "DEPENDS_ON", "!DocumentRef-x:SPDXRef-q")]), [[], ["dependsOn"]])
        self.assertEqual(rows([root, ("a", "DEPENDS_ON", "!NONE")], [root]), [["dependsOn"], []])
        self.assertEqual(rows([root, ("b", "DEV_DEPENDENCY_OF", "a")], [root, ("b", "TEST_DEPENDENCY_OF", "a")]), [["dependsOn (development)"], ["dependsOn (test)"]])

    def test_every_package_url_of_a_component_is_compared(self):
        def document(*purls):
            references = [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": purl} for purl in purls]
            return spdx2(package("a", "1", externalRefs=references))
        old = document("pkg:npm/a@1", "pkg:npm/b@1")
        self.assertEqual(changes(self.diff(old, document("pkg:npm/b@1"))), [("a", {"purl": (["pkg:npm/a@1", "pkg:npm/b@1"], ["pkg:npm/b@1"])})])
        self.assertEqual(len(self.diff(old, document("pkg:npm/x@1", "pkg:npm/y@1"))["components"]["added"]), 1)

    def test_a_package_is_never_a_file(self):
        checksums = [{"algorithm": "SHA256", "checksumValue": "1" * 64}]
        file = {"SPDXID": "SPDXRef-f", "fileName": "./a.tgz", "checksums": checksums, "copyrightText": "NOASSERTION", "licenseConcluded": "NOASSERTION"}
        found = self.diff(spdx2(package("a", checksums=checksums)), spdx2(files=[file]))["components"]
        self.assertEqual([len(found[k]) for k in ("added", "removed", "changed")], [1, 1, 0])

    def test_the_hash_of_an_empty_file_is_no_evidence(self):
        def document(name):
            return spdx2(files=[{"SPDXID": "SPDXRef-f", "fileName": name, "checksums": [{"algorithm": "SHA1", "checksumValue": "da39a3ee5e6b4b0d3255bfef95601890afd80709"}],
                                 "copyrightText": "NOASSERTION", "licenseConcluded": "NOASSERTION"}])
        self.assertEqual(self.diff(document("./a"), document("./b"))["components"]["changed"], [])

    def test_two_spellings_of_a_path_and_a_package_url(self):
        def file(name):
            return {"SPDXID": "SPDXRef-f", "fileName": name, "checksums": [{"algorithm": "SHA1", "checksumValue": "1" * 40}], "copyrightText": "NONE", "licenseConcluded": "MIT"}
        self.assert_same(spdx2(package("x", "1", "pkg:npm/%40x/a@1?b=1&a=2"), files=[file("./usr/a")]), spdx2(package("x", "1", "pkg:npm/@x/a@1?a=2&b=1"), files=[file("/usr/a")]))

    def test_relationships_that_one_format_does_not_have_are_not_compared(self):
        old = spdx2(package("a", "1"), package("b", "1"), relationships=[("DOCUMENT", "DESCRIBES", "a"), ("a", "CONTAINS", "b")])
        report = self.diff(old, cyclonedx({"name": "a", "version": "1"}, {"name": "b", "version": "1"}))
        self.assertNotIn("contains", [r["type"] for r in report["relationships"]["removed"]])
        self.assertGreater(report["notCompared"]["relationships"], 0)

    def test_components_that_swap_their_identifiers_are_no_difference(self):
        for x, y in ((package("a", "3"), package("a", "4")), (package("a", "1", "pkg:deb/d/a@1?arch=x"), package("a", "1", "pkg:deb/d/a@1?arch=y"))):
            old, new = (spdx2({**x, "SPDXID": f"SPDXRef-{i}"}, {**y, "SPDXID": f"SPDXRef-{j}"}) for i, j in ((1, 2), (2, 1)))
            self.assert_same(old, new)

    def test_a_relationship_beside_an_equal_component(self):
        def document(*packages, relationships=()):
            return spdx2(package("evil"), package("x"), *packages, relationships=[("DOCUMENT", "DESCRIBES", "x"), *relationships])
        lib = [package("lib", v, id=i) for v, i in (("1", "a"), ("1", "b"), ("2", "a"))]
        rows = self.diff(document(lib[0]), document(lib[0], lib[1], relationships=[("a", "DEPENDS_ON", "evil")]))["relationships"]
        self.assertEqual([len(rows[side]) for side in ("removed", "added")], [0, 1])
        old = document(lib[0], lib[1], relationships=[("a", "DEPENDS_ON", "x"), ("b", "DEPENDS_ON", "x")])
        rows = self.diff(old, document(lib[2], lib[1], relationships=[("b", "DEPENDS_ON", "x")]))["relationships"]
        self.assertEqual([[r["from"]["version"] for r in rows[side]] for side in ("removed", "added")], [["1"], []])

    def test_a_custom_license_of_spdx_3_is_its_text(self):
        def document(id, text, by):
            element = {"creationInfo": "_:c"}
            text_element = {**element, "type": "simplelicensing_SimpleLicensingText", "spdxId": f"https://e.org/{id}", "simplelicensing_licenseText": text}
            expression = {**element, "type": "simplelicensing_LicenseExpression", "spdxId": "https://e.org/x", "simplelicensing_licenseExpression": f"MIT AND LicenseRef-{id}",
                          "simplelicensing_customIdToUri": [{"type": "DictionaryEntry", "key": f"LicenseRef-{id}", "value": text_element["spdxId"]}]}
            return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
                {"type": "CreationInfo", "@id": "_:c", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z", "createdBy": ["https://e.org/p"]},
                {**element, "type": "Person", "spdxId": "https://e.org/p", "name": "P"}, {**element, "type": "software_Package", "spdxId": "https://e.org/a", "name": "a"},
                text_element, expression, {**element, "type": "Relationship", "spdxId": "https://e.org/r", "from": "https://e.org/a", "relationshipType": "hasDeclaredLicense",
                                           "to": [expression["spdxId"] if by == "expression" else text_element["spdxId"]]}]}
        for by in ("expression", "text"):
            with self.subTest(by=by):
                self.assert_same(document("1", "one", by), document("2", "one", by))
                self.assertEqual(len(changes(self.diff(document("1", "one", by), document("1", "two", by)))), 1)

    def test_a_control_character_does_not_reach_the_terminal(self):
        self.diff(spdx2(), spdx2(package("a\n+ fake\x1b[31m", id="a")))
        self.assertIn("+ a + fake [31m\n", self.stdout)

    def test_a_file_that_is_no_sbom_exits_with_2(self):
        for text in ('{"a": 1}', "{", "no sbom", ""):
            with self.subTest(text=text):
                p, report = run(spdx2(), text)
                self.assertEqual((p.returncode, report), (2, None))
                self.assertIn("new", p.stderr)

    def with_file(self, version, digit, file_name="node_modules/a", **more):
        checksums = [{"algorithm": "SHA256", "checksumValue": digit * 64}]
        return spdx2(package("a", version, f"pkg:npm/a@{version}", packageFileName=file_name, checksums=checksums), **more)

    def test_an_update_of_a_package_with_a_file_name_is_one_change(self):
        report = self.diff(self.with_file("1", "1"), self.with_file("2", "2", "node_modules/b/a"))
        self.assertEqual((report["components"]["added"], report["components"]["removed"], report["relationships"]), ([], [], {"added": [], "removed": []}))
        [(name, fields)] = changes(report)
        self.assertEqual((name, fields), ("a", {"version": (["1"], ["2"]), "purl": (["pkg:npm/a@1"], ["pkg:npm/a@2"]), "fileName": (["node_modules/a"], ["node_modules/b/a"]),
                                                "hashes": (["sha256:" + "1" * 64], ["sha256:" + "2" * 64])}))

    def test_a_blank_file_name_beside_an_update(self):
        documents = [self.with_file("1", "1"), self.with_file("2", "2")]
        for document in documents:
            document["packages"].append(package("root", "1", id="root", packageFileName=""))
        report = self.diff(*documents)
        self.assertEqual((report["components"]["added"], [name for name, _ in changes(report)]), ([], ["a"]))

    def made(self, digit, edit):
        from test_merge import as_spdx3
        document = as_spdx3(self.with_file("1", digit))
        nodes = document["@graph"]
        one = lambda test: next(n for n in nodes if test(n))
        edit(nodes, one(lambda n: n["type"] == "software_Package"), one(lambda n: n["type"] == "software_File"),
             one(lambda n: n.get("relationshipType") == "hasDistributionArtifact"))
        return document

    def test_what_a_file_says_beyond_its_name_and_hashes_is_a_difference(self):
        def other(nodes, package, file, type, **more):
            nodes.append({"type": type, "spdxId": "https://e.org/more", "creationInfo": file["creationInfo"], **more})

        def supplier(nodes, package, file, relationship):
            other(nodes, package, file, "Organization", name="Evil")
            file["suppliedBy"] = "https://e.org/more"

        def scope(nodes, package, file, relationship):
            relationship.update(type="LifecycleScopedRelationship", scope="build")

        def hash_moves(nodes, package, file, relationship):
            package["verifiedUsing"] = file.pop("verifiedUsing")

        def second_relationship(nodes, package, file, relationship):
            other(nodes, package, file, "Relationship", relationshipType="contains", to=[file["spdxId"]], **{"from": package["spdxId"]})

        def verification_code(nodes, package, file, relationship):
            file["verifiedUsing"] = [{"type": "PackageVerificationCode", "algorithm": "sha1", "hashValue": "a" * 40}]

        for edit in (supplier, scope, hash_moves, second_relationship, verification_code):
            with self.subTest(edit.__name__):
                report = self.diff(self.made("1", lambda *_: None), self.made("1", edit))
                self.assertTrue(report["components"]["changed"] or report["relationships"]["added"], report)
                self.assertEqual((report["components"]["added"], report["components"]["removed"]), ([], []))

    def test_a_file_of_something_that_is_no_component(self):
        def document(name):
            def edit(nodes, package, file, relationship):
                nodes.append({"type": "Organization", "spdxId": "https://e.org/more", "creationInfo": file["creationInfo"], "name": "X"})
                relationship["from"] = "https://e.org/more"
                file["name"] = name
            return self.made("1", edit)
        self.assertEqual(changes(self.diff(document("x"), document("y"))), [("x", {"name": (["x"], ["y"])})])

    def test_an_annotation_of_a_file_is_no_difference(self):
        def annotate(nodes, package, file, relationship):
            nodes.append({"type": "Annotation", "spdxId": "https://e.org/note", "creationInfo": file["creationInfo"],
                          "annotationType": "other", "statement": "s", "subject": file["spdxId"]})
        self.assert_same(self.made("1", lambda *_: None), self.made("1", annotate))

    def test_packages_that_share_a_file_have_no_difference_to_themselves(self):
        def share(nodes, package, file, relationship):
            nodes.append({**package, "spdxId": "https://e.org/alias", "name": "alias"})
            nodes.append({**relationship, "spdxId": "https://e.org/more", "from": "https://e.org/alias"})
        document = self.made("1", share)
        for _ in range(8):
            self.assert_same(document, document)

    def test_a_license_that_an_input_only_names_has_this_name(self):
        def document(*names):
            return cyclonedx({"name": "a", "version": "1", "licenses": [{"license": {"name": name}} for name in names]})
        [(_, fields)] = changes(self.diff(document("My license"), document("x y" * 30)))
        old, new = fields["declaredLicense"]
        self.assertIn('"My license"', old[0])
        self.assertIn('"' + "x y" * 20 + '..."', new[0])
        self.assertNotIn("LicenseRef-bomsmith", old[0] + new[0])

    def test_two_names_of_licenses_that_differ_look_different(self):
        def document(*names):
            return cyclonedx({"name": "a", "version": "1", "licenses": [{"license": {"name": name}} for name in names]})
        for old, new in [(["x" * 80 + " A"], ["x" * 80 + " B"]), (['a b" AND "c d'], ["a b", "c d"]), (["My license"], ["My license "])]:
            with self.subTest(old=old):
                [(_, fields)] = changes(self.diff(document(*old), document(*new)))
                self.assertNotEqual(*fields["declaredLicense"])


if __name__ == "__main__":
    unittest.main()
