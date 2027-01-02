#!/usr/bin/env python3
"""Tests of a document that goes from SPDX 2.3 to SPDX 3.0.1 and back."""

import json
import pathlib
import subprocess
import unittest

from binary import BOMSMITH, ROOT
from identifiers import hash16

WORK = ROOT / "target" / "round-trip-tests"
CONTEXT = str(ROOT / "spec-sources" / "spdx-context.jsonld")
NS = "https://example.org/t"
F, S = "SPDXRef-f1", "SPDXRef-s1"
FILES = [{"SPDXID": F, "fileName": "./f1",
          "checksums": [{"algorithm": "SHA1", "checksumValue": "da39a3ee5e6b4b0d3255bfef95601890afd80709"}]}]
SNIPPETS = [{"SPDXID": S, "snippetFromFile": F,
             "ranges": [{"startPointer": {"offset": 0, "reference": F}, "endPointer": {"offset": 2, "reference": F}}]}]


def doc(**fields):
    base = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "t",
        "documentNamespace": NS,
        "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: t-1"]},
    }
    base.update(fields)
    return base


def pkg(spdx_id="SPDXRef-p1", **fields):
    p = {"SPDXID": spdx_id, "name": spdx_id, "downloadLocation": "NOASSERTION"}
    p.update(fields)
    return p


def rel(a, kind, b, **fields):
    r = {"spdxElementId": a, "relationshipType": kind, "relatedSpdxElement": b}
    r.update(fields)
    return r


def where(kind, **fields):
    return dict(kind=kind, **fields)


def field(kind, spdx_id, name):
    return where(kind, id=spdx_id, field=name)


def losses_other_than_iris(report):
    return [l for l in json.loads(report.read_text())["losses"] if l["pattern"] != "spdx3-to-spdx2/node-iri"]


def doc_field(name):
    return where("document", field=name)


def real_reports(d, name):
    WORK.mkdir(parents=True, exist_ok=True)
    source, graph, a, e, b = (str(WORK / f"{name}.{x}") for x in ["d.spdx.json", "spdx3.json", "A.json", "e.spdx.json", "B.json"])
    pathlib.Path(source).write_text(json.dumps(d, indent=1))
    for args in [["convert", "json", CONTEXT, source, graph, a, "--loss-list", str(WORK / f"{name}.losses")], ["convert", "spdx3", CONTEXT, graph, e, b]]:
        subprocess.run([str(BOMSMITH), *args], capture_output=True, check=True)
    return source, e, a, b


def undeclared(d, name):
    real_reports(d, name)
    losses = json.loads((WORK / f"{name}.losses").read_text())
    return [e for e in losses["losses"] if e["kind"] in ("other-value", "not-returned")]


class DirectionOfARelationship(unittest.TestCase):
    def test_the_definitions_of_both_versions_agree(self):
        WORK.mkdir(parents=True, exist_ok=True)
        for kind, kind3, ends in (("DYNAMIC_LINK", "hasDynamicLink", ("app", "lib")), ("STATIC_LINK", "hasStaticLink", ("app", "lib")),
                                  ("FILE_MODIFIED", "modifiedBy", ("lib", "app"))):
            with self.subTest(kind):
                source, graph, back, report = (WORK / f"direction-{kind}.{x}" for x in ("json", "spdx3.json", "back.json", "report.json"))
                entry = rel("SPDXRef-app", kind, "SPDXRef-lib")
                source.write_text(json.dumps(doc(packages=[pkg("SPDXRef-app"), pkg("SPDXRef-lib")], documentDescribes=["SPDXRef-app"], relationships=[entry])))
                subprocess.run([BOMSMITH, "convert", "json", CONTEXT, source, graph, report], check=True, capture_output=True)
                found = [(r["from"], r["to"]) for r in json.loads(graph.read_text())["@graph"] if r.get("relationshipType") == kind3]
                self.assertEqual(found, [(f"{NS}#SPDXRef-{ends[0]}", [f"{NS}#SPDXRef-{ends[1]}"])])
                subprocess.run([BOMSMITH, "convert", "spdx3", CONTEXT, graph, back, report], check=True, capture_output=True)
                self.assertIn(entry, json.loads(back.read_text())["relationships"])


class ScopeOfADependency(unittest.TestCase):
    def back(self, name, *options, kind="RUNTIME_DEPENDENCY_OF", related="SPDXRef-app", **fields):
        WORK.mkdir(parents=True, exist_ok=True)
        source, graph, back, report, again = (WORK / f"scope-{name}.{x}" for x in ("json", "spdx3.json", "back.json", "report.json", "restored.json"))
        losses = WORK / f"scope-{name}.losses"
        entry = rel("SPDXRef-log", kind, related, comment="c")
        source.write_text(json.dumps(doc(packages=[pkg("SPDXRef-app"), pkg("SPDXRef-log")], relationships=[rel("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-app"), entry], **fields)))
        subprocess.run([BOMSMITH, "convert", "json", CONTEXT, source, graph, report], check=True, capture_output=True)
        subprocess.run([BOMSMITH, "convert", "spdx3", CONTEXT, graph, back, report, "--loss-list", losses, *options], check=True, capture_output=True)
        subprocess.run([BOMSMITH, "restore", CONTEXT, back, losses, again, WORK / "scope-restore.json"], check=True, capture_output=True)
        self.assertTrue(json.loads((WORK / "scope-restore.json").read_text())["givesInputBack"])
        scopes = [l["detail"].split("/")[-1] for l in json.loads(report.read_text())["losses"] if l["detail"].startswith("scope ")]
        (found,) = [r for r in json.loads(back.read_text())["relationships"] if r["relationshipType"] != "DESCRIBES"]
        return found == entry, (found["spdxElementId"], found["relationshipType"], found["relatedSpdxElement"]), scopes

    def test_the_scope_is_a_loss_unless_the_option_keeps_it(self):
        refs = [{"externalDocumentId": f"DocumentRef-{name}", "spdxDocument": "https://example.org/x", "checksum": {"algorithm": "SHA1", "checksumValue": "a" * 40}} for name in "ab"]
        for scope, kind in (("build", "BUILD"), ("development", "DEV"), ("runtime", "RUNTIME"), ("test", "TEST")):
            for name, related, fields, wanted in (
                    ("plain", "SPDXRef-app", {}, ("SPDXRef-app", "DEPENDS_ON", "SPDXRef-log")),
                    ("no-assertion", "NOASSERTION", {}, ("SPDXRef-log", "DEPENDENCY_OF", "NOASSERTION")),
                    ("two-names", "DocumentRef-b:SPDXRef-q", {"externalDocumentRefs": refs}, ("DocumentRef-b:SPDXRef-q", "DEPENDS_ON", "SPDXRef-log"))):
                with self.subTest(name, scope=scope):
                    fields = {"kind": kind + "_DEPENDENCY_OF", "related": related, **fields}
                    self.assertEqual(self.back(name, **fields), (False, wanted, [scope]))
                    is_same, _, scopes = self.back(name, "--keep-dependency-scope", **fields)
                    self.assertEqual((is_same, scopes), (True, []))

    def test_a_removed_dependency_stays_removed(self):
        WORK.mkdir(parents=True, exist_ok=True)
        source, graph, back, report, losses, restored = (WORK / f"removed-scope.{x}" for x in ("json", "spdx3.json", "back.json", "report.json", "losses", "restored.json"))
        names = ("SPDXRef-log", "SPDXRef-tls")
        source.write_text(json.dumps(doc(packages=[pkg("SPDXRef-app"), *map(pkg, names)], relationships=[
            rel("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-app"), *(rel(name, "RUNTIME_DEPENDENCY_OF", "SPDXRef-app") for name in names)])))
        subprocess.run([BOMSMITH, "convert", "json", CONTEXT, source, graph, report], check=True, capture_output=True)
        for options, scope in (((), None), (("--keep-dependency-scope",), "runtime")):
            with self.subTest(options):
                subprocess.run([BOMSMITH, "convert", "spdx3", CONTEXT, graph, back, report, "--loss-list", losses, *options], check=True, capture_output=True)
                edited = json.loads(back.read_text())
                edited["packages"] = [p for p in edited["packages"] if p["SPDXID"] != "SPDXRef-log"]
                edited["relationships"] = [r for r in edited["relationships"] if "SPDXRef-log" not in r.values()]
                back.write_text(json.dumps(edited))
                subprocess.run([BOMSMITH, "restore", CONTEXT, back, losses, restored, report], check=True, capture_output=True)
                found = [(n["to"][0].split("#")[-1], n.get("scope")) for n in json.loads(restored.read_text())["@graph"] if n.get("relationshipType") == "dependsOn"]
                self.assertEqual(found, [("SPDXRef-tls", scope)])

    def test_other_formats_refuse_the_option(self):
        for format in ("json", "tv", "cdx", "spdx3-to-cdx"):
            self.assertEqual(subprocess.run([BOMSMITH, "convert", format, CONTEXT, "in", "out", "report", "--keep-dependency-scope"], capture_output=True).returncode, 2)


class KnownInputs(unittest.TestCase):
    def inputs(self):
        refs = [{"externalDocumentId": f"DocumentRef-{name}", "spdxDocument": f"https://example.org/{ns}",
                 "checksum": {"algorithm": "SHA1", "checksumValue": "a" * 40}} for name, ns in (("a", "x"), ("b", "x"), ("c", "y"))]
        renamed = "DocumentRef-b:SPDXRef-q"
        yield "renamed-describes", doc(externalDocumentRefs=refs, packages=[pkg()], documentDescribes=[renamed])
        yield "renamed-has-files", doc(externalDocumentRefs=refs, packages=[pkg(hasFiles=[renamed])])

        rita = {"reviewer": "Person: Rita", "reviewDate": "2026-03-01T00:00:00Z", "comment": "approved by Rita"}
        same = {"annotator": "Person: Rita", "annotationDate": "2026-03-01T00:00:00Z", "annotationType": "REVIEW", "comment": "approved by Rita"}
        al = {**same, "annotator": "Person: Al", "comment": "a real review"}
        for name, annotations in (("al", [al]), ("lost", [{**al, "annotator": "garbage"}]), ("same", [same, {**al, "annotator": "nobody"}])):
            yield f"review-{name}", doc(packages=[pkg()], documentDescribes=["SPDXRef-p1"], revieweds=[rita], annotations=annotations)

        yield "two-relationships", doc(files=FILES, relationships=[
            rel(F, "PATCH_APPLIED", "SPDXRef-DOCUMENT", comment="c"), rel(F, "PATCH_FOR", "SPDXRef-DOCUMENT")])

        with_snippet = lambda **fields: doc(files=FILES, snippets=SNIPPETS, **fields)
        yield "snippet-described-member", with_snippet(documentDescribes=[S, F])
        yield "snippet-described", with_snippet(documentDescribes=[F], relationships=[rel("SPDXRef-DOCUMENT", "DESCRIBES", S)])
        yield "snippet-has-files-member", with_snippet(documentDescribes=[F, "SPDXRef-p1"], packages=[pkg(hasFiles=[S])])
        yield "snippet-contained", with_snippet(documentDescribes=[F, "SPDXRef-p1"], packages=[pkg()], relationships=[rel("SPDXRef-p1", "CONTAINS", S)])
        yield "file-as-package", doc(packages=[pkg(hasFiles=[F])], documentDescribes=["SPDXRef-p1"], files=[
            {"SPDXID": F, "fileName": "./a.c", "licenseConcluded": "MIT", "checksums": [{"algorithm": "X-CUSTOM-1", "checksumValue": "00"}]}])

        p, q, missing = "SPDXRef-p1", "SPDXRef-p2", "DocumentRef-missing:SPDXRef-x"
        yield "missing-described", doc(packages=[pkg()], documentDescribes=[p, missing], relationships=[rel("SPDXRef-DOCUMENT", "DESCRIBES", p)])
        yield "missing-has-files", doc(packages=[pkg(hasFiles=[F, missing])], files=FILES, documentDescribes=[p], relationships=[rel(p, "CONTAINS", F)])
        yield "swapped", doc(packages=[pkg(), pkg(q)], documentDescribes=[p], relationships=[rel(p, "DEPENDS_ON", q), rel(q, "DEPENDENCY_OF", p)])

    def test_every_loss_is_declared(self):
        for name, d in self.inputs():
            with self.subTest(name):
                self.assertEqual(undeclared(d, name), [])


class RelationshipSource(unittest.TestCase):
    p, f ="SPDXRef-p1", "SPDXRef-f1"
    describes, described_by = rel("SPDXRef-DOCUMENT", "DESCRIBES", p), rel(p, "DESCRIBED_BY", "SPDXRef-DOCUMENT")
    contains = rel(p, "CONTAINS", f)

    def sources(self, d, name):
        _, _, a, _ = real_reports(d, name)
        losses = json.loads(pathlib.Path(a).read_text())["losses"]
        return sorted((json.dumps(l["location"], sort_keys=True), l["detail"]) for l in losses
                      if l["pattern"] == "spdx2-to-spdx3/relationship-source")

    def assertSources(self, d, name, *expected):
        self.assertEqual(self.sources(d, name), sorted((json.dumps(l, sort_keys=True), x) for l, x in expected))

    def test_each_member_of_documentDescribes_is_a_loss(self):
        for name, relationships in [("source-member", []), ("source-both", [self.describes]), ("source-member-and-described-by", [self.described_by])]:
            with self.subTest(name):
                self.assertSources(doc(packages=[pkg()], documentDescribes=[self.p], relationships=relationships), name,
                                   (doc_field("documentDescribes"), self.p))

    def test_each_member_of_hasFiles_is_a_loss(self):
        for name, relationships in [("source-has-files", []), ("source-has-files-and-contains", [self.contains])]:
            with self.subTest(name):
                self.assertSources(doc(packages=[pkg(hasFiles=[self.f])], files=FILES, relationships=[self.describes, *relationships]), name,
                                   (field("package", self.p, "hasFiles"), self.f))

    def test_a_describes_relationship_comes_back_alone(self):
        none = rel("SPDXRef-DOCUMENT", "DESCRIBES", "NONE")
        for name, relationships in [("source-describes", [self.describes]), ("source-described-by", [self.described_by]),
                                    ("source-contains", [self.describes, self.contains]), ("source-describes-none", [self.describes, none])]:
            with self.subTest(name):
                d = doc(packages=[pkg()], files=FILES, relationships=relationships)
                self.assertSources(d, name)
                back = json.loads(pathlib.Path(real_reports(d, name)[1]).read_text())
                self.assertNotIn("documentDescribes", back)
                self.assertCountEqual(back["relationships"], relationships)


class Contributor(unittest.TestCase):
    def test_a_name_with_spaces_at_its_end(self):
        texts = ["Bob  (b@e.example)", "Ann   ()", "Eve (e@e.example)"]
        _, result, _, _ = real_reports(doc(files=[{**FILES[0], "fileContributors": texts}], documentDescribes=[F]), "contributor-spaces")
        self.assertCountEqual(json.loads(pathlib.Path(result).read_text())["files"][0]["fileContributors"], texts)
        graph = json.loads((WORK / "contributor-spaces.spdx3.json").read_text())["@graph"]
        self.assertLessEqual({"Bob ", "Ann   ()", "Eve"}, {n.get("name") for n in graph})


    def test_an_email_in_another_form_comes_back_in_the_form_of_spdx2(self):
        written = {"Bob <b@e.example>": "Bob (b@e.example)", "Δ「y@e.example」": "Δ (y@e.example)", "Ann a@e.example": "Ann (a@e.example)",
                   "c@e.example": "c@e.example", "Eve (@eve)": "Eve (@eve)", "Dan <d@e.example>, Fay <f@e.example>": "Dan <d@e.example>, Fay <f@e.example>"}
        d = doc(files=[{**FILES[0], "fileContributors": list(written)}], documentDescribes=[F],
                creationInfo={"created": "2026-01-01T00:00:00Z", "creators": ["Person: Gil <g@e.example>", "Organization: h@e.example"]})
        _, result, report, _ = real_reports(d, "contributor-emails")
        load = lambda path: json.loads(pathlib.Path(path).read_text())
        self.assertCountEqual(load(result)["files"][0]["fileContributors"], written.values())
        self.assertCountEqual(load(result)["creationInfo"]["creators"], ["Person: Gil (g@e.example)", "Organization: h@e.example (h@e.example)"])
        self.assertEqual([l for l in load(report)["losses"] if l["pattern"] == "spdx2-to-spdx3/spelling"], [])


class DescribesWithNoRoot(unittest.TestCase):
    def test_a_contained_element_is_not_described(self):
        d = doc(packages=[pkg(), pkg("SPDXRef-p2")], relationships=[rel("SPDXRef-p2", "CONTAINED_BY", "SPDXRef-p1")])
        real_reports(d, "no-root")
        graph = json.loads((WORK / "no-root.spdx3.json").read_text())
        for node in graph["@graph"]:
            node.pop("rootElement", None)
        source, result = WORK / "no-root.in.json", WORK / "no-root.out.json"
        source.write_text(json.dumps(graph))
        subprocess.run([str(BOMSMITH), "convert", "spdx3", CONTEXT, str(source), str(result), str(WORK / "no-root.report")], capture_output=True, check=True)
        self.assertEqual([r["relatedSpdxElement"] for r in json.loads(result.read_text())["relationships"] if r["relationshipType"] == "DESCRIBES"],
                         ["SPDXRef-p1"])


class ActorIriCollision(unittest.TestCase):
    def roundtrip_keeps(self, d, name):
        _, result, _, _ = real_reports(d, name)
        graph = json.loads((WORK / f"{name}.spdx3.json").read_text())["@graph"]
        ids = [n["spdxId"] for n in graph if "spdxId" in n]
        self.assertEqual(sorted(ids), sorted(set(ids)))
        e = json.loads(pathlib.Path(result).read_text())
        self.assertCountEqual(e["creationInfo"]["creators"], d["creationInfo"]["creators"])
        self.assertCountEqual([p["SPDXID"] for p in e["packages"]], [p["SPDXID"] for p in d["packages"]])
        contributors = lambda x: [s for f in x.get("files", []) for s in f.get("fileContributors", [])]
        self.assertCountEqual(contributors(e), contributors(d))

    def test_two_people_whose_hashes_share_8_digits(self):
        self.assertEqual(actor_iri("Person", "Contributor 109534"), actor_iri("Person", "Contributor 384830"))
        creators = ["Tool: t-1", "Person: Contributor 109534", "Person: Contributor 384830"]
        d = doc(creationInfo={"created": "2026-01-01T00:00:00Z", "creators": creators},
                packages=[pkg()], documentDescribes=["SPDXRef-p1"])
        self.roundtrip_keeps(d, "actor-hash-collision")

    def test_two_contributors_with_emails_whose_hashes_share_8_digits(self):
        names = ["Bob 24816", "Bob 261748"]
        self.assertEqual(*[actor_iri("Person", name, "b@e.example") for name in names])
        d = doc(packages=[pkg()], documentDescribes=["SPDXRef-p1"], files=[
            {"SPDXID": "SPDXRef-f", "fileName": "./f", "fileContributors": [f"{name} (b@e.example)" for name in names],
             "checksums": [{"algorithm": "SHA1", "checksumValue": "0" * 40}]}])
        self.roundtrip_keeps(d, "contributor-hash-collision")

    def test_a_package_with_the_identifier_of_the_creator_tool(self):
        tool = actor_iri("Tool", "t-1").split("#")[1]
        d = doc(packages=[pkg(), pkg(tool)], documentDescribes=["SPDXRef-p1"],
                relationships=[rel("SPDXRef-p1", "DEPENDS_ON", tool)])
        self.roundtrip_keeps(d, "package-named-as-tool")

    def test_an_actor_that_is_not_written_takes_no_iri(self):
        creators = ["Tool: Contributor 109534"]
        d = doc(creationInfo={"created": "2026-01-01T00:00:00Z", "creators": creators},
                packages=[pkg(supplier="Tool: Contributor 384830")], documentDescribes=["SPDXRef-p1"])
        real_reports(d, "unwritten-actor")
        graph = json.loads((WORK / "unwritten-actor.spdx3.json").read_text())["@graph"]
        ids = {n["spdxId"] for n in graph if "spdxId" in n}
        self.assertLessEqual({actor_iri("Tool", "Contributor 109534"),
                              actor_iri("SoftwareAgent", "Contributor 109534")}, ids)


class RetreatedRelationship(unittest.TestCase):
    other = "https://example.org/other"

    def aliased(self, namespaces, relationships):
        refs = [{"externalDocumentId": name, "spdxDocument": namespace,
                 "checksum": {"algorithm": "SHA1", "checksumValue": "e1" * 20}} for name, namespace in namespaces]
        return doc(externalDocumentRefs=refs, packages=[pkg(), pkg("SPDXRef-p2")],
                   documentDescribes=["SPDXRef-p1"],
                   relationships=[rel("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-p1"), *relationships])

    def two_names(self, *relationships):
        return self.aliased([("DocumentRef-a", self.other), ("DocumentRef-b", self.other)], relationships)

    def convert_to_spdx2(self, name, edit=lambda graph: None):
        spdx3 = WORK / f"{name}.edited.spdx3.json"
        data = json.loads((WORK / f"{name}.spdx3.json").read_text())
        edit(data["@graph"])
        spdx3.write_text(json.dumps(data))
        out, report = WORK / f"{name}.edited.spdx.json", WORK / f"{name}.edited.report.json"
        context = ROOT / "spec-sources" / "spdx-context.jsonld"
        subprocess.run([BOMSMITH, "convert", "spdx3", context, spdx3, out, report], check=True, capture_output=True)
        return json.loads(out.read_text())["relationships"], losses_other_than_iris(report)

    def restored(self, d, name):
        real_reports(d, name)
        relationships, losses = self.convert_to_spdx2(name)
        self.assertCountEqual(relationships, d["relationships"])
        self.assertEqual(losses, [])

    def test_each_name_of_one_document_comes_back(self):
        self.restored(self.two_names(rel("SPDXRef-p1", "DEPENDS_ON", "DocumentRef-a:SPDXRef-One"),
                                     rel("SPDXRef-p1", "DEPENDS_ON", "DocumentRef-b:SPDXRef-Two")), "two-names")

    def test_entries_that_share_a_node_keep_their_own_name_type_and_comment(self):
        self.restored(self.two_names(rel("SPDXRef-p1", "DEPENDS_ON", "DocumentRef-a:SPDXRef-One"),
                                     rel("SPDXRef-p1", "DEPENDS_ON", "DocumentRef-b:SPDXRef-One", comment="second"),
                                     rel("DocumentRef-b:SPDXRef-One", "DEPENDENCY_OF", "SPDXRef-p1")), "shared-node")

    def test_a_reference_to_the_document_itself_comes_back(self):
        self.restored(self.aliased([("DocumentRef-self", NS)],
                                   [rel("SPDXRef-p2", "DEPENDS_ON", "DocumentRef-self:SPDXRef-p1"),
                                    rel("SPDXRef-p2", "DEPENDS_ON", "SPDXRef-p1")]), "self-reference")

    def edited(self, name, edit):
        real_reports(self.two_names(rel("SPDXRef-p1", "DEPENDS_ON", "DocumentRef-b:SPDXRef-One", comment="old")), name)

        def change(graph):
            (node,) = [n for n in graph if n.get("relationshipType") == "dependsOn"]
            (document,) = [n for n in graph if n["type"] == "SpdxDocument"]
            edit(node, document)
        relationships, losses = self.convert_to_spdx2(name, change)
        (entry,) = [r for r in relationships if r["relationshipType"] != "DESCRIBES"]
        losses = [l for l in losses if not l["detail"].startswith("import/externalSpdxId ")]
        self.assertEqual([l["pattern"] for l in losses], ["spdx3-to-spdx2/unsupported-property"], losses)
        self.assertIn("bomsmith:spdx2:relationship", losses[0]["detail"])
        return entry

    def test_an_edited_comment_wins_over_the_original_entry(self):
        entry = self.edited("edited-comment", lambda node, _: node.update(comment="new"))
        self.assertEqual(entry, rel("SPDXRef-p1", "DEPENDS_ON", "DocumentRef-a:SPDXRef-One", comment="new"))

    def test_an_edited_end_wins_over_the_original_entry(self):
        entry = self.edited("edited-end", lambda node, _: node.update(to=[f"{NS}#SPDXRef-p2"]))
        self.assertEqual(entry, rel("SPDXRef-p1", "DEPENDS_ON", "SPDXRef-p2", comment="old"))

    def test_an_original_name_that_the_document_no_longer_holds_is_not_written(self):
        def rename(_, document):
            for entry in document["namespaceMap"]:
                if entry["prefix"] == "DocumentRef-b":
                    entry["prefix"] = "DocumentRef-c"
        entry = self.edited("renamed-document", rename)
        self.assertEqual(entry, rel("SPDXRef-p1", "DEPENDS_ON", "DocumentRef-a:SPDXRef-One", comment="old"))

    def test_an_end_that_the_document_no_longer_holds_is_not_written_back(self):
        d = self.aliased([("DocumentRef-self", NS)], [rel("SPDXRef-p1", "DEPENDS_ON", "SPDXRef-p2")])
        real_reports(d, "removed-end")

        def remove(graph):
            graph[:] = [n for n in graph if n.get("spdxId") != f"{NS}#SPDXRef-p2"]
        relationships, losses = self.convert_to_spdx2("removed-end", remove)
        self.assertIn(rel("SPDXRef-p1", "DEPENDS_ON", "DocumentRef-self:SPDXRef-p2"), relationships)
        self.assertTrue(any("bomsmith:spdx2:relationship" in l["detail"] for l in losses), losses)

    def test_a_relationship_that_is_not_written_back_declares_its_type(self):
        real_reports(self.two_names(rel("SPDXRef-p1", "DEPENDS_ON", "DocumentRef-b:SPDXRef-One")), "unwritable-type")

        def retype(graph):
            (node,) = [n for n in graph if n.get("relationshipType") == "dependsOn"]
            node["relationshipType"] = "republishes"
        relationships, losses = self.convert_to_spdx2("unwritable-type", retype)
        self.assertEqual([r["relationshipType"] for r in relationships], ["DESCRIBES"])
        self.assertEqual(sorted((l["pattern"], l["detail"]) for l in losses),
                         [("spdx3-to-spdx2/relationship-type", "republishes"),
                          ("spdx3-to-spdx2/unsupported-property",
                           "import/externalSpdxId https://example.org/other#SPDXRef-One")])

    def test_an_original_entry_with_a_member_added_is_a_loss(self):
        def add_member(node, _):
            [entry] = node["extension"][0]["extension_cdxProperty"]
            entry["extension_cdxPropValue"] = entry["extension_cdxPropValue"][:-1] + ',"note":"x"}'
        entry = self.edited("added-member", add_member)
        self.assertEqual(entry, rel("SPDXRef-p1", "DEPENDS_ON", "DocumentRef-a:SPDXRef-One", comment="old"))

    def test_a_comment_that_a_merge_gives_to_both_ends_is_written_at_both(self):
        real_reports(self.two_names(rel("SPDXRef-p1", "DEPENDS_ON", "DocumentRef-a:SPDXRef-One", comment="one"),
                                    rel("SPDXRef-p1", "DEPENDS_ON", "DocumentRef-b:SPDXRef-Two")), "merged-nodes")

        def merge(graph):
            kept, gone = sorted((n for n in graph if n.get("relationshipType") == "dependsOn"),
                                key=lambda n: "comment" not in n)
            kept["to"] += gone["to"]
            kept["extension"] += gone["extension"]
            graph.remove(gone)
        relationships, losses = self.convert_to_spdx2("merged-nodes", merge)
        self.assertCountEqual([r for r in relationships if r["relationshipType"] != "DESCRIBES"], [
            rel("SPDXRef-p1", "DEPENDS_ON", f"DocumentRef-a:SPDXRef-{x}", comment="one") for x in ["One", "Two"]])
        self.assertEqual(sum("bomsmith:spdx2:relationship" in l["detail"] for l in losses), 2, losses)

    def test_a_namespace_below_another_gives_no_second_name(self):
        for name, namespace in [("below", f"{NS}/other"), ("above", "https://example.org/")]:
            with self.subTest(name):
                self.restored(self.aliased([("DocumentRef-a", namespace)],
                                           [rel("SPDXRef-p1", "DEPENDS_ON", "DocumentRef-a:SPDXRef-One")]), name)
                self.assertNotIn("extension", (WORK / f"{name}.spdx3.json").read_text())

    def test_an_entry_with_one_name_is_not_kept_twice(self):
        d = self.aliased([("DocumentRef-a", self.other)], [rel("SPDXRef-p1", "DEPENDS_ON", "DocumentRef-a:SPDXRef-One")])
        self.restored(d, "one-name")
        self.assertNotIn("extension", (WORK / "one-name.spdx3.json").read_text())

    def plain(self, *relationships):
        return self.aliased([], relationships)

    def test_an_inverse_type_comes_back_as_written(self):
        self.restored(self.plain(rel("SPDXRef-p2", "DEPENDENCY_OF", "SPDXRef-p1")), "inverse-type")

    def test_entries_with_and_without_a_comment_both_come_back(self):
        self.restored(self.plain(rel("SPDXRef-p1", "DEPENDS_ON", "SPDXRef-p2"),
                                 rel("SPDXRef-p1", "DEPENDS_ON", "SPDXRef-p2", comment="why")), "with-and-without-comment")

    def test_patch_applied_comes_back_beside_patch_for(self):
        self.restored(self.plain(rel("SPDXRef-p2", "PATCH_APPLIED", "SPDXRef-p1"),
                                 rel("SPDXRef-p2", "PATCH_FOR", "SPDXRef-p1")), "patch-applied")

    def with_snippet(self, *relationships):
        d = self.plain(*relationships)
        f = "SPDXRef-f1"
        d["files"] = FILES
        d["snippets"] = [{"SPDXID": "SPDXRef-s1", "snippetFromFile": f, "ranges": [
            {"startPointer": {"offset": 1, "reference": f}, "endPointer": {"offset": 5, "reference": f}}]}]
        return d

    def test_a_file_that_contains_its_own_snippet_comes_back(self):
        self.restored(self.with_snippet(rel("SPDXRef-f1", "CONTAINS", "SPDXRef-s1")), "snippet-contains")

    def test_a_snippet_relationship_with_a_comment_is_not_kept(self):
        self.restored(self.with_snippet(rel("SPDXRef-f1", "CONTAINS", "SPDXRef-s1", comment="why")), "snippet-comment")
        self.assertNotIn("extension", (WORK / "snippet-comment.spdx3.json").read_text())

    def test_each_comment_gives_its_own_valid_relationship(self):
        why = [rel("SPDXRef-p1", "DEPENDS_ON", "SPDXRef-p2", comment=c) for c in ("one", "two")]
        self.restored(self.plain(rel("SPDXRef-p1", "DEPENDS_ON", "SPDXRef-p2"), *why), "one-node-per-comment")
        nodes = json.loads((WORK / "one-node-per-comment.spdx3.json").read_text())["@graph"]
        comments = [n.get("comment") for n in nodes if n.get("relationshipType") == "dependsOn"]
        self.assertCountEqual(comments, [None, "one", "two"])

    def test_a_field_beside_a_commented_entry_adds_no_relationship(self):
        describes = rel("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-p1", comment="why")
        contained = rel("SPDXRef-f1", "CONTAINED_BY", "SPDXRef-p1", comment="why")
        document = doc(packages=[{**pkg(), "hasFiles": ["SPDXRef-f1"]}], files=FILES, documentDescribes=["SPDXRef-p1"], relationships=[describes, contained])
        _, returned, _, _ = real_reports(document, "fields-beside-comments")
        self.assertCountEqual(json.loads(pathlib.Path(returned).read_text())["relationships"], [describes, contained])

    def test_entries_that_spdx2_writes_back_are_not_kept(self):
        for name, relationships in [
            ("written-back", [rel("SPDXRef-p1", "DEPENDS_ON", "SPDXRef-p2", comment="why")]),
            ("written-back-two-comments", [rel("SPDXRef-p1", "DEPENDS_ON", "SPDXRef-p2", comment="one"),
                                           rel("SPDXRef-p1", "DEPENDS_ON", "SPDXRef-p2", comment="two")]),
        ]:
            with self.subTest(name):
                self.restored(self.plain(*relationships), name)
                self.assertNotIn("extension", (WORK / f"{name}.spdx3.json").read_text())


class RetreatedReview(unittest.TestCase):
    review = {"reviewer": "Person: Rev One", "reviewDate": "2026-02-01T00:00:00Z", "comment": "a review"}
    same_annotation = {"annotationDate": "2026-02-01T00:00:00Z", "annotationType": "REVIEW",
                       "annotator": "Person: Rev One", "comment": "a review"}
    other_annotation = {"annotationDate": "2026-02-02T00:00:00Z", "annotationType": "REVIEW",
                        "annotator": "Person: Ann Two", "comment": "an annotation of type review"}

    def document(self, revieweds, annotations=()):
        d = doc(packages=[pkg()], documentDescribes=["SPDXRef-p1"], revieweds=list(revieweds))
        if annotations:
            d["annotations"] = list(annotations)
        return d

    def convert_to_spdx2(self, d, name, edit=lambda graph: None):
        real_reports(d, name)
        data = json.loads((WORK / f"{name}.spdx3.json").read_text())
        edit(data["@graph"])
        spdx3 = WORK / f"{name}.edited.spdx3.json"
        spdx3.write_text(json.dumps(data))
        out, report = WORK / f"{name}.edited.spdx.json", WORK / f"{name}.edited.report.json"
        context = ROOT / "spec-sources" / "spdx-context.jsonld"
        subprocess.run([BOMSMITH, "convert", "spdx3", context, spdx3, out, report], check=True, capture_output=True)
        return json.loads(out.read_text()), losses_other_than_iris(report)

    def restored(self, d, name):
        back, losses = self.convert_to_spdx2(d, name)
        self.assertCountEqual(back.get("revieweds", []), d.get("revieweds", []))
        self.assertCountEqual(back.get("annotations", []), d.get("annotations", []))
        self.assertEqual(losses, [])

    def test_an_entry_of_revieweds_comes_back(self):
        self.restored(self.document([self.review]), "reviewed")

    def test_an_entry_with_no_reviewer_or_comment_comes_back(self):
        self.restored(self.document([{"reviewDate": "2026-02-01T00:00:00Z"}]), "reviewed-bare")

    def test_an_entry_by_a_tool_comes_back(self):
        self.restored(self.document([dict(self.review, reviewer="Tool: tool-1.0")]), "reviewed-tool")

    def test_entries_with_no_comment_and_an_empty_comment_both_come_back(self):
        date = {"reviewer": "Person: R", "reviewDate": "2026-03-02T00:00:00Z"}
        self.restored(self.document([date, dict(date, comment="")]), "reviewed-empty-comment")

    def test_an_entry_beside_another_review_annotation_comes_back(self):
        self.restored(self.document([self.review], [self.other_annotation]), "reviewed-and-annotation")

    def test_an_entry_and_an_annotation_that_give_one_node_both_come_back(self):
        self.restored(self.document([self.review], [self.same_annotation]), "reviewed-same-node")

    def edited(self, name, edit):
        def change(graph):
            (node,) = [n for n in graph if n.get("type") == "Annotation"]
            edit(node, graph)
        back, losses = self.convert_to_spdx2(self.document([self.review]), name, change)
        self.assertNotIn("revieweds", back)
        self.assertEqual([l["pattern"] for l in losses], ["spdx3-to-spdx2/unsupported-property"], losses)
        self.assertIn("bomsmith:spdx2:reviewed", losses[0]["detail"])
        (annotation,) = back["annotations"]
        return annotation

    def test_an_edited_statement_wins_over_the_original_entry(self):
        annotation = self.edited("reviewed-statement", lambda node, _: node.update(statement="changed"))
        self.assertEqual(annotation["comment"], "changed")

    def test_an_edited_type_wins_over_the_original_entry(self):
        annotation = self.edited("reviewed-type", lambda node, _: node.update(annotationType="other"))
        self.assertEqual(annotation["annotationType"], "OTHER")

    def test_an_edited_date_wins_over_the_original_entry(self):
        def redate(node, _):
            node["creationInfo"]["created"] = "2026-03-01T00:00:00Z"
        annotation = self.edited("reviewed-date", redate)
        self.assertEqual(annotation["annotationDate"], "2026-03-01T00:00:00Z")

    def test_an_original_entry_with_a_member_added_is_a_loss(self):
        def add_member(node, _):
            [entry] = node["extension"][0]["extension_cdxProperty"]
            entry["extension_cdxPropValue"] = entry["extension_cdxPropValue"][:-1] + ',"note":"x"}'
        annotation = self.edited("reviewed-added-member", add_member)
        self.assertEqual(annotation["comment"], "a review")

    def test_an_edited_creator_wins_over_the_original_entry(self):
        def recreate(graph):
            (node,) = [n for n in graph if n.get("type") == "Annotation"]
            (tool,) = [n["spdxId"] for n in graph if n.get("type") == "SoftwareAgent"]
            node["creationInfo"]["createdBy"] = [tool]
        back, losses = self.convert_to_spdx2(self.document([self.review]), "reviewed-creator", recreate)
        self.assertNotIn("revieweds", back)
        (annotation,) = back["annotations"]
        self.assertNotEqual(annotation["annotator"], "Person: Rev One")
        kept = [l for l in losses if "bomsmith:spdx2:reviewed" in l["detail"]]
        self.assertEqual([l["pattern"] for l in kept], ["spdx3-to-spdx2/unsupported-property"], losses)
        self.assertEqual([l["detail"] for l in losses if l not in kept], ["Person"], losses)

    def test_an_edited_subject_moves_the_annotation_and_declares_the_entry(self):
        def move(node, _):
            node["subject"] = f"{NS}#SPDXRef-p1"
        back, losses = self.convert_to_spdx2(self.document([self.review]), "reviewed-subject",
                                         lambda graph: move([n for n in graph if n.get("type") == "Annotation"][0], graph))
        self.assertNotIn("revieweds", back)
        self.assertNotIn("annotations", back)
        (package,) = back["packages"]
        self.assertEqual([a["comment"] for a in package["annotations"]], ["a review"])
        self.assertEqual([l["pattern"] for l in losses], ["spdx3-to-spdx2/unsupported-property"], losses)
        self.assertIn("bomsmith:spdx2:reviewed", losses[0]["detail"])

    def test_an_edited_node_of_an_entry_and_an_annotation_declares_both(self):
        def change(graph):
            [n for n in graph if n.get("type") == "Annotation"][0]["statement"] = "changed"
        back, losses = self.convert_to_spdx2(self.document([self.review], [self.same_annotation]), "reviewed-same-edited", change)
        self.assertNotIn("revieweds", back)
        self.assertEqual([a["comment"] for a in back["annotations"]], ["changed"])
        self.assertCountEqual([l["detail"].split()[1] for l in losses], ["bomsmith:spdx2:reviewed", "bomsmith:spdx2:annotation"])

    def test_an_entry_of_another_name_is_a_loss_and_the_review_still_comes_back(self):
        def foreign(graph):
            node = [n for n in graph if n.get("type") == "Annotation"][0]
            [entry] = node["extension"][0]["extension_cdxProperty"]
            node["extension"][0]["extension_cdxProperty"] = [entry, {"type": "extension_CdxPropertyEntry",
                                                                    "extension_cdxPropName": "other", "extension_cdxPropValue": "x"}]
        d = self.document([self.review])
        back, losses = self.convert_to_spdx2(d, "reviewed-foreign", foreign)
        self.assertEqual(back["revieweds"], d["revieweds"])
        self.assertEqual([l["pattern"] for l in losses], ["spdx3-to-spdx2/unsupported-property"], losses)
        self.assertIn("other x", losses[0]["detail"])

    def test_an_entry_outside_an_array_still_comes_back(self):
        def unwrap(graph):
            [node] = [n for n in graph if n.get("type") == "Annotation"]
            [extension] = node["extension"]
            [extension["extension_cdxProperty"]] = extension["extension_cdxProperty"]
        d = self.document([self.review])
        back, losses = self.convert_to_spdx2(d, "reviewed-object", unwrap)
        self.assertEqual(back["revieweds"], d["revieweds"])
        self.assertEqual(losses, [])

    def test_an_annotation_with_no_review_is_not_kept(self):
        d = self.document([], [self.other_annotation])
        self.restored(d, "annotation-only")
        self.assertNotIn("extension", (WORK / "annotation-only.spdx3.json").read_text())


class SpellingLoss(unittest.TestCase):
    f, p = "SPDXRef-f1", "SPDXRef-p1"
    sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    other = "https://example.org/other"

    def document(self, package=None, file=None, **fields):
        d = doc(packages=[pkg(**(package or {}))], documentDescribes=[self.p],
                files=[dict({"SPDXID": self.f, "fileName": "./f1",
                             "checksums": [{"algorithm": "SHA1", "checksumValue": self.sha1}]}, **(file or {}))])
        d.update(fields)
        return d

    def cases(self):
        purl = lambda category: {"referenceCategory": category, "referenceType": "purl", "referenceLocator": "pkg:x/y"}
        ext = lambda namespace: [{"externalDocumentId": "DocumentRef-o", "spdxDocument": namespace,
                                  "checksum": {"algorithm": "SHA1", "checksumValue": self.sha1}}]
        info = lambda **kw: dict({"created": "2026-01-01T00:00:00Z", "creators": ["Tool: t-1"]}, **kw)
        package, file = field("package", self.p, ""), field("file", self.f, "")
        at = lambda base, name: dict(base, field=name)
        return [
            ("file-type", dict(file={"fileTypes": ["source"]}), dict(file={"fileTypes": ["SOURCE"]}),
             at(file, "fileTypes"), "source"),
            ("purpose-case", dict(package={"primaryPackagePurpose": "library"}),
             dict(package={"primaryPackagePurpose": "LIBRARY"}), at(package, "primaryPackagePurpose"), "library"),
            ("purpose-underscore", dict(package={"primaryPackagePurpose": "OPERATING_SYSTEM"}),
             dict(package={"primaryPackagePurpose": "OPERATING-SYSTEM"}), at(package, "primaryPackagePurpose"),
             "OPERATING_SYSTEM"),
            ("category", dict(package={"externalRefs": [purl("package_manager")]}),
             dict(package={"externalRefs": [purl("PACKAGE-MANAGER")]}), at(package, "externalRefs"), "package_manager"),
            ("checksum-value", dict(file={"checksums": [{"algorithm": "SHA1", "checksumValue": self.sha1.upper()}]}),
             dict(), at(file, "checksums"), self.sha1.upper()),
            ("checksum-algorithm", dict(file={"checksums": [{"algorithm": "sha1", "checksumValue": self.sha1}]}),
             dict(), at(file, "checksums"), "sha1"),
            ("namespace", dict(documentNamespace=NS + "#"), dict(), doc_field("documentNamespace"), NS + "#"),
            ("spdx-document", dict(externalDocumentRefs=ext(self.other + "#")),
             dict(externalDocumentRefs=ext(self.other)), doc_field("externalDocumentRefs"), self.other + "#"),
            ("list-version", dict(creationInfo=info(licenseListVersion="3.21.0")),
             dict(creationInfo=info(licenseListVersion="3.21")), doc_field("creationInfo/licenseListVersion"),
             "3.21.0"),
        ]

    def spellings(self, d, name):
        _, _, a, _ = real_reports(d, name)
        return [(l["location"], l["detail"]) for l in json.loads(pathlib.Path(a).read_text())["losses"]
                if l["pattern"] == "spdx2-to-spdx3/spelling"]

    def test_another_spelling_is_declared_with_the_original(self):
        for name, spelled, _, location, original in self.cases():
            with self.subTest(name):
                self.assertEqual(self.spellings(self.document(**spelled), "spelled-" + name), [(location, original)])

    def test_control_the_written_spelling_is_no_loss(self):
        for name, _, written, *_ in self.cases():
            with self.subTest(name):
                self.assertEqual(self.spellings(self.document(**written), "written-" + name), [])

    def test_a_content_type_that_is_not_written_declares_no_spelling(self):
        d = self.document(file={"fileTypes": ["AUDIO", "video"]})
        self.assertEqual(self.spellings(d, "unwritten-content-type"), [])

    def test_a_kept_review_declares_no_spelling(self):
        d = self.document(revieweds=[{"reviewer": "Person: A ()", "reviewDate": "2026-02-01T00:00:00Z"}])
        self.assertEqual(self.spellings(d, "spelled-review"), [])


class RewrittenLoss(unittest.TestCase):
    f, s = "SPDXRef-f1", "SPDXRef-s1"
    sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    reshaped = "the conversion to SPDX 2.3 writes the range in another form"

    def document(self, ranges=None, licenses=None, snippet_file=None, **fields):
        d = doc(packages=[pkg()], documentDescribes=["SPDXRef-p1"],
                files=[{"SPDXID": self.f, "fileName": "./f1", "licenseInfoInFiles": licenses or ["MIT"],
                        "checksums": [{"algorithm": "SHA1", "checksumValue": self.sha1}]}],
                snippets=[{"SPDXID": self.s, "snippetFromFile": snippet_file or self.f,
                           "ranges": [self.range(offset=(10, 20))] if ranges is None else ranges}])
        d.update(fields)
        return d

    def range(self, reference=True, **kinds):
        name = {"offset": "offset", "line": "lineNumber"}
        start, end = {}, {}
        for kind, (b, e) in kinds.items():
            start[name[kind]], end[name[kind]] = b, e
        if reference:
            start["reference"] = end["reference"] = self.f
        return {"startPointer": start, "endPointer": end}

    def cases(self):
        snippet, file = field("snippet", self.s, ""), field("file", self.f, "")
        at = lambda base, name: dict(base, field=name)
        far = "DocumentRef-x:SPDXRef-far"
        ext = [{"externalDocumentId": "DocumentRef-x", "spdxDocument": "https://example.org/x",
                "checksum": {"algorithm": "SHA1", "checksumValue": self.sha1}}]
        one_line = self.range(offset=(10, 20))
        one_line["startPointer"]["lineNumber"] = 1
        return [
            ("offset-and-line", dict(ranges=[self.range(offset=(10, 20), line=(1, 2))]),
             dict(ranges=[self.range(offset=(10, 20)), self.range(line=(1, 2))]), "snippet-range",
             at(snippet, "ranges"), self.reshaped),
            ("no-reference", dict(ranges=[self.range(reference=False, offset=(10, 20))]), dict(), "snippet-range",
             at(snippet, "ranges"), self.reshaped),
            ("line-on-one-pointer", dict(ranges=[one_line]), dict(), "snippet-range", at(snippet, "ranges"),
             self.reshaped),
            ("file-of-another-document",
             dict(snippet_file=far, externalDocumentRefs=ext,
                  ranges=[{"startPointer": {"offset": 10, "reference": far}, "endPointer": {"offset": 20, "reference": far}}]),
             dict(externalDocumentRefs=ext), "snippet-range", at(snippet, "snippetFromFile"), far),
            ("no-range", dict(ranges=[]), dict(), "snippet-range", at(snippet, "ranges"), "no range"),
            ("two-keywords", dict(licenses=["NOASSERTION", "NONE"]), dict(licenses=["NOASSERTION"]), "no-assertion",
             at(file, "licenseInfoInFiles"), "NOASSERTION, NONE"),
        ]

    def losses(self, d, name, kind):
        _, _, a, _ = real_reports(d, name)
        return [(l["location"], l["detail"]) for l in json.loads(pathlib.Path(a).read_text())["losses"]
                if l["pattern"] == "spdx2-to-spdx3/" + kind and l["location"]["kind"] != "package"]

    def test_a_reshaped_value_is_declared_at_its_field(self):
        for name, shaped, _, kind, location, detail in self.cases():
            with self.subTest(name):
                self.assertEqual(self.losses(self.document(**shaped), "reshaped-" + name, kind), [(location, detail)])

    def test_an_equal_range_twice_is_no_loss(self):
        twice = [self.range(offset=(10, 20)), self.range(line=(1, 2))] * 2
        self.assertEqual(self.losses(self.document(ranges=twice), "range-twice", "snippet-range"), [])

    def test_control_the_form_that_comes_back_is_no_loss(self):
        for name, _, written, kind, *_ in self.cases():
            with self.subTest(name):
                self.assertEqual(self.losses(self.document(**written), "kept-" + name, kind), [])


class ExternalRefComment(unittest.TestCase):
    def assertComeBack(self, refs, name):
        d = doc(packages=[pkg(externalRefs=refs)], documentDescribes=["SPDXRef-p1"])
        _, e, a, _ = real_reports(d, "ref-comment-" + name)
        self.assertCountEqual(json.loads(pathlib.Path(e).read_text())["packages"][0]["externalRefs"], refs)
        self.assertEqual([l for l in json.loads(pathlib.Path(a).read_text())["losses"]
                          if l["location"]["field"] == "externalRefs"], [])

    def test_a_type_that_spdx3_does_not_name_comes_back(self):
        types = ("BlackDuck-Component", "other", "https://e.org/types#part", "url-x", "é")
        comments = (None, "c", "two words", "BlackDuck-Component", "other", "other\nc", "other\nother\nc", "other\nother", "purl", "purl\nc",
                    "cdx:attestation", "cdx:attestation c", "c\ntwo words", "two words\nc", "\nc", "c\n\nd", "c\r\nd")
        refs = [{"referenceCategory": "OTHER", "referenceType": t, "referenceLocator": "x", **({"comment": c} if c else {})}
                for t in types for c in comments]
        self.assertComeBack(refs, "unnamed-types")

    def test_a_category_or_a_type_that_does_not_come_back_is_a_loss(self):
        ref = {"referenceCategory": "SECURITY", "referenceType": "x-type", "referenceLocator": "x"}
        spaced = {"referenceCategory": "OTHER", "referenceType": "a b", "referenceLocator": "x", "comment": "support"}
        for i, (given, back) in enumerate(((ref, {**ref, "referenceCategory": "OTHER"}), (spaced, {**spaced, "referenceType": "other"}))):
            _, e, a, _ = real_reports(doc(packages=[pkg(externalRefs=[given])], documentDescribes=["SPDXRef-p1"]), f"ref-loss-{i}")
            self.assertEqual(json.loads(pathlib.Path(e).read_text())["packages"][0]["externalRefs"], [back])
            self.assertEqual([l["detail"] for l in json.loads(pathlib.Path(a).read_text())["losses"] if l["location"]["field"] == "externalRefs"],
                             [f"{given['referenceCategory']} {given['referenceType']}"])

    def test_two_references_that_differ_only_in_the_comment_both_come_back(self):
        for category, ref_type, locator in [("SECURITY", "cpe23Type", "cpe:2.3:a:x:pkg:1.0:*:*:*:*:*:*:*"),
                                            ("PACKAGE-MANAGER", "purl", "pkg:x/y@1"),
                                            ("PERSISTENT-ID", "swh", "swh:1:cnt:" + "0" * 40),
                                            ("SECURITY", "advisory", "https://example.org/advisory/1")]:
            ref = {"referenceCategory": category, "referenceType": ref_type, "referenceLocator": locator}
            with self.subTest(ref_type):
                self.assertComeBack([ref, dict(ref, comment="checked"), dict(ref, comment="again")], ref_type)

    def test_a_u001f_in_a_locator_or_a_comment_merges_no_references(self):
        cpe = {"referenceCategory": "SECURITY", "referenceType": "cpe23Type"}
        for name, refs in [
            ("locator", [dict(cpe, referenceLocator="a", comment="b"), dict(cpe, referenceLocator="a\x1fb")]),
            ("comment", [dict(cpe, referenceLocator="a", comment="b\x1fc"),
                         dict(cpe, referenceLocator="a\x1fb", comment="c")]),
        ]:
            with self.subTest(name):
                self.assertComeBack(refs, "separator-" + name)


class EmptyValues(unittest.TestCase):
    KIND = "spdx2-to-spdx3/empty-value"

    def convert(self, name, **fields):
        d = doc(packages=[pkg(**fields)], documentDescribes=["SPDXRef-p1"])
        source, e, a, b = real_reports(d, name)
        load = lambda path: json.loads(pathlib.Path(path).read_text())
        graph = load(source.replace(".d.spdx.json", ".spdx3.json"))["@graph"]
        lost = {l["location"]["field"]: l["detail"] for l in load(a)["losses"] if l["pattern"] == self.KIND}
        return graph, lost, load(b)["losses"], load(e)["packages"][0]

    def test_empty_licenses_and_copyright_become_no_assertion(self):
        fields = ("licenseConcluded", "licenseDeclared", "copyrightText")
        for name, text in (("empty", ""), ("spaces", " \t")):
            with self.subTest(name):
                graph, lost, back, package = self.convert(f"{name}-license", **dict.fromkeys(fields, text))
                licenses = {n["relationshipType"]: n["to"] for n in graph if "License" in n.get("relationshipType", "")}
                self.assertEqual(licenses, dict.fromkeys(["hasConcludedLicense", "hasDeclaredLicense"], ["expandedlicensing_NoAssertionLicense"]))
                self.assertEqual([n["software_copyrightText"] for n in graph if "software_copyrightText" in n], ["NOASSERTION"])
                self.assertEqual((lost, back), (dict.fromkeys(fields, text), []))
                self.assertEqual({k: package[k] for k in fields}, dict.fromkeys(fields, "NOASSERTION"))

    def test_an_empty_url_or_actor_is_left_out(self):
        fields = ("homepage", "downloadLocation", "supplier", "originator")
        graph, lost, back, package = self.convert("empty-url", **dict.fromkeys(fields, ""))
        written = {"software_homePage", "software_downloadLocation", "suppliedBy", "originatedBy"} & {k for n in graph for k in n}
        self.assertEqual((written, lost, back), (set(), dict.fromkeys(fields, ""), []))
        self.assertEqual({k: package[k] for k in fields if k in package}, {"downloadLocation": "NOASSERTION"})

    def test_empty_members_of_the_licenses_of_a_file(self):
        for name, members, back, lost in [
            ("only-empty", ["", ""], ["NOASSERTION"], {"empty-value": ", "}),
            ("with-license", ["", "MIT"], ["MIT"], {"empty-value": ""}),
            ("with-none", ["", "NONE"], ["NOASSERTION"], {"empty-value": "", "no-assertion": "NONE"}),
            ("with-noassertion", ["", "NOASSERTION"], ["NOASSERTION"], {"empty-value": ""}),
        ]:
            with self.subTest(name):
                file = {"SPDXID": "SPDXRef-f", "fileName": "./f", "licenseInfoInFiles": members,
                        "checksums": [{"algorithm": "SHA1", "checksumValue": "a" * 40}]}
                source, e, a, b = real_reports(doc(packages=[pkg()], files=[file]), "file-license-" + name)
                load = lambda path: json.loads(pathlib.Path(path).read_text())
                self.assertEqual(load(e)["files"][0]["licenseInfoInFiles"], back)
                self.assertEqual({l["pattern"].split("/")[1]: l["detail"] for l in load(a)["losses"]
                                  if l["location"].get("field") == "licenseInfoInFiles"}, lost)

    def test_a_homepage_with_a_url_comes_back_with_no_loss(self):
        url = "https://example.org/p"
        graph, lost, back, package = self.convert("homepage-url", homepage=url)
        self.assertEqual([n["software_homePage"] for n in graph if "software_homePage" in n], [url])
        self.assertEqual((lost, back, package["homepage"]), ({}, [], url))


class LicenseInfoFromFiles(unittest.TestCase):
    """The annotation that the SPDX guide from 2.3 to 3.0 recommends (B35 of `docs/development/open-questions.md`)."""

    KIND = "spdx2-to-spdx3/license-info-from-files"

    def convert(self, name, package, **fields):
        d = doc(packages=[pkg(**package)], **fields)
        source, e, a, b = real_reports(d, name)
        load = lambda path: json.loads(pathlib.Path(path).read_text())
        graph = load(source.replace(".d.spdx.json", ".spdx3.json"))["@graph"]
        statements = [n.get("statement") for n in graph if n["type"] == "Annotation"]
        lost = [l["detail"] for l in load(a)["losses"] if l["pattern"] == self.KIND]
        return statements, lost, load(e)

    def edited(self, name, change):
        source, e, a, b = real_reports(doc(packages=[pkg(licenseInfoFromFiles=["MIT"])]), name)
        path = pathlib.Path(source.replace(".d.spdx.json", ".spdx3.json"))
        whole = json.loads(path.read_text())
        change(whole["@graph"], next(n for n in whole["@graph"] if n["type"] == "Annotation"))
        path.write_text(json.dumps(whole))
        subprocess.run([str(BOMSMITH), "convert", "spdx3", str(ROOT / "spec-sources" / "spdx-context.jsonld"),
                        str(path), e, b], capture_output=True, check=True)
        return json.loads(pathlib.Path(e).read_text())["packages"], json.loads(pathlib.Path(b).read_text())

    def test_the_list_is_the_annotation_of_the_guide_and_comes_back_in_its_order(self):
        members = ["MIT", "LicenseRef-a", "(Apache-2.0 OR GPL-2.0-only)", "NOASSERTION"]
        statements, lost, back = self.convert(
            "license-info", {"licenseInfoFromFiles": members},
            hasExtractedLicensingInfos=[{"licenseId": "LicenseRef-a", "extractedText": "text"}])
        self.assertEqual(statements, ["SPDX 2.X LicenseInfoInFiles: " + ", ".join(members)])
        self.assertEqual(lost, [])
        p = back["packages"][0]
        self.assertEqual(p["licenseInfoFromFiles"], members)
        self.assertNotIn("annotations", p)
        self.assertNotIn("filesAnalyzed", p)

    def test_a_list_that_would_not_come_back_is_a_declared_loss_only(self):
        ref = {"externalDocumentId": "DocumentRef-a", "spdxDocument": "https://a.example/doc",
               "checksum": {"algorithm": "SHA1", "checksumValue": "a" * 40}}
        for i, members in enumerate([["MIT, BSD", "Zlib"], ["", "MIT"], [""], ["MIT, "],
                                     ["DocumentRef-q:LicenseRef-1", "MIT"], ["(MIT OR DocumentRef-q:LicenseRef-1)"]]):
            with self.subTest(members):
                name = f"license-info-lost-{i}"
                statements, lost, back = self.convert(name, {"licenseInfoFromFiles": members},
                                                      externalDocumentRefs=[ref])
                self.assertEqual((statements, lost), ([], [", ".join(members)]))
                self.assertFalse({"licenseInfoFromFiles", "annotations"} & back["packages"][0].keys())
                d = doc(packages=[pkg(licenseInfoFromFiles=members)], externalDocumentRefs=[ref])
                self.assertEqual(undeclared(d, name), [])

    def test_a_name_whose_document_has_no_namespace_is_not_listed(self):
        def ref(namespace):
            return {"externalDocumentId": "DocumentRef-a", "spdxDocument": namespace,
                    "checksum": {"algorithm": "SHA1", "checksumValue": "a" * 40}}
        for i, namespaces in enumerate([["#"], ["##"], ["https://a.example/do", "#"]]):
            with self.subTest(namespaces):
                name, members = f"license-info-namespace-{i}", ["DocumentRef-a:LicenseRef-1"]
                refs = [ref(n) for n in namespaces]
                statements, lost, _ = self.convert(name, {"licenseInfoFromFiles": members}, externalDocumentRefs=refs)
                self.assertEqual((statements, lost), ([], members))
                d = doc(packages=[pkg(licenseInfoFromFiles=members)], externalDocumentRefs=refs)
                self.assertEqual(undeclared(d, name), [])

    def test_a_reference_to_a_listed_document_comes_back(self):
        ref = {"externalDocumentId": "DocumentRef-a", "spdxDocument": "https://a.example/doc",
               "checksum": {"algorithm": "SHA1", "checksumValue": "a" * 40}}
        members = ["(MIT OR DocumentRef-a:LicenseRef-1)"]
        _, lost, back = self.convert("license-info-listed", {"licenseInfoFromFiles": members}, externalDocumentRefs=[ref])
        self.assertEqual((lost, back["packages"][0]["licenseInfoFromFiles"]), ([], members))

    def test_two_packages_with_one_list_both_keep_it(self):
        d = doc(packages=[pkg(licenseInfoFromFiles=["MIT"]), pkg("SPDXRef-p2", licenseInfoFromFiles=["MIT"])])
        _, e, _, _ = real_reports(d, "license-info-two")
        self.assertEqual([p.get("licenseInfoFromFiles") for p in json.loads(pathlib.Path(e).read_text())["packages"]],
                         [["MIT"], ["MIT"]])

    def test_an_annotation_of_another_type_or_subject_stays_an_annotation(self):
        text = "SPDX 2.X LicenseInfoInFiles: MIT"
        def review(graph, note):
            note["annotationType"] = "review"
        (p,), _ = self.edited("license-info-review", review)
        self.assertEqual((p.get("licenseInfoFromFiles"), [a["comment"] for a in p["annotations"]]), (None, [text]))

        def on_document(graph, note):
            note["subject"] = NS + "#SPDXRef-DOCUMENT"
        (p,), report = self.edited("license-info-document", on_document)
        self.assertNotIn("licenseInfoFromFiles", p)
        e = json.loads((WORK / "license-info-document.e.spdx.json").read_text())
        self.assertEqual([a["comment"] for a in e["annotations"]], [text])

        def on_file(graph, note):
            package = next(n for n in graph if n["type"] == "software_Package")
            note["subject"] = package["spdxId"] + "-file"
            graph.append({"type": "software_File", "spdxId": note["subject"], "name": "./f",
                          "creationInfo": package["creationInfo"],
                          "verifiedUsing": [{"type": "Hash", "algorithm": "sha1", "hashValue": "a" * 40}]})
        self.edited("license-info-file", on_file)
        e = json.loads((WORK / "license-info-file.e.spdx.json").read_text())
        self.assertEqual([a["comment"] for a in e["files"][0]["annotations"]], [text])

    def test_two_annotations_of_one_package_give_one_list(self):
        def change(graph, note):
            graph.append({**note, "spdxId": note["spdxId"] + "-2", "statement": "SPDX 2.X LicenseInfoInFiles: Zlib"})
        (p,), _ = self.edited("license-info-several", change)
        self.assertEqual(sorted(p["licenseInfoFromFiles"]), ["MIT", "Zlib"])

    def test_an_annotation_of_the_input_with_the_same_text_stays_an_annotation(self):
        own = {"annotator": "Tool: t-1", "annotationDate": "2026-01-01T00:00:00Z", "annotationType": "OTHER",
               "comment": "SPDX 2.X LicenseInfoInFiles: MIT"}
        _, lost, back = self.convert("license-info-own", {"annotations": [own]})
        p = back["packages"][0]
        self.assertEqual((lost, p["annotations"], p.get("licenseInfoFromFiles")), ([], [own], None))

    def test_a_reference_to_an_unknown_document_does_not_remove_the_package(self):
        def change(graph, note):
            note["statement"] = "SPDX 2.X LicenseInfoInFiles: DocumentRef-x:LicenseRef-1"
        (p,), _ = self.edited("license-info-unknown", change)
        self.assertNotIn("licenseInfoFromFiles", p)
        self.assertEqual([a["comment"] for a in p["annotations"]],
                         ["SPDX 2.X LicenseInfoInFiles: DocumentRef-x:LicenseRef-1"])

    def test_another_value_of_the_annotation_is_a_declared_loss(self):
        def change(graph, note):
            note["name"] = "extra"
        (p,), report = self.edited("license-info-extra", change)
        self.assertEqual(p["licenseInfoFromFiles"], ["MIT"])
        self.assertEqual([(l["pattern"], l["detail"]) for l in report["losses"]],
                         [("spdx3-to-spdx2/unsupported-property", "name extra")])


def actor_iri(kind, name, email=""):
    return f"{NS}#SPDXRef-Actor-{kind}-" + hash16(name, email)[:8]


if __name__ == "__main__":
    unittest.main()
