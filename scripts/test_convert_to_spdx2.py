#!/usr/bin/env python3
"""Tests of `bomsmith convert spdx3`, the conversion from SPDX 3.0.1 to SPDX 2.3 (`docs/development/p1/e4-contract.md`).

Each test writes a small SPDX 3 JSON-LD input under `target/convert-to-spdx2-tests/`,
runs the command as a user does, and asserts the written document, the report,
the exit code, and which files exist.
Usage: python3 scripts/test_convert_to_spdx2.py
"""

import json
import re
import shutil
import subprocess
import unittest

from binary import BOMSMITH, ROOT
from check_to_spdx2 import single_losses
from identifiers import hash16

CONTEXT = ROOT / "spec-sources" / "spdx-context.jsonld"
WORK = ROOT / "target" / "convert-to-spdx2-tests"
NS = "https://example.org/t#"


def creation(label, *creators, created="2026-01-01T00:00:00Z"):
    return {"type": "CreationInfo", "@id": label, "created": created,
            "createdBy": list(creators), "specVersion": "3.0.1"}


def element(kind, iri, ci="_:ci", **fields):
    node = {"type": kind, "spdxId": iri, "creationInfo": ci}
    node.update(fields)
    return node


def graph(*nodes):
    return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": list(nodes)}


def document(ns=NS, *roots, ci="_:ci"):
    return element("SpdxDocument", ns + "SPDXRef-DOCUMENT", ci, name="d",
                   rootElement=list(roots), element=list(roots))


class Output:
    def __init__(self, run, out, report, tv):
        self.code = run.returncode
        self.stdout = run.stdout
        self.stderr = run.stderr
        self.out_path, self.report_path, self.tv_path = out, report, tv

    def doc(self):
        document = json.loads(self.out_path.read_text())
        assert "documentDescribes" not in document
        return document

    def relationships(self):
        return [(r["spdxElementId"], r["relationshipType"], r["relatedSpdxElement"]) for r in self.doc().get("relationships", [])]

    def described(self):
        return [b for a, kind, b in self.relationships() if (a, kind) == ("SPDXRef-DOCUMENT", "DESCRIBES")]

    def related(self):
        return sorted(b for a, _, b in self.relationships() if a != "SPDXRef-DOCUMENT")

    def report(self):
        return json.loads(self.report_path.read_text())

    def losses(self):
        return [(l["pattern"].split("/", 1)[1], l["location"]["id"], l["detail"])
                for l in single_losses(self.report())]

    def losses_other_than_iris(self):
        return [l for l in self.losses() if l[0] != "node-iri"]

    def bytes(self):
        return tuple(p.read_bytes() for p in (self.out_path, self.report_path, self.tv_path))


def convert(name, value, tv=True):
    d = WORK / name
    d.mkdir(parents=True, exist_ok=True)
    src = d / "in.spdx3.json"
    src.write_text(json.dumps(value, indent=1))
    out, report, tvp = d / "out.spdx.json", d / "report.json", d / "out.tv"
    cmd = [str(BOMSMITH), "convert", "spdx3", str(CONTEXT), str(src), str(out), str(report)]
    if tv:
        cmd += ["--tv", str(tvp)]
    return Output(subprocess.run(cmd, capture_output=True, text=True), out, report, tvp)


def relabel(value, names):
    text = json.dumps(value)
    for old, new in names.items():
        text = text.replace(f'"{old}"', f'"{new}"')
    return json.loads(text)


def reorder(value):
    return dict(value, **{"@graph": list(reversed(value["@graph"]))})


class Case(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        shutil.rmtree(WORK, ignore_errors=True)


class NodeIris(Case):
    def minimal(self, *nodes):
        return graph(creation("_:ci", NS + "me"), element("Person", NS + "me", name="me"),
                     document(NS, NS + "SPDXRef-p"), element("software_Package", NS + "SPDXRef-p", name="p"), *nodes)

    def lost(self, name, *nodes):
        return {(iri.removeprefix(NS), detail) for kind, iri, detail in convert(name, self.minimal(*nodes)).losses()
                if kind == "node-iri"}

    def test_iris_that_spdx_2_3_does_not_keep(self):
        related = element("Relationship", NS + "r", relationshipType="dependsOn", to=[NS + "SPDXRef-p"],
                          **{"from": NS + "SPDXRef-p"})
        note = element("Annotation", NS + "a", annotationType="other", subject=NS + "SPDXRef-p", statement="s")
        self.assertEqual(self.lost("node-iris", related, note),
                         {("me", "Person"), ("r", "Relationship"), ("a", "Annotation")})

    def test_a_node_that_is_a_loss_as_a_whole_has_no_second_loss(self):
        vulnerability = element("security_Vulnerability", NS + "v", name="CVE-1")
        self.assertEqual(self.lost("node-iris-whole", vulnerability), {("me", "Person")})

    def test_iris_that_the_conversion_to_spdx_3_generates_come_back(self):
        first = convert("node-iris-given", self.minimal())
        again = WORK / "node-iris-given" / "again.spdx3.json"
        subprocess.run([str(BOMSMITH), "convert", "json", str(CONTEXT), str(first.out_path), str(again),
                        str(again) + ".report"], check=True, capture_output=True)
        self.assertEqual(convert("node-iris-generated", json.loads(again.read_text())).losses(), [])

    def test_a_loss_about_a_part_of_a_node_does_not_declare_its_iri(self):
        ends = {"from": NS + "SPDXRef-p", "relationshipType": "dependsOn"}
        doc = document(NS, NS + "SPDXRef-p")
        doc["spdxId"] = NS + "odd_doc"
        doc["element"] = [{"type": "security_Vulnerability", "creationInfo": "_:ci"}]
        nodes = self.minimal(
            element("security_Vulnerability", NS + "v"),
            element("Relationship", NS + "one-end-lost", **ends, to=[NS + "SPDXRef-p", NS + "v"]),
            element("software_Package", "https://b.example/q", name="q"),
            element("Relationship", NS + "end-renamed", **ends, to=["https://b.example/q"]))
        nodes["@graph"] = [doc if n["type"] == "SpdxDocument" else n for n in nodes["@graph"]]
        o = convert("iri-of-the-owner", nodes)
        self.assertEqual(o.code, 0, o.stderr)
        self.assertLessEqual({NS + "odd_doc", NS + "one-end-lost", NS + "end-renamed"},
                             {l[1] for l in o.losses() if l[0] == "node-iri"})
        self.assertNotIn(NS + "v", {l[1] for l in o.losses() if l[0] == "node-iri"})


class MadeUpNamespace(Case):
    """D2: with no namespace in the input, the conversion makes one up. It must not
    depend on blank node labels or on the order of the triples (R14 of `docs/development/p1/e4-contract.md`)."""

    IRIS = "https://example.org/pkg/"

    def without_namespace(self, with_document):
        b = self.IRIS
        nodes = [
            creation("_:ci", b + "acme"),
            element("Organization", b + "acme", name="acme"),
            element("software_Package", b + "p1", name="p1", software_downloadLocation="NOASSERTION",
                    verifiedUsing=[{"type": "Hash", "@id": "_:h1", "algorithm": "sha256",
                                    "hashValue": "ab" * 32}],
                    externalIdentifier=[{"type": "ExternalIdentifier", "@id": "_:x1",
                                         "externalIdentifierType": "cpe23",
                                         "identifier": "cpe:2.3:a:acme:p1:1:*:*:*:*:*:*:*"}]),
            element("software_Package", b + "p2", name="p2", software_downloadLocation="NOASSERTION"),
            element("Relationship", b + "r1", **{"from": b + "p1"}, relationshipType="dependsOn", to=[b + "p2"]),
        ]
        if with_document:
            nodes.append(element("SpdxDocument", b + "doc", name="d", rootElement=[b + "p1"], element=[b + "p1"]))
        return graph(*nodes)

    def check_invariant(self, name, value):
        renamed = relabel(value, {"_:ci": "_:zz", "_:h1": "_:aa", "_:x1": "_:mm"})
        variants = [value, renamed, reorder(value), reorder(renamed)]
        outs = [convert(f"{name}-{i}", v) for i, v in enumerate(variants)]
        for o in outs:
            self.assertEqual(o.code, 0, o.stderr)
        first = outs[0]
        ns = first.doc()["documentNamespace"]
        self.assertTrue(ns.startswith("https://spdx.org/spdxdocs/bomsmith-"), ns)
        synth = {(s["location"]["kind"], s["location"].get("field")): s["value"] for s in first.report()["synthesized"]}
        self.assertEqual(synth.get(("document", "documentNamespace")), ns)
        for o in outs[1:]:
            self.assertEqual(o.bytes(), first.bytes())
        self.assertRegex(ns, r"^https://spdx\.org/spdxdocs/bomsmith-[0-9a-f]+$")
        changed = convert(f"{name}-changed", relabel(value, {"p2": "p2-changed"}))
        self.assertEqual(changed.code, 0, changed.stderr)
        other = changed.doc()["documentNamespace"]
        self.assertRegex(other, r"^https://spdx\.org/spdxdocs/bomsmith-[0-9a-f]+$")
        self.assertNotEqual(other, ns)

    def test_document_node_without_namespace(self):
        self.check_invariant("ns-doc", self.without_namespace(with_document=True))

    def test_no_document_node(self):
        self.check_invariant("ns-nodoc", self.without_namespace(with_document=False))

    def test_given_namespace_with_the_generated_prefix_is_kept(self):
        ns = "https://spdx.org/spdxdocs/bomsmith-0123456789abcdef#"
        value = graph(creation("_:ci", ns + "SPDXRef-acme"),
                      element("Organization", ns + "SPDXRef-acme", name="acme"),
                      element("software_Package", ns + "SPDXRef-p1", name="p1"),
                      document(ns, ns + "SPDXRef-p1"))
        o = convert("ns-given", value)
        self.assertEqual(o.code, 0, o.stderr)
        self.assertEqual(o.doc()["documentNamespace"], ns.rstrip("#"))
        self.assertNotIn("documentNamespace", [s["location"].get("field") for s in o.report()["synthesized"]])


def licensed_package(expression):
    return graph(creation("_:ci", NS + "SPDXRef-acme"),
                 element("Organization", NS + "SPDXRef-acme", name="acme"),
                 element("software_Package", NS + "SPDXRef-p1", name="p1"),
                 element("simplelicensing_LicenseExpression", NS + "SPDXRef-L1",
                         simplelicensing_licenseExpression=expression),
                 element("Relationship", NS + "SPDXRef-h1", **{"from": NS + "SPDXRef-p1"},
                         relationshipType="hasConcludedLicense", to=[NS + "SPDXRef-L1"]),
                 document(NS, NS + "SPDXRef-p1"))


class UnlistedReferenceTypes(Case):
    def convert(self, name, **fields):
        value = graph(creation("_:ci", NS + "SPDXRef-acme"), element("Organization", NS + "SPDXRef-acme", name="acme"),
                      element("software_Package", NS + "SPDXRef-p1", name="p1", **fields),
                      document(NS, NS + "SPDXRef-p1"))
        o = convert(name, value)
        return o.doc()["packages"][0].get("externalRefs"), o.losses_other_than_iris()

    def test_a_type_that_spdx_2_3_does_not_have_is_a_loss_and_makes_no_type_name(self):
        for prop, node in [
            ("externalRef", {"type": "ExternalRef", "externalRefType": "vcs", "locator": ["https://example.org/x"]}),
            ("externalIdentifier", {"type": "ExternalIdentifier", "externalIdentifierType": "cve", "identifier": "CVE-1"}),
            ("externalIdentifier", {"type": "ExternalIdentifier", "externalIdentifierType": "other", "identifier": "x"}),
        ]:
            with self.subTest(node):
                refs, losses = self.convert("unlisted-type", **{prop: [node]})
                self.assertIsNone(refs)
                self.assertEqual([(kind, iri, detail.split(" ")[0]) for kind, iri, detail in losses],
                                 [("unsupported-property", NS + "SPDXRef-p1", prop)])

    def test_the_comment_of_an_external_ref_of_type_other_can_name_the_type(self):
        for i, (comment, *expected) in enumerate((("two words", "other", "two words"), ("x-type", "x-type", None), ("x-type\ntwo words", "x-type", "two words"),
                                                  ("other\nsupport", "other", "support"), ("cdx:attestation", "other", "cdx:attestation"),
                                                  ("purl", "other", "purl"), (None, "other", None))):
            node = {"type": "ExternalRef", "externalRefType": "other", "locator": ["x"], **({"comment": comment} if comment else {})}
            (reference,), losses = self.convert(f"type-other-{i}", externalRef=[node])
            self.assertEqual(([reference["referenceCategory"], reference["referenceType"], reference.get("comment")], losses), (["OTHER", *expected], []))


class TagValueOption(Case):
    """`--tv FILE` writes tag-value only for a document that tag-value can hold."""

    def messages(self, o):
        return [l for l in o.stderr.splitlines() if not re.match(r"bomsmith: \S+: the report lists losses", l)]

    def test_document_that_tag_value_cannot_hold(self):
        d = WORK / "tv-bad"
        d.mkdir(parents=True, exist_ok=True)
        (d / "out.tv").write_text("left over\n")
        o = convert("tv-bad", licensed_package("MIT AND\nApache-2.0 </text>"))
        self.assertEqual(o.code, 1)
        self.assertFalse(o.tv_path.exists())
        lines = self.messages(o)
        self.assertEqual(len(lines), 1, o.stderr)
        self.assertIn(str(o.tv_path), lines[0])
        self.assertIn("cannot be written as tag-value", lines[0])
        self.assertEqual(o.doc()["packages"][0]["licenseConcluded"], "MIT AND\nApache-2.0 </text>")
        self.assertIn("losses", o.report())

    def test_document_that_tag_value_can_hold(self):
        o = convert("tv-good", licensed_package("MIT AND Apache-2.0"))
        self.assertEqual((o.code, self.messages(o)), (0, []))
        self.assertIn("LicenseConcluded: MIT AND Apache-2.0", o.tv_path.read_text())


class AnnotationCreators(Case):
    """`docs/conversion-rules.md` section 11, "Annotations": an annotation with no creator SPDX 2.3 can write is a loss that names
    each creator, or `no createdBy` when it has none."""

    AN = NS + "SPDXRef-an"

    def annotated(self, **creators):
        ci = {"type": "CreationInfo", "@id": "_:anci", "created": "2026-02-02T00:00:00Z", "specVersion": "3.0.1"}
        ci.update(creators)
        return graph(creation("_:ci", NS + "SPDXRef-acme"),
                     element("Organization", NS + "SPDXRef-acme", name="acme"),
                     element("Agent", NS + "SPDXRef-AG", name="plainAgent"),
                     element("Tool", NS + "SPDXRef-T", ),
                     element("software_Package", NS + "SPDXRef-p1", name="p1"),
                     element("Annotation", self.AN, ci="_:anci", annotationType="review", statement="s",
                             subject=NS + "SPDXRef-p1"),
                     ci,
                     document(NS, NS + "SPDXRef-p1"))

    def annotation_losses(self, o):
        return sorted((p, d) for p, at, d in o.losses_other_than_iris() if at == self.AN)

    def test_creators_that_cannot_be_written(self):
        o = convert("ann-unwritable", self.annotated(createdBy=[NS + "SPDXRef-AG"], createdUsing=[NS + "SPDXRef-T"]))
        self.assertEqual(o.code, 0, o.stderr)
        self.assertNotIn("annotations", o.doc()["packages"][0])
        self.assertEqual(self.annotation_losses(o),
                         [("unsupported-element", "createdBy " + NS + "SPDXRef-AG"),
                          ("unsupported-element", "createdUsing " + NS + "SPDXRef-T")])

    def test_no_creator(self):
        o = convert("ann-none", self.annotated())
        self.assertEqual(o.code, 0, o.stderr)
        self.assertEqual(self.annotation_losses(o), [("unsupported-element", "no createdBy")])

    def test_no_statement(self):
        whole = self.annotated(createdBy=[NS + "SPDXRef-acme"])
        note = next(n for n in whole["@graph"] if n["type"] == "Annotation")
        for name, statement, written in [("none", None, []), ("empty", "", [""])]:
            note.pop("statement", None)
            if statement is not None:
                note["statement"] = statement
            with self.subTest(name):
                o = convert("ann-statement-" + name, whole)
                self.assertEqual(o.code, 0, o.stderr)
                self.assertEqual([a["comment"] for a in o.doc()["packages"][0].get("annotations", [])], written)
                self.assertEqual(self.annotation_losses(o),
                                 [] if written else [("unsupported-element", "no statement")])
        del note["statement"], note["annotationType"]
        self.assertEqual(self.annotation_losses(convert("ann-no-type-no-statement", whole)),
                         [("unsupported-element", "no annotationType"), ("unsupported-element", "no statement")])

    def test_one_creator_written(self):
        o = convert("ann-one", self.annotated(createdBy=[NS + "SPDXRef-acme", NS + "SPDXRef-AG"]))
        self.assertEqual(o.code, 0, o.stderr)
        self.assertEqual([a["annotator"] for a in o.doc()["packages"][0]["annotations"]], ["Organization: acme"])
        self.assertEqual(self.annotation_losses(o), [("unsupported-property", "createdBy " + NS + "SPDXRef-AG")])

    def test_annotations_that_share_creation_information(self):
        ns = lambda *names: [NS + "SPDXRef-" + name for name in names]
        note = lambda name, ci, **fields: element("Annotation", *ns(name), ci=ci, **{
            "annotationType": "review", "statement": name, "subject": NS + "SPDXRef-p1", **fields})
        whole = self.annotated(createdBy=ns("acme", "zeta", "AG"), createdUsing=ns("T"))
        whole["@graph"] += [
            element("Organization", *ns("zeta"), name="zeta"), creation("_:other", *ns("acme", "zeta")),
            note("an2", "_:anci"), note("b1", "_:other"), creation(NS + "ci", *ns("acme", "zeta", "AG")),
            note("c1", NS + "ci"), note("c2", NS + "ci"), note("unwritten", "_:anci", annotationType=None)]
        whole["@graph"] = [{k: v for k, v in n.items() if v is not None} for n in whole["@graph"]]
        o = convert("ann-shared", whole)
        self.assertEqual(o.code, 0, o.stderr)
        self.assertEqual([l for l in o.report()["losses"] if l["location"]["kind"] == "nodes"], [
            {"pattern": "spdx3-to-spdx2/unsupported-property", "location": {"kind": "nodes", "ids": ids}, "details": details}
            for ids, details in [
                (ns("an", "an2"), ["createdBy " + ns("AG")[0], "createdBy " + ns("zeta")[0], "createdUsing " + ns("T")[0]]),
                (ns("b1"), ["createdBy " + ns("zeta")[0]]),
                (ns("c1", "c2"), ["createdBy " + ns("zeta")[0]])]])
        self.assertIn(("unsupported-property", NS + "ci", "createdBy " + ns("AG")[0]), o.losses())
        self.assertIn(("unsupported-element", ns("unwritten")[0], "no annotationType"), o.losses())
        self.assertIn(f"losses={len(o.report()['losses'])}\t", o.stdout)


class FileContributors(Case):
    """`docs/conversion-rules.md` section 11, "Files": the string of a contributor, and the two names that it does not
    give back."""

    def actor(self, ref, name, *emails):
        ids = [{"type": "ExternalIdentifier", "externalIdentifierType": "email", "identifier": e} for e in emails]
        return element("Person", NS + ref, name=name,
                       **({"externalIdentifier": ids} if ids else {}))

    def file(self, ref, *actors):
        return element("software_File", NS + ref, name="./" + ref, software_fileKind="file", originatedBy=list(actors),
                       verifiedUsing=[{"type": "Hash", "algorithm": "sha1", "hashValue": "0" * 40}])

    def converted(self, name, actors, files=1):
        refs = [NS + f"SPDXRef-f{n}" for n in range(files)]
        return convert(name, graph(creation("_:ci", NS + "SPDXRef-acme"),
                                   element("Organization", NS + "SPDXRef-acme", name="acme"), *actors,
                                   *[self.file(r.removeprefix(NS), *[a["spdxId"] for a in actors]) for r in refs],
                                   document(NS, *refs)))

    def test_a_name_that_the_string_does_not_give_back_is_lost(self):
        at = NS + "SPDXRef-a"
        lost = lambda name: [("unsupported-property", at, "name " + name)]
        for n, (name, emails, string, losses) in enumerate([
                ("Bob", ["b@e.example"], "Bob (b@e.example)", []),
                ("Bob", [], "Bob", []),
                ("Bob (Example Corp)", [], "Bob (Example Corp)", []),
                ("Bob <b@e.example>", [], "Bob <b@e.example>", lost("Bob <b@e.example>")),
                ("b@e.example", ["b@e.example"], "b@e.example", []),
                ("b@e.example", [], "b@e.example", lost("b@e.example")),
                ("Bob", ["@bob"], "Bob", [("unsupported-property", at, "externalIdentifier email @bob")]),
                ("Bob ()", [], "Bob ()", []),
                ("(b@e.example)", [], "(b@e.example)", lost("(b@e.example)")),
                (" (b@e.example)", [], " (b@e.example)", lost(" (b@e.example)")),
                ("Bob (a@e.example)", ["b@e.example"], "Bob (a@e.example) (b@e.example)", []),
                ("Bob (b@e.example)", [], "Bob (b@e.example)", lost("Bob (b@e.example)")),
                ("", ["b@e.example"], " (b@e.example)", lost(""))]):
            with self.subTest(name=name, emails=emails):
                o = self.converted(f"contributor-{n}", [self.actor("SPDXRef-a", name, *emails)])
                self.assertEqual(o.code, 0, o.stderr)
                self.assertEqual(o.doc()["files"][0]["fileContributors"], [string])
                self.assertEqual([l for l in o.losses_other_than_iris() if l[1] == at], losses)

    def test_a_lost_name_of_an_organization_is_declared_too(self):
        actor = dict(self.actor("SPDXRef-a", "Bob (b@e.example)"), type="Organization")
        losses = self.converted("contributor-organization", [actor]).losses_other_than_iris()
        self.assertIn(("unsupported-property", actor["spdxId"], "name Bob (b@e.example)"), losses)
        self.assertIn("originatedBy " + actor["spdxId"], [detail for _, _, detail in losses])

    def test_one_lost_name_of_two_files_is_one_loss(self):
        o = self.converted("contributor-shared", [self.actor("SPDXRef-a", "Bob (b@e.example)")], files=2)
        self.assertEqual(len([l for l in o.losses_other_than_iris() if l[1] == NS + "SPDXRef-a"]), 1)


class FileWithNoChecksum(Case):
    """`docs/conversion-rules.md` section 11, "Which nodes are written": SPDX 2.3 requires a checksum on a file."""

    def convert_file(self, name, **fields):
        d, r = NS + "SPDXRef-d", NS + "SPDXRef-r"
        return convert(name, graph(
            creation("_:ci", NS + "SPDXRef-acme"), element("Organization", NS + "SPDXRef-acme", name="acme"),
            element("software_Package", NS + "SPDXRef-p1", name="p1"),
            element("software_File", d, name="./d", **fields),
            element("Relationship", r, relationshipType="contains", to=[d], **{"from": NS + "SPDXRef-p1"}),
            document(NS, NS + "SPDXRef-p1")))

    def test_it_is_not_written_and_neither_is_its_relationship(self):
        other = [{"type": "Hash", "algorithm": "other", "hashValue": "ab"}]
        for name, fields in [("none", {}), ("directory", {"software_fileKind": "directory"}),
                             ("other-hash", {"verifiedUsing": other})]:
            with self.subTest(name):
                o = self.convert_file("file-" + name, **fields)
                self.assertEqual(o.code, 0, o.stderr)
                self.assertEqual([p["SPDXID"] for p in o.doc()["packages"]], ["SPDXRef-p1"])
                self.assertNotIn("files", o.doc())
                self.assertEqual(o.relationships(), [("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-p1")])
                self.assertEqual(sorted((p, at, d) for p, at, d in o.losses_other_than_iris()),
                                 [("unsupported-element", NS + "SPDXRef-d", "no checksum"),
                                  ("unsupported-element", NS + "SPDXRef-r", "to " + NS + "SPDXRef-d")])

    def test_one_checksum_that_can_be_written_is_enough(self):
        hashes = [{"type": "Hash", "algorithm": "other", "hashValue": "cd"},
                  {"type": "Hash", "algorithm": "sha1", "hashValue": "a" * 40}]
        o = self.convert_file("file-two-hashes", verifiedUsing=hashes)
        self.assertEqual([f["checksums"] for f in o.doc()["files"]],
                         [[{"algorithm": "SHA1", "checksumValue": "a" * 40}]])
        self.assertEqual([(p, d) for p, _, d in o.losses_other_than_iris()], [("unsupported-property", "verifiedUsing other:cd")])

    def test_a_node_that_is_also_a_package_is_a_package(self):
        o = self.convert_file("file-and-package", type=["software_File", "software_Package"])
        self.assertEqual([p["SPDXID"] for p in o.doc()["packages"]], ["SPDXRef-d", "SPDXRef-p1"])
        self.assertEqual(o.losses_other_than_iris(),
                         [("unsupported-property", NS + "SPDXRef-d", "type software_File")])


class LostParts(Case):
    """Section 22 of `docs/development/p1/e4-contract.md`."""

    def input(self, *nodes, creator=NS + "me", package=None, doc_type="SpdxDocument"):
        doc = dict(document(NS, NS + "SPDXRef-p"), type=doc_type)
        return graph(creation("_:ci", creator), element("Person", NS + "me", name="me"), doc,
                     element("software_Package", NS + "SPDXRef-p", name="p", **(package or {})), *nodes)

    def losses_of(self, name, value):
        o = convert(name, value)
        self.assertEqual(o.code, 0, o.stderr)
        return o.losses_other_than_iris()

    def test_the_control_loses_nothing(self):
        self.assertEqual(self.losses_of("parts-control", self.input()), [])

    def test_a_class_that_the_output_does_not_say(self):
        ai = self.input()
        ai["@graph"][3]["type"] = "ai_AIPackage"
        self.assertEqual(self.losses_of("class-ai", ai),
                         [("unsupported-property", NS + "SPDXRef-p", "type ai_AIPackage")])
        self.assertEqual(self.losses_of("class-sbom", self.input(doc_type="software_Sbom")),
                         [("unsupported-property", NS + "SPDXRef-DOCUMENT", "type software_Sbom")])

    def test_a_root_sbom_and_a_license_that_are_also_a_person_lose_the_person(self):
        sbom = self.input(element("software_Sbom", NS + "sbom", rootElement=[NS + "SPDXRef-p"]))
        sbom["@graph"][2]["rootElement"] = [NS + "sbom"]
        license = self.input(
            {"type": "simplelicensing_LicenseExpression", "@id": "_:e", "creationInfo": "_:ci",
             "simplelicensing_licenseExpression": "MIT"},
            element("Relationship", NS + "r", relationshipType="hasConcludedLicense", to=["_:e"],
                    **{"from": NS + "SPDXRef-p"}))
        for name, value, node in (("sbom", sbom, 4), ("license", license, 4)):
            with self.subTest(name):
                control = self.losses_of("two-classes-control-" + name, value)
                value["@graph"][node]["type"] = [value["@graph"][node]["type"], "Person"]
                added = [l for l in self.losses_of("two-classes-" + name, value) if l not in control]
                self.assertEqual([l[2].split()[-1] for l in added], ["Person"])

    def test_a_custom_license_that_is_also_a_set_loses_only_the_set(self):
        for other in ("ConjunctiveLicenseSet", "DisjunctiveLicenseSet", "OrLaterOperator", "WithAdditionOperator"):
            with self.subTest(other):
                other = "expandedlicensing_" + other
                losses = self.losses_of("custom-" + other, self.input(
                    element("expandedlicensing_CustomLicense", NS + "LicenseRef-c", name="c",
                            simplelicensing_licenseText="text", type=["expandedlicensing_CustomLicense", other]),
                    element("Relationship", NS + "r", relationshipType="hasConcludedLicense", to=[NS + "LicenseRef-c"],
                            **{"from": NS + "SPDXRef-p"})))
                self.assertEqual([l[2] for l in losses], ["type " + other])

    def relationship(self, **fields):
        return dict({"type": "LifecycleScopedRelationship", "creationInfo": "_:ci", "from": NS + "SPDXRef-p",
                     "relationshipType": "dependsOn", "scope": "build", "to": [NS + "SPDXRef-DOCUMENT"]}, **fields)

    def test_the_class_of_a_scoped_relationship(self):
        lost = ("unsupported-property", NS + "SPDXRef-DOCUMENT", "type LifecycleScopedRelationship")
        no_scope = self.relationship()
        del no_scope["scope"]
        for name, node, count in (("said", self.relationship(relationshipType="usesTool"), 0), ("left-out", self.relationship(), 1), ("no-scope", no_scope, 1),
                                  ("scope-not-written", self.relationship(relationshipType="contains"), 1)):
            with self.subTest(name):
                self.assertEqual(self.losses_of("scoped-" + name, self.input(node)).count(lost), count)
        whole = self.relationship(spdxId=NS + "r", relationshipType="trainedOn")
        self.assertEqual([l[0] for l in self.losses_of("scoped-lost", self.input(whole))], ["relationship-type"])

    def test_a_software_agent_becomes_a_tool(self):
        agent = {"type": "SoftwareAgent", "@id": "_:agent", "creationInfo": "_:ci", "name": "bot"}
        self.assertEqual([l for l in self.losses_of("agent", self.input(agent, creator="_:agent")) if l[1] != NS + "me"],
                         [("unsupported-property", NS + "SPDXRef-DOCUMENT", "creationInfo/createdBy/type SoftwareAgent")])

    def test_a_software_agent_with_the_iri_of_a_generated_tool(self):
        # `docs/conversion-rules.md` section 1 gives the IRI of an actor.
        iri = NS + "SPDXRef-Actor-Tool-" + hash16("bot", "")[:8]
        for kind, lost in (("Tool", 0), ("SoftwareAgent", 1)):
            with self.subTest(kind):
                value = self.input(element(kind, iri, name="bot"))
                value["@graph"][0]["createdUsing"] = [iri]
                self.assertEqual([l[2] for l in self.losses_of("agent-iri-" + kind, value)].count("type SoftwareAgent"), lost)

    def test_a_node_that_is_the_document_and_a_package(self):
        value = self.input()
        value["@graph"][2]["type"] = ["SpdxDocument", "software_Package"]
        self.assertEqual({l for l in self.losses_of("two-elements", value) if l[2].startswith("type ")},
                         {("unsupported-property", NS + "SPDXRef-DOCUMENT", "type " + kind)
                          for kind in ("SpdxDocument", "software_Package")})

    def test_the_class_that_is_written_is_not_the_lost_one(self):
        for name, types, lost in (("package", ["software_File", "ai_AIPackage"], ["type ai_AIPackage", "type software_File"]),
                                  ("file", ["software_File", "software_Package"], ["type software_File"])):
            with self.subTest(name):
                value = self.input()
                value["@graph"][3]["type"] = types
                self.assertEqual([l[2] for l in self.losses_of("written-" + name, value)], lost)
        value = self.input(self.relationship(type=["Relationship", "Person"], scope=[]))
        self.assertIn("type Person", [l[2] for l in self.losses_of("written-relationship", value)])

    def test_a_class_with_the_ending_of_an_spdx_class(self):
        value = self.input()
        value["@graph"][3]["type"] = ["software_Package", "https://x.example/terms/Core/Agent"]
        self.assertEqual([l[2] for l in self.losses_of("foreign-class", value)],
                         ["type https://x.example/terms/Core/Agent"])

    def person(self, **identifier):
        return element("Person", NS + "s", name="s", externalIdentifier=[
            dict({"type": "ExternalIdentifier", "externalIdentifierType": "email", "identifier": "a@e.org"}, **identifier)])

    def test_a_second_address_or_type_of_one_identifier(self):
        for name, change, lost in (
                ("one", {}, []),
                ("address", {"identifier": ["a@e.org", "t@e.org"]}, ["externalIdentifier/identifier t@e.org"]),
                ("type", {"externalIdentifierType": ["email", "other"]},
                 ["externalIdentifier/externalIdentifierType https://spdx.org/rdf/3.0.1/terms/Core/ExternalIdentifierType/other"])):
            with self.subTest(name):
                value = self.input(self.person(**change), package={"suppliedBy": NS + "s"})
                self.assertEqual([l[2] for l in self.losses_of("address-" + name, value)], lost)

    def test_the_first_type_and_the_first_value_decide_the_address(self):
        for name, change in (("type", {"externalIdentifierType": ["cve", "email"]}), ("value", {"identifier": ["aaa", "b@e.org"]})):
            with self.subTest(name):
                o = convert("first-" + name, self.input(self.person(**change), package={"suppliedBy": NS + "s"}))
                self.assertEqual(o.doc()["packages"][0]["supplier"], "Person: s")
                details = [l[2] for l in o.losses_other_than_iris()]
                self.assertEqual(len([d for d in details if d.startswith("externalIdentifier")]), 2, details)

    def test_a_custom_id_that_the_expression_does_not_use(self):
        def value(used):
            return self.input(
                element("simplelicensing_LicenseExpression", NS + "e", simplelicensing_licenseExpression=used,
                        simplelicensing_customIdToUri=[{"type": "DictionaryEntry", "key": "LicenseRef-z",
                                                        "value": NS + "LicenseRef-z"}]),
                element("Relationship", NS + "r", **{"from": NS + "SPDXRef-p", "to": [NS + "e"],
                                                     "relationshipType": "hasConcludedLicense"}))
        self.assertEqual(self.losses_of("custom-used", value("LicenseRef-z")), [])
        other = value("DocumentRef-o:LicenseRef-q")
        other["@graph"][2]["namespaceMap"] = [{"type": "NamespaceMap", "prefix": "DocumentRef-o", "namespace": "https://e.org/o#"}]
        entry = other["@graph"][4]["simplelicensing_customIdToUri"][0]
        for iri, count in (("https://e.org/o#LicenseRef-q", 0), ("https://e.org/o#other", 1)):
            entry.update(key="DocumentRef-o:LicenseRef-q", value=iri)
            details = [l[2] for l in self.losses_of("custom-external", other)]
            self.assertEqual(len([d for d in details if "customIdToUri" in d]), count)
        self.assertEqual([l[2] for l in self.losses_of("custom-unused", value("MIT"))],
                         [f"simplelicensing_customIdToUri LicenseRef-z {NS}LicenseRef-z"])

    def test_the_spelling_of_a_hash(self):
        def package(v):
            return {"verifiedUsing": [{"type": "Hash", "algorithm": "sha1", "hashValue": v}]}
        self.assertEqual(self.losses_of("hash-lower", self.input(package=package("ab" * 20))), [])
        self.assertEqual([l[2] for l in self.losses_of("hash-upper", self.input(package=package("AB" * 20)))],
                         ["verifiedUsing sha1:" + "AB" * 20])

    def test_a_part_that_the_reader_skips(self):
        def changed(change):
            value = self.input()
            change(value)
            return value
        for name, change, lost in (
                ("top", lambda v: v.update(comment="zz"), '/comment "zz"'),
                ("context", lambda v: v.update({"@context": [v["@context"], {"zz": "urn:zz"}]}), '/@context/1 {"zz":"urn:zz"}'),
                ("other-context", lambda v: v.update({"@context": "urn:zz"}), '/@context "urn:zz"'),
                ("two-ids", lambda v: v["@graph"][3].update({"@id": "urn:zz"}), '/@graph/3/@id "urn:zz"'),
                ("only-id-and-empty", lambda v: v["@graph"].append({"spdxId": "urn:zz", "name": []}), '/@graph/4/spdxId "urn:zz"'),
                ("only-id", lambda v: v["@graph"].append({"spdxId": "urn:zz"}), '/@graph/4/spdxId "urn:zz"'),
                ("type", lambda v: v["@graph"][3].update(type=["software_Package", {"@id": "zz"}]),
                 '/@graph/3/type/1 {"@id":"zz"}')):
            with self.subTest(name):
                self.assertEqual(self.losses_of("reader-" + name, changed(change)),
                                 [("unread-input", NS + "SPDXRef-DOCUMENT", lost)])


    def test_an_escape_with_no_partner_is_a_loss(self):
        value = self.input(package={"comment": "a\ud800b"})
        i = next(i for i, n in enumerate(value["@graph"]) if n.get("comment") == "a\ud800b")
        self.assertEqual(self.losses_of("lone-surrogate", value),
                         [("lone-surrogate", NS + "SPDXRef-DOCUMENT", f'/@graph/{i}/comment "a\\\\ud800b"')])
        value = self.input()
        value["@context"] = [value["@context"], {"zz": "\udc00"}]
        value["@graph"][3]["zz\ud800"] = "x"
        found = [l[2] for l in self.losses_of("lone-surrogate-places", value) if l[0] == "lone-surrogate"]
        self.assertEqual(sorted(found), [r'/@context/1/zz "\\udc00"', r'/@graph/3/zz\ud800 "x"'])
        self.assertEqual(self.losses_of("surrogate-pair", self.input(package={"comment": "a\U0001f600b"})), [])

    def test_a_deep_value(self):
        def nested(depth):
            value = "b"
            for _ in range(depth):
                value = {"a": value}
            return value

        def loss_list_text(depth):
            WORK.mkdir(parents=True, exist_ok=True)
            paths = [WORK / f"deep.{x}" for x in ("in", "out", "report", "losses")]
            paths[0].write_text(json.dumps(self.input(package={"zz": nested(depth)})))
            subprocess.run([str(BOMSMITH), "convert", "spdx3", str(CONTEXT), *map(str, paths[:3]), "--loss-list", str(paths[3])],
                           capture_output=True, check=True, timeout=20)
            return paths[3].read_text()
        lost = [e for e in json.loads(loss_list_text(29))["losses"] if e["location"]["field"].startswith("/zz")]
        self.assertEqual([(e["location"]["field"], e["original"]) for e in lost], [("/zz" + "/a" * 29, nested(0))])
        losses = json.loads(loss_list_text(61))
        nodes = [e["original"] for e in losses["losses"] if e["location"]["field"] == "/@graph/-" and "original" in e]
        without_label = [{k: v for k, v in node.items() if k != "@id"} for node in nodes]
        self.assertTrue(losses["givesInputBack"])
        self.assertIn(nested(30), without_label)

    def test_a_node_that_has_only_an_identifier(self):
        for name, iri, comment, lost in (("known", NS + "SPDXRef-p", "x", 0), ("unknown", "urn:zz", "x", 1),
                                         ("literal", "urn:zz", "urn:zz", 1)):
            with self.subTest(name):
                value = self.input({"spdxId": iri}, package={"comment": comment})
                self.assertEqual(len(self.losses_of("only-id-" + name, value)), lost)
        value = self.input({"spdxId": "NoneElement"}, self.relationship(type="Relationship", scope=[], to=["NoneElement"]))
        self.assertNotIn("unread-input", [l[0] for l in self.losses_of("only-id-term", value)])


class EqualForms(Case):
    """B36 of `docs/development/open-questions.md`: `docs/conversion-rules.md` section 11, "Limits", lists forms that say
    one thing."""

    SBOM, DOC, P, Q = (NS + i for i in ("SPDXRef-sbom", "SPDXRef-DOCUMENT", "SPDXRef-p", "SPDXRef-q"))

    def input(self, *nodes, package=None, sbom=None, roots=None, ci=None):
        base = [dict(creation("_:ci", NS + "me"), **(ci or {})), element("Person", NS + "me", name="me"),
                element("Tool", NS + "tool", name="t"),
                document(NS, *([self.P] if roots is None else roots)),
                element("software_Package", self.P, name="p", **(package or {})),
                element("software_Package", self.Q, name="q")]
        if sbom is not None:
            base.append(element("software_Sbom", self.SBOM, **sbom))
        return graph(*base, *nodes)

    def check(self, name, one, same, other):
        a, b, c = (convert(f"equal-{name}-{k}", v) for k, v in (("one", one), ("same", same), ("other", other)))
        self.assertEqual([o.code for o in (a, b, c)], [0, 0, 0], (a.stderr, b.stderr, c.stderr))
        self.assertEqual(a.bytes(), b.bytes())
        self.assertNotEqual(a.bytes(), c.bytes())

    def relationship(self, **fields):
        return element("Relationship", NS + "r", **dict(
            {"from": self.P, "to": [self.Q], "relationshipType": "dependsOn"}, **fields))

    def test_the_order_and_the_repetition_of_values(self):
        def hashes(*values):
            return self.input(package={"verifiedUsing": [
                {"type": "Hash", "algorithm": "sha1", "hashValue": v * 40} for v in values]})
        self.check("order", hashes("a", "b"), hashes("b", "a"), hashes("a", "c"))
        self.check("repetition", hashes("a"), hashes("a", "a"), hashes("a", "b"))

    def test_a_number_and_the_string_of_its_digits(self):
        self.check("number", *(self.input(package={"software_packageVersion": v}) for v in ("7", 7, 8)))

    def test_a_range_with_zeros_before_the_number(self):
        def snippet(begin):
            return self.input(
                element("software_File", NS + "SPDXRef-f", name="f",
                        verifiedUsing=[{"type": "Hash", "algorithm": "sha1", "hashValue": "a" * 40}]),
                element("software_Snippet", NS + "SPDXRef-s", name="s", software_snippetFromFile=NS + "SPDXRef-f",
                        software_byteRange={"type": "PositiveIntegerRange", "beginIntegerRange": begin,
                                            "endIntegerRange": 9}))
        self.assertTrue(convert("equal-range-written", snippet("7")).doc()["snippets"])
        self.check("range", snippet("7"), snippet("007"), snippet("8"))
        self.check("range-many-zeros", snippet("7"), snippet("0" * 70 + "7"), snippet("8"))

    def test_a_tool_that_created_and_a_tool_that_was_used(self):
        def by(**fields):
            return self.input(ci=dict({"createdBy": [NS + "me"]}, **fields))
        self.check("tool", by(createdUsing=[NS + "tool"]), by(createdBy=[NS + "me", NS + "tool"]), by())

    def test_a_package_url_as_an_identifier_and_as_a_property(self):
        url = "pkg:generic/p@1"
        self.check("purl", self.input(package={"software_packageUrl": url}),
                   self.input(package={"externalIdentifier": [
                       {"type": "ExternalIdentifier", "externalIdentifierType": "packageUrl", "identifier": url}]}),
                   self.input(package={"software_packageUrl": url + "0"}))

    def test_completeness_of_a_relationship_to_none(self):
        self.check("completeness", self.input(self.relationship(to=["NoneElement"])),
                   self.input(self.relationship(to=["NoneElement"], completeness="complete")),
                   self.input(self.relationship(to=["NoneElement"], completeness="incomplete")))

    def test_the_root_sbom_and_the_document(self):
        def named(end, subject=None):
            note = element("Annotation", NS + "n", annotationType="other", statement="x", subject=subject or self.DOC)
            return self.input(self.relationship(**{"from": end, "relationshipType": "contains"}), note,
                              sbom={"rootElement": [self.P]}, roots=[self.SBOM])
        self.check("sbom-end", named(self.DOC), named(self.SBOM), named(self.Q))
        self.check("sbom-subject", named(self.DOC), named(self.DOC, self.SBOM), named(self.DOC, self.Q))

    def test_a_root_element_of_the_document_and_of_the_root_sbom(self):
        def rooted(roots, **sbom):
            return self.input(sbom=sbom, roots=[self.SBOM, *roots])
        self.check("root", rooted([], rootElement=[self.P]), rooted([self.P]), rooted([], rootElement=[self.Q]))

    def test_the_element_list_of_the_root_sbom(self):
        def listed(*elements, root=None):
            return self.input(sbom={"rootElement": [root or self.P], "element": list(elements)}, roots=[self.SBOM])
        self.check("element", listed(), listed(self.P, self.Q), listed(root=self.Q))

    def test_a_file_kind_of_file(self):
        def kind(**fields):
            return self.input(element("software_File", NS + "SPDXRef-f", name="f", verifiedUsing=[
                {"type": "Hash", "algorithm": "sha1", "hashValue": "a" * 40}], **fields))
        self.check("kind", kind(), kind(software_fileKind="file"), kind(software_fileKind="directory"))


class BlankNodeStrings(Case):
    """Row G50 of `docs/development/ambiguities.md`: the type of the term in the context decides whether a string names a node."""

    def losses_of(self, term, node):
        o = convert("blank-" + term, graph(
            creation("_:ci", NS + "me"), element("Person", NS + "me", name="me"), document(NS, NS + "SPDXRef-p"),
            element("software_Package", NS + "SPDXRef-p", name="p", **{term: ["_:c"]}), dict(node, **{"@id": "_:c"})))
        self.assertEqual(o.code, 0, o.stderr)
        return o.losses_other_than_iris(), o.doc()["packages"][0]

    def test_a_term_of_type_vocab_names_the_node(self):
        losses, package = self.losses_of("verifiedUsing", {"type": "Hash", "algorithm": "sha1", "hashValue": "a" * 40})
        self.assertEqual(losses, [])
        self.assertEqual(package["checksums"], [{"algorithm": "SHA1", "checksumValue": "a" * 40}])

    def test_a_term_with_the_type_of_a_class_holds_a_literal(self):
        losses, package = self.losses_of("software_contentIdentifier", {
            "type": "software_ContentIdentifier", "software_contentIdentifierType": "gitoid",
            "software_contentIdentifierValue": "gitoid:blob:sha1:aa"})
        self.assertEqual(losses, [
            ("unsupported-element", NS + "SPDXRef-DOCUMENT", "software_ContentIdentifier"),
            ("unsupported-property", NS + "SPDXRef-p", "software_contentIdentifier _:c")])
        self.assertNotIn("externalRefs", package)


class LicenseListVersion(Case):
    """Row G22 of `docs/development/ambiguities.md`: `a.b.0` is written `a.b`; two versions equal after that are no loss."""

    def versions(self, v1, v2):
        nodes = [creation("_:ci", NS + "SPDXRef-acme"),
                 element("Organization", NS + "SPDXRef-acme", name="acme")]
        for i, (v, expr) in enumerate([(v1, "MIT"), (v2, "BSD-3-Clause")], 1):
            nodes += [element("software_Package", NS + f"SPDXRef-p{i}", name=f"p{i}"),
                      element("simplelicensing_LicenseExpression", NS + f"SPDXRef-L{i}",
                              simplelicensing_licenseExpression=expr, simplelicensing_licenseListVersion=v),
                      element("Relationship", NS + f"SPDXRef-h{i}", **{"from": NS + f"SPDXRef-p{i}"},
                              relationshipType="hasConcludedLicense", to=[NS + f"SPDXRef-L{i}"])]
        return graph(*nodes, document(NS, NS + "SPDXRef-p1", NS + "SPDXRef-p2"))

    def version_losses(self, o):
        return sorted((at, d) for p, at, d in o.losses_other_than_iris() if "licenseListVersion" in d)

    def test_same_version_with_and_without_final_zero(self):
        o = convert("llv-same", self.versions("3.22.0", "3.22"))
        self.assertEqual(o.code, 0, o.stderr)
        self.assertEqual(o.doc()["creationInfo"]["licenseListVersion"], "3.22")
        self.assertEqual(o.losses_other_than_iris(), [])

    def test_other_version(self):
        o = convert("llv-other", self.versions("3.22.0", "3.23"))
        self.assertEqual(o.code, 0, o.stderr)
        self.assertEqual(o.doc()["creationInfo"]["licenseListVersion"], "3.22")
        self.assertEqual(self.version_losses(o), [(NS + "SPDXRef-L2", "simplelicensing_licenseListVersion 3.23")])


def distributed_package(*hashes, name="p.tgz"):
    """A package and the distribution file the conversion to SPDX 3 generates for its `packageFileName`."""
    file_iri = NS + "SPDXRef-File-" + hash16("SPDXRef-p1", name)
    return graph(creation("_:ci", NS + "SPDXRef-acme"),
                 element("Organization", NS + "SPDXRef-acme", name="acme"),
                 element("software_Package", NS + "SPDXRef-p1", name="p1", software_downloadLocation="NOASSERTION"),
                 element("software_File", file_iri, name=name, verifiedUsing=list(hashes)),
                 element("Relationship", NS + "SPDXRef-dist", **{"from": NS + "SPDXRef-p1"},
                         relationshipType="hasDistributionArtifact", to=[file_iri]),
                 document(NS, NS + "SPDXRef-p1")), file_iri


class DistributionFile(Case):
    """Row G24 of `docs/development/ambiguities.md`: the distribution file comes back as `packageFileName` only when each of its
    hashes has one algorithm and one value; otherwise it is a file, and the extra value a loss."""

    SHA256 = "https://spdx.org/rdf/3.0.1/terms/Core/HashAlgorithm/sha256"
    SHA3 = "https://spdx.org/rdf/3.0.1/terms/Core/HashAlgorithm/sha3_256"

    def check_kept_as_file(self, name, hash_node, loss_detail):
        value, file_iri = distributed_package(hash_node)
        o = convert(name, value)
        self.assertEqual(o.code, 0, o.stderr)
        doc = o.doc()
        self.assertNotIn("packageFileName", doc["packages"][0])
        self.assertEqual([f["fileName"] for f in doc.get("files", [])], ["p.tgz"])
        self.assertEqual(doc["files"][0]["checksums"], [{"algorithm": "SHA256", "checksumValue": "a" * 64}])
        self.assertIn(("unsupported-property", file_iri, loss_detail), o.losses_other_than_iris())

    def test_the_spelling_of_the_hash_of_a_file_that_becomes_a_field(self):
        for name, value, lost in (("lower", "a" * 64, 0), ("upper", "A" * 64, 1)):
            with self.subTest(name):
                graph, file_iri = distributed_package({"type": "Hash", "algorithm": "sha256", "hashValue": value})
                o = convert("dist-" + name, graph)
                self.assertEqual(o.doc()["packages"][0]["packageFileName"], "p.tgz")
                self.assertEqual(o.losses().count(("unsupported-property", file_iri, "verifiedUsing sha256:" + value)), lost)

    def test_two_values(self):
        self.check_kept_as_file("dist-two-values",
                                {"type": "Hash", "algorithm": "sha256", "hashValue": ["a" * 64, "b" * 64]},
                                "verifiedUsing/hashValue " + "b" * 64)

    def test_two_algorithms(self):
        self.check_kept_as_file("dist-two-algorithms",
                                {"type": "Hash", "algorithm": ["sha256", "sha3_256"], "hashValue": "a" * 64},
                                "verifiedUsing/algorithm " + self.SHA3)

    def test_one_value_is_taken_back(self):
        value, _ = distributed_package({"type": "Hash", "algorithm": "sha256", "hashValue": "a" * 64})
        o = convert("dist-one", value)
        self.assertEqual(o.code, 0, o.stderr)
        p = o.doc()["packages"][0]
        self.assertEqual((p.get("packageFileName"), p.get("checksums")),
                         ("p.tgz", [{"algorithm": "SHA256", "checksumValue": "a" * 64}]))
        self.assertNotIn("files", o.doc())
        self.assertEqual(o.losses_other_than_iris(), [])

    def test_a_file_that_another_part_names(self):
        def relationship(name, kind):
            return lambda file: element("Relationship", NS + name, **{"from": NS + "SPDXRef-p1"}, relationshipType=kind, to=[file])

        others = {
            "nothing": (lambda file: element("Person", NS + "SPDXRef-a", name="a"), True),
            "type": (lambda file: element(file, NS + "SPDXRef-a", name="a"), True),
            "same-relationship": (relationship("SPDXRef-dist2", "hasDistributionArtifact"), False),
            "contains": (relationship("SPDXRef-c", "contains"), False),
            "annotation": (lambda file: element("Annotation", NS + "SPDXRef-n", annotationType="other", statement="s", subject=file), False),
        }
        for name, (other, is_taken_back) in others.items():
            with self.subTest(name):
                value, file_iri = distributed_package({"type": "Hash", "algorithm": "sha256", "hashValue": "a" * 64})
                value["@graph"].append(other(file_iri))
                o = convert("dist-named-" + name, value)
                self.assertEqual(o.code, 0, o.stderr)
                doc = o.doc()
                self.assertEqual(("packageFileName" in doc["packages"][0], "files" in doc), (is_taken_back, not is_taken_back))

    def check_taken_back(self, name, hashes, checksums):
        value, _ = distributed_package(*hashes)
        o = convert(name, value)
        self.assertEqual(o.code, 0, o.stderr)
        doc = o.doc()
        p = doc["packages"][0]
        self.assertEqual((p.get("packageFileName"), p.get("checksums")), ("p.tgz", checksums))
        self.assertNotIn("files", doc)
        self.assertNotIn("DISTRIBUTION_ARTIFACT", [r["relationshipType"] for r in doc.get("relationships", [])])
        self.assertEqual(o.losses_other_than_iris(), [("unsupported-property", NS + "SPDXRef-p1", "verifiedUsing other:" + "cd" * 16)])

    def test_hash_that_spdx_2_3_cannot_write(self):
        """Checksums SHA1 and X-BAD, which the conversion to
        SPDX 3 writes as a hash of the algorithm `other`."""
        self.check_taken_back("dist-other",
                              [{"type": "Hash", "algorithm": "other", "hashValue": "cd" * 16},
                               {"type": "Hash", "algorithm": "sha1", "hashValue": "ab" * 20}],
                              [{"algorithm": "SHA1", "checksumValue": "ab" * 20}])

    def test_only_a_hash_that_spdx_2_3_cannot_write(self):
        self.check_taken_back("dist-other-only",
                              [{"type": "Hash", "algorithm": "other", "hashValue": "cd" * 16}], None)


class OtherDocumentChecksum(Case):
    """`docs/conversion-rules.md` section 11, "External documents", and `docs/development/mapping/spdx2-spdx3.md` section 8: the checksum of an other-document
    entry is written in lowercase, and a value that changes is listed as synthesized."""

    OTHER = "https://other.example/doc#"

    @classmethod
    def referring(cls, value):
        doc = document(NS, NS + "SPDXRef-p1")
        doc["import"] = [{"type": "ExternalMap", "externalSpdxId": cls.OTHER + "SPDXRef-DOCUMENT",
                          "verifiedUsing": [{"type": "Hash", "algorithm": "sha1", "hashValue": value}]}]
        doc["namespaceMap"] = [{"type": "NamespaceMap", "prefix": "DocumentRef-other", "namespace": cls.OTHER}]
        return graph(creation("_:ci", NS + "SPDXRef-acme"),
                     element("Organization", NS + "SPDXRef-acme", name="acme"),
                     element("software_Package", NS + "SPDXRef-p1", name="p1", software_downloadLocation="NOASSERTION"),
                     doc)

    def synthesized_refs(self, o):
        return [s["value"] for s in o.report()["synthesized"]
                if s["location"] == {"kind": "document", "field": "externalDocumentRefs"}]

    def test_uppercase_value(self):
        o = convert("ext-upper", self.referring("AB" * 20))
        self.assertEqual(o.code, 0, o.stderr)
        self.assertEqual(o.doc()["externalDocumentRefs"],
                         [{"externalDocumentId": "DocumentRef-other", "spdxDocument": self.OTHER.rstrip("#"),
                           "checksum": {"algorithm": "SHA1", "checksumValue": "ab" * 20}}])
        self.assertEqual(self.synthesized_refs(o), ["ab" * 20])
        self.assertEqual(o.losses_other_than_iris(), [("unsupported-property", NS + "SPDXRef-DOCUMENT",
                                                       "import/verifiedUsing sha1:" + "AB" * 20)])

    def test_lowercase_value(self):
        o = convert("ext-lower", self.referring("ab" * 20))
        self.assertEqual(o.code, 0, o.stderr)
        self.assertEqual(self.synthesized_refs(o), [])
        self.assertEqual(o.losses_other_than_iris(), [])


class DocumentName(Case):
    """D3 and `Valid2`: SPDX 2.3 forbids the document name `NOASSERTION` and an empty name, so such
    a value is `unsupported-property` at the document, and the document is named as one with no
    name. An element name may not be empty either."""

    def named(self, name, package_name="p1"):
        doc = document(NS, NS + "SPDXRef-p1")
        if name is None:
            del doc["name"]
        else:
            doc["name"] = name
        return graph(creation("_:ci", NS + "SPDXRef-acme"),
                     element("Organization", NS + "SPDXRef-acme", name="acme"),
                     element("software_Package", NS + "SPDXRef-p1", name=package_name,
                             software_downloadLocation="NOASSERTION"),
                     doc)

    def test_name_that_spdx_2_3_forbids(self):
        unnamed = convert("doc-unnamed", self.named(None))
        for i, (name, detail) in enumerate([("NOASSERTION", "name NOASSERTION"), ("", "name ")]):
            with self.subTest(name=name):
                o = convert(f"doc-name-{i}", self.named(name))
                self.assertEqual(o.code, 0, o.stderr)
                self.assertEqual(o.doc()["name"], "p1")
                self.assertEqual(o.bytes()[0], unnamed.bytes()[0])
                self.assertEqual(o.report()["synthesized"], unnamed.report()["synthesized"])
                self.assertEqual(o.losses_other_than_iris(), [("unsupported-property", NS + "SPDXRef-DOCUMENT", detail)])

    def test_other_name_is_kept(self):
        o = convert("doc-name-two", self.named(["NOASSERTION", "x"]))
        self.assertEqual(o.code, 0, o.stderr)
        self.assertEqual(o.doc()["name"], "x")
        self.assertEqual(o.losses_other_than_iris(), [("unsupported-property", NS + "SPDXRef-DOCUMENT", "name NOASSERTION")])

    def test_root_named_noassertion(self):
        o = convert("doc-root-noassertion", self.named(None, package_name="NOASSERTION"))
        self.assertEqual(o.code, 0, o.stderr)
        self.assertEqual(o.doc()["name"], "t")
        self.assertEqual(o.losses_other_than_iris(), [])

    def test_empty_name_of_an_element(self):
        o = convert("pkg-name-empty", self.named("d", package_name=""))
        self.assertEqual(o.code, 0, o.stderr)
        self.assertEqual(o.doc()["packages"][0]["name"], "NOASSERTION")
        self.assertEqual(o.losses_other_than_iris(), [("unsupported-property", NS + "SPDXRef-p1", "name ")])


class LowercasedChecksum(Case):
    """`docs/conversion-rules.md` section 11, "Packages" and "External documents": a checksum is written in lowercase, and a value that changes is listed as
    synthesized in one form, the value as the output holds it."""

    def synthesized_checksums(self, o):
        return [(s["location"], s["value"]) for s in o.report()["synthesized"]
                if s["location"].get("field") in ("checksums", "externalDocumentRefs")]

    def test_one_form_in_each_place(self):
        upper = "AB" * 20
        p1 = {"kind": "package", "id": "SPDXRef-p1", "field": "checksums"}
        element_hash = graph(creation("_:ci", NS + "SPDXRef-acme"),
                             element("Organization", NS + "SPDXRef-acme", name="acme"),
                             element("software_Package", NS + "SPDXRef-p1", name="p1",
                                     software_downloadLocation="NOASSERTION",
                                     verifiedUsing=[{"type": "Hash", "algorithm": "sha1", "hashValue": upper}]),
                             document(NS, NS + "SPDXRef-p1"))
        distribution_file, _ = distributed_package({"type": "Hash", "algorithm": "sha1", "hashValue": upper})
        other_document = OtherDocumentChecksum.referring(upper)
        for name, value, want in [
                ("lower-element", element_hash, [(p1, "ab" * 20)]),
                ("lower-distribution", distribution_file, [(p1, "ab" * 20)]),
                ("lower-other-document", other_document,
                 [({"kind": "document", "field": "externalDocumentRefs"}, "ab" * 20)])]:
            with self.subTest(name=name):
                o = convert(name, value)
                self.assertEqual(o.code, 0, o.stderr)
                self.assertEqual(self.synthesized_checksums(o), want)


class ListedLicense(Case):
    """Row G35 of `docs/development/ambiguities.md`: a `ListedLicense` gives its identifier only when its IRI is one of the SPDX
    License List; any other is no string, a loss at the relationship, and an unwritten node."""

    def concluded(self, *licenses, member_of=None):
        nodes = [creation("_:ci", NS + "SPDXRef-acme"),
                 element("Organization", NS + "SPDXRef-acme", name="acme"),
                 element("software_Package", NS + "SPDXRef-p1", name="p1", software_downloadLocation="NOASSERTION")]
        nodes += [element("expandedlicensing_ListedLicense", iri, name="mkLicName") for iri in licenses]
        to = licenses[0]
        if member_of:
            to = NS + "SPDXRef-set"
            nodes.append(element(member_of, to, expandedlicensing_member=list(licenses)))
        nodes += [element("Relationship", NS + "SPDXRef-h1", **{"from": NS + "SPDXRef-p1"},
                          relationshipType="hasConcludedLicense", to=[to]),
                  document(NS, NS + "SPDXRef-p1")]
        return graph(*nodes), to

    def test_identifier_of_the_list(self):
        for i, (iri, want) in enumerate([("https://spdx.org/licenses/MIT", "MIT"),
                                         ("http://spdx.org/licenses/GPL-2.0+", "GPL-2.0+"),
                                         ("https://spdx.org/licenses/LGPL-2.1-or-later", "LGPL-2.1-or-later")]):
            with self.subTest(iri=iri):
                value, _ = self.concluded(iri)
                o = convert(f"listed-ok-{i}", value)
                self.assertEqual(o.code, 0, o.stderr)
                self.assertEqual(o.doc()["packages"][0].get("licenseConcluded"), want)
                self.assertEqual(o.losses_other_than_iris(), [("unsupported-property", iri, "name mkLicName")])

    def test_properties_of_a_listed_license(self):
        """SPDX 2.3 names a listed license or exception by its identifier only, so each other
        value of the node is a loss at the node."""
        mit, gpl = "https://spdx.org/licenses/MIT", "https://spdx.org/licenses/GPL-2.0-only"
        exc = "https://spdx.org/licenses/Classpath-exception-2.0"
        value = graph(creation("_:ci", NS + "SPDXRef-acme"),
                      element("Organization", NS + "SPDXRef-acme", name="acme"),
                      element("software_Package", NS + "SPDXRef-p1", name="p1", software_downloadLocation="NOASSERTION"),
                      element("expandedlicensing_ListedLicense", mit, name="MIT License",
                              expandedlicensing_isOsiApproved=True,
                              expandedlicensing_seeAlso=["https://opensource.org/license/mit/", "mkSeeAlso"]),
                      element("expandedlicensing_ListedLicense", gpl),
                      element("expandedlicensing_ListedLicenseException", exc, name="mkExcName",
                              comment="mkExcComment"),
                      element("expandedlicensing_WithAdditionOperator", NS + "SPDXRef-with",
                              expandedlicensing_subjectExtendableLicense=gpl,
                              expandedlicensing_subjectAddition=exc),
                      element("Relationship", NS + "SPDXRef-h1", **{"from": NS + "SPDXRef-p1"},
                              relationshipType="hasConcludedLicense", to=[mit]),
                      element("Relationship", NS + "SPDXRef-h2", **{"from": NS + "SPDXRef-p1"},
                              relationshipType="hasDeclaredLicense", to=[NS + "SPDXRef-with"]),
                      document(NS, NS + "SPDXRef-p1"))
        o = convert("listed-properties", value)
        self.assertEqual(o.code, 0, o.stderr)
        p = o.doc()["packages"][0]
        self.assertEqual((p["licenseConcluded"], p["licenseDeclared"]),
                         ("MIT", "GPL-2.0-only WITH Classpath-exception-2.0"))
        self.assertEqual(sorted(o.losses_other_than_iris()), [
            ("unsupported-property", exc, "comment mkExcComment"),
            ("unsupported-property", exc, "name mkExcName"),
            ("unsupported-property", mit, "expandedlicensing_isOsiApproved true"),
            ("unsupported-property", mit, "expandedlicensing_seeAlso https://opensource.org/license/mit/"),
            ("unsupported-property", mit, "expandedlicensing_seeAlso mkSeeAlso"),
            ("unsupported-property", mit, "name MIT License"),
        ])

    def test_other_iri(self):
        for i, iri in enumerate(["https://ex.org/lic/", "https://ex.org/lic/AND", NS + "SPDXRef-mylic",
                                 "https://spdx.org/licenses/", "https://spdx.org/licenses/a_b",
                                 "https://spdx.org/licenses/x/MIT", "https://spdx.org/licenses/MIT#x"]):
            with self.subTest(iri=iri):
                value, _ = self.concluded(iri)
                o = convert(f"listed-bad-{i}", value)
                self.assertEqual(o.code, 0, o.stderr)
                self.assertIsNone(o.doc()["packages"][0].get("licenseConcluded"))
                self.assertEqual(sorted(o.losses_other_than_iris()),
                                 [("unsupported-element", iri, "expandedlicensing_ListedLicense"),
                                  ("unsupported-property", NS + "SPDXRef-h1", "to " + iri)])

    def test_set_with_an_other_iri(self):
        value, to = self.concluded("https://spdx.org/licenses/MIT", "https://ex.org/lic/AND",
                                   member_of="expandedlicensing_ConjunctiveLicenseSet")
        o = convert("listed-set", value)
        self.assertEqual(o.code, 0, o.stderr)
        self.assertIsNone(o.doc()["packages"][0].get("licenseConcluded"))
        self.assertIn(("unsupported-property", NS + "SPDXRef-h1", "to " + to), o.losses_other_than_iris())
        self.assertIn(("unsupported-element", "https://ex.org/lic/AND", "expandedlicensing_ListedLicense"), o.losses_other_than_iris())


def base_nodes():
    return [creation("_:ci", NS + "SPDXRef-acme"),
            element("Organization", NS + "SPDXRef-acme", name="acme"),
            element("software_Package", NS + "SPDXRef-p1", name="p1", software_downloadLocation="NOASSERTION")]


class LabelFree(Case):
    """Contract R14: no output names a blank node by its label, and two inputs that differ only
    in blank node labels give the same bytes."""

    def check(self, name, value, names):
        outs = [convert(f"{name}-{i}", v) for i, v in enumerate([value, relabel(value, names)])]
        for o in outs:
            self.assertEqual(o.code, 0, o.stderr)
            for b in o.bytes():
                self.assertNotIn(b"_:", b)
        self.assertEqual(outs[0].bytes(), outs[1].bytes())
        return outs[0]


class BlankNodeLabels(LabelFree):
    """`docs/conversion-rules.md` section 11, "The report": a blank node in a detail is its unit text, and a loss about a
    blank node that no node with an IRI reaches is located at the document."""

    def test_blank_license_in_a_detail(self):
        value = graph(*base_nodes(),
                      {"type": "expandedlicensing_CustomLicense", "@id": "_:lic1", "creationInfo": "_:ci",
                       "name": "mkBlankCustomName", "expandedlicensing_licenseText": "mkBlankCustomText"},
                      element("Relationship", NS + "SPDXRef-r", **{"from": NS + "SPDXRef-p1"},
                              relationshipType="hasConcludedLicense", to=["_:lic1"]),
                      document(NS, NS + "SPDXRef-p1"))
        o = self.check("blank-license", value, {"_:lic1": "_:zzz", "_:ci": "_:c2"})
        self.assertIn(("unsupported-property", NS + "SPDXRef-r", "to expandedlicensing_CustomLicense"), o.losses_other_than_iris())

    def test_blank_nodes_that_nothing_reaches(self):
        value = graph(*base_nodes(),
                      {"type": "software_Package", "@id": "_:bp", "creationInfo": "_:ci", "name": "mkOrphan"},
                      {"type": "Relationship", "@id": "_:br", "creationInfo": "_:ci", "from": NS + "SPDXRef-p1",
                       "relationshipType": "dependsOn", "to": ["https://unknown.example/x"]},
                      document(NS, NS + "SPDXRef-p1"))
        o = self.check("blank-orphans", value, {"_:bp": "_:q1", "_:br": "_:q2", "_:ci": "_:c2"})
        doc = NS + "SPDXRef-DOCUMENT"
        self.assertIn(("unsupported-element", doc, "software_Package"), o.losses_other_than_iris())
        self.assertIn(("unsupported-element", doc, "to https://unknown.example/x"), o.losses_other_than_iris())


class BlankElement(LabelFree):
    """Row G37 of `docs/development/ambiguities.md`: a blank node that no rule read is `unsupported-element`, also
    when the document lists it in `element` or `rootElement`."""

    BLANK = {"type": "software_Package", "@id": "_:bp", "creationInfo": "_:ci", "name": "mkBlankPkgName",
             "software_packageVersion": "mkBlankPkgVer", "software_downloadLocation": "https://ex.org/mkBlankDL"}

    def test_listed_in_element(self):
        doc = document(NS, NS + "SPDXRef-p1")
        doc["element"].append("_:bp")
        o = self.check("blank-element", graph(*base_nodes(), self.BLANK, doc), {"_:bp": "_:zz", "_:ci": "_:c2"})
        self.assertNotIn(b"mkBlank", o.bytes()[0])
        self.assertEqual([p["SPDXID"] for p in o.doc()["packages"]], ["SPDXRef-p1"])
        self.assertIn(("unsupported-element", NS + "SPDXRef-DOCUMENT", "element/software_Package"), o.losses_other_than_iris())

    def test_root(self):
        doc = document(NS, "_:bp")
        o = self.check("blank-root", graph(*base_nodes(), self.BLANK, doc), {"_:bp": "_:zz", "_:ci": "_:c2"})
        self.assertEqual(o.described(), ["SPDXRef-p1"])
        entries = [s["value"] for s in o.report()["synthesized"] if s["location"]["kind"] == "relationship"]
        self.assertEqual(entries, ["SPDXRef-p1"])
        self.assertIn(("unsupported-element", NS + "SPDXRef-DOCUMENT", "element/software_Package"), o.losses_other_than_iris())

    def test_end_of_a_relationship(self):
        rel = element("Relationship", NS + "SPDXRef-r1", **{"from": NS + "SPDXRef-p1"},
                      relationshipType="dependsOn", to=["_:bp"])
        value = graph(*base_nodes(), self.BLANK, rel, document(NS, NS + "SPDXRef-p1"))
        o = self.check("blank-end", value, {"_:bp": "_:zz", "_:ci": "_:c2"})
        self.assertNotIn(b"mkBlank", o.bytes()[0])
        self.assertEqual(sorted(o.losses_other_than_iris()), [("unsupported-element", NS + "SPDXRef-r1", "to software_Package"),
                                              ("unsupported-element", NS + "SPDXRef-r1", "to/software_Package")])


class BlankNodeOrder(LabelFree):
    """Contract R14: where the conversion orders blank nodes, or takes one of several, it goes by
    their content, so swapping two labels changes no byte of the outputs."""

    def test_ranges_of_a_snippet(self):
        f = element("software_File", NS + "SPDXRef-f", name="f",
                    verifiedUsing=[{"type": "Hash", "algorithm": "sha1", "hashValue": "ab" * 20}])
        s = element("software_Snippet", NS + "SPDXRef-s", software_snippetFromFile=NS + "SPDXRef-f",
                    software_byteRange=[
                        {"@id": "_:a", "type": "PositiveIntegerRange", "beginIntegerRange": 1, "endIntegerRange": 10},
                        {"@id": "_:b", "type": "PositiveIntegerRange", "beginIntegerRange": 20, "endIntegerRange": 30}])
        o = self.check("order-ranges", graph(*base_nodes(), f, s, document(NS, NS + "SPDXRef-p1")),
                       {"_:a": "_:z2", "_:b": "_:z1"})
        self.assertEqual([r["startPointer"]["offset"] for r in o.doc()["snippets"][0]["ranges"]], [1, 20])

    def test_creation_information_of_the_document(self):
        doc = document(NS, NS + "SPDXRef-p1")
        doc["creationInfo"] = [creation("_:a", NS + "SPDXRef-acme", created="2020-01-01T00:00:00Z"),
                               creation("_:b", NS + "SPDXRef-acme", created="2021-01-01T00:00:00Z")]
        o = self.check("order-creation", graph(*base_nodes(), doc), {"_:a": "_:z2", "_:b": "_:z1"})
        self.assertIn(o.doc()["creationInfo"]["created"], ("2020-01-01T00:00:00Z", "2021-01-01T00:00:00Z"))

    def test_two_blank_documents(self):
        docs = []
        for label, name in (("_:a", "first"), ("_:b", "second")):
            d = document(NS, NS + "SPDXRef-p1")
            del d["spdxId"]
            d.update({"@id": label, "name": name})
            docs.append(d)
        o = self.check("order-documents", graph(*base_nodes(), *docs), {"_:a": "_:z2", "_:b": "_:z1"})
        self.assertIn(o.doc()["name"], ("first", "second"))

    def test_exact_copy_with_a_nested_blank_node(self):
        docs = []
        for label, ci in (("_:a", "_:x"), ("_:b", "_:y")):
            d = document(NS, NS + "SPDXRef-p1", ci=ci)
            del d["spdxId"]
            d["@id"] = label
            docs.append(d)
        cis = [creation(ci, NS + "SPDXRef-acme", created="2020-01-01T00:00:00Z") for ci in ("_:x", "_:y")]
        value = graph(*base_nodes(), *docs, *cis)
        o = self.check("order-copies-inner", value, {"_:x": "_:z2", "_:y": "_:z1"})
        self.check("order-copies-outer", value, {"_:a": "_:z2", "_:b": "_:z1"})
        self.assertEqual(o.doc()["creationInfo"]["created"], "2020-01-01T00:00:00Z")


class ForgedClassText(LabelFree):
    """Contract R14 and row G41: the class of a blank node encodes each value, so a literal that
    holds the characters the class text puts between values gives no other node's class."""

    def test_literal_with_separators(self):
        forged = ("a\x1fhttp://www.w3.org/2001/XMLSchema#string\x1f\n>"
                  "https://spdx.org/rdf/3.0.1/terms/Core/comment\x1fL\x1fb")
        cis = ["_:a", "_:b"]
        x = dict(creation("_:a", NS + "SPDXRef-acme"), comment=forged)
        y = dict(creation("_:b", NS + "SPDXRef-acme"), comment=["a", "b"])
        acme = element("Organization", NS + "SPDXRef-acme", ci=cis, name="acme")
        p1 = element("software_Package", NS + "SPDXRef-p1", ci=cis, name="p1",
                     software_downloadLocation="NOASSERTION")
        doc = document(NS, NS + "SPDXRef-p1", ci=cis)
        self.check("forged-class", graph(x, y, acme, doc, p1), {"_:a": "_:t", "_:b": "_:a"})


class IdentifierCollision(Case):
    """D8 and R13 of `docs/development/p1/e4-contract.md`: no two elements and no two license definitions get one identifier. An
    element keeps its natural identifier, and an element whose generated identifier is taken gets the
    hash of its IRI and a counter, with the loss `generated-identifier`."""

    def test_made_identifier_that_is_taken(self):
        other, other_lic = "https://other.example/x", "https://other.example/lic"
        natural, natural_lic = NS + "SPDXRef-" + hash16(other), NS + "LicenseRef-" + hash16(other_lic)
        concluded = []
        for i, (owner, lic, text) in enumerate([(natural, natural_lic, "mkNaturalText"),
                                                (other, other_lic, "mkHashedText")]):
            concluded += [element("expandedlicensing_CustomLicense", lic, simplelicensing_licenseText=text),
                          element("Relationship", NS + f"SPDXRef-h{i}", **{"from": owner},
                                  relationshipType="hasConcludedLicense", to=[lic])]
        value = graph(creation("_:ci", NS + "SPDXRef-acme"),
                      element("Organization", NS + "SPDXRef-acme", name="acme"),
                      element("software_Package", natural, name="natural", software_downloadLocation="NOASSERTION"),
                      element("software_Package", other, name="hashed", software_downloadLocation="NOASSERTION"),
                      *concluded, document(NS, natural, other))
        o = convert("id-collision", value)
        self.assertEqual(o.code, 0, o.stderr)
        self.assertEqual(o.bytes(), convert("id-collision-reordered", reorder(value)).bytes())
        self.assertEqual([l for l in o.losses_other_than_iris() if l[0] == "invalid-output"], [])
        made, made_lic = "SPDXRef-" + hash16(other, "1"), "LicenseRef-" + hash16(other_lic, "1")
        packages = {p["name"]: (p["SPDXID"], p.get("licenseConcluded")) for p in o.doc()["packages"]}
        self.assertEqual(packages, {"natural": ("SPDXRef-" + hash16(other), "LicenseRef-" + hash16(other_lic)),
                                    "hashed": (made, made_lic)})
        texts = {l["licenseId"]: l["extractedText"] for l in o.doc()["hasExtractedLicensingInfos"]}
        self.assertEqual(texts, {"LicenseRef-" + hash16(other_lic): "mkNaturalText", made_lic: "mkHashedText"})
        self.assertIn(("generated-identifier", other, made), o.losses_other_than_iris())


class RangeNumber(Case):
    """D7 and R13 of `docs/development/p1/e4-contract.md`: a snippet is written only with a range that the rule can write. A number
    of a range that is not a literal is `unsupported-property` at the snippet, and a snippet with no
    other range is not written, with the losses of a snippet with no range. The range is also
    `unsupported-property`, as in a written snippet (`docs/development/p1/e4-contract.md` section 19)."""

    def snippet(self, begin):
        f = element("software_File", NS + "SPDXRef-f", name="f",
                    verifiedUsing=[{"type": "Hash", "algorithm": "sha1", "hashValue": "ab" * 20}])
        s = element("software_Snippet", NS + "SPDXRef-s", software_snippetFromFile=NS + "SPDXRef-f",
                    software_byteRange=[{"type": "PositiveIntegerRange", "beginIntegerRange": begin,
                                         "endIntegerRange": 9}])
        return graph(*base_nodes(), f, s, document(NS, NS + "SPDXRef-p1"))

    def test_number_that_is_not_a_literal(self):
        o = convert("range-iri-begin", self.snippet({"@id": "5"}))
        self.assertEqual(o.code, 0, o.stderr)
        self.assertEqual([l for l in o.losses_other_than_iris() if l[0] == "invalid-output"], [])
        self.assertNotIn("snippets", o.doc())
        snippet = [l for l in o.losses_other_than_iris() if l[1] == NS + "SPDXRef-s"]
        self.assertEqual(sorted(snippet), [("unsupported-element", NS + "SPDXRef-s", "no software_byteRange"),
                                           ("unsupported-property", NS + "SPDXRef-s", "software_byteRange 5-9"),
                                           ("unsupported-property", NS + "SPDXRef-s",
                                            "software_byteRange/beginIntegerRange 5")])

    def test_literal_number_is_written(self):
        o = convert("range-literal-begin", self.snippet(5))
        self.assertEqual(o.code, 0, o.stderr)
        self.assertEqual([r["startPointer"]["offset"] for r in o.doc()["snippets"][0]["ranges"]], [5])


class RangeDigits(Case):
    """Contract section 16: a number of a range is a literal of one or more ASCII digits. Any other
    literal is declared as a number that is not a literal is."""

    def test_literal_that_is_not_digits(self):
        for i, (begin, text) in enumerate([("1_0", "1_0"), ("+5", "+5"), ("\u0665", "\u0665")]):
            with self.subTest(begin=begin):
                o = convert(f"range-digits-{i}", RangeNumber.snippet(self, begin))
                self.assertEqual(o.code, 0, o.stderr)
                self.assertNotIn("snippets", o.doc())
                snippet = [l for l in o.losses_other_than_iris() if l[1] == NS + "SPDXRef-s"]
                self.assertEqual(sorted(snippet), [("unsupported-element", NS + "SPDXRef-s", "no software_byteRange"),
                                                   ("unsupported-property", NS + "SPDXRef-s",
                                                    "software_byteRange " + text + "-9"),
                                                   ("unsupported-property", NS + "SPDXRef-s",
                                                    "software_byteRange/beginIntegerRange " + text)])


class RootSbomName(Case):
    """D11 and `docs/development/p1/e4-contract.md` section 16: the name of the root Sbom is no loss only when the output holds
    it as the name of the document."""

    def named(self, doc_name, sbom_name):
        sbom, p1 = NS + "SPDXRef-sbom", NS + "SPDXRef-p1"
        doc = document(NS, sbom)
        doc.update(name=doc_name, element=[sbom, p1])
        return graph(*base_nodes(), doc,
                     element("software_Sbom", sbom, name=sbom_name, rootElement=[p1], element=[p1]))

    def test_name_that_the_document_does_not_hold(self):
        for i, name in enumerate(["NOASSERTION", ""]):
            with self.subTest(name=name):
                o = convert(f"sbom-name-{i}", self.named(name, name))
                self.assertEqual(o.code, 0, o.stderr)
                self.assertEqual(o.doc()["name"], "p1")
                self.assertIn(("unsupported-property", NS + "SPDXRef-sbom", "name " + name), o.losses_other_than_iris())

    def test_name_of_the_document(self):
        o = convert("sbom-name-kept", self.named("d", "d"))
        self.assertEqual(o.code, 0, o.stderr)
        self.assertEqual(o.doc()["name"], "d")
        self.assertEqual(o.losses_other_than_iris(), [])


class UnwrittenRoot(Case):
    """D9 and `docs/development/p1/e4-contract.md` section 16: a member of `rootElement` of the document or of the root Sbom
    that the output does not hold is `unsupported-property` there, and so is a member of `element`
    that is the subject of no triple and no external document lists. The root Sbom and a written root are no loss."""

    GHOST = NS + "SPDXRef-ghost"

    def test_root_of_the_document(self):
        rel = element("Relationship", NS + "SPDXRef-r", **{"from": NS + "SPDXRef-p1"},
                      relationshipType="dependsOn", to=[NS + "SPDXRef-p1"])
        doc_iri = NS + "SPDXRef-DOCUMENT"
        for name, root, nodes, want in [
                ("ghost", self.GHOST, [], {("rootElement", self.GHOST), ("element", self.GHOST)}),
                ("person", NS + "SPDXRef-acme", [], {("rootElement", NS + "SPDXRef-acme")}),
                ("relationship", NS + "SPDXRef-r", [rel], {("rootElement", NS + "SPDXRef-r")})]:
            with self.subTest(root=name):
                o = convert(f"root-{name}", graph(*base_nodes(), *nodes, document(NS, NS + "SPDXRef-p1", root)))
                self.assertEqual(o.code, 0, o.stderr)
                self.assertEqual(o.described(), ["SPDXRef-p1"])
                found = {tuple(d.split(" ", 1)) for k, at, d in o.losses_other_than_iris()
                         if k == "unsupported-property" and at == doc_iri}
                self.assertEqual(found, want)

    def test_root_of_the_sbom(self):
        sbom, p1 = NS + "SPDXRef-sbom", NS + "SPDXRef-p1"
        doc = document(NS, sbom)
        doc["element"] = [sbom, p1]
        value = graph(*base_nodes(), doc,
                      element("software_Sbom", sbom, rootElement=[p1, self.GHOST], element=[p1, NS + "SPDXRef-ghost2"]))
        o = convert("root-sbom", value)
        self.assertEqual(o.code, 0, o.stderr)
        self.assertEqual(o.described(), ["SPDXRef-p1"])
        self.assertEqual(sorted(o.losses_other_than_iris()), [("unsupported-property", sbom, "element " + NS + "SPDXRef-ghost2"),
                                              ("unsupported-property", sbom, "rootElement " + self.GHOST)])

    def test_root_that_a_describes_relationship_writes(self):
        none = "https://spdx.org/rdf/3.0.1/terms/Core/NoneElement"
        doc_iri, p1 = NS + "SPDXRef-DOCUMENT", NS + "SPDXRef-p1"
        rel = element("Relationship", NS + "SPDXRef-r", **{"from": doc_iri}, relationshipType="describes", to=[none])
        for name, nodes, want in [("written", [rel], []),
                                  ("not-written", [], [("unsupported-property", doc_iri, "rootElement " + none)])]:
            with self.subTest(relationship=name):
                o = convert(f"root-none-{name}", graph(*base_nodes(), *nodes, document(NS, p1, none)))
                self.assertEqual(o.code, 0, o.stderr)
                self.assertEqual([l for l in o.losses_other_than_iris() if l[2].startswith("rootElement")], want)

    def test_root_with_its_own_loss(self):
        s = NS + "SPDXRef-s"
        snippet = element("software_Snippet", s, software_snippetFromFile=NS + "SPDXRef-p1")
        o = convert("root-unwritten-snippet", graph(*base_nodes(), snippet, document(NS, NS + "SPDXRef-p1", s)))
        self.assertEqual(o.code, 0, o.stderr)
        self.assertEqual([l for l in o.losses_other_than_iris() if l[2].startswith("rootElement") or l[1] == s],
                         [("unsupported-element", s, "no software_byteRange"),
                          ("unsupported-element", s, "no software_snippetFromFile")])


class DanglingMember(Case):
    """Contract section 16: a blank node that is the subject of no triple, as a
    member of `rootElement` or `element` of the document or of the root Sbom, and any member of
    `import` that is the subject of no triple, is `unsupported-property` there. Its detail holds no label."""

    def test_member_that_no_node_holds(self):
        doc_iri, sbom, p1 = NS + "SPDXRef-DOCUMENT", NS + "SPDXRef-sbom", NS + "SPDXRef-p1"
        for name, in_sbom, prop, value, detail in [
                ("root", False, "rootElement", "_:zz", "rootElement "),
                ("element", False, "element", "_:zz", "element "),
                ("import-blank", False, "import", "_:zz", "import "),
                ("import-iri", False, "import", "https://example.org/no-map", "import https://example.org/no-map"),
                ("sbom-root", True, "rootElement", "_:zz", "rootElement "),
                ("sbom-element", True, "element", "_:zz", "element ")]:
            with self.subTest(member=name):
                doc = document(NS, sbom if in_sbom else p1)
                sbom_node = element("software_Sbom", sbom, rootElement=[p1], element=[p1])
                doc["element"] = [sbom, p1] if in_sbom else [p1]
                holder = sbom_node if in_sbom else doc
                holder[prop] = holder.get(prop, []) + [value]
                o = convert(f"dangling-{name}", graph(*base_nodes(), doc, *([sbom_node] if in_sbom else [])))
                self.assertEqual(o.code, 0, o.stderr)
                self.assertEqual(o.described(), ["SPDXRef-p1"])
                self.assertEqual(o.losses_other_than_iris(), [("unsupported-property", sbom if in_sbom else doc_iri, detail)])


class ExternalDocumentIds(Case):
    """Contract section 16: no two entries of `externalDocumentRefs` share an identifier. The first
    namespace in code point order keeps a prefix that two namespaces hold, the other namespace gets a made
    name, and the prefix it does not get is `unsupported-property` at the document node. A generated name
    that is taken is made again with a counter, as an element identifier is (row G42)."""

    A, B = "https://a.example/docA#", "https://b.example/docB#"

    def other_documents(self, name, prefixes):
        a, b, p1 = self.A, self.B, NS + "SPDXRef-p1"
        doc = document(NS, p1)
        doc["namespaceMap"] = [{"type": "NamespaceMap", "prefix": p, "namespace": ns} for p, ns in prefixes]
        doc["import"] = [{"type": "ExternalMap", "externalSpdxId": a + "SPDXRef-DOCUMENT",
                          "verifiedUsing": [{"type": "Hash", "algorithm": "sha1", "hashValue": "a" * 40}]},
                         {"type": "ExternalMap", "externalSpdxId": b + "SPDXRef-DOCUMENT",
                          "verifiedUsing": [{"type": "Hash", "algorithm": "sha1", "hashValue": "b" * 40}]},
                         {"type": "ExternalMap", "externalSpdxId": a + "SPDXRef-ea"},
                         {"type": "ExternalMap", "externalSpdxId": b + "SPDXRef-eb"}]
        rels = [element("Relationship", NS + f"SPDXRef-r{i}", **{"from": p1}, relationshipType="dependsOn", to=[t])
                for i, t in enumerate([a + "SPDXRef-ea", b + "SPDXRef-eb"])]
        o = convert(name, graph(*base_nodes(), doc, *rels))
        self.assertEqual(o.code, 0, o.stderr)
        return o

    def check(self, o, id_a, id_b, losses):
        d = o.doc()
        self.assertEqual(sorted((r["externalDocumentId"], r["spdxDocument"]) for r in d["externalDocumentRefs"]),
                         sorted([(id_a, self.A[:-1]), (id_b, self.B[:-1])]))
        self.assertEqual(o.related(),
                         sorted([id_a + ":SPDXRef-ea", id_b + ":SPDXRef-eb"]))
        self.assertEqual(o.losses_other_than_iris(), losses)
        made = [s["value"] for s in o.report()["synthesized"]
                if s["location"] == {"kind": "document", "field": "externalDocumentRefs"}]
        self.assertEqual(made, [id_b])

    def test_one_prefix_for_two_namespaces(self):
        o = self.other_documents("ext-dup-prefix", [("DocumentRef-x", self.A), ("DocumentRef-x", self.B)])
        self.check(o, "DocumentRef-x", "DocumentRef-" + hash16(self.B),
                   [("unsupported-property", NS + "SPDXRef-DOCUMENT", "namespaceMap DocumentRef-x " + self.B)])

    def test_prefix_that_equals_a_made_name(self):
        taken = "DocumentRef-" + hash16(self.B)
        o = self.other_documents("ext-prefix-eq-hash", [(taken, self.A)])
        self.check(o, taken, "DocumentRef-" + hash16(self.B, "1"), [])


class ExternalElementIds(Case):
    """Contract section 16: the elements of one external document get identifiers by the rule of
    row G42. An element keeps the identifier it has under its namespace, and an identifier made
    for another element is made again with a counter when one is taken, so two relationships to
    two elements stay two."""

    def test_made_identifier_that_another_element_holds(self):
        a, p1 = "https://a.example/docA#", NS + "SPDXRef-p1"
        odd, holder = a + "SPDXRef-a!b", a + "SPDXRef-" + hash16(a + "SPDXRef-a!b")
        doc = document(NS, p1)
        doc["namespaceMap"] = [{"type": "NamespaceMap", "prefix": "DocumentRef-x", "namespace": a}]
        doc["import"] = [{"type": "ExternalMap", "externalSpdxId": a + "SPDXRef-DOCUMENT",
                          "verifiedUsing": [{"type": "Hash", "algorithm": "sha1", "hashValue": "a" * 40}]},
                         {"type": "ExternalMap", "externalSpdxId": odd},
                         {"type": "ExternalMap", "externalSpdxId": holder}]
        rels = [element("Relationship", NS + f"SPDXRef-r{i}", **{"from": p1}, relationshipType="dependsOn", to=[t])
                for i, t in enumerate([odd, holder])]
        o = convert("ext-element-ids", graph(*base_nodes(), doc, *rels))
        self.assertEqual(o.code, 0, o.stderr)
        made = "SPDXRef-" + hash16(odd, "1")
        self.assertEqual(o.related(),
                         sorted(["DocumentRef-x:" + made, "DocumentRef-x:" + holder[len(a):]]))
        self.assertEqual(o.losses_other_than_iris(), [
            ("generated-identifier", NS + "SPDXRef-r0", made),
            ("unsupported-property", NS + "SPDXRef-DOCUMENT", "import/externalSpdxId " + odd)])

    def test_an_external_identifier_that_no_field_uses_is_a_loss(self):
        doc = document(NS, NS + "SPDXRef-p1")
        used, unused = "https://a.example/docA#SPDXRef-used", "https://a.example/docA#SPDXRef-unused"
        doc["import"] = [{"type": "ExternalMap", "externalSpdxId": i} for i in (used, unused)]
        r = element("Relationship", NS + "SPDXRef-r", **{"from": NS + "SPDXRef-p1"}, relationshipType="dependsOn", to=[used])
        o = convert("ext-unused-id", graph(*base_nodes(), doc, r))
        self.assertEqual([l[2] for l in o.losses_other_than_iris() if l[0] == "unsupported-property"], ["import/externalSpdxId " + unused])


class ReaderLabels(Case):
    """Contract section 16: the JSON-LD reader gives a node object with no `@id` a label that the
    input does not hold, so a label of the input never merges two nodes."""

    def test_label_that_the_reader_would_make(self):
        rich = json.loads((ROOT / "tests" / "convert" / "rich.spdx3.json").read_text())
        outs = [convert(f"reader-label-{i}", v) for i, v in enumerate([rich, relabel(rich, {"_:ci": "_:g0"})])]
        for o in outs:
            self.assertEqual(o.code, 0, o.stderr)
        self.assertEqual(outs[1].bytes(), outs[0].bytes())

    def test_order_of_the_graph(self):
        def pkg(i, year):
            return {"type": "software_Package", "spdxId": NS + "SPDXRef-" + i, "name": i,
                    "software_downloadLocation": "NOASSERTION",
                    "creationInfo": {"type": "CreationInfo", "created": year + "-01-01T00:00:00Z",
                                     "specVersion": "3.0.1", "createdBy": [NS + "SPDXRef-t"]}}
        value = graph(element("SpdxDocument", NS + "SPDXRef-DOCUMENT", "_:g1", name="d", rootElement=[NS + "SPDXRef-a"]),
                      pkg("a", "2020"), pkg("b", "2021"),
                      creation("_:g1", NS + "SPDXRef-t"), element("Tool", NS + "SPDXRef-t", "_:g1", name="t"))
        outs = [convert(f"reader-order-{i}", v) for i, v in enumerate([value, reorder(value)])]
        for o in outs:
            self.assertEqual(o.code, 0, o.stderr)
            self.assertEqual(o.doc()["creationInfo"]["created"], "2026-01-01T00:00:00Z")
        self.assertEqual(outs[1].bytes(), outs[0].bytes())


class TextValue(LabelFree):
    """Row G36 of `docs/development/ambiguities.md`: a field of text takes a literal only. Any other value is
    `unsupported-property` at the owner, and a blank node is then declared by the sweep."""

    def test_values_that_are_not_literals(self):
        p1 = element("software_Package", NS + "SPDXRef-p1", name="p1", software_downloadLocation="NOASSERTION",
                     comment={"@id": "_:hidden"}, summary={"@value": "mkPlainValueObj"},
                     description={"@value": "mkLang", "@language": "fr"},
                     software_packageVersion={"@id": "https://ex.org/v1"},
                     software_copyrightText=["mkCopy", {"@id": "_:hidden"}])
        hidden = {"@id": "_:hidden", "type": "ExternalRef", "locator": "mkHiddenLoc", "comment": "mkHiddenComment"}
        value = graph(*base_nodes()[:2], p1, hidden, document(NS, NS + "SPDXRef-p1"))
        o = self.check("text-values", value, {"_:hidden": "_:relabelled", "_:ci": "_:c2"})
        p = o.doc()["packages"][0]
        for field in ("comment", "summary", "description", "versionInfo"):
            self.assertNotIn(field, p)
        self.assertEqual(p["copyrightText"], "mkCopy")
        at_p1 = sorted((k, d) for k, at, d in o.losses_other_than_iris() if at == NS + "SPDXRef-p1")
        markers = {
            ("unsupported-element", "comment/ExternalRef"): "ExternalRef",
            ("unsupported-element", "description/fr"): "mkLang",
            ("unsupported-element", "summary/mkPlainValueObj"): "mkPlainValueObj",
            ("unsupported-property", "comment"): "mkHiddenLoc",
            ("unsupported-property", "description"): "mkLang",
            ("unsupported-property", "software_copyrightText"): "mkHiddenLoc",
            ("unsupported-property", "software_packageVersion"): "https://ex.org/v1",
            ("unsupported-property", "summary"): "mkPlainValueObj",
        }
        self.assertEqual(sorted((k, d.split(" ")[0]) for k, d in at_p1), sorted(markers))
        for k, d in at_p1:
            self.assertIn(markers[(k, d.split(" ")[0])], d)
            self.assertNotIn("_:", d)

    def test_other_readers(self):
        """A blank node where a date, a checksum, a locator, a version, an expression, a name,
        a comment, or a namespace is expected."""
        x = {"@id": "_:x"}
        ci = creation("_:ci", NS + "SPDXRef-acme", created=[x, "2026-01-01T00:00:00Z"])
        p1 = element("software_Package", NS + "SPDXRef-p1", name="p1", software_downloadLocation=x,
                     software_releaseTime=x, software_packageUrl=x,
                     verifiedUsing=[{"type": "Hash", "algorithm": "sha1", "hashValue": x}],
                     externalRef=[{"type": "ExternalRef", "externalRefType": x, "locator": [x, "mkLoc"]}])
        doc = document(NS, NS + "SPDXRef-p1")
        doc["namespaceMap"] = [{"type": "NamespaceMap", "prefix": "DocumentRef-o", "namespace": x}]
        value = graph(ci, element("Organization", NS + "SPDXRef-acme", name=[x]), p1,
                      element("simplelicensing_LicenseExpression", NS + "SPDXRef-L1",
                              simplelicensing_licenseExpression=x, simplelicensing_licenseListVersion=x),
                      element("Relationship", NS + "SPDXRef-h1", **{"from": NS + "SPDXRef-p1"},
                              relationshipType="hasConcludedLicense", to=[NS + "SPDXRef-L1"]),
                      element("Relationship", NS + "SPDXRef-r1", **{"from": NS + "SPDXRef-p1"},
                              relationshipType="dependsOn", to=[NS + "SPDXRef-p1"], comment=x),
                      {"@id": "_:x", "type": "ExternalRef", "locator": "mkX"},
                      doc)
        o = self.check("other-readers", value, {"_:x": "_:y", "_:ci": "_:c2"})
        d = o.doc()
        p = d["packages"][0]
        for field in ("releaseDate", "checksums", "licenseConcluded", "externalRefs"):
            self.assertNotIn(field, p)
        self.assertEqual(p["downloadLocation"], "NOASSERTION")
        self.assertEqual(d["creationInfo"]["created"], "2026-01-01T00:00:00Z")
        self.assertNotIn("externalDocumentRefs", d)
        self.assertNotIn("comment", d["relationships"][0])
        found = {(pattern, node, detail.split(" ")[0]) for pattern, node, detail in o.losses_other_than_iris()}
        doc_iri, p1_iri = NS + "SPDXRef-DOCUMENT", NS + "SPDXRef-p1"
        for pattern, node, words in [
            ("unsupported-property", p1_iri, {"software_downloadLocation"}),
            ("unsupported-property", p1_iri, {"software_releaseTime"}),
            ("unsupported-property", p1_iri, {"software_packageUrl"}),
            ("unsupported-property", p1_iri, {"verifiedUsing/hashValue"}),
            ("unsupported-property", p1_iri, {"externalRef/externalRefType"}),
            ("unsupported-property", p1_iri, {"externalRef/locator"}),
            ("unsupported-property", NS + "SPDXRef-r1", {"comment"}),
            ("unsupported-property", doc_iri, {"creationInfo/created"}),
            ("unsupported-property", doc_iri, {"namespaceMap", "namespaceMap/namespace"}),
            ("unsupported-element", NS + "SPDXRef-L1", {"simplelicensing_LicenseExpression"}),
            ("unsupported-element", NS + "SPDXRef-acme", {"Organization"}),
        ]:
            self.assertTrue({(pattern, node, w) for w in words} & found, (pattern, node, words, sorted(found)))
        self.assertIn(("document", "creationInfo/creators"),
                      [(s["location"]["kind"], s["location"].get("field")) for s in o.report()["synthesized"]])


class PartlyWrittenRoot(Case):
    """Contract section 17: a root gets no `rootElement` loss for a loss of its own only when that
    loss says that no part of the node is written. A loss about one value of the root does not."""

    def test_relationship_with_one_end_that_no_node_holds(self):
        doc_iri, p1, q, r = NS + "SPDXRef-DOCUMENT", NS + "SPDXRef-p1", NS + "SPDXRef-q", NS + "SPDXRef-r"
        rel = element("Relationship", r, **{"from": p1}, relationshipType="dependsOn",
                      to=[q, "https://nowhere.example/x"])
        doc = document(NS, p1, r)
        doc["element"] = [p1, q, r]
        o = convert("root-partly-written", graph(*base_nodes(), doc, rel, element(
            "software_Package", q, name="q", software_downloadLocation="NOASSERTION")))
        self.assertEqual(o.code, 0, o.stderr)
        self.assertEqual(o.relationships(), [("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-p1"), ("SPDXRef-p1", "DEPENDS_ON", "SPDXRef-q")])
        self.assertEqual(sorted(o.losses_other_than_iris()), [("unsupported-element", r, "to https://nowhere.example/x"),
                                              ("unsupported-property", doc_iri, "rootElement " + r)])


class BlankRoot(LabelFree):
    """Contract section 17: the rule for a root does not ask whether the root is a blank node. A
    blank node that another rule reads keeps the loss of the row, with a detail that holds no label."""

    def converted(self, name, root, *nodes):
        ci = creation("_:ci", NS + "SPDXRef-acme", "_:jane")
        jane = {"type": "Person", "@id": "_:jane", "creationInfo": "_:ci", "name": "Jane"}
        doc = document(NS, NS + "SPDXRef-p1", root)
        doc["element"] = [NS + "SPDXRef-p1"]
        o = self.check(name, graph(ci, *base_nodes()[1:], jane, *nodes, doc),
                       {"_:jane": "_:x", "_:ci": "_:c2", "_:bp": "_:zz"})
        self.assertEqual(o.described(), ["SPDXRef-p1"])
        return o

    def test_creator(self):
        o = self.converted("blank-root-creator", "_:jane")
        self.assertEqual(o.losses_other_than_iris(), [("unsupported-property", NS + "SPDXRef-DOCUMENT", "rootElement Person")])

    def test_creation_information(self):
        o = self.converted("blank-root-creation", "_:ci")
        self.assertEqual(o.losses_other_than_iris(), [("unsupported-property", NS + "SPDXRef-DOCUMENT",
                                       "rootElement 2026-01-01T00:00:00Z Person " + NS + "SPDXRef-acme")])

    def test_blank_node_that_no_rule_reads(self):
        o = self.converted("blank-root-unread", "_:bp", dict(BlankElement.BLANK))
        self.assertEqual(o.losses_other_than_iris(), [("unsupported-element", NS + "SPDXRef-DOCUMENT", "rootElement/software_Package")])


class ElementOfOtherDocument(Case):
    """Contract section 17: a member of `element` that is the subject of no triple is `unsupported-property`, also
    when it is an external element."""

    A = "https://a.example/docA#"

    def test_member_that_no_node_holds(self):
        doc_iri, p1, member = NS + "SPDXRef-DOCUMENT", NS + "SPDXRef-p1", self.A + "SPDXRef-q"
        doc = document(NS, p1)
        doc["element"] = [p1, member]
        doc["namespaceMap"] = [{"type": "NamespaceMap", "prefix": "DocumentRef-x", "namespace": self.A}]
        doc["import"] = [{"type": "ExternalMap", "externalSpdxId": self.A + "SPDXRef-DOCUMENT",
                          "verifiedUsing": [{"type": "Hash", "algorithm": "sha1", "hashValue": "a" * 40}]}]
        o = convert("element-other-document", graph(*base_nodes(), doc))
        self.assertEqual(o.code, 0, o.stderr)
        self.assertEqual(o.doc()["externalDocumentRefs"][0]["externalDocumentId"], "DocumentRef-x")
        self.assertEqual(o.losses_other_than_iris(), [("unsupported-property", doc_iri, "element " + member)])


class LicenseRefOperand(Case):
    """Contract section 17: no identifier made for a custom license equals a `LicenseRef-` operand of an
    expression of the input. The counter of row G42 skips those operands, and an operand that nothing
    defines keeps its entry with the text `NOASSERTION`."""

    CUSTOM = "https://other.example/lic#mine"

    def converted(self, name, operand):
        p, q = NS + "SPDXRef-p", NS + "SPDXRef-q"
        nodes = [element("software_Package", i, name=i[len(NS):], software_downloadLocation="NOASSERTION") for i in (p, q)]
        nodes += [element("expandedlicensing_CustomLicense", self.CUSTOM, simplelicensing_licenseText="mkCustomText"),
                  element("simplelicensing_LicenseExpression", NS + "SPDXRef-le", simplelicensing_licenseExpression=operand),
                  element("Relationship", NS + "SPDXRef-r1", **{"from": p}, relationshipType="hasDeclaredLicense",
                          to=[self.CUSTOM]),
                  element("Relationship", NS + "SPDXRef-r2", **{"from": q}, relationshipType="hasDeclaredLicense",
                          to=[NS + "SPDXRef-le"])]
        o = convert(name, graph(*base_nodes()[:2], *nodes, document(NS, p, q)))
        self.assertEqual(o.code, 0, o.stderr)
        return o

    def check(self, o, custom_id, operand):
        d = o.doc()
        self.assertEqual({x["name"]: x["licenseDeclared"] for x in d["packages"]},
                         {"SPDXRef-p": custom_id, "SPDXRef-q": operand})
        self.assertEqual({x["licenseId"]: x["extractedText"] for x in d["hasExtractedLicensingInfos"]},
                         {custom_id: "mkCustomText", operand: "NOASSERTION"})
        self.assertEqual(o.losses_other_than_iris(), [("generated-identifier", self.CUSTOM, custom_id)])
        self.assertEqual(sorted((s["location"]["field"], s["value"]) for s in o.report()["synthesized"]
                                if s["location"].get("kind") == "license"),
                         [("extractedText", "NOASSERTION"), ("licenseId", operand)])

    def test_operand_that_is_the_made_identifier(self):
        taken = "LicenseRef-" + hash16(self.CUSTOM)
        self.check(self.converted("licref-taken", taken), "LicenseRef-" + hash16(self.CUSTOM, "1"), taken)

    def test_other_operand(self):
        self.check(self.converted("licref-free", "LicenseRef-zzz"), "LicenseRef-" + hash16(self.CUSTOM), "LicenseRef-zzz")


class DocumentRefOperand(Case):
    """Contract section 17: no name made for an external document equals a `DocumentRef-` name that a
    license expression of the input uses. The counter of row G46 skips those names, so an expression
    that names no document of the input keeps the losses it has with any other name."""

    A = "https://a.example/docA#"

    def converted(self, name, operand):
        q, le = NS + "SPDXRef-q", NS + "SPDXRef-le"
        doc = document(NS, q)
        doc["import"] = [{"type": "ExternalMap", "externalSpdxId": self.A + "SPDXRef-DOCUMENT",
                          "verifiedUsing": [{"type": "Hash", "algorithm": "sha1", "hashValue": "a" * 40}]}]
        value = graph(*base_nodes()[:2], doc,
                      element("software_Package", q, name="q", software_downloadLocation="NOASSERTION"),
                      element("simplelicensing_LicenseExpression", le, simplelicensing_licenseExpression=operand),
                      element("Relationship", NS + "SPDXRef-r2", **{"from": q}, relationshipType="hasDeclaredLicense",
                              to=[le]))
        o = convert(name, value)
        self.assertEqual(o.code, 0, o.stderr)
        return o

    def check(self, o, made):
        d = o.doc()
        self.assertEqual([r["externalDocumentId"] for r in d["externalDocumentRefs"]], [made])
        self.assertNotIn("licenseDeclared", d["packages"][0])
        self.assertEqual(sorted(o.losses_other_than_iris()), [("unsupported-element", NS + "SPDXRef-le", "simplelicensing_LicenseExpression"),
                                              ("unsupported-property", NS + "SPDXRef-r2", "to " + NS + "SPDXRef-le")])
        self.assertEqual([s["value"] for s in o.report()["synthesized"]
                          if s["location"] == {"kind": "document", "field": "externalDocumentRefs"}], [made])

    def test_name_that_is_the_made_name(self):
        taken = "DocumentRef-" + hash16(self.A)
        self.check(self.converted("docref-taken", taken + ":LicenseRef-y"), "DocumentRef-" + hash16(self.A, "1"))

    def test_other_name(self):
        self.check(self.converted("docref-free", "DocumentRef-zzz:LicenseRef-y"), "DocumentRef-" + hash16(self.A))


class ExternalMapValues(Case):
    """Contract section 17: a map is read by its first `externalSpdxId` in code point order, and each other
    value is `unsupported-property` at the document node, by the rule for a field that holds one value.
    So is each prefix and each namespace of a `NamespaceMap` after the first."""

    A, B = "https://a.example/docA#", "https://b.example/docB#"

    def test_two_identifiers(self):
        doc_iri, p1 = NS + "SPDXRef-DOCUMENT", NS + "SPDXRef-p1"
        for name, ids in [("in-order", [self.A, self.B]), ("reversed", [self.B, self.A])]:
            with self.subTest(order=name):
                doc = document(NS, p1)
                doc["namespaceMap"] = [{"type": "NamespaceMap", "prefix": "DocumentRef-x", "namespace": self.A}]
                doc["import"] = [{"type": "ExternalMap", "externalSpdxId": [i + "SPDXRef-DOCUMENT" for i in ids],
                                  "verifiedUsing": [{"type": "Hash", "algorithm": "sha1", "hashValue": "a" * 40}]}]
                o = convert(f"map-two-ids-{name}", graph(*base_nodes(), doc))
                self.assertEqual(o.code, 0, o.stderr)
                self.assertEqual([(r["externalDocumentId"], r["spdxDocument"]) for r in o.doc()["externalDocumentRefs"]],
                                 [("DocumentRef-x", self.A[:-1])])
                self.assertEqual(o.losses_other_than_iris(), [("unsupported-property", doc_iri,
                                               "import/externalSpdxId " + self.B + "SPDXRef-DOCUMENT")])

    def test_namespace_map_with_two_values(self):
        doc_iri, p1 = NS + "SPDXRef-DOCUMENT", NS + "SPDXRef-p1"
        for name, entry, detail in [
                ("prefixes", {"prefix": ["DocumentRef-x", "DocumentRef-y"], "namespace": self.A},
                 "namespaceMap/prefix DocumentRef-y"),
                ("namespaces", {"prefix": "DocumentRef-x", "namespace": [self.A, self.B]},
                 "namespaceMap/namespace " + self.B)]:
            with self.subTest(values=name):
                doc = document(NS, p1)
                doc["namespaceMap"] = [dict(entry, type="NamespaceMap")]
                doc["import"] = [{"type": "ExternalMap", "externalSpdxId": self.A + "SPDXRef-DOCUMENT",
                                  "verifiedUsing": [{"type": "Hash", "algorithm": "sha1", "hashValue": "a" * 40}]}]
                o = convert(f"namespace-map-two-{name}", graph(*base_nodes(), doc))
                self.assertEqual(o.code, 0, o.stderr)
                self.assertEqual([(r["externalDocumentId"], r["spdxDocument"]) for r in o.doc()["externalDocumentRefs"]],
                                 [("DocumentRef-x", self.A[:-1])])
                self.assertEqual(o.losses_other_than_iris(), [("unsupported-property", doc_iri, detail)])


class ChildOfOtherClass(Case):
    """Contract section 17: a value of a property that takes a child node is read as that child only
    when it is a node of that class. Any other value is `unsupported-property` at the property, and
    the node it names keeps its own rule and its own losses."""

    def test_root_sbom_that_a_creator_names_as_creation_information(self):
        sbom, p1 = NS + "SPDXRef-sbom", NS + "SPDXRef-p1"
        sbom_losses = [("unsupported-property", sbom, "comment mkSbomComment"),
                       ("unsupported-property", sbom, "name mkSbomName"),
                       ("unsupported-property", sbom,
                        "software_sbomType https://spdx.org/rdf/3.0.1/terms/Software/SbomType/build")]
        for name, ci, want in [
                ("creator", sbom, [("unsupported-property", NS + "SPDXRef-acme", "creationInfo " + sbom)] + sbom_losses),
                ("control", "_:ci", sbom_losses)]:
            with self.subTest(creation=name):
                doc = document(NS, sbom)
                doc["element"] = [sbom, p1]
                nodes = [creation("_:ci", NS + "SPDXRef-acme"), element("Organization", NS + "SPDXRef-acme", ci, name="acme"),
                         base_nodes()[2], doc,
                         element("software_Sbom", sbom, name="mkSbomName", comment="mkSbomComment",
                                 software_sbomType=["build"], rootElement=[p1], element=[p1])]
                o = convert(f"child-sbom-{name}", graph(*nodes))
                self.assertEqual(o.code, 0, o.stderr)
                self.assertEqual(sorted(o.losses_other_than_iris()), sorted(want))

    def test_person_that_a_package_names(self):
        bob, p1 = NS + "SPDXRef-bob", NS + "SPDXRef-p1"
        person = element("Person", bob, name="mkBob", comment="mkBobComment")
        for name, fields, want in [
                ("creation-information", {"creationInfo": bob}, [("unsupported-property", p1, "creationInfo " + bob)]),
                ("verified-using", {"verifiedUsing": [bob]}, [("unsupported-property", p1, "verifiedUsing " + bob)]),
                ("control", {}, [])]:
            with self.subTest(property=name):
                p = dict(base_nodes()[2], **fields)
                o = convert(f"child-person-{name}", graph(*base_nodes()[:2], p, person, document(NS, p1)))
                self.assertEqual(o.code, 0, o.stderr)
                self.assertEqual(sorted(o.losses_other_than_iris()), sorted(want + [("unsupported-element", bob, "Person")]))


class MapWithNoNamespace(Case):
    """Contract section 19: an `ExternalMap` that names no document is one loss, whose detail names its
    first `externalSpdxId` in code point order. Each other `externalSpdxId` is `unsupported-property` at the
    document node, with the detail it has in a map that names a document."""

    B = "https://b.example/docB#SPDXRef-DOCUMENT"

    def converted(self, name, ids):
        doc = document(NS, NS + "SPDXRef-p1")
        doc["import"] = [{"type": "ExternalMap", "externalSpdxId": ids,
                          "verifiedUsing": [{"type": "Hash", "algorithm": "sha1", "hashValue": "a" * 40}]}]
        o = convert(name, graph(*base_nodes(), doc))
        self.assertEqual(o.code, 0, o.stderr)
        return o

    def test_second_identifier(self):
        doc_iri, first = NS + "SPDXRef-DOCUMENT", "https://a.example/x"
        for name, ids in [("in-order", [first, self.B]), ("reversed", [self.B, first])]:
            with self.subTest(order=name):
                o = self.converted(f"map-no-namespace-{name}", ids)
                self.assertNotIn("externalDocumentRefs", o.doc())
                self.assertEqual(sorted(o.losses_other_than_iris()), [
                    ("unsupported-element", doc_iri, "import/verifiedUsing/Hash"),
                    ("unsupported-property", doc_iri, "import " + first),
                    ("unsupported-property", doc_iri, "import/externalSpdxId " + self.B)])

    def test_control_map_with_a_namespace(self):
        o = self.converted("map-no-namespace-control", ["https://a.example/docA#SPDXRef-DOCUMENT", self.B])
        self.assertEqual([r["spdxDocument"] for r in o.doc()["externalDocumentRefs"]], ["https://a.example/docA"])
        self.assertEqual(o.losses_other_than_iris(), [("unsupported-property", NS + "SPDXRef-DOCUMENT",
                                       "import/externalSpdxId " + self.B)])


class UnwrittenSnippetRange(Case):
    """Contract section 19: a snippet that is not written declares, for each value of
    `software_byteRange` and of `software_lineRange` that gives no range, the losses that a written
    snippet declares for that value. The blank node of such a value is a part of the snippet and has
    no loss of its own, and a complete range has no loss."""

    F, S = NS + "SPDXRef-f1", NS + "SPDXRef-s1"
    COMPLETE = {"type": "PositiveIntegerRange", "beginIntegerRange": 1, "endIntegerRange": 2}
    VALUES = [("untyped", {"beginIntegerRange": 4711, "endIntegerRange": 4722}, ["software_byteRange 4711 4722"]),
              ("other-class", {"type": "Hash", "algorithm": "sha1", "hashValue": "4711"},
               ["software_byteRange sha1:4711"]),
              ("not-a-number", {"type": "PositiveIntegerRange", "beginIntegerRange": "+5", "endIntegerRange": 4722},
               ["software_byteRange +5-4722", "software_byteRange/beginIntegerRange +5"]),
              ("one-number", {"type": "PositiveIntegerRange", "endIntegerRange": 4744}, ["software_byteRange -4744"])]

    def converted(self, name, ranges, file=True):
        fields = {"software_byteRange": ranges}
        if file:
            fields["software_snippetFromFile"] = self.F
        f = element("software_File", self.F, name="./f1",
                    verifiedUsing=[{"type": "Hash", "algorithm": "sha1", "hashValue": "a" * 40}])
        o = convert(name, graph(*base_nodes(), f, element("software_Snippet", self.S, **fields),
                                document(NS, NS + "SPDXRef-p1", self.F, self.S)))
        self.assertEqual(o.code, 0, o.stderr)
        return o

    def test_value_that_gives_no_range(self):
        for name, value, details in self.VALUES:
            for case, ranges, file, unwritten in [
                    ("only", [value], True, ["no software_byteRange"]),
                    ("no-file", [value], False, ["no software_byteRange", "no software_snippetFromFile"]),
                    ("beside-complete", [self.COMPLETE, value], False, ["no software_snippetFromFile"])]:
                with self.subTest(value=name, snippet=case):
                    o = self.converted(f"unwritten-range-{name}-{case}", ranges, file)
                    self.assertNotIn("snippets", o.doc())
                    self.assertEqual(sorted(o.losses_other_than_iris()), sorted([("unsupported-property", self.S, d) for d in details] +
                                                                [("unsupported-element", self.S, d) for d in unwritten]))

    def test_control_written_snippet(self):
        for name, value, details in self.VALUES:
            with self.subTest(value=name):
                o = self.converted(f"written-range-{name}", [self.COMPLETE, value])
                self.assertEqual(len(o.doc()["snippets"]), 1)
                self.assertEqual(sorted(l for l in o.losses_other_than_iris() if l[0] == "unsupported-property"),
                                 sorted(("unsupported-property", self.S, d) for d in details))


class ClassThatIsNoIri(Case):
    def test_it_is_a_loss(self):
        package = element("software_Package", NS + "SPDXRef-p1", name="p1")
        package["type"] = ["software_Package", "_:kind", "https://example.org/T"]
        o = convert("class-is-blank", graph(*[package if n.get("spdxId") == NS + "SPDXRef-p1" else n for n in base_nodes()],
                                            {"@id": "_:kind", "comment": "c"}, document(NS, NS + "SPDXRef-p1")))
        self.assertEqual(o.code, 0, o.stderr)
        types = [detail for _, _, detail in o.losses() if detail.startswith("type ")]
        self.assertEqual(sorted(types), ["type c", "type https://example.org/T"])

    def test_a_blank_node_with_no_content(self):
        package = {**element("software_Package", NS + "SPDXRef-p1", name="p1"), "type": ["software_Package", "_:none"]}
        o = convert("class-is-empty", graph(creation("_:ci"), package, document(NS, NS + "SPDXRef-p1")))
        self.assertIn(("unsupported-property", NS + "SPDXRef-p1", "type (a blank node with no content)"), o.losses())


class LicenseOperands(Case):
    def concluded(self, name, *nodes):
        r = element("Relationship", NS + "SPDXRef-r1", relationshipType="hasConcludedLicense", to=["_:l0"], **{"from": NS + "SPDXRef-p1"})
        licenses = [{"@id": f"_:l{i}", "type": f"expandedlicensing_{kind}", **{f"expandedlicensing_{k}": v for k, v in fields.items()}}
                    for i, (kind, fields) in enumerate(nodes)]
        listed = [element("expandedlicensing_ListedLicense", self.LISTED + n, name=n) for n in ("Apache-1.0", "MIT", "Zlib")]
        o = convert(name, graph(*base_nodes(), r, *licenses, *listed, document(NS, NS + "SPDXRef-p1")))
        self.assertEqual(o.code, 0, o.stderr)
        return o.doc()["packages"][0].get("licenseConcluded")

    LISTED = "https://spdx.org/licenses/"

    def test_or_later_needs_one_license(self):
        operator = ("OrLaterOperator", {"subjectLicense": "_:l1"})
        either = lambda *names: ("DisjunctiveLicenseSet", {"member": [self.LISTED + n for n in names]})
        self.assertEqual(self.concluded("later-of-one", operator, either("Apache-1.0")), "Apache-1.0+")
        self.assertIsNone(self.concluded("later-of-two", operator, either("Apache-1.0", "MIT")))

    def test_a_set_of_one_set_has_no_parentheses(self):
        inner = ("DisjunctiveLicenseSet", {"member": [self.LISTED + "Apache-1.0", self.LISTED + "MIT"]})
        self.assertEqual(self.concluded("set-of-one", ("ConjunctiveLicenseSet", {"member": ["_:l1"]}), inner), "Apache-1.0 OR MIT")
        self.assertEqual(self.concluded("set-of-two", ("ConjunctiveLicenseSet", {"member": ["_:l1", self.LISTED + "Zlib"]}), inner),
                         "(Apache-1.0 OR MIT) AND Zlib")


class SecondValue(Case):
    P = NS + "SPDXRef-p1"

    def converted(self, name, *nodes, **package):
        o = convert(name, graph(creation("_:ci"), element("software_Package", self.P, **{"name": "p1", **package}), *nodes))
        self.assertEqual(o.code, 0, o.stderr)
        return o.losses_other_than_iris()

    def test_verification_code(self):
        codes = [{"type": "PackageVerificationCode", "algorithm": "sha1", "hashValue": h * 40} for h in "ab"]
        one, two = (self.converted(f"codes-{n}", document(NS, self.P), verifiedUsing=codes[:n]) for n in (1, 2))
        self.assertEqual(len(two), len(one) + 1)
        self.assertIn("b" * 40, str(sorted(set(two) - set(one))))

    def test_name_of_an_external_map_that_is_not_written(self):
        maps = [{"type": "ExternalMap", "externalSpdxId": ids} for ids in ("first", ["first", "second"])]
        one, two = (self.converted(f"map-{n}", {**document(NS, self.P), "import": [m]}) for n, m in enumerate(maps))
        self.assertNotIn("externalSpdxId", str(one))
        self.assertIn("import/externalSpdxId second", str(two))

    def test_license_relationship_with_no_target(self):
        r = element("Relationship", NS + "SPDXRef-r1", relationshipType="hasConcludedLicense", **{"from": self.P})
        self.assertIn(("unsupported-element", r["spdxId"], "no to"), self.converted("license-no-to", document(NS, self.P), r))

    def test_annotation_of_another_type(self):
        a = element("Annotation", NS + "SPDXRef-a1", annotationType="https://example.org/Kind", subject=self.P, statement="s")
        self.assertIn(("unsupported-element", a["spdxId"], "no annotationType"), self.converted("annotation-type", document(NS, self.P), a))


if __name__ == "__main__":
    unittest.main()
