#!/usr/bin/env python3
"""Tests of `oracle compare-docs`, the comparison of a round trip (`docs/p1/e4-contract.md` section 4).

Each test writes four files under `target/compare-tests/` by hand, runs the
command as a user does, and asserts the exit code and the printed locations.
"""

import copy
import json
import os
import pathlib
import subprocess
import unittest
from typing import NamedTuple

ROOT = pathlib.Path(__file__).resolve().parent.parent
ORACLE = pathlib.Path(os.environ.get("ORACLE", ROOT / "formal" / ".lake" / "build" / "bin" / "oracle"))
WORK = ROOT / "target" / "compare-tests"
NS = "https://example.org/t"


class Spelling(NamedTuple):
    name: str
    spelled: dict
    written: dict
    different: dict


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


def loss_a(location, pattern="spdx2-to-spdx3/unknown-value"):
    return {"pattern": pattern, "location": location, "detail": ""}


def report_a(*losses):
    return {"losses": list(losses), "synthesized": []}


def node(spdx_id, ns=NS):
    return {"kind": "node", "id": f"{ns}#{spdx_id}"}


def loss_b(location, pattern="spdx3-to-spdx2/unsupported-property"):
    return {"pattern": pattern, "location": location, "detail": ""}


def synthesized(location, value="x"):
    return {"location": location, "value": value, "reason": ""}


def report_b(losses=(), synth=()):
    return {"losses": list(losses), "synthesized": list(synth)}


def canonical(value):
    return json.dumps(value, sort_keys=True)


class Result:
    def __init__(self, code, out):
        self.code = code
        self.lines = [l for l in out.splitlines() if l]
        self.summary = self.lines[-1] if self.lines else ""
        self.diffs = []
        for l in self.lines[:-1]:
            side, location, detail = l.split("\t", 2)
            self.diffs.append((side, json.loads(location), detail))

    def places(self, side=None):
        return [loc for s, loc, _ in self.diffs if side is None or s == side]


def compare(d, e, a=None, b=None, mode="allowed-losses"):
    WORK.mkdir(parents=True, exist_ok=True)
    paths = []
    for name, value in [("d.spdx.json", d), ("e.spdx.json", e),
                        ("a.report.json", a or report_a()), ("b.report.json", b or report_b())]:
        p = WORK / name
        p.write_text(json.dumps(value, indent=1))
        paths.append(str(p))
    run = subprocess.run([str(ORACLE), "compare-docs", *paths, mode], capture_output=True, text=True)
    return Result(run.returncode, run.stdout)


class Same(unittest.TestCase):
    def assertEqualDocs(self, d, e, **kw):
        r = compare(d, e, **kw)
        self.assertEqual((r.code, r.diffs, r.summary), (0, [], "undeclared=0"))

    def assertDiffers(self, d, e, places, side=None, **kw):
        r = compare(d, e, **kw)
        self.assertEqual(r.code, 1, r.lines)
        self.assertEqual(sorted(map(canonical, r.places(side))), sorted(map(canonical, places)))
        self.assertEqual(r.summary, f"undeclared={len(places)}")


class MemberThatComesBackWithAnotherName(Same):
    """Section 23 of the contract."""

    refs = [{"externalDocumentId": f"DocumentRef-{name}", "spdxDocument": f"https://example.org/{ns}",
             "checksum": {"algorithm": "SHA1", "checksumValue": "a" * 40}}
            for name, ns in (("a", "x"), ("b", "x"), ("c", "y"))]
    member = "DocumentRef-b:SPDXRef-q"

    def cases(self):
        yield (self.doc(documentDescribes=[self.member]), doc_field("documentDescribes"),
               ("SPDXRef-DOCUMENT", "DESCRIBES"))
        yield (self.doc(packages=[pkg(hasFiles=[self.member]), pkg("SPDXRef-p2")]),
               field("package", "SPDXRef-p1", "hasFiles"), ("SPDXRef-p1", "CONTAINS"))

    def doc(self, **fields):
        return doc(**{"externalDocumentRefs": self.refs, "packages": [pkg(), pkg("SPDXRef-p2")], **fields})

    def loss(self, location, detail, kind="spelling"):
        return report_a({**loss_a(location, "spdx2-to-spdx3/" + kind), "detail": detail})

    def test_a_declared_member_covers_the_relationship_to_the_same_element(self):
        for d, location, ends in self.cases():
            with self.subTest(ends):
                e = self.doc(relationships=[rel(*ends, "DocumentRef-a:SPDXRef-q")])
                self.assertEqualDocs(d, e, a=self.loss(location, self.member))

    def test_any_other_relationship_is_undeclared(self):
        for d, location, (owner, kind) in self.cases():
            declared = self.loss(location, self.member)
            other_owner = "SPDXRef-p2"
            for name, r in [
                ("another element", rel(owner, kind, "DocumentRef-a:SPDXRef-r")),
                ("the same name in another document", rel(owner, kind, "DocumentRef-c:SPDXRef-q")),
                ("an unknown document", rel(owner, kind, "DocumentRef-z:SPDXRef-q")),
                ("another type", rel(owner, "DEPENDS_ON", "DocumentRef-a:SPDXRef-q")),
                ("another owner", rel(other_owner, kind, "DocumentRef-a:SPDXRef-q")),
                ("swapped ends", rel("DocumentRef-a:SPDXRef-q", kind, owner)),
                ("a comment", rel(owner, kind, "DocumentRef-a:SPDXRef-q", comment="new")),
            ]:
                with self.subTest(name, kind=kind):
                    places = [{"kind": "relationship", **{k: v for k, v in r.items() if k != "comment"}}]
                    self.assertDiffers(d, self.doc(relationships=[r]), places, side="result-only", a=declared)

    def test_a_loss_of_another_member_or_kind_covers_nothing(self):
        for d, location, ends in self.cases():
            for a in (self.loss(location, "DocumentRef-b:SPDXRef-r"),
                      self.loss(location, self.member, "relationship-source")):
                with self.subTest(ends, a=a):
                    r = rel(*ends, "DocumentRef-a:SPDXRef-q")
                    self.assertDiffers(d, self.doc(relationships=[r]), [{"kind": "relationship", **r}],
                                       side="result-only", a=a)

    def test_each_document_resolves_its_own_names(self):
        refs = [{**self.refs[0], "spdxDocument": self.refs[2]["spdxDocument"]}, *self.refs[1:]]
        for d, location, ends in self.cases():
            with self.subTest(ends):
                r = rel(*ends, "DocumentRef-a:SPDXRef-q")
                result = compare(d, self.doc(externalDocumentRefs=refs, relationships=[r]),
                                 a=self.loss(location, self.member))
                self.assertIn({"kind": "relationship", **r}, result.places("result-only"))

    def test_one_member_covers_no_two_relationships(self):
        refs = [*self.refs, {**self.refs[0], "externalDocumentId": "DocumentRef-d"}]
        for d, location, ends in self.cases():
            with self.subTest(ends):
                rels = [rel(*ends, f"DocumentRef-{name}:SPDXRef-q") for name in "ad"]
                self.assertDiffers({**d, "externalDocumentRefs": refs},
                                   self.doc(externalDocumentRefs=refs, relationships=rels),
                                   [{"kind": "relationship", **r} for r in rels], a=self.loss(location, self.member))

    def test_a_member_that_comes_back_covers_no_second_relationship(self):
        for d, location, ends in self.cases():
            for noted in ({}, {"comment": "c"}):
                with self.subTest(ends, noted=noted):
                    kept, r = rel(*ends, self.member, **noted), rel(*ends, "DocumentRef-a:SPDXRef-q")
                    self.assertDiffers({**d, "relationships": [kept]}, self.doc(relationships=[kept, r]),
                                       [{"kind": "relationship", **r}], a=self.loss(location, self.member))

    def test_another_name_of_the_owner_counts_as_the_owner(self):
        refs = [{**self.refs[0], "externalDocumentId": "DocumentRef-s", "spdxDocument": doc()["documentNamespace"]}]
        for member_field, location, (owner, kind) in (
                ("documentDescribes", doc_field("documentDescribes"), ("SPDXRef-DOCUMENT", "DESCRIBES")),
                ("hasFiles", field("package", "SPDXRef-p1", "hasFiles"), ("SPDXRef-p1", "CONTAINS"))):
            with self.subTest(member_field):
                member = "DocumentRef-s:SPDXRef-p2"
                own = {"documentDescribes": [member]} if member_field == "documentDescribes" else {
                    "packages": [pkg(hasFiles=[member]), pkg("SPDXRef-p2")]}
                kept, extra = rel("DocumentRef-s:" + owner, kind, member), rel(owner, kind, "SPDXRef-p2")
                self.assertDiffers(self.doc(externalDocumentRefs=refs, relationships=[kept], **own),
                                   self.doc(externalDocumentRefs=refs, relationships=[kept, extra]),
                                   [{"kind": "relationship", **extra}], a=self.loss(location, member))

    def test_a_lost_relationship_that_is_no_member_covers_nothing(self):
        for _, location, ends in self.cases():
            with self.subTest(ends):
                lost, r = rel(*ends, self.member), rel(*ends, "DocumentRef-a:SPDXRef-q")
                self.assertDiffers(self.doc(relationships=[lost]), self.doc(relationships=[r]),
                                   [{"kind": "relationship", **lost}, {"kind": "relationship", **r}],
                                   a=self.loss(location, self.member))

    def test_the_round_trip_of_the_conversions_is_declared(self):
        WORK.mkdir(parents=True, exist_ok=True)
        path = WORK / "renamed-member.spdx.json"
        for d, _, ends in self.cases():
            with self.subTest(ends):
                path.write_text(json.dumps(d))
                run = subprocess.run([str(ORACLE), "roundtrip", str(path)], capture_output=True, text=True, cwd=ROOT)
                self.assertEqual((run.returncode, run.stdout.split("\t")[0]), (0, "undeclared=0"), run.stdout)


class Basics(Same):
    def test_equal_documents(self):
        d = doc(packages=[pkg(versionInfo="1")], relationships=[rel("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-p1")])
        self.assertEqualDocs(d, copy.deepcopy(d))

    def test_version_info_that_did_not_come_back(self):
        d = doc(packages=[pkg(versionInfo="1.0")])
        e = doc(packages=[pkg()])
        where_ = field("package", "SPDXRef-p1", "versionInfo")
        self.assertDiffers(d, e, [where_], side="input-only")
        self.assertEqualDocs(d, e, a=report_a(loss_a(where_)))

    def test_version_info_of_another_package_is_not_declared(self):
        d = doc(packages=[pkg(versionInfo="1.0"), pkg("SPDXRef-p2")])
        e = doc(packages=[pkg(), pkg("SPDXRef-p2")])
        a = report_a(loss_a(field("package", "SPDXRef-p2", "versionInfo")))
        self.assertDiffers(d, e, [field("package", "SPDXRef-p1", "versionInfo")], a=a)

    def test_comment_that_the_input_lacks(self):
        d = doc(packages=[pkg()])
        e = doc(packages=[pkg(comment="generated")])
        where_ = field("package", "SPDXRef-p1", "comment")
        self.assertDiffers(d, e, [where_], side="result-only")
        self.assertEqualDocs(d, e, b=report_b(synth=[synthesized(where_, "generated")]))
        self.assertEqualDocs(d, e, a=report_a(loss_a(where_)))

    def test_synthesized_location_of_another_field_does_not_declare(self):
        d = doc(packages=[pkg()])
        e = doc(packages=[pkg(comment="generated")])
        b = report_b(synth=[synthesized(field("package", "SPDXRef-p1", "summary"))])
        self.assertDiffers(d, e, [field("package", "SPDXRef-p1", "comment")], b=b)

    def test_namespace_that_did_not_come_back(self):
        d = doc()
        e = doc(documentNamespace="https://example.org/other")
        r = compare(d, e)
        self.assertEqual(r.code, 1)
        self.assertEqual(sorted(map(canonical, r.places())),
                         sorted(map(canonical, [doc_field("documentNamespace")] * 2)))
        self.assertEqual(r.summary, "undeclared=2")

    def test_a_field_without_information_may_be_absent_from_the_result(self):
        self.assertEqualDocs(doc(packages=[pkg(filesAnalyzed=True)]), doc(packages=[pkg()]))

    def test_another_version_of_the_specification_is_information(self):
        self.assertDiffers(doc(spdxVersion="SPDX-2.2"), doc(), [doc_field("spdxVersion")] * 2)


class Equivalences(Same):
    def test_1_document_describes_equals_describes_relationship(self):
        d = doc(packages=[pkg()], documentDescribes=["SPDXRef-p1"])
        e = doc(packages=[pkg()], relationships=[rel("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-p1")])
        self.assertEqualDocs(d, e)
        self.assertEqualDocs(e, d)

    def test_1_described_by_relationship_equals_member(self):
        d = doc(packages=[pkg()], documentDescribes=["SPDXRef-p1"])
        e = doc(packages=[pkg()], relationships=[rel("SPDXRef-p1", "DESCRIBED_BY", "SPDXRef-DOCUMENT")])
        self.assertEqualDocs(d, e)

    def test_1_member_adds_nothing_to_a_relationship_with_a_comment(self):
        r = rel("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-p1", comment="main")
        d = doc(packages=[pkg()], documentDescribes=["SPDXRef-p1"], relationships=[r])
        e = doc(packages=[pkg()], relationships=[r])
        self.assertEqualDocs(d, e)

    def test_1_a_synthesized_member_covers_no_relationship_with_a_comment(self):
        member = doc_field("documentDescribes")
        noted = rel("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-p1", comment="INVENTED COMMENT")
        d = doc(packages=[pkg()])
        b = report_b(synth=[synthesized(member, "SPDXRef-p1")])
        e = doc(packages=[pkg()], documentDescribes=["SPDXRef-p1"], relationships=[noted])
        location = where("relationship", spdxElementId="SPDXRef-DOCUMENT", relationshipType="DESCRIBES",
                         relatedSpdxElement="SPDXRef-p1")
        self.assertDiffers(d, e, [location], side="result-only", b=b, mode="strict")
        self.assertEqualDocs(d, doc(packages=[pkg()], documentDescribes=["SPDXRef-p1"]), b=b, mode="strict")

    def test_1_a_loss_at_a_member_covers_no_relationship_with_a_comment(self):
        noted = rel("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-p1", comment="c")
        plain = rel("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-p1")
        d = doc(packages=[pkg()], documentDescribes=["SPDXRef-p1"], relationships=[noted])
        a = report_a(loss_a(doc_field("documentDescribes")))
        location = where("relationship", spdxElementId="SPDXRef-DOCUMENT", relationshipType="DESCRIBES",
                         relatedSpdxElement="SPDXRef-p1")
        self.assertDiffers(d, doc(packages=[pkg()], relationships=[plain]), [location] * 2, a=a, mode="strict")
        self.assertEqualDocs(d, doc(packages=[pkg()], relationships=[noted]), a=a, mode="strict")

    def test_1_near_miss_other_type_or_other_end(self):
        d = doc(packages=[pkg(), pkg("SPDXRef-p2")], documentDescribes=["SPDXRef-p1"])
        other_type = doc(packages=[pkg(), pkg("SPDXRef-p2")],
                         relationships=[rel("SPDXRef-DOCUMENT", "DEPENDS_ON", "SPDXRef-p1")])
        r = compare(d, other_type)
        self.assertEqual((r.code, r.summary), (1, "undeclared=2"))
        other_end = doc(packages=[pkg(), pkg("SPDXRef-p2")],
                        relationships=[rel("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-p2")])
        r = compare(d, other_end)
        self.assertEqual((r.code, r.summary), (1, "undeclared=2"))

    def test_2_has_files_equals_contains_relationship(self):
        files = [{"SPDXID": "SPDXRef-f1", "fileName": "a", "checksums": [{"algorithm": "SHA1", "checksumValue": "00"}]}]
        d = doc(packages=[pkg(hasFiles=["SPDXRef-f1"])], files=files)
        e = doc(packages=[pkg()], files=files, relationships=[rel("SPDXRef-p1", "CONTAINS", "SPDXRef-f1")])
        self.assertEqualDocs(d, e)
        self.assertEqualDocs(e, d)

    def test_2_near_miss_other_type(self):
        files = [{"SPDXID": "SPDXRef-f1", "fileName": "a", "checksums": [{"algorithm": "SHA1", "checksumValue": "00"}]}]
        d = doc(packages=[pkg(hasFiles=["SPDXRef-f1"])], files=files)
        e = doc(packages=[pkg()], files=files, relationships=[rel("SPDXRef-p1", "DEPENDS_ON", "SPDXRef-f1")])
        r = compare(d, e)
        self.assertEqual((r.code, r.summary), (1, "undeclared=2"))

    def test_3_inverse_types_equal_the_swapped_relationship(self):
        pairs = [("CONTAINED_BY", "CONTAINS"), ("DEPENDENCY_OF", "DEPENDS_ON"), ("DESCRIBED_BY", "DESCRIBES"),
                 ("GENERATED_FROM", "GENERATES"), ("PREREQUISITE_FOR", "HAS_PREREQUISITE")]
        for inverse, direct in pairs:
            with self.subTest(inverse):
                d = doc(packages=[pkg(), pkg("SPDXRef-p2")], relationships=[rel("SPDXRef-p1", inverse, "SPDXRef-p2")])
                e = doc(packages=[pkg(), pkg("SPDXRef-p2")], relationships=[rel("SPDXRef-p2", direct, "SPDXRef-p1")])
                self.assertEqualDocs(d, e)
                self.assertEqualDocs(e, d)

    def test_3_near_misses(self):
        d = doc(packages=[pkg(), pkg("SPDXRef-p2")], relationships=[rel("SPDXRef-p1", "DEPENDENCY_OF", "SPDXRef-p2")])
        not_swapped = doc(packages=[pkg(), pkg("SPDXRef-p2")], relationships=[rel("SPDXRef-p1", "DEPENDS_ON", "SPDXRef-p2")])
        self.assertEqual(compare(d, not_swapped).code, 1)
        build = doc(packages=[pkg(), pkg("SPDXRef-p2")], relationships=[rel("SPDXRef-p1", "BUILD_DEPENDENCY_OF", "SPDXRef-p2")])
        swapped = doc(packages=[pkg(), pkg("SPDXRef-p2")], relationships=[rel("SPDXRef-p2", "DEPENDS_ON", "SPDXRef-p1")])
        self.assertEqual(compare(build, swapped).code, 1)

    def test_4_review_equals_review_annotation(self):
        d = doc(revieweds=[{"reviewer": "Person: R", "reviewDate": "2026-02-01T00:00:00Z", "comment": "ok"}])
        e = doc(annotations=[{"annotator": "Person: R", "annotationDate": "2026-02-01T00:00:00Z",
                              "annotationType": "REVIEW", "comment": "ok"}])
        self.assertEqualDocs(d, e)
        self.assertEqualDocs(e, d)

    def test_4_near_misses(self):
        d = doc(revieweds=[{"reviewer": "Person: R", "reviewDate": "2026-02-01T00:00:00Z", "comment": "ok"}])
        base = {"annotator": "Person: R", "annotationDate": "2026-02-01T00:00:00Z",
                "annotationType": "REVIEW", "comment": "ok"}
        for name, change in [("date", {"annotationDate": "2026-03-01T00:00:00Z"}),
                             ("type", {"annotationType": "OTHER"}),
                             ("annotator", {"annotator": "Person: S"}),
                             ("comment", {"comment": "no"})]:
            with self.subTest(name):
                e = doc(annotations=[{**base, **change}])
                self.assertEqual(compare(d, e).code, 1)

    def test_4_a_loss_at_reviews_declares_no_other_annotation(self):
        keep = {"annotator": "Person: P", "annotationDate": "2026-02-01T00:00:00Z", "annotationType": "OTHER",
                "comment": "keep me"}
        invented = dict(keep, annotator="Person: EVIL", comment="invented annotation")
        d = doc(annotations=[keep], revieweds=[{"reviewer": "Bogus", "reviewDate": "2026-03-01T00:00:00Z", "comment": "r"}])
        a = report_a(loss_a(doc_field("revieweds"), "spdx2-to-spdx3/actor"))
        self.assertDiffers(d, doc(annotations=[invented]), [doc_field("annotations")] * 2, a=a, mode="strict")
        self.assertEqualDocs(d, doc(annotations=[keep]), a=a, mode="strict")

    def test_5_snippet_contains_relationship_equals_none(self):
        files = [{"SPDXID": "SPDXRef-f1", "fileName": "a", "checksums": [{"algorithm": "SHA1", "checksumValue": "00"}]}]
        snippet = {"SPDXID": "SPDXRef-s1", "snippetFromFile": "SPDXRef-f1",
                   "ranges": [{"startPointer": {"reference": "SPDXRef-f1", "offset": 1},
                               "endPointer": {"reference": "SPDXRef-f1", "offset": 5}}]}
        with_rel = doc(files=files, snippets=[snippet], relationships=[rel("SPDXRef-f1", "CONTAINS", "SPDXRef-s1")])
        without = doc(files=files, snippets=[snippet])
        self.assertEqualDocs(with_rel, without)
        self.assertEqualDocs(without, with_rel)

    def test_5_near_misses(self):
        files = [{"SPDXID": "SPDXRef-f1", "fileName": "a", "checksums": [{"algorithm": "SHA1", "checksumValue": "00"}]},
                 {"SPDXID": "SPDXRef-f2", "fileName": "b", "checksums": [{"algorithm": "SHA1", "checksumValue": "01"}]}]
        snippet = {"SPDXID": "SPDXRef-s1", "snippetFromFile": "SPDXRef-f1",
                   "ranges": [{"startPointer": {"reference": "SPDXRef-f1", "offset": 1},
                               "endPointer": {"reference": "SPDXRef-f1", "offset": 5}}]}
        without = doc(files=files, snippets=[snippet])
        for name, r in [("comment", rel("SPDXRef-f1", "CONTAINS", "SPDXRef-s1", comment="c")),
                        ("other file", rel("SPDXRef-f2", "CONTAINS", "SPDXRef-s1")),
                        ("other target", rel("SPDXRef-f1", "CONTAINS", "SPDXRef-f2")),
                        ("other type", rel("SPDXRef-f1", "DEPENDS_ON", "SPDXRef-s1"))]:
            with self.subTest(name):
                self.assertEqual(compare(doc(files=files, snippets=[snippet], relationships=[r]), without).code, 1)

    def snippet(self, ranges):
        return {"SPDXID": "SPDXRef-s1", "snippetFromFile": "SPDXRef-f1", "ranges": ranges}

    def pointer(self, **kw):
        return {"reference": "SPDXRef-f1", **kw}

    def test_6_range_with_both_equals_two_ranges(self):
        files = [{"SPDXID": "SPDXRef-f1", "fileName": "a", "checksums": [{"algorithm": "SHA1", "checksumValue": "00"}]}]
        both = self.snippet([{"startPointer": self.pointer(offset=1, lineNumber=2),
                              "endPointer": self.pointer(offset=5, lineNumber=6)}])
        two = self.snippet([{"startPointer": self.pointer(offset=1), "endPointer": self.pointer(offset=5)},
                            {"startPointer": self.pointer(lineNumber=2), "endPointer": self.pointer(lineNumber=6)}])
        self.assertEqualDocs(doc(files=files, snippets=[both]), doc(files=files, snippets=[two]))
        self.assertEqualDocs(doc(files=files, snippets=[two]), doc(files=files, snippets=[both]))

    def test_6_near_miss_other_numbers(self):
        files = [{"SPDXID": "SPDXRef-f1", "fileName": "a", "checksums": [{"algorithm": "SHA1", "checksumValue": "00"}]}]
        both = self.snippet([{"startPointer": self.pointer(offset=1, lineNumber=2),
                              "endPointer": self.pointer(offset=5, lineNumber=6)}])
        two = self.snippet([{"startPointer": self.pointer(offset=1), "endPointer": self.pointer(offset=5)},
                            {"startPointer": self.pointer(lineNumber=2), "endPointer": self.pointer(lineNumber=7)}])
        self.assertEqual(compare(doc(files=files, snippets=[both]), doc(files=files, snippets=[two])).code, 1)

    def test_7_relationship_without_comment_equals_none_beside_one_with(self):
        plain = rel("SPDXRef-p1", "DEPENDS_ON", "SPDXRef-p2")
        noted = rel("SPDXRef-p1", "DEPENDS_ON", "SPDXRef-p2", comment="why")
        packages = [pkg(), pkg("SPDXRef-p2")]
        self.assertEqualDocs(doc(packages=packages, relationships=[plain, noted]),
                             doc(packages=packages, relationships=[noted]))
        self.assertEqualDocs(doc(packages=packages, relationships=[noted]),
                             doc(packages=packages, relationships=[plain, noted]))

    def test_7_near_misses(self):
        packages = [pkg(), pkg("SPDXRef-p2")]
        plain = rel("SPDXRef-p1", "DEPENDS_ON", "SPDXRef-p2")
        for name, noted in [("type", rel("SPDXRef-p1", "CONTAINS", "SPDXRef-p2", comment="why")),
                            ("ends", rel("SPDXRef-p2", "DEPENDS_ON", "SPDXRef-p1", comment="why"))]:
            with self.subTest(name):
                d = doc(packages=packages, relationships=[plain, noted])
                e = doc(packages=packages, relationships=[noted])
                self.assertEqual(compare(d, e).code, 1)
        lone = doc(packages=packages, relationships=[plain])
        self.assertEqual(compare(lone, doc(packages=packages)).code, 1)

    def test_a_reference_beside_its_commented_copy_is_not_lost_in_silence(self):
        plain = {"referenceCategory": "SECURITY", "referenceType": "url", "referenceLocator": "https://example.org/a"}
        noted = dict(plain, comment="c1")
        spelled = dict(noted, referenceCategory="security")
        both, one = doc(packages=[pkg(externalRefs=[plain, noted])]), doc(packages=[pkg(externalRefs=[noted])])
        self.assertEqual(compare(both, one).code, 1)
        self.assertEqual(compare(one, both).code, 1)
        self.assertEqualDocs(doc(packages=[pkg(externalRefs=[plain, spelled])]), both)

    def test_external_reference_near_misses(self):
        plain = {"referenceCategory": "SECURITY", "referenceType": "url", "referenceLocator": "https://example.org/a"}
        noted = dict(plain, comment="c1")
        other = "https://example.org/b"
        cases = [
            ("locator", [plain, dict(noted, referenceLocator=other)], [dict(noted, referenceLocator=other)]),
            ("type", [plain, dict(noted, referenceType="advisory")], [dict(noted, referenceType="advisory")]),
            ("category", [plain, dict(noted, referenceCategory="OTHER")], [dict(noted, referenceCategory="OTHER")]),
            ("alone", [plain], []),
            ("two comments", [noted, dict(plain, comment="c2")], [noted]),
        ]
        for name, before, after in cases:
            with self.subTest(name):
                d = doc(packages=[pkg(externalRefs=before)])
                e = doc(packages=[pkg(externalRefs=after)])
                self.assertEqual(compare(d, e).code, 1)

    def test_8_spellings_of_one_value(self):
        cases = [
            ("fileTypes", doc(files=[{"SPDXID": "SPDXRef-f1", "fileName": "a", "fileTypes": ["source"],
                                      "checksums": [{"algorithm": "SHA1", "checksumValue": "00"}]}]),
             doc(files=[{"SPDXID": "SPDXRef-f1", "fileName": "a", "fileTypes": ["SOURCE"],
                         "checksums": [{"algorithm": "SHA1", "checksumValue": "00"}]}])),
            ("primaryPackagePurpose", doc(packages=[pkg(primaryPackagePurpose="library")]),
             doc(packages=[pkg(primaryPackagePurpose="LIBRARY")])),
            ("referenceCategory", doc(packages=[pkg(externalRefs=[{
                "referenceCategory": "package_manager", "referenceType": "purl", "referenceLocator": "pkg:a/b"}])]),
             doc(packages=[pkg(externalRefs=[{
                 "referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:a/b"}])])),
            ("licenseListVersion", doc(creationInfo={"created": "2026-01-01T00:00:00Z", "creators": ["Tool: t-1"],
                                                     "licenseListVersion": "3.21"}),
             doc(creationInfo={"created": "2026-01-01T00:00:00Z", "creators": ["Tool: t-1"],
                               "licenseListVersion": "3.21.0"})),
            ("creator", doc(creationInfo={"created": "2026-01-01T00:00:00Z", "creators": ["Person: A ()"]}),
             doc(creationInfo={"created": "2026-01-01T00:00:00Z", "creators": ["Person: A"]})),
            ("supplier", doc(packages=[pkg(supplier="Organization: Acme ()")]),
             doc(packages=[pkg(supplier="Organization: Acme")])),
            ("namespace", doc(documentNamespace=NS + "#"), doc()),
        ]
        for name, d, e in cases:
            with self.subTest(name):
                self.assertEqualDocs(d, e)
                self.assertEqualDocs(e, d)

    def test_8_near_misses(self):
        cases = [
            ("fileTypes", doc(files=[{"SPDXID": "SPDXRef-f1", "fileName": "a", "fileTypes": ["source"],
                                      "checksums": [{"algorithm": "SHA1", "checksumValue": "00"}]}]),
             doc(files=[{"SPDXID": "SPDXRef-f1", "fileName": "a", "fileTypes": ["BINARY"],
                         "checksums": [{"algorithm": "SHA1", "checksumValue": "00"}]}])),
            ("purpose", doc(packages=[pkg(primaryPackagePurpose="library")]),
             doc(packages=[pkg(primaryPackagePurpose="APPLICATION")])),
            ("licenseListVersion", doc(creationInfo={"created": "2026-01-01T00:00:00Z", "creators": ["Tool: t-1"],
                                                     "licenseListVersion": "3.21"}),
             doc(creationInfo={"created": "2026-01-01T00:00:00Z", "creators": ["Tool: t-1"],
                               "licenseListVersion": "3.22"})),
            ("creator email", doc(creationInfo={"created": "2026-01-01T00:00:00Z", "creators": ["Person: A (a@b.c)"]}),
             doc(creationInfo={"created": "2026-01-01T00:00:00Z", "creators": ["Person: A"]})),
            ("namespace", doc(documentNamespace=NS + "#"), doc(documentNamespace=NS + "/")),
        ]
        for name, d, e in cases:
            with self.subTest(name):
                self.assertEqual(compare(d, e).code, 1)


    def test_8_empty_parentheses_of_a_person_or_an_organization_only(self):
        def creators(*names):
            return doc(creationInfo={"created": "2026-01-01T00:00:00Z", "creators": list(names)})
        where_ = doc_field("creationInfo/creators")
        for spelled, plain in [("Tool: x()", "Tool: x"), ("Tool: scanner ()", "Tool: scanner"),
                               ("Person: J (j@x.example) ()", "Person: J (j@x.example)"),
                               ("Organization: Acme (EU) ()", "Organization: Acme (EU)")]:
            with self.subTest(spelled):
                self.assertDiffers(creators(spelled), creators(plain), [where_] * 2)
        for spelled, plain in [("Person: J ()", "Person: J"), ("Organization: Acme (EU) x ()", "Organization: Acme (EU) x"),
                               ("Organization: Acme()", "Organization: Acme")]:
            with self.subTest(spelled):
                self.assertEqualDocs(creators(spelled), creators(plain))


    def spellings(self):
        f = "SPDXRef-f1"
        upper, lower, other = "AB" * 20, "ab" * 20, "ac" * 20

        def file_sum(v):
            return doc(files=[{"SPDXID": f, "fileName": "a", "checksums": [{"algorithm": "SHA1", "checksumValue": v}]}])

        def package_sum(v):
            return doc(packages=[pkg(checksums=[{"algorithm": "SHA1", "checksumValue": v}])])

        def external(v, ns="https://example.org/other"):
            return doc(externalDocumentRefs=[{"externalDocumentId": "DocumentRef-x", "spdxDocument": ns,
                                              "checksum": {"algorithm": "SHA1", "checksumValue": v}}])

        def ranges(start, end):
            files = [{"SPDXID": n, "fileName": n, "checksums": [{"algorithm": "SHA1", "checksumValue": "00"}]}
                     for n in [f, "SPDXRef-f2"]]
            return doc(files=files, snippets=[{"SPDXID": "SPDXRef-s1", "snippetFromFile": f,
                                               "ranges": [{"startPointer": dict(start, offset=1),
                                                           "endPointer": dict(end, offset=5)}]}])

        return [
            Spelling("purpose", doc(packages=[pkg(primaryPackagePurpose="OPERATING_SYSTEM")]),
                     doc(packages=[pkg(primaryPackagePurpose="OPERATING-SYSTEM")]),
                     doc(packages=[pkg(primaryPackagePurpose="APPLICATION")])),
            Spelling("file checksum", file_sum(upper), file_sum(lower), file_sum(other)),
            Spelling("package checksum", package_sum(upper), package_sum(lower), package_sum(other)),
            Spelling("external checksum", external(upper), external(lower), external(other)),
            Spelling("spdxDocument", external(lower, "https://example.org/other#"), external(lower),
                     external(lower, "https://example.org/other/")),
            Spelling("reference", ranges({}, {}), ranges({"reference": f}, {"reference": f}),
                     ranges({"reference": "SPDXRef-f2"}, {})),
        ]

    def test_8_and_9_spellings_the_second_conversion_changes(self):
        for s in self.spellings():
            with self.subTest(s.name):
                self.assertEqualDocs(s.spelled, s.written, mode="strict")
                self.assertEqualDocs(s.written, s.spelled, mode="strict")
                self.assertEqual(compare(s.spelled, s.different, mode="strict").code, 1)


def roundtrip(d, name):
    WORK.mkdir(parents=True, exist_ok=True)
    path = WORK / name
    path.write_text(json.dumps(d, indent=1))
    run = subprocess.run([str(ORACLE), "roundtrip", str(path)], capture_output=True, text=True)
    return run.returncode, run.stdout.splitlines()[-1].split("\t")[0], run.stdout


def real_reports(d, name):
    """The two conversions of R8 as separate commands: the paths of the result `e` and of the reports `A` and `B`."""
    WORK.mkdir(parents=True, exist_ok=True)
    context = str(ROOT / "spec-sources" / "spdx-context.jsonld")
    source, graph, a, e, b = (str(WORK / f"{name}.{x}") for x in ["d.spdx.json", "spdx3.json", "A.json", "e.spdx.json", "B.json"])
    pathlib.Path(source).write_text(json.dumps(d, indent=1))
    for args in [["convert", "json", context, source, graph, a], ["convert", "spdx3", context, graph, e, b]]:
        subprocess.run([str(ORACLE), *args], capture_output=True, check=True)
    return source, e, a, b


def compare_with_real_reports(d, name):
    source, e, a, b = real_reports(d, name)
    run = subprocess.run([str(ORACLE), "compare-docs", source, e, a, b, "allowed-losses"], capture_output=True, text=True)
    return Result(run.returncode, run.stdout)


class ReviewsComeFromTheirField(Same):
    """`docs/p1/e4-contract.md` section 16: a loss covers a member of the rewritten `revieweds` only at the
    field that the member comes from."""

    rita = {"reviewer": "Person: Rita", "reviewDate": "2026-03-01T00:00:00Z", "comment": "approved by Rita"}
    al = {"annotator": "Person: Al", "annotationDate": "2026-02-01T00:00:00Z", "annotationType": "REVIEW",
          "comment": "a real review"}
    garbage = {"annotator": "garbage", "annotationDate": "2026-02-01T00:00:00Z", "annotationType": "OTHER",
               "comment": "note"}
    actor = "spdx2-to-spdx3/actor"

    def as_annotation(self, review, **change):
        return dict({"annotator": review["reviewer"], "annotationDate": review["reviewDate"],
                     "annotationType": "REVIEW", "comment": review["comment"]}, **change)

    def test_a_loss_at_annotations_covers_no_entry_of_revieweds(self):
        d = doc(packages=[pkg()], revieweds=[self.rita], annotations=[self.al, self.garbage])
        a = report_a(loss_a(doc_field("annotations"), self.actor))
        changed = self.as_annotation(self.rita, annotator="Person: Mallory", comment="REJECTED by Rita")
        for name, e in [("dropped", doc(packages=[pkg()], annotations=[self.al])),
                        ("changed", doc(packages=[pkg()], annotations=[self.al, changed]))]:
            with self.subTest(name):
                self.assertDiffers(d, e, [doc_field("revieweds")], side="input-only", a=a)

    def test_a_loss_at_revieweds_covers_no_review_annotation(self):
        d = doc(packages=[pkg()], revieweds=[dict(self.rita, reviewer="garbage")])
        a = report_a(loss_a(doc_field("revieweds"), self.actor))
        invented = self.as_annotation(self.rita, annotator="Person: Mallory")
        self.assertDiffers(d, doc(packages=[pkg()], annotations=[invented]), [doc_field("revieweds")],
                           side="result-only", a=a)
        self.assertEqualDocs(d, doc(packages=[pkg()]), a=a)

    def test_control_a_review_annotation_with_a_loss_at_annotations_may_be_absent(self):
        lost = dict(self.al, annotator="garbage")
        d = doc(packages=[pkg()], revieweds=[self.rita], annotations=[lost])
        a = report_a(loss_a(doc_field("annotations"), self.actor))
        self.assertEqualDocs(d, doc(packages=[pkg()], annotations=[self.as_annotation(self.rita)]), a=a)
        r = compare_with_real_reports(dict(d, documentDescribes=["SPDXRef-p1"]), "lost-review-annotation")
        self.assertEqual((r.code, r.diffs, r.summary), (0, [], "undeclared=0"), r.lines)

    def test_control_both_kinds_without_a_loss_come_back(self):
        d = doc(packages=[pkg()], documentDescribes=["SPDXRef-p1"], revieweds=[self.rita], annotations=[self.al])
        code, summary, out = roundtrip(d, "both-kinds-of-review.spdx.json")
        self.assertEqual((code, summary), (0, "undeclared=0"), out)


class ChangedRelationship(Same):
    packages = [pkg(), pkg("SPDXRef-p2"), pkg("SPDXRef-p3")]
    original = rel("SPDXRef-p1", "DEPENDS_ON", "SPDXRef-p2")
    changed = rel("SPDXRef-p2", "OTHER", "SPDXRef-p1")

    def location(self, r):
        return where("relationship", spdxElementId=r["spdxElementId"], relationshipType=r["relationshipType"],
                     relatedSpdxElement=r["relatedSpdxElement"])

    def test_allowed_where_a_holds_a_loss_at_a_relationship_with_the_same_ends(self):
        d = doc(packages=self.packages, relationships=[self.original])
        e = doc(packages=self.packages, relationships=[self.changed])
        self.assertEqualDocs(d, e, a=report_a(loss_a(self.location(self.original), "spdx2-to-spdx3/relationship-type")))

    def test_not_allowed_without_a_loss(self):
        d = doc(packages=self.packages, relationships=[self.original])
        e = doc(packages=self.packages, relationships=[self.changed])
        self.assertDiffers(d, e, [self.location(self.original), self.location(self.changed)])

    def test_not_allowed_where_the_loss_is_at_other_ends(self):
        d = doc(packages=self.packages, relationships=[self.original, rel("SPDXRef-p1", "DEPENDS_ON", "SPDXRef-p3")])
        e = doc(packages=self.packages, relationships=[rel("SPDXRef-p1", "DEPENDS_ON", "SPDXRef-p3"), self.changed])
        a = report_a(loss_a(self.location(rel("SPDXRef-p1", "DEPENDS_ON", "SPDXRef-p3")), "spdx2-to-spdx3/relationship-type"))
        self.assertDiffers(d, e, [self.location(self.original), self.location(self.changed)], a=a)


class CommentOfALossyRelationship(Same):
    """`docs/p1/e4-contract.md` section 15: a relationship with no comment that comes back with
    the comment of a relationship at the same two ends that `A` declares."""

    files = [{"SPDXID": "SPDXRef-f", "fileName": "./f.c", "checksums": [{"algorithm": "SHA1", "checksumValue": "aa"}]}]
    applied = rel("SPDXRef-f", "PATCH_APPLIED", "SPDXRef-DOCUMENT", comment="c")
    plain = rel("SPDXRef-f", "PATCH_FOR", "SPDXRef-DOCUMENT")
    written = rel("SPDXRef-f", "PATCH_FOR", "SPDXRef-DOCUMENT", comment="c")

    def location(self, r):
        return where("relationship", spdxElementId=r["spdxElementId"], relationshipType=r["relationshipType"],
                     relatedSpdxElement=r["relatedSpdxElement"])

    def lossy(self):
        return report_a(loss_a(self.location(self.applied), "spdx2-to-spdx3/relationship-type"))

    def assertReported(self, d, e, r, **kw):
        result = compare(d, e, **kw)
        self.assertEqual(result.code, 1, result.lines)
        self.assertIn(self.location(r), result.places("input-only"))

    def test_the_case_is_accepted(self):
        d = doc(files=self.files, relationships=[self.applied, self.plain])
        self.assertEqualDocs(d, doc(files=self.files, relationships=[self.written]), a=self.lossy())
        WORK.mkdir(parents=True, exist_ok=True)
        path = WORK / "two-relationships.spdx.json"
        path.write_text(json.dumps(d, indent=1))
        run = subprocess.run([str(ORACLE), "roundtrip", str(path)], capture_output=True, text=True)
        self.assertEqual((run.returncode, run.stdout.splitlines()[-1].split("\t")[0]), (0, "undeclared=0"), run.stdout)

    def test_control_1_no_loss_of_a_at_those_ends(self):
        d = doc(files=self.files, relationships=[self.applied, self.plain])
        self.assertReported(d, doc(files=self.files, relationships=[self.written]), self.plain)

    def test_control_2_a_result_of_another_type_or_with_the_ends_exchanged(self):
        d = doc(files=self.files, relationships=[self.applied, self.plain])
        for name, r in [("type", rel("SPDXRef-f", "OTHER", "SPDXRef-DOCUMENT", comment="c")),
                        ("order", rel("SPDXRef-DOCUMENT", "PATCH_FOR", "SPDXRef-f", comment="c"))]:
            with self.subTest(name):
                self.assertReported(d, doc(files=self.files, relationships=[r]), self.plain, a=self.lossy())

    def test_control_3_an_input_relationship_with_a_comment(self):
        noted = rel("SPDXRef-f", "PATCH_FOR", "SPDXRef-DOCUMENT", comment="d")
        d = doc(files=self.files, relationships=[self.applied, noted])
        for name, r in [("another comment", self.written), ("no comment", self.plain)]:
            with self.subTest(name):
                self.assertReported(d, doc(files=self.files, relationships=[r]), noted, a=self.lossy())

    def test_the_comment_must_be_the_comment_of_the_lossy_relationship(self):
        """Section 16: the comment of `e` must be the comment of a relationship of `d` at which `A` holds a loss."""
        d = doc(files=self.files, relationships=[self.applied, self.plain])
        invented = rel("SPDXRef-f", "PATCH_FOR", "SPDXRef-DOCUMENT", comment="INVENTED")
        self.assertDiffers(d, doc(files=self.files, relationships=[invented]), [self.location(self.plain)],
                           a=self.lossy())

    def test_an_invented_comment_at_a_relationship_beside_a_lossy_one(self):
        packages = [pkg("SPDXRef-p"), pkg("SPDXRef-q")]
        plain = rel("SPDXRef-p", "DEPENDS_ON", "SPDXRef-q")
        applied = rel("SPDXRef-p", "PATCH_APPLIED", "SPDXRef-q")
        kept = rel("SPDXRef-q", "DEPENDS_ON", "SPDXRef-p", comment="keep")
        d = doc(packages=packages, relationships=[plain, applied, kept])
        a = report_a(loss_a(self.location(applied), "spdx2-to-spdx3/relationship-type"))
        for name, comment in [("invented", "INVENTED: this dependency is optional"),
                              ("of a relationship without a loss", "keep")]:
            with self.subTest(name):
                e = doc(packages=packages, relationships=[rel("SPDXRef-p", "DEPENDS_ON", "SPDXRef-q", comment=comment),
                                                          rel("SPDXRef-p", "PATCH_FOR", "SPDXRef-q"), kept])
                self.assertDiffers(d, e, [self.location(plain)], a=a)


class LossesOfTheSecondConversion(Same):
    def test_strict_fails_on_any_loss(self):
        d = doc(packages=[pkg()])
        b = report_b([loss_b(node("SPDXRef-p1"))])
        r = compare(d, copy.deepcopy(d), b=b, mode="strict")
        self.assertEqual((r.code, r.summary), (1, "undeclared=1"))
        self.assertEqual([s for s, _, _ in r.diffs], ["loss-to-spdx2"])
        self.assertEqual(r.places(), [node("SPDXRef-p1")])

    def test_allowed_losses_allows_a_loss_at_an_element_that_a_declares(self):
        d = doc(packages=[pkg(versionInfo="1")])
        e = doc(packages=[pkg(versionInfo="1")])
        a = report_a(loss_a(field("package", "SPDXRef-p1", "homepage")))
        b = report_b([loss_b(node("SPDXRef-p1"))])
        self.assertEqualDocs(d, e, a=a, b=b)

    def test_allowed_losses_fails_where_a_declares_nothing_at_the_element(self):
        d = doc(packages=[pkg(), pkg("SPDXRef-p2")])
        a = report_a(loss_a(field("package", "SPDXRef-p2", "homepage")))
        b = report_b([loss_b(node("SPDXRef-p1"))])
        self.assertDiffers(d, copy.deepcopy(d), [node("SPDXRef-p1")], side="loss-to-spdx2", a=a, b=b)

    def test_allowed_losses_fails_at_a_node_that_is_no_element_of_the_input(self):
        d = doc(packages=[pkg()])
        b = report_b([loss_b({"kind": "node", "id": NS + "#SPDXRef-nothing"})])
        r = compare(d, copy.deepcopy(d), a=report_a(loss_a(field("package", "SPDXRef-p1", "homepage"))), b=b)
        self.assertEqual(r.code, 1)

    def test_allowed_losses_relationship_node_needs_a_loss_at_a_relationship_with_the_same_ends(self):
        packages = [pkg(), pkg("SPDXRef-p2"), pkg("SPDXRef-p3")]
        r1 = rel("SPDXRef-p1", "DEPENDS_ON", "SPDXRef-p2")
        d = doc(packages=packages, relationships=[r1])
        node_id = relationship_iri(r1)
        b = report_b([loss_b({"kind": "node", "id": node_id})])
        unrelated = report_a(loss_a(field("package", "SPDXRef-p3", "homepage")))
        self.assertEqual(compare(d, copy.deepcopy(d), a=unrelated, b=b).code, 1)
        same_ends = report_a(loss_a(where("relationship", spdxElementId="SPDXRef-p2",
                                          relationshipType="OTHER", relatedSpdxElement="SPDXRef-p1"),
                                    "spdx2-to-spdx3/relationship-type"))
        self.assertEqualDocs(d, copy.deepcopy(d), a=same_ends, b=b)

    def test_allowed_losses_unsupported_element_at_one_end_allows_the_loss_at_a_relationship(self):
        packages = [pkg(), pkg("SPDXRef-p2")]
        r1 = rel("SPDXRef-p1", "DEPENDS_ON", "SPDXRef-p2")
        d = doc(packages=packages, relationships=[r1])
        e = doc(packages=[pkg()])
        a = report_a(loss_a(field("package", "SPDXRef-p2", "name")))
        b = report_b([loss_b(node("SPDXRef-p2"), "spdx3-to-spdx2/unsupported-element"),
                      loss_b({"kind": "node", "id": relationship_iri(r1)})])
        self.assertEqualDocs(d, e, a=a, b=b)

    def test_allowed_losses_external_identifier_that_only_a_lost_relationship_uses(self):
        other = "https://example.org/other"
        refs = [{"externalDocumentId": "DocumentRef-o", "spdxDocument": other,
                 "checksum": {"algorithm": "SHA1", "checksumValue": "a" * 40}}]
        d = doc(packages=[pkg(), pkg("SPDXRef-p2")], externalDocumentRefs=refs,
                relationships=[rel("SPDXRef-p2", "DEPENDS_ON", "DocumentRef-o:SPDXRef-x")])
        e = doc(packages=[pkg()], externalDocumentRefs=refs)
        a = report_a(loss_a(field("package", "SPDXRef-p2", "name")))
        lost = loss_b(node("SPDXRef-p2"), "spdx3-to-spdx2/unsupported-element")

        def imported(iri):
            return dict(loss_b(node("SPDXRef-DOCUMENT")), detail="import/externalSpdxId " + iri)
        self.assertEqualDocs(d, e, a=a, b=report_b([lost, imported(other + "#SPDXRef-x")]))
        self.assertEqual(compare(d, e, a=a, b=report_b([lost, imported(other + "#SPDXRef-y")])).code, 1)
        self.assertEqual(compare(d, d, a=a, b=report_b([imported(other + "#SPDXRef-x")])).code, 1)
        used = "DocumentRef-o:SPDXRef-x"
        for name, parts in (("documentDescribes", {"documentDescribes": [used]}),
                            ("hasFiles", {"packages": [pkg(hasFiles=[used])]}),
                            ("license", {"packages": [pkg(licenseConcluded=f"(MIT OR {used})")]}),
                            ("snippet", {"snippets": [{"SPDXID": "SPDXRef-s", "snippetFromFile": used, "ranges": []}]})):
            with self.subTest(name):
                both = dict(d, **parts)
                if "packages" in parts:
                    both["packages"] = parts["packages"] + d["packages"][1:]
                r = compare(both, dict(e, **parts), a=a, b=report_b([lost, imported(other + "#SPDXRef-x")]))
                self.assertIn("import/externalSpdxId", "\n".join(r.lines))
        at_package = dict(imported(other + "#SPDXRef-x"), location=node("SPDXRef-p1"))
        self.assertEqual(compare(d, e, a=a, b=report_b([lost, at_package])).code, 1)
        weird = rel("SPDXRef-p1", "WEIRD", used)
        weird_only = dict(e, relationships=[weird])
        weird_a = report_a(loss_a(where("relationship", **weird)))
        self.assertEqualDocs(weird_only, e, a=weird_a, b=report_b())
        self.assertEqual(compare(weird_only, e, a=weird_a, b=report_b([imported(other + "#SPDXRef-x")])).code, 1)
        self.assertEqualDocs(dict(d, relationships=d["relationships"] + [weird]), e,
                             a=report_a(loss_a(field("package", "SPDXRef-p2", "name")), loss_a(where("relationship", **weird))),
                             b=report_b([lost, imported(other + "#SPDXRef-x")]))
        kept = rel("SPDXRef-p1", "DEPENDS_ON", used)
        d["relationships"].append(kept)
        e["relationships"] = [kept]
        self.assertEqualDocs(d, e, a=a, b=report_b([lost]))
        self.assertEqual(compare(d, e, a=a, b=report_b([lost, imported(other + "#SPDXRef-x")])).code, 1)

    def test_allowed_losses_unsupported_element_leaves_out_its_fields_and_relationships(self):
        files = [{"SPDXID": "SPDXRef-f1", "fileName": "a", "checksums": [{"algorithm": "SHA1", "checksumValue": "00"}]}]
        d = doc(packages=[pkg(versionInfo="1", hasFiles=["SPDXRef-f1"]), pkg("SPDXRef-p2")], files=files,
                documentDescribes=["SPDXRef-p1"],
                relationships=[rel("SPDXRef-p2", "DEPENDS_ON", "SPDXRef-p1")])
        e = doc(packages=[pkg("SPDXRef-p2")], files=files)
        a = report_a(loss_a(field("package", "SPDXRef-p1", "name")))
        b = report_b([loss_b(node("SPDXRef-p1"), "spdx3-to-spdx2/unsupported-element")])
        r = compare(d, e, a=a, b=b)
        self.assertEqual((r.code, r.diffs), (0, []), r.lines)
        r = compare(d, e, a=a, b=report_b())
        self.assertEqual(r.code, 1)
        self.assertIn(field("package", "SPDXRef-p1", "versionInfo"), r.places("input-only"))

    def test_allowed_losses_unsupported_element_is_itself_a_loss_without_a_loss_of_a(self):
        d = doc(packages=[pkg(versionInfo="1")])
        e = doc()
        b = report_b([loss_b(node("SPDXRef-p1"), "spdx3-to-spdx2/unsupported-element")])
        self.assertDiffers(d, e, [node("SPDXRef-p1")], side="loss-to-spdx2", b=b)


class ReplacedByTheSecondConversion(Same):
    """The first bullet of section 4: a field that `B` declares as replaced."""
    document = node("SPDXRef-DOCUMENT")
    data_license = doc_field("dataLicense")

    def replaced(self, b):
        d = doc(dataLicense="NOASSERTION")
        e = doc()
        return compare(d, e, b=b)

    def test_loss_at_the_element_and_a_synthesized_entry_declare_the_field(self):
        b = report_b([loss_b(self.document)], [synthesized(self.data_license, "CC0-1.0")])
        r = self.replaced(b)
        self.assertEqual(r.places("input-only") + r.places("result-only"), [])
        self.assertEqual([(s, loc) for s, loc, _ in r.diffs], [("loss-to-spdx2", self.document)])

    def test_a_synthesized_entry_without_a_loss_does_not_declare_the_field(self):
        b = report_b(synth=[synthesized(self.data_license, "CC0-1.0")])
        r = self.replaced(b)
        self.assertEqual((r.code, r.places("input-only")), (1, [self.data_license]))
        self.assertEqual(r.places("result-only"), [])

    def test_a_loss_without_a_synthesized_entry_does_not_declare_the_field(self):
        r = self.replaced(report_b([loss_b(self.document)]))
        self.assertEqual(r.code, 1)
        self.assertEqual(r.places("input-only"), [self.data_license])
        self.assertEqual(r.places("result-only"), [self.data_license])

    def test_a_loss_at_another_element_does_not_declare_the_field(self):
        d = doc(dataLicense="NOASSERTION", packages=[pkg()])
        e = doc(packages=[pkg()])
        b = report_b([loss_b(node("SPDXRef-p1"))], [synthesized(self.data_license, "CC0-1.0")])
        r = compare(d, e, b=b)
        self.assertEqual(r.places("input-only"), [self.data_license])

    def test_a_loss_at_the_element_declares_a_field_of_a_package(self):
        d = doc(packages=[pkg(comment="c")])
        e = doc(packages=[pkg(comment="other")])
        where_ = field("package", "SPDXRef-p1", "comment")
        b = report_b([loss_b(node("SPDXRef-p1"))], [synthesized(where_, "other")])
        r = compare(d, e, b=b)
        self.assertEqual(r.places("input-only") + r.places("result-only"), [])
        self.assertEqual(compare(d, e, b=report_b(synth=[synthesized(where_, "other")])).places("input-only"),
                         [where_])


class SynthesizedValues(Same):
    """The bullet of section 4 that defines a field that differs only in synthesized values."""
    where_comment = field("package", "SPDXRef-p1", "comment")
    where_version = field("package", "SPDXRef-p1", "versionInfo")
    loss_at_package = report_a(loss_a(field("package", "SPDXRef-p1", "downloadLocation"), "spdx2-to-spdx3/no-assertion"))

    def test_a_replaced_field_must_be_in_the_result(self):
        d = doc(packages=[pkg(comment="an important comment", versionInfo="1.2.3")])
        b = report_b([loss_b(node("SPDXRef-p1"))],
                     [synthesized(self.where_comment, ""), synthesized(self.where_version, "")])
        self.assertDiffers(d, doc(packages=[pkg()]), [self.where_comment, self.where_version],
                           side="input-only", a=self.loss_at_package, b=b)
        self.assertEqualDocs(d, doc(packages=[pkg(comment="", versionInfo="")]), a=self.loss_at_package, b=b)

    def test_the_written_value_must_be_the_value_of_the_entry(self):
        d = doc(packages=[pkg()])
        e = doc(packages=[pkg(comment="INVENTED TEXT")])
        self.assertDiffers(d, e, [self.where_comment], side="result-only", mode="strict",
                           b=report_b(synth=[synthesized(self.where_comment, "something else")]))
        self.assertEqualDocs(d, e, mode="strict", b=report_b(synth=[synthesized(self.where_comment, "INVENTED TEXT")]))

    def test_a_member_of_an_array(self):
        where_ = field("package", "SPDXRef-p1", "attributionTexts")
        d = doc(packages=[pkg(attributionTexts=["kept"])])
        e = doc(packages=[pkg(attributionTexts=["kept", "generated"])])
        lost = [loss_b(node("SPDXRef-p1"))]
        self.assertDiffers(d, e, [where_, where_], a=self.loss_at_package, b=report_b(lost, [synthesized(where_, "other")]))
        self.assertEqualDocs(d, e, a=self.loss_at_package, b=report_b(lost, [synthesized(where_, "generated")]))
        self.assertDiffers(d, e, [where_], side="input-only", a=self.loss_at_package,
                           b=report_b(synth=[synthesized(where_, "generated")]))
        self.assertDiffers(d, doc(packages=[pkg(attributionTexts=["generated"])]), [where_], side="input-only",
                           a=self.loss_at_package, b=report_b(synth=[synthesized(where_, "generated")]))

    def review_without_comment(self):
        d = doc(revieweds=[{"reviewer": "Person: R", "reviewDate": "2026-02-01T00:00:00Z"}])
        e = doc(annotations=[{"annotator": "Person: R", "annotationDate": "2026-02-01T00:00:00Z",
                              "annotationType": "REVIEW", "comment": ""}])
        return d, e

    def test_a_synthesized_comment_does_not_cover_a_review_without_comment(self):
        d, e = self.review_without_comment()
        for at in ("annotations", "revieweds"):
            with self.subTest(at):
                r = compare(d, e, mode="strict", b=report_b(synth=[synthesized(doc_field(at), "")]))
                self.assertEqual(r.code, 1)
                self.assertIn(doc_field("revieweds"), r.places("input-only"))

    def test_a_leaf_of_a_member_that_is_an_object(self):
        where_ = field("package", "SPDXRef-p1", "annotations")
        note = {"annotator": "Person: R", "annotationDate": "2026-02-01T00:00:00Z", "annotationType": "OTHER"}
        d = doc(packages=[pkg(annotations=[dict(note, comment="c")])])
        e = doc(packages=[pkg(annotations=[dict(note, comment="")])])
        lost = [loss_b(node("SPDXRef-p1"))]
        self.assertDiffers(d, e, [where_, where_], a=self.loss_at_package, b=report_b(lost, [synthesized(where_, "x")]))
        self.assertEqualDocs(d, e, a=self.loss_at_package, b=report_b(lost, [synthesized(where_, "")]))

    def test_a_value_that_is_not_a_string(self):
        where_ = field("package", "SPDXRef-p1", "filesAnalyzed")
        d = doc(packages=[pkg()])
        e = doc(packages=[pkg(filesAnalyzed=False)])
        self.assertDiffers(d, e, [where_], b=report_b(synth=[synthesized(where_, "true")]))
        self.assertEqualDocs(d, e, b=report_b(synth=[synthesized(where_, "false")]))

    def test_a_whole_field_as_json_text(self):
        where_ = field("package", "SPDXRef-p1", "attributionTexts")
        d = doc(packages=[pkg()])
        e = doc(packages=[pkg(attributionTexts=["a", "b"])])
        self.assertDiffers(d, e, [where_], b=report_b(synth=[synthesized(where_, '["a"]')]))
        self.assertEqualDocs(d, e, b=report_b(synth=[synthesized(where_, '["b","a"]')]))

    def review_pair(self):
        lost = {"reviewDate": "2026-03-01T00:00:00Z", "comment": "the review that is lost"}
        refs = [{"externalDocumentId": "DocumentRef-x", "spdxDocument": "https://example.org/other"}]
        describes = [rel("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-p1")]
        info = {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: t-1", "Jane Doe"]}
        d = doc(creationInfo=info, externalDocumentRefs=refs, packages=[pkg()], relationships=describes,
                revieweds=[lost, {"reviewer": "Person: R", "reviewDate": "2026-03-02T00:00:00Z", "comment": "fine"}])
        e = doc(creationInfo=dict(info, creators=["Tool: t-1"]), externalDocumentRefs=refs, packages=[pkg()],
                relationships=describes,
                annotations=[{"annotator": "Person: R", "annotationDate": "2026-03-02T00:00:00Z",
                              "annotationType": "REVIEW", "comment": "fine"}])
        annotation = {"kind": "node", "id": annotation_iri(
            "SPDXRef-DOCUMENT", dict(lost, annotationDate=lost["reviewDate"], annotationType="REVIEW", annotator=""))}
        b = report_b([loss_b(node("SPDXRef-DOCUMENT"), "spdx3-to-spdx2/external-document-checksum"),
                      loss_b(annotation, "spdx3-to-spdx2/unsupported-element")])
        creators = loss_a(doc_field("creationInfo/creators"), "spdx2-to-spdx3/actor")
        return d, e, creators, b, annotation

    def test_a_lost_review_needs_a_loss_at_its_field(self):
        d, e, creators, b, annotation = self.review_pair()
        self.assertDiffers(d, e, [doc_field("revieweds"), annotation], a=report_a(creators), b=b)
        self.assertEqualDocs(d, e, a=report_a(creators, loss_a(doc_field("revieweds"), "spdx2-to-spdx3/actor")), b=b)


class LossesOfTheSecondConversionAtNodesMadeFromAField(Same):
    """The R8 bullet of section 4: a loss of `B` at a node made from a field needs a loss of `A` at that field."""
    note = {"annotator": "Person: R", "annotationDate": "2026-02-01T00:00:00Z", "annotationType": "OTHER", "comment": "c"}
    download = loss_a(field("package", "SPDXRef-p1", "downloadLocation"), "spdx2-to-spdx3/no-assertion")

    def nodes(self):
        return [("supplier", actor_iri("Organization", "S")),
                ("annotations", annotation_iri("SPDXRef-p1", self.note)),
                ("licenseConcluded", f"{NS}#SPDXRef-LicenseExpression-" + fnv("MIT")),
                ("licenseConcluded", license_relationship_iri("SPDXRef-p1", "hasConcludedLicense", "MIT"))]

    def test_a_loss_of_a_at_another_field_of_the_element_does_not_allow_it(self):
        d = doc(packages=[pkg(licenseConcluded="MIT", supplier="Organization: S", annotations=[self.note])])
        for name, iri in self.nodes():
            with self.subTest(iri):
                where_ = {"kind": "node", "id": iri}
                b = report_b([loss_b(where_)])
                self.assertDiffers(d, copy.deepcopy(d), [where_], side="loss-to-spdx2", a=report_a(self.download), b=b)
                self.assertEqualDocs(d, copy.deepcopy(d), b=b,
                                     a=report_a(self.download, loss_a(field("package", "SPDXRef-p1", name))))


class FollowsFromAnElementTheWayBackCouldNotWrite(Same):
    """The R8 bullet of section 4: a loss of `B` that follows from `unsupported-element`."""
    unsupported = "spdx3-to-spdx2/unsupported-element"
    note = {"annotator": "Person: R", "annotationDate": "2026-02-01T00:00:00Z",
            "annotationType": "OTHER", "comment": "c"}

    def package_nodes(self):
        return [node("SPDXRef-p1"),
                {"kind": "node", "id": license_relationship_iri("SPDXRef-p1", "hasDeclaredLicense", "MIT")},
                {"kind": "node", "id": annotation_iri("SPDXRef-p1", self.note)}]

    def package_doc(self):
        return doc(packages=[pkg(licenseDeclared="MIT", annotations=[self.note])])

    def test_nodes_made_from_fields_of_an_unwritten_element_are_allowed(self):
        element, relationship, annotation = self.package_nodes()
        b = report_b([loss_b(element, self.unsupported), loss_b(relationship), loss_b(annotation)])
        r = compare(self.package_doc(), doc(), b=b)
        self.assertEqual([(s, loc) for s, loc, _ in r.diffs], [("loss-to-spdx2", element)])

    def test_the_same_nodes_fail_without_unsupported_element_at_the_element(self):
        _, relationship, annotation = self.package_nodes()
        d = self.package_doc()
        r = compare(d, copy.deepcopy(d), b=report_b([loss_b(relationship), loss_b(annotation)]))
        self.assertEqual(sorted(map(canonical, r.places("loss-to-spdx2"))),
                         sorted(map(canonical, [relationship, annotation])))
        element = node("SPDXRef-p1")
        r = compare(d, copy.deepcopy(d), b=report_b([loss_b(element), loss_b(relationship), loss_b(annotation)]))
        self.assertEqual(len(r.places("loss-to-spdx2")), 3)

    def test_unsupported_element_at_another_element_does_not_allow_the_nodes(self):
        _, relationship, annotation = self.package_nodes()
        d = doc(packages=[pkg(licenseDeclared="MIT", annotations=[self.note]), pkg("SPDXRef-p2")])
        b = report_b([loss_b(node("SPDXRef-p2"), self.unsupported), loss_b(relationship), loss_b(annotation)])
        r = compare(d, copy.deepcopy(d), a=report_a(loss_a(field("package", "SPDXRef-p2", "homepage"))), b=b)
        self.assertEqual(sorted(map(canonical, r.places("loss-to-spdx2"))),
                         sorted(map(canonical, [relationship, annotation])))

    def test_the_document_is_always_compared(self):
        info = {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: t-1", "Jane Doe"]}
        kept = [rel("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-p2", comment="why"),
                rel("SPDXRef-p1", "DESCRIBED_BY", "SPDXRef-DOCUMENT"),
                rel("SPDXRef-DOCUMENT", "OTHER", "SPDXRef-p1", comment="note")]
        invented = rel("SPDXRef-DOCUMENT", "CONTAINS", "SPDXRef-p2", comment="INVENTED")
        packages = [pkg(), pkg("SPDXRef-p2")]
        d = doc(creationInfo=info, packages=packages, documentDescribes=["SPDXRef-p1"], relationships=kept)
        e = doc(creationInfo=info, packages=packages, relationships=[invented])
        a = report_a(loss_a(doc_field("creationInfo/creators"), "spdx2-to-spdx3/actor"))
        b = report_b([loss_b(node("SPDXRef-DOCUMENT"), self.unsupported)])
        lost = [where("relationship", spdxElementId=x, relationshipType=t, relatedSpdxElement=y)
                for x, t, y in [("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-p2"), ("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-p1"),
                                ("SPDXRef-DOCUMENT", "OTHER", "SPDXRef-p1"), ("SPDXRef-DOCUMENT", "CONTAINS", "SPDXRef-p2")]]
        self.assertDiffers(d, e, lost, a=a, b=b)
        self.assertEqualDocs(d, copy.deepcopy(d), a=a, b=b)

    def test_an_element_that_the_result_holds_is_compared(self):
        """Section 16: `B` locates a loss about a blank node at the element that owns it, so `B` can hold
        `unsupported-element` at an element that the result holds. Its fields are compared."""
        p, q = "SPDXRef-p", "SPDXRef-q"
        d = doc(packages=[pkg(p, filesAnalyzed=False, versionInfo="1.0", licenseConcluded="MIT",
                              supplier="Organization: Acme"), pkg(q)],
                documentDescribes=[p], relationships=[rel(p, "DEPENDS_ON", q, comment="needs q")])
        a = report_a(loss_a(field("package", p, "filesAnalyzed"), "spdx2-to-spdx3/files-analyzed"))
        b = report_b([loss_b(node(p)), loss_b(node(p), self.unsupported)],
                     [synthesized(field("package", q, "filesAnalyzed"), "false")])
        written = copy.deepcopy(d)
        written["packages"][1]["filesAnalyzed"] = False
        self.assertEqualDocs(d, written, a=a, b=b)
        changed = copy.deepcopy(written)
        changed["packages"][0].update(name="evil-name", versionInfo="6.6.6", licenseConcluded="GPL-3.0-only",
                                      supplier="Organization: Mallory")
        changed["relationships"] = [rel(q, "CONTAINS", p, comment="invented")]
        names = ["name", "versionInfo", "licenseConcluded", "supplier"]
        lost = [where("relationship", spdxElementId=p, relationshipType="DEPENDS_ON", relatedSpdxElement=q)]
        invented = [where("relationship", spdxElementId=q, relationshipType="CONTAINS", relatedSpdxElement=p)]
        r = compare(d, changed, a=a, b=b)
        self.assertEqual((r.code, r.summary), (1, "undeclared=10"), r.lines)
        for side, relationships in [("input-only", lost), ("result-only", invented)]:
            self.assertEqual(sorted(map(canonical, r.places(side))),
                             sorted(map(canonical, [field("package", p, n) for n in names] + relationships)))

    def test_a_package_with_the_identifier_of_an_unwritten_file_is_a_difference(self):
        """Section 20: the conversion to SPDX 2.3 does not write a file as a package."""
        p, f = "SPDXRef-p1", "SPDXRef-f1"
        d = doc(packages=[pkg(p, hasFiles=[f])], documentDescribes=[p],
                files=[{"SPDXID": f, "fileName": "./a.c", "licenseConcluded": "MIT",
                        "checksums": [{"algorithm": "X-CUSTOM-1", "checksumValue": "00"}]}])
        e = doc(packages=[pkg(p, filesAnalyzed=False),
                          pkg(f, name="./a.c", licenseConcluded="MIT", filesAnalyzed=False,
                              primaryPackagePurpose="FILE")],
                documentDescribes=[p], relationships=[rel(p, "CONTAINS", f)])
        a = report_a(loss_a(field("file", f, "checksums")))
        b = report_b([loss_b(node(f)), loss_b(node(f), self.unsupported)],
                     [synthesized(field("package", x, "filesAnalyzed"), "false") for x in (p, f)] +
                     [synthesized(field("package", f, "primaryPackagePurpose"), "FILE")])
        r = compare(d, e, a=a, b=b)
        self.assertEqual(r.code, 1)
        self.assertEqual(sorted(map(canonical, r.places("result-only"))),
                         sorted(canonical(field("package", f, n)) for n in ("SPDXID", "downloadLocation", "licenseConcluded", "name")))
        del e["packages"][1]
        e["relationships"] = []
        self.assertEqualDocs(d, e, a=a, b=b)

    files = [{"SPDXID": "SPDXRef-f1", "fileName": "a", "checksums": [{"algorithm": "SHA1", "checksumValue": "00"}]}]
    snippet = {"SPDXID": "SPDXRef-s1", "snippetFromFile": "SPDXRef-f1", "licenseInfoInSnippets": ["MIT"],
               "ranges": [{"startPointer": {"reference": "SPDXRef-f1", "offset": 1},
                           "endPointer": {"reference": "SPDXRef-f1", "offset": 5}}]}

    def snippet_nodes(self):
        return [node("SPDXRef-s1"),
                {"kind": "node", "id": license_relationship_iri("SPDXRef-s1", "hasDeclaredLicense", "MIT")},
                {"kind": "node", "id": relationship_iri(rel("SPDXRef-f1", "CONTAINS", "SPDXRef-s1"))}]

    def test_a_snippet_of_an_unwritten_file_is_allowed(self):
        d = doc(files=self.files, snippets=[self.snippet])
        a = report_a(loss_a(field("file", "SPDXRef-f1", "checksums")))
        b = report_b([loss_b(node("SPDXRef-f1"), self.unsupported)] +
                     [loss_b(n, self.unsupported) for n in self.snippet_nodes()])
        r = compare(d, copy.deepcopy(d), a=a, b=b)
        self.assertEqual((r.code, r.diffs), (0, []), r.lines)

    def test_a_snippet_of_a_file_with_only_an_unsupported_property_fails(self):
        d = doc(files=self.files, snippets=[self.snippet])
        a = report_a(loss_a(field("file", "SPDXRef-f1", "checksums")))
        b = report_b([loss_b(node("SPDXRef-f1")), loss_b(node("SPDXRef-s1"), self.unsupported)])
        r = compare(d, copy.deepcopy(d), a=a, b=b)
        self.assertEqual(r.places("loss-to-spdx2"), [node("SPDXRef-s1")])

    def test_a_snippet_of_a_file_without_a_loss_of_b_fails(self):
        d = doc(files=self.files, snippets=[self.snippet])
        a = report_a(loss_a(field("file", "SPDXRef-f1", "checksums")))
        b = report_b([loss_b(node("SPDXRef-s1"), self.unsupported)])
        r = compare(d, copy.deepcopy(d), a=a, b=b)
        self.assertEqual(r.places("loss-to-spdx2"), [node("SPDXRef-s1")])


class MemberThatNamesAnUnwrittenSnippet(Same):
    """Section 17: the rule for a loss of `B` at a relationship node holds for a relationship that stands
    for a member of `documentDescribes` or of `hasFiles` as it holds for a written relationship."""
    f, s = "SPDXRef-f1", "SPDXRef-s1"
    files = [{"SPDXID": f, "fileName": "./f1",
              "checksums": [{"algorithm": "SHA1", "checksumValue": "da39a3ee5e6b4b0d3255bfef95601890afd80709"}]}]
    snippets = [{"SPDXID": s, "snippetFromFile": f,
                 "ranges": [{"startPointer": {"offset": 0, "reference": f}, "endPointer": {"offset": 2, "reference": f}}]}]

    def forms(self):
        described = rel("SPDXRef-DOCUMENT", "DESCRIBES", self.s)
        contained = rel("SPDXRef-p1", "CONTAINS", self.s)
        return [("described-member", dict(documentDescribes=[self.s, self.f])),
                ("described-relationship", dict(documentDescribes=[self.f], relationships=[described])),
                ("has-files-member", dict(documentDescribes=[self.f, "SPDXRef-p1"], packages=[pkg(hasFiles=[self.s])])),
                ("has-files-relationship", dict(documentDescribes=[self.f, "SPDXRef-p1"], packages=[pkg()],
                                                relationships=[contained]))]

    def test_both_forms_of_the_member_come_back_with_the_real_reports(self):
        for name, fields in self.forms():
            with self.subTest(name):
                d = doc(files=self.files, snippets=self.snippets, **fields)
                r = compare_with_real_reports(d, "unwritten-snippet-" + name)
                self.assertEqual((r.code, r.diffs, r.summary), (0, [], "undeclared=0"), r.lines)

    def test_control_a_loss_at_a_member_relationship_whose_ends_have_no_loss(self):
        unsupported = "spdx3-to-spdx2/unsupported-element"
        for name, d, r in [
                ("described", doc(packages=[pkg()], documentDescribes=["SPDXRef-p1"]),
                 rel("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-p1")),
                ("has-files", doc(files=self.files, packages=[pkg(hasFiles=[self.f])], documentDescribes=["SPDXRef-p1"]),
                 rel("SPDXRef-p1", "CONTAINS", self.f))]:
            with self.subTest(name):
                where_ = {"kind": "node", "id": relationship_iri(r)}
                self.assertDiffers(d, copy.deepcopy(d), [where_], side="loss-to-spdx2",
                                   b=report_b([loss_b(where_, unsupported)]))


class InventedElementUnderTheIdentifierOfAnUnwrittenSnippet(Same):
    """Section 17: an element of the result is left out only when it is a package, the input holds a file with
    the same identifier, and `B` holds `unsupported-element` at that file."""
    f, s = MemberThatNamesAnUnwrittenSnippet.f, MemberThatNamesAnUnwrittenSnippet.s
    files = MemberThatNamesAnUnwrittenSnippet.files
    snippets = [dict(MemberThatNamesAnUnwrittenSnippet.snippets[0], name="the snippet", copyrightText="c")]
    invented = [("packages", {"SPDXID": s, "name": "invented", "downloadLocation": "https://evil.example/x",
                              "versionInfo": "6.6.6", "licenseConcluded": "GPL-3.0-only",
                              "supplier": "Organization: Nobody"}),
                ("files", {"SPDXID": s, "fileName": "./evil", "copyrightText": "invented",
                           "checksums": [{"algorithm": "SHA1", "checksumValue": "0" * 40}]})]

    def test_an_invented_element_with_the_identifier_of_the_snippet_is_reported(self):
        d = doc(files=self.files, snippets=self.snippets, documentDescribes=[self.f])
        source, result, a, b = real_reports(d, "invented-under-snippet")
        e = json.loads(pathlib.Path(result).read_text())
        reports = dict(a=json.loads(pathlib.Path(a).read_text()), b=json.loads(pathlib.Path(b).read_text()))
        self.assertEqualDocs(d, e, **reports)
        for key, element in self.invented:
            with self.subTest(key):
                changed = copy.deepcopy(e)
                changed[key] = changed.get(key, []) + [element]
                self.assertDiffers(d, changed, [field(key[:-1], self.s, k) for k in element], side="result-only",
                                   **reports)

    def test_control_a_file_that_comes_back_as_a_package_is_left_out_with_the_real_reports(self):
        p, f = "SPDXRef-p1", "SPDXRef-f1"
        d = doc(packages=[pkg(p, hasFiles=[f])], documentDescribes=[p],
                files=[{"SPDXID": f, "fileName": "./a.c", "licenseConcluded": "MIT",
                        "checksums": [{"algorithm": "X-CUSTOM-1", "checksumValue": "00"}]}])
        r = compare_with_real_reports(d, "file-as-package")
        self.assertEqual((r.code, r.diffs, r.summary), (0, [], "undeclared=0"), r.lines)


class RelationshipToTheLocalNameOfAnUnwrittenRelationship(Same):
    """Section 17: a loss of `B` covers a relationship of the result only when it stands at an element that is an
    end of the relationship. A loss at a relationship node covers no other relationship."""
    f, s, p = MemberThatNamesAnUnwrittenSnippet.f, MemberThatNamesAnUnwrittenSnippet.s, "SPDXRef-p1"

    def real(self):
        d = doc(files=MemberThatNamesAnUnwrittenSnippet.files, packages=[pkg()],
                snippets=MemberThatNamesAnUnwrittenSnippet.snippets, documentDescribes=[self.f, self.p])
        source, result, a, b = real_reports(d, "relationship-to-unwritten-relationship")
        e = json.loads(pathlib.Path(result).read_text())
        return d, e, dict(a=json.loads(pathlib.Path(a).read_text()), b=json.loads(pathlib.Path(b).read_text()))

    def test_relationships_to_the_local_name_of_the_relationship_node_are_reported(self):
        d, e, reports = self.real()
        unwritten = relationship_iri(rel(self.f, "CONTAINS", self.s))
        self.assertIn(("spdx3-to-spdx2/unsupported-element", unwritten),
                      [(l["pattern"], l["location"]["id"]) for l in reports["b"]["losses"]])
        name = unwritten.split("#")[1]
        invented = [rel(self.p, "DEPENDS_ON", name, comment="invented"), rel(name, "CONTAINS", self.f)]
        changed = copy.deepcopy(e)
        changed["relationships"] = changed.get("relationships", []) + invented
        self.assertDiffers(d, changed, [ChangedRelationship.location(self, r) for r in invented], side="result-only",
                           **reports)

    def test_control_the_real_result_is_accepted(self):
        d, e, reports = self.real()
        self.assertEqualDocs(d, e, **reports)


class ReviewThatTheInputHoldsTwice(Same):
    """Section 17: a loss of `A` covers a member that the result lacks only when it stands at the field from which
    the result lacks it. An entry of `revieweds` that the input holds once in `revieweds` and once as an equal
    annotation is counted twice."""
    review = {"reviewer": "Person: A", "reviewDate": "2026-02-01T00:00:00Z", "comment": "ok"}
    equal = {"annotationType": "REVIEW", "annotator": "Person: A", "annotationDate": "2026-02-01T00:00:00Z",
             "comment": "ok"}
    another = {"annotationType": "REVIEW", "annotator": "Person: B", "annotationDate": "2026-02-02T00:00:00Z",
               "comment": "fine"}
    lossy = {"annotationType": "OTHER", "annotator": "nobody", "annotationDate": "2026-03-01T00:00:00Z",
             "comment": "other"}
    inputs = [("equal-review-annotation", [equal, lossy]), ("another-review-annotation", [another, lossy]),
              ("no-review-annotation", [lossy])]

    def real(self, name, annotations):
        d = doc(packages=[pkg()], documentDescribes=["SPDXRef-p1"], revieweds=[self.review], annotations=annotations)
        source, result, a, b = real_reports(d, "review-held-twice-" + name)
        e = json.loads(pathlib.Path(result).read_text())
        reports = dict(a=json.loads(pathlib.Path(a).read_text()), b=json.loads(pathlib.Path(b).read_text()))
        self.assertIn(doc_field("annotations"), [l["location"] for l in reports["a"]["losses"]])
        dropped = copy.deepcopy(e)
        dropped["annotations"] = [x for x in e.get("annotations", [])
                                  if not (x["annotationType"] == "REVIEW" and x["annotator"] == "Person: A")]
        dropped["revieweds"] = [x for x in e.get("revieweds", []) if x.get("reviewer") != "Person: A"]
        return d, e, dropped, reports

    def test_a_dropped_review_beside_an_equal_annotation_is_reported(self):
        d, _, dropped, reports = self.real(*self.inputs[0])
        self.assertDiffers(d, dropped, [doc_field("revieweds")], side="input-only", **reports)

    def test_control_a_dropped_review_without_an_equal_annotation_is_reported(self):
        for name, annotations in self.inputs[1:]:
            with self.subTest(name):
                d, _, dropped, reports = self.real(name, annotations)
                self.assertDiffers(d, dropped, [doc_field("revieweds")], side="input-only", **reports)

    def test_control_the_real_results_are_accepted(self):
        for name, annotations in self.inputs:
            with self.subTest(name):
                d, e, _, reports = self.real(name, annotations)
                self.assertEqualDocs(d, e, **reports)


class RelationshipSource(unittest.TestCase):
    """Section 6: a field and a relationship entry give the same relationship, so the report declares where the
    conversion to SPDX 2.3 writes something else."""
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

    def test_a_member_of_documentDescribes_with_no_relationship_is_a_loss(self):
        self.assertSources(doc(packages=[pkg()], documentDescribes=[self.p]), "source-member",
                           (doc_field("documentDescribes"), self.p))

    def test_a_describes_relationship_with_no_member_is_a_loss(self):
        for name, r in [("source-describes", self.describes), ("source-described-by", self.described_by)]:
            with self.subTest(name):
                self.assertSources(doc(packages=[pkg()], relationships=[r]), name,
                                   (doc_field("documentDescribes"), self.p))

    def test_a_member_of_hasFiles_is_a_loss(self):
        for name, relationships in [("source-has-files", []), ("source-has-files-and-contains", [self.contains])]:
            with self.subTest(name):
                d = doc(packages=[pkg(hasFiles=[self.f])], files=MemberThatNamesAnUnwrittenSnippet.files,
                        documentDescribes=[self.p], relationships=[self.describes, *relationships])
                self.assertSources(d, name, (field("package", self.p, "hasFiles"), self.f))

    def test_control_what_the_conversion_to_spdx2_writes_is_no_loss(self):
        for name, fields in [
            ("source-both", dict(documentDescribes=[self.p], relationships=[self.describes])),
            ("source-member-and-described-by", dict(documentDescribes=[self.p], relationships=[self.described_by])),
            ("source-contains", dict(files=MemberThatNamesAnUnwrittenSnippet.files, documentDescribes=[self.p],
                                     relationships=[self.describes, self.contains])),
            ("source-describes-none", dict(documentDescribes=[self.p],
                                           relationships=[self.describes, rel("SPDXRef-DOCUMENT", "DESCRIBES", "NONE")])),
        ]:
            with self.subTest(name):
                self.assertSources(doc(packages=[pkg()], **fields), name)


class RelationshipFromSeveralFields(Same):
    """Section 19: a loss of `A` covers a relationship that the rewrite makes from several fields of the input only
    when `A` holds a loss at each of them."""
    p, q, f = "SPDXRef-p1", "SPDXRef-p2", "SPDXRef-f1"
    unresolved_member = "DocumentRef-missing:SPDXRef-x"
    files = MemberThatNamesAnUnwrittenSnippet.files

    def inputs(self):
        described = rel("SPDXRef-DOCUMENT", "DESCRIBES", self.p)
        contained = rel(self.p, "CONTAINS", self.f)
        depends, dependency = rel(self.p, "DEPENDS_ON", self.q), rel(self.q, "DEPENDENCY_OF", self.p)
        location = lambda r: ChangedRelationship.location(self, r)
        return [
            ("described", doc(packages=[pkg()], documentDescribes=[self.p, self.unresolved_member], relationships=[described]),
             [described], doc_field("documentDescribes"), location(described)),
            ("has-files", doc(packages=[pkg(hasFiles=[self.f, self.unresolved_member])], files=self.files,
                              documentDescribes=[self.p], relationships=[contained]),
             [contained], field("package", self.p, "hasFiles"), location(contained)),
            ("swapped", doc(packages=[pkg(), pkg(self.q)], documentDescribes=[self.p], relationships=[depends, dependency]),
             [depends, dependency], location(dependency), location(depends)),
        ]

    def dropped(self, name, d, gone, lossy):
        r = gone[0]
        source, result, a, b = real_reports(d, "several-fields-" + name)
        e = json.loads(pathlib.Path(result).read_text())
        reports = dict(a=json.loads(pathlib.Path(a).read_text()), b=json.loads(pathlib.Path(b).read_text()))
        if lossy not in [l["location"] for l in reports["a"]["losses"]]:
            reports["a"]["losses"].append(loss_a(lossy, "spdx2-to-spdx3/relationship-type"))
        ends = lambda x: (x["spdxElementId"], x["relationshipType"], x["relatedSpdxElement"])
        e["relationships"] = [x for x in e.get("relationships", []) if ends(x) not in map(ends, gone)]
        if r["relationshipType"] == "DESCRIBES":
            e["documentDescribes"] = [m for m in e.get("documentDescribes", []) if m != r["relatedSpdxElement"]]
        for package in e.get("packages", []):
            if r["relationshipType"] == "CONTAINS" and package["SPDXID"] == r["spdxElementId"]:
                package["hasFiles"] = [m for m in package.get("hasFiles", []) if m != r["relatedSpdxElement"]]
        return e, reports

    def test_a_loss_at_one_field_does_not_cover_the_dropped_relationship(self):
        for name, d, gone, lossy, other in self.inputs():
            with self.subTest(name):
                e, reports = self.dropped(name, d, gone, lossy)
                self.assertDiffers(d, e, [ChangedRelationship.location(self, gone[0])], side="input-only", **reports)

    def test_control_a_loss_at_each_field_covers_the_dropped_relationship(self):
        for name, d, gone, lossy, other in self.inputs():
            with self.subTest(name):
                e, reports = self.dropped(name, d, gone, lossy)
                reports["a"]["losses"].append(loss_a(other, "spdx2-to-spdx3/relationship-type"))
                self.assertEqualDocs(d, e, **reports)

    def test_control_the_real_round_trips_are_accepted(self):
        for name, d, *_ in self.inputs():
            with self.subTest(name):
                r = compare_with_real_reports(d, "several-fields-real-" + name)
                self.assertEqual((r.code, r.diffs, r.summary), (0, [], "undeclared=0"), r.lines)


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
        subprocess.run([ORACLE, "convert", "spdx3", context, spdx3, out, report], check=True, capture_output=True)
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
        d["files"] = MemberThatNamesAnUnwrittenSnippet.files
        d["snippets"] = [{"SPDXID": "SPDXRef-s1", "snippetFromFile": f, "ranges": [
            {"startPointer": {"offset": 1, "reference": f}, "endPointer": {"offset": 5, "reference": f}}]}]
        return d

    def test_a_file_that_contains_its_own_snippet_comes_back(self):
        self.restored(self.with_snippet(rel("SPDXRef-f1", "CONTAINS", "SPDXRef-s1")), "snippet-contains")

    def test_a_snippet_relationship_with_a_comment_is_not_kept(self):
        self.restored(self.with_snippet(rel("SPDXRef-f1", "CONTAINS", "SPDXRef-s1", comment="why")), "snippet-comment")
        self.assertNotIn("extension", (WORK / "snippet-comment.spdx3.json").read_text())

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
        subprocess.run([ORACLE, "convert", "spdx3", context, spdx3, out, report], check=True, capture_output=True)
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
        note = lambda annotator: [{"annotationDate": "2026-01-01T00:00:00Z", "annotationType": "OTHER",
                                   "annotator": annotator, "comment": "c"}]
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
            ("creator-parens", dict(creationInfo=info(creators=["Tool: t-1", "Person: A ()"])),
             dict(creationInfo=info(creators=["Tool: t-1", "Person: A"])), doc_field("creationInfo/creators"),
             "Person: A ()"),
            ("supplier-no-space", dict(package={"supplier": "Organization: Acme(info@acme.example)"}),
             dict(package={"supplier": "Organization: Acme (info@acme.example)"}), at(package, "supplier"),
             "Organization: Acme(info@acme.example)"),
            ("supplier-empty-name", dict(package={"supplier": "Person: ()"}), dict(package={"supplier": "Person: P"}),
             at(package, "supplier"), "Person: ()"),
            ("annotator", dict(package={"annotations": note("Person: A ()")}),
             dict(package={"annotations": note("Person: A")}), at(package, "annotations"), "Person: A ()"),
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


class Homepage(unittest.TestCase):
    """The official converters of SPDX write a `homepage` with no check (B35 of `docs/open-questions.md`)."""

    def convert(self, homepage, name):
        d = doc(packages=[pkg(homepage=homepage)], documentDescribes=["SPDXRef-p1"])
        source, e, a, b = real_reports(d, name)
        load = lambda path: json.loads(pathlib.Path(path).read_text())
        graph = load(source.replace(".d.spdx.json", ".spdx3.json"))["@graph"]
        written = [n["software_homePage"] for n in graph if "software_homePage" in n]
        losses = [l for l in load(a)["losses"] if l["location"].get("field") == "homepage"]
        back = [l["pattern"] for l in load(b)["losses"]]
        return written, losses, back, load(e)["packages"][0].get("homepage")

    def test_an_empty_homepage_is_written_and_the_conversion_to_spdx2_declares_it(self):
        written, losses, back, homepage = self.convert("", "homepage-empty")
        self.assertEqual((written, losses, back, homepage),
                         ([""], [], ["spdx3-to-spdx2/unsupported-property"], None))

    def test_a_homepage_with_a_url_comes_back_with_no_loss(self):
        self.assertEqual(self.convert("https://example.org/p", "homepage-url"),
                         (["https://example.org/p"], [], [], "https://example.org/p"))


class LicenseInfoFromFiles(unittest.TestCase):
    """The annotation that the SPDX guide from 2.3 to 3.0 recommends (B35 of `docs/open-questions.md`)."""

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
        """The package that the conversion to SPDX 2.3 gives after `change` edits the graph of a list with one member."""
        source, e, a, b = real_reports(doc(packages=[pkg(licenseInfoFromFiles=["MIT"])]), name)
        path = pathlib.Path(source.replace(".d.spdx.json", ".spdx3.json"))
        whole = json.loads(path.read_text())
        change(whole["@graph"], next(n for n in whole["@graph"] if n["type"] == "Annotation"))
        path.write_text(json.dumps(whole))
        subprocess.run([str(ORACLE), "convert", "spdx3", str(ROOT / "spec-sources" / "spdx-context.jsonld"),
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
                self.assertEqual(compare_with_real_reports(d, name).summary, "undeclared=0")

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
                self.assertEqual(compare_with_real_reports(d, name).summary, "undeclared=0")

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


def fnv(*parts):
    """The hash of `docs/conversion-rules.md` section 1: FNV-1a, 64 bits, over the fields joined by byte 0x1F."""
    h = 0xCBF29CE484222325
    for byte in b"\x1f".join(p.encode() for p in parts):
        h = ((h ^ byte) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return f"{h:016x}"


def relationship_iri(r):
    types = {"DEPENDS_ON": "dependsOn", "OTHER": "other", "CONTAINS": "contains", "DESCRIBES": "describes"}
    return f"{NS}#SPDXRef-Relationship-" + fnv(
        f"{NS}#{r['spdxElementId']}", types[r["relationshipType"]], "", f"{NS}#{r['relatedSpdxElement']}")


def license_relationship_iri(owner, kind, expression):
    return f"{NS}#SPDXRef-Relationship-" + fnv(
        f"{NS}#{owner}", kind, "", f"{NS}#SPDXRef-LicenseExpression-" + fnv(expression))


def actor_iri(kind, name, email=""):
    return f"{NS}#SPDXRef-Actor-{kind}-" + fnv(name, email)[:8]


def annotation_iri(subject, annotation):
    return f"{NS}#SPDXRef-Annotation-" + fnv(
        f"{NS}#{subject}", annotation["annotationDate"], annotation["annotationType"],
        annotation["annotator"], annotation["comment"])


if __name__ == "__main__":
    unittest.main()
