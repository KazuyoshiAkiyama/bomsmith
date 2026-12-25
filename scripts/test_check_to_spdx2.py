#!/usr/bin/env python3
"""Tests of scripts/check_to_spdx2.py, run as a user runs it. Usage: python3 scripts/test_check_to_spdx2.py"""

import json
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_to_spdx2.py"
(ROOT / "target").mkdir(exist_ok=True)

NS = "https://example.org/t#"
PKG = NS + "SPDXRef-pkg"


def loss(node, pattern="spdx3-to-spdx2/unsupported-property", detail="d"):
    return {"pattern": pattern, "location": {"kind": "node", "id": node}, "detail": detail}


def report(losses=(), synthesized=()):
    return {"losses": list(losses), "synthesized": list(synthesized)}


def spdx3(*nodes):
    return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": list(nodes)}


def package(**props):
    return {"type": "software_Package", "spdxId": PKG, "creationInfo": "_:ci", "name": "mk001-name", **props}


CREATED = "2026-01-01T00:00:00Z"
CI = {"type": "CreationInfo", "@id": "_:ci", "created": CREATED, "specVersion": "3.0.1"}


def output(**over):
    return {"name": "mk001-name", "created": CREATED, **over}


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=ROOT / "target")
        self.dir = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def write(self, name, value):
        path = self.dir / name
        path.write_text(value if isinstance(value, str) else json.dumps(value))
        return str(path)

    def run_mode(self, *args):
        r = subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True)
        return r.returncode, r.stdout.splitlines()


class Losses(Case):
    ROWS = "spdx3-to-spdx2/unsupported-property\tn1\tdetail one\nspdx3-to-spdx2/relationship-type\tn2\t\n"

    def run_losses(self, losses):
        return self.run_mode("losses", self.write("r.json", report(losses)), self.write("e.tsv", self.ROWS))

    def rows(self):
        return [
            loss("n1", detail="detail one"),
            loss("n2", pattern="spdx3-to-spdx2/relationship-type", detail=""),
        ]

    def test_equal(self):
        self.assertEqual(self.run_losses(self.rows()), (0, ["losses: 0 difference(s)"]))

    def test_extra_row(self):
        code, out = self.run_losses(self.rows() + [loss("n3")])
        self.assertEqual(code, 1)
        self.assertIn("extra\tspdx3-to-spdx2/unsupported-property\tn3\td", out)

    def test_missing_row(self):
        code, out = self.run_losses(self.rows()[:1])
        self.assertEqual(code, 1)
        self.assertIn("missing\tspdx3-to-spdx2/relationship-type\tn2\t", out)


class Synthesized(Case):
    WANT = "document:dataLicense\tCC0-1.0\nsoftware_Package:n1:name\tfirst\tsecond\n"

    def run_synthesized(self, entries):
        return self.run_mode("synthesized", self.write("r.json", report(synthesized=entries)), self.write("e.tsv", self.WANT))

    def entries(self):
        return [
            {"location": {"kind": "document", "field": "dataLicense"}, "value": "CC0-1.0", "reason": "r"},
            {"location": {"kind": "software_Package", "id": "n1", "field": "name"}, "value": "first\tsecond", "reason": "r"},
        ]

    def test_equal(self):
        self.assertEqual(self.run_synthesized(self.entries()), (0, ["synthesized: 0 difference(s)"]))

    def test_reason_is_not_compared(self):
        entries = self.entries()
        entries[0]["reason"] = "another text"
        self.assertEqual(self.run_synthesized(entries), (0, ["synthesized: 0 difference(s)"]))

    def test_extra_location(self):
        extra = {"location": {"kind": "software_Package", "id": "n1", "field": "comment"}, "value": "c", "reason": "r"}
        code, out = self.run_synthesized(self.entries() + [extra])
        self.assertEqual(code, 1)
        self.assertEqual(out, ["extra\tsoftware_Package:n1:comment\tc", "synthesized: 1 difference(s)"])

    def test_missing_location(self):
        code, out = self.run_synthesized(self.entries()[:1])
        self.assertEqual(code, 1)
        self.assertEqual(out, ["missing\tsoftware_Package:n1:name\tfirst\tsecond", "synthesized: 1 difference(s)"])

    def test_wrong_value(self):
        entries = self.entries()
        entries[0]["value"] = "WRONG"
        code, out = self.run_synthesized(entries)
        self.assertEqual(code, 1)
        self.assertEqual(out, ["missing\tdocument:dataLicense\tCC0-1.0", "extra\tdocument:dataLicense\tWRONG", "synthesized: 2 difference(s)"])

    def test_value_that_is_not_a_string(self):
        entry = {"location": {"kind": "document", "field": "filesAnalyzed"}, "value": False, "reason": "r"}
        want = self.write("e.tsv", "document:filesAnalyzed\tfalse\n")
        self.assertEqual(
            self.run_mode("synthesized", self.write("r.json", report(synthesized=[entry])), want),
            (0, ["synthesized: 0 difference(s)"]),
        )

    def test_row_with_no_value(self):
        code, _ = self.run_mode("synthesized", self.write("r.json", report()), self.write("e.tsv", "document:dataLicense\n"))
        self.assertEqual(code, 2)


class Document(Case):
    def doc(self):
        return {"name": "a", "files": ["x", "y"], "packages": [{"n": 1}, {"n": 2}]}

    def run_document(self, got):
        return self.run_mode("document", self.write("got.json", got), self.write("want.json", self.doc()))

    def test_equal(self):
        self.assertEqual(self.run_document(self.doc()), (0, ["document: 0 difference(s)"]))

    def test_one_value_differs(self):
        got = self.doc()
        got["name"] = "b"
        code, out = self.run_document(got)
        self.assertEqual(code, 1)
        self.assertEqual(out[0].split("\t")[:2], ["different", "/name"])

    def test_array_order_only(self):
        got = {"name": "a", "files": ["y", "x"], "packages": [{"n": 2}, {"n": 1}]}
        self.assertEqual(self.run_document(got), (0, ["document: 0 difference(s)"]))

    def test_repeated_members_in_another_order_are_equal(self):
        want = {"files": ["x", "y", "x"], "packages": [{"a": ["p", "q", "p"]}]}
        got = {"files": ["x", "x", "y"], "packages": [{"a": ["p", "p", "q"]}]}
        self.assertEqual(self.run_mode("document", self.write("got.json", got), self.write("want.json", want)), (0, ["document: 0 difference(s)"]))

    def test_members_with_many_keys_in_another_order_are_equal(self):
        rng = random.Random(1)
        keys = [f"key{i}" for i in range(40)]
        members = [{k: i for k in sorted(rng.sample(keys, 20))} for i in range(40)]

        def reordered(member):
            items = list(member.items())
            rng.shuffle(items)
            return dict(items)

        want = {"xs": [{"ys": members}]}
        got = {"xs": [{"ys": [reordered(m) for m in reversed(members)]}]}
        self.assertEqual(self.run_mode("document", self.write("got.json", got), self.write("want.json", want)), (0, ["document: 0 difference(s)"]))

    def test_nested_repetition_is_a_difference(self):
        want = {"packages": [{"a": ["p", "q"]}]}
        got = {"packages": [{"a": ["p", "q", "q"]}]}
        code, out = self.run_mode("document", self.write("got.json", got), self.write("want.json", want))
        self.assertEqual(code, 1)
        self.assertEqual(
            out,
            ['missing member\t/packages\t{"a": ["p", "q"]}', 'extra member\t/packages\t{"a": ["p", "q", "q"]}', "document: 2 difference(s)"],
        )

    def test_repeated_member(self):
        want = {"files": ["x", "y"]}
        got = {"files": ["x", "y", "x"]}
        code, out = self.run_mode("document", self.write("got.json", got), self.write("want.json", want))
        self.assertEqual(code, 1)
        self.assertEqual(out, ['extra member\t/files\t"x"', "document: 1 difference(s)"])

    def test_every_member_written_twice(self):
        got = {"name": "a", "files": ["x", "y", "x", "y"], "packages": [{"n": 1}, {"n": 2}, {"n": 2}, {"n": 1}]}
        code, out = self.run_document(got)
        self.assertEqual(code, 1)
        self.assertEqual(sorted(line.split("\t")[:2] for line in out[:-1]), [["extra member", "/files"]] * 2 + [["extra member", "/packages"]] * 2)

    def test_member_written_once_instead_of_twice(self):
        want = {"files": ["x", "x", "y"]}
        got = {"files": ["y", "x"]}
        code, out = self.run_mode("document", self.write("got.json", got), self.write("want.json", want))
        self.assertEqual(code, 1)
        self.assertEqual(out, ['missing member\t/files\t"x"', "document: 1 difference(s)"])

    def test_extra_member(self):
        got = self.doc()
        got["files"].append("z")
        code, out = self.run_document(got)
        self.assertEqual(code, 1)
        self.assertEqual(out[0].split("\t")[:2], ["extra member", "/files"])

    def test_missing_field(self):
        got = self.doc()
        del got["name"]
        code, out = self.run_document(got)
        self.assertEqual(code, 1)
        self.assertEqual(out[0].split("\t")[:2], ["missing", "/name"])

    def test_unreadable_file(self):
        code, _ = self.run_mode("document", str(self.dir / "none.json"), self.write("want.json", self.doc()))
        self.assertEqual(code, 2)


class Markers(Case):
    def run_markers(self, graph, output, losses=()):
        return self.run_mode(
            "markers", self.write("in.json", spdx3(*graph)), self.write("out.json", output), self.write("r.json", report(losses))
        )

    def test_marker_in_output(self):
        self.assertEqual(
            self.run_markers([CI, package()], output()),
            (0, ["markers=2\tin-output=2\tdeclared=0\tmissing=0\tunmarked=0"]),
        )

    def test_marker_missing(self):
        code, out = self.run_markers([CI, package()], output(name="other"))
        self.assertEqual(code, 1)
        self.assertIn(f"missing\tmk001-name\t{PKG}\tname", out)
        self.assertIn("markers=2\tin-output=1\tdeclared=0\tmissing=1\tunmarked=0", out)

    def test_marker_declared_by_the_marker_in_the_detail(self):
        self.assertEqual(
            self.run_markers([CI, package()], output(name="other"), [loss(PKG, detail="dropped mk001-name")]),
            (0, ["markers=2\tin-output=1\tdeclared=1\tmissing=0\tunmarked=0"]),
        )

    def test_marker_declared_by_the_property_name_in_the_detail(self):
        self.assertEqual(
            self.run_markers([CI, package()], output(name="other"), [loss(PKG, detail="name is not written")]),
            (0, ["markers=2\tin-output=1\tdeclared=1\tmissing=0\tunmarked=0"]),
        )

    def test_marker_declared_by_a_loss_of_the_node(self):
        for pattern in ("spdx3-to-spdx2/unsupported-element", "spdx3-to-spdx2/relationship-type"):
            self.assertEqual(
                self.run_markers([CI, package()], output(name="other"), [loss(PKG, pattern=pattern)]),
                (0, ["markers=2\tin-output=1\tdeclared=1\tmissing=0\tunmarked=0"]),
            )

    def test_loss_about_another_property_does_not_declare(self):
        code, out = self.run_markers([CI, package()], output(name="other"), [loss(PKG, detail="summary is not written")])
        self.assertEqual(code, 1)
        self.assertIn(f"missing\tmk001-name\t{PKG}\tname", out)
        self.assertIn("markers=2\tin-output=1\tdeclared=0\tmissing=1\tunmarked=0", out)

    def test_property_name_must_be_the_first_word(self):
        code, _ = self.run_markers([CI, package()], output(name="other"), [loss(PKG, detail="the name is lost")])
        self.assertEqual(code, 1)

    def test_loss_at_another_node_does_not_declare(self):
        code, out = self.run_markers([CI, package()], output(name="other"), [loss(NS + "other")])
        self.assertEqual(code, 1)
        self.assertIn(f"missing\tmk001-name\t{PKG}\tname", out)

    def test_marker_part_of_another(self):
        node = package(comment="mk001-name and more")
        code, out = self.run_markers([CI, node], output(text="mk001-name and more"))
        self.assertEqual(code, 1)
        self.assertIn("part-of\tmk001-name\tmk001-name and more", out)

    def test_other_literal_given_once_is_a_marker(self):
        code, out = self.run_markers([CI, package(software_packageVersion="2.5.1")], output())
        self.assertEqual(code, 1)
        self.assertIn(f"missing\t2.5.1\t{PKG}\tsoftware_packageVersion", out)

    def test_literal_given_twice_is_unmarked(self):
        node = package(software_packageVersion="2.5.1", summary="2.5.1")
        self.assertEqual(
            self.run_markers([CI, node], output()),
            (1, ["unmarked\t2.5.1\tsoftware_packageVersion,summary", "markers=2\tin-output=2\tdeclared=0\tmissing=0\tunmarked=1"]),
        )

    def test_unmarked_value_of_the_allowlist(self):
        value = "0707070707070707070707070707070707070707"
        node = package(software_packageVersion=value, summary=value)
        self.assertEqual(
            self.run_markers([CI, node], output()),
            (0, ["markers=2\tin-output=2\tdeclared=0\tmissing=0\tunmarked=1"]),
        )

    def test_exempt_literals(self):
        spec = dict(CI, comment="mk002-ci")
        node = {"type": "SpdxDocument", "spdxId": NS + "doc", "creationInfo": "_:ci", "name": "mk001-name",
                "namespaceMap": [{"type": "NamespaceMap", "prefix": "DocumentRef-x", "namespace": NS + "x#"}]}
        code, out = self.run_markers([spec, node], output(c="mk002-ci", p="DocumentRef-x"))
        self.assertEqual((code, out), (0, ["markers=4\tin-output=4\tdeclared=0\tmissing=0\tunmarked=0"]))

    def blank_node_property(self):
        return package(externalIdentifier=[{"type": "ExternalIdentifier", "externalIdentifierType": "cve", "identifier": "mk003-id"}])

    def test_marker_of_a_blank_node_without_a_loss(self):
        code, out = self.run_markers([CI, self.blank_node_property()], output())
        self.assertEqual(code, 1)
        self.assertIn(f"missing\tmk003-id\t{PKG}\tidentifier", out)

    def test_marker_of_a_blank_node_whose_owner_has_a_loss(self):
        self.assertEqual(
            self.run_markers([CI, self.blank_node_property()], output(), [loss(PKG, detail="identifier dropped")]),
            (0, ["markers=3\tin-output=2\tdeclared=1\tmissing=0\tunmarked=0"]),
        )

    def test_marker_of_a_blank_node_below_a_blank_node(self):
        inner = {"type": "PositiveIntegerRange", "beginIntegerRange": 31001, "endIntegerRange": 31002}
        node = {"type": "software_Snippet", "spdxId": NS + "snip", "creationInfo": "_:ci", "software_byteRange": inner}
        snippet = NS + "snip"
        code, out = self.run_markers([CI, node], output(x=1))
        self.assertEqual(code, 1)
        self.assertIn(f"missing\t31001\t{snippet}\tbeginIntegerRange", out)
        self.assertEqual(self.run_markers([CI, node], output(x=1), [loss(snippet, detail="beginIntegerRange dropped"), loss(snippet, detail="endIntegerRange dropped")])[0], 0)

    def test_marker_of_a_named_blank_node(self):
        named = dict(CI, comment="mk004-ci-comment")
        code, out = self.run_markers([named, package()], output())
        self.assertEqual(code, 1)
        self.assertIn(f"missing\tmk004-ci-comment\t{PKG}\tcomment", out)
        self.assertEqual(self.run_markers([named, package()], output(), [loss(PKG, detail="comment dropped")])[0], 0)

    def test_unknown_property(self):
        code, _ = self.run_markers([CI, package(noSuchProperty="x")], output())
        self.assertEqual(code, 2)


class Checksums(Case):
    def run_checksums(self, files):
        return self.run_mode("checksums", self.write("out.json", output(files=files)))

    def sums(self, *algorithms):
        return [{"algorithm": a, "checksumValue": "00"} for a in algorithms]

    def test_file_with_two_checksums(self):
        files = [{"SPDXID": "SPDXRef-a", "checksums": self.sums("MD5")}, {"SPDXID": "SPDXRef-b", "checksums": self.sums("SHA1", "MD5")}]
        self.assertEqual(self.run_checksums(files), (0, ["files-with-two-checksums=1\tSPDXRef-b"]))

    def test_no_file_with_two_checksums(self):
        files = [{"SPDXID": "SPDXRef-a", "checksums": self.sums("MD5")}, {"SPDXID": "SPDXRef-b", "checksums": self.sums("SHA1", "SHA1")}]
        self.assertEqual(self.run_checksums(files), (1, ["files-with-two-checksums=0\t"]))

    def test_no_files(self):
        self.assertEqual(self.run_checksums([])[0], 1)


class Patterns(Case):
    RULES = (
        "pattern\tspdx3-to-spdx2/generated-identifier\tmeaning\n"
        "pattern\tspdx3-to-spdx2/relationship-type\tmeaning\n"
        "pattern\tspdx3-to-spdx2/invalid-output\tmeaning\n"
        "rel\tdependsOn\t-\tDEPENDS_ON\tfalse\n"
    )

    def run_patterns(self, rules, *expected):
        files = [self.write(f"e{i}.tsv", text) for i, text in enumerate(expected)]
        return self.run_mode("patterns", self.write("rules.tsv", rules), *files)

    def test_every_pattern_in_one_file(self):
        self.assertEqual(
            self.run_patterns(self.RULES, "spdx3-to-spdx2/generated-identifier\tn1\t\n", "spdx3-to-spdx2/relationship-type\tn2\td\n"),
            (0, ["patterns=2\tuncovered=0"]),
        )

    def test_uncovered_pattern(self):
        self.assertEqual(
            self.run_patterns(self.RULES, "spdx3-to-spdx2/generated-identifier\tn1\t\n"),
            (1, ["uncovered\tspdx3-to-spdx2/relationship-type", "patterns=2\tuncovered=1"]),
        )

    def test_no_pattern_listed(self):
        self.assertEqual(self.run_patterns("rel\tdependsOn\t-\tDEPENDS_ON\tfalse\n", "x\tn\t\n")[0], 1)


class Relabel(Case):
    def run_relabel(self, graph):
        out = self.dir / "copy.json"
        code, _ = self.run_mode("relabel", self.write("in.json", spdx3(*graph)), str(out))
        return code, json.loads(out.read_text())["@graph"] if code == 0 else None

    def test_labels_and_order(self):
        second = dict(CI, **{"@id": "_:b"})
        other = package(spdxId=NS + "SPDXRef-other", creationInfo="_:b", name="mk002-name")
        code, graph = self.run_relabel([CI, second, package(), other])
        self.assertEqual(code, 0)
        self.assertEqual([n["type"] for n in graph], ["software_Package", "software_Package", "CreationInfo", "CreationInfo"])
        self.assertEqual([n["spdxId"] for n in graph[:2]], [NS + "SPDXRef-other", PKG])
        ids = {n["@id"] for n in graph[2:]}
        self.assertEqual(len(ids), 2)
        self.assertFalse(ids & {"_:ci", "_:b"})
        self.assertEqual({n["creationInfo"] for n in graph[:2]}, ids)

    def test_new_labels_sort_in_the_reverse_of_the_old_order(self):
        second = dict(CI, **{"@id": "_:b"})
        other = package(spdxId=NS + "SPDXRef-other", creationInfo="_:b", name="mk002-name")
        code, graph = self.run_relabel([CI, second, package(), other])
        self.assertEqual(code, 0)
        new = {"_:b": graph[0]["creationInfo"], "_:ci": graph[1]["creationInfo"]}
        self.assertEqual(graph[0]["spdxId"], NS + "SPDXRef-other")
        self.assertEqual(graph[1]["spdxId"], PKG)
        self.assertLess("_:b", "_:ci")
        self.assertGreater(new["_:b"], new["_:ci"])

    def test_a_literal_that_looks_like_a_label_is_kept(self):
        code, graph = self.run_relabel([CI, package(comment="_:ci")])
        self.assertEqual(code, 0)
        self.assertEqual(graph[0]["comment"], "_:ci")
        self.assertNotEqual(graph[0]["creationInfo"], "_:ci")

    def test_a_blank_node_inside_a_node(self):
        inner = {"type": "software_ContentIdentifier", "@id": "_:inner", "software_contentIdentifierType": "gitoid", "software_contentIdentifierValue": "v"}
        code, graph = self.run_relabel([CI, package(software_contentIdentifier=inner)])
        self.assertEqual(code, 0)
        self.assertNotEqual(graph[0]["software_contentIdentifier"]["@id"], "_:inner")

    def test_a_nested_array_of_nodes_is_reversed(self):
        def checksum(value):
            return {"type": "Hash", "algorithm": "sha1", "hashValue": value}

        node = {"type": "software_File", "spdxId": NS + "f", "creationInfo": "_:ci", "name": "f",
                "verifiedUsing": [checksum("aa"), checksum("bb")]}
        code, graph = self.run_relabel([CI, node])
        self.assertEqual(code, 0)
        self.assertEqual(graph[0]["verifiedUsing"], [checksum("bb"), checksum("aa")])

    def test_an_array_of_strings_is_reversed(self):
        code, graph = self.run_relabel([CI, package(originatedBy=["a", "b", "c"])])
        self.assertEqual(code, 0)
        self.assertEqual(graph[0]["originatedBy"], ["c", "b", "a"])

    def test_unknown_property(self):
        self.assertEqual(self.run_relabel([CI, package(noSuchProperty="x")])[0], 2)


if __name__ == "__main__":
    unittest.main()
