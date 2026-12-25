#!/usr/bin/env python3

import copy
import json
import pathlib
import re
import subprocess
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_loss_list import CONTEXT, Run, lossy  # noqa: E402
from test_roundtrip_compare import NS, ORACLE, ROOT, doc, pkg, rel  # noqa: E402

LOSSY2 = ROOT / "tests" / "convert" / "lossy.spdx.json"
CHANGED = "The output does not hold the converted value, so it was changed after the conversion."


class Restored:
    def __init__(self, name, source, change_output=None, change_losses=None, direction="json"):
        run = Run("restore-" + name, ["--loss-list", "FILE"], source, direction)
        if change_output:
            data = json.loads(run.output.read_text())
            change_output(data)
            run.output.write_text(json.dumps(data))
        if change_losses:
            data = run.json()
            change_losses(data)
            run.file.write_text(json.dumps(data))
        out, report = (run.output.with_suffix(s) for s in (".restored", ".restore-report"))
        for p in (out, report):
            p.unlink(missing_ok=True)
        p = subprocess.run([str(ORACLE), "restore", CONTEXT, str(run.output), str(run.file), str(out), str(report)],
                           capture_output=True, text=True, timeout=20)
        self.code, self.stderr, self.output = p.returncode, p.stderr, run.output.read_text()
        self.loss_list = run.json()
        self.doc = json.loads(out.read_text()) if out.exists() else None
        self.report = json.loads(report.read_text()) if report.exists() else None

    def converted(self):
        return json.loads(self.output)

    def element(self, kind, spdxid):
        return next(e for e in self.doc[kind] if e["SPDXID"] == spdxid)

    def reasons(self):
        return {(e["elementId"].split("#")[-1], e["field"]): e["reason"] for e in self.report["notApplied"]}


def node(data, spdxid):
    return next(n for n in data["@graph"] if n.get("spdxId") == f"{NS}#{spdxid}")


class RestoreSpdx2(unittest.TestCase):
    def assertSameElement(self, got, want, skip=()):
        texts = lambda v: sorted(json.dumps(x, sort_keys=True) for x in v) if isinstance(v, list) else v
        clean = lambda e: {k: texts(v) for k, v in e.items() if k not in skip and v != []}
        self.assertEqual(clean(got), clean(want))

    def test_the_elements_of_a_lossy_document_come_back(self):
        d = json.loads(LOSSY2.read_text())
        r = Restored("lossy", str(LOSSY2))
        self.assertEqual((r.code, r.report["outputMatches"], r.report["applied"]), (0, True, 35))
        for kind in ("packages", "files", "snippets"):
            for e in d[kind]:
                if e["SPDXID"] != "SPDXRef-S2":
                    self.assertSameElement(r.element(kind, e["SPDXID"]), e, skip=())
        for k in ("creationInfo", "externalDocumentRefs", "documentDescribes", "extraTopLevel"):
            self.assertEqual(r.doc[k], d[k])
        self.assertEqual(r.reasons(), {
            ("SPDXRef-S2", "snippetFromFile"): "The conversion to SPDX 2.3 does not write the element."})

    def test_a_file_and_a_snippet_that_the_conversion_to_spdx2_drops_come_back(self):
        f = {"SPDXID": "SPDXRef-f", "fileName": "./f", "copyrightText": "me",
             "checksums": [{"algorithm": "X-1", "checksumValue": "00"}]}
        s = {"SPDXID": "SPDXRef-s", "snippetFromFile": "SPDXRef-f", "name": "part",
             "ranges": [{"startPointer": {"reference": "SPDXRef-f", "lineNumber": 3},
                         "endPointer": {"reference": "SPDXRef-f"}}]}
        rels = [rel("SPDXRef-p1", "CONTAINS", "SPDXRef-f")]
        r = Restored("dropped", doc(packages=[pkg()], files=[f], snippets=[s], relationships=rels))
        self.assertSameElement(r.element("files", "SPDXRef-f"), f)
        self.assertSameElement(r.element("snippets", "SPDXRef-s"), s)
        self.assertEqual(r.doc["relationships"], rels)
        self.assertEqual(r.report["notApplied"], [])

    def test_a_restored_relationship_does_not_push_out_another_with_the_same_node(self):
        p, q = "SPDXRef-p1", "SPDXRef-p2"
        rels = [rel(p, "PATCH_FOR", q, comment="c"), rel(p, "PATCH_APPLIED", q)]
        r = Restored("patch", doc(packages=[pkg(p), pkg(q)], relationships=rels))
        self.assertEqual(sorted(x["relationshipType"] for x in r.doc["relationships"]), ["PATCH_APPLIED", "PATCH_FOR"])
        alone = Restored("patch-alone", doc(packages=[pkg(p), pkg(q)], relationships=rels[1:]))
        self.assertEqual(alone.doc["relationships"], rels[1:])

    def test_a_value_that_the_input_did_not_have_is_not_generated(self):
        r = Restored("generated", doc(packages=[pkg()]))
        self.assertNotIn("filesAnalyzed", r.element("packages", "SPDXRef-p1"))
        self.assertNotIn("filesAnalyzed", [s["location"]["field"] for s in r.report["synthesized"]])

    def test_a_changed_output_warns_and_keeps_the_change(self):
        def change(data):
            node(data, "SPDXRef-p2")["suppliedBy"] = node(data, "SPDXRef-p2")["spdxId"]
            node(data, "SPDXRef-p1")["software_downloadLocation"] = "https://example.org/new"
            node(data, "SPDXRef-p1")["name"] = "renamed"
        r = Restored("changed", lossy(), change)
        self.assertEqual((r.code, r.report["outputMatches"]), (0, False))
        self.assertIn("warning", r.stderr)
        p1 = r.element("packages", "SPDXRef-p1")
        self.assertEqual((p1["name"], p1["downloadLocation"]), ("renamed", "https://example.org/new"))
        self.assertEqual(p1["checksums"], lossy()["packages"][1]["checksums"])
        self.assertEqual(r.reasons(), {
            ("SPDXRef-p2", "supplier"): CHANGED,
            ("SPDXRef-p1", "downloadLocation"):
                "The output holds another value at the location, so it was changed after the conversion."})

    def test_a_removed_element_is_reported(self):
        def change(data):
            gone = f"{NS}#SPDXRef-p1"
            data["@graph"] = [n for n in data["@graph"] if n.get("spdxId") != gone]
            for n in data["@graph"]:
                for k, v in n.items():
                    if isinstance(v, list):
                        n[k] = [x for x in v if x != gone]
        r = Restored("removed", lossy(), change)
        self.assertEqual({k: v for k, v in r.reasons().items() if k[0] == "SPDXRef-p1"}, {
            ("SPDXRef-p1", "checksums"): CHANGED,
            ("SPDXRef-p1", "downloadLocation"): "The conversion to SPDX 2.3 does not write the element."})

    def test_a_pointer_into_a_list_does_not_break_the_list(self):
        def change(losses):
            for e in losses["losses"]:
                e["restorable"] = True
        d = doc(packages=[dict(pkg(), checksums=[{"algorithm": "SHA1", "checksumValue": "a" * 40, "x": 1}])],
                top={"a/b": [1]})
        r = Restored("pointer", d, change_losses=change)
        self.assertEqual(r.element("packages", "SPDXRef-p1")["name"], pkg()["name"])
        self.assertEqual(r.doc["top"], {"a/b": [1]})
        self.assertEqual([e["field"] for e in r.report["notApplied"]], ["/checksums/0/x"])

    def test_tag_value_lines_are_reported(self):
        r = Restored("tv", str(LOSSY2).replace(".json", ""), direction="tv")
        lines = [e["field"] for e in r.report["notApplied"] if e["field"].startswith("line ")]
        self.assertEqual((r.code, len(lines)), (0, 7))

    def test_a_file_that_is_no_loss_list_is_refused(self):
        for name, change in [("version", lambda l: l.update(version=2)), ("losses", lambda l: l.pop("losses")),
                             ("to", lambda l: l["to"].update(version="4")),
                             ("count", lambda l: l["losses"][0].update(count=0)),
                             ("no-count", lambda l: l["losses"][0].pop("count"))]:
            with self.subTest(name):
                r = Restored("bad-" + name, lossy(), change_losses=change)
                self.assertEqual((r.code, r.doc), (2, None))

    def test_the_report_counts_each_loss_of_an_entry(self):
        packages = [pkg(f"SPDXRef-p{n}") for n in range(3)]
        r = Restored("counts", doc(packages=packages, documentDescribes=[p["SPDXID"] for p in packages]))
        self.assertEqual(([e["count"] for e in r.loss_list["losses"]], r.report["applied"]), ([3, 1, 1, 1], 6))
        r = Restored("counts-refused", doc(packages=[pkg(supplier=f"Person: {name} ()") for name in "abb"]))
        self.assertEqual([(e["field"], e["count"]) for e in r.report["notApplied"]], [("supplier", 2), ("", 2)])

    def test_the_first_of_two_elements_with_one_identifier_comes_back(self):
        a, b = ["Person: a ()", "Person: b ()"]
        for first, second in [(a, b), (b, a)]:
            r = Restored("shared-id", doc(packages=[pkg(supplier=first), pkg(supplier=second)]))
            self.assertEqual(r.element("packages", "SPDXRef-p1")["supplier"], first)

    def test_an_edit_of_a_node_that_an_entry_wrote_is_kept(self):
        def mail(data):
            next(n for n in data["@graph"] if n["type"] == "Person")["externalIdentifier"] = [
                {"type": "ExternalIdentifier", "externalIdentifierType": "email", "identifier": "a@e.org"}]
        r = Restored("mail", doc(packages=[dict(pkg(), supplier="Person: A ()")]), mail)
        self.assertEqual(r.element("packages", "SPDXRef-p1")["supplier"], "Person: A (a@e.org)")
        self.assertEqual(r.reasons(), {("SPDXRef-p1", "supplier"): CHANGED})

    def test_an_edited_range_is_kept_and_no_placeholder_stays(self):
        f = {"SPDXID": "SPDXRef-f", "fileName": "./f", "checksums": [{"algorithm": "SHA1", "checksumValue": "aa" * 20}]}
        s = {"SPDXID": "SPDXRef-s", "snippetFromFile": "SPDXRef-f", "name": "part",
             "ranges": [{"startPointer": {"reference": "SPDXRef-f", "lineNumber": 3},
                         "endPointer": {"reference": "SPDXRef-f"}}]}
        source = doc(packages=[pkg()], files=[f], snippets=[s])
        rename = Restored("range-rename", source, lambda d: node(d, "SPDXRef-p1").update(name="new"))
        self.assertEqual(rename.element("snippets", "SPDXRef-s")["ranges"], s["ranges"])
        own = {"type": "PositiveIntegerRange", "beginIntegerRange": 7, "endIntegerRange": 9}
        edited = Restored("range-edit", source, lambda d: node(d, "SPDXRef-s").update(software_byteRange=own))
        self.assertEqual([(x["startPointer"]["offset"], x["endPointer"]["offset"])
                          for x in edited.element("snippets", "SPDXRef-s")["ranges"]], [(7, 9)])
        self.assertIn(("SPDXRef-s", "ranges"), edited.reasons())

    def test_a_file_whose_checksum_was_replaced_gets_no_placeholder(self):
        f = {"SPDXID": "SPDXRef-f", "fileName": "./f", "checksums": [{"algorithm": "X-1", "checksumValue": "00"}]}
        change = lambda d: node(d, "SPDXRef-f").update(
            verifiedUsing=[{"type": "Hash", "algorithm": "sha256", "hashValue": "ab" * 32}])
        r = Restored("checksum-edit", doc(packages=[pkg()], files=[f]), change)
        self.assertEqual(r.element("files", "SPDXRef-f")["checksums"],
                         [{"algorithm": "SHA256", "checksumValue": "ab" * 32}])

    def test_unread_members_come_back_only_into_the_same_document(self):
        d = doc(packages=[pkg()], top=1, nothing=None)
        d["documentNamespace"] = NS + "#"
        r = Restored("hash-namespace", d)
        self.assertEqual((r.doc["top"], "nothing" in r.doc, r.report["notApplied"]), (1, True, []))

        def other(data):
            text = json.dumps(data).replace(NS + "#", "https://other.example/z#")
            data.clear()
            data.update(json.loads(text))
        moved = Restored("other-namespace", doc(packages=[pkg()], top=1), other)
        self.assertNotIn("top", moved.doc)
        self.assertEqual(moved.reasons()[(NS, "/top")], "The conversion to SPDX 2.3 does not write the element.")

    def test_unread_members_of_elements_come_back(self):
        related = dict(rel("SPDXRef-p1", "DEPENDS_ON", "SPDXRef-p2"), note=1)
        d = doc(packages=[dict(pkg(), extra="x"), pkg("SPDXRef-p2")], relationships=[related])
        r = Restored("unread-elements", d)
        self.assertEqual((r.element("packages", "SPDXRef-p1")["extra"], "extra" in r.element("packages", "SPDXRef-p2")),
                         ("x", False))
        self.assertEqual((r.doc["relationships"], r.report["notApplied"]), ([related], []))

        def remove(data):
            data["@graph"] = [n for n in data["@graph"] if n["type"] != "Relationship"]
        gone = Restored("unread-elements-gone", d, remove)
        self.assertEqual([e["field"] for e in gone.report["notApplied"]], ["/note"])
        self.assertEqual(gone.doc.get("relationships", []), [])

    def test_an_unread_member_of_a_shared_identifier_is_not_put_back(self):
        related = rel("SPDXRef-p1", "DEPENDS_ON", "SPDXRef-p2")
        named_as_relationship = next(
            n["spdxId"].split("#")[1] for n in Restored("generated-iri", doc(
                packages=[pkg(), pkg("SPDXRef-p2")], relationships=[dict(related, note=1)])).converted()["@graph"]
            if n["type"] == "Relationship")
        file = {"SPDXID": "SPDXRef-p1", "fileName": "./f", "checksums": [{"algorithm": "SHA1", "checksumValue": "a" * 40}]}
        cases = {
            "a package and a file": doc(packages=[dict(pkg(), extra=1)], files=[dict(file, more=2)]),
            "a package and the document": doc(packages=[dict(pkg("SPDXRef-DOCUMENT"), extra=1)]),
            "a package and a relationship": doc(
                packages=[pkg(), pkg("SPDXRef-p2"), dict(pkg(named_as_relationship), extra=1)],
                relationships=[dict(related, note=1)]),
            "two relationships that merge": doc(packages=[pkg(), pkg("SPDXRef-p2")], relationships=[
                dict(related, note=1), dict(rel("SPDXRef-p2", "DEPENDENCY_OF", "SPDXRef-p1"), note=2)]),
        }
        for name, source in cases.items():
            with self.subTest(name):
                r = Restored("shared-id", source)
                unread = [e for e in r.loss_list["losses"] if e["kind"] == "unread-input"]
                self.assertTrue(unread)
                self.assertEqual([e["restorable"] for e in unread], [False] * len(unread))
                text = json.dumps(r.doc)
                self.assertFalse(any(k in text for k in ('"extra"', '"more"', '"note"')), text)

    def test_a_generated_license_and_a_required_name(self):
        r = Restored("license", doc(packages=[dict(pkg(), licenseConcluded="LicenseRef-b")]))
        self.assertEqual((r.code, r.doc.get("hasExtractedLicensingInfos", [])), (0, []))
        self.assertEqual(Restored("no-name", doc(packages=[dict(pkg(), name="")])).code, 0)

    def test_an_escape_with_no_partner_is_not_restored(self):
        r = Restored("surrogate", doc(packages=[dict(pkg(), comment="a\ud800b")]))
        self.assertEqual(r.code, 0)
        self.assertEqual(r.doc["packages"][0]["comment"], "a\ufffdb")
        self.assertEqual([(e["kind"], e["field"]) for e in r.report["notApplied"]], [("lone-surrogate", "/comment")])

    def test_a_lost_relationship_to_a_removed_element_is_reported(self):
        p, q = "SPDXRef-p1", "SPDXRef-p2"

        def remove(data):
            gone = f"{NS}#{q}"
            data["@graph"] = [n for n in data["@graph"] if n.get("spdxId") != gone]
        source = doc(packages=[pkg(p), pkg(q)], relationships=[rel(p, "FOO_BAR", q)])
        self.assertEqual(Restored("rel-kept", source).doc["relationships"], source["relationships"])
        r = Restored("rel-gone", source, remove)
        self.assertEqual([e["reason"] for e in r.report["notApplied"] if e["field"] == "relationships"],
                         ["The output does not hold an end of the relationship."])


RICH3 = ROOT / "tests" / "convert" / "rich.spdx3.json"
RICH_NS = "https://example.org/spdx/rich#"


class RestoreSpdx3(unittest.TestCase):
    def nodes(self, data):
        return {n.get("spdxId", n.get("@id")): n for n in data["@graph"]}

    def test_dropped_elements_and_properties_come_back(self):
        r = Restored("rich", str(RICH3), direction="spdx3")
        self.assertEqual((r.code, r.report["outputMatches"]), (0, True))
        want, got = self.nodes(json.loads(RICH3.read_text())), self.nodes(r.doc)
        for name in ("SPDXRef-build", "SPDXRef-dir", "SPDXRef-supplier-tool", "AdditionRef-mk051"):
            for k, v in want[RICH_NS + name].items():
                if k != "creationInfo":
                    self.assertEqual(got[RICH_NS + name][k], v, name)
        self.assertEqual(got[RICH_NS + "SPDXRef-data"]["dataset_intendedUse"], "mk033-intended-use")
        self.assertIn("urn:uuid:11111111-2222-3333-4444-555555555555", got)
        self.assertEqual(got[RICH_NS + "SPDXRef-DOCUMENT"]["dataLicense"], RICH_NS + "SPDXRef-data-license")
        for n in r.doc["@graph"]:
            self.assertIn("type", n)
        self.assertEqual([e["field"] for e in r.report["notApplied"] if "not Unicode text" in e["reason"]],
                         ["/https:~1~1example.org~1unread"])

    def minimal(self, *nodes):
        data = json.loads(RICH3.read_text())
        keep = {"SPDXRef-DOCUMENT", "SPDXRef-acme", "SPDXRef-alice", "SPDXRef-tool", "SPDXRef-pkg", "SPDXRef-sbom"}
        data["@graph"] = [n for n in data["@graph"] if "spdxId" not in n or n["spdxId"].split("#")[-1] in keep]
        data["@graph"] += nodes
        return data

    def test_blank_nodes_with_many_paths_come_back(self):
        def value(i, last):
            return {"@id": f"_:b{i}"} if i < last else "end"
        shared = [{"@id": f"_:b{i}", "type": "Foo", "a": value(i + 1, 40), "b": value(i + 1, 40)} for i in range(40)]
        ring = [{"@id": f"_:r{i}", "type": "Foo", "a": {"@id": f"_:r{(i + 1) % 100}"}} for i in range(100)]
        got = Restored("paths", self.minimal(*shared, *ring), direction="spdx3").doc
        found = [n for n in got["@graph"] if n.get("type") == "Foo"]
        self.assertEqual(len({n["@id"] for n in found}), 140)
        self.assertEqual(sum(n["a"] == n.get("b") for n in found), 40)

    def test_two_entries_of_one_element_leave_no_extra_node(self):
        source = ROOT / "examples" / "lossy" / "output.spdx3.json"
        types = lambda data: sorted(re.findall(r'"type": "(\w+)"', json.dumps(data)))
        restored = Restored("creation-info", str(source), direction="spdx3").doc
        self.assertEqual(types(restored), types(json.loads(source.read_text())))

    def test_nested_values_come_back_once(self):
        def nested(name):
            return {"type": "Foo", "a": {"type": "Foo", "a": {"type": "Foo", "a": {"type": "Foo", "b": name}}}}
        lost = {"type": "security_Vulnerability", "spdxId": NS + "#v", "creationInfo": "_:ci", "name": "v",
                "one": [nested("x"), nested("y")], "two": {"@id": "_:held"}, "three": {"@id": "_:held"}, "verifiedUsing": ["urn:part"]}
        held = {"@id": "_:held", **nested("z")}
        part = {"spdxId": "urn:part", **nested("p")}
        source = self.minimal(lost, held, part)
        self.nodes(source)[RICH_NS + "SPDXRef-pkg"]["zz"] = [nested("q"), "urn:part"]
        self.nodes(source)[RICH_NS + "SPDXRef-DOCUMENT"]["zz"] = "urn:part"
        doc = Restored("nested", source, direction="spdx3").doc
        got = self.nodes(doc)
        self.assertCountEqual(got[NS + "#v"]["one"], lost["one"])
        self.assertEqual(got[NS + "#v"]["two"], got[NS + "#v"]["three"])
        self.assertEqual(got["urn:part"], part)
        shared = [n for n in doc["@graph"] if n["type"] == "Foo" and "@id" in n]
        self.assertEqual([{k: v for k, v in n.items() if k != "@id"} for n in shared], [nested("z")])

    def test_a_converted_node_does_not_take_the_iri_of_a_lost_node(self):
        plain = self.nodes(Restored("taken-plain", self.minimal(), direction="spdx3").doc)
        made = next(i for i, n in plain.items() if n["type"] == "Person")
        lost = [{"type": "security_Vulnerability", "spdxId": made + s, "creationInfo": "_:ci", "name": "v" + s}
                for s in ("", "-2")]
        got = self.nodes(Restored("taken", self.minimal(*lost), direction="spdx3").doc)
        self.assertEqual([got[made + s]["type"] for s in ("", "-2", "-3")],
                         ["security_Vulnerability", "security_Vulnerability", "Person"])
        self.assertIn(made, got[RICH_NS + "SPDXRef-DOCUMENT"]["element"])

    def test_a_value_that_a_person_removed_does_not_come_back(self):
        def change(data):
            for p in data["packages"]:
                p.pop("externalRefs", None)
        r = Restored("removed-value", str(RICH3), change, direction="spdx3")
        text = json.dumps(r.doc)
        whole = json.loads(Restored("whole", str(RICH3), direction="spdx3").output)
        locators = [x["referenceLocator"] for p in whole["packages"] for x in p.get("externalRefs", [])]
        self.assertTrue(locators)
        self.assertEqual([x for x in locators if x in text], [])

    def test_a_renamed_namespace_is_reported(self):
        change = lambda d: d.update(documentNamespace="https://example.org/other")
        r = Restored("renamed", str(RICH3), change, direction="spdx3")
        self.assertEqual(r.reasons()[("SPDXRef-data", "dataset_intendedUse")],
                         "The entry names the node by an identifier that the output does not give it.")

    def test_a_nested_node_that_two_entries_hold_comes_back_once(self):
        value = {"type": "software_ContentIdentifier", "software_contentIdentifierType": "gitoid",
                 "software_contentIdentifierValue": "gitoid:blob:sha1:aa"}
        file = {"type": "software_File", "spdxId": RICH_NS + "SPDXRef-nested", "creationInfo": "_:ci", "name": "./n",
                "verifiedUsing": [{"type": "Hash", "algorithm": "sha1", "hashValue": "aa" * 20}],
                "software_contentIdentifier": [value]}
        got = self.nodes(Restored("nested", self.minimal(file), direction="spdx3").doc)
        self.assertEqual(got[file["spdxId"]]["software_contentIdentifier"], [value])

    def test_a_lost_blank_node_that_no_node_names_comes_back(self):
        cid = {"type": "software_ContentIdentifier", "software_contentIdentifierType": "gitoid",
               "software_contentIdentifierValue": "gitoid:blob:sha1:aa"}
        rel = {"type": "Relationship", "creationInfo": "_:creationinfo", "relationshipType": "hasTest",
               "from": RICH_NS + "SPDXRef-pkg", "to": [RICH_NS + "SPDXRef-tool"], "comment": "kept"}
        r = Restored("unplaced", self.minimal({**cid, "@id": "_:c"}, {**cid, "@id": "_:d"}, {**rel, "@id": "_:r"}),
                     direction="spdx3")
        self.assertEqual(r.code, 0)
        of = lambda t: [n for n in r.doc["@graph"] if n["type"] == t]
        self.assertEqual([{k: n[k] for k in cid} for n in of("software_ContentIdentifier")], [cid, cid])
        self.assertEqual([n["comment"] for n in of("Relationship") if n.get("relationshipType") == "hasTest"], ["kept"])

    def test_a_blank_node_that_another_blank_node_holds_comes_back_once(self):
        held = {"type": "Hash", "algorithm": "sha1", "hashValue": "a" * 40}
        lone = {"type": "software_Package", "creationInfo": "_:ci", "name": "lone", "verifiedUsing": [held]}
        r = Restored("held-blank", self.minimal(lone), direction="spdx3")
        self.assertEqual(json.dumps(r.doc).count("a" * 40), 1)
        self.assertEqual(json.dumps(r.doc).count('"lone"'), 1)

    def test_a_substitute_document_keeps_no_restorable_iri(self):
        data = self.minimal()
        for n in data["@graph"]:
            if n["type"] == "SpdxDocument":
                n["type"] = "software_Sbom"
                n["spdxId"] = RICH_NS + "my-sbom"
        r = Restored("substitute", data, direction="spdx3")
        found = [e for e in r.loss_list["losses"] if e["kind"] == "node-iri" and e["original"] == RICH_NS + "my-sbom"]
        self.assertEqual([e["restorable"] for e in found], [False])

    def test_two_equal_nested_nodes_stay_two(self):
        value = {"type": "Hash", "algorithm": "crystalsKyber", "hashValue": "aa"}
        data = self.minimal()
        package = next(n for n in data["@graph"] if n.get("spdxId") == RICH_NS + "SPDXRef-pkg")
        package["verifiedUsing"] = [value, value]
        got = self.nodes(Restored("twins", data, direction="spdx3").doc)
        self.assertEqual(got[RICH_NS + "SPDXRef-pkg"]["verifiedUsing"], [value, value])

    def test_an_original_identifier_of_another_element_is_refused(self):
        for iri in ("", RICH_NS + "SPDXRef-pkg"):
            with self.subTest(iri=iri):
                def change(losses):
                    for e in losses["losses"]:
                        if e["kind"] == "generated-identifier":
                            e["original"] = iri
                r = Restored("identifier", str(RICH3), change_losses=change, direction="spdx3")
                self.assertIn("The original identifier is empty, or another element has it.",
                              r.reasons().values())
                self.assertTrue(all(isinstance(n.get("name", ""), str) for n in r.doc["@graph"]))

    def test_the_report_names_each_entry_that_is_not_applied(self):
        r = Restored("rich-report", str(RICH3), direction="spdx3")
        self.assertEqual((r.report["applied"], len(r.report["notApplied"])), (43, 41))
        self.assertIn("The entry is about a part of the file that the reader does not read.", r.reasons().values())
        self.assertEqual(sum(e["kind"] == "node-iri" for e in r.report["notApplied"]), 30)
        self.assertIn("SPDX 2.3 keeps no identifier for the node, so the restored document does not hold it.",
                      r.reasons().values())

    def test_a_changed_output_keeps_the_change(self):
        def change(data):
            p = next(p for p in data["packages"] if p["SPDXID"] == "SPDXRef-data")
            p["name"], p["filesAnalyzed"] = "renamed", True
        r = Restored("rich-edit", str(RICH3), change, direction="spdx3")
        self.assertEqual((r.code, r.report["outputMatches"]), (0, False))
        self.assertIn("warning", r.stderr)
        got, reasons = self.nodes(r.doc), r.reasons()
        self.assertEqual(got[RICH_NS + "SPDXRef-data"]["name"], "renamed")
        self.assertEqual(got[RICH_NS + "SPDXRef-data"]["dataset_intendedUse"], "mk033-intended-use")
        self.assertNotIn(RICH_NS + "SPDXRef-build", got)
        self.assertEqual(reasons[("SPDXRef-build", "")],
                         "The output was changed, and it does not name the node of the entry.")
        self.assertEqual(reasons[("SPDXRef-data", "creationInfo")],
                         "The output was changed, and it holds a value for the property.")
        self.assertEqual(reasons[("SPDXRef-data", "filesAnalyzed")], CHANGED)


if __name__ == "__main__":
    unittest.main()
