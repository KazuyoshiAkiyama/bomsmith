#!/usr/bin/env python3

import copy
import json
import pathlib
import subprocess
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_loss_report import CONTEXT, Run, lossy  # noqa: E402
from test_roundtrip_compare import NS, ORACLE, ROOT, doc, pkg, rel  # noqa: E402

LOSSY2 = ROOT / "tests" / "convert" / "lossy.spdx.json"
FALSE_ENTRY = "The loss list file says that the value cannot be put back."
CHANGED = "The output does not hold the converted value, so it was changed after the conversion."


class Restored:
    def __init__(self, name, source, change_output=None, change_losses=None, direction="json"):
        run = Run("restore-" + name, ["--loss-report", "FILE"], source, direction)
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
                           capture_output=True, text=True)
        self.code, self.stderr = p.returncode, p.stderr
        self.doc = json.loads(out.read_text()) if out.exists() else None
        self.report = json.loads(report.read_text()) if report.exists() else None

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
        self.assertEqual((r.code, r.report["outputMatches"], r.report["applied"]), (0, True, 33))
        for kind in ("packages", "files", "snippets"):
            for e in d[kind]:
                if e["SPDXID"] != "SPDXRef-S2":
                    self.assertSameElement(r.element(kind, e["SPDXID"]), e, skip=("packageExtra", "artifactOfs"))
        for k in ("creationInfo", "externalDocumentRefs", "documentDescribes", "extraTopLevel"):
            self.assertEqual(r.doc[k], d[k])
        self.assertEqual(r.reasons(), {
            ("SPDXRef-S2", "snippetFromFile"): "The conversion back does not write the element.",
            (d["documentNamespace"], "/files/0/artifactOfs"): FALSE_ENTRY,
            (d["documentNamespace"], "/packages/0/packageExtra"): FALSE_ENTRY})

    def test_a_file_and_a_snippet_that_the_conversion_back_drops_come_back(self):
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

    def test_a_value_that_the_input_did_not_have_is_not_made_up(self):
        r = Restored("made-up", doc(packages=[pkg()]))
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
            ("SPDXRef-p1", "downloadLocation"): "The conversion back does not write the element."})

    def test_a_pointer_into_a_list_does_not_break_the_list(self):
        def change(losses):
            for e in losses["losses"]:
                e["restorable"] = True
        d = doc(packages=[dict(pkg(), extra="x")], top={"a/b": [1]})
        r = Restored("pointer", d, change_losses=change)
        self.assertEqual(r.element("packages", "SPDXRef-p1")["name"], pkg()["name"])
        self.assertEqual(r.doc["top"], {"a/b": [1]})
        self.assertEqual([e["field"] for e in r.report["notApplied"]], ["/packages/0/extra"])

    def test_tag_value_lines_are_reported(self):
        r = Restored("tv", str(LOSSY2).replace(".json", ""), direction="tv")
        lines = [e["field"] for e in r.report["notApplied"] if e["field"].startswith("line ")]
        self.assertEqual((r.code, len(lines)), (0, 7))

    def test_a_file_that_is_no_loss_list_is_refused(self):
        for name, change in [("version", lambda l: l.update(version=2)), ("losses", lambda l: l.pop("losses")),
                             ("to", lambda l: l["to"].update(version="4"))]:
            with self.subTest(name):
                r = Restored("bad-" + name, lossy(), change_losses=change)
                self.assertEqual((r.code, r.doc), (2, None))


if __name__ == "__main__":
    unittest.main()
