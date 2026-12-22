#!/usr/bin/env python3

import hashlib
import json
import re
import pathlib
import subprocess
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_roundtrip_compare import ORACLE, ROOT, doc, pkg  # noqa: E402

WORK = ROOT / "target" / "loss-report-tests"
CONTEXT = str(ROOT / "spec-sources" / "spdx-context.jsonld")
LOSSY3 = str(ROOT / "examples" / "lossy" / "output.spdx3.json")


def lossless():
    return doc(packages=[pkg(downloadLocation="https://example.org/p1")], documentDescribes=["SPDXRef-p1"], relationships=[
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-p1"}])


def lossy():
    sums = [{"algorithm": "WHIRLPOOL", "checksumValue": "00"},
            {"algorithm": "sha1", "checksumValue": "da39a3ee5e6b4b0d3255bfef95601890afd80709"}]
    return doc(packages=[pkg("SPDXRef-p2", supplier="Person: Zoë ()"), pkg("SPDXRef-p1", checksums=sums)])


class Run:
    def __init__(self, name, args, source=None, direction="json"):
        WORK.mkdir(parents=True, exist_ok=True)
        if source is not None:
            path = WORK / f"{name}.in.json"
            path.write_text(json.dumps(source, indent=1))
            source = str(path)
        self.source = pathlib.Path(source or LOSSY3)
        self.output = WORK / f"{name}.out.json"
        self.file = WORK / f"{name}.losses.json"
        self.file.unlink(missing_ok=True)
        out = [str(WORK / f"{name}.out.json"), str(WORK / f"{name}.report.json")]
        p = subprocess.run([str(ORACLE), "convert", direction, CONTEXT, source or LOSSY3, *out,
                            *[str(self.file) if a == "FILE" else a for a in args]], capture_output=True, text=True)
        self.code, self.stderr = p.returncode, p.stderr

    def text(self):
        return self.file.read_text(encoding="utf-8")

    def json(self):
        return json.loads(self.text())


class LossReport(unittest.TestCase):
    def test_no_loss_writes_a_file_with_an_empty_list(self):
        r = Run("none", ["--loss-report", "FILE"], lossless())
        data = r.json()
        self.assertEqual((data["summary"], data["losses"]), ({"total": 0, "byKind": {}}, []))
        self.assertEqual(r.code, 0)

    def test_the_header_binds_the_input_and_the_output(self):
        r = Run("header", ["--loss-report", "FILE"], lossless())
        data = r.json()
        sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
        lake = (ROOT / "formal" / "lakefile.toml").read_text()
        self.assertEqual({k: data[k] for k in ["version", "tool", "toolVersion", "from", "to", "input", "output"]}, {
            "version": 1, "tool": "bomsmith", "toolVersion": re.search(r'^version = "(.*)"', lake, re.M).group(1),
            "from": {"format": "SPDX", "version": "2.3", "serialization": "JSON"},
            "to": {"format": "SPDX", "version": "3.0.1", "serialization": "JSON-LD"},
            "input": {"documentId": "https://example.org/t", "sha256": sha(r.source)},
            "output": {"documentId": "https://example.org/t#SPDXRef-DOCUMENT", "sha256": sha(r.output)}})

    def test_back_direction_header_names_both_documents(self):
        r = Run("back-header", ["--loss-report", "FILE"], direction="spdx3")
        data = r.json()
        sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
        back = json.loads(r.output.read_text())
        self.assertEqual((data["from"]["version"], data["to"]["version"], data["to"]["serialization"]), ("3.0.1", "2.3", "JSON"))
        self.assertEqual(data["input"], {"documentId": "https://example.org/spdx/lossy#SPDXRef-DOCUMENT", "sha256": sha(r.source)})
        self.assertEqual(data["output"], {"documentId": back["documentNamespace"], "sha256": sha(r.output)})

    def test_the_file_is_two_space_json_in_utf8_with_a_final_newline(self):
        text = Run("format", ["--loss-report", "FILE"], lossy()).text()
        data = json.loads(text)
        self.assertEqual(list(data), ["version", "tool", "toolVersion", "from", "to", "input", "output", "summary", "losses"])
        self.assertEqual(text, json.dumps(data, indent=2, ensure_ascii=False) + "\n")
        self.assertIn("Person: Zoë ()", text)

    def test_the_same_input_gives_the_same_bytes(self):
        a = Run("same-a", ["--loss-report", "FILE"], lossy()).file.read_bytes()
        b = Run("same-b", ["--loss-report", "FILE"], lossy()).file.read_bytes()
        self.assertEqual(a, b)

    def test_an_entry_names_kind_location_explanation_and_original(self):
        losses = Run("entry", ["--loss-report", "FILE"], lossy()).json()["losses"]
        supplier = [x for x in losses if x["location"] == "SPDXRef-p2/supplier"]
        self.assertEqual([(x["kind"], x["original"]) for x in supplier], [("spelling", "Person: Zoë ()")])
        self.assertNotEqual(supplier[0]["detail"], "Person: Zoë ()")

    def test_losses_follow_the_input_and_sort_by_kind_at_one_location(self):
        losses = Run("order", ["--loss-report", "FILE"], lossy()).json()["losses"]
        packages = [(x["location"], x["kind"]) for x in losses if x["location"].startswith("SPDXRef-p")]
        self.assertEqual(packages[0][0], "SPDXRef-p2/supplier")
        sums = [k for loc, k in packages if loc == "SPDXRef-p1/checksums"]
        self.assertEqual(sums, ["spelling", "unknown-value"])

    def test_the_summary_counts_the_losses(self):
        data = Run("summary", ["--loss-report", "FILE"], lossy()).json()
        kinds = [x["kind"] for x in data["losses"]]
        self.assertEqual(data["summary"], {"total": len(kinds), "byKind": {k: kinds.count(k) for k in set(kinds)}})

    def test_without_the_option_no_file_and_one_line_on_stderr(self):
        r = Run("plain", [], lossy())
        self.assertFalse(r.file.exists())
        line = r.stderr.strip()
        self.assertEqual(len(line.splitlines()), 1)
        self.assertIn("spelling 2", line)
        self.assertEqual(r.code, 0)

    def test_without_the_option_and_no_loss_stderr_is_empty(self):
        self.assertEqual(Run("plain-none", [], lossless()).stderr, "")

    def test_fail_on_loss_exits_non_zero_only_with_a_loss(self):
        self.assertNotEqual(Run("fail", ["--fail-on-loss"], lossy()).code, 0)
        self.assertEqual(Run("fail-none", ["--fail-on-loss", "--loss-report", "FILE"], lossless()).code, 0)

    def test_back_direction_appends_the_reason_and_keeps_the_value_as_original(self):
        data = Run("back", ["--loss-report", "FILE"], direction="spdx3").json()
        element = [x for x in data["losses"] if x["kind"] == "unsupported-element"]
        self.assertTrue(element and all("original" not in x and "Reason: " in x["detail"] for x in element))
        prop = [x for x in data["losses"] if x["kind"] == "unsupported-property"]
        self.assertTrue(prop and all(x["original"] and x["original"] not in x["detail"] for x in prop))

    def test_back_direction_follows_the_nodes_of_the_input(self):
        graph = json.loads(pathlib.Path(LOSSY3).read_text())["@graph"]
        ids = [n.get("spdxId") or n.get("@id") for n in graph]
        locations = [x["location"] for x in Run("back-order", ["--loss-report", "FILE"], direction="spdx3").json()["losses"]]
        seen = [loc for i, loc in enumerate(locations) if loc in ids and loc not in locations[:i]]
        self.assertGreater(len(seen), 2)
        self.assertEqual(seen, sorted(seen, key=ids.index))


if __name__ == "__main__":
    unittest.main()
