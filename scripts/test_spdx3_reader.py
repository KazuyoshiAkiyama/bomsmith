#!/usr/bin/env python3
import base64
import json
import pathlib
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
ORACLE = ROOT / "formal/.lake/build/bin/oracle"
CONTEXT = str(ROOT / "spec-sources/spdx-context.jsonld")
WORK = ROOT / "target/spdx3-reader-tests"
CORE = "https://spdx.org/rdf/3.0.1/terms/Core/"
CASES = json.loads((ROOT / "tests/spdx3-reader/cases.json").read_text(encoding="utf-8"))["cases"]
READER_KINDS = ("unread-input", "lone-surrogate")


def convert(path):
    losses = path.with_suffix(".losses")
    losses.unlink(missing_ok=True)
    p = subprocess.run([str(ORACLE), "convert", "spdx3", CONTEXT, str(path), str(path.with_suffix(".out")),
                        str(path.with_suffix(".report")), "--loss-list", str(losses)], capture_output=True)
    if p.returncode:
        return p.returncode, []
    entries = json.loads(losses.read_text(encoding="utf-8"))["losses"]
    return 0, [e["location"]["field"] for e in entries if e["kind"] in READER_KINDS]


def values(path):
    out = subprocess.run([str(ORACLE), "read-jsonld", CONTEXT, str(path), "--nt"], capture_output=True, check=True).stdout
    rows = [line.split("\t") for line in out.decode("utf-8").splitlines()]
    return {p.removeprefix(CORE): o for s, p, o in rows if s == "https://e.org/p" and not p.endswith("#type")}


class Reader(unittest.TestCase):
    def test_cases(self):
        WORK.mkdir(parents=True, exist_ok=True)
        for case in CASES:
            with self.subTest(case["name"]):
                path = WORK / f"{case['name']}.json"
                path.write_bytes(case["input"].encode() if "input" in case else base64.b64decode(case["inputBase64"]))
                reads = case["expect"] == "read" or "reported" in case
                code, reported = convert(path)
                self.assertEqual((code, reported), (0 if reads else 2, case.get("reported", [])))
                if "values" in case:
                    self.assertEqual(values(path), case["values"])


if __name__ == "__main__":
    unittest.main()
