#!/usr/bin/env python3
import base64
import fractions
import json
import pathlib
import random
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
ORACLE = ROOT / "formal/.lake/build/bin/oracle"
CONTEXT = str(ROOT / "spec-sources/spdx-context.jsonld")
WORK = ROOT / "target/spdx3-reader-tests"
CORE = "https://spdx.org/rdf/3.0.1/terms/Core/"
CASES = json.loads((ROOT / "tests/spdx3-reader/cases.json").read_text(encoding="utf-8"))["cases"]


def convert(path):
    losses = path.with_suffix(".losses")
    losses.unlink(missing_ok=True)
    p = subprocess.run([str(ORACLE), "convert", "spdx3", CONTEXT, str(path), str(path.with_suffix(".out")),
                        str(path.with_suffix(".report")), "--loss-list", str(losses)], capture_output=True)
    if p.returncode:
        return p.returncode, []
    return 0, [e["location"] for e in json.loads(losses.read_text(encoding="utf-8"))["unread"]]


def values(path):
    out = subprocess.run([str(ORACLE), "read-jsonld", CONTEXT, str(path), "--nt"], capture_output=True, check=True).stdout
    rows = [line.split("\t") for line in out.decode("utf-8").splitlines()]
    return {p.removeprefix(CORE): o for s, p, o in rows if s == "https://e.org/p" and not p.endswith("#type")}


class Reader(unittest.TestCase):
    def setUp(self):
        WORK.mkdir(parents=True, exist_ok=True)

    def test_cases(self):
        for case in CASES:
            with self.subTest(case["name"]):
                path = WORK / f"{case['name']}.json"
                path.write_bytes(case["input"].encode() if "input" in case else base64.b64decode(case["inputBase64"]))
                reads = case["expect"] == "read" or "reported" in case
                code, reported = convert(path)
                self.assertEqual((code, reported), (0 if reads else 2, case.get("reported", [])))
                if "values" in case:
                    self.assertEqual(values(path), case["values"])

    def test_a_number_keeps_its_exact_value(self):
        random.seed(1)
        numbers = [f"{random.choice(['', '-'])}{random.randint(0, 10 ** random.randint(0, 25))}"
                   f"{random.choice(['', '.' + str(random.randint(0, 10 ** random.randint(0, 25))).zfill(3)])}"
                   f"{random.choice(['', 'e', 'E+', 'e-'])}" for _ in range(250)]
        numbers = [n + str(random.randint(0, 30)) if n[-1] in "eE+-" else n for n in numbers]
        path = WORK / "numbers.json"
        fields = "".join(f',"n{i}":{n}' for i, n in enumerate(numbers))
        path.write_text('{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":['
                        '{"type":"software_Package","spdxId":"https://e.org/p"' + fields + "}]}")
        got = values(path)
        for i, n in enumerate(numbers):
            with self.subTest(n):
                self.assertRegex(got[f"n{i}"], r"\A-?(0|[1-9][0-9]*)(\.[0-9]*[1-9])?\Z")
                self.assertEqual(fractions.Fraction(got[f"n{i}"]), fractions.Fraction(n))

    def test_a_number_with_too_many_decimal_places_is_refused(self):
        for n, code in (("1e-62", 0), ("1e-63", 2), ("1e-100000000", 2)):
            for field in ("x", "security_score"):
                with self.subTest(n[:20], field=field):
                    path = WORK / "places.json"
                    path.write_text('{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":['
                                    '{"type":"software_Package","spdxId":"https://e.org/p","' + field + '":' + n + "}]}")
                    path.with_suffix(".out").unlink(missing_ok=True)
                    self.assertEqual(convert(path)[0], code)
                    self.assertEqual(path.with_suffix(".out").exists(), code == 0)

    def test_a_value_that_has_no_term_is_refused(self):
        for value, code in (("null", 2), ("[1, null]", 2), ("[[1]]", 2), ("[1]", 0), ("[]", 0)):
            with self.subTest(value):
                path = WORK / "no-term.json"
                path.write_text('{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":['
                                '{"type":"software_Package","spdxId":"https://e.org/p","x":' + value + "}]}")
                self.assertEqual(convert(path)[0], code)

    def test_the_loss_list_holds_a_small_number(self):
        for n in ("1e-11", "1e-60", "-2.50e-30"):
            with self.subTest(n):
                path = WORK / "small.json"
                path.write_text('{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":['
                                '{"type":"software_Package","spdxId":"https://e.org/p","x":' + n + "}]}")
                self.assertEqual(convert(path)[0], 0)
                losses = json.loads(path.with_suffix(".losses").read_text(), parse_float=fractions.Fraction)["losses"]
                self.assertEqual([e["original"] for e in losses if e["location"]["field"] == "/x"], [fractions.Fraction(n)])


if __name__ == "__main__":
    unittest.main()
