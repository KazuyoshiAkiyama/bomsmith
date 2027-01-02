#!/usr/bin/env python3
import itertools
import json
import pathlib
import re
import subprocess
import tempfile
import unittest

import figures
import test_diff
from binary import BOMSMITH
from random_spdx2 import random_document
from test_diff import CONTEXT, cyclonedx, package, spdx2

SECOND = "https://e.org/2"
ROOT = ("DOCUMENT", "DESCRIBES", "a")


def merge(*documents, policy=None, options=(), names=None):
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d)
        inputs = [d / name for name in names or [f"{i}.json" for i in range(len(documents))]]
        for path, document in zip(inputs, documents):
            path.parent.mkdir(exist_ok=True)
            path.write_text(json.dumps(document), encoding="utf-8")
        options = list(options)
        if policy is not None:
            (d / "policy.toml").write_text(policy, encoding="utf-8")
            options += ["--policy", d / "policy.toml"]
        p = subprocess.run([BOMSMITH, "merge", CONTEXT, d / "out", d / "report", *options, *inputs], capture_output=True, text=True, timeout=60)
        out, report = (json.loads((d / f).read_text(encoding="utf-8")) if (d / f).exists() else None for f in ("out", "report"))
        return p, out, report


def as_spdx3(document):
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d)
        (d / "i").write_text(json.dumps(document), encoding="utf-8")
        subprocess.run([BOMSMITH, "convert", "cdx" if "bomFormat" in document else "json", CONTEXT, d / "i", d / "o", d / "r"], capture_output=True, check=True, timeout=60)
        return json.loads((d / "o").read_text(encoding="utf-8"))


def nodes(out, kind):
    return [n for n in out["@graph"] if n["type"] == kind]


def resolve(field, use, **more):
    return "\n".join(["[[resolve]]", f'field = "{field}"', f'use = "{use}"', 'reason = "r"', *(f'{k} = "{v}"' for k, v in more.items())]) + "\n"


class Merge(unittest.TestCase):
    def merged(self, *documents, **options):
        p, out, report = merge(*documents, **options)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return out, report

    def rules_broken(self, out):
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d, "o")
            path.write_text(json.dumps(out), encoding="utf-8")
            subprocess.run([BOMSMITH, "validate", "spdx3", CONTEXT, path, pathlib.Path(d, "r")], capture_output=True, timeout=60)
            checks = json.loads(pathlib.Path(d, "r").read_text(encoding="utf-8"))["checks"]
        return {(r["rule"], r["message"]) for c in checks for r in c["results"] if r["severity"] == "violation"}

    def assert_conforms(self, out):
        self.assertEqual(self.rules_broken(out), set())

    def assert_same(self, old, new):
        p, report = test_diff.run(old, new)
        self.assertEqual((p.returncode, report), (0, test_diff.NOTHING))

    def with_archive(self, number, digit, created, file="a-1.tgz", namespace=None, more=()):
        checksums = [{"algorithm": "SHA256", "checksumValue": digit * 64}, *more]
        document = spdx2(package("a", "1", "pkg:npm/a@1", packageFileName=file, checksums=checksums), relationships=[ROOT],
                         namespace=namespace or f"https://e.org/{number}")
        document["creationInfo"] = {"created": created, "creators": [f"Tool: t{number}"]}
        return document

    def archives(self, out):
        """The name, the checksums, and the date of each distribution file of the output."""
        graph = {n.get("spdxId", n.get("@id")): n for n in out["@graph"]}
        files = [graph[to] for r in nodes(out, "Relationship") if r["relationshipType"] == "hasDistributionArtifact" for to in r["to"]]
        self.assertEqual(len(files), len(nodes(out, "software_File")))
        created = lambda f: (f["creationInfo"] if isinstance(f["creationInfo"], dict) else graph[f["creationInfo"]])["created"]
        return sorted((f["name"], "".join(sorted(h["hashValue"][0] for h in f["verifiedUsing"])), created(f)) for f in files)

    def test_the_newer_sbom_has_the_checksum_of_a_distribution_file(self):
        sha1 = [{"algorithm": "SHA1", "checksumValue": "9" * 40}]
        inputs = [self.with_archive(1, "1", "2026-01-01T00:00:00Z", more=sha1), self.with_archive(2, "2", "2026-03-01T00:00:00Z"), self.with_archive(3, "3", "2026-02-01T00:00:00Z")]
        for order in itertools.permutations(inputs):
            with self.subTest([d["documentNamespace"] for d in order]):
                out, report = self.merged(*order)
                self.assertEqual(self.archives(out), [("a-1.tgz", "2", "2026-03-01T00:00:00Z")])
                self.assertEqual(report["conflicts"], [])
                self.assertTrue(report["replaced"])
                self.assert_conforms(out)

    def test_a_replaced_checksum_gives_a_warning(self):
        older, newer = self.with_archive(1, "1", "2026-01-01T00:00:00Z"), self.with_archive(2, "2", "2026-03-01T00:00:00Z")
        for order in ((older, newer), (newer, older)):
            p, _, report = merge(*order)
            of_newer = report["inputs"][order.index(newer)]["input"]
            one, two = "sha256:" + "1" * 64, "sha256:" + "2" * 64
            self.assertIn(f"warning: a 1: hashes: a-1.tgz {two} of 2026-03-01T00:00:00Z replaces a-1.tgz {one} of 2026-01-01T00:00:00Z ({of_newer})\n", p.stdout)
            self.assertEqual(report["replaced"], [{"component": "a 1", "field": "hashes", "newer": f"a-1.tgz {two}", "newerCreated": "2026-03-01T00:00:00Z", "newerInput": of_newer,
                                                        "older": f"a-1.tgz {one}", "olderCreated": "2026-01-01T00:00:00Z", "decidedBy": "created"}])

    def test_the_order_decides_between_files_of_one_date(self):
        same_day = [self.with_archive(i, str(i), "2026-01-01T00:00:00Z") for i in (1, 2)]
        for order, digit in ((same_day, "2"), (same_day[::-1], "1")):
            out, report = self.merged(*order)
            self.assertEqual(([hashes for _, hashes, _ in self.archives(out)], [r["decidedBy"] for r in report["replaced"]]), ([digit], ["order"]))
        for use, digit in (("first", "1"), ("last", "2")):
            out, report = self.merged(*same_day, policy=resolve("hashes", use, name="a 1"))
            self.assertEqual([(name, hashes) for name, hashes, _ in self.archives(out)], [("a-1.tgz", digit)])

    def test_a_policy_decides_before_the_date(self):
        older, newer = self.with_archive(1, "1", "2026-01-01T00:00:00Z"), self.with_archive(2, "2", "2026-03-01T00:00:00Z")
        out, report = self.merged(older, newer, policy=resolve("hashes", "first"))
        self.assertEqual((self.archives(out)[0][1], report["replaced"]), ("1", []))

    def test_distribution_files_that_are_not_in_doubt(self):
        older = self.with_archive(1, "1", "2026-01-01T00:00:00Z")
        for name, newer, files in (("equal", self.with_archive(2, "1", "2026-03-01T00:00:00Z"), ["a-1.tgz"]),
                                   ("another name", self.with_archive(2, "2", "2026-03-01T00:00:00Z", file="a-1.whl"), ["a-1.tgz", "a-1.whl"])):
            with self.subTest(name):
                out, report = self.merged(older, newer)
                self.assertEqual(([f[0] for f in self.archives(out)], report["replaced"]), (files, []))

    def files_of(self, out):
        """Each package of the output with the first digits of its distribution files."""
        graph = {n.get("spdxId", n.get("@id")): n for n in out["@graph"]}
        return sorted({(graph[r["from"]]["name"], h["hashValue"][0]) for r in nodes(out, "Relationship") if r["relationshipType"] == "hasDistributionArtifact"
                       for to in r["to"] for h in graph[to]["verifiedUsing"]})

    def test_the_newest_date_wins_in_every_order(self):
        weak = self.with_archive(2, "2", "2026-02-01T00:00:00Z")
        weak["packages"][0]["checksums"] = [{"algorithm": "SHA1", "checksumValue": "2" * 40}]
        first = self.with_archive(1, "1", "2026-01-01T00:00:00Z")
        for name, inputs, files in (("the newest agrees with the oldest", (first, self.with_archive(2, "2", "2026-02-01T00:00:00Z"), self.with_archive(3, "1", "2026-03-01T00:00:00Z")), ["1"]),
                                    ("one has no common algorithm", (first, weak, self.with_archive(3, "3", "2026-03-01T00:00:00Z")), ["2", "3"])):
            for order in itertools.permutations(inputs):
                with self.subTest(name, order=[d["documentNamespace"] for d in order]):
                    self.assertEqual(self.files_of(self.merged(*order)[0]), [("a", digit) for digit in files])

    def of_two_packages(self, number, date, **digits):
        packages = [package(name, "1", f"pkg:npm/{name}@1", packageFileName="src.tgz", checksums=[{"algorithm": "SHA256", "checksumValue": digit * 64}]) for name, digit in digits.items()]
        document = spdx2(*packages, relationships=[("DOCUMENT", "DESCRIBES", "a")], namespace=f"https://e.org/{number}")
        document["creationInfo"]["created"] = date
        return document

    def test_the_file_of_another_package_stays(self):
        for old, new, expected in (({"a": "1", "b": "1"}, {"a": "2", "b": "1"}, [("a", "2"), ("b", "1")]), ({"a": "1", "b": "2"}, {"a": "2"}, [("a", "2"), ("b", "2")])):
            older, newer = self.of_two_packages(1, "2026-01-01T00:00:00Z", **old), self.of_two_packages(2, "2026-03-01T00:00:00Z", **new)
            for order in ((older, newer), (newer, older)):
                with self.subTest(old=old, new=new, newer_first=order[0] is newer):
                    self.assertEqual(self.files_of(self.merged(*order)[0]), expected)

    def test_one_file_element_of_two_packages(self):
        shared = as_spdx3(self.of_two_packages(1, "2026-01-01T00:00:00Z", a="1", b="1"))
        of_a, of_b = (r for r in shared["@graph"] if r.get("relationshipType") == "hasDistributionArtifact")
        shared["@graph"] = [n for n in shared["@graph"] if n.get("spdxId") != of_b["to"][0]]
        for n in shared["@graph"]:
            if "element" in n:
                n["element"] = [e for e in n["element"] if e != of_b["to"][0]]
        of_b["to"] = list(of_a["to"])
        for digits, expected in (({"a": "2"}, [("a", "2"), ("b", "1")]), ({"a": "2", "b": "3"}, [("a", "2"), ("b", "3")])):
            newer = self.of_two_packages(2, "2026-03-01T00:00:00Z", **digits)
            for order in ((shared, newer), (newer, shared)):
                with self.subTest(digits=digits, newer_first=order[0] is newer):
                    out, _ = self.merged(*order)
                    self.assertEqual(self.files_of(out), expected)
                    self.assert_conforms(out)

    def test_statements_about_the_replaced_file_go_with_it(self):
        older, newer = (as_spdx3(self.with_archive(i, str(i), f"2026-0{i}-01T00:00:00Z")) for i in (1, 2))
        file = nodes(older, "software_File")[0]
        about = {"creationInfo": file["creationInfo"]}
        older["@graph"] += [{"type": "Annotation", "spdxId": "urn:note", "annotationType": "review", "subject": file["spdxId"], "statement": "old bytes", **about},
                            {"type": "software_Snippet", "spdxId": "urn:snippet", "software_snippetFromFile": file["spdxId"], "software_byteRange": {"type": "PositiveIntegerRange", "beginIntegerRange": 1, "endIntegerRange": 2}, **about}]
        for order in ((older, newer), (newer, older)):
            out, _ = self.merged(*order)
            self.assertEqual((self.files_of(out), nodes(out, "Annotation"), nodes(out, "software_Snippet")), ([("a", "2")], [], []))
            self.assert_conforms(out)

    def test_several_files_of_one_name_in_one_input(self):
        older, newer = (as_spdx3(self.with_archive(i, str(i), f"2026-0{i}-01T00:00:00Z")) for i in (1, 2))
        file = nodes(older, "software_File")[0]
        link = next(r for r in older["@graph"] if r.get("relationshipType") == "hasDistributionArtifact")
        older["@graph"].append({**file, "spdxId": "urn:five", "verifiedUsing": [{"type": "Hash", "algorithm": "sha256", "hashValue": "5" * 64}]})
        link["to"].append("urn:five")
        self.assertEqual(self.files_of(self.merged(older, spdx2(package("z", "1"), namespace=SECOND))[0]), [("a", "1"), ("a", "5")])
        for order in ((older, newer), (newer, older)):
            out, report = self.merged(*order)
            self.assertEqual((self.files_of(out), len(report["replaced"])), ([("a", "2")], 2))

    def with_values(self, number, created, kind="software_Package", **values):
        """An SPDX 3 document with one package. Each dictionary becomes DictionaryEntry objects."""
        entries = lambda v: [{"type": "DictionaryEntry", "key": k, "value": x} for k, x in v.items()] if isinstance(v, dict) else v
        iri = f"https://e.org/{number}#"
        document = {"type": "SpdxDocument", "spdxId": iri + "d", "creationInfo": "_:c", "rootElement": [iri + "a"], "profileConformance": ["core", "software"]}
        element = {"type": kind, "spdxId": iri + "a", "creationInfo": "_:c", "name": "a", "software_packageVersion": "1", "software_packageUrl": "pkg:npm/a@1"}
        info = {"type": "CreationInfo", "@id": "_:c", "specVersion": "3.0.1", "created": created, "createdBy": [iri + "me"]}
        return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                "@graph": [info, {"type": "Person", "spdxId": iri + "me", "creationInfo": "_:c", "name": "Ann"}, {**element, **{k: entries(v) for k, v in values.items()}}, document]}

    def values_of(self, out, name):
        values = nodes(out, "ai_AIPackage" if name.startswith("ai_") else "software_Package")[0].get(name, [])
        return sorted(f"{v['key']} {v['value']}" if isinstance(v, dict) else v for v in values)

    def test_the_newer_sbom_decides_between_values_that_contradict_each_other(self):
        days = ("2026-01-01T00:00:00Z", "2026-02-01T00:00:00Z", "2026-03-01T00:00:00Z")
        cases = [("supportLevel", "supportLevel", [["support"], ["endOfSupport"]], ["endOfSupport"], [("endOfSupport", "support")]),
                 ("supportLevel", "supportLevel", [["support"], ["limitedSupport"], ["support"]], ["support"], [("support", "limitedSupport")]),
                 ("supportLevel", "supportLevel", [["support"], ["support", "deployed"]], ["deployed", "support"], []),
                 ("supportLevel", "supportLevel", [["support"], ["noAssertion"]], ["support"], []),
                 ("supportLevel", "supportLevel", [["support", "deployed"], ["support"]], ["support"], [("support", "deployed")]),
                 ("supportLevel", "supportLevel", [["support"], ["support", "endOfSupport"], ["endOfSupport"]], ["endOfSupport"], [("endOfSupport", "support")]),
                 ("ai_metric", "metric", [{"accuracy": "0.9"}, {"accuracy": "noAssertion"}], ["accuracy noAssertion"], [("accuracy noAssertion", "accuracy 0.9")]),
                 ("supportLevel", "supportLevel", [["support"], []], ["support"], []),
                 ("ai_metric", "metric", [{"accuracy": "0.1", "recall": "0.5"}, {"accuracy": "0.9"}], ["accuracy 0.9", "recall 0.5"], [("accuracy 0.9", "accuracy 0.1")]),
                 ("ai_hyperparameter", "hyperparameter", [{"rate": "0.1"}, {"rate": "0.1", "depth": "3"}], ["depth 3", "rate 0.1"], [])]
        for name, field, values, expected, replaced in cases:
            kind = "ai_AIPackage" if name.startswith("ai_") else "software_Package"
            inputs = [self.with_values(i, day, kind, **{name: v}) for i, (day, v) in enumerate(zip(days, values))]
            for order in itertools.permutations(inputs):
                with self.subTest(name, values=values, order=[inputs.index(d) for d in order]):
                    out, report = self.merged(*order)
                    self.assertEqual(self.values_of(out, name), expected)
                    self.assertEqual([(r["component"], r["field"], r["newer"], r["older"]) for r in report["replaced"]], [("a 1", field, *pair) for pair in replaced])
                    self.assert_conforms(out)

    def app(self, place, iri="https://acme.example/app", kind="software_Package", **values):
        base = f"https://e.org/{place}#"
        elements = [{"type": "Organization", "spdxId": base + "acme", "name": "Acme"}, {"type": kind, "spdxId": iri, "name": "app", **values},
                    {"type": "SpdxDocument", "spdxId": base + "d", "rootElement": [iri], "profileConformance": ["core", "software"]}]
        info = {"type": "CreationInfo", "@id": "_:c", "specVersion": "3.0.1", "created": f"2026-01-0{place}T00:00:00Z", "createdBy": [base + "acme"]}
        return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [info, *({**e, "creationInfo": "_:c"} for e in elements)]}

    def test_an_unknown_value_gives_way_to_a_value(self):
        unknown, acme = "https://spdx.org/rdf/3.0.1/terms/Core/NoAssertionElement", "https://e.org/2#acme"
        cases = [("suppliedBy", unknown, acme, "https://e.org/1#acme"), ("originatedBy", [unknown], [acme], ["https://e.org/1#acme"]),
                 ("ai_autonomyType", "noAssertion", "yes", "yes"), ("ai_useSensitivePersonalInformation", "noAssertion", "no", "no"),
                 ("software_copyrightText", "NOASSERTION", "(c) A", "(c) A")]
        for name, nothing, value, expected in cases:
            kind = "ai_AIPackage" if name.startswith("ai_") else "software_Package"
            first, last = (self.app(1, kind=kind, **{name: nothing}), self.app(2, kind=kind, **{name: value}))
            for order in ((first, last), (last, first)):
                with self.subTest(name, known_first=order[0] is last):
                    out, _ = self.merged(*order)
                    found = nodes(out, kind)[0][name]
                    agents = {n["spdxId"]: n["name"] for n in nodes(out, "Organization")}
                    named = lambda v: [agents.get(x, x) for x in (v if isinstance(v, list) else [v])]
                    self.assertEqual(named(found), ["Acme"] if value in (acme, [acme]) else [expected])
            with self.subTest(name, both="unknown"):
                out, _ = self.merged(first, self.app(2, kind=kind, **{name: nothing}))
                self.assertEqual(str(nodes(out, kind)[0][name]), str(nothing).replace("https://spdx.org/rdf/3.0.1/terms/Core/", ""))

    def test_a_package_url_without_the_version_disagrees(self):
        hashed = {"verifiedUsing": [{"type": "Hash", "algorithm": "sha256", "hashValue": "1" * 64}]}
        short, full = {"software_packageUrl": "pkg:npm/app"}, {"software_packageUrl": "pkg:npm/app@1"}
        for more in ({}, {"software_packageVersion": "1"}, {"software_packageVersion": "2"}, hashed):
            for order in ((short, full), (full, short)):
                with self.subTest((more, order)):
                    p, _, report = merge(*(self.app(i, **c, **more) for i, c in enumerate(order, 1)))
                    self.assertEqual((p.returncode, [c["field"] for c in report["conflicts"]]), (1, ["purl"]))

    def test_an_unknown_target_beside_a_known_one_stays(self):
        inputs = [self.app(i, software_packageVersion="1") for i in (1, 2)]
        for document in inputs:
            document["@graph"] += [{"type": "software_Package", "spdxId": "https://acme.example/b", "creationInfo": "_:c", "name": "b", "software_packageVersion": "1"},
                                   {"type": "Relationship", "spdxId": "https://acme.example/r", "creationInfo": "_:c", "from": "https://acme.example/app", "relationshipType": "dependsOn",
                                    "to": ["NoAssertionElement", "https://acme.example/b"], "completeness": "incomplete"}]
        out, _ = self.merged(*inputs)
        targets = [n["to"] for n in out["@graph"] if n.get("relationshipType") == "dependsOn"]
        self.assertEqual([len(to) for to in targets], [2])

    def test_an_unknown_value_of_one_input_does_not_stay_beside_a_known_one(self):
        both, known = (self.app(i, software_packageVersion="1", software_attributionText=v) for i, v in ((1, ["NOASSERTION", "q"]), (2, ["q"])))
        for order in ((both, known), (known, both)):
            out, _ = self.merged(*order)
            self.assertEqual(nodes(out, "software_Package")[0]["software_attributionText"], ["q"])

    def test_an_unknown_data_license_gives_way(self):
        known = "https://spdx.org/licenses/CC0-1.0"
        inputs = [self.app(i, software_packageVersion="1") for i in (1, 2)]
        for document, license in zip(inputs, ("expandedlicensing_NoAssertionLicense", known)):
            document["@graph"][3]["dataLicense"] = license
        for order in (inputs, inputs[::-1]):
            out, _ = self.merged(*order)
            self.assertEqual(nodes(out, "SpdxDocument")[0]["dataLicense"], known)

    def test_a_complete_list_with_an_unknown_target_does_not_complete_another(self):
        inputs = [self.app(i, software_packageVersion="1") for i in (1, 2)]
        for document, to, completeness in zip(inputs, ("NoAssertionElement", "https://acme.example/b"), ("complete", "noAssertion")):
            document["@graph"] += [{"type": "software_Package", "spdxId": "https://acme.example/b", "creationInfo": "_:c", "name": "b", "software_packageVersion": "1"},
                                   {"type": "Relationship", "spdxId": "https://acme.example/r", "creationInfo": "_:c", "from": "https://acme.example/app", "relationshipType": "contains", "to": [to], "completeness": completeness}]
        self.assertEqual(merge(*inputs)[0].returncode, 2)

    def with_licenses(self, i, *licenses, iri="https://e.org/{i}#r{k}"):
        document = self.app(i, iri=f"https://e.org/{i}#app", software_packageUrl="pkg:npm/app@1")
        for k, (license, fields) in enumerate(licenses):
            to = f"https://e.org/{i}#{license}"
            document["@graph"] += [{"type": "Relationship", "spdxId": iri.format(i=i, k=k), "creationInfo": "_:c", "from": f"https://e.org/{i}#app", "relationshipType": "hasDeclaredLicense", "to": [to], **fields}]
            if all(n.get("spdxId") != to for n in document["@graph"]):
                document["@graph"].append({"type": "simplelicensing_LicenseExpression", "spdxId": to, "creationInfo": "_:c", "simplelicensing_licenseExpression": license})
        return document

    def licenses_of(self, out):
        text = {n["spdxId"]: n["simplelicensing_licenseExpression"] for n in nodes(out, "simplelicensing_LicenseExpression")}
        return sorted((text[to], n.get("comment")) for n in out["@graph"] if n.get("relationshipType") == "hasDeclaredLicense" for to in n["to"])

    def test_licenses_pair_by_content_in_every_order(self):
        mit, bsd, again = ("MIT", {"comment": "in a.c"}), ("BSD-3-Clause", {"comment": "in b.c"}), ("MIT", {"comment": "in c.c"})
        expected = [("BSD-3-Clause", "in b.c"), ("MIT", "in a.c"), ("MIT", "in c.c")]
        for first in itertools.permutations((mit, bsd, again)):
            for last in itertools.permutations((mit, bsd, again)):
                out, _ = self.merged(self.with_licenses(1, *first), self.with_licenses(2, *last))
                self.assertEqual(self.licenses_of(out), expected)
        for order in (([mit, bsd], [bsd, again, mit]), ([bsd, again, mit], [mit, bsd])):
            out, _ = self.merged(*(self.with_licenses(i, *of) for i, of in enumerate(order, 1)))
            self.assertEqual(self.licenses_of(out), expected)

    def test_a_repeated_license_joins_the_equal_one(self):
        mit = ("MIT", {})
        out, _ = self.merged(self.with_licenses(1, mit), self.with_licenses(2, mit, mit))
        self.assertEqual(self.licenses_of(out), [("MIT", None)])

    def test_a_relationship_without_a_comment_pairs_first(self):
        plain, a, b = ("MIT", {}), ("MIT", {"comment": "a"}), ("MIT", {"comment": "b"})
        for first, last in (([a], [plain, b]), ([plain, a], [b])):
            for order in itertools.product((1, -1), repeat=2):
                out, _ = self.merged(*(self.with_licenses(i, *of[::step]) for i, of, step in zip((1, 2), (first, last), order)))
                self.assertEqual(self.licenses_of(out), [("MIT", "a"), ("MIT", "b")])

    def test_licenses_pair_in_every_notation(self):
        mit, isc = ("MIT", {"comment": "a"}), ("ISC", {"comment": "b"})
        for change in ({"simplelicensing_licenseListVersion": "3.25.0"}, {"name": "a name"}):
            last = self.with_licenses(2, isc, mit)
            for element in last["@graph"]:
                if element["type"] == "simplelicensing_LicenseExpression":
                    element.update(change)
            out, _ = self.merged(self.with_licenses(1, mit, isc), last)
            self.assertEqual(self.licenses_of(out), [("ISC", "b"), ("MIT", "a")])

    def test_an_unknown_license_beside_a_known_one_does_not_disagree(self):
        first, last = self.with_licenses(1, ("MIT", {"comment": "a"})), self.with_licenses(2, ("MIT", {"comment": "a"}), ("ISC", {"comment": "n"}))
        last["@graph"][-2]["to"] = ["expandedlicensing_NoAssertionLicense"]
        for order in ((first, last), (last, first)):
            out, _ = self.merged(*order)
            self.assertEqual(sorted(n["comment"] for n in out["@graph"] if n.get("relationshipType") == "hasDeclaredLicense"), ["a", "n"])

    def test_an_unknown_license_never_pairs_with_another_comment(self):
        def unknown(document, *places):
            relationships = [n for n in document["@graph"] if n.get("relationshipType") == "hasDeclaredLicense"]
            for place in places:
                relationships[place]["to"] = ["expandedlicensing_NoAssertionLicense"]
            return document
        first = unknown(self.with_licenses(1, ("MIT", {"comment": "a"}), ("ISC", {"comment": "b"})), 1)
        last = unknown(self.with_licenses(2, ("MIT", {"comment": "a"}), ("ISC", {"comment": "c"})), 1)
        for order in ((first, last), (last, first)):
            out, _ = self.merged(*order)
            self.assertEqual(sorted(n["comment"] for n in out["@graph"] if n.get("relationshipType") == "hasDeclaredLicense"), ["a", "b", "c"])

    def test_two_comments_on_one_license_still_disagree(self):
        bsd = ("BSD-3-Clause", {"comment": "in b.c"})
        p, _, report = merge(self.with_licenses(1, ("MIT", {"comment": "x"}), bsd), self.with_licenses(2, bsd, ("MIT", {"comment": "y"})))
        self.assertEqual((p.returncode, [(c["first"], c["last"]) for c in report["conflicts"]]), (1, [("x", "y")]))

    def with_ancestor(self, i, name, to, imports=(), **fields):
        document = self.app(i, iri=f"https://e.org/{i}#c", software_packageUrl="pkg:npm/c@1", name="c", software_packageVersion="1")
        document["@graph"] += [{"type": "software_Package", "spdxId": f"https://e.org/{i}#other", "creationInfo": "_:c", "name": "other", "software_packageVersion": "1"},
                               {"type": "Relationship", "spdxId": f"https://e.org/{i}#{name}", "creationInfo": "_:c", "from": f"https://e.org/{i}#c", "relationshipType": "descendantOf", "to": to, **fields}]
        if imports:
            document["@graph"][3]["import"] = [{"type": "ExternalMap", "externalSpdxId": x} for x in imports]
        return document

    def test_a_relationship_whose_ends_become_one_leaves_the_output(self):
        plain = self.app(1, iri="https://e.org/1#c", software_packageUrl="pkg:npm/c@1", name="c", software_packageVersion="1")
        for to, left in ((["https://e.org/1#c"], []), (["https://e.org/1#c", "https://e.org/2#other"], [1])):
            for order in (1, -1):
                with self.subTest((to, order)):
                    inputs = [plain, self.with_ancestor(2, "r", to, imports=["https://e.org/1#c"])][::order]
                    out, report = self.merged(*inputs)
                    self.assertEqual([len(n["to"]) for n in out["@graph"] if n.get("relationshipType") == "descendantOf"], left)
                    self.assertEqual(report["joinedEnds"], [{"component": "c 1", "relationshipType": "descendantOf"}])

    def test_nothing_refers_to_a_relationship_that_left_the_output(self):
        ancestor = self.with_ancestor(1, "r", ["https://e.org/2#c"], imports=["https://e.org/2#c"])
        other, late = (self.app(i, iri=f"https://e.org/{i}#c", software_packageUrl="pkg:npm/c@1", name="c", software_packageVersion="1") for i in (2, 3))
        for document, i in ((other, 2), (late, 3)):
            document["@graph"].append({"type": "Annotation", "spdxId": f"https://e.org/{i}#note", "creationInfo": "_:c", "annotationType": "other", "subject": "https://e.org/1#r", "statement": "x"})
        out, report = self.merged(ancestor, other, late)
        self.assertNotIn("https://e.org/1#r", json.dumps(out))
        self.assertEqual([i["leftOut"] for i in report["inputs"]][1:], [["annotation of a relationship"]] * 2)
        self.assertEqual(report["joinedEnds"], [{"component": "c 1", "relationshipType": "descendantOf"}])

    def test_nothing_refers_to_another_name_of_a_relationship_that_left(self):
        documents = [self.with_ancestor(i, "r", ["https://e.org/3#c"], imports=["https://e.org/3#c"]) for i in (1, 2)]
        last = self.app(3, iri="https://e.org/3#c", software_packageUrl="pkg:npm/c@1", name="c", software_packageVersion="1")
        last["@graph"].append({"type": "Annotation", "spdxId": "https://e.org/3#note", "creationInfo": "_:c", "annotationType": "other", "subject": "https://e.org/2#r", "statement": "x"})
        document = next(n for n in last["@graph"] if n["type"] == "SpdxDocument")
        document["import"] = [{"type": "ExternalMap", "externalSpdxId": "https://e.org/2#r"}]
        out, _ = self.merged(*documents, last)
        self.assertNotRegex(json.dumps(out), "https://e.org/[12]#r")

    def test_a_relationship_without_its_joined_target_joins_an_equal_one(self):
        first = self.with_ancestor(1, "r", ["https://e.org/1#other"])
        last = self.with_ancestor(2, "r", ["https://e.org/1#c", "https://e.org/2#other"], imports=["https://e.org/1#c"])
        for document in (first, last):
            document["@graph"][4]["software_packageUrl"] = "pkg:npm/other@1"
        out, _ = self.merged(first, last)
        self.assertEqual(sum(n.get("relationshipType") == "descendantOf" for n in out["@graph"]), 1)

    def test_a_relationship_to_itself_of_an_input_stays(self):
        out, report = self.merged(self.with_ancestor(1, "r", ["https://e.org/1#c"]), self.with_ancestor(2, "r", ["https://e.org/2#c"]))
        self.assertEqual([n["to"] == [n["from"]] for n in out["@graph"] if n.get("relationshipType") == "descendantOf"], [True])
        self.assertEqual(report["joinedEnds"], [])

    def test_a_value_that_says_none_is_known(self):
        none = "https://spdx.org/rdf/3.0.1/terms/Core/NoneElement"
        for name, value, other in (("suppliedBy", none, "https://e.org/2#acme"), ("software_copyrightText", "NONE", "(c) A")):
            with self.subTest(name):
                p, _, report = merge(self.app(1, **{name: value}), self.app(2, **{name: other}))
                self.assertEqual((p.returncode, len(report["conflicts"])), (1, 1))

    def test_an_unknown_supplier_is_no_evidence_for_one_component(self):
        unknown = "https://spdx.org/rdf/3.0.1/terms/Core/NoAssertionElement"
        for supplier, count in ((lambda i: unknown, 2), (lambda i: f"https://e.org/{i}#nobody", 2), (lambda i: f"https://e.org/{i}#acme", 1)):
            inputs = [self.app(i, iri=f"https://e.org/{i}#app", software_packageVersion="1", suppliedBy=supplier(i)) for i in (1, 2)]
            for i, document in enumerate(inputs, 1):
                document["@graph"].append({"type": "Organization", "spdxId": f"https://e.org/{i}#nobody", "creationInfo": "_:c", "name": "NOASSERTION"})
            with self.subTest(supplier(1)):
                out, _ = self.merged(*inputs)
                self.assertEqual(len(nodes(out, "software_Package")), count)

    def test_one_iri_with_a_version_in_one_input_is_one_component(self):
        one, two, purl_of_two = {"software_packageVersion": "1"}, {"software_packageVersion": "2"}, {"software_packageUrl": "pkg:npm/app@2"}
        with_epoch = {"software_packageVersion": "1:2", "software_packageUrl": "pkg:rpm/rhel/app@2?epoch=1"}
        for cases, versions in (([{}, one], ["1"]), ([one, {}], ["1"]), ([{}, one, {}], ["1"]), ([two, purl_of_two], ["2"]),
                                ([{}, with_epoch], ["1:2"]), ([{"software_packageVersion": "1:2"}, {"software_packageUrl": "pkg:rpm/rhel/app@2?epoch=1"}], ["1:2"])):
            with self.subTest(cases):
                out, _ = self.merged(*(self.app(i, **c) for i, c in enumerate(cases, 1)))
                self.assertEqual([n.get("software_packageVersion") for n in nodes(out, "software_Package")], versions)
        for cases in ([one, two], [one, {}, two], [{}, one, two], [one, purl_of_two], [purl_of_two, one]):
            with self.subTest(cases):
                p, out, _ = merge(*(self.app(i, **c) for i, c in enumerate(cases, 1)))
                self.assertEqual((p.returncode, out), (2, None))
                self.assertIn("https://acme.example/app is another element in an input before it", p.stderr)

    def test_the_order_decides_between_values_when_the_dates_do_not(self):
        day, later = "2026-01-01T00:00:00Z", "2026-03-01T00:00:00Z"
        for dates in ((day, day), (later, "unknown"), ("unknown", "unknown")):
            old, new = (self.with_values(i, date, supportLevel=[level]) for i, (date, level) in enumerate(zip(dates, ("support", "endOfSupport"))))
            with self.subTest(dates):
                p, out, report = merge(old, new)
                self.assertEqual((p.returncode, self.values_of(out, "supportLevel")), (0, ["endOfSupport"]), p.stdout)
                self.assertIn("warning: a 1: supportLevel: endOfSupport replaces support, because the dates do not decide and its input is the later one (", p.stdout)
                self.assertEqual([(r["newer"], r["older"], r["decidedBy"]) for r in report["replaced"]], [("endOfSupport", "support", "order")])
                out, _ = self.merged(new, old)
                self.assertEqual(self.values_of(out, "supportLevel"), ["support"])
                for use, level in (("first", "support"), ("last", "endOfSupport")):
                    out, report = self.merged(old, new, policy=resolve("supportLevel", use))
                    self.assertEqual((self.values_of(out, "supportLevel"), report["replaced"]), ([level], []))

    def test_a_newer_sbom_decides_between_two_older_ones_of_one_date(self):
        days = ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z", "2026-03-01T00:00:00Z")
        levels = [self.with_values(i, day, supportLevel=[level]) for i, (day, level) in enumerate(zip(days, ("support", "limitedSupport", "endOfSupport")))]
        files = [self.with_archive(i, str(i), day) for i, day in enumerate(days, 1)]
        for order in itertools.permutations(range(3)):
            with self.subTest(order):
                out, report = self.merged(*(levels[i] for i in order))
                self.assertEqual((self.values_of(out, "supportLevel"), len(report["replaced"])), (["endOfSupport"], 2))
                out, report = self.merged(*(files[i] for i in order))
                self.assertEqual((self.files_of(out), len(report["replaced"])), ([("a", "3")], 2))

    def test_a_policy_can_use_the_name_of_either_input(self):
        levels = [self.with_values(i, day, supportLevel=[level]) for i, (day, level) in enumerate((("2026-01-01T00:00:00Z", "support"), ("2026-03-01T00:00:00Z", "endOfSupport")))]
        files = [self.with_archive(i, str(i), f"2026-0{i}-01T00:00:00Z") for i in (1, 2)]
        levels[1]["@graph"][2]["name"] = files[1]["packages"][0]["name"] = "b"
        for name in ("a 1", "b 1"):
            with self.subTest(name):
                out, _ = self.merged(*levels, policy=resolve("supportLevel", "first", name=name) + resolve("name", "first"))
                self.assertEqual(self.values_of(out, "supportLevel"), ["support"])
                out, _ = self.merged(*files, policy=resolve("hashes", "first", name=name) + resolve("name", "first"))
                self.assertEqual(self.files_of(out), [("a", "1")])

    def test_the_values_of_a_removed_file_say_nothing(self):
        inputs = [as_spdx3(self.with_archive(i, digit, f"2026-0{month}-01T00:00:00Z")) for i, (digit, month) in enumerate((("1", 1), ("1", 1), ("2", 3)), 1)]
        for document, level in zip(inputs, ("support", "endOfSupport", "support")):
            nodes(document, "software_File")[0]["supportLevel"] = [level]
        for order in itertools.permutations(inputs):
            out, report = self.merged(*order)
            self.assertEqual((self.files_of(out), [r["field"] for r in report["replaced"]]), ([("a", "2")], ["hashes"]))

    def about_itself(self, number, kinds, note=None, **document):
        """An SPDX 3 SBOM of the package p1, p2, ... that states something about itself."""
        iri = f"https://e.org/{number}#"
        of = lambda kind, id, **more: {"type": kind, "spdxId": iri + id, "creationInfo": "_:c", **more}
        graph = [{"type": "CreationInfo", "@id": "_:c", "specVersion": "3.0.1", "created": f"2026-01-0{number}T00:00:00Z", "createdBy": [iri + "me"]},
                 of("Person", "me", name="Ann"), of("software_Package", "p", name=f"p{number}", software_packageUrl=f"pkg:npm/p{number}@1", software_packageVersion="1"),
                 of("software_Sbom", "s", rootElement=[iri + "p"], **({"software_sbomType": kinds} if kinds else {})),
                 of("SpdxDocument", "d", name=f"doc{number}", rootElement=[iri + "s"], profileConformance=["core", "software"], **document)]
        if note:
            graph.append(of("Annotation", "n", annotationType="review", subject=iri + "d", statement=note))
        return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": graph}

    def test_a_statement_of_one_input_about_itself_is_quoted(self):
        ticket = [{"type": "ExternalIdentifier", "externalIdentifierType": "other", "identifier": "ticket-1"}]
        one = self.about_itself(1, ["source"], "All licenses are checked", comment="Only npm", externalIdentifier=ticket)
        for first_place, inputs in ((0, (one, self.about_itself(2, None))), (1, (self.about_itself(2, None), one))):
            with self.subTest(first_place):
                out, report = self.merged(*inputs)
                [document], [sbom], [note] = nodes(out, "SpdxDocument"), nodes(out, "software_Sbom"), nodes(out, "Annotation")
                self.assertEqual([k for k in ("software_sbomType", "comment", "externalIdentifier") if k in sbom or k in document], [])
                self.assertEqual((note["subject"], note["creationInfo"]), (sbom["spdxId"], sbom["creationInfo"]))
                self.assertEqual(note["statement"], 'The input "doc1" (https://e.org/1#d, created 2026-01-01T00:00:00Z) states this about itself, and not about the merged document:'
                                 '\n- annotation: {"annotationType":"review","creationInfo":{"created":"2026-01-01T00:00:00Z","createdBy":"Ann"},"spdxId":"https://e.org/1#n","statement":"All licenses are checked","subject":"the input"}'
                                 '\n- comment: "Only npm"\n- externalIdentifier: {"externalIdentifierType":"other","identifier":"ticket-1"}\n- sbomType: "source"')
                self.assertIn(note["spdxId"], document["element"])
                self.assertEqual([i["inAnnotation"] for i in report["inputs"]][first_place], ["annotation", "comment", "externalIdentifier", "sbomType"])
                self.assertEqual([i["inAnnotation"] for i in report["inputs"]][1 - first_place], [])
                self.assert_conforms(out)

    def test_what_refers_to_a_quoted_statement_is_quoted_too(self):
        one = self.about_itself(1, None, "Checked")
        of = lambda kind, id, **more: {"type": kind, "spdxId": f"https://e.org/1#{id}", "creationInfo": "_:c", **more}
        one["@graph"] += [
            of("Annotation", "n2", annotationType="review", subject="https://e.org/1#n", statement="I disagree\n- sbomType: build"),
            {**of("Relationship", "r", relationshipType="other", comment="Why", to=["https://e.org/1#d"]), "from": "https://e.org/1#p"},
            {**of("Relationship", "ev", relationshipType="hasEvidence", to=["https://e.org/1#n", "https://e.org/1#me"]), "from": "https://e.org/1#p"}]
        out, report = self.merged(one, self.about_itself(2, None))
        [note] = nodes(out, "Annotation")
        quoted = [line[2:].split(": ", 1) for line in note["statement"].split("\n")[1:]]
        self.assertEqual([(kind, json.loads(value).get("statement"), json.loads(value).get("comment")) for kind, value in quoted],
                         [("annotation", "Checked", None), ("annotation", "I disagree\n- sbomType: build", None), ("relationship", None, "Why")])
        self.assertEqual([r["to"] for r in nodes(out, "Relationship")], [["https://e.org/1#me"]])
        self.assertEqual((report["inputs"][0]["inAnnotation"], report["inputs"][0]["leftOut"]), (["annotation", "relationship"], ["reference to a quoted statement"]))
        self.assert_conforms(out)

    def test_a_document_with_two_root_sboms_gives_one(self):
        one = self.about_itself(1, ["source"])
        one["@graph"].append({"type": "software_Sbom", "spdxId": "https://e.org/1#s2", "creationInfo": "_:c", "rootElement": ["https://e.org/1#p"], "comment": "Second"})
        one["@graph"][-2]["rootElement"].append("https://e.org/1#s2")
        out, report = self.merged(one, self.about_itself(2, None))
        self.assertEqual((len(nodes(out, "software_Sbom")), report["inputs"][0]["inAnnotation"]), (1, ["comment", "sbomType"]))
        self.assert_conforms(out)

    def test_a_statement_of_every_input_stays(self):
        kinds = [["source", "build"], ["build"], ["build", "deployed"]]
        for order in itertools.permutations(range(3)):
            out, report = self.merged(*(self.about_itself(i + 1, kinds[i], comment="Internal") for i in order))
            [document], [sbom] = nodes(out, "SpdxDocument"), nodes(out, "software_Sbom")
            self.assertEqual((sbom["software_sbomType"], document["comment"]), (["build"], "Internal"))
            self.assertEqual(sorted(n["statement"].split("\n")[-1] for n in nodes(out, "Annotation")), ['- sbomType: "deployed"', '- sbomType: "source"'])
            self.assertEqual([report["inputs"][order.index(i)]["inAnnotation"] for i in range(3)], [["sbomType"], [], ["sbomType"]])

    def test_a_vex_document_does_not_change_what_the_sbom_states(self):
        vex = {"@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://e.org/vex", "author": "Ann", "timestamp": "2026-01-01T00:00:00Z", "version": 1, "statements": [
            {"vulnerability": {"name": "CVE-2026-0001"}, "products": [{"@id": "pkg:npm/p1@1"}], "status": "fixed"}]}
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "v").write_text(json.dumps(vex))
            subprocess.run([BOMSMITH, "vex", "to-spdx3", CONTEXT, d / "v", d / "o", d / "r"], check=True, capture_output=True)
            vex = json.loads((d / "o").read_text())
        out, report = self.merged(self.about_itself(1, ["source"], "All licenses are checked"), vex)
        self.assertEqual(nodes(out, "software_Sbom")[0]["software_sbomType"], ["source"])
        self.assertIn("All licenses are checked", [n["statement"] for n in nodes(out, "Annotation")])
        self.assertEqual(report["inputs"][0]["inAnnotation"], [])

    def test_a_shared_component_is_written_once_with_all_its_relationships(self):
        one = spdx2(package("a", "1"), package("zlib", "1", "pkg:deb/debian/zlib@1"), relationships=[ROOT, ("a", "DEPENDS_ON", "zlib")])
        two = spdx2(package("a", "2", id="b"), package("zlib", "1", "pkg:deb/debian/zlib@1", id="7"), namespace=SECOND,
                    relationships=[("DOCUMENT", "DESCRIBES", "b"), ("b", "DEPENDS_ON", "7")])
        out, report = self.merged(one, two)
        self.assertEqual(sorted((p["name"], p["software_packageVersion"]) for p in nodes(out, "software_Package")), [("a", "1"), ("a", "2"), ("zlib", "1")])
        zlib = next(p["spdxId"] for p in nodes(out, "software_Package") if p["name"] == "zlib")
        depends = [r for r in nodes(out, "Relationship") if r["relationshipType"] == "dependsOn"]
        self.assertEqual([r["to"] for r in depends], [[zlib], [zlib]])
        self.assertEqual([i["merged"] for i in report["inputs"]], [0, 1])
        self.assert_conforms(out)

    def with_license_file_in(self, number, *packages, algorithm="sha256", version="1", **values):
        document = self.app(number, iri=f"https://e.org/{number}#root", software_packageUrl=f"pkg:npm/root{number}@1", name=f"root{number}", software_packageVersion="1")
        add = lambda kind, place, **more: document["@graph"].append({"type": kind, "spdxId": f"https://e.org/{number}#{place}", "creationInfo": "_:c", **more})
        for place, package in enumerate(packages):
            add("software_File", f"f{place}", name="./LICENSE", verifiedUsing=[{"type": "Hash", "algorithm": algorithm, "hashValue": "a" * (64 if algorithm == "sha256" else 40)}], **values)
            if package:
                add("software_Package", f"p{place}", name=package, software_packageVersion=version, software_packageUrl=f"pkg:npm/{package}@{version}")
                add("Relationship", f"r{place}", **{"from": f"https://e.org/{number}#p{place}", "to": [f"https://e.org/{number}#f{place}"], "relationshipType": "contains"})
        return document

    def in_one_package(self, document):
        same = json.loads(re.sub(r"#p\d+", "#p0", json.dumps(document)))
        first = next(n for n in same["@graph"] if n.get("spdxId", "").endswith("#p0"))
        same["@graph"] = [n for n in same["@graph"] if n != first or n is first]
        return same

    def files_with_packages(self, out):
        names = {n.get("spdxId"): n.get("name") for n in out["@graph"]}
        contains = [r for r in nodes(out, "Relationship") if r["relationshipType"] == "contains"]
        return sorted((sorted({names[r["from"]] for r in contains if f["spdxId"] in r["to"]}), f.get("software_copyrightText")) for f in nodes(out, "software_File"))

    def test_an_equal_file_of_another_package_stays_its_own(self):
        out, report = self.merged(self.with_license_file_in(1, "a", software_copyrightText="(c) a"), self.with_license_file_in(2, "b", software_copyrightText="(c) b"))
        self.assertEqual(self.files_with_packages(out), [(["a"], "(c) a"), (["b"], "(c) b")])
        self.assertEqual(report["repeatedFiles"], [])
        self.assert_conforms(out)

    def test_an_equal_file_of_the_same_package_is_one_in_every_order(self):
        for places in itertools.permutations(("a", "b", None)):
            out, report = self.merged(self.with_license_file_in(1, "a", "b", None), self.with_license_file_in(2, *places, software_copyrightText="(c)"))
            self.assertEqual(self.files_with_packages(out), [([], "(c)"), (["a"], "(c)"), (["b"], "(c)")])
            self.assertEqual(report["repeatedFiles"], [{"file": "./LICENSE", "component": None, "count": 3}])

    def test_the_table_of_files_in_the_document(self):
        text = (pathlib.Path(__file__).resolve().parent.parent / "docs/merging.md").read_text(encoding="utf-8")
        rows = re.findall(r"^\| (In .+) \| (In .+) \| (\w+) files? \|$", text, re.MULTILINE)
        self.assertEqual(len(rows), 5)
        for *inputs, count in rows:
            with self.subTest(inputs=inputs):
                packages = [re.findall(r"`(\w) 1`", cell) or [None] for cell in inputs]
                out, _ = self.merged(*(self.with_license_file_in(i, *of) for i, of in enumerate(packages, 1)))
                self.assertEqual(len(nodes(out, "software_File")), {"One": 1, "Two": 2, "Three": 3}[count])

    def test_a_file_without_a_package_joins_the_only_equal_one(self):
        for first, last, files in ((["a"], [None], [(["a"], None)]), (["a", "b"], [None], [([], None), (["a"], None), (["b"], None)])):
            for order in ((first, last), (last, first)):
                out, _ = self.merged(*(self.with_license_file_in(i, *places) for i, places in enumerate(order, 1)))
                self.assertEqual(self.files_with_packages(out), files)

    def test_the_document_is_not_the_package_of_a_file(self):
        def document(number, package):
            document = self.with_license_file_in(number, package, software_copyrightText=f"(c) {package}")
            whole = next(n for n in document["@graph"] if n["type"] == "SpdxDocument")
            document["@graph"].append({"type": "Relationship", "spdxId": f"https://e.org/{number}#whole", "creationInfo": "_:c", "relationshipType": "contains", "from": whole["spdxId"], "to": [f"https://e.org/{number}#f0"]})
            return document
        out, _ = self.merged(document(1, "a"), document(2, "b"))
        self.assertEqual(sorted(f["software_copyrightText"] for f in nodes(out, "software_File")), ["(c) a", "(c) b"])
        for order in ((("a", 1), (None, 2)), ((None, 1), ("a", 2))):
            out, _ = self.merged(*(document(number, package) if package is None else self.with_license_file_in(number, package) for package, number in order))
            self.assertEqual(len(nodes(out, "software_File")), 1)

    def test_an_iri_that_a_later_input_uses_for_another_package(self):
        second, third = self.with_license_file_in(2, "a"), self.with_license_file_in(3, "b", software_copyrightText="(c) b")
        second["@graph"] = [n for n in second["@graph"] if n.get("spdxId") not in ("https://e.org/2#f0", "https://e.org/2#r0")]
        third = json.loads(json.dumps(third).replace("https://e.org/3#p0", "https://e.org/2#p0"))
        out, _ = self.merged(self.with_license_file_in(1, "a", software_copyrightText="(c) a"), second, third)
        self.assertEqual(self.files_with_packages(out), [(["a"], "(c) a"), (["b"], "(c) b")])

    def test_files_with_one_name_and_two_contents_are_two_entries(self):
        def document(number):
            document = self.with_license_file_in(number, "a", "a", algorithm="sha1")
            files = nodes(document, "software_File")
            files[1]["verifiedUsing"][0]["hashValue"] = "b" * 40
            return document
        _, _, report = merge(self.in_one_package(document(1)), self.in_one_package(document(2)))
        self.assertEqual([entry["count"] for entry in report["repeatedFiles"]], [2, 2])

    def test_files_that_share_hashes_through_a_third_one_are_one_entry(self):
        def document(number, *hashes_of_files):
            document = self.with_license_file_in(number, *["a"] * len(hashes_of_files))
            for file, hashes in zip(nodes(document, "software_File"), hashes_of_files):
                file["verifiedUsing"] = [{"type": "Hash", "algorithm": kind, "hashValue": digit * {"sha1": 40, "md5": 32}[kind]} for kind, digit in hashes.items()]
            return document
        _, _, report = merge(*map(self.in_one_package, (document(1, {"sha1": "1"}, {"md5": "2"}), document(2, {"sha1": "1", "md5": "3"}, {"sha1": "4", "md5": "2"}), document(3, {"sha1": "4", "md5": "3"}))))
        self.assertEqual(report["repeatedFiles"], [{"file": "./LICENSE", "component": "a 1", "count": 5}])

    def test_the_document_of_another_input_is_not_the_package_of_a_file(self):
        first, second = self.with_license_file_in(1, "a"), self.with_license_file_in(2, None)
        document = next(n for n in first["@graph"] if n["type"] == "SpdxDocument")["spdxId"]
        second["@graph"].append({"type": "Relationship", "spdxId": "https://e.org/2#whole", "creationInfo": "_:c", "relationshipType": "contains", "from": document, "to": ["https://e.org/2#f0"]})
        next(n for n in second["@graph"] if n["type"] == "SpdxDocument")["import"] = [{"type": "ExternalMap", "externalSpdxId": document}]
        for order in ((first, second), (second, first)):
            out, _ = self.merged(*order)
            self.assertEqual(len(nodes(out, "software_File")), 1)

    def test_a_file_that_stays_twice_is_reported(self):
        for second, component in (("a", "a 1"), (None, None)):
            p, _, report = merge(self.with_license_file_in(1, "a", algorithm="sha1"), self.with_license_file_in(2, second, algorithm="sha1"))
            self.assertEqual(report["repeatedFiles"], [{"file": "./LICENSE", "component": component, "count": 2}])
            self.assertIn(f"info: 1 files are in the output more than once: ./LICENSE{' in a 1' if component else ''} (2)", p.stdout + p.stderr)

    def test_a_snippet_is_the_same_only_in_the_same_file(self):
        def document(number, package):
            document = self.with_license_file_in(number, package)
            document["@graph"].append({"type": "software_Snippet", "spdxId": f"https://e.org/{number}#s", "creationInfo": "_:c", "software_snippetFromFile": f"https://e.org/{number}#f0",
                                       "verifiedUsing": [{"type": "Hash", "algorithm": "sha256", "hashValue": "c" * 64}]})
            return document
        for package, count in (("a", 1), ("b", 2)):
            out, _ = self.merged(document(1, "a"), document(2, package))
            self.assertEqual(len(nodes(out, "software_Snippet")), count)

    def test_a_vulnerability_that_stays_twice_is_reported(self):
        documents = [self.with_license_file_in(i, "a") for i in (1, 2)]
        for i, document in enumerate(documents, 1):
            document["@graph"].append({"type": "security_Vulnerability", "spdxId": f"https://e.org/{i}#v", "creationInfo": "_:c", "name": "CVE-2026-0001", "description": f"text {i}"})
        p, _, report = merge(*documents)
        self.assertEqual(report["repeatedVulnerabilities"], [{"vulnerability": "CVE-2026-0001", "count": 2}])
        self.assertIn("info: 1 vulnerabilities are in the output more than once: CVE-2026-0001 (2)", p.stdout + p.stderr)

    def test_an_identifier_and_not_the_title_says_which_vulnerability_it_is(self):
        def document(number, title, identifier):
            document = self.with_license_file_in(number, "a")
            document["@graph"].append({"type": "security_Vulnerability", "spdxId": f"https://e.org/{number}#v", "creationInfo": "_:c", "name": title,
                                       "externalIdentifier": [{"type": "ExternalIdentifier", "externalIdentifierType": "securityOther", "identifier": identifier}]})
            return document
        for first, last, repeated in ((("Buffer overflow", "GHSA-1"), ("Buffer overflow", "GHSA-2"), []),
                                      (("Overflow", "GHSA-1"), ("Overflow", "GHSA-2"), []),
                                      (("Title 1", "GHSA-1"), ("Title 2", "GHSA-1"), [{"vulnerability": "GHSA-1", "count": 2}]),
                                      (("Title 1", "CVE-2026-1"), ("Title 2", "cve-2026-1"), [{"vulnerability": "CVE-2026-1", "count": 2}])):
            _, _, report = merge(document(1, *first), document(2, *last))
            self.assertEqual(report["repeatedVulnerabilities"], repeated)

    def versions_with_purls(self, *purls_of_inputs, **options):
        documents = [spdx2(*(package("a", "1", purl, id=f"{place}-{i}") for i, purl in enumerate(purls)), namespace=f"https://e.org/{place}")
                     for place, purls in enumerate(purls_of_inputs)]
        out, report = self.merged(*documents, **options)
        self.assert_conforms(out)
        return sorted(p["software_packageUrl"] for p in nodes(out, "software_Package")), report["repeated"]

    def test_a_package_that_each_input_has_several_times(self):
        action = "pkg:github/actions/checkout@v7"
        self.assertEqual(self.versions_with_purls([action] * 3, [action] * 2), ([action] * 3, [{"component": "a 1", "count": 3}]))

    def test_the_package_url_with_more_qualifiers_stays(self):
        less, more = "pkg:deb/debian/a@1", "pkg:deb/debian/a@1?arch=amd64"
        def document(purl, namespace):
            return spdx2(package("a", "1", purl, checksums=[{"algorithm": "SHA256", "checksumValue": "1" * 64}]), namespace=namespace)
        for first, last in ((less, more), (more, less)):
            one, two = document(first, "https://e.org/1"), document(last, SECOND)
            with self.subTest(first=first):
                out, report = self.merged(one, two)
                self.assertEqual(([p["software_packageUrl"] for p in nodes(out, "software_Package")], report["conflicts"]), ([more], []))
                for field in ("purl", "*"):
                    out, _ = self.merged(one, two, policy=resolve(field, "first"))
                    self.assertEqual([p["software_packageUrl"] for p in nodes(out, "software_Package")], [first])

    def test_two_notations_of_one_package_url_are_no_disagreement(self):
        digest = [{"algorithm": "SHA256", "checksumValue": "1" * 64}]
        for one, two, kept in (("a@1%3A2.5?arch=x&upstream=s", "a@2.5?arch=x&epoch=1", "a@1%3A2.5?arch=x&upstream=s"),
                               ("a@2.5?epoch=1", "a@1%3A2.5?arch=x", "a@1%3A2.5?arch=x"),
                               ("a@1?distro=debian-12.12", "a@1?distro=12.12", "a@1?distro=debian-12.12"),
                               ("a@2.5?epoch=2", "a@1%3A2.5", None), ("a@1?distro=debian-12.12", "a@1?distro=ubuntu-12.12", None)):
            with self.subTest(one=one, two=two):
                documents = [spdx2(package("a", "1:2.5", "pkg:deb/debian/" + purl, checksums=digest), namespace=namespace)
                             for purl, namespace in ((one, "https://e.org/1"), (two, SECOND))]
                _, out, report = merge(*documents)
                self.assertEqual([c["field"] for c in report["conflicts"]], [] if kept else ["purl"])
                if kept:
                    self.assertEqual([p["software_packageUrl"] for p in nodes(out, "software_Package")], ["pkg:deb/debian/" + kept])

    def licenses_after(self, one, two, **options):
        p, out, report = merge(*(cyclonedx({"name": "a", "version": "1", "purl": "pkg:npm/a@1", "licenses": licenses}) for licenses in (one, two)), **options)
        kept = [e["extension_cdxPropValue"] for n in nodes(out, "software_Package") for x in n.get("extension", []) for e in x["extension_cdxProperty"]
                if e["extension_cdxPropName"] == "bomsmith:cdx:licenses"] if out else None
        return [c["field"] for c in report["conflicts"]], [json.loads(value) for value in kept] if out else None

    def test_the_license_entry_with_more_details_stays(self):
        mit, isc = ({"license": {"id": name}} for name in ("MIT", "ISC"))
        details = {"url": "https://opensource.org/licenses/MIT", "properties": [{"name": "cdx:license:category", "value": "Permissive"}]}
        more = {"license": {"id": "MIT", **details}}
        for one, two, kept in (([more], [mit], [more]), ([mit], [more], [more]), ([mit, isc], [isc, mit], [mit, isc]), ([mit, isc], [isc, more], [more, isc])):
            with self.subTest(one=one, two=two):
                self.assertEqual(self.licenses_after(one, two), ([], [kept]))
        policy = resolve("cyclonedx.licenses", "first")
        self.assertEqual(self.licenses_after([mit], [more], policy=policy), (["cyclonedx.licenses"], [[mit]]))

    def test_license_entries_that_say_different_things_are_a_disagreement(self):
        def mit(**more):
            return [{"license": {"id": "MIT", **more}}]
        for one, two in ((mit(url="https://e.org/1"), mit(url="https://e.org/2")), (mit(url="https://e.org/1"), mit(properties=[{"name": "n", "value": "v"}])),
                         (mit(), [{"license": {"id": "ISC"}}])):
            with self.subTest(one=one, two=two):
                self.assertIn("cyclonedx.licenses", self.licenses_after(one, two)[0])

    def test_the_supplier_with_more_details_stays(self):
        fields = {"name": "a", "version": "1", "purl": "pkg:npm/a@1"}
        name, both = "Ann", "Ann <ann@example.org>"
        def suppliers(one, two, **options):
            _, out, report = merge(one, two, **options)
            agents = {n["spdxId"]: n for n in (out or {"@graph": []})["@graph"] if "spdxId" in n}
            found = [agents[p["suppliedBy"]] for p in nodes(out, "software_Package")] if out else []
            return [(a["type"], a["name"], [i["identifier"] for i in a.get("externalIdentifier", [])]) for a in found], [c["field"] for c in report["conflicts"]]
        publisher = lambda text: cyclonedx({**fields, "publisher": text})
        supplier = lambda text: cyclonedx({**fields, "supplier": {"name": text}})
        person = lambda text, namespace=SECOND: spdx2(package("a", "1", "pkg:npm/a@1", supplier=f"Person: {text}"), namespace=namespace)
        full = ("Person", "Ann", ["ann@example.org"])
        for one, two, expected in (
                (publisher(both), person("Ann (ann@example.org)"), full), (person("Ann (ann@example.org)"), publisher(both), full),
                (publisher(both), supplier(both), ("Organization", "Ann", ["ann@example.org"])),
                (person(name, "https://e.org/1"), person("Ann (ann@example.org)"), full), (publisher(name), publisher(both), ("Agent", "Ann", ["ann@example.org"]))):
            with self.subTest(one=one, two=two):
                self.assertEqual(suppliers(one, two), ([expected], []))
        self.assertEqual(suppliers(publisher(both), publisher("Ann (ann@example.org)")), ([("Agent", "Ann", ["ann@example.org"])], []))
        with_url = cyclonedx({**fields, "supplier": {"name": both, "url": ["https://example.org"]}})
        self.assertEqual(suppliers(supplier(both), with_url)[1], [])
        for one, two in ((person(name, "https://e.org/1"), publisher(both)), (supplier(name), publisher(both))):
            with self.subTest("a detail on each side", one=one, two=two):
                self.assertEqual(suppliers(one, two)[1], ["supplier"])
        for one, two in ((supplier(both), person("Ann (ann@example.org)")), (publisher(both), publisher("Ann <bob@example.org>"))):
            with self.subTest(one=one, two=two):
                self.assertIn("supplier", suppliers(one, two)[1])

    def test_a_policy_for_the_supplier_decides_what_cyclonedx_gets_back(self):
        fields = {"name": "a", "version": "1", "purl": "pkg:npm/a@1"}
        texts = ("Ann", "Bob <b@example.org>", "Cy (c@example.org)")
        for field in ("publisher", "supplier"):
            for one in texts:
                for two in texts:
                    for use, chosen in (("first", one), ("last", two)):
                        with self.subTest(field=field, one=one, two=two, use=use), tempfile.TemporaryDirectory() as folder:
                            value = (lambda text: text) if field == "publisher" else (lambda text: {"name": text})
                            code, out, _ = merge(*(cyclonedx({**fields, field: value(text)}) for text in (one, two)), policy=resolve("supplier", use))
                            paths = [pathlib.Path(folder) / n for n in ("in", "out", "report")]
                            paths[0].write_text(json.dumps(out), encoding="utf-8")
                            subprocess.run([str(BOMSMITH), "convert", "spdx3-to-cdx", str(CONTEXT), *map(str, paths)], check=True, capture_output=True)
                            back = json.loads(paths[1].read_text(encoding="utf-8"))
                            components = [back["metadata"].get("component"), *back.get("components", [])]
                            self.assertIn(value(chosen), [c[field] for c in components if c and field in c])

    def test_package_urls_that_name_different_things_stay_apart(self):
        for a, b in (("pkg:deb/debian/a@1?arch=amd64", "pkg:deb/debian/a@1?arch=arm64"), ("pkg:maven/g/a@1", "pkg:maven/g/a@1?classifier=sources"),
                     ("pkg:maven/g/a@1", "pkg:maven/g/a@1?type=pom"), ("pkg:npm/a@1", "pkg:npm/a@1?repository_url=https://e.org"),
                     ("pkg:rpm/fedora/a@1", "pkg:rpm/fedora/a@1?epoch=1"), ("pkg:golang/e.org/a@1", "pkg:golang/e.org/a@1#b"),
                     ("pkg:apk/alpine/a@1?distro=alpine-3.22", "pkg:apk/alpine/a@1?distro=alpine-3.23")):
            with self.subTest(a=a, b=b):
                self.assertEqual(self.versions_with_purls([a], [b]), (sorted([a, b]), [{"component": "a 1", "count": 2}]))

    def test_repeated_packages_with_one_package_url_and_other_values(self):
        def document(namespace, *values):
            return spdx2(*(package("a", "1", "pkg:npm/a@1", id=str(i), checksums=[{"algorithm": "SHA256", "checksumValue": value * 64}]) for i, value in enumerate(values)),
                         namespace=namespace)
        one, two = document("https://e.org/1", "1", "2", "3"), document(SECOND, "3", "4")
        p, out, report = merge(one, two)
        self.assertEqual((p.returncode, out, [c["field"] for c in report["conflicts"]]), (1, None, ["hashes"]))
        out, report = self.merged(one, two, policy=resolve("hashes", "first"))
        self.assertEqual(sorted(p["verifiedUsing"][0]["hashValue"][0] for p in nodes(out, "software_Package")), ["1", "2", "3"])

    def test_repeated_packages_pair_by_hash_when_their_licenses_differ(self):
        def document(namespace, digits, **more):
            return spdx2(*(package("a", "1", "pkg:npm/a@1", id=str(i), checksums=[{"algorithm": "SHA256", "checksumValue": digit * 64}], **more) for i, digit in enumerate(digits)),
                         namespace=namespace)
        out, report = self.merged(document("https://e.org/1", "1122"), document(SECOND, "2211", licenseDeclared="MIT"))
        self.assertEqual((len(nodes(out, "software_Package")), report["conflicts"]), (4, []))

    def test_package_urls_with_two_local_paths_are_a_disagreement(self):
        def document(path, namespace):
            return spdx2(package("a", "1", f"pkg:cargo/a@1?download_url=file:///{path}", checksums=[{"algorithm": "SHA256", "checksumValue": "1" * 64}]), namespace=namespace)
        p, _, report = merge(document("x", "https://e.org/1"), document("y", SECOND))
        self.assertEqual((p.returncode, [c["field"] for c in report["conflicts"]]), (1, ["purl"]))

    def test_a_repeated_package_with_a_second_package_url(self):
        action, other = "pkg:github/actions/checkout@v7", "pkg:npm/checkout@7"
        def document(namespace):
            packages = [package("a", "1", action, id=str(i), comment=str(i)) for i in range(2)]
            packages[0]["externalRefs"].append({"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": other})
            return spdx2(*packages, namespace=namespace)
        out, _ = self.merged(document("https://e.org/1"), document(SECOND))
        self.assertEqual(len(nodes(out, "software_Package")), 2)

    def test_the_order_of_repeated_packages_causes_no_disagreement(self):
        def document(namespace, *values):
            return spdx2(*(package("a", "1", "pkg:npm/a@1", id=str(i), **value) for i, value in enumerate(values)), namespace=namespace)
        one = [{}, {"supplier": "Organization: X", "licenseDeclared": "MIT"}]
        for values in (one, one[::-1]):
            out, report = self.merged(document("https://e.org/1", *values), document(SECOND, {"licenseDeclared": "MIT"}, {"licenseDeclared": "ISC"}))
            self.assertEqual((len(nodes(out, "software_Package")), report["conflicts"]), (2, []))

    def test_one_document_and_one_sbom_with_every_root(self):
        out, _ = self.merged(spdx2(package("a"), relationships=[ROOT]), spdx2(package("b", id="a"), namespace=SECOND, relationships=[ROOT]))
        [document], [sbom] = nodes(out, "SpdxDocument"), nodes(out, "software_Sbom")
        self.assertEqual(document["rootElement"], [sbom["spdxId"]])
        self.assertEqual(sorted(sbom["rootElement"]), sorted(p["spdxId"] for p in nodes(out, "software_Package")))
        elements = {n["spdxId"] for n in out["@graph"] if "spdxId" in n and n["type"] != "SpdxDocument"}
        self.assertEqual(set(document["element"]), elements)

    def test_one_document_twice_is_the_document(self):
        for seed in range(30):
            with self.subTest(seed=seed):
                document = random_document(seed)
                out, _ = self.merged(document, document)
                self.assert_same(document, out)

    def test_a_copy_with_other_identifiers_is_the_same_sbom(self):
        def document(namespace, ids):
            app, lib, tool = (package(n, "1", id=i, supplier="Organization: X") for n, i in zip(("app", "lib", "tool"), ids))
            return spdx2(app, lib, tool, namespace=namespace, relationships=[("DOCUMENT", "DESCRIBES", ids[0]), (ids[0], "DEPENDS_ON", ids[1]), (ids[2], "BUILD_TOOL_OF", ids[0])])
        one = document("https://e.org/1", "abc")
        out, report = self.merged(one, document(SECOND, "cab"))
        self.assert_same(one, out)
        self.assertEqual(report["inputs"][1]["merged"], 3)

    def test_a_name_without_a_version_is_no_identity(self):
        out, _ = self.merged(spdx2(package("a"), relationships=[ROOT]), spdx2(package("a"), namespace=SECOND, relationships=[ROOT]))
        self.assertEqual(len(nodes(out, "software_Package")), 2)

    def test_no_component_and_no_relationship_disappears_in_any_order(self):
        for seed in range(30):
            with self.subTest(seed=seed):
                a, b = random_document(seed), {**random_document(seed + 100), "documentNamespace": SECOND}
                policy = resolve("*", "first")
                p, out, _ = merge(a, b, policy=policy)
                q, back, _ = merge(b, a, policy=resolve("*", "last"))
                if p.returncode == 2:
                    self.assertEqual(q.returncode, 2)
                    continue
                of_inputs = {rule for document in (a, b) for rule, _ in self.rules_broken(as_spdx3(document))}
                self.assertEqual([r for r in self.rules_broken(out) if r[0] not in of_inputs], [])
                for document in (a, b):
                    _, report = test_diff.run(document, out)
                    self.assertEqual(report["components"]["removed"], [])
                self.assertEqual(len(nodes(out, "software_Package")), len(nodes(back, "software_Package")))

    def test_a_disagreement_stops_the_merge(self):
        one, two = (spdx2(package("a", "1", "pkg:npm/a@1", **fields), namespace=n, relationships=[ROOT]) for n, fields in (
            ("https://e.org/1", {"supplier": "Organization: X", "licenseDeclared": "MIT", "downloadLocation": "https://e.org/a"}),
            (SECOND, {"supplier": "Organization: Y", "licenseDeclared": "ISC", "downloadLocation": "https://e.org/b"})))
        p, out, report = merge(one, two)
        self.assertEqual((p.returncode, out), (1, None))
        self.assertEqual(sorted((c["field"], c["first"], c["last"]) for c in report["conflicts"]),
                         [("declaredLicense", "MIT", "ISC"), ("downloadLocation", "https://e.org/a", "https://e.org/b"), ("supplier", "X", "Y")])
        for use, values in (("first", ("https://e.org/a", "X", "MIT")), ("last", ("https://e.org/b", "Y", "ISC"))):
            out, _ = self.merged(one, two, policy=resolve("*", use))
            [a] = nodes(out, "software_Package")
            name = {n["spdxId"]: n.get("name") or n.get("simplelicensing_licenseExpression") for n in out["@graph"] if "spdxId" in n}
            [license] = [r["to"][0] for r in nodes(out, "Relationship") if r["relationshipType"] == "hasDeclaredLicense"]
            self.assertEqual((a["software_downloadLocation"], name[a["suppliedBy"]], name[license]), values)
            self.assert_conforms(out)

    def test_a_resolution_is_only_for_its_field_and_its_component(self):
        one, two = (spdx2(package("a", "1", "pkg:npm/a@1", comment=c), namespace=n, relationships=[ROOT]) for c, n in (("x", "https://e.org/1"), ("y", SECOND)))
        for policy, code in ((resolve("comment", "first"), 0), (resolve("comment", "first", name="a*"), 0), (resolve("comment", "first", name="b*"), 1), (resolve("summary", "first"), 1)):
            with self.subTest(policy=policy):
                self.assertEqual(merge(one, two, policy=policy)[0].returncode, code)

    def test_no_value_and_noassertion_are_no_disagreement(self):
        one = spdx2(package("a", "1", "pkg:npm/a@1", licenseDeclared="NOASSERTION", copyrightText="NOASSERTION"), relationships=[ROOT])
        two = spdx2(package("a", "1", "pkg:npm/a@1", licenseDeclared="MIT", copyrightText="C", supplier="Organization: X"), namespace=SECOND, relationships=[ROOT])
        for documents in ((one, two), (two, one)):
            out, _ = self.merged(*documents)
            [a] = nodes(out, "software_Package")
            self.assertEqual(a["software_copyrightText"], "C")
            self.assertIn("suppliedBy", a)
            self.assertEqual(len([r for r in nodes(out, "Relationship") if r["relationshipType"] == "hasDeclaredLicense"]), 1)

    def test_hashes_of_one_version(self):
        def document(namespace, *hashes):
            checksums = [{"algorithm": a, "checksumValue": v} for a, v in hashes]
            return spdx2(package("a", "1", "pkg:npm/a@1", checksums=checksums), namespace=namespace, relationships=[ROOT])
        one = document("https://e.org/1", ("SHA1", "1" * 40))
        out, _ = self.merged(one, document(SECOND, ("SHA1", "1" * 40), ("SHA256", "2" * 64)))
        self.assertEqual(sorted(h["algorithm"] for h in nodes(out, "software_Package")[0]["verifiedUsing"]), ["sha1", "sha256"])
        other = document(SECOND, ("SHA1", "3" * 40))
        self.assertEqual([c["field"] for c in merge(one, other)[2]["conflicts"]], ["hashes"])
        out, _ = self.merged(one, other, policy=resolve("hashes", "last"))
        self.assertEqual([h["hashValue"] for h in nodes(out, "software_Package")[0]["verifiedUsing"]], ["3" * 40])

    def spdx3(self, iri, *elements, imports=(), profiles=("core", "software")):
        elements = [{"creationInfo": "_:c", "spdxId": f"{iri}#{id}", **element} for id, element in elements]
        return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
            {"type": "CreationInfo", "@id": "_:c", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z", "createdBy": [f"{iri}#p"]},
            {"type": "Person", "spdxId": f"{iri}#p", "name": iri, "creationInfo": "_:c"}, *elements,
            {"type": "SpdxDocument", "spdxId": f"{iri}#d", "creationInfo": "_:c", "profileConformance": list(profiles), "rootElement": [elements[0]["spdxId"]],
             "import": [{"type": "ExternalMap", "externalSpdxId": i} for i in imports]}]}

    def test_a_line_break_in_a_property_name_makes_no_element_equal(self):
        string = "http://www.w3.org/2001/XMLSchema#string"

        def document(i, **more):
            iri = f"https://e.org/{i}"
            return self.spdx3(iri, ("e", {"type": "Bundle", **more}))
        for value in (f" L1:x{string}\n", f' Literal {{ text: "x", datatype: "{string}" }}\n', f"L1:x{string}\n5:"):
            with self.subTest(value):
                out, _ = self.merged(document(1, **{"urn:a": "x", "urn:b": "y"}), document(2, **{f"urn:a{value}urn:b": "y"}))
                self.assertEqual({n["spdxId"] for n in nodes(out, "Bundle")}, {"https://e.org/1#e", "https://e.org/2#e"})

    def test_a_reference_to_an_element_of_another_input(self):
        one, two, three = ("https://e.org/1", "https://e.org/2", "https://e.org/3")
        lib = {"type": "software_Package", "name": "lib", "software_packageVersion": "1", "software_packageUrl": "pkg:npm/lib@1"}

        def user(iri, of):
            return self.spdx3(iri, ("a", {"type": "software_Package", "name": iri}),
                              ("r", {"type": "Relationship", "from": f"{iri}#a", "relationshipType": "dependsOn", "to": [of]}), imports=[of])
        users = [user(one, f"{two}#lib"), user(three, f"{two}#lib")]
        owner, copy = (self.spdx3(iri, ("lib", lib)) for iri in (two, "https://e.org/4"))
        for documents in ([copy, users[0], owner, users[1]], [users[0], copy, owner, users[1]], [copy, owner, *users], [*users, owner, copy]):
            out, _ = self.merged(*documents)
            [package] = [p["spdxId"] for p in nodes(out, "software_Package") if p["name"] == "lib"]
            self.assertEqual({t for r in nodes(out, "Relationship") for t in r["to"]}, {package})
            self.assertNotIn("import", nodes(out, "SpdxDocument")[0])
            self.assert_conforms(out)
        out, _ = self.merged(*users)
        self.assertEqual({i["externalSpdxId"] for i in nodes(out, "SpdxDocument")[0]["import"]}, {f"{two}#lib"})

    def test_a_custom_license_keeps_its_text(self):
        def document(iri):
            return self.spdx3(iri, ("a", {"type": "software_Package", "name": iri}),
                              ("t", {"type": "simplelicensing_SimpleLicensingText", "simplelicensing_licenseText": "text"}),
                              ("e", {"type": "simplelicensing_LicenseExpression", "simplelicensing_licenseExpression": "LicenseRef-x",
                                     "simplelicensing_customIdToUri": [{"type": "DictionaryEntry", "key": "LicenseRef-x", "value": f"{iri}#t"}]}),
                              ("r", {"type": "Relationship", "from": f"{iri}#a", "relationshipType": "hasDeclaredLicense", "to": [f"{iri}#e"]}))
        out, _ = self.merged(document("https://e.org/1"), document("https://e.org/2"))
        [text], [expression] = nodes(out, "simplelicensing_SimpleLicensingText"), nodes(out, "simplelicensing_LicenseExpression")
        self.assertEqual(expression["simplelicensing_customIdToUri"][0]["value"], text["spdxId"])

    def test_the_output_conforms_only_to_profiles_of_every_input(self):
        one, two = (self.spdx3(iri, ("a", {"type": "software_Package", "name": iri}), profiles=p) for iri, p in (
            ("https://e.org/1", ["core", "software", "security"]), ("https://e.org/2", ["core", "software"])))
        out, report = self.merged(one, two)
        self.assertEqual(set(nodes(out, "SpdxDocument")[0]["profileConformance"]), {"core", "software"})
        self.assertEqual([i["leftOut"] for i in report["inputs"]], [["profileConformance"], []])

    def test_two_files_with_one_content_stay_two_files(self):
        def document(name, namespace):
            return spdx2(package("a"), namespace=namespace, relationships=[ROOT], files=[
                {"SPDXID": "SPDXRef-f", "fileName": name, "checksums": [{"algorithm": "SHA1", "checksumValue": "1" * 40}], "copyrightText": "NONE", "licenseConcluded": "MIT"}])
        out, _ = self.merged(document("./x", "https://e.org/1"), document("./y", SECOND))
        self.assertEqual(len(nodes(out, "software_File")), 2)

    def test_one_identifier_for_two_elements_is_an_error(self):
        p, out, _ = merge(spdx2(package("a", "1"), relationships=[ROOT]), spdx2(package("b", "1", id="a"), relationships=[ROOT]))
        self.assertEqual((p.returncode, out), (2, None))
        self.assertIn("SPDXRef-a is another element", p.stderr)

    def test_cyclonedx_files_with_one_name_and_no_serial_number(self):
        one, two = (cyclonedx({"bom-ref": "1", "name": name, "version": "1"}) for name in "ab")
        out, _ = self.merged(one, two, names=["x/bom.json", "y/bom.json"])
        self.assertEqual(sorted(p["name"] for p in nodes(out, "software_Package")), ["a", "b"])
        self.assert_conforms(out)

    def test_two_people_with_one_name_stay_apart(self):
        def document(email, namespace):
            return spdx2(package("a", namespace[-1], originator=f"Person: Ann ({email})"), namespace=namespace, relationships=[ROOT])
        out, _ = self.merged(document("a@x.org", "https://e.org/1"), document("a@y.org", SECOND))
        self.assertEqual(len([p for p in nodes(out, "Person") if p["name"] == "Ann"]), 2)
        out, _ = self.merged(document("a@x.org", "https://e.org/1"), document("a@x.org", SECOND))
        self.assertEqual(len([p for p in nodes(out, "Person") if p["name"] == "Ann"]), 1)

    def test_one_data_license_in_two_forms(self):
        def document(iri, license):
            document = self.spdx3(iri, ("a", {"type": "software_Package", "name": iri}), ("l", {"type": "simplelicensing_LicenseExpression", "simplelicensing_licenseExpression": "CC0-1.0"}))
            document["@graph"][-1]["dataLicense"] = license or f"{iri}#l"
            return document
        listed = "https://spdx.org/licenses/CC0-1.0"
        out, _ = self.merged(document("https://e.org/1", listed), document("https://e.org/2", None), document("https://e.org/3", listed))
        self.assertEqual(nodes(out, "SpdxDocument")[0]["dataLicense"], listed)

    def test_a_mistake_in_the_policy_or_the_command_exits_with_2(self):
        one = spdx2(package("a"), relationships=[ROOT])
        for policy, wanted in (("[[resolv]]", "unknown key"), (resolve("x", "newest"), "not one of first, last"), ('[[resolve]]\nfield = "x"\nuse = "first"', "reason is absent")):
            p, out, _ = merge(one, {**one, "documentNamespace": SECOND}, policy=policy)
            self.assertEqual((p.returncode, out), (2, None))
            self.assertIn(wanted, p.stderr)
        self.assertEqual(merge(one)[0].returncode, 2)

    def valid(self, *documents, **options):
        out, report = self.merged(*documents, **options)
        self.assert_conforms(out)
        return out, report

    def test_two_authors_make_two_statements(self):
        def of(i, name):
            p = package("a", "1", "pkg:npm/a@1")
            p["annotations"] = [{"annotationDate": "2026-01-01T00:00:00Z", "annotationType": "REVIEW", "annotator": f"Person: {name}", "comment": "reviewed"}]
            return spdx2(p, namespace=f"https://e.org/{i}")
        self.assertEqual(len(nodes(self.valid(of(1, "Alice"), of(2, "Bob"))[0], "Annotation")), 2)
        self.assertEqual(len(nodes(self.valid(of(1, "Alice"), of(2, "Alice"))[0], "Annotation")), 1)

    def numbered(self, i, *elements):
        ids = {"creationInfo": "_:c"}
        elements = [{"spdxId": f"https://e.org/{i}#{place}", **ids, **e} for place, e in enumerate(elements)]
        return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
            {"type": "CreationInfo", "@id": "_:c", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z", "createdBy": ["https://e.org/ann"]},
            {"type": "Person", "spdxId": "https://e.org/ann", "name": "Ann", **ids}, *elements,
            {"type": "SpdxDocument", "spdxId": f"https://e.org/{i}#doc", "rootElement": [elements[0]["spdxId"]], "profileConformance": ["core", "software"], **ids}]}

    def licensed(self, i, license, comment):
        n = f"https://e.org/{i}#"
        return self.numbered(i, {"type": "software_Package", "name": "a", "software_packageVersion": "1", "software_packageUrl": "pkg:npm/a@1"},
                          {"type": "simplelicensing_LicenseExpression", "simplelicensing_licenseExpression": license},
                          {"type": "Relationship", "from": n + "0", "relationshipType": "hasDeclaredLicense", "to": [n + "1"]},
                          {"type": "Annotation", "annotationType": "other", "subject": n + "2", "statement": comment})

    def test_an_annotation_of_a_license(self):
        out, report = self.valid(self.licensed(1, "MIT", "one"), self.licensed(2, "MIT", "two"))
        self.assertEqual({a["statement"] for a in nodes(out, "Annotation")}, {"one", "two"})
        self.assertEqual({a["subject"] for a in nodes(out, "Annotation")}, {"https://e.org/1#2"})
        for use, wanted in (("first", "one"), ("last", "two")):
            out, report = self.valid(self.licensed(1, "MIT", "one"), self.licensed(2, "ISC", "two"), policy=resolve("declaredLicense", use))
            self.assertEqual([a["statement"] for a in nodes(out, "Annotation")], [wanted])
            self.assertIn("annotation of a relationship", report["inputs"][1]["leftOut"])

    def test_a_license_keeps_its_author(self):
        def document(i, license, comment):
            licensed = self.licensed(i, license, comment)
            [info, author] = licensed["@graph"][:2]
            author.update(spdxId=f"https://e.org/{i}#author", name=f"Author {i}")
            info["createdBy"] = [author["spdxId"]]
            if not license:
                del licensed["@graph"][3]
                licensed["@graph"][3]["to"] = ["expandedlicensing_NoAssertionLicense"]
            return licensed
        for first, last, author in ((None, "MIT", 2), ("MIT", None, 1), (None, None, 1)):
            with self.subTest(first=first, last=last):
                out, report = self.valid(document(1, first, "one"), document(2, last, "two"))
                by = {n.get("spdxId") or n["@id"]: n for n in out["@graph"]}
                [license] = [r for r in nodes(out, "Relationship") if r["relationshipType"] == "hasDeclaredLicense"]
                info = license["creationInfo"]
                [creator] = (by[info] if isinstance(info, str) else info)["createdBy"]
                self.assertEqual(by[creator]["name"], f"Author {author}")
                self.assertEqual(license["spdxId"], f"https://e.org/{author}#2")
                [to] = license["to"]
                self.assertEqual(by.get(to, {}).get("simplelicensing_licenseExpression"), first or last)
                self.assertEqual({a["statement"] for a in nodes(out, "Annotation")}, {"two"} if author == 2 else {"one", "two"})
                self.assertEqual("annotation of a relationship" in report["inputs"][1]["leftOut"], author == 2)
        one = document(1, None, "one")
        one["@graph"].append({"type": "Relationship", "spdxId": "https://e.org/1#9", "creationInfo": "_:c", "from": "https://e.org/1#0", "relationshipType": "hasEvidence", "to": ["https://e.org/1#2"]})
        _, report = self.valid(one, document(2, "MIT", "two"))
        self.assertIn("relationship of a relationship", report["inputs"][1]["leftOut"])

    def stated(self, i, *statements, products="a", aliases=(), **more):
        n = f"https://e.org/{i}#"
        kinds = {"doesNotAffect": "NotAffected", "affects": "Affected", "fixedIn": "Fixed", "underInvestigationFor": "UnderInvestigation"}
        packages = [{"type": "software_Package", "name": name, "software_packageVersion": "1", "software_packageUrl": f"pkg:npm/{name}@1"} for name in products]
        elements = []
        for place, (cve, kind) in enumerate(statements):
            v = f"{n}v{place}"
            identifiers = [{"type": "ExternalIdentifier", "externalIdentifierType": "securityOther", "identifier": alias} for alias in aliases]
            needed = {"doesNotAffect": {"security_impactStatement": "not called"}, "affects": {"security_actionStatement": "update"}}.get(kind, {})
            elements += [{"type": "security_Vulnerability", "spdxId": v, "name": cve, **({"externalIdentifier": identifiers} if aliases else {})},
                         {"type": f"security_Vex{kinds[kind]}VulnAssessmentRelationship", "spdxId": f"{n}s{place}", "from": v, "relationshipType": kind,
                          "to": [f"{n}{at}" for at in range(len(products))], **needed, **more}]
        return self.numbered(i, *packages, *elements)

    def statements(self, out):
        name = {n.get("spdxId"): n.get("name") for n in out["@graph"]}
        return sorted((name[n["from"]], n["relationshipType"], *(name[to] for to in n["to"])) for n in out["@graph"] if n["type"].startswith("security_Vex"))

    def test_two_statuses_of_one_vulnerability_stop_the_merge(self):
        no, yes = self.stated(1, ("CVE-2026-0001", "doesNotAffect")), self.stated(2, ("CVE-2026-0001", "affects"))
        p, out, report = merge(no, yes)
        self.assertEqual((p.returncode, out), (1, None))
        self.assertEqual([(c["component"], c["field"], c["first"], c["last"], c["resolved"]) for c in report["conflicts"]],
                         [("a 1", "vexStatus", "CVE-2026-0001: doesNotAffect", "CVE-2026-0001: affects", False)])
        for use, status in (("first", "doesNotAffect"), ("last", "affects")):
            for name in ("a 1", "CVE-2026-0001"):
                with self.subTest(use=use, name=name):
                    out, report = self.valid(no, yes, policy=resolve("vexStatus", use, name=name))
                    self.assertEqual(self.statements(out), [("CVE-2026-0001", status, "a")])

    def test_a_status_that_loses_stays_for_other_products(self):
        both, one = self.stated(1, ("CVE-2026-0001", "doesNotAffect"), products="ab"), self.stated(2, ("CVE-2026-0001", "fixedIn"))
        for documents, use in (((both, one), "last"), ((one, both), "first")):
            out, _ = self.valid(*documents, policy=resolve("vexStatus", use))
            self.assertEqual(self.statements(out), [("CVE-2026-0001", "doesNotAffect", "b"), ("CVE-2026-0001", "fixedIn", "a")])

    def test_statements_that_do_not_disagree(self):
        no = self.stated(1, ("CVE-2026-0001", "doesNotAffect"))
        part = {"security_assessedElement": "https://e.org/2#1"}
        for name, other, count in (
            ("same status", self.stated(2, ("CVE-2026-0001", "doesNotAffect")), 1),
            ("other vulnerability", self.stated(2, ("CVE-2026-0002", "affects"), aliases=["GHSA-1"]), 2),
            ("other product", self.stated(2, ("CVE-2026-0001", "affects"), products="b"), 2),
            ("part of the product", self.stated(2, ("CVE-2026-0001", "affects"), products="ab", **part), 2),
            ("withdrawn", self.stated(2, ("CVE-2026-0001", "affects"), security_withdrawnTime="2026-02-01T00:00:00Z"), 2)):
            with self.subTest(name):
                self.assertEqual(len(self.statements(self.valid(no, other)[0])), count)

    def test_two_statuses_of_a_part(self):
        documents = [self.stated(i, ("CVE-2026-0001", kind), products="ab") for i, kind in ((1, "doesNotAffect"), (2, "affects"))]
        for i, document in enumerate(documents, 1):
            for n in document["@graph"]:
                if n["type"].startswith("security_Vex"):
                    n.update(to=[f"https://e.org/{i}#0"], security_assessedElement=f"https://e.org/{i}#1")
        [conflict] = merge(*documents)[2]["conflicts"]
        self.assertEqual((conflict["component"], conflict["first"]), ("a 1", "CVE-2026-0001 in b 1: doesNotAffect"))

    def test_an_alias_is_the_same_vulnerability(self):
        ghsa = self.stated(1, ("GHSA-1", "doesNotAffect"), aliases=["CVE-2026-0001"])
        self.assertEqual(merge(ghsa, self.stated(2, ("CVE-2026-0001", "affects")))[0].returncode, 1)
        shared = self.stated(1, ("CVE-2026-0002", "doesNotAffect"), aliases=["GHSA-1"])
        other = self.stated(2, ("CVE-2026-0001", "affects"), aliases=["GHSA-1"])
        both, _ = self.valid(shared, other)
        self.assertEqual(len(self.statements(self.valid(both, self.stated(3, ("GHSA-1", "fixedIn")))[0])), 3)
        self.assertEqual(merge(self.stated(1, ("GHSA-1", "doesNotAffect"), aliases=["OSV-1"]), self.stated(2, ("OSV-1", "affects")))[0].returncode, 1)

    def test_what_names_a_status_that_loses(self):
        def of(i, kind):
            n, own = f"https://e.org/{i}#", {"creationInfo": "_:c"}
            document = self.stated(i, ("CVE-2026-0001", kind))
            document["@graph"][-1:-1] = [
                {"type": "Relationship", "spdxId": n + "r0", "from": n + "s0", "relationshipType": "amendedBy", "to": [n + "v0"], **own},
                {"type": "Relationship", "spdxId": n + "r1", "from": n + "v0", "relationshipType": "other", "to": [n + "s0"], **own},
                {"type": "Annotation", "spdxId": n + "a0", "annotationType": "other", "subject": n + "r0", "statement": "about r0", **own},
                {"type": "Annotation", "spdxId": n + "a1", "annotationType": "other", "subject": n + "v0", "statement": f"about v0 of {i}", **own},
                {"type": "Bundle", "spdxId": n + "b", "element": [n + "s0", n + "0"], "rootElement": [n + "0"], **own}]
            return document
        for use, winner in (("first", 1), ("last", 2)):
            with self.subTest(use=use):
                out, report = self.valid(of(1, "doesNotAffect"), of(2, "affects"), policy=resolve("vexStatus", use))
                self.assertEqual({n["from"] for n in nodes(out, "Relationship")}, {f"https://e.org/{winner}#s0", "https://e.org/1#v0"})
                self.assertEqual(sorted(a["statement"] for a in nodes(out, "Annotation")), ["about r0", "about v0 of 1", "about v0 of 2"])
                self.assertIn("annotation of a relationship", report["inputs"][1]["leftOut"])

    def test_one_input_that_contradicts_itself(self):
        twice = self.stated(1, ("CVE-2026-0001", "doesNotAffect"), ("CVE-2026-0001", "affects"))
        for other in (twice, self.stated(2, ("CVE-2026-0001", "affects"), ("CVE-2026-0001", "doesNotAffect"))):
            self.valid(twice, other)

    def test_a_product_that_another_input_has(self):
        user, owner = self.stated(1, ("CVE-2026-0001", "doesNotAffect")), self.stated(2, ("CVE-2026-0001", "affects"))
        [statement] = [n for n in user["@graph"] if n["type"].startswith("security_Vex")]
        statement["to"] = ["https://e.org/2#0"]
        user["@graph"][-1]["import"] = [{"type": "ExternalMap", "externalSpdxId": "https://e.org/2#0"}]
        for documents in ((user, owner), (owner, user)):
            self.assertEqual(merge(*documents)[0].returncode, 1)

    def test_a_status_that_loses_does_not_return_in_cyclonedx(self):
        def of(ref, state):
            document = cyclonedx({"bom-ref": ref, "name": "a", "version": "1", "purl": "pkg:npm/a@1"})
            return {**document, "vulnerabilities": [{"id": "CVE-2026-0001", "analysis": {"state": state}, "affects": [{"ref": ref}]}]}
        out, _ = self.valid(of("x", "not_affected"), of("y", "exploitable"), policy=resolve("vexStatus", "first"))
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "i").write_text(json.dumps(out), encoding="utf-8")
            subprocess.run([BOMSMITH, "convert", "spdx3-to-cdx", CONTEXT, d / "i", d / "o", d / "r"], capture_output=True, check=True, timeout=60)
            back = json.loads((d / "o").read_text(encoding="utf-8"))
        self.assertEqual([(v.get("analysis"), "affects" in v) for v in back["vulnerabilities"]], [({"state": "not_affected"}, True), (None, False)])

    def test_one_identifier_for_two_elements_without_a_name_is_an_error(self):
        def vulnerability(cve):
            return {"type": "security_Vulnerability", "spdxId": "https://e.org/v", "externalIdentifier": [{"type": "ExternalIdentifier", "externalIdentifierType": "cve", "identifier": cve}]}

        def relationship(to):
            return {"type": "Relationship", "spdxId": "https://e.org/r", "from": "https://e.org/ann", "relationshipType": "other", "to": to}
        for a, b in ((vulnerability("CVE-2026-0001"), vulnerability("CVE-2026-0002")), (relationship(["https://e.org/ann"]), relationship(["https://e.org/ann", "https://e.org/doc#x"]))):
            p, out, _ = merge(self.numbered(1, a), self.numbered(2, b))
            self.assertEqual((p.returncode, out), (2, None))
            self.assertIn("is another element", p.stderr)
            self.valid(self.numbered(1, a), self.numbered(2, a))

    def test_one_identifier_for_a_license_that_has_a_copy(self):
        def of(i, copies):
            texts = [{"type": "simplelicensing_LicenseExpression", "spdxId": f"https://e.org/{i}/{c}", "simplelicensing_licenseExpression": "MIT"} for c in range(copies)]
            return self.numbered(i, {"type": "software_Package", "name": f"a{i}"}, *texts,
                                 {"type": "Relationship", "spdxId": "https://e.org/r", "from": "https://e.org/ann", "relationshipType": "other", "to": [f"https://e.org/{i}/0"]})
        self.valid(of(1, 1), of(2, 1))
        self.valid(of(1, 3), of(2, 1))
        self.valid(of(1, 2), of(2, 3))

    def test_a_merge_of_a_merge_with_one_namespace(self):
        options = ["--namespace", "https://e.org/m#"]
        out, _ = self.valid(spdx2(package("a")), spdx2(package("b"), namespace="https://e.org/2"), options=options)
        self.valid(out, spdx2(package("c"), namespace="https://e.org/3"), options=options)

    def merge_dependencies(self, *of_inputs):
        documents = []
        for place, relationships in enumerate(of_inputs):
            iri = lambda n: n if n == "NoneElement" else f"https://e.org/{place}/{n}"
            names = sorted({n for r in relationships for n in (r[0], *r[1]) if n != "NoneElement"})
            graph = [{"type": "CreationInfo", "@id": "_:c", "specVersion": "3.0.1", "created": f"2026-01-0{place + 1}T00:00:00Z", "createdBy": [iri("ann")]},
                     {"type": "Person", "spdxId": iri("ann"), "name": "Ann", "creationInfo": "_:c"},
                     *({"type": "software_Package", "spdxId": iri(n), "name": n, "software_packageVersion": "1", "software_packageUrl": f"pkg:npm/{n}@1", "creationInfo": "_:c"} for n in names)]
            for number, (start, to, *more) in enumerate(relationships):
                more = more[0] if more else {}
                graph.append({"type": "LifecycleScopedRelationship" if "scope" in more else "Relationship", "spdxId": iri(f"r{number}"), "creationInfo": "_:c",
                              "from": iri(start), "relationshipType": "dependsOn", "to": [iri(t) for t in to], **more})
            graph.append({"type": "SpdxDocument", "spdxId": iri("doc"), "creationInfo": "_:c", "rootElement": [iri(names[0])], "profileConformance": ["core", "software"]})
            documents.append({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": graph})
        p, out, report = merge(*documents)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assert_conforms(out)
        name_of = {n["spdxId"]: n["name"] for n in nodes(out, "software_Package")}
        found = [(name_of[r["from"]], "".join(sorted(name_of.get(t, "-") for t in r["to"])), r.get("completeness"), r.get("scope"))
                 for kind in ("Relationship", "LifecycleScopedRelationship") for r in nodes(out, kind) if r["relationshipType"] == "dependsOn"]
        return sorted(found, key=str), [(d["component"], d["statement"]) for d in report["dependencies"]], [line for line in p.stdout.splitlines() if "dependencies" in line]

    def test_the_figures_show_what_merge_writes(self):
        for name in ("merge-components", "merge-dependencies"):
            figure = figures.FIGURES[name]
            documents = []
            for view in ("first", "second"):
                shown = figures.names(figure.choices[view].selected)
                packages = [package(*n.split(), f"pkg:npm/{n.replace(' ', '@')}", id=re.sub(r"[ /]", "-", n)) for n in shown - {"NoneElement"}]
                ends = [(f, t) for f, _, t, _ in figure.relationships if {f, t} <= shown]
                documents.append(spdx2(*packages, namespace=f"https://e.org/{view}", relationships=[
                    ("DOCUMENT", "DESCRIBES", re.sub(r"[ /]", "-", figure.choices[view].roots)), *((re.sub(r"[ /]", "-", f), "DEPENDS_ON", re.sub(r"[ /]", "-", t)) for f, t in ends)]))
                for r in documents[-1]["relationships"]:
                    r["relatedSpdxElement"] = r["relatedSpdxElement"].replace("SPDXRef-NoneElement", "NONE")
            out, _ = self.merged(*documents)
            name_of = {n["spdxId"]: f"{n['name']} {n['software_packageVersion']}" for n in nodes(out, "software_Package")}
            edges = {(name_of[r["from"]], name_of.get(t, "NoneElement")) for r in nodes(out, "Relationship") if r["relationshipType"] == "dependsOn" for t in r["to"]}
            output = figure.choices["output"]
            shown = figures.names(output.selected)
            with self.subTest(name):
                self.assertEqual(set(name_of.values()), shown - {"NoneElement"})
                self.assertEqual(edges, {(f, t) for f, _, t, _ in figure.relationships if {f, t} <= shown})
                self.assertEqual({name_of[r] for r in nodes(out, "software_Sbom")[0]["rootElement"]}, figures.names(output.roots))

    def test_an_input_that_denies_the_dependencies_of_another(self):
        none = ("a", ["NoneElement"], {"completeness": "complete"})
        for inputs in (([none], [("a", "b")]), ([("a", "b")], [none])):
            found, corrected, lines = self.merge_dependencies(*inputs)
            self.assertEqual((found, corrected), ([("a", "b", None, None)], [("a 1", "none")]))
            self.assertEqual(lines, ["info: 1 components have a statement of no dependencies and also dependencies: a 1"])
        self.assertEqual(self.merge_dependencies([none], [none]), ([("a", "-", "complete", None)], [], []))

    def test_a_complete_list_that_lacks_a_dependency_of_another_input(self):
        complete = {"completeness": "complete"}
        found, corrected, lines = self.merge_dependencies([("a", "bc", complete)], [("a", "bd")])
        self.assertEqual((found, corrected), ([("a", "bc", "noAssertion", None), ("a", "d", None, None)], [("a 1", "complete")]))
        self.assertEqual(lines, ["info: 1 components have a complete list of dependencies that lacks another stated one: a 1"])
        self.assertEqual(self.merge_dependencies([("a", "bc", complete)], [("a", "b")]), ([("a", "bc", "complete", None)], [], []))

    def test_a_list_with_a_statement_of_no_dependencies_and_a_gap(self):
        found, corrected, _ = self.merge_dependencies([("a", ["NoneElement", "b"], {"completeness": "complete"})], [("a", "c")])
        self.assertEqual((found, corrected), ([("a", "b", "noAssertion", None), ("a", "c", None, None)], [("a 1", "complete"), ("a 1", "none")]))

    def test_a_collection_keeps_its_repeated_dependency(self):
        iri = "https://e.org/{}".format
        part = self.sbom_with(iri, "1", ["b"], {"type": "software_Sbom", "spdxId": iri("inner"), "creationInfo": "_:c", "element": [iri("a"), iri("b"), iri("r1")]})
        out, _ = self.merged(self.sbom_with(iri, "2", ["b", "c"]), part)
        inner = next(n for n in nodes(out, "software_Sbom") if n["spdxId"] == iri("inner"))
        self.assertIn(iri("r1"), inner["element"])

    def sbom_with(self, iri, number, targets, *more):
        info = {"creationInfo": "_:c"}
        return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
            {"type": "CreationInfo", "@id": "_:c", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z", "createdBy": [iri("ann")]},
            {"type": "Person", "spdxId": iri("ann"), "name": "Ann", **info},
            *({"type": "software_Package", "spdxId": iri(n), "name": n, **info} for n in ["a", *targets]),
            {"type": "Relationship", "spdxId": iri(f"r{number}"), "from": iri("a"), "relationshipType": "dependsOn", "to": [iri(t) for t in targets], **info}, *more,
            {"type": "SpdxDocument", "spdxId": iri(f"doc{number}"), "rootElement": [iri("a")], "profileConformance": ["core", "software"], **info}]}

    def merge_builds(self, *of_inputs):
        documents = []
        for place, (build, sources, products) in enumerate(of_inputs):
            iri = lambda n: n if n == "NoAssertionElement" else f"https://e.org/{place}/{n}"
            info = {"creationInfo": "_:c"}
            documents.append({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
                {"type": "CreationInfo", "@id": "_:c", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z", "createdBy": [iri("ann")]},
                {"type": "Person", "spdxId": iri("ann"), "name": "Ann", **info},
                *({"type": "software_Package", "spdxId": iri(n), "name": n, "software_packageVersion": "1", "software_packageUrl": f"pkg:npm/{n}@1", **info}
                  for n in sorted({"app", *sources, *products} - {"NoAssertionElement"})),
                {"type": "build_Build", "spdxId": iri("build"), "build_buildType": "https://example.org/make", **info, **build},
                *({"type": "Relationship", "spdxId": iri(f"{kind}-{to}"), "from": build.get("spdxId", iri("build")), "relationshipType": kind, "to": [iri(to)], **info}
                  for kind, ends in (("hasInput", sources), ("hasOutput", products)) for to in ends),
                {"type": "SpdxDocument", "spdxId": iri("doc"), "rootElement": [iri("app")], "profileConformance": ["core", "software", "build"], **info}]})
        out, _ = self.merged(*documents)
        self.assert_conforms(out)
        name = {n.get("spdxId"): n.get("name") for n in out["@graph"]}
        ends = {n["spdxId"]: set() for n in nodes(out, "build_Build")}
        for r in nodes(out, "Relationship"):
            ends[r["from"]] |= {(r["relationshipType"].removeprefix("has"), name.get(to, to)) for to in r["to"]}
        return sorted(sorted(e) for e in ends.values())

    def test_builds_with_equal_inputs_and_outputs_are_one(self):
        one = ({}, ["s", "t"], ["p"])
        self.assertEqual(self.merge_builds(one, one, one), [[("Input", "s"), ("Input", "t"), ("Output", "p")]])

    def test_builds_with_other_inputs_or_outputs_stay_apart(self):
        for a, b in ((({}, ["s"], ["p"]), ({}, ["t"], ["q"])), (({}, ["s"], ["p"]), ({}, ["s"], ["q"])), (({}, ["s"], ["p"]), ({}, ["s", "t"], ["p"])),
                     (({}, ["s"], ["p"]), ({}, [], ["p"])), (({"comment": "x"}, ["s"], ["p"]), ({"comment": "y"}, ["s"], ["p"]))):
            with self.subTest(a=a, b=b):
                ends = lambda of: [("Input", n) for n in of[1]] + [("Output", n) for n in of[2]]
                self.assertEqual(self.merge_builds(a, b), sorted([ends(a), ends(b)]))

    def test_builds_without_a_known_input_or_output_stay_apart(self):
        for ends in (([], []), (["NoAssertionElement"], [])):
            with self.subTest(ends):
                self.assertEqual(len(self.merge_builds(({}, *ends), ({}, *ends))), 2)

    def test_a_build_stays_joined_when_a_later_input_repeats_its_iri(self):
        second = {"spdxId": "https://e.org/second"}
        inputs = ({}, ["s"], ["p"]), (second, ["s"], ["p"]), (second, ["t"], [])
        self.assertEqual(self.merge_builds(*inputs), [[("Input", "s"), ("Input", "t"), ("Output", "p")]])
        self.assertEqual(len(self.merge_builds(*inputs[:2], (second, [], []))), 1)

    def test_a_build_is_compared_with_everything_that_is_known_about_the_other_one(self):
        iri = "https://e.org/{}".format
        link = lambda n, start, kind, *to: {"type": "Relationship", "spdxId": iri(n), "from": iri(start), "relationshipType": kind, "to": [iri(t) for t in to], "creationInfo": "_:c"}
        build = lambda n: {"type": "build_Build", "spdxId": iri(n), "build_buildType": "https://example.org/make", "creationInfo": "_:c"}
        old = self.sbom_with(iri, "1", ["s", "t"], build("b"), link("i1", "b", "hasInput", "s"), link("o1", "b", "hasOutput", "a"))
        new = self.sbom_with(iri, "2", ["s", "t"], build("b"), link("i2", "b", "hasInput", "s", "t"), link("o2", "b", "hasOutput", "a"),
                             build("c"), link("i3", "c", "hasInput", "s"), link("o3", "c", "hasOutput", "a"))
        for inputs in ((old, new), (new, old)):
            self.assertEqual(len(nodes(self.merged(*inputs)[0], "build_Build")), 2)

    def test_builds_with_one_iri_are_one(self):
        same = {"spdxId": "https://e.org/build"}
        self.assertEqual(self.merge_builds((same, ["s"], ["p"]), (same, ["t"], ["p"])), [[("Input", "s"), ("Input", "t"), ("Output", "p")]])

    def test_a_dependency_of_two_inputs_is_stated_once(self):
        self.assertEqual(self.merge_dependencies([("a", "bc")], [("a", "bd"), ("a", "c")]), ([("a", "bc", None, None), ("a", "d", None, None)], [], []))
        noted = ("a", "b", {"comment": "x"})
        self.assertEqual(self.merge_dependencies([("a", "b")], [noted])[0], [("a", "b", None, None)])

    def test_dependencies_of_two_scopes_do_not_disagree(self):
        found, corrected, _ = self.merge_dependencies([("a", ["NoneElement"], {"scope": "runtime"})], [("a", "b", {"scope": "test"}), ("a", "b", {"scope": "build"})])
        self.assertEqual((found, corrected), ([("a", "-", None, "runtime"), ("a", "b", None, "build"), ("a", "b", None, "test")], []))
        self.assertEqual(self.merge_dependencies([("a", ["NoneElement"], {"scope": "runtime"})], [("a", "b")])[:2], ([("a", "b", None, None)], [("a 1", "none")]))

    def test_a_package_url_without_a_version(self):
        old, new = spdx2(package("a", "1", "pkg:npm/a")), spdx2(package("a", "2", "pkg:npm/a"), namespace="https://e.org/2")
        self.assertEqual(len(nodes(self.valid(old, new)[0], "software_Package")), 2)
        self.assertEqual(len(nodes(self.valid(old, {**old, "documentNamespace": "https://e.org/3"})[0], "software_Package")), 1)

    def test_the_more_exact_class_stays(self):
        n = {"name": "a", "software_packageVersion": "1", "software_packageUrl": "pkg:npm/a@1"}
        plain = {"type": "software_Package", **n}
        ai = {"type": "ai_AIPackage", **n, "ai_informationAboutTraining": "x", "releaseTime": "2026-01-01T00:00:00Z", "software_primaryPurpose": "model",
              "software_downloadLocation": "https://e.org/x", "suppliedBy": "https://e.org/ann"}
        for a, b in ((plain, ai), (ai, plain)):
            out, _ = self.valid(self.numbered(1, a), self.numbered(2, b))
            self.assertEqual([len(nodes(out, "ai_AIPackage")), len(nodes(out, "software_Package"))], [1, 0])

    def test_a_scope_of_cyclonedx(self):
        a, b = (cyclonedx({"bom-ref": f"r{i}", "name": "a", "version": "1", "purl": "pkg:npm/a@1", "scope": scope}) for i, scope in enumerate(("required", "excluded")))
        p, _, report = merge(a, b)
        self.assertEqual((p.returncode, [(c["field"], c["first"], c["last"]) for c in report["conflicts"]]), (1, [("cyclonedx.scope", '"required"', '"excluded"')]))
        for use, kept, lost in (("first", "required", "excluded"), ("last", "excluded", "required")):
            text = json.dumps(self.valid(a, b, policy=resolve("cyclonedx.scope", use))[0])
            self.assertEqual((kept in text, lost in text), (True, False))

    def test_a_lost_hash_is_not_in_the_output(self):
        def of(i, sha):
            return spdx2(package("a", "1", "pkg:npm/a@1", checksums=[{"algorithm": "SHA256", "checksumValue": sha * 64}]), namespace=f"https://e.org/{i}")
        for use, kept, lost in (("first", "a", "b"), ("last", "b", "a")):
            text = json.dumps(self.valid(of(1, "a"), of(2, "b"), policy=resolve("hashes", use))[0])
            self.assertEqual((kept * 64 in text, lost * 64 in text), (True, False))

    def test_a_value_that_spdx_3_does_not_have_gives_a_warning(self):
        a = spdx2(package("a", licenseComments="note"))
        self.assertIn("license-comments", merge(a, spdx2(package("b"), namespace="https://e.org/2"))[0].stderr)

    def test_the_namespace_is_an_iri(self):
        for namespace in ("", "a b", "https://e.org/ x", "no-scheme"):
            self.assertEqual(merge(spdx2(package("a")), spdx2(package("b")), options=["--namespace", namespace])[0].returncode, 2)


if __name__ == "__main__":
    unittest.main()
