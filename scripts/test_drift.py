#!/usr/bin/env python3
import json
import os
import pathlib
import subprocess
import tempfile
import re
import unittest

import figures
import test_diff
from binary import BOMSMITH
from test_diff import CONTEXT, cyclonedx, package, spdx2

NEW = "https://e.org/2"
ANY = '[[allow]]\nreason = "r"\n'


def run(approved, current, policy=None, day="2026-12-29", sarif=False):
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d)
        for name, doc in (("approved", approved), ("current", current)):
            (d / name).write_text(json.dumps(doc, indent=1), encoding="utf-8")
        options = []
        if policy is not None:
            (d / "policy.toml").write_text(policy, encoding="utf-8")
            options += ["--policy", d / "policy.toml"]
        if sarif:
            options += ["--sarif", d / "sarif"]
        seconds = subprocess.run(["date", "-u", "-d", f"{day} 12:00", "+%s"], capture_output=True, text=True, check=True).stdout.strip()
        p = subprocess.run([BOMSMITH, "drift", CONTEXT, d / "approved", d / "current", d / "report", *options], capture_output=True, text=True,
                           timeout=60, env={**os.environ, "SOURCE_DATE_EPOCH": seconds})
        report = json.loads((d / "report").read_text(encoding="utf-8"))["checks"][0]["results"] if (d / "report").exists() else None
        return p, report, json.loads((d / "sarif").read_text(encoding="utf-8")) if sarif else None


def rules(report, severity="violation"):
    return [r["rule"].removeprefix("drift/") for r in report if r["severity"] == severity]


A1 = package("a", "1.2.3", "pkg:npm/a@1.2.3", licenseConcluded="MIT")
A2 = package("a", "1.2.4", "pkg:npm/a@1.2.4", licenseConcluded="MIT")


class Drift(unittest.TestCase):
    def judged(self, old, new, policy=None, **options):
        p, report, _ = run(old, new, policy, **options)
        self.assertNotEqual(p.returncode, 2, p.stderr)
        found = rules(report)
        self.assertEqual(p.returncode, 1 if found else 0)
        return found

    def test_the_approved_state_passes(self):
        self.assertEqual(self.judged(spdx2(A1), spdx2(A1, namespace=NEW)), [])

    def test_the_figures_and_the_policies_of_the_document(self):
        figure = figures.FIGURES["compare-diff"]
        document = lambda view: spdx2(
            *(package(n, view.notes.get(n, c.note), f"pkg:npm/{n}@{view.notes.get(n, c.note)}") for n, c in figure.components.items() if n in figures.names(view.selected)),
            namespace=f"https://e.org/{view.title}", relationships=[("DOCUMENT", "DESCRIBES", "app"), *((f, "DEPENDS_ON", t) for f, _, t, _ in figure.relationships if t in figures.names(view.selected))])
        old, new = document(figure.choices["old"]), document(figure.choices["new"])
        _, report = test_diff.run(old, new)
        found = {c["name"]: kind for kind in ("added", "removed") for c in report["components"][kind]}
        found |= {c["old"]["name"]: f"changed: {c['new']['version']}" for c in report["components"]["changed"]}
        self.assertEqual(found, figure.choices["result"].notes)
        self.assertEqual([len(report["relationships"][kind]) for kind in ("added", "removed")], [1, 1])
        document = (figures.FOLDER.parent.parent / "comparing.md").read_text(encoding="utf-8")
        first, more = re.findall(r"```toml\n(.+?)```", document, re.S)
        for view, policy in (("none", None), ("patch", first), ("all", first + more)):
            p, results, _ = run(old, new, policy)
            notes = figures.FIGURES["compare-drift"].choices[view].notes
            violations = {note.removeprefix("violation: ") for note in notes.values() if note.startswith("violation")}
            with self.subTest(view):
                self.assertEqual((set(rules(results)), p.returncode), (violations, int(bool(violations))))

    def test_each_change_fails_without_a_policy(self):
        old, new = spdx2(A1, package("gone")), spdx2(A2, package("fresh"), namespace=NEW)
        self.assertEqual(self.judged(old, new), ["removed", "added", "changed", "changed"])

    def test_an_entry_allows_only_its_change_and_its_component(self):
        old, new = spdx2(A1), spdx2(A1, package("b"), namespace=NEW)
        for entry, wanted in (('change = "added"\nname = "b"', []), ('change = "added"\nname = "c"', ["added"]), ('change = "removed"\nname = "b"', ["added"]),
                              ('change = "added"\nname = "*"', []), ('change = "added"\npurl = "pkg:npm/*"', ["added"])):
            with self.subTest(entry=entry):
                self.assertEqual(self.judged(old, new, ANY + entry), wanted)

    def test_a_package_url_with_and_without_a_version(self):
        new = spdx2(package("b", "1", "pkg:deb/debian/b@1?arch=all"), namespace=NEW)
        for purl, wanted in (("pkg:deb/debian/b", []), ("pkg:deb/debian/b@1", []), ("pkg:deb/debian/b@2", ["added"]), ("pkg:deb/debian/*", []), ("pkg:deb/debian/bb", ["added"])):
            with self.subTest(purl=purl):
                self.assertEqual(self.judged(spdx2(), new, f'{ANY}change = "added"\npurl = "{purl}"'), wanted)

    def test_fields_limit_what_may_change(self):
        new = spdx2({**A2, "licenseConcluded": "ISC"}, namespace=NEW)
        allowed = ANY + 'change = "changed"\nname = "a"\nfields = ["version", "purl"]'
        p, report, _ = run(spdx2(A1), new, allowed)
        self.assertEqual((p.returncode, [r["message"] for r in report]), (1, ["a 1.2.3: concludedLicense: MIT -> ISC"]))
        self.assertEqual(self.judged(spdx2(A1), spdx2(A2, namespace=NEW), allowed), [])

    def test_a_patch_update(self):
        policy = ANY + 'change = "changed"\nname = "*"\nupdate = "patch"'
        for version, wanted in (("1.2.4", 0), ("1.3.0", 2), ("1.2.2", 2)):
            with self.subTest(version=version):
                self.assertEqual(len(self.judged(spdx2(A1), spdx2(package("a", version, f"pkg:npm/a@{version}", licenseConcluded="MIT"), namespace=NEW), policy)), wanted)

    def test_a_new_hash_of_the_same_version_is_no_update(self):
        old, new = (spdx2(package("a", "1.2.3", checksums=[{"algorithm": "SHA256", "checksumValue": d * 64}])) for d in "01")
        self.assertEqual(self.judged(old, new, ANY + 'change = "changed"\nname = "*"\nupdate = "patch"'), ["changed"])

    def test_an_entry_does_not_allow_another_package_in_the_same_place(self):
        policy = ANY + 'change = "changed"\npurl = "pkg:deb/debian/*"\nfields = ["version", "purl"]\nupdate = "patch"'
        approved = spdx2(package("openssl", "3.0.1", "pkg:deb/debian/openssl@3.0.1"))
        for purl, is_allowed in (("pkg:deb/debian/openssl@3.0.2", True), ("pkg:deb/debian/openssl@9.9.9", False), ("pkg:npm/evil@3.0.2", False), (None, False),
                                 ("pkg:deb/debian/openssl@3.0.2?repository_url=https://evil.example", False)):
            for namespace in ("https://e.org/1", NEW):
                with self.subTest(purl=purl, namespace=namespace):
                    found = self.judged(approved, spdx2(package("openssl", "3.0.2", purl), namespace=namespace), policy)
                    self.assertEqual(not found, is_allowed)

    def test_another_source_needs_an_entry_that_names_it(self):
        new = spdx2(package("a", "1", "pkg:npm/a@1?repository_url=https://r.example"))
        for purl, wanted in (("pkg:npm/a@1", ["added"]), ("pkg:npm/*", ["added"]), ("pkg:npm/a?repository_url=https://r.example", []), ("pkg:npm/a@1?repository_url=https://o.example", ["added"])):
            with self.subTest(purl=purl):
                self.assertEqual(self.judged(spdx2(), new, f'{ANY}change = "added"\npurl = "{purl}"'), wanted)

    def test_an_ambiguous_entry_must_fit_the_whole_group(self):
        def group(*packages, **options):
            return spdx2(package("x"), *(package(n, v, f"pkg:npm/k@{v}") for n, v in packages), **options)
        old = group(("a", "1"), ("b", "2"))
        new = group(("c", "3"), ("d", "4"), ("evil", "5"), namespace=NEW, relationships=[("x", "DEPENDS_ON", "c")])
        for entry, wanted in (('name = "a"', ["ambiguous"]), ('purl = "pkg:npm/k@1"', ["ambiguous"]), ('purl = "pkg:npm/k"', [])):
            with self.subTest(entry=entry):
                p, report, _ = run(old, new, f'{ANY}change = "ambiguous"\n{entry}')
                self.assertEqual([r for r in rules(report) if r == "ambiguous"], wanted)
                self.assertIn("not-compared", rules(report, "warning"))

    def test_a_package_url_of_an_entry_needs_a_package_url(self):
        self.assertEqual(self.judged(spdx2(), spdx2(package("b")), ANY + 'change = "added"\npurl = "*"'), ["added"])

    def test_an_entry_for_an_added_component_does_not_hide_a_relationship_of_an_equal_one(self):
        lib = [package("lib", "1", id=i) for i in "ab"]
        old = spdx2(package("evil"), lib[0], relationships=[("DOCUMENT", "DESCRIBES", "a")])
        new = spdx2(package("evil"), *lib, relationships=[("DOCUMENT", "DESCRIBES", "a"), ("a", "DEPENDS_ON", "evil")])
        self.assertEqual(self.judged(old, new, ANY + 'change = "added"\nname = "lib"'), ["relationship-added"])

    def test_an_update_needs_every_package_url(self):
        def document(*purls):
            references = [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": purl} for purl in purls]
            return spdx2(package("a", "1.2." + purls[0][-1], externalRefs=references))
        old, policy = document("pkg:npm/a@1.2.3", "pkg:npm/b@1.2.3"), ANY + 'change = "changed"\npurl = "pkg:npm/*"\nupdate = "patch"'
        self.assertEqual(self.judged(old, document("pkg:npm/a@1.2.4", "pkg:npm/b@1.2.4"), policy), [])
        self.assertNotEqual(self.judged(old, document("pkg:npm/a@1.2.4", "pkg:npm/b@9.0.0"), policy), [])

    def test_an_entry_with_a_name_does_not_allow_another_package_or_source(self):
        policy = ANY + 'change = "changed"\nname = "a"'
        for purl, is_allowed in (("pkg:npm/a@2", True), ("pkg:npm/evil@1", False), ("pkg:npm/a@1?Repository_URL=https://evil.example", False)):
            with self.subTest(purl=purl):
                self.assertEqual(not self.judged(spdx2(package("a", "1", "pkg:npm/a@1")), spdx2(package("a", "1", purl)), policy), is_allowed)

    def test_an_entry_applies_until_the_end_of_its_last_day(self):
        policy = ANY + 'change = "added"\nname = "b"\nexpires = 2026-12-29'
        old, new = spdx2(), spdx2(package("b"))
        self.assertEqual(self.judged(old, new, policy, day="2026-12-29"), [])
        p, report, _ = run(old, new, policy, day="2026-12-30")
        self.assertEqual((p.returncode, report[0]["message"]), (1, "b is new (allow entry 1 expired after 2026-12-29)"))

    def test_a_relationship_between_known_components(self):
        packages = [package("a"), package("b")]
        old = spdx2(*packages, relationships=[("DOCUMENT", "DESCRIBES", "a")])
        new = spdx2(*packages, relationships=[("DOCUMENT", "DESCRIBES", "a"), ("a", "DEPENDS_ON", "b")])
        self.assertEqual(self.judged(old, new), ["relationship-added"])
        self.assertEqual(self.judged(new, old), ["relationship-removed"])
        self.assertEqual(self.judged(old, new, ANY + 'change = "relationship-added"\nname = "a"'), [])

    def test_a_relationship_of_a_new_component_gives_no_second_finding(self):
        old = spdx2(package("a"), relationships=[("DOCUMENT", "DESCRIBES", "a")])
        new = spdx2(package("a"), package("b"), relationships=[("DOCUMENT", "DESCRIBES", "a"), ("a", "DEPENDS_ON", "b")])
        self.assertEqual(self.judged(old, new), ["added"])

    def test_ambiguous_components_fail(self):
        old = spdx2(package("a", "1", id="1"), package("a", "2", id="2"), relationships=[("DOCUMENT", "DESCRIBES", "1")])
        new = spdx2(package("a", "3", id="3"), package("a", "4", id="4"), namespace=NEW, relationships=[("DOCUMENT", "DESCRIBES", "3")])
        self.assertEqual(self.judged(old, new), ["ambiguous"])

    def test_an_entry_that_fits_nothing_is_named(self):
        p, report, _ = run(spdx2(A1), spdx2(A1), ANY + 'change = "removed"\nname = "a"')
        self.assertEqual((p.returncode, rules(report, "info")), (0, ["unused-entry"]))

    def test_a_value_that_one_format_does_not_have_is_a_warning(self):
        p, report, _ = run(spdx2(A1), cyclonedx({"name": "a", "version": "1.2.3", "purl": "pkg:npm/a@1.2.3"}))
        self.assertEqual((p.returncode, rules(report, "warning")), (0, ["not-compared"]))

    def test_the_place_is_the_line_of_the_current_sbom(self):
        new = spdx2(package("b"))
        _, report, log = run(spdx2(), new, sarif=True)
        line = json.dumps(new, indent=1).split("\n")[report[0]["line"] - 1]
        self.assertEqual((report[0]["location"], line.strip()), ("/packages/0", "{"))
        self.assertEqual(log["runs"][0]["results"][0]["ruleId"], "drift/added")

    def test_a_mistake_in_the_policy_exits_with_2(self):
        good = 'change = "added"\nname = "b"\nreason = "r"\n'
        for text, wanted in (
                ("[[alow]]\n" + good, "unknown key alow"), ("[[allow]]\n" + good + "expire = 2027-01-01", "unknown key expire"),
                ('[[allow]]\nchange = "added"\nname = "b"', "reason is absent"), ('[[allow]]\nchange = "added"\nreason = "r"', "name and purl are absent"),
                ('[[allow]]\nchange = "new"\nname = "b"\nreason = "r"', "not one of added"), ("[[allow]]\n" + good + 'expires = "2027-01-01"', "without quotes"),
                ("[[allow]]\n" + good + 'fields = ["version"]', "only with change"), ('[[allow]]\nname = "b"\nreason = "r"', "change is absent"),
                ('[[allow]]\nchange = "changed"\nname = "b"\nreason = "r"\nfields = ["versoin"]', "versoin"), ("[[allow]", "TOML"), ("allow = 1", "[[allow]]")):
            with self.subTest(text=text):
                p, report, _ = run(spdx2(), spdx2(package("b")), text)
                self.assertEqual((p.returncode, report), (2, None))
                self.assertIn(wanted, p.stderr)


if __name__ == "__main__":
    unittest.main()
