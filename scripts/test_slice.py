#!/usr/bin/env python3
import copy
import json
import pathlib
import subprocess
import tempfile
import unittest

import slice_figures
import test_diff
from binary import BOMSMITH
from random_spdx2 import random_document
from test_diff import CONTEXT, cyclonedx, package, spdx2
from test_merge import as_spdx3, nodes


def slice_of(document, *options):
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d)
        (d / "in").write_text(json.dumps(document if "@graph" in document else as_spdx3(document)), encoding="utf-8")
        p = subprocess.run([BOMSMITH, "slice", CONTEXT, d / "in", d / "out", d / "report", *options], capture_output=True, text=True, timeout=60)
        out, report = (json.loads((d / f).read_text(encoding="utf-8")) if (d / f).exists() else None for f in ("out", "report"))
        rules = set()
        if out:
            subprocess.run([BOMSMITH, "validate", "spdx3", CONTEXT, d / "out", d / "v"], capture_output=True, timeout=60)
            checks = json.loads((d / "v").read_text(encoding="utf-8"))["checks"]
            rules = {(r["rule"], r["message"]) for c in checks for r in c["results"] if r["severity"] == "violation"}
        return p, out, report, rules


def names(out):
    return sorted(p["name"] for p in nodes(out, "software_Package"))


PRODUCT = spdx2(*(package(n, "1", id=n) for n in ("app", "lib", "base", "tool", "other")), relationships=[
    ("DOCUMENT", "DESCRIBES", "app"), ("DOCUMENT", "DESCRIBES", "other"), ("app", "DEPENDS_ON", "lib"), ("app", "CONTAINS", "base"),
    ("lib", "DEPENDS_ON", "base"), ("tool", "BUILD_TOOL_OF", "app"), ("other", "DEPENDS_ON", "lib")])


class Slice(unittest.TestCase):
    def sliced(self, document, *options):
        p, out, report, rules = slice_of(document, *options)
        self.assertEqual((p.returncode, rules), (0, set()), p.stderr)
        return out, report

    def test_the_parts_of_a_component(self):
        for root, options, wanted in (("app", [], ["app", "base", "lib", "tool"]), ("lib", [], ["base", "lib"]), ("lib 1", [], ["base", "lib"]), ("base", [], ["base"]),
                                      ("lib", ["--up"], ["app", "lib", "other"]), ("app", ["--depth", "0"], ["app"]), ("other", ["--depth", "1"], ["lib", "other"]),
                                      ("app", ["--type", "contains"], ["app", "base"]), ("app", ["--scope", "runtime"], ["app", "base", "lib"]),
                                      ("https://e.org/1#SPDXRef-lib", [], ["base", "lib"]), ("o*", [], ["base", "lib", "other"]), ("https://e.org/1#SPDXRef-li*", [], ["base", "lib"])):
            with self.subTest(root=root, options=options):
                self.assertEqual(names(self.sliced(PRODUCT, "--root", root, *options)[0]), wanted)

    def test_a_package_url_names_every_version(self):
        document = spdx2(package("a", "1", "pkg:npm/a@1", id="1"), package("a", "2", "pkg:npm/a@2", id="2"), package("b", "1", "pkg:npm/b@1", id="3"))
        for root, count in (("pkg:npm/a", 2), ("pkg:npm/a@2", 1), ("pkg:npm/*", 3)):
            self.assertEqual(len(names(self.sliced(document, "--root", root)[0])), count)

    def test_two_roots(self):
        out, report = self.sliced(PRODUCT, "--root", "base", "--root", "tool")
        self.assertEqual((names(out), report["roots"]), (["base", "tool"], ["base 1", "tool 1"]))

    def test_a_slice_does_not_name_what_uses_it(self):
        out, report = self.sliced(PRODUCT, "--root", "lib")
        self.assertNotIn("SPDXRef-app", json.dumps(out))
        self.assertEqual((report["componentsRead"], report["componentsWritten"], report["referencesKept"]), (5, 2, 0))

    def test_a_cut_part_is_an_external_reference_or_is_left_out(self):
        out, report = self.sliced(PRODUCT, "--root", "app", "--type", "contains")
        cut = {f"https://e.org/1#SPDXRef-{n}" for n in ("lib", "tool")}
        self.assertEqual({i["externalSpdxId"] for i in nodes(out, "SpdxDocument")[0]["import"]}, cut)
        self.assertEqual(report["referencesKept"], 2)
        out, report = self.sliced(PRODUCT, "--root", "app", "--type", "contains", "--drop-references")
        self.assertFalse([c for c in cut if c in json.dumps(out)])
        self.assertNotIn("https://e.org/1#SPDXRef-DOCUMENT", json.dumps(out))
        self.assertNotIn("https://e.org/1#SPDXRef-DOCUMENT", json.dumps(self.sliced(PRODUCT, "--root", "app")[0]))
        self.assertEqual((report["referencesKept"], report["referencesDropped"]), (0, 2))

    def test_a_relationship_that_lost_an_element_is_incomplete(self):
        document = cyclonedx(*({"bom-ref": r, "name": r, "version": "1"} for r in ("app", "x", "y", "z")))
        document["dependencies"] = [{"ref": "app", "dependsOn": ["x", "y"]}, {"ref": "x", "dependsOn": ["z"]}]
        for options, wanted in ((["--root", "app"], None), (["--root", "app", "--depth", "0"], None)):
            [*relations] = [r for r in nodes(self.sliced(document, *options)[0], "Relationship") if r["from"].endswith("app")]
            self.assertEqual([r.get("completeness") for r in relations], [wanted])
        out, _ = self.sliced(document, "--root", "z", "--up", "--drop-references")
        [app] = [r for r in nodes(out, "Relationship") if r["from"].endswith("app")]
        self.assertEqual((app["completeness"], len(app["to"])), ("incomplete", 1))

    def test_a_vulnerability_of_two_components(self):
        document = cyclonedx({"bom-ref": "a", "name": "a", "version": "1"}, {"bom-ref": "hidden", "name": "hidden", "version": "1"})
        document["vulnerabilities"] = [{"id": "CVE-1", "affects": [{"ref": "a"}, {"ref": "hidden"}], "analysis": {"state": "exploitable"}}, {"id": "CVE-2", "affects": [{"ref": "hidden"}]},
                                       {"id": "CVE-3", "affects": [{"ref": "a"}], "analysis": {"state": "in_triage", "detail": "only a"}}]
        text = json.dumps(self.sliced(document, "--root", "a")[0])
        self.assertEqual([word in text for word in ("CVE-1", "CVE-2", "CVE-3", "only a", "hidden")], [True, False, True, True, False])

    def test_the_json_of_cyclonedx_does_not_name_other_components(self):
        lib = {"bom-ref": "lib", "name": "lib", "version": "1", "scope": "optional", "pedigree": {"ancestors": [{"type": "library", "name": "HID-1"}]}}
        document = cyclonedx(lib, {"bom-ref": "HID-2", "name": "HID-2", "version": "1"})
        document["services"] = [{"bom-ref": "svc", "name": "svc", "services": [{"bom-ref": "HID-3", "name": "HID-3"}]}]
        document["dependencies"] = [{"ref": "HID-2", "dependsOn": ["lib"], "provides": ["svc"]}, {"ref": "lib", "dependsOn": ["svc"]}]
        document["vulnerabilities"] = [{"id": "CVE-2026-0001", "affects": [{"ref": "lib"}, {"ref": "HID-4"}, {"ref": "HID-2"}],
                                        "tools": {"components": [{"type": "application", "name": "HID-5"}]}}]
        out, report = self.sliced(document, "--root", "lib")
        self.assertEqual((names(out), "HID" in json.dumps(out), "optional" in json.dumps(out)), (["lib", "svc"], False, True))
        self.assertLessEqual({"cyclonedx.pedigree", "cyclonedx.service", "cyclonedx.vulnerability.tools"}, set(report["leftOut"]))
        whole, _ = self.sliced(document, "--root", "lib", "--root", "HID-2", "--root", "svc", "--root", "HID-3")
        self.assertEqual([name in json.dumps(whole) for name in ("HID-1", "HID-5")], [True] * 2)

    def spdx3(self, *elements, imports=(), maps=()):
        external = [{"type": "ExternalMap", "externalSpdxId": i} for i in imports]
        namespaces = [{"type": "NamespaceMap", "prefix": f"p{i}", "namespace": n} for i, n in enumerate(maps)]
        ids = {"creationInfo": "_:c"}
        elements = [{"spdxId": f"https://e.org/{e.get('name', place)}", **ids, **e} for place, e in enumerate(elements)]
        return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
            {"type": "CreationInfo", "@id": "_:c", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z", "createdBy": ["https://e.org/ann"]},
            {"type": "Person", "spdxId": "https://e.org/ann", "name": "Ann", **ids}, *elements,
            {"type": "SpdxDocument", "spdxId": "https://e.org/doc", "rootElement": [elements[0]["spdxId"]], "import": external, "namespaceMap": namespaces,
             "profileConformance": ["core", "software"], **ids}]}

    def test_a_component_of_another_file(self):
        user, part = "https://hid.org/user", "https://e.org/part"
        document = self.spdx3({"type": "software_Package", "name": "lib"}, {"type": "Relationship", "from": user, "relationshipType": "dependsOn", "to": ["https://e.org/lib"]},
                              {"type": "Relationship", "from": "https://e.org/lib", "relationshipType": "dependsOn", "to": [part]}, imports=[user, part],
                              maps=["https://hid.org/", "https://e.org/"])
        text = json.dumps(self.sliced(document, "--root", "lib")[0])
        self.assertEqual(("hid.org" in text, part in text), (False, True))
        text = json.dumps(self.sliced(document, "--root", "lib", "--drop-references")[0])
        self.assertEqual(("hid.org" in text, part in text), (False, False))

    def test_a_statement_about_a_part_stays_about_the_part(self):
        lib, part, v = (f"https://e.org/{n}" for n in ("lib", "part", "v"))
        document = self.spdx3({"type": "software_Package", "name": "lib"}, {"type": "software_Package", "name": "part"}, {"type": "security_Vulnerability", "name": "v"},
                              {"type": "security_VexNotAffectedVulnAssessmentRelationship", "from": v, "relationshipType": "doesNotAffect", "to": [lib],
                               "security_assessedElement": part, "security_justificationType": "componentNotPresent"})
        external = copy.deepcopy(document)
        external["@graph"] = [n for n in external["@graph"] if n.get("spdxId") != part]
        external["@graph"][-1]["import"] = [{"type": "ExternalMap", "externalSpdxId": part}]
        whole, _ = self.sliced(document, "--root", "lib", "--root", "part", "--drop-references")
        self.assertEqual([s["security_assessedElement"] for s in nodes(whole, "security_VexNotAffectedVulnAssessmentRelationship")], [part])
        for name, document in (("cut", document), ("external", external)):
            with self.subTest(name):
                out, _ = self.sliced(document, "--root", "lib")
                [statement] = nodes(out, "security_VexNotAffectedVulnAssessmentRelationship")
                [doc] = nodes(out, "SpdxDocument")
                self.assertEqual((statement["security_assessedElement"], [m["externalSpdxId"] for m in doc["import"]]), (part, [part]))
                out, report = self.sliced(document, "--root", "lib", "--drop-references")
                self.assertEqual((part in json.dumps(out), nodes(out, "security_VexNotAffectedVulnAssessmentRelationship"), nodes(out, "security_Vulnerability")), (False, [], []))
                self.assertEqual(report["referencesDropped"], 1)

    def test_what_names_a_statement_that_is_left_out(self):
        lib, part, v, st = (f"https://e.org/{n}" for n in ("lib", "part", "v", "st"))
        document = self.spdx3({"type": "software_Package", "name": "lib"}, {"type": "software_Package", "name": "part"}, {"type": "security_Vulnerability", "name": "v"},
                              {"type": "security_VexUnderInvestigationVulnAssessmentRelationship", "name": "st", "from": v, "relationshipType": "underInvestigationFor",
                               "to": [lib], "security_assessedElement": part},
                              {"type": "Relationship", "from": lib, "relationshipType": "other", "to": [st]}, {"type": "Relationship", "from": st, "relationshipType": "other", "to": [lib]})
        out, _ = self.sliced(document, "--root", "lib", "--drop-references")
        self.assertEqual(nodes(out, "Relationship"), [])

    def test_a_snippet_comes_with_its_file(self):
        document = self.spdx3({"type": "software_Snippet", "name": "s", "software_snippetFromFile": "https://e.org/f"}, {"type": "software_File", "name": "f"})
        out, _ = self.sliced(document, "--root", "https://e.org/s", "--drop-references", "--depth", "0")
        self.assertEqual(len(nodes(out, "software_File")), 1)

    def test_an_annotation_of_a_relationship_that_is_left_out(self):
        document = self.spdx3({"type": "software_Package", "name": "lib"}, {"type": "software_Package", "name": "part"},
                              {"type": "Relationship", "name": "r", "from": "https://e.org/lib", "relationshipType": "dependsOn", "to": ["https://e.org/part"]},
                              {"type": "Annotation", "annotationType": "other", "subject": "https://e.org/r", "statement": "about r"})
        for options, count in (([], 1), (["--depth", "0"], 1), (["--depth", "0", "--drop-references"], 0)):
            self.assertEqual(len(nodes(self.sliced(document, "--root", "lib", *options)[0], "Annotation")), count)

    def test_what_a_component_needs_comes_with_it(self):
        document = spdx2(package("a", supplier="Organization: S", licenseDeclared="LicenseRef-1"), package("b", supplier="Organization: T", licenseDeclared="LicenseRef-2"))
        document["hasExtractedLicensingInfos"] = [{"licenseId": f"LicenseRef-{i}", "extractedText": f"text {i}"} for i in (1, 2)]
        document["packages"][0]["annotations"] = [{"annotationDate": "2026-01-01T00:00:00Z", "annotationType": "OTHER", "annotator": "Person: Q", "comment": "on a"}]
        text = json.dumps(self.sliced(document, "--root", "a")[0])
        self.assertEqual([word in text for word in ('"S"', "text 1", "on a", '"Q"')], [True] * 4)
        self.assertEqual([word in text for word in ('"T"', "text 2")], [False] * 2)

    def test_everything_is_the_sbom(self):
        for seed in range(30):
            with self.subTest(seed=seed):
                document = random_document(seed)
                ids = [f"{document['documentNamespace']}#{c['SPDXID']}" for of in ("packages", "files", "snippets") for c in document.get(of, [])]
                p, out, _, _ = slice_of(document, *(o for i in ids for o in ("--root", i)))
                if p.returncode == 0:
                    _, report = test_diff.run(document, out)
                    self.assertEqual(report["components"], test_diff.NOTHING["components"])

    def image(self, **purposes):
        purposes = {"image": "filesystemImage", "rootfs": "archive", "tool": "install", "source": "source", "patch": "patch", **purposes}
        builds = {"make-image": ("image", ["rootfs"]), "make-rootfs": ("rootfs", ["tool"]), "make-tool": ("tool", ["source", "patch"])}
        iri = "https://e.org/{}".format
        elements = [{"type": "software_Package", "name": n, **({"software_primaryPurpose": p} if p else {})} for n, p in purposes.items()]
        elements += [{"type": "software_Package", "name": "lib"}] + [{"type": "build_Build", "name": n, "build_buildType": "https://e.org/t"} for n in builds]
        relations = [(b, "hasOutput", [out], "build") for b, (out, _) in builds.items()] + [(b, "hasInput", of, "build") for b, (_, of) in builds.items()]
        relations += [("tool", "dependsOn", ["lib"], "runtime")]
        return self.spdx3(*elements, *({"type": "LifecycleScopedRelationship", "from": iri(f), "relationshipType": k, "to": [iri(t) for t in to], "scope": s} for f, k, to, s in relations))

    def test_the_runtime_scope_goes_through_a_build_to_what_it_puts_into_the_output(self):
        both = lambda out: names(out) + sorted(b["name"] for b in nodes(out, "build_Build"))
        runtime = ["--scope", "runtime"]
        for root, options, wanted in (("image", runtime, ["image", "lib", "rootfs", "tool", "make-image", "make-rootfs"]), ("tool", runtime, ["lib", "tool"]),
                                      ("lib", ["--up", *runtime], ["image", "lib", "rootfs", "tool", "make-image", "make-rootfs"]), ("source", ["--up", *runtime], ["source"]),
                                      ("image", ["--scope", "test"], ["image"]), ("image", ["--type", "hasOutput", *runtime], ["image", "make-image"]),
                                      ("image", [], ["image", "lib", "patch", "rootfs", "source", "tool", "make-image", "make-rootfs", "make-tool"]),
                                      ("image", [*runtime, "--scope", "build"], ["image", "lib", "patch", "rootfs", "source", "tool", "make-image", "make-rootfs", "make-tool"])):
            with self.subTest(root=root, options=options):
                self.assertEqual(both(self.sliced(self.image(), "--root", root, *options)[0]), wanted)

    def test_the_figures_show_what_slice_selects(self):
        for file, text in slice_figures.files().items():
            self.assertEqual((slice_figures.FOLDER / file).read_text(encoding="utf-8"), text, "run scripts/slice_figures.py")
        iri = "https://e.org/{}".format
        build, marks = slice_figures.FIGURES["slice-build"], slice_figures.FIGURES["slice-marks"]
        elements = [{"type": "build_Build", "name": n, "build_buildType": "https://e.org/t"} if c.note == "Build" else
                    {"type": "software_Package", "name": n, "software_primaryPurpose": c.note} for n, c in build.components.items()]
        relationships = [{"type": "LifecycleScopedRelationship", "from": iri(f), "relationshipType": k, "to": [iri(t)], "scope": s} for f, k, t, s in build.relationships]
        mark = lambda note: {"properties": [{"name": "cdx:npm:package:development", "value": "true"}]} if note == "development" else {"scope": note} if note else {}
        components = cyclonedx(*({"bom-ref": n, "name": n, "version": "1", **mark(c.note)} for n, c in marks.components.items()))
        components["dependencies"] = [{"ref": n, "dependsOn": [t for f, _, t, _ in marks.relationships if f == n]} for n in marks.components]
        for figure, document in ((build, self.spdx3(*elements, *relationships)), (marks, components)):
            for choice in figure.choices.values():
                with self.subTest(choice.options):
                    out = self.sliced(document, *choice.options.split())[0]
                    self.assertEqual(sorted(names(out) + [b["name"] for b in nodes(out, "build_Build")]), sorted(choice.selected.split()))

    def test_the_runtime_scope_stops_at_an_input_without_a_purpose_and_says_so(self):
        p, out, report, _ = slice_of(self.image(rootfs=None), "--root", "image", "--scope", "runtime")
        self.assertEqual((names(out), report["buildInputsWithoutPurpose"]), (["image"], 1))
        self.assertIn("info: --scope runtime left out inputs of builds that have no primary purpose: 1\n", p.stdout)
        p, _, report, _ = slice_of(self.image(), "--root", "image", "--scope", "runtime")
        self.assertEqual((report["buildInputsWithoutPurpose"], "info:" in p.stdout), (0, False))
        for options, wanted in ((["--depth", "1"], 0), (["--depth", "2"], 1), (["--type", "hasOutput"], 0), (["--up"], 0)):
            with self.subTest(options=options):
                report = self.sliced(self.image(rootfs=None), "--root", "image", "--scope", "runtime", *options)[1]
                self.assertEqual(report["buildInputsWithoutPurpose"], wanted)

    def test_a_scope_reads_the_marks_of_a_cyclonedx_component(self):
        dev = {"scope": "optional", "properties": [{"name": "cdx:npm:package:development", "value": "true"}]}
        marks = {"app": {}, "run": {"scope": "required"}, "optional": {"scope": "optional"}, "dev": dev, "dev-part": {}, "test": {"scope": "excluded"}}
        document = cyclonedx(*({"bom-ref": n, "name": n, "version": "1", **m} for n, m in marks.items()))
        document["dependencies"] = [{"ref": "app", "dependsOn": ["run", "optional", "dev", "test"]}, {"ref": "dev", "dependsOn": ["dev-part"]}]
        for root, scopes, wanted in (("app", ["runtime"], ["app", "optional", "run"]), ("app", [], sorted(marks)), ("app", ["runtime", "development"], sorted(marks)),
                                     ("app", ["runtime", "test"], ["app", "optional", "run", "test"]), ("dev", ["runtime"], ["dev", "dev-part"])):
            with self.subTest(root=root, scopes=scopes):
                self.assertEqual(names(self.sliced(document, "--root", root, *(o for s in scopes for o in ("--scope", s)))[0]), wanted)

    def test_a_development_mark_on_a_component_that_the_output_needs(self):
        dev = {"properties": [{"name": "cdx:npm:package:development", "value": "true"}]}
        document = cyclonedx(*({"bom-ref": n, "name": n, "version": "1", **m} for n, m in {"run": {}, "both": dev, "dev": dev}.items()))
        document["metadata"] = {"component": {"type": "application", "bom-ref": "app", "name": "app"}}
        document["dependencies"] = [{"ref": "app", "dependsOn": ["run", "dev"]}, {"ref": "run", "dependsOn": ["both"]}]
        p, out, report, _ = slice_of(document, "--root", "app", "--scope", "runtime")
        self.assertEqual((names(out), report["developmentInUse"]), (["app", "run"], ["both 1"]))
        self.assertIn("but that a component in the output depends on: both 1\n", p.stdout)
        self.assertEqual(self.sliced(document, "--root", "app")[1]["developmentInUse"], [])
        document["components"] += [{"type": "library", "bom-ref": "same", "name": "both", "version": "1", "group": "x", **dev}]
        document["dependencies"][1]["dependsOn"] += ["same"]
        self.assertEqual(len(self.sliced(document, "--root", "app", "--scope", "runtime")[1]["developmentInUse"]), 2)

    def test_a_root_without_a_statement_about_its_parts(self):
        document = cyclonedx(*({"bom-ref": r, "name": r, "version": "1"} for r in ("app", "x", "y", "leaf")))
        document["metadata"] = {"component": {"type": "application", "bom-ref": "main", "name": "main"}}
        document["dependencies"] = [{"ref": "x", "dependsOn": ["y"]}, {"ref": "leaf", "dependsOn": []}]
        p, _, report, _ = slice_of(document, "--root", "main")
        self.assertEqual((report["rootsWithoutParts"], report["componentsNotReached"]), (["main"], 4))
        self.assertIn("info: the input does not state the parts or dependencies of main. No root of the input reaches 4 of its 5 components\n", p.stdout)
        for options in (["--root", "x"], ["--root", "leaf"], ["--root", "main", "--up"]):
            p, _, report, _ = slice_of(document, *options)
            self.assertEqual((report["rootsWithoutParts"], "info:" in p.stdout), ([], False))
        self.assertEqual(self.sliced(PRODUCT, "--root", "app")[1]["componentsNotReached"], 0)
        unknown = {**spdx2(package("a")), "relationships": [{"spdxElementId": "SPDXRef-a", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "NOASSERTION"}]}
        self.assertEqual(self.sliced(unknown, "--root", "a")[1]["rootsWithoutParts"], ["a"])
        two = self.spdx3(*({"type": "software_Package", "name": n} for n in ("a", "b", "c")), *({"type": "software_Sbom", "name": f"of {n}", "rootElement": [f"https://e.org/{n}"]} for n in ("a", "b")))
        self.assertEqual(self.sliced(two, "--root", "a")[1]["componentsNotReached"], 1)
        self.assertEqual(self.sliced(spdx2(package("a", packageFileName="a.tgz")), "--root", "a")[1]["rootsWithoutParts"], ["a"])

    def test_only_spdx_3_is_read(self):
        tag_value = "SPDXVersion: SPDX-2.3\nDataLicense: CC0-1.0\nSPDXID: SPDXRef-DOCUMENT\nDocumentName: d\n"
        for format, text in (("json", json.dumps(PRODUCT)), ("tv", tag_value), ("cdx", json.dumps(cyclonedx({"bom-ref": "app", "name": "app", "version": "1"})))):
            with self.subTest(format=format), tempfile.TemporaryDirectory() as d:
                d = pathlib.Path(d)
                (d / "in").write_text(text, encoding="utf-8")
                p = subprocess.run([BOMSMITH, "slice", CONTEXT, d / "in", d / "out", d / "report", "--root", "app"], capture_output=True, text=True, timeout=60)
                self.assertEqual((p.returncode, p.stdout, [f.name for f in d.iterdir()]), (2, "", ["in"]))
                self.assertEqual(p.stderr, f"{d}/in: slice reads only SPDX 3.0.1. Convert this file first with `bomsmith convert {format}`\n")

    def test_a_mistake_exits_with_2_and_writes_nothing(self):
        for options, wanted in ((["--root", "none"], "no component fits none"), ([], "usage"), (["--root", "app", "--depth", "x"], "--depth x"),
                                (["--root", "app", "--type", "DEPENDS_ON"], "is not one of"), (["--root", "app", "--scope", "run"], "is not one of"), (["--root", "app", "--namespace", "not iri"], "is no absolute IRI")):
            p, out, report, _ = slice_of(PRODUCT, *options)
            self.assertEqual((p.returncode, out, report), (2, None, None))
            self.assertIn(wanted, p.stderr)


if __name__ == "__main__":
    unittest.main()
