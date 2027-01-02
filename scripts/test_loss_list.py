#!/usr/bin/env python3

import hashlib
import json
import os
import pathlib
import re
import subprocess
import tempfile
import time
import unittest
import unittest.mock
from concurrent.futures import ThreadPoolExecutor

import figures
from test_convert_cdx import random_document
from test_round_trip import NS, BOMSMITH, ROOT, doc, pkg, rel

WORK = ROOT / "target" / "loss-list-tests"
CONTEXT = str(ROOT / "spec-sources" / "spdx-context.jsonld")
LOSSY2 = ROOT / "tests" / "convert" / "lossy.spdx.json"
LOSSY3 = ROOT / "examples" / "lossy" / "output.spdx3.json"
RICH3 = ROOT / "tests" / "convert" / "rich.spdx3.json"
RICH_NS = "https://example.org/spdx/rich#"
CDX = ROOT / "tests" / "cdx" / "every-field.cdx.json"
SCHEMA = ROOT / "schema" / "loss-list.schema.json"


KEYWORDS = {"$schema", "title", "description", "type", "const", "enum", "pattern", "minimum", "required",
            "properties", "additionalProperties", "items", "not", "allOf", "anyOf", "oneOf", "if", "then"}


def subset_violations(value, schema, path="$"):
    if set(schema) - KEYWORDS:
        raise ValueError(f"{path}: no check for {sorted(set(schema) - KEYWORDS)}")
    out = []
    types = {"object": dict, "array": list, "string": str, "boolean": bool, "integer": int}
    if "type" in schema and not (isinstance(value, types[schema["type"]]) and
                                 not (schema["type"] == "integer" and isinstance(value, bool))):
        return [f"{path}: not {schema['type']}"]
    if "const" in schema and value != schema["const"]:
        out.append(f"{path}: not {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        out.append(f"{path}: {value!r} not in enum")
    if "pattern" in schema and not re.search(schema["pattern"], value):
        out.append(f"{path}: does not match {schema['pattern']}")
    if "minimum" in schema and value < schema["minimum"]:
        out.append(f"{path}: below {schema['minimum']}")
    if isinstance(value, dict):
        out += [f"{path}: no {k}" for k in schema.get("required", []) if k not in value]
        props = schema.get("properties", {})
        for k, v in value.items():
            if k in props:
                out += subset_violations(v, props[k], f"{path}.{k}")
            elif schema.get("additionalProperties") is False:
                out.append(f"{path}: extra {k}")
            elif isinstance(schema.get("additionalProperties"), dict):
                out += subset_violations(v, schema["additionalProperties"], f"{path}.{k}")
    if isinstance(value, list) and "items" in schema:
        for i, v in enumerate(value):
            out += subset_violations(v, schema["items"], f"{path}[{i}]")
    if "not" in schema and not subset_violations(value, schema["not"], path):
        out.append(f"{path}: matches not")
    matches = lambda key: sum(not subset_violations(value, rule, path) for rule in schema[key])
    if "anyOf" in schema and matches("anyOf") == 0 or "oneOf" in schema and matches("oneOf") != 1:
        out.append(f"{path}: matches the wrong number of anyOf or oneOf")
    for rule in schema.get("allOf", []):
        if "if" not in rule:
            out += subset_violations(value, rule, path)
        elif not subset_violations(value, rule["if"], path):
            out += subset_violations(value, rule["then"], path)
    return out


def meaning(value, empty_is_absent):
    if isinstance(value, dict):
        members = {k: meaning(v, empty_is_absent) for k, v in value.items()}
        return {k: v for k, v in members.items() if not (empty_is_absent and v == [])}
    if isinstance(value, list):
        return [json.loads(x) for x in sorted({json.dumps(meaning(x, empty_is_absent), sort_keys=True) for x in value})]
    return int(value) if isinstance(value, float) and value.is_integer() else value


class Run:

    def __init__(self, name, direction, source, *options, change_output=None, change_losses=None):
        WORK.mkdir(parents=True, exist_ok=True)
        self.path = lambda part: WORK / f"{name}.{part}"
        if not isinstance(source, (str, pathlib.Path)):
            self.path("in").write_text(json.dumps(source))
            source = self.path("in")
        self.source = pathlib.Path(source)
        for part in ("out", "report", "losses", "restored", "restore-report"):
            self.path(part).unlink(missing_ok=True)
        p = subprocess.run([str(BOMSMITH), "convert", direction, CONTEXT, str(source), str(self.path("out")), str(self.path("report")),
                            "--loss-list", str(self.path("losses")), *options], capture_output=True, text=True, timeout=60)
        self.code, self.stderr = p.returncode, p.stderr
        if self.code == 2:
            return
        self.list = json.loads(self.path("losses").read_text(encoding="utf-8"))
        for part, change in (("out", change_output), ("losses", change_losses)):
            if change:
                data = json.loads(self.path(part).read_text())
                change(data)
                self.path(part).write_text(json.dumps(data))

    def restore(self):
        p = subprocess.run([str(BOMSMITH), "restore", CONTEXT, *[str(self.path(x)) for x in ("out", "losses", "restored", "restore-report")]],
                           capture_output=True, text=True, timeout=60)
        self.restore_code, self.restore_stderr = p.returncode, p.stderr
        if p.returncode == 0:
            self.restored = json.loads(self.path("restored").read_text(encoding="utf-8"))
            self.report = json.loads(self.path("restore-report").read_text(encoding="utf-8"))
        return self

    def at(self, element, field):
        return [e for e in self.list["losses"] if e["location"] == {"element": element, "field": field}]


def link(element, field, target):
    return {"kind": "other-form", "action": "dropped", "location": {"element": element, "field": field}, "originalElement": target, "detail": ""}


def one_package_document(*nodes):
    data = {k: v for k, v in json.loads(RICH3.read_text()).items() if k in ("@context", "@graph")}
    keep = {"SPDXRef-DOCUMENT", "SPDXRef-acme", "SPDXRef-alice", "SPDXRef-tool", "SPDXRef-pkg", "SPDXRef-sbom"}
    data["@graph"] = [n for n in data["@graph"] if "spdxId" not in n or n["spdxId"].split("#")[-1] in keep] + list(nodes)
    return data


def node(data, name):
    return next(n for n in data["@graph"] if n.get("spdxId", "").split("#")[-1] == name)


def edited(data, element, **fields):
    node(data, element).update(fields)
    return data


def spdx2_cases():
    f = {"SPDXID": "SPDXRef-f", "fileName": "./f", "checksums": [{"algorithm": "SHA1", "checksumValue": "aa" * 20}]}
    strange = dict(f, copyrightText="me", checksums=[{"algorithm": "X-1", "checksumValue": "00"}])
    s = {"SPDXID": "SPDXRef-s", "snippetFromFile": "SPDXRef-f", "name": "part", "ranges": [
        {"startPointer": {"reference": "SPDXRef-f", "lineNumber": 3}, "endPointer": {"reference": "SPDXRef-f"}}]}
    p, q = "SPDXRef-p1", "SPDXRef-p2"
    related = rel(p, "DEPENDS_ON", q)
    return {
        "nothing-lost": doc(packages=[pkg()], relationships=[rel("SPDXRef-DOCUMENT", "DESCRIBES", p)]),
        "file-and-snippet-that-spdx2-cannot-hold": doc(packages=[pkg()], files=[strange], snippets=[s], relationships=[rel(p, "CONTAINS", "SPDXRef-f")]),
        "range-on-one-pointer": doc(packages=[pkg()], files=[f], snippets=[s]),
        "comment-only": doc(packages=[pkg(p), pkg(q)], relationships=[rel(p, "PATCH_FOR", q, comment=c) for c in ("one", "two")]),
        "unknown-relationship": doc(packages=[pkg(p), pkg(q)], relationships=[rel(p, "FOO_BAR", q), rel(p, "PATCH_APPLIED", q)]),
        "unread-members": doc(packages=[dict(pkg(), extra="x"), pkg(q)], relationships=[dict(related, note=1)], top={"a/b": [1], "-": {"-": 2}, "~2": 3}, nothing=None),
        "unread-in-a-list": doc(packages=[dict(pkg(), checksums=[{"algorithm": "SHA1", "checksumValue": "a" * 40, "x": 1}])]),
        "hash-namespace": dict(doc(packages=[pkg()], top=1), documentNamespace=NS + "#"),
        "one-identifier-two-packages": doc(packages=[pkg(supplier="Person: a ()"), pkg(supplier="Person: b ()"), pkg(supplier="Person: b ()")]),
        "one-identifier-package-and-file": doc(packages=[dict(pkg(), extra=1)], files=[dict(f, SPDXID=p, more=2)]),
        "one-identifier-package-and-document": doc(packages=[dict(pkg("SPDXRef-DOCUMENT"), extra=1)]),
        "relationships-that-merge": doc(packages=[pkg(), pkg(q)], relationships=[dict(related, note=1), dict(rel(q, "DEPENDENCY_OF", p), note=2)]),
        "license-with-no-text": doc(packages=[dict(pkg(), licenseConcluded="LicenseRef-b")]),
        "no-name": doc(packages=[dict(pkg(), name="")]),
        "empty-identifier": doc(packages=[pkg("")]),
        "empty-lists": doc(packages=[dict(pkg(), checksums=[], hasFiles=[])], files=[], relationships=[]),
        "members": doc(packages=[pkg(f"SPDXRef-p{n}") for n in range(3)], documentDescribes=[f"SPDXRef-p{n}" for n in range(3)]),
        "lossy": LOSSY2,
    }


def spdx3_cases():
    nested = lambda name: {"type": "Foo", "a": {"type": "Foo", "a": {"type": "Foo", "b": name}}}
    vulnerability = {"type": "security_Vulnerability", "spdxId": NS + "#v", "creationInfo": "_:ci", "name": "v",
                     "one": [nested("x"), nested("y")], "two": {"@id": "_:held"}, "three": {"@id": "_:held"}}
    gitoid = {"type": "software_ContentIdentifier", "software_contentIdentifierType": "gitoid", "software_contentIdentifierValue": "gitoid:blob:sha1:aa"}
    file = {"type": "software_File", "spdxId": RICH_NS + "SPDXRef-nested", "creationInfo": "_:ci", "name": "./n",
            "verifiedUsing": [{"type": "Hash", "algorithm": "sha1", "hashValue": "aa" * 20}], "software_contentIdentifier": [gitoid]}
    value = lambda i, last: {"@id": f"_:b{i}"} if i < last else "end"
    ladder = [{"@id": f"_:b{i}", "type": "Foo", "a": value(i + 1, 40), "b": value(i + 1, 40)} for i in range(40)]
    ring = [{"@id": f"_:r{i}", "type": "Foo", "a": {"@id": f"_:r{(i + 1) % 100}"}} for i in range(100)]
    test = {"type": "Relationship", "creationInfo": "_:ci", "relationshipType": "hasTest", "from": RICH_NS + "SPDXRef-pkg", "to": [RICH_NS + "SPDXRef-tool"]}
    odd = {"type": "Hash", "algorithm": "crystalsKyber", "hashValue": "aa"}
    sbom_only = one_package_document()
    edited(sbom_only, "SPDXRef-DOCUMENT", type="software_Sbom", spdxId=RICH_NS + "my-sbom")
    return {
        "smallest": one_package_document(),
        "nested-values": one_package_document(vulnerability, {"@id": "_:held", **nested("z")}),
        "ladder-and-ring": one_package_document(*ladder, *ring),
        "content-identifier-in-a-file": one_package_document(file),
        "nodes-that-nothing-names": one_package_document({**gitoid, "@id": "_:c"}, {**gitoid, "@id": "_:d", "comment": "x"}, {**test, "@id": "_:r", "comment": "kept"}),
        "package-with-no-iri": one_package_document({"type": "software_Package", "creationInfo": "_:ci", "name": "lone", "verifiedUsing": [{**odd, "algorithm": "sha1"}]}),
        "no-spdx-document": sbom_only,
        "equal-values": edited(one_package_document(), "SPDXRef-pkg", verifiedUsing=[odd, odd]),
        "names-of-another-namespace": one_package_document({"type": "software_File", "spdxId": "urn:x:f", "creationInfo": "_:ci", "name": "f",
                                             "verifiedUsing": [{**odd, "algorithm": "sha1"}]},
                                            {**test, "spdxId": "urn:x:r", "to": ["urn:x:f"]}, {**test, "spdxId": "urn:x:r2", "to": ["urn:x:f"], "comment": "c"}),
        "lossy": LOSSY3,
        "full": ROOT / "examples" / "full" / "output.spdx3.json",
    }


CASES = [("json", spdx2_cases), ("spdx3", spdx3_cases), ("spdx3-to-cdx", spdx3_cases),
         ("cdx", lambda: {**{p.name: p for p in sorted((ROOT / "tests").glob("**/*.cdx.json"))},
                          **{f"random-{seed}": random_document(seed) for seed in range(200)}})]


class GivesInputBack(unittest.TestCase):
    def test_every_document_comes_back(self):
        schema = json.loads(SCHEMA.read_text())
        jobs = [(d, name, source) for d, cases in CASES for name, source in cases().items()]

        def run(job):
            direction, name, source = job
            r = Run(f"back-{direction}-{name}", direction, source)
            return job, r if r.code == 2 else r.restore()
        with ThreadPoolExecutor(8) as pool:
            done = [x for x in pool.map(run, jobs) if x[0][0] != "cdx" or x[1].code != 2]
        self.assertGreater(len(done), 250)
        for (direction, name, _), r in done:
            with self.subTest(direction=direction, name=name):
                self.assertEqual((r.restore_code, r.report["notApplied"], r.report["outputMatches"]), (0, [], True), r.restore_stderr)
                self.assertEqual(subset_violations(r.list, schema), [])
                promised = name != "ladder-and-ring"
                self.assertEqual((r.list["givesInputBack"], r.report["givesInputBack"], "contentSha256" in r.list["input"]), (promised,) * 3)
                if direction in ("json", "cdx"):
                    empty = direction == "json"
                    self.assertEqual(meaning(r.restored, empty), meaning(json.loads(r.source.read_text()), empty))

    def triples(self, path):
        lines = subprocess.run([str(BOMSMITH), "read-jsonld", CONTEXT, str(path), "--nt"], capture_output=True, text=True, check=True).stdout
        return sorted(set(re.sub(r"_:\S+", "_:", lines).splitlines()))

    def test_the_triples_of_an_spdx3_document_come_back(self):
        for direction in ("spdx3", "spdx3-to-cdx"):
            for name, source in spdx3_cases().items():
                with self.subTest(direction=direction, name=name):
                    r = Run(f"triples-{direction}-{name}", direction, source).restore()
                    self.assertEqual(self.triples(r.path("restored")), self.triples(r.source))


class Entries(unittest.TestCase):
    def test_a_document_with_no_loss(self):
        r = Run("none", "json", spdx2_cases()["nothing-lost"], "--fail-on-loss")
        self.assertEqual((r.code, r.list["summary"]), (0, {"total": 0, "byKind": {}}))
        self.assertEqual([e["action"] for e in r.list["losses"] if e["action"] != "synthesized"], [])

    def test_the_header_binds_the_input_and_the_output(self):
        sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
        version = re.search(r'^version = "(.*)"', (ROOT / "Cargo.toml").read_text(), re.M).group(1)
        spdx2, spdx3 = ({"format": "SPDX", "version": v, "serialization": s} for v, s in (("2.3", "JSON"), ("3.0.1", "JSON-LD")))
        cdx = {"format": "CycloneDX", "version": "1.6", "serialization": "JSON"}
        for direction, source, formats, ids in [
                ("json", LOSSY2, (spdx2, spdx3), ("https://example.org/spdx/lossy", "https://example.org/spdx/lossy#SPDXRef-DOCUMENT")),
                ("tv", LOSSY2.with_suffix(""), (dict(spdx2, serialization="tag-value"), spdx3), None),
                ("spdx3", LOSSY3, (spdx3, spdx2), ("https://example.org/spdx/lossy#SPDXRef-DOCUMENT", "https://example.org/spdx/lossy")),
                ("cdx", CDX, (cdx, spdx3), None), ("spdx3-to-cdx", LOSSY3, (spdx3, cdx), None)]:
            with self.subTest(direction):
                r = Run("header-" + direction, direction, source)
                self.assertEqual((r.list["version"], r.list["tool"], r.list["toolVersion"]), (5, "bomsmith", version))
                self.assertEqual((r.list["from"], r.list["to"]), formats)
                self.assertEqual((r.list["input"]["sha256"], r.list["output"]["sha256"]), (sha(r.source), sha(r.path("out"))))
                if ids:
                    self.assertEqual((r.list["input"]["documentId"], r.list["output"]["documentId"]), ids)

    def test_an_entry_holds_only_the_value_that_is_lost(self):
        sums = [{"algorithm": "WHIRLPOOL", "checksumValue": "00"}, {"algorithm": "SHA1", "checksumValue": "a" * 40}]
        r = Run("one-value", "json", doc(packages=[pkg("SPDXRef-p2", primaryPackagePurpose="library"), pkg(checksums=sums)]))
        [checksum] = r.at("SPDXRef-p1", "/checksums/-")
        self.assertEqual((checksum["kind"], checksum["action"], checksum["original"]), ("unknown-value", "dropped", sums[0]))
        [purpose] = r.at("SPDXRef-p2", "/primaryPackagePurpose")
        self.assertEqual({k: purpose[k] for k in ("kind", "action", "original", "converted")},
                         {"kind": "spelling", "action": "rewritten", "original": "library", "converted": "LIBRARY"})

    def test_a_person_in_another_form_is_no_loss_and_the_list_gives_the_text_back(self):
        texts = ["Carl <c@e.example>", "Dana d@e.example", "Ann (ACME)", "Eve (e@e.example)"]
        note = {"annotationDate": "2026-01-01T00:00:00Z", "annotationType": "OTHER", "annotator": "Person: Gil <g@e.example>", "comment": "c"}
        file = {"SPDXID": "SPDXRef-f", "fileName": "./f", "checksums": [{"algorithm": "SHA1", "checksumValue": "a" * 40}], "fileContributors": texts}
        source = doc(packages=[pkg(supplier="Organization: Acme <i@e.example>", originator="Person: Zo\u00eb ()", annotations=[note])], files=[file],
                     creationInfo={"created": "2026-01-01T00:00:00Z", "creators": ["Person: Bob <b@e.example>"]})
        written = doc(packages=[pkg(supplier="Organization: Acme (i@e.example)", originator="Person: Zo\u00eb", annotations=[{**note, "annotator": "Person: Gil (g@e.example)"}])],
                      files=[{**file, "fileContributors": ["Carl (c@e.example)", "Dana (d@e.example)", *texts[2:]]}],
                      creationInfo={"created": "2026-01-01T00:00:00Z", "creators": ["Person: Bob (b@e.example)"]})
        r, control = Run("person-forms", "json", source), Run("person-forms-written", "json", written)
        self.assertEqual(r.list["summary"]["total"], control.list["summary"]["total"])
        changed = [e["original"] for e in r.list["losses"] if e["kind"] == "other-form"]
        for text in [*texts[:2], "Organization: Acme <i@e.example>", "Person: Zo\u00eb ()", "Person: Bob <b@e.example>", note]:
            self.assertIn(text, changed)
        self.assertCountEqual(r.restore().restored["files"][0]["fileContributors"], texts)

    def test_the_time_of_the_run_is_removed_again(self):
        source = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "library", "bom-ref": "a", "name": "a"}]}
        r = Run("time-of-the-run", "cdx", source)
        self.assertEqual((r.list["summary"]["total"], r.list["givesInputBack"]), (0, True))
        self.assertEqual(r.restore().restored, source)

    def test_the_time_of_the_run_is_a_loss_when_the_input_keeps_another_text(self):
        source = {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"timestamp": "yesterday"}}
        with unittest.mock.patch.dict(os.environ, SOURCE_DATE_EPOCH="0"):
            first = Run("text-of-a-time", "cdx", source)
        r = Run("text-of-a-time-back", "spdx3-to-cdx", first.path("out"))
        [entry] = [e for e in r.list["losses"] if e["location"]["field"] == "/created"]
        self.assertEqual((entry["original"], "converted" in entry), ("1970-01-01T00:00:00Z", False))
        self.assertIn("created", [l.get("property") for l in json.loads(r.path("report").read_text())["losses"]])

    def test_the_type_of_a_review_comes_back_from_its_text(self):
        note = {"subjects": ["a"], "annotator": {"individual": {"name": "Ann"}}, "timestamp": "2026-01-02T00:00:00Z", "text": "Reviewed."}
        metadata = {"timestamp": "2026-01-01T00:00:00Z", "authors": [{"name": "Bob"}]}
        source = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
                  "metadata": metadata, "components": [{"type": "library", "bom-ref": "a", "name": "a"}], "annotations": [note]}
        first = Run("review", "cdx", source)
        self.assertIn('"review"', first.path("out").read_text())
        back = Run("review-back", "spdx3-to-cdx", first.path("out"))
        self.assertEqual((json.loads(back.path("out").read_text()), back.list["summary"]["total"]), (source, 0))

    def test_reviews_with_the_same_text_keep_their_own_types(self):
        note = lambda annotator: {"subjects": ["a"], "annotator": annotator, "timestamp": "2026-01-02T00:00:00Z", "text": "Reviewed."}
        bob, tool = {"individual": {"name": "Bob", "email": "b@e.example"}}, {"component": {"type": "application", "name": "t"}}
        source = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
                  "metadata": {"timestamp": "2026-01-01T00:00:00Z", "authors": [{"name": "Bob"}]},
                  "components": [{"type": "library", "bom-ref": "a", "name": "a"}], "annotations": [note(bob), note(tool)]}
        first = Run("same-review", "cdx", source)
        back = Run("same-review-back", "spdx3", first.path("out"))
        self.assertEqual([e for e in back.list["losses"] if e["location"]["field"] == "/annotationType"], [])

    def test_a_review_with_two_creators_is_not_taken_for_the_note_of_a_tool(self):
        info = lambda *by: {"type": "CreationInfo", "specVersion": "3.0.1", "created": "2026-01-02T00:00:00Z", "createdBy": [f"urn:x#{b}" for b in by]}
        agent = lambda kind, name: {"type": kind, "spdxId": f"urn:x#{name}", "name": name, "creationInfo": "_:c"}
        for kind, is_lost in (("review", False), ("other", True)):
            with self.subTest(kind):
                note = lambda n, kind, *by: {"type": "Annotation", "spdxId": f"urn:x#n{n}", "annotationType": kind, "statement": "Reviewed.",
                                             "subject": "urn:x#p", "creationInfo": info(*by)}
                graph = [{**info("Ann"), "@id": "_:c"}, agent("Person", "Ann"), agent("Person", "Zed"), agent("SoftwareAgent", "tool"),
                         {"type": "software_Package", "spdxId": "urn:x#p", "name": "p", "creationInfo": "_:c"},
                         note(1, kind, "Ann", "Zed"), note(2, "other", "tool")]
                run = Run(f"two-creators-{kind}", "spdx3-to-cdx", {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": graph})
                lost = [e for e in run.list["losses"] if e["location"]["field"] == "/annotationType"]
                self.assertEqual([e["location"]["element"] for e in lost], ["urn:x#n1"] if is_lost else [])

    def test_an_annotation_that_loses_more_than_the_form_of_its_annotator_is_a_loss(self):
        note = {"annotationDate": "2026-01-01T00:00:00Z", "annotationType": "OTHER", "annotator": "Person: Gil <g@e.example>", "comment": "c"}
        for name, change, kind in (("key", {"zz": 1}, "unread-input"), ("type", {"annotationType": "ODD"}, "unknown-value")):
            with self.subTest(name):
                r = Run("annotation-" + name, "json", doc(packages=[pkg(annotations=[{**note, **change}])]))
                self.assertEqual([e["kind"] for e in r.at("SPDXRef-p1", "/annotations/-") if "original" in e], [kind])
        person = "Person: Bob <b@e.example>"
        for name, fields in (("document-key", {"annotations": [{**note, "zz": 1}]}), ("creators-of-no-field", {"creators": [person]}),
                             ("contributor-of-a-package", {"packages": [pkg(fileContributors=[person])]})):
            with self.subTest(name):
                d = doc(**{"packages": [pkg()], **fields}, creationInfo={"created": "2026-01-01T00:00:00Z", "creators": [person]})
                self.assertGreater(Run(name, "json", d).list["summary"]["byKind"].get("unread-input", 0), 0)
        r = Run("annotation-beside", "json", doc(packages=[pkg(annotations=[note, {**note, "annotator": "x"}])]))
        self.assertEqual({e["original"]["annotator"]: e["kind"] for e in r.at("SPDXRef-p1", "/annotations/-") if "original" in e}, {note["annotator"]: "other-form", "x": "actor"})

    def test_the_size_grows_with_the_number_of_losses(self):
        def size(n):
            values = [{"type": "ExternalIdentifier", "externalIdentifierType": "other", "identifier": f"id-{i:04}"} for i in range(n)]
            r = Run(f"size-{n}", "spdx3", edited(one_package_document(), "SPDXRef-pkg", externalIdentifier=values))
            self.assertEqual(sum("id-0" in json.dumps(e) for e in r.list["losses"]), n)
            return r.path("losses").stat().st_size
        self.assertLess(size(400), 5 * size(100))

    def test_a_rule_gives_the_kind_also_for_the_parts_of_a_value(self):
        part = {"@id": "_:e", "type": "ExternalRef", "externalRefType": "vcs", "locator": ["https://example.org/x"], "comment": "only here"}
        data = edited(one_package_document(part), "SPDXRef-pkg", externalRef=[{"@id": "_:e"}])
        edited(data, "SPDXRef-acme", externalRef=[{"@id": "_:e"}])
        r = Run("part", "spdx3", data)
        entries = [e for e in r.list["losses"] if "only here" in json.dumps(e.get("original"))]
        self.assertEqual([(e["kind"], e["original"]["locator"]) for e in entries], [("unsupported-property", ["https://example.org/x"])] * 2)

    def test_a_renamed_element(self):
        r = Run("renamed", "spdx3", spdx3_cases()["names-of-another-namespace"])
        renamed = {x["original"] for x in r.list["renamed"]}
        self.assertIn("urn:x:f", renamed)
        self.assertTrue(renamed & {"urn:x:r", "urn:x:r2"})
        self.assertEqual(len({x["converted"] for x in r.list["renamed"]}), len(r.list["renamed"]))

    def test_the_kinds_of_a_lossy_document(self):
        kinds = {e["kind"] for e in Run("kinds", "json", LOSSY2).list["losses"]}
        self.assertLessEqual({"actor", "deprecated-field", "external-ref-type", "license-comments", "license-info-from-files", "license-info-joined",
                              "no-assertion", "notice-text", "relationship-type", "snippet-range", "unknown-value", "unread-input", "unresolved-reference"}, kinds)

    def test_a_key_that_is_a_control_character(self):
        r = Run("control-key", "json", doc(packages=[pkg(**{"downloadLocation": "NOASSERTION", "\0": "x"})]))
        self.assertEqual({e["location"]["field"]: e["kind"] for e in r.list["losses"] if e.get("original") == "x"}, {"/\0": "unread-input"})

    def test_an_unknown_key_at_any_depth_is_a_loss(self):
        def put(value, path, key):
            for k in path:
                value = value[k]
            value[key] = "only here"
        for path in ((), ("creationInfo",), ("packages", 0), ("packages", 0, "checksums", 0), ("packages", 0, "externalRefs", 0),
                     ("relationships", 0), ("externalDocumentRefs", 0, "checksum")):
            for key in ("extra", "a/b"):
                with self.subTest(path=path, key=key):
                    source = doc(packages=[pkg(checksums=[{"algorithm": "SHA1", "checksumValue": "aa" * 20}], externalRefs=[
                        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:a/b"}])],
                        relationships=[rel("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-p1")], externalDocumentRefs=[
                            {"externalDocumentId": "DocumentRef-x", "spdxDocument": "https://e.org/x", "checksum": {"algorithm": "SHA1", "checksumValue": "aa" * 20}}])
                    put(source, path, key)
                    r = Run("unknown-key", "json", source, "--fail-on-loss")
                    self.assertEqual([e["kind"] for e in r.list["losses"] if "only here" in json.dumps(e.get("original"))], ["unread-input"])
                    self.assertEqual(r.code, 3)

    def test_an_unknown_key_of_the_creation_info_is_a_loss(self):
        for direction in ("spdx3", "spdx3-to-cdx"):
            source = one_package_document()
            next(n for n in source["@graph"] if n["type"] == "CreationInfo")["zz"] = "only here"
            r = Run("creation-key", direction, source, "--fail-on-loss")
            entries = [e for e in r.list["losses"] if "only here" in json.dumps(e.get("original"))]
            self.assertEqual(len(entries), 1)
            self.assertNotEqual(entries[0]["kind"], "other-form")

    def test_the_creation_info_of_most_elements_is_matched(self):
        source = one_package_document()
        first = next(n for n in source["@graph"] if n["type"] == "CreationInfo")
        first["zz"] = "shared"
        source["@graph"].append({**first, "@id": "_:own", "created": "2020-02-02T00:00:00Z"})
        for n in source["@graph"]:
            if n["type"] == "software_Package":
                n["creationInfo"] = "_:own"
        r = Run("most-elements", "spdx3", source)
        self.assertEqual({e["location"]["element"].rsplit("#")[-1] for e in r.list["losses"] if e["location"]["field"].startswith("/creationInfo")}, {"SPDXRef-pkg"})

    def test_an_unknown_key_does_not_explain_another_element(self):
        note = {"annotationDate": "2026-01-01T00:00:00Z", "annotationType": "REVIEW", "annotator": "Person: A", "comment": "c"}
        unknown, spelled = {**note, "zz": 1}, {**note, "annotator": "Person: A ()"}
        for name, notes in (("first", (unknown, spelled)), ("second", (spelled, unknown))):
            packages = [pkg(f"SPDXRef-p{i}", annotations=[n]) for i, n in enumerate(notes)]
            r = Run("two-kinds-" + name, "json", doc(packages=packages))
            kinds = {e["original"]["annotator"]: e["kind"] for e in r.list["losses"] if e["location"]["field"] == "/annotations/-" and "original" in e}
            self.assertEqual(kinds, {"Person: A": "unread-input", "Person: A ()": "other-form"})

    def test_another_value_is_a_loss(self):
        source = json.loads((ROOT / "tests" / "conversions" / "d1.spdx.json").read_text())
        source["packages"][0]["filesAnalyzed"] = True
        r = Run("other-value", "json", source, "--fail-on-loss")
        self.assertEqual(r.code, 3)
        self.assertEqual({e["location"]["field"]: e["kind"] for e in r.list["losses"] if "original" in e}["/filesAnalyzed"], "other-value")

    def test_a_value_that_comes_back_nowhere_is_a_loss(self):
        source = json.loads((ROOT / "tests" / "conversions" / "d1.spdx.json").read_text())
        source["packages"][0]["homepage"] = "www.example.org"
        r = Run("not-returned", "json", source, "--fail-on-loss")
        self.assertEqual(r.code, 3)
        self.assertEqual({e["location"]["field"]: e["kind"] for e in r.list["losses"] if "original" in e}, {**dict.fromkeys(["/licenseDeclared", "/copyrightText"], "empty-value"), "/homepage": "not-returned"})

    def test_the_same_text_at_another_place_does_not_hide_a_loss(self):
        source = doc(packages=[pkg("SPDXRef-p", homepage="www.example.org"), {**pkg("SPDXRef-q"), "name": "www.example.org"}])
        r = Run("same-text-elsewhere", "json", source, "--fail-on-loss")
        self.assertEqual((r.code, [e["kind"] for e in r.at("SPDXRef-p", "/homepage")]), (3, ["not-returned"]))

    def test_two_nodes_that_exchange_their_names(self):
        components = [{"type": "library", "name": name, "version": version} for name, version in (("zlib", "1.3"), ("curl", "8.0"))]
        serial = "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"
        first = Run("exchange-1", "cdx", {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": serial, "components": components})

        def change(output):
            next(c for c in output["components"] if c["name"] == "curl")["version"] = "8.1"
        for name, edit, curl in (("same", None, "8.0"), ("changed", change, "8.1")):
            with self.subTest(name):
                r = Run("exchange-" + name, "spdx3-to-cdx", first.path("out"), "--fail-on-loss", change_output=edit).restore()
                self.assertEqual((r.code, r.report["notApplied"]), (0, []))
                versions = {n["name"]: n["software_packageVersion"] for n in r.restored["@graph"] if n["type"] == "software_Package"}
                self.assertEqual(versions, {"curl": curl, "zlib": "1.3"})

    def test_an_edit_that_only_one_of_two_components_keeps_is_a_loss(self):
        authors = [{"email": "a@b.c", "phone": "1"}], [{"email": "a@b.c"}]
        components = [{"type": "library", "bom-ref": ref, "name": ref, "authors": a} for ref, a in zip("ab", authors)]
        serial = "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"
        first = Run("shared-author-1", "cdx", {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": serial, "components": components})
        data = json.loads(first.path("out").read_text())
        [person] = [n for n in data["@graph"] if n["type"] == "Person"]
        person["name"] = "Zoe"
        r = Run("shared-author-2", "spdx3-to-cdx", data, "--fail-on-loss").restore()
        self.assertEqual(r.code, 3)
        self.assertEqual([e["original"] for e in r.at(serial + "#a", "/originatedBy/-") if e["action"] == "dropped"], [person["spdxId"]])
        self.assertTrue(r.report["givesInputBack"])
        self.assertEqual([n["name"] for n in r.restored["@graph"] if n["type"] == "Person"], ["Zoe"])

    def test_no_promise_for_a_document_that_does_not_read_back_as_the_same_graph(self):
        half = lambda i: {"type": "software_Package", "spdxId": RICH_NS + "SPDXRef-half", "creationInfo": "_:ci", "name": "half",
                          **{f"https://example.org/p{i}-{j}": "x" for j in range(200)}}
        link = {"type": "software_Package", "spdxId": RICH_NS + "SPDXRef-link", "creationInfo": "_:ci", "name": "link",
                "https://spdx.org/rdf/3.0.1/terms/Core/suppliedBy": "https://example.org/text"}
        for direction in ("spdx3", "spdx3-to-cdx"):
            for name, nodes in (("too many properties", (half(0), half(1))), ("a text under the IRI of a link", (link,))):
                with self.subTest(name, direction=direction):
                    r = Run("no-promise", direction, one_package_document(*nodes))
                    self.assertEqual((r.list["givesInputBack"], "contentSha256" in r.list["input"]), (False, False))

    def test_many_unread_values_take_little_time(self):
        source = doc(packages=[pkg(f"SPDXRef-p{i}", unknown=1) for i in range(8000)])
        start = time.monotonic()
        r = Run("many-unread", "json", source)
        self.assertEqual(r.list["summary"]["byKind"]["unread-input"], 8000)
        self.assertLess(time.monotonic() - start, 5)

    def test_a_value_that_the_output_holds_is_no_loss(self):
        source = json.loads((ROOT / "tests" / "conversions" / "d1.spdx.json").read_text())
        r = Run("held-value", "json", {**source, "dataLicense": "MIT"})
        self.assertEqual({e["location"]["field"]: e["kind"] for e in r.list["losses"] if "original" in e}["/dataLicense"], "other-form")

    def test_a_value_with_no_text_is_not_called_lost(self):
        source = json.loads((ROOT / "tests" / "conversions" / "d2.spdx.json").read_text())
        r = Run("no-text", "json", source)
        self.assertEqual({e["location"]["field"]: e["kind"] for e in r.list["losses"] if "original" in e}["/filesAnalyzed"], "other-form")

    def test_an_empty_text_has_no_kind_of_the_document(self):
        source = json.loads((ROOT / "tests" / "conversions" / "d1.spdx.json").read_text())
        source["packages"][0]["externalRefs"] = [{"referenceCategory": "SECURITY", "referenceType": "cpe23Type", "referenceLocator": ""}]
        r = Run("empty-text", "json", source).restore()
        self.assertEqual({e["location"]["field"]: e["kind"] for e in r.list["losses"] if "original" in e},
                         {**dict.fromkeys(["/homepage", "/licenseDeclared", "/copyrightText"], "empty-value"), "/externalRefs/-": "not-returned"})
        self.assertEqual((r.report["givesInputBack"], r.restored), (True, source))

    def test_an_empty_graph(self):
        source = {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": []}
        for direction in ("spdx3", "spdx3-to-cdx"):
            with self.subTest(direction):
                r = Run("empty-graph", direction, source).restore()
                self.assertEqual((r.code, r.restore_code, r.restore_stderr), (0, 0, ""))
                self.assertEqual((r.report["givesInputBack"], r.restored), (True, source))

    def test_a_long_chain_of_blank_nodes(self):
        for direction in ("spdx3", "spdx3-to-cdx"):
            for length in (28, 29, 30, 31, 61, 62, 65, 66, 67, 200, 3000):
                for holders in (1, 2):
                    with self.subTest(direction=direction, length=length, holders=holders):
                        chain = [{"@id": f"_:n{i}", "type": "F", "a": [{"@id": f"_:n{i + 1}"}, {"spdxId": "urn:x"}] if i < length - 1 else 1} for i in range(length)]
                        first = [{"type": "security_Vulnerability", "spdxId": f"urn:v{i}", "creationInfo": "_:ci", "one": {"@id": "_:n0"}} for i in range(holders)]
                        r = Run("chain", direction, one_package_document(*first, *chain))
                        r.restore()
                        self.assertEqual((r.code, r.restore_code, r.list["givesInputBack"], r.report["givesInputBack"]), (0, 0, True, True), r.restore_stderr)
                        count = lambda value: (value.get("type") == "F") + sum(map(count, value.values())) if isinstance(value, dict) else sum(map(count, value)) if isinstance(value, list) else 0
                        self.assertEqual(count(r.restored), length if length > 16 else holders * length)

    def test_a_written_document_has_at_most_64_levels(self):
        levels = lambda value: 1 + max(map(levels, value.values() if isinstance(value, dict) else value), default=0) if isinstance(value, (dict, list)) else 0
        nodes = lambda value: (value.get("type") == "F") + sum(map(nodes, value.values())) if isinstance(value, dict) else sum(map(nodes, value)) if isinstance(value, list) else 0
        name = lambda i: {"@id": f"_:n{i}"}
        other = {"spdxId": "urn:x"}
        read = lambda path, *options: subprocess.run([str(BOMSMITH), "jsonld-roundtrip", CONTEXT, str(path), *options], capture_output=True, text=True)
        most = 0
        for length in range(26, 95):
            chain = [{**name(i), "type": "F", "https://e.org/a": [name(i + 1), other] if i < length - 1 else [other, 1]} for i in range(length)]
            source, again = WORK / "levels.json", WORK / "levels.again.json"
            source.write_text(json.dumps(one_package_document({"type": "F", "spdxId": "urn:v", "https://e.org/a": [name(0), other]}, *chain)))
            written = read(source, "--write")
            self.assertEqual(written.returncode, 0, written.stderr)
            again.write_text(written.stdout)
            self.assertEqual((read(again, "--write").returncode, nodes(json.loads(written.stdout))), (0, length + 1), length)
            most = max(most, levels(json.loads(written.stdout)))
        self.assertEqual(most, 63)

    def test_a_ring_with_a_long_chain_does_not_give_the_input_back(self):
        link = lambda name, to: {"@id": f"_:{name}", "type": "F", "a": {"@id": f"_:{to}"}}
        ring = [link(f"r{i}", f"r{(i + 1) % 5}") for i in range(5)]
        into = [link(f"i{i}", f"i{i + 1}" if i < 99 else "r0") for i in range(100)]
        out = [{**link("r0", "r1"), "b": {"@id": "_:o0"}}, *(link(f"o{i}", f"o{i + 1}") for i in range(100))]
        for name, nodes in (("into", ring + into), ("out", ring[1:] + out)):
            r = Run("ring-" + name, "spdx3", one_package_document(*nodes)).restore()
            self.assertEqual((r.code, r.restore_code, r.list["givesInputBack"], r.report["notApplied"]), (0, 0, False, []), name)

    def test_a_lost_element_with_shared_parts_ends(self):
        value = lambda i: {"@id": f"_:n{i + 1}"} if i < 39 else 1
        ladder = [{"@id": f"_:n{i}", "type": "F", "a": value(i), "b": value(i)} for i in range(40)]
        first = {"type": "security_Vulnerability", "spdxId": "urn:v", "creationInfo": "_:ci", "one": {"@id": "_:n0"}}
        for direction in ("spdx3", "spdx3-to-cdx"):
            self.assertTrue(Run("shared-parts", direction, one_package_document(first, *ladder)).restore().report["givesInputBack"])

    def test_one_other_creation_info_gives_few_entries(self):
        packages = [{"type": "software_Package", "spdxId": f"{RICH_NS}SPDXRef-e{i}", "creationInfo": "_:ci", "name": f"e{i}"} for i in range(50)]
        other = {"type": "CreationInfo", "@id": "_:other", "specVersion": "3.0.1", "created": "2031-01-01T00:00:00Z", "createdBy": [RICH_NS + "SPDXRef-acme"]}
        packages[0]["creationInfo"] = "_:other"
        r = Run("creation", "spdx3", one_package_document(*packages, other)).restore()
        self.assertTrue(r.report["givesInputBack"])
        self.assertLess(len([e for e in r.list["losses"] if e["location"]["field"] == "/creationInfo"]), 10)

    def test_blank_nodes_that_differ_in_the_type_of_a_value_stay_two(self):
        foo = lambda v: {"type": "Foo", "a": v}
        values = ["1", 1, "true", True, "1.5", 1.5, {"@id": "urn:x"}, "urn:x"]
        v = {"type": "security_Vulnerability", "spdxId": NS + "#v", "creationInfo": "_:ci", "name": "v", "one": [foo(x) for x in values]}
        r = Run("types-of-values", "spdx3", one_package_document(v)).restore()
        self.assertTrue(r.report["givesInputBack"])
        self.assertEqual(len(node(r.restored, "v")["one"]), len(values))

    def test_a_blank_node_that_is_a_type_keeps_its_content(self):
        for kind in ("_:t", ["Foo", "_:t"]):
            with self.subTest(kind):
                source = one_package_document({"type": kind, "spdxId": NS + "#v", "creationInfo": "_:ci"}, {"@id": "_:t", "comment": "in the type"})
                r = Run("blank-type", "spdx3", source).restore()
                self.assertTrue(r.report["givesInputBack"])
                self.assertIn("in the type", json.dumps(r.restored))

    def test_a_number_with_no_fraction_is_an_integer(self):
        r = Run("whole-number", "spdx3", one_package_document({"type": "Foo", "spdxId": NS + "#v", "x": [5.0, 5, 1.5]})).restore()
        self.assertEqual(node(r.restored, "v")["x"], [1.5, 5])

    def test_a_shared_long_text_is_written_once(self):
        shared = {"@id": "_:x", "type": "ExternalRef", "externalRefType": "other", "locator": ["https://e.org"], "comment": "long " * 40_000}
        packages = [{"type": "software_Package", "spdxId": f"{RICH_NS}SPDXRef-e{i}", "creationInfo": "_:ci", "name": f"e{i}", "externalRef": ["_:x"]} for i in range(30)]
        r = Run("long-text", "spdx3-to-cdx", one_package_document(*packages, shared)).restore()
        self.assertTrue(r.report["givesInputBack"])
        self.assertLess(r.path("losses").stat().st_size, 10 * len(shared["comment"]))

    def test_the_form_of_a_number_is_no_difference(self):
        text = '{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "zz": %s}'
        for forms in (("1", "1.0", "1e0"), ("0.5", "0.500", "5e-1"), ("120", "1.2e2", "120.00")):
            digests = set()
            for form in forms:
                path = WORK / "number.txt"
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text % form)
                r = Run("number", "cdx", path).restore()
                self.assertTrue(r.report["givesInputBack"])
                digests.add(r.list["input"]["contentSha256"])
            self.assertEqual(len(digests), 1, forms)

    def test_the_summary_counts_the_losses(self):
        for direction, source in (("json", LOSSY2), ("tv", LOSSY2.with_suffix("")), ("spdx3", RICH3), ("spdx3-to-cdx", RICH3)):
            with self.subTest(direction):
                r = Run("summary-" + direction, direction, source, "--fail-on-loss")
                lost = [e["kind"] for e in r.list["losses"] if e["action"] != "synthesized"] + [e["kind"] for e in r.list["unread"]]
                self.assertEqual(r.list["summary"], {"total": len([k for k in lost if k != "other-form"]), "byKind": {k: lost.count(k) for k in set(lost)}})
                self.assertEqual(r.code, 3)

    def test_without_the_option_one_line_tells_of_the_losses(self):
        quiet = Run("quiet", "json", doc()).source
        for source, option, code, line in (
                (LOSSY2, [], 0, r"^bomsmith: spdx2-to-spdx3: the report lists losses\. Use --loss-list"), (quiet, [], 0, "^$"),
                (LOSSY2, ["--fail-on-loss"], 3, r"^bomsmith: spdx2-to-spdx3: \d+ losses \(.*actor 2.*\)$"), (quiet, ["--fail-on-loss"], 0, "^$")):
            p = subprocess.run([str(BOMSMITH), "convert", "json", CONTEXT, str(source), str(WORK / "quiet.out"), str(WORK / "quiet.report"), *option],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, code)
            self.assertRegex(p.stderr.strip(), line)

    def test_a_piped_input_gives_the_same_file(self):
        for direction, source in (("json", LOSSY2), ("tv", LOSSY2.with_suffix("")), ("spdx3", LOSSY3), ("cdx", CDX), ("spdx3-to-cdx", LOSSY3)):
            with self.subTest(direction):
                named = Run("named-" + direction, direction, source)
                piped = WORK / f"piped-{direction}"
                subprocess.run([str(BOMSMITH), "convert", direction, CONTEXT, "/dev/stdin", f"{piped}.out", f"{piped}.report", "--loss-list", f"{piped}.losses"],
                               input=source.read_bytes(), capture_output=True, check=True)
                if direction != "cdx":
                    self.assertEqual(pathlib.Path(f"{piped}.losses").read_bytes(), named.path("losses").read_bytes())

    def test_the_file_is_two_space_json_with_a_final_newline(self):
        text = Run("format", "json", doc(packages=[pkg(supplier="Person: Zo\u00eb ()")])).path("losses").read_text(encoding="utf-8")
        self.assertEqual(text, json.dumps(json.loads(text), indent=2, ensure_ascii=False) + "\n")

    def test_the_schema_is_the_printed_one_and_refuses_other_files(self):
        printed = subprocess.run([str(BOMSMITH), "loss-list-schema"], capture_output=True, text=True, check=True).stdout
        self.assertEqual(printed, SCHEMA.read_text())
        schema, good = json.loads(printed), Run("schema", "json", LOSSY2).list
        dropped = next(i for i, e in enumerate(good["losses"]) if e["action"] == "dropped")
        for change in (lambda l: l.update(version=3), lambda l: l["losses"][dropped].update(converted=1), lambda l: l["losses"][dropped].pop("original"),
                       lambda l: l["losses"][dropped].update(originalElement="x"), lambda l: l["losses"][dropped].update(kind="new"), lambda l: l.pop("renamed")):
            bad = json.loads(json.dumps(good))
            change(bad)
            self.assertNotEqual(subset_violations(bad, schema), [])


class Unread(unittest.TestCase):
    def test_a_carriage_return_ends_a_tag_value_line_outside_a_text(self):
        def read(text):
            path = WORK / "ends.spdx"
            WORK.mkdir(parents=True, exist_ok=True)
            path.write_bytes(text.encode())
            p = subprocess.run([str(BOMSMITH), "spdx2-convert", "tv", "json", str(path)], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            return p.stdout, p.stderr
        text = LOSSY2.with_suffix("").read_text(encoding="utf-8")
        parts = re.split(r"(<text>.*?</text>)", text, flags=re.S)
        for end in ("\r", "\r\n"):
            self.assertEqual(read("".join(part if part.startswith("<text>") else part.replace("\n", end) for part in parts)), read(text), repr(end))
        head = "SPDXVersion: SPDX-2.3\rDataLicense: CC0-1.0\rSPDXID: SPDXRef-DOCUMENT\r\n# a: <text>\rDocumentName: "
        for value in ("a\rb", "a\r\nb\r", "\r"):
            document, _ = read(f"{head}<text>{value}</text>\rDocumentNamespace: https://e.org/d\r")
            document = json.loads(document)
            self.assertEqual((document["name"], document["documentNamespace"]), (value, "https://e.org/d"))
            path = WORK / "ends.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            p = subprocess.run([str(BOMSMITH), "spdx2-convert", "json", "tv", str(path)], capture_output=True, check=True)
            self.assertEqual(json.loads(read(p.stdout.decode())[0])["name"], value)
        path.write_bytes((head + "d\n</text>X: <text>1\r2</text>\n").encode())
        self.assertIn("</text>X: <text>1\r2</text>", [u["original"] for u in Run("ends", "tv", path).list["unread"]])

    def test_a_tag_value_line_that_the_reader_skips(self):
        lines = ["SPDXVersion: SPDX-2.3", "DataLicense: CC0-1.0", "SPDXID: SPDXRef-DOCUMENT", "DocumentName: t", "DocumentNamespace: https://example.org/tv",
                 "Creator: Tool: x", "Created: 2026-01-01T00:00:00Z", "DocumentComment: <text>one</text> tail", "DocumentComment: last", ""]
        path = WORK / "lines.spdx"
        WORK.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(lines))
        r = Run("lines", "tv", path).restore()
        self.assertEqual([(u["kind"], u["location"], u["original"]) for u in r.list["unread"]], [("unread-input", "line 8", lines[7])])
        self.assertEqual((r.list["givesInputBack"], r.report["givesInputBack"], r.restored["comment"]), (False, False, "last"))

    def test_the_document_of_a_tag_value_file_comes_back_as_json(self):
        r = Run("tv", "tv", LOSSY2.with_suffix("")).restore()
        read = subprocess.run([str(BOMSMITH), "spdx2-convert", "tv", "json", str(r.source)], capture_output=True, text=True, check=True).stdout
        self.assertEqual(meaning(r.restored, True), meaning(json.loads(read), True))

    def test_an_escape_with_no_partner(self):
        for direction, source, place in (("json", doc(packages=[dict(pkg(), comment="a\ud800b")]), "/packages/0/comment"),
                                         ("cdx", {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "library", "name": "a\ud800b"}]}, "/components/0/name"),
                                         ("spdx3", edited(one_package_document(), "SPDXRef-pkg", comment="a\ud800b"), None),
                                         ("spdx3-to-cdx", edited(one_package_document(), "SPDXRef-pkg", comment="a\ud800b"), None)):
            with self.subTest(direction):
                r = Run("escape-" + direction, direction, source).restore()
                [unread] = [u for u in r.list["unread"] if u["kind"] == "lone-surrogate"]
                self.assertEqual(unread["original"], "a\\ud800b")
                if place:
                    self.assertEqual(unread["location"], place)
                self.assertFalse(r.report["givesInputBack"])

    def test_a_key_that_the_context_does_not_have(self):
        for direction in ("spdx3", "spdx3-to-cdx"):
            r = Run("key-" + direction, direction, dict(one_package_document(), **{"extra key": {"a": [1, "b c"]}}))
            self.assertEqual([(u["kind"], u["location"], u["original"]) for u in r.list["unread"]], [("unread-input", "/extra key", {"a": [1, "b c"]})])


class ChangedOutput(unittest.TestCase):
    def fields(self, r):
        return {(e["location"]["element"], e["location"]["field"]) for e in r.report["notApplied"]}

    def test_a_change_is_kept_and_the_rest_is_applied(self):
        def change(data):
            edited(data, "SPDXRef-p1", name="renamed", software_homePage="https://example.org/new")
            node(data, "SPDXRef-p2").pop("suppliedBy")
        sums = [{"algorithm": "WHIRLPOOL", "checksumValue": "00"}]
        r = Run("changed", "json", doc(packages=[pkg(checksums=sums, homepage="NONE"), pkg("SPDXRef-p2", supplier="Person: A ()")]), change_output=change).restore()
        self.assertEqual((r.restore_code, r.report["outputMatches"], r.report["givesInputBack"]), (0, False, False))
        self.assertIn("warning", r.restore_stderr)
        p1, p2 = sorted(r.restored["packages"], key=lambda p: p["SPDXID"])
        self.assertEqual((p1["name"], p1["homepage"], p1["checksums"], p2.get("supplier")), ("renamed", "https://example.org/new", sums, None))
        self.assertEqual(self.fields(r), {("SPDXRef-p1", "/homepage"), ("SPDXRef-p2", "/supplier")})

    def test_a_value_does_not_replace_the_changed_keys_below_it(self):
        def change(output):
            next(n for n in output["@graph"] if n["type"] == "CreationInfo")["created"] = "2020-01-01T00:00:00Z"
        r = Run("empty-object", "json", {**doc(packages=[pkg()]), "creationInfo": {}}, change_output=change).restore()
        self.assertEqual(r.restored["creationInfo"]["created"], "2020-01-01T00:00:00Z")
        self.assertFalse(r.report["givesInputBack"])
        self.assertIn("/creationInfo", [e["location"]["field"] for e in r.report["notApplied"]])

    def test_a_change_of_one_member_keeps_the_others(self):
        checksums = [{"algorithm": "SHA1", "checksumValue": "aa" * 20, "extra": "E"}, {"algorithm": "SHA256", "checksumValue": "bb" * 32, "extra": "F"}]
        source = doc(packages=[{**pkg(), "checksums": checksums}])

        def package(output):
            return next(n for n in output["@graph"] if n["type"] == "software_Package")

        def change(output):
            next(h for h in package(output)["verifiedUsing"] if h["algorithm"] == "sha256")["hashValue"] = "cc" * 32

        def delete(output):
            package(output)["verifiedUsing"] = [h for h in package(output)["verifiedUsing"] if h["algorithm"] == "sha1"]
        for change_output, wanted in ((change, ["aa" * 20, "cc" * 32]), (delete, ["aa" * 20])):
            with self.subTest(change_output.__name__):
                r = Run(f"one-member-{change_output.__name__}", "json", source, change_output=change_output).restore()
                self.assertEqual(sorted(c["checksumValue"] for c in r.restored["packages"][0]["checksums"]), wanted)
                self.assertEqual(sum("extra" in e.get("original", {}) for e in r.report["notApplied"]), 2)

    def test_a_lost_element_does_not_mix_with_one_that_the_person_added(self):
        lost = {"type": "Foo", "spdxId": NS + "#SPDXRef-x", "name": "lost", "creationInfo": "_:ci"}
        r = Run("added-again", "spdx3", one_package_document(lost),
                change_output=lambda output: output["packages"].append({**pkg(), "SPDXID": "SPDXRef-x", "name": "person"})).restore()
        self.assertEqual(node(r.restored, "SPDXRef-x")["name"], "person")

    def test_a_removed_element_stays_removed(self):
        def change(data):
            gone = f"{NS}#SPDXRef-p1"
            data["@graph"] = [n for n in data["@graph"] if n.get("spdxId") != gone]
            for n in data["@graph"]:
                for k, v in n.items():
                    if isinstance(v, list):
                        n[k] = [x for x in v if x != gone]
        r = Run("removed", "json", doc(packages=[pkg(checksums=[{"algorithm": "WHIRLPOOL", "checksumValue": "00"}]), pkg("SPDXRef-p2")]), change_output=change).restore()
        self.assertEqual([p["SPDXID"] for p in r.restored["packages"]], ["SPDXRef-p2"])
        self.assertIn(("SPDXRef-p1", "/checksums/-"), self.fields(r))

    def test_a_member_whose_relationship_is_gone_does_not_come_back(self):
        file = {"SPDXID": "SPDXRef-f", "fileName": "./f", "checksums": [{"algorithm": "SHA1", "checksumValue": "aa" * 20}]}
        members = ["SPDXRef-p1", "SPDXRef-p2"]
        source = doc(packages=[pkg(hasFiles=["SPDXRef-f"]), pkg("SPDXRef-p2")], files=[file], documentDescribes=members)
        ends = lambda data, kind: [n for n in data["@graph"] if n.get("relationshipType") == kind]
        iri = lambda name: f"{NS}#{name}"

        def rename(data):
            node(data, "SPDXRef-p2")["name"] = "renamed"

        def move_root(data):
            next(n for n in ends(data, "describes") if n["to"] == [iri("SPDXRef-p1")])["to"] = [iri("SPDXRef-f")]
            for n in data["@graph"]:
                if "rootElement" in n:
                    n["rootElement"] = [iri("SPDXRef-f") if x == iri("SPDXRef-p1") else x for x in n["rootElement"]]

        def remove(name):
            def change(data):
                data["@graph"] = [n for n in data["@graph"] if n.get("spdxId") != iri(name) and iri(name) not in n.get("to", [])]
                for n in data["@graph"]:
                    n.update({k: [x for x in v if x != iri(name)] for k, v in n.items() if isinstance(v, list)})
            return change
        for name, change, described, files in [("rename", rename, members, ["SPDXRef-f"]), ("move-root", move_root, ["SPDXRef-p2"], ["SPDXRef-f"]),
                                               ("remove-root", remove("SPDXRef-p2"), ["SPDXRef-p1"], ["SPDXRef-f"]), ("remove-file", remove("SPDXRef-f"), members, [])]:
            with self.subTest(name):
                r = Run("member-" + name, "json", source, change_output=change).restore()
                package = next(p for p in r.restored["packages"] if p["SPDXID"] == "SPDXRef-p1")
                self.assertEqual((r.restored.get("documentDescribes", []), package.get("hasFiles", [])), (described, files))
                left = {e["original"] for e in r.report["notApplied"] if e["location"]["field"] in ("/documentDescribes/-", "/hasFiles/-")}
                self.assertEqual(left, {*members, "SPDXRef-f"} - {*described, *files})

    def test_an_unrelated_change_keeps_each_member(self):
        other = lambda name, namespace: {"externalDocumentId": f"DocumentRef-{name}", "spdxDocument": namespace, "checksum": {"algorithm": "SHA1", "checksumValue": "aa" * 20}}
        references = [other("me", NS), other("o", "https://example.org/other"), other("p", "https://example.org/other")]
        for name, member in [("own-namespace", "DocumentRef-me:SPDXRef-p1"), ("second-name", "DocumentRef-p:SPDXRef-y"), ("unresolved", "DocumentRef-missing:SPDXRef-x")]:
            with self.subTest(name):
                members = ["DocumentRef-o:SPDXRef-z", member]
                source = doc(packages=[pkg()], externalDocumentRefs=references, documentDescribes=members)
                r = Run("member-" + name, "json", source, change_output=lambda data: edited(data, "SPDXRef-p1", software_homePage="https://example.org/new")).restore()
                self.assertEqual((r.restored["documentDescribes"], r.report["notApplied"]), (members, []))

    def test_a_value_that_the_person_saw_does_not_come_back(self):
        note = {"annotationDate": "2026-01-01T00:00:00Z", "annotationType": "REVIEW", "annotator": "Person: A ()", "comment": "typo"}
        source = doc(packages=[pkg(annotations=[note])], relationships=[rel("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-p1")])

        def remove(data):
            data["@graph"] = [n for n in data["@graph"] if n["type"] != "Annotation"]

        def edit(data):
            next(n for n in data["@graph"] if n["type"] == "Annotation")["statement"] = "fixed"
        for name, change, comments in (("remove", remove, []), ("edit", edit, ["fixed"])):
            with self.subTest(name):
                r = Run("seen-" + name, "json", source, change_output=change).restore()
                self.assertEqual([a["comment"] for a in r.restored["packages"][0].get("annotations", [])], comments)
                self.assertEqual({e["action"] for e in r.report["notApplied"] if e["location"]["field"] == "/annotations/-"}, {"dropped", "synthesized"})

    def test_a_lost_value_of_a_creation_info_is_listed(self):
        source = one_package_document()
        package = next(n for n in source["@graph"] if n["type"] == "software_Package")
        package["creationInfo"] = "_:own"
        first = next(n for n in source["@graph"] if n["type"] == "CreationInfo")
        source["@graph"].append({**first, "@id": "_:own", "created": "2020-02-02T00:00:00Z"})

        def change(data):
            data["creationInfo"]["created"] = "2027-01-01T00:00:00Z"
        r = Run("own-creation", "spdx3", source, change_output=change).restore()
        self.assertNotIn("2020-02-02T00:00:00Z", json.dumps(r.restored))
        self.assertIn("2020-02-02T00:00:00Z", [e.get("original") for e in r.report["notApplied"]])

    def test_a_changed_loss_list_does_not_promise_the_input(self):
        r = Run("emptied", "json", LOSSY2, change_losses=lambda l: l.update(losses=[], givesInputBack=True)).restore()
        self.assertEqual((r.report["outputMatches"], r.report["givesInputBack"]), (True, False))

    def test_an_entry_for_no_element_is_not_applied(self):
        r = Run("nowhere", "json", LOSSY2, change_losses=lambda l: l["losses"].append(link("SPDXRef-none", "/x", "e"))).restore()
        self.assertEqual([e["location"]["element"] for e in r.report["notApplied"]], ["SPDXRef-none"])

    def test_a_change_of_the_spdx2_and_cyclonedx_output(self):
        def rename(data):
            (data["packages"] if "packages" in data else data["components"] if "components" in data else [data["metadata"]["component"]])[0]["name"] = "renamed"
        for direction in ("spdx3", "spdx3-to-cdx"):
            with self.subTest(direction):
                r = Run("edit-" + direction, direction, RICH3, change_output=rename).restore()
                self.assertEqual((r.restore_code, r.report["givesInputBack"]), (0, False))
                self.assertIn("renamed", [n.get("name") for n in r.restored["@graph"]])


class DetailDocument(unittest.TestCase):
    def setUp(self):
        self.text = (ROOT / "docs" / "converting.md").read_text(encoding="utf-8")
        self.input = json.loads(re.search(r"```json\n(.+?)```", self.text, re.S)[1])
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = pathlib.Path(folder.name)

    def run_command(self, *arguments):
        arguments = [CONTEXT if a == "spec-sources/spdx-context.jsonld" else a for a in arguments]
        return subprocess.run([BOMSMITH, *arguments], cwd=self.folder, capture_output=True, text=True, timeout=60)

    def read(self, name):
        return json.loads((self.folder / name).read_text(encoding="utf-8"))

    def convert(self, document):
        (self.folder / "in").write_text(json.dumps(document), encoding="utf-8")
        return self.run_command("convert", "json", CONTEXT, "in", "out", "report", "--loss-list", "losses", "--fail-on-loss").returncode

    def test_the_numbers_of_losses(self):
        self.assertEqual(self.convert(self.input), 3)
        numbers = re.findall(r"^\| .+ \| Values that .+ \| (\d+) \|$", self.text, re.M)
        self.assertEqual([int(n) for n in numbers], [len(self.read("report")["losses"]), self.read("losses")["summary"]["total"]])
        package = self.input["packages"][1]
        package["primaryPackagePurpose"] = package["primaryPackagePurpose"].upper()
        del package["vendorNote"]
        self.assertEqual(self.convert(self.input), 0)

    def test_the_places_and_the_figure(self):
        self.convert(self.input)
        graph = self.read("out")["@graph"]
        by_id = {n["spdxId"]: n for n in graph if "spdxId" in n}
        label = lambda node: node.get("name") or node.get("simplelicensing_licenseExpression")
        found = {(label(by_id[r["from"]]), label(by_id[to])) for r in graph if r["type"] == "Relationship" for to in r["to"] if r["relationshipType"] != "describes"}
        figure = figures.FIGURES["convert-package"]
        drawn = figures.names(figure.choices["output"].selected)
        self.assertEqual(found, {(start, end) for start, _, end, _ in figure.relationships if {start, end} <= drawn})
        names = {word for n in graph for word in (n["type"], n.get("relationshipType"), *n)}
        places = re.search(r"### Places in SPDX 3.0.1\n\n(.+?)\n\n", self.text, re.S)[1].splitlines()[2:]
        for place in (word for row in places for word in re.findall(r"`((?:software|simplelicensing)_\w+|(?:has|depends)[A-Z]\w+)`", row.split("|")[2])):
            self.assertIn(place, names)

    def test_the_table_of_edits(self):
        self.convert(self.input)
        output = self.read("out")
        rows = re.search(r"\| Edit in the output .+?\n\n", self.text, re.S)[0].strip().splitlines()[2:]
        for row in rows:
            edit, result, not_applied, lost, gives_back = row.strip("| ").split(" | ")
            edited = json.loads(json.dumps(output))
            words = re.findall(r"`(.+?)`", edit)
            is_removed = len(words) == 1
            element = next(n for n in edited["@graph"] if n.get("name") == words[0 if is_removed else 1])
            if is_removed:
                edited["@graph"].remove(element)
            else:
                element[words[0]] = words[2]
            (self.folder / "edited").write_text(json.dumps(edited), encoding="utf-8")
            p = self.run_command("restore", CONTEXT, "edited", "losses", "restored", "restore-report")
            with self.subTest(edit=edit):
                self.assertIn(f"givesInputBack={gives_back.strip(chr(96))}", p.stdout + p.stderr)
                self.assertEqual([e["location"]["field"] for e in self.read("restore-report")["notApplied"]], re.findall(r"`(.+?)`", not_applied))
                self.assertEqual(len(self.read("restore-report")["lostEdits"]), int(lost))
                self.assertEqual(f"differs from the changed file in {lost} values" in p.stderr, lost != "0")
                restored = [x for x in self.read("restored")["packages"] if x["name"] == "log"]
                wanted = {"vendorNote": "approved", **dict(re.findall(r"`(\w+)` is `(.+?)`", result)), **dict.fromkeys(re.findall(r"no `(\w+)`", result))}
                self.assertEqual([{k: x.get(k) for k in wanted} for x in restored], [] if is_removed else [wanted])

    def test_the_commands_of_two_steps(self):
        (self.folder / "in.spdx.json").write_text(json.dumps(self.input), encoding="utf-8")
        for command in re.search(r"```sh\n(.+?)```", self.text, re.S)[1].splitlines():
            p = self.run_command(*command.split()[1:])
            self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("givesInputBack=true", p.stdout + p.stderr)


class LostEdits(unittest.TestCase):
    def lost(self, name, direction, source, change, *options):
        r = Run("lost-" + name, direction, source, *options, change_output=change).restore()
        self.assertEqual(r.restore_code, 0, r.restore_stderr)
        lost = {(e["location"]["element"].split("#")[-1], e["location"]["field"]): (e.get("value"), e.get("restored")) for e in r.report["lostEdits"]}
        self.assertEqual("differs from the changed file" in r.restore_stderr, bool(lost))
        return lost

    def test_an_output_with_the_same_content_has_none(self):
        keep = lambda output: None
        for direction, cases in CASES:
            for name, source in cases().items():
                if name.startswith("random-") or Run("code", direction, source).code == 2:
                    continue
                with self.subTest(direction=direction, name=name):
                    self.assertEqual(self.lost(f"none-{direction}-{name}", direction, source, keep), {})
        for direction, source, option in (("json", LOSSY2, "--repeat-purl"), ("cdx", CDX, "--repeat-purl"), ("spdx3-to-cdx", LOSSY3, "--assume-library"),
                                          ("spdx3", ROOT / "tests/convert/rich.spdx3.json", "--keep-dependency-scope")):
            with self.subTest(option=option, direction=direction):
                self.assertEqual(self.lost(f"none-{direction}{option}", direction, source, keep, option), {})

    def test_an_edit_that_the_input_format_cannot_hold(self):
        cdx = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "library", "name": "a", "bom-ref": "a"}]}
        mine, sums = "https://example.org/mine", [{"algorithm": "SHA1", "checksumValue": "aa" * 20}]
        package = lambda output: node(output, "SPDXRef-p1")
        for name, direction, source, change, wanted in (
                ("json", "json", doc(packages=[pkg()]), lambda o: package(o).update(supportLevel=["support"]), {("SPDXRef-p1", "/supportLevel/-"): ("support", None)}),
                ("boolean-in-a-member", "json", doc(packages=[pkg(checksums=sums)]), lambda o: package(o)["verifiedUsing"][0].update(reviewed=True), None),
                ("element", "json", doc(packages=[pkg()]), lambda o: package(o).update(element=["x"]), {("SPDXRef-p1", "/element/-"): ("x", None)}),
                ("beside-the-graph", "json", doc(packages=[pkg()]), lambda o: o.update(comment="c"), {("", "/comment"): ("c", None)}),
                ("surrogate", "json", doc(packages=[pkg()]), lambda o: package(o).update(name="p\ud800"), None),
                ("surrogate-of-json", "spdx3", one_package_document(), lambda o: o["packages"][0].update(name="p\ud800"), None),
                ("cdx", "cdx", cdx, lambda o: edited(o, "a", supportLevel=["support"]), {("a", "/supportLevel/-"): ("support", None)}),
                ("identifier", "cdx", cdx, lambda o: node(o, "a").update(spdxId=mine), None),
                ("spdx3", "spdx3", one_package_document(), lambda o: o["packages"][0].update(mine="x"), {("SPDXRef-pkg", "/mine"): ("x", None)})):
            with self.subTest(name):
                lost = self.lost(name, direction, source, change)
                if wanted is None:
                    self.assertTrue(lost)
                else:
                    self.assertEqual(lost, wanted)

    def test_a_deletion_that_the_loss_list_undoes(self):
        source = doc(packages=[pkg(checksums=[{"algorithm": "X-1", "checksumValue": "00"}])])
        lost = self.lost("deletion", "json", source, lambda o: node(o, "SPDXRef-p1").pop("verifiedUsing"))
        self.assertEqual({field: value for (_, field), (value, _) in lost.items()}, {"/verifiedUsing/-": None})

    def test_components_with_no_reference_that_change_their_order(self):
        component = lambda name, **more: {"type": "library", "name": name, **more}
        source = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
            component("c", licenses=[{"license": {"id": "MIT"}}]), component("b", version="2"), component("a", purl="pkg:npm/a@1")]}
        self.assertEqual(self.lost("order", "cdx", source, lambda output: None), {})
        add = lambda output: next(n for n in output["@graph"] if n.get("name") == "b").update(supportLevel=["support"])
        self.assertEqual(list(self.lost("order-edit", "cdx", source, add).values()), [("support", None)])

    def test_an_identifier_that_the_conversion_derives_from_the_content(self):
        source = ROOT / "tests" / "regression" / "files" / "bomsmith-fmt-spdx3" / "small.spdx3.json"
        self.assertEqual(self.lost("namespace", "spdx3", source, lambda o: o["packages"][0].update(versionInfo="9")), {})

    def test_an_edit_that_comes_back(self):
        self.assertEqual(self.lost("back", "json", doc(packages=[pkg()]), lambda o: edited(o, "SPDXRef-p1", name="mine")), {})


class Refused(unittest.TestCase):
    def test_a_file_that_is_no_loss_list(self):
        deep = {}
        for _ in range(200):
            deep = {"a": deep}
        for name, change in {
                "version": lambda l: l.update(version=3), "losses": lambda l: l.pop("losses"), "to": lambda l: l["to"].update(version="4"),
                "action": lambda l: l["losses"][0].update(action="kept"), "two values": lambda l: l["losses"][0].update(original=1, originalElement="x"),
                "no value": lambda l: [l["losses"][0].pop(k, None) for k in ("original", "originalElement", "converted", "convertedElement")],
                "no pointer": lambda l: l["losses"][0]["location"].update(field="name"),
                "an element in two places": lambda l: l["losses"].extend([link("", "/x", "e"), link("", "/y", "e")]),
                "an element in itself": lambda l: l["losses"].extend([link("", "/x", "e"), link("e", "/y", "e")]),
                "depth": lambda l: l["losses"][0].update(original=deep)}.items():
            with self.subTest(name):
                r = Run("bad-" + name.replace(" ", "-"), "json", LOSSY2, change_losses=change).restore()
                self.assertEqual((r.restore_code, r.path("restored").exists()), (2, False))

    def test_the_output_of_another_direction(self):
        r = Run("direction", "json", LOSSY2)
        r.path("out").write_text(LOSSY2.read_text())
        self.assertEqual(r.restore().restore_code, 2)


if __name__ == "__main__":
    unittest.main()
