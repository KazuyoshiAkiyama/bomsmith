#!/usr/bin/env python3

import hashlib
import json
import re
import pathlib
import subprocess
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_roundtrip_compare import NS, ORACLE, ROOT, doc, pkg, rel, relationship_iri  # noqa: E402

WORK = ROOT / "target" / "loss-list-tests"
CONTEXT = str(ROOT / "spec-sources" / "spdx-context.jsonld")
LOSSY3 = str(ROOT / "examples" / "lossy" / "output.spdx3.json")


def lossless():
    return doc(packages=[pkg(downloadLocation="https://example.org/p1")], documentDescribes=["SPDXRef-p1"], relationships=[
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-p1"}])


def lossy():
    sums = [{"algorithm": "WHIRLPOOL", "checksumValue": "00"},
            {"algorithm": "sha1", "checksumValue": "da39a3ee5e6b4b0d3255bfef95601890afd80709"}]
    return doc(packages=[pkg("SPDXRef-p2", supplier="Person: Zoë ()"), pkg("SPDXRef-p1", checksums=sums)])


SCHEMA = ROOT / "schema" / "loss-list.schema.json"


KEYWORDS = {"$schema", "title", "description", "type", "const", "enum", "pattern", "minimum", "required",
            "properties", "additionalProperties", "items", "not", "allOf", "if", "then"}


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
    for rule in schema.get("allOf", []):
        if "if" in rule and not subset_violations(value, rule["if"], path):
            out += subset_violations(value, rule["then"], path)
    return out


class Run:
    def __init__(self, name, args, source=None, direction="json"):
        WORK.mkdir(parents=True, exist_ok=True)
        if isinstance(source, dict):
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
        r = Run("none", ["--loss-list", "FILE"], lossless())
        data = r.json()
        self.assertEqual((data["summary"], data["losses"]), ({"total": 0, "byKind": {}}, []))
        self.assertEqual(r.code, 0)

    def test_the_header_binds_the_input_and_the_output(self):
        r = Run("header", ["--loss-list", "FILE"], lossless())
        data = r.json()
        sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
        lake = (ROOT / "formal" / "lakefile.toml").read_text()
        self.assertEqual({k: data[k] for k in ["version", "tool", "toolVersion", "from", "to", "input", "output"]}, {
            "version": 3, "tool": "bomsmith", "toolVersion": re.search(r'^version = "(.*)"', lake, re.M).group(1),
            "from": {"format": "SPDX", "version": "2.3", "serialization": "JSON"},
            "to": {"format": "SPDX", "version": "3.0.1", "serialization": "JSON-LD"},
            "input": {"documentId": "https://example.org/t", "sha256": sha(r.source)},
            "output": {"documentId": "https://example.org/t#SPDXRef-DOCUMENT", "sha256": sha(r.output)}})

    def test_to_spdx2_direction_header_names_both_documents(self):
        r = Run("back-header", ["--loss-list", "FILE"], direction="spdx3")
        data = r.json()
        sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
        back = json.loads(r.output.read_text())
        self.assertEqual((data["from"]["version"], data["to"]["version"], data["to"]["serialization"]), ("3.0.1", "2.3", "JSON"))
        self.assertEqual(data["input"], {"documentId": "https://example.org/spdx/lossy#SPDXRef-DOCUMENT", "sha256": sha(r.source)})
        self.assertEqual(data["output"], {"documentId": back["documentNamespace"], "sha256": sha(r.output)})

    def test_a_piped_input_gives_the_same_loss_list_file(self):
        tag_value = ROOT / "tests" / "convert" / "lossy.spdx"
        for direction, source in [("json", tag_value.with_suffix(".spdx.json")), ("tv", tag_value), ("spdx3", LOSSY3)]:
            with self.subTest(direction):
                named = Run("named-" + direction, ["--loss-list", "FILE"], str(source), direction)
                piped = WORK / f"piped-{direction}.losses.json"
                piped.unlink(missing_ok=True)
                subprocess.run([str(ORACLE), "convert", direction, CONTEXT, "/dev/stdin", str(WORK / "piped.out"),
                                str(WORK / "piped.report"), "--loss-list", str(piped)],
                               input=pathlib.Path(source).read_bytes(), capture_output=True)
                self.assertGreater(named.json()["summary"]["total"], 0)
                self.assertEqual(piped.read_text(encoding="utf-8"), named.text())

    def test_to_spdx2_original_holds_the_parts_of_a_lost_value_also_when_they_have_an_iri(self):
        base = NS + "#"
        info = {"type": "CreationInfo", "@id": "_:ci", "created": "2026-01-01T00:00:00Z", "specVersion": "3.0.1",
                "createdBy": [base + "SPDXRef-acme"]}
        node = lambda kind, ref, **fields: {"type": kind, "spdxId": base + ref, "creationInfo": "_:ci", **fields}
        for iri in ["_:r", base + "ref"]:
            with self.subTest(iri):
                part = {"type": "ExternalRef", "@id": iri, "externalRefType": "vcs", "locator": ["https://example.org/x"]}
                source = {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
                    info, node("Organization", "SPDXRef-acme", name="acme"), part,
                    node("software_Package", "SPDXRef-p1", name="p1", externalRef=[iri]),
                    node("SpdxDocument", "SPDXRef-DOCUMENT", name="d", rootElement=[base + "SPDXRef-p1"],
                         element=[base + "SPDXRef-p1"])]}
                losses = Run("back-iri-part", ["--loss-list", "FILE"], source, "spdx3").json()["losses"]
                [loss] = [x for x in losses if x["kind"] == "unsupported-property"]
                self.assertIn("https://example.org/x", json.dumps(loss["original"]))
                self.assertNotIn("Organization", json.dumps(loss["original"]))

    def test_the_file_is_two_space_json_in_utf8_with_a_final_newline(self):
        text = Run("format", ["--loss-list", "FILE"], lossy()).text()
        data = json.loads(text)
        self.assertEqual(list(data), ["version", "tool", "toolVersion", "from", "to", "input", "output", "summary", "losses"])
        self.assertEqual(text, json.dumps(data, indent=2, ensure_ascii=False) + "\n")
        self.assertIn("Person: Zoë ()", text)

    def test_the_same_input_gives_the_same_bytes(self):
        a = Run("same-a", ["--loss-list", "FILE"], lossy()).file.read_bytes()
        b = Run("same-b", ["--loss-list", "FILE"], lossy()).file.read_bytes()
        self.assertEqual(a, b)

    def at(self, losses, spdx_id, field):
        return [x for x in losses if x["location"] == {"elementId": f"{NS}#{spdx_id}", "field": field}]

    def test_a_rewritten_field_keeps_the_input_value_and_the_written_triples(self):
        losses = Run("entry", ["--loss-list", "FILE"], lossy()).json()["losses"]
        [supplier] = self.at(losses, "SPDXRef-p2", "supplier")
        self.assertEqual({k: supplier[k] for k in ["kind", "action", "original", "restorable"]},
                         {"kind": "spelling", "action": "rewritten", "original": "Person: Zoë ()", "restorable": True})
        nodes = {n.get("spdxId"): n for n in supplier["converted"]}
        self.assertIn("suppliedBy", nodes[f"{NS}#SPDXRef-p2"])
        self.assertIn("Zoë", json.dumps(supplier["converted"], ensure_ascii=False))
        self.assertNotIn("Person: Zoë ()", supplier["detail"])

    def test_the_original_is_the_whole_field_as_json(self):
        losses = Run("whole", ["--loss-list", "FILE"], lossy()).json()["losses"]
        sums = self.at(losses, "SPDXRef-p1", "checksums")
        self.assertEqual({json.dumps(x["original"]) for x in sums}, {json.dumps(lossy()["packages"][1]["checksums"])})

    def test_a_skipped_part_of_the_json_ld_file(self):
        value = json.loads(pathlib.Path(LOSSY3).read_text())
        value["extra key"] = {"a": [1, "b c"]}
        entries = Run("skipped", ["--loss-list", "FILE"], value, "spdx3").json()["losses"]
        self.assertEqual([(x["location"]["field"], x["original"], x["restorable"])
                          for x in entries if x["kind"] == "unread-input"],
                         [("/extra key", {"a": [1, "b c"]}, False)])

    def test_another_version_is_a_loss(self):
        def versions(name, version):
            losses = Run(name, ["--loss-list", "FILE"], dict(lossless(), spdxVersion=version)).json()["losses"]
            return [(x["kind"], x["original"]) for x in losses if x["location"].get("field") == "spdxVersion"]
        self.assertEqual(versions("version-2.3", "SPDX-2.3"), [])
        self.assertEqual(versions("version-2.2", "SPDX-2.2"), [("unknown-value", "SPDX-2.2")])

    def test_a_value_that_the_report_does_not_say_is_in_the_loss_list_file(self):
        value = json.loads(pathlib.Path(LOSSY3).read_text())
        package = next(n for n in value["@graph"] if n["type"] == "software_Package")
        package["externalRef"] = [{"type": "ExternalRef", "externalRefType": "vcs", "locator": ["https://v.example"],
                                   "comment": "only in the file"}]
        r = Run("value-place", ["--loss-list", "FILE"], value, "spdx3")
        report = (WORK / "value-place.report.json").read_text()
        self.assertIn("externalRef vcs https://v.example", report)
        self.assertNotIn("only in the file", report)
        self.assertIn("only in the file", json.dumps([x.get("original") for x in r.json()["losses"]]))

    def test_relationships_that_differ_only_in_the_comment_keep_their_own_values(self):
        value = json.loads((ROOT / "examples" / "lossy" / "input.spdx.json").read_text())
        rels = [{"spdxElementId": "SPDXRef-P1", "relationshipType": "PATCH_APPLIED",
                 "relatedSpdxElement": "SPDXRef-P2", "comment": c} for c in ("one", "two")]
        value["relationships"] = rels
        r = Run("comment-only", ["--loss-list", "FILE"], value)
        self.assertEqual([x["original"] for x in r.json()["losses"] if x["location"]["field"] == "relationships"], rels)

    def test_losses_at_one_location_stay_at_its_first_place(self):
        value = lossless()
        value["packages"] = [dict(pkg(i, downloadLocation="https://example.org/p"), supplier=f"Person: {n} ()")
                             for i, n in (("SPDXRef-p1", "a"), ("SPDXRef-p2", "b"), ("SPDXRef-p1", "c"))]
        r = Run("first-place", ["--loss-list", "FILE"], value)
        places = [x["location"]["elementId"].split("#")[1] for x in r.json()["losses"] if x["kind"] == "spelling"]
        self.assertEqual(places, ["SPDXRef-p1", "SPDXRef-p1", "SPDXRef-p2"])

    def test_a_name_that_comes_back_as_another_is_a_loss(self):
        other = "https://example.org/other"
        cases = [([("a", other), ("b", other)], "DocumentRef-b:SPDXRef-r", "DocumentRef-a:SPDXRef-r"),
                 ([("b", other), ("a", other + "#")], "DocumentRef-b:SPDXRef-r", "DocumentRef-a:SPDXRef-r"),
                 ([("b", other), ("a", other)], "DocumentRef-a:SPDXRef-r", None),
                 ([("a", other), ("B", other)], "DocumentRef-B:SPDXRef-r", None),
                 ([("a", other), ("b", other + "/")], "DocumentRef-b:SPDXRef-r", None),
                 ([("a", other)], "DocumentRef-a:SPDXRef-p1", None),
                 ([("s", NS)], "DocumentRef-s:SPDXRef-p1", "SPDXRef-p1"),
                 ([("s", NS)], "DocumentRef-s:SPDXRef-absent", None),
                 ([("s", NS)], "SPDXRef-p1", None)]
        for i, (refs, member, written) in enumerate(cases):
            for beside in (True, False):
                with self.subTest(refs=refs, member=member, beside=beside):
                    value = lossless()
                    value["packages"] = [pkg("SPDXRef-p1", downloadLocation="https://example.org/p")]
                    value["externalDocumentRefs"] = [
                        {"externalDocumentId": f"DocumentRef-{n}", "spdxDocument": ns,
                         "checksum": {"algorithm": "SHA1", "checksumValue": "0" * 40}} for n, ns in refs]
                    value["documentDescribes"] = [member]
                    value["relationships"] = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                                               "relatedSpdxElement": member}] if beside else []
                    r = Run(f"other-name-{i}", ["--loss-list", "FILE"], value)
                    back = Run(f"other-name-{i}-back", [], json.loads(r.output.read_text()), "spdx3")
                    self.assertEqual(json.loads(back.output.read_text())["documentDescribes"], [written or member])
                    self.assertEqual([x["original"] for x in r.json()["losses"]
                                      if x["kind"] == "spelling" and x["location"]["field"] == "documentDescribes"],
                                     [[member]] if written else [])

    def test_a_member_of_has_files_that_comes_back_with_another_name_is_a_loss(self):
        def losses(member):
            value = lossless()
            value["externalDocumentRefs"] = [
                {"externalDocumentId": f"DocumentRef-{n}", "spdxDocument": "https://example.org/other",
                 "checksum": {"algorithm": "SHA1", "checksumValue": "0" * 40}} for n in "ab"]
            value["packages"] = [pkg("SPDXRef-p1", downloadLocation="https://example.org/p", hasFiles=[member])]
            r = Run("other-file-name", ["--loss-list", "FILE"], value)
            back = json.loads(Run("other-file-name-back", [], json.loads(r.output.read_text()), "spdx3").output.read_text())
            self.assertIn("DocumentRef-a:SPDXRef-f", [x["relatedSpdxElement"] for x in back["relationships"]])
            return [(x["kind"], x["original"]) for x in self.at(r.json()["losses"], "SPDXRef-p1", "hasFiles")]
        renamed = "DocumentRef-b:SPDXRef-f"
        self.assertEqual(losses(renamed), [("relationship-source", [renamed]), ("spelling", [renamed])])
        self.assertEqual(losses("DocumentRef-a:SPDXRef-f"), [("relationship-source", ["DocumentRef-a:SPDXRef-f"])])

    def test_a_range_that_names_the_own_file_through_an_external_document_is_a_loss(self):
        def losses(file):
            value = lossless()
            value["externalDocumentRefs"] = [{"externalDocumentId": "DocumentRef-s", "spdxDocument": NS,
                                              "checksum": {"algorithm": "SHA1", "checksumValue": "0" * 40}}]
            value["files"] = [{"SPDXID": "SPDXRef-f", "fileName": "./f",
                               "checksums": [{"algorithm": "SHA1", "checksumValue": "0" * 40}]}]
            value["snippets"] = [{"SPDXID": "SPDXRef-s", "snippetFromFile": file, "ranges": [
                {"startPointer": {"reference": file, "offset": 1}, "endPointer": {"reference": file, "offset": 9}}]}]
            return self.at(Run("own-file", ["--loss-list", "FILE"], value).json()["losses"], "SPDXRef-s", "ranges")
        self.assertEqual([x["kind"] for x in losses("DocumentRef-s:SPDXRef-f")], ["snippet-range"])
        self.assertEqual(losses("SPDXRef-f"), [])

    def test_two_elements_with_one_identifier_keep_their_own_values(self):
        def entries(*suppliers):
            value = lossless()
            value["packages"] = [dict(pkg("SPDXRef-p1", downloadLocation="https://example.org/p"), supplier=s)
                                 for s in suppliers]
            r = Run("shared-id", ["--loss-list", "FILE"], value)
            for x in r.json()["losses"]:
                if x["kind"] == "spelling":
                    [person] = [n for n in x["converted"] if n.get("type") == "Person"]
                    self.assertEqual(person["name"], x["original"][8:9])
            return [(x["original"], x["restorable"]) for x in r.json()["losses"] if x["kind"] == "spelling"]
        self.assertEqual(entries("Person: a ()", "Person: b ()"), [("Person: a ()", True), ("Person: b ()", False)])
        self.assertEqual(entries("Person: a", "Person: b ()"), [("Person: b ()", False)])
        self.assertEqual({e for e in entries("Person: a ()", "Person: a ()")}, {("Person: a ()", True)})

    def surrogate_losses(self, name, change, text):
        value = lossless()
        change(value)
        path = WORK / f"{name}.in.json"
        path.write_text(json.dumps(value).replace("HERE", text))
        r = Run(name, ["--loss-list", "FILE"], str(path))
        self.assertEqual(r.code, 0, r.stderr)
        return [(x["location"]["field"], x["original"], x["restorable"]) for x in r.json()["losses"]
                if x["kind"] == "lone-surrogate"], r.output.read_text()

    def test_an_escape_with_no_partner_is_a_loss(self):
        def comment(value):
            value["packages"][0]["comment"] = "aHEREb"
        for text, original in ((r"\ud800", r"\ud800"), (r"\uDFFF", r"\uDFFF"), (r"\ud800\ud800", r"\ud800\ud800"),
                               (r"\ude00\ud83d", r"\ude00\ud83d"), (r"\ud800\ud83d\ude00", r"\ud800" "\U0001f600"),
                               (r"\ud800\n", "\\ud800\n"), (r"\\\ud800", "\\\\ud800"), (r"\ud800\u0041", r"\ud800" "A"),
                               ("\u00e9\\udbff", "\u00e9\\udbff"),
                               ("\ue000\\ud800", "\ue000\\ud800"), (r"\uE000\ud800", "\ue000\\ud800")):
            with self.subTest(text):
                losses, output = self.surrogate_losses("surrogate", comment, text)
                self.assertEqual(losses, [("/comment", f"a{original}b", False)])
                self.assertIn("\ufffd", output)
        for text in (r"\ud83d\ude00", r"\\ud800", r"\ufffd", r"\ud7ff", r"\ue000"):
            with self.subTest(text):
                self.assertEqual(self.surrogate_losses("surrogate-none", comment, text)[0], [])

    def test_an_escape_with_no_partner_in_each_place(self):
        def two(value):
            value["name"] = "HERE"
            value["packages"][0].update({"attributionTexts": ["ok", "HERE"], "x/HERE": 1})
        self.assertEqual(sorted(self.surrogate_losses("surrogate-places", two, r"\udc00")[0]),
                         [("/attributionTexts/1", r"\udc00", False), ("/name", r"\udc00", False), (r"/x~1\udc00", 1, False)])

    def test_a_key_that_equals_an_escape_as_text(self):
        value = lossless()
        value["packages"][0].update({"comment": "HERE", "HERE": 1, r"\\ue000 \ud800": 2})
        value["name"] = "\ue000"
        losses, _ = self.surrogate_losses("surrogate-collision", lambda v: v.update(value), r"\ud800")
        self.assertEqual(sorted(losses, key=str), [("/\\ud800", 1, False), ("/comment", r"\ud800", False)])

    def test_equal_escapes_at_one_place_are_counted(self):
        value = lossless()
        value["packages"] = [dict(value["packages"][0], comment="\ud800")] * 2
        entries = Run("surrogate-count", ["--loss-list", "FILE"], value).json()["losses"]
        self.assertEqual([x["count"] for x in entries if x["kind"] == "lone-surrogate"], [2])

    def test_a_lost_line_with_text_after_its_end_is_one_loss(self):
        first = "DocumentComment: <text>one</text> tail"
        self.assertEqual(self.lost_lines("line-once", first, "DocumentComment: last"), [first])

    def lost_lines(self, name, *lines):
        path = WORK / f"{name}.spdx"
        path.write_text("\n".join(["SPDXVersion: SPDX-2.3", "DataLicense: CC0-1.0", "SPDXID: SPDXRef-DOCUMENT",
                                   "DocumentName: t", "DocumentNamespace: https://example.org/tv", "Creator: Tool: x",
                                   "Created: 2026-01-01T00:00:00Z", *lines, ""]))
        losses = Run(name, ["--loss-list", "FILE"], str(path), "tv").json()["losses"]
        return [x["original"] for x in losses if x["kind"] == "unread-input"]

    def test_text_after_a_closed_text_tag_is_a_loss(self):
        self.assertEqual(self.lost_lines("text-closed", "DocumentComment: <text>one</text>", "# a comment line"), [])
        self.assertEqual(self.lost_lines("text-comment", "# DocumentComment: <text>one</text> tail"), [])
        self.assertEqual(self.lost_lines("text-tail", "DocumentComment: <text>one</text> tail"),
                         ["DocumentComment: <text>one</text> tail"])
        self.assertEqual(self.lost_lines("text-tail-lines", "DocumentComment: <text>one", "two</text> tail"),
                         ["two</text> tail"])

    def test_a_lost_value_keeps_each_of_its_lines(self):
        first = "DocumentComment: <text>one\ntwo</text>"
        self.assertEqual(self.lost_lines("lines-repeated", first, "DocumentComment: last"), [first])
        self.assertEqual(self.lost_lines("lines-unknown", "FooTag: <text>one\ntwo</text>"), ["FooTag: <text>one\ntwo</text>"])
        tag = "Foo</text>: <text>one\ntwo</text>"
        self.assertEqual(self.lost_lines("lines-end-in-the-tag", tag), [tag])
        self.assertEqual(self.lost_lines("lines-open", "DocumentComment: <text>one", "two"),
                         ["DocumentComment: <text>one\ntwo\n"])

    def test_one_content_in_two_blank_nodes_is_one_loss(self):
        upper = {"algorithm": "SHA1", "checksumValue": "AB" * 20}
        d = dict(lossless(), externalDocumentRefs=[{"externalDocumentId": "DocumentRef-o", "checksum": upper,
                                                    "spdxDocument": "https://example.org/o"}])
        d["relationships"] = d["relationships"] + [rel("SPDXRef-p1", "DEPENDS_ON", "DocumentRef-o:SPDXRef-r")]
        entries = self.back_of("equal-losses", d).json()["losses"]
        self.assertEqual([x["count"] for x in entries if x["location"]["field"] == "import"], [1])

    def converted_names(self, name, refs, **fields):
        d = dict(lossless(), externalDocumentRefs=[{"externalDocumentId": i, "spdxDocument": ns} for i, ns in refs], **fields)
        run = Run(name, ["--loss-list", "FILE"], d)
        return run, json.loads(run.output.read_text())["@graph"]

    def test_the_longest_namespace_and_the_first_name_win(self):
        refs = [("DocumentRef-a", "https://e.org/"), ("DocumentRef-b", "https://e.org/x/"), ("DocumentRef-b", "https://e.org/y/")]
        used = rel("SPDXRef-p1", "DEPENDS_ON", "DocumentRef-b:SPDXRef-r")
        _, graph = self.converted_names("nested", refs, relationships=[used])
        self.assertIn(["https://e.org/x/SPDXRef-r"], [x.get("to") for x in graph])
        back = self.back_of("nested", dict(lossless(), relationships=[used], externalDocumentRefs=[
            {"externalDocumentId": i, "spdxDocument": ns} for i, ns in refs[:2]]))
        self.assertIn(used, json.loads(back.output.read_text())["relationships"])

    def test_a_name_with_no_namespace_does_not_keep_license_info(self):
        package = pkg(licenseInfoFromFiles=["DocumentRef-u:LicenseRef-x"])
        for name, refs, lost in (("held", [("DocumentRef-u", "https://e.org/u")], 0),
                                 ("unheld", [("DocumentRef-u", "https://e.org/u"), ("DocumentRef-u", "")], 1)):
            run, _ = self.converted_names(name, refs, packages=[package])
            self.assertEqual(len(self.at(run.json()["losses"], "SPDXRef-p1", "licenseInfoFromFiles")), lost, name)

    def test_a_dropped_field_has_no_converted_value(self):
        losses = Run("dropped", ["--loss-list", "FILE"], lossy()).json()["losses"]
        [down] = self.at(losses, "SPDXRef-p2", "downloadLocation")
        self.assertEqual((down["kind"], down["action"], down["original"]), ("no-assertion", "dropped", "NOASSERTION"))
        self.assertNotIn("converted", down)

    def test_a_merged_list_keeps_the_whole_list(self):
        d = lossless()
        d["files"] = [{"SPDXID": "SPDXRef-f", "fileName": "./f", "licenseInfoInFiles": ["MIT", "Apache-2.0"],
                       "checksums": [{"algorithm": "SHA1", "checksumValue": "da39a3ee5e6b4b0d3255bfef95601890afd80709"}]}]
        losses = Run("merged", ["--loss-list", "FILE"], d).json()["losses"]
        [joined] = self.at(losses, "SPDXRef-f", "licenseInfoInFiles")
        self.assertEqual((joined["action"], joined["original"]), ("merged", ["MIT", "Apache-2.0"]))

    def test_converted_nodes_occur_in_the_output(self):
        def contained(a, b):
            listed = lambda k, v: k == "element" and set(v) <= set(b[k])
            return all(k in b and (contained(v, b[k]) if isinstance(v, dict) else v == b[k] or listed(k, v))
                       for k, v in a.items())
        for name, source in [("in-lossy", lossy()), ("in-yocto", str(ROOT / "examples" / "yocto-zlib" / "input.spdx.json"))]:
            run = Run(name, ["--loss-list", "FILE"], source)
            graph = {n.get("spdxId") or n.get("@id"): n for n in json.loads(run.output.read_text())["@graph"]}
            converted = [n for x in run.json()["losses"] for n in x.get("converted") or []]
            with self.subTest(name):
                self.assertTrue(converted)
                for n in converted:
                    self.assertTrue(contained(n, graph[n.get("spdxId") or n.get("@id")]), n)

    def test_an_entry_names_only_the_elements_that_its_rule_added(self):
        for x in Run("own-elements", ["--loss-list", "FILE"], lossy()).json()["losses"]:
            nodes = x.get("converted") or []
            own = {n["spdxId"] for n in nodes if "spdxId" in n}
            for n in nodes:
                self.assertLessEqual(set(n.get("element", [])), own, x["location"])

    def test_an_unread_member_of_a_list_is_located_at_its_element(self):
        related = dict(rel("SPDXRef-p1", "DEPENDS_ON", "SPDXRef-p2"), note=1)
        nested = dict(pkg("SPDXRef-p2"), checksums=[{"algorithm": "SHA1", "checksumValue": "a" * 40, "x": 1}])
        d = doc(packages=[dict(pkg(), extra=2), nested], relationships=[related], top=3)
        entries = [x for x in Run("unread-lists", ["--loss-list", "FILE"], d).json()["losses"] if x["kind"] == "unread-input"]
        self.assertEqual({(x["location"]["elementId"], x["location"]["field"], x["original"], x["restorable"])
                          for x in entries},
                         {(NS, "/top", 3, True), (f"{NS}#SPDXRef-p1", "/extra", 2, True),
                          (f"{NS}#SPDXRef-p2", "/checksums/0/x", 1, False), (relationship_iri(related), "/note", 1, True)})

    def test_an_unread_member_of_a_repeated_element_is_not_restorable(self):
        d = doc(packages=[dict(pkg(), extra=1), dict(pkg(), extra=2)])
        entries = Run("unread-repeated", ["--loss-list", "FILE"], d).json()["losses"]
        self.assertEqual([x["restorable"] for x in entries if x["location"]["field"] == "/extra"], [False, False])

    def repeated(self, name, source, direction="json"):
        entries = Run(name, ["--loss-list", "FILE"], source, direction).json()["losses"]
        return [(x["location"]["elementId"], x["location"]["field"], x["original"], x["action"], x["restorable"])
                for x in entries if x["kind"] == "repeated-identifier"]

    def test_each_later_element_with_the_same_identifier_is_a_loss(self):
        second = dict(pkg(), name="second", attributionTexts=["b"])
        file = {"SPDXID": "SPDXRef-p1", "fileName": "./f", "checksums": [{"algorithm": "SHA1", "checksumValue": "a" * 40}]}
        own = {"licenseId": "SPDXRef-DOCUMENT", "extractedText": "t"}
        d = doc(packages=[pkg(), pkg("SPDXRef-p2"), second, pkg()], files=[file], hasExtractedLicensingInfos=[own])
        iri = NS + "#SPDXRef-p1"
        self.assertEqual(self.repeated("repeated-elements", d),
                         [(iri, "", second, "merged", False), (iri, "", file, "merged", False),
                          (NS + "#SPDXRef-DOCUMENT", "", own, "merged", False)])

    def test_a_repeated_external_document_without_its_checksum_is_a_loss(self):
        checksum = {"algorithm": "SHA1", "checksumValue": "a" * 40}
        ref = lambda name, end="", **c: {"externalDocumentId": f"DocumentRef-{name}", "spdxDocument": f"https://e.org/{name}{end}", **c}
        refs = [ref("a"), ref("a", checksum=checksum), ref("a", "#"), ref("b"), ref("b"), ref("c", checksum=checksum),
                {"externalDocumentId": "DocumentRef-d", "spdxDocument": "https://e.org/c"}]
        self.assertEqual(self.repeated("repeated-refs", doc(packages=[pkg()], externalDocumentRefs=refs)),
                         [(NS, "/externalDocumentRefs/0", refs[0], "merged", False),
                          (NS, "/externalDocumentRefs/2", refs[2], "merged", False),
                          (NS, "/externalDocumentRefs/6", refs[6], "merged", False)])

    def test_a_repeated_identifier_of_a_tag_value_input_is_a_loss(self):
        path = WORK / "repeated-tv.spdx"
        path.write_text(f"SPDXVersion: SPDX-2.3\nSPDXID: SPDXRef-DOCUMENT\nDocumentName: t\nDocumentNamespace: {NS}\n"
                        "PackageName: a\nSPDXID: SPDXRef-p1\nPackageDownloadLocation: NONE\n"
                        "PackageName: b\nSPDXID: SPDXRef-p1\nPackageDownloadLocation: NONE\n")
        [(element, field, original, _, _)] = self.repeated("repeated-tv", str(path), "tv")
        self.assertEqual((element, field, original["name"]), (NS + "#SPDXRef-p1", "", "b"))

    def test_a_merged_entry_without_a_written_form_is_not_restorable(self):
        d = lossless()
        del d["documentDescribes"]
        losses = Run("merged-none", ["--loss-list", "FILE"], d).json()["losses"]
        [describes] = self.at(losses, "SPDXRef-DOCUMENT", "documentDescribes")
        self.assertEqual((describes["action"], describes["original"], describes["restorable"]), ("merged", None, False))
        self.assertNotIn("converted", describes)

    def test_entries_at_one_location_keep_the_input_order(self):
        d = lossless()
        rel = {"spdxElementId": "SPDXRef-p1", "relatedSpdxElement": "SPDXRef-DOCUMENT"}
        d["relationships"] += [dict(rel, relationshipType="ZZZ_TYPE"), dict(rel, relationshipType="AAA_TYPE"),
                               dict(rel, relationshipType="ZZZ_TYPE")]
        losses = Run("rel-order", ["--loss-list", "FILE"], d).json()["losses"]
        self.assertEqual([(x["original"]["relationshipType"], x["count"]) for x in losses if x["kind"] == "relationship-type"],
                         [("ZZZ_TYPE", 2), ("AAA_TYPE", 1)])

    def test_a_file_contributor_is_split_only_before_an_email_in_parentheses(self):
        forms = {"Bob (b@e.example)": ("Bob", "b@e.example"),
                 "Bob (Example Corp) (b@e.example)": ("Bob (Example Corp)", "b@e.example"),
                 "Bob  (b@e.example)": ("Bob ", "b@e.example"),
                 **{s: (s, None) for s in ["Bob (Example Corp)", "Bob <b@e.example>", "William (Bill) Metzenthen",
                                           "Bob ()", "Bob(b@e.example)", "(b@e.example)", " (b@e.example)",
                                           "Bob (b at e.example)", "Bob (b@e.example) "]}}
        for n, (string, want) in enumerate(forms.items()):
            with self.subTest(string):
                d = lossless()
                d["files"] = [{"SPDXID": "SPDXRef-f", "fileName": "./f", "fileContributors": [string],
                               "checksums": [{"algorithm": "SHA1", "checksumValue": "0" * 40}]}]
                r = Run(f"contributor-{n}", ["--loss-list", "FILE"], d)
                [person] = [x for x in json.loads(r.output.read_text())["@graph"] if x["type"] == "Person"]
                emails = [i["identifier"] for i in person.get("externalIdentifier", [])]
                self.assertEqual((person["name"], emails), (want[0], [want[1]] if want[1] else []))
                self.assertEqual([x for x in r.json()["losses"] if "fileContributors" in x["location"]["field"]], [])
                back = Run(f"contributor-back-{n}", ["--loss-list", "FILE"], str(r.output), direction="spdx3")
                self.assertEqual(json.loads(back.output.read_text())["files"][0]["fileContributors"], [string])
                self.assertEqual([x for x in back.json()["losses"] if x["kind"] == "unsupported-property"], [])

    def test_a_contributor_and_a_supplier_with_one_name_and_email_are_one_person(self):
        d = lossless()
        d["packages"][0]["supplier"] = "Person: Bob (b@e.example)"
        d["files"] = [{"SPDXID": "SPDXRef-f", "fileName": "./f", "fileContributors": ["Bob (b@e.example)"],
                       "checksums": [{"algorithm": "SHA1", "checksumValue": "0" * 40}]}]
        graph = json.loads(Run("contributor-supplier", [], d).output.read_text())["@graph"]
        [person] = [x for x in graph if x["type"] == "Person"]
        self.assertEqual({k for x in graph for k in ["suppliedBy", "originatedBy"] if person["spdxId"] in x.get(k, [])},
                         {"suppliedBy", "originatedBy"})

    def test_equal_losses_are_one_entry_with_their_number(self):
        d = lossless()
        d["packages"] = [pkg(f"SPDXRef-p{n}", downloadLocation="https://example.org/p") for n in range(5)]
        d["documentDescribes"] = [p["SPDXID"] for p in d["packages"]]
        d["relationships"] = []
        r = Run("counted", ["--loss-list", "FILE"], d)
        [entry] = [x for x in r.json()["losses"] if x["location"]["field"] == "documentDescribes"]
        self.assertEqual((entry["count"], entry["original"]), (5, d["documentDescribes"]))
        self.assertEqual(r.json()["summary"], {"total": 5, "byKind": {"relationship-source": 5}})
        report = json.loads((WORK / "counted.report.json").read_text())
        self.assertEqual([l["detail"] for l in report["losses"]], d["documentDescribes"])

    def test_a_tag_value_line_keeps_the_text_of_the_line(self):
        source = ROOT / "tests" / "convert" / "lossy.spdx"
        lines = source.read_text().split("\n")
        data = Run("tv-lines", ["--loss-list", "FILE"], str(source), direction="tv").json()
        self.assertEqual(data["from"], {"format": "SPDX", "version": "2.3", "serialization": "tag-value"})
        losses = data["losses"]
        at_lines = [x for x in losses if x["location"]["field"].startswith("line ")]
        self.assertTrue(at_lines)
        for x in at_lines:
            self.assertEqual(x["original"], lines[int(x["location"]["field"].split()[1]) - 1])
            self.assertFalse(x["restorable"])
        self.assertTrue(all("original" in x for x in losses))

    def test_losses_follow_the_input_and_sort_by_kind_at_one_location(self):
        losses = Run("order", ["--loss-list", "FILE"], lossy()).json()["losses"]
        packages = [(x["location"]["elementId"], x["location"]["field"], x["kind"]) for x in losses
                    if "SPDXRef-p" in x["location"]["elementId"]]
        self.assertEqual(packages[0][:2], (f"{NS}#SPDXRef-p2", "supplier"))
        sums = [k for e, f, k in packages if f == "checksums"]
        self.assertEqual(sums, ["spelling", "unknown-value"])

    def test_the_summary_counts_the_losses(self):
        data = Run("summary", ["--loss-list", "FILE"], lossy()).json()
        kinds = [x["kind"] for x in data["losses"] for _ in range(x["count"])]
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

    def test_fail_on_loss_exits_3_only_with_a_loss(self):
        self.assertEqual(Run("fail", ["--fail-on-loss"], lossy()).code, 3)
        self.assertEqual(Run("fail-none", ["--fail-on-loss", "--loss-list", "FILE"], lossless()).code, 0)

    def test_to_spdx2_direction_appends_the_reason_and_keeps_the_value_as_original(self):
        data = Run("back", ["--loss-list", "FILE"], direction="spdx3").json()
        element = [x for x in data["losses"] if x["kind"] == "unsupported-element"]
        self.assertTrue(element and all("no createdBy" in x["detail"] or "Detail: " in x["detail"] for x in element))


    def back_of(self, name, d):
        fwd = Run(name + "-fwd", [], d)
        return Run(name, ["--loss-list", "FILE", "--fail-on-loss"], str(fwd.output), direction="spdx3")

    def test_to_spdx2_synthesized_values_hold_the_written_value_and_do_not_count(self):
        r = self.back_of("synthesized", lossless())
        data, out = r.json(), json.loads(r.output.read_text())
        synthesized = [x for x in data["losses"] if x["action"] == "synthesized"]
        self.assertTrue(synthesized)
        for x in synthesized:
            loc = x["location"]
            owner = out if loc["elementId"] == out["SPDXID"] else next(p for p in out["packages"] if p["SPDXID"] == loc["elementId"])
            self.assertEqual((x["kind"], x["original"], x["converted"]), ("synthesized", None, owner[loc["field"]]))
        self.assertEqual(data["summary"], {"total": 0, "byKind": {"synthesized": len(synthesized)}})
        self.assertEqual((r.code, r.stderr), (0, ""))

    def input_nodes(self):
        return {n.get("spdxId") or n.get("@id"): n for n in json.loads(pathlib.Path(LOSSY3).read_text())["@graph"]}

    def test_to_spdx2_property_loss_keeps_the_property_of_the_input_node(self):
        nodes = self.input_nodes()
        losses = Run("back-prop", ["--loss-list", "FILE"], direction="spdx3").json()["losses"]
        props = [x for x in losses if x["kind"] == "unsupported-property" and "original" in x]
        self.assertTrue(props)
        for x in props:
            owner = next(n for n in x["original"] if x["location"]["field"] in n)
            value = owner[x["location"]["field"]]
            self.assertEqual(value, nodes[owner["spdxId"]][x["location"]["field"]])
            self.assertTrue(x["restorable"])

    def test_to_spdx2_dropped_element_keeps_the_whole_node(self):
        nodes = self.input_nodes()
        losses = Run("back-node", ["--loss-list", "FILE"], direction="spdx3").json()["losses"]
        dropped = [x for x in losses if x["kind"] == "unsupported-element" and "original" in x]
        self.assertTrue(dropped)
        for x in dropped:
            node = next(n for n in x["original"] if n.get("spdxId") == x["location"]["elementId"])
            expected = dict(nodes[x["location"]["elementId"]])
            info = nodes.get(expected["creationInfo"]) if isinstance(expected.get("creationInfo"), str) else None
            if info:
                expected["creationInfo"] = {k: v for k, v in info.items() if k != "@id"}
            self.assertEqual(node, expected)

    def test_to_spdx2_direction_follows_the_nodes_of_the_input(self):
        graph = json.loads(pathlib.Path(LOSSY3).read_text())["@graph"]
        ids = [n.get("spdxId") or n.get("@id") for n in graph]
        locations = [x["location"]["elementId"] for x in Run("back-order", ["--loss-list", "FILE"], direction="spdx3").json()["losses"]
                     if x["action"] != "synthesized"]
        seen = [loc for i, loc in enumerate(locations) if loc in ids and loc not in locations[:i]]
        self.assertGreater(len(seen), 2)
        self.assertEqual(seen, sorted(seen, key=ids.index))


class Schema(unittest.TestCase):
    def test_the_schema_file_is_what_oracle_prints(self):
        printed = subprocess.run([str(ORACLE), "loss-list-schema"], capture_output=True, text=True, check=True).stdout
        self.assertEqual(SCHEMA.read_text(encoding="utf-8"), printed)

    def test_every_written_file_satisfies_the_schema(self):
        schema = json.loads(SCHEMA.read_text())
        for name, run in [("s-lossy", Run("s-lossy", ["--loss-list", "FILE"], lossy())),
                          ("s-none", Run("s-none", ["--loss-list", "FILE"], lossless())),
                          ("s-example", Run("s-example", ["--loss-list", "FILE"],
                                            json.loads((ROOT / "examples" / "lossy" / "input.spdx.json").read_text()))),
                          ("s-back", Run("s-back", ["--loss-list", "FILE"], direction="spdx3"))]:
            with self.subTest(name):
                self.assertEqual(subset_violations(run.json(), schema), [])

    def test_the_schema_rejects_an_action_that_the_kind_does_not_take(self):
        schema = json.loads(SCHEMA.read_text())
        data = Run("s-bad", ["--loss-list", "FILE"], lossy()).json()
        entry = next(x for x in data["losses"] if x["kind"] == "spelling")
        entry["action"] = "merged"
        self.assertNotEqual(subset_violations(data, schema), [])
        entry["action"], entry["converted"] = "dropped", entry["converted"]
        self.assertNotEqual(subset_violations(data, schema), [])


if __name__ == "__main__":
    unittest.main()
