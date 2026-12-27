#!/usr/bin/env python3
import json
import subprocess
import unittest

from binary import BOMSMITH, ROOT

CONTEXT = str(ROOT / "spec-sources/spdx-context.jsonld")
WORK = ROOT / "target/limits-tests"
NS = "https://e.org/t"
LEVELS_AROUND_A_FIELD = 3


def spdx3(fields, **document):
    return json.dumps({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", **document, "@graph": [
        {"type": "software_Package", "spdxId": NS + "#p", **fields}]})


def spdx2(fields, **document):
    return json.dumps({"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": "t",
                       "documentNamespace": NS, "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: t"]},
                       "packages": [{"SPDXID": "SPDXRef-p", "name": "p", "downloadLocation": "NOASSERTION", **fields}], **document})


def nested(levels):
    value = "x"
    for i in range(levels):
        value = {"a": value} if i % 2 else [value]
    return value


class Limits(unittest.TestCase):
    def convert(self, direction, text):
        WORK.mkdir(parents=True, exist_ok=True)
        source, out, report = (WORK / f"{direction}.{x}" for x in ("in", "out", "report"))
        source.write_text(text, encoding="utf-8")
        for p in (out, report):
            p.unlink(missing_ok=True)
        p = subprocess.run([str(BOMSMITH), "convert", direction, CONTEXT, str(source), str(out), str(report)],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual((out.exists(), report.exists()), (p.returncode == 0,) * 2, p.stderr)
        return p.returncode, p.stderr

    def assertLimit(self, direction, accepted, refused, message):
        code, stderr = self.convert(direction, accepted)
        self.assertEqual(code, 0, stderr[:300])
        code, stderr = self.convert(direction, refused)
        self.assertEqual(code, 2)
        self.assertIn(message, stderr)

    def test_json(self):
        cases = {
            "levels": ("64 levels", lambda n: {"zz": nested(64 - LEVELS_AROUND_A_FIELD + n)}),
            "string": ("/zz: more than 4194304 bytes in a string", lambda n: {"zz": "é" * (2 * 1024 * 1024) + "a" * n}),
            "name": ("1024 bytes in a property name", lambda n: {"z" * (1024 + n): "x"}),
        }
        for direction, make, own in (("spdx3", spdx3, 2), ("json", spdx2, 3)):
            for name, (message, fields) in cases.items():
                with self.subTest(name, direction=direction):
                    self.assertLimit(direction, make(fields(0)), make(fields(1)), message)
            with self.subTest("number", direction=direction):
                number = lambda n: make({"zz": "N"}).replace('"N"', "-1." + "2" * (61 + n) if direction == "spdx3" else "-" + "1" * (63 + n))
                self.assertLimit(direction, number(0), number(1), "64 characters in a number")
            with self.subTest("properties", direction=direction):
                many = lambda n: make({f"z{i}": "x" for i in range(256 - own + n)})
                self.assertLimit(direction, many(0), many(1), "256 properties in an object")
            with self.subTest("names", direction=direction):
                used = len(set(self.names(json.loads(make({"zz": []})))))
                many = lambda n: make({"zz": [{f"z{i}": "x" for i in range(k, min(k + 200, 4096 - used + n))}
                                              for k in range(0, 4096 - used + n, 200)]})
                self.assertLimit(direction, many(0), many(1), "4096 different property names")

    def names(self, value):
        if isinstance(value, dict):
            for k, v in value.items():
                yield k
                yield from self.names(v)
        elif isinstance(value, list):
            for v in value:
                yield from self.names(v)

    def test_many_properties_in_reverse_order_are_refused_in_time(self):
        entries = ",".join(f'"k{i:07}":1' for i in range(600_000, 0, -1))
        code, message = self.convert("json", "{" + entries + "}")
        self.assertEqual(code, 2, message)

    def test_an_exponent_counts_in_a_number(self):
        for exponent in ("e+5", "E+5", "e05"):
            with self.subTest(exponent):
                number = lambda n: spdx3({"zz": "N"}).replace('"N"', "1." + "2" * (59 + n) + exponent)
                self.assertLimit("spdx3", number(0), number(1), "64 characters in a number")

    def test_the_exponent_of_a_number_is_expanded(self):
        for text in ("1e{}", "1E+{}"):
            for direction, make in (("spdx3", spdx3), ("json", spdx2)):
                number = lambda n: make({"zz": "N"}).replace('"N"', text.format(63 + n))
                self.assertLimit(direction, number(0), number(1), "64 characters in a number without its exponent")
        bom = lambda n: json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "zz": "N"}).replace('"N"', f"1.5e{63 + n}")
        self.assertLimit("cdx", bom(0), bom(1), "64 characters in a number without its exponent")
        for text, places in (("1e-{}", 62), ("-1e-{}", 61), ("1.5e-{}", 61), ("120e-{}", 62)):
            number = lambda n: spdx3({"zz": "N"}).replace('"N"', text.format(places + n))
            self.assertLimit("spdx3", number(0), number(1), "64 characters in a number without its exponent")

    def test_types(self):
        for name in ("type", "@type"):
            many = lambda n: ["software_Package"] + ["https://e.org/T"] * (99 + n)
            places = {"/@graph/0": lambda n: spdx3({name: many(n)}),
                      "/@graph/0/zz/0": lambda n: spdx3({"zz": [{name: many(n)}]})}
            for place, make in places.items():
                with self.subTest(name, place=place):
                    self.assertLimit("spdx3", make(0), make(1), f"{place}/{name}: more than 100 items in a list of types")

    def test_the_limit_of_types_counts_each_list_alone(self):
        types = ["software_Package"] + ["https://e.org/T"] * 99
        for name, fields in {"both names": {"type": types, "@type": types},
                             "a list below a type": {"type": ["software_Package", types + ["x"]]},
                             "another list": {"zz": types * 2}}.items():
            with self.subTest(name):
                code, stderr = self.convert("spdx3", spdx3(fields))
                self.assertEqual(code, 0, stderr[:300])

    def test_identifiers(self):
        iri = lambda n: "https://e.org/" + "i" * (32768 - 14 + n)
        self.assertLimit("spdx3", spdx3({"spdxId": iri(0)}), spdx3({"spdxId": iri(1)}), "/@graph/0/spdxId: more than 32768 bytes in an identifier")
        self.assertLimit("json", spdx2({}, documentNamespace=iri(0)), spdx2({}, documentNamespace=iri(1)), "/documentNamespace: more than 32768")
        blank = lambda n: spdx3({"zz": {"@id": "_:" + "b" * (32766 + n), "type": "Foo"}})
        self.assertLimit("spdx3", blank(0), blank(1), "/@graph/0/zz/@id: more than 32768 bytes in an identifier")
        name = lambda n: "SPDXRef-" + "i" * (32760 + n)
        self.assertLimit("json", spdx2({"SPDXID": name(0)}), spdx2({"SPDXID": name(1)}), "/packages/0/SPDXID: more than 32768")

    def test_cyclonedx(self):
        bom = lambda **fields: json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", **fields})
        ref = lambda n: bom(components=[{"type": "file", "name": "f", "bom-ref": "i" * (32768 + n)}])
        self.assertLimit("cdx", ref(0), ref(1), "/components/0/bom-ref: more than 32768 bytes in an identifier")
        serial = lambda n: bom(serialNumber="urn:uuid:" + "0" * (32759 + n))
        self.assertLimit("cdx", serial(0), serial(1), "/serialNumber: more than 32768 bytes in an identifier")

    def test_an_escape_counts_as_the_character_that_it_stands_for(self):
        text = spdx3({"zz": "HERE"}).replace("HERE", "\\u0061" * (4 * 1024 * 1024 // 6 + 10))
        self.assertEqual(self.convert("spdx3", text)[0], 0)
        brackets = json.dumps('\\"' + "[{" * 100 + "1" * 100)
        self.assertEqual(self.convert("spdx3", spdx3({"zz": "HERE"}).replace('"HERE"', brackets))[0], 0)

    def test_tag_value(self):
        header = ("SPDXVersion: SPDX-2.3\nDataLicense: CC0-1.0\nSPDXID: SPDXRef-DOCUMENT\nDocumentName: t\n"
                  f"DocumentNamespace: {NS}\nCreator: Tool: t\nCreated: 2026-01-01T00:00:00Z\n")
        elements = {
            "packages": "PackageName: p\nSPDXID: {}\nPackageDownloadLocation: NOASSERTION\n",
            "files": "FileName: ./f\nSPDXID: {}\n",
            "snippets": "SnippetSPDXID: {}\nSnippetFromFileSPDXID: SPDXRef-f\nSnippetByteRange: 1:2\n",
        }
        for name, element in elements.items():
            with self.subTest(name):
                text = lambda n: header + element.format("SPDXRef-" + "i" * (32760 + n))
                self.assertLimit("tv", text(0), text(1), f"/{name}/0/SPDXID: more than 32768 bytes in an identifier")

    def test_a_tag_value_line_that_is_not_read(self):
        head = f"SPDXVersion: SPDX-2.3\nSPDXID: SPDXRef-DOCUMENT\nDocumentName: t\nDocumentNamespace: {NS}\n"
        cases = {
            "unknown-tag": lambda size: "Zz: " + "a" * (size - 4),
            "no-tag": lambda size: "a" * size,
            "open-text": lambda size: "Zz: <text>" + "\n" * (size - 10),
            "text-after-the-end": lambda size: "DocumentComment: <text>x</text>" + "a" * (size - 31),
            "end-of-text-in-the-tag": lambda size: "</text>: <text>\n" + "a" * (size - 16),
        }
        for name, line in cases.items():
            with self.subTest(name):
                self.assertLimit("tv", head + line(4 * 1024 * 1024), head + line(4 * 1024 * 1024 + 1),
                                 "line 5: more than 4194304 bytes in a string")

    def test_a_byte_order_mark_is_not_a_part_of_the_value(self):
        line = lambda n: "\ufeffZz: " + "a" * (4 * 1024 * 1024 - 4 + n) + "\nSPDXID: SPDXRef-DOCUMENT\n"
        self.assertLimit("tv", line(0), line(1), "line 1: more than 4194304 bytes in a string")

    def test_a_number_of_a_snippet_range(self):
        for tag in ("SnippetByteRange", "SnippetLineRange"):
            with self.subTest(tag):
                text = lambda digits: ("SPDXID: SPDXRef-DOCUMENT\nFileName: ./f\nSPDXID: SPDXRef-f\n"
                                       f"SnippetSPDXID: SPDXRef-s\nSnippetFromFileSPDXID: SPDXRef-f\n{tag}: 1:{digits}\n")
                self.assertLimit("tv", text("0" * 63 + "2"), text("0" * 64 + "2"), "line 6: more than 64 characters in a number")
                self.assertIn("64 characters", self.convert("tv", text("2_" * 1_000_000 + "2"))[1])

    def test_a_text_that_would_stop_the_parser(self):
        self.assertIn("64 levels", self.convert("spdx3", "[" * 5_000_000)[1])
        self.assertIn("64 characters", self.convert("json", "1" * 5_000_000)[1])

    def test_restore(self):
        for direction, make in (("spdx3", spdx3), ("json", spdx2)):
            with self.subTest(direction):
                self.assertEqual(self.convert(direction, make({"zz": "x"}))[0], 0)
                source, out, losses, restored, report = (WORK / f"{direction}.{x}" for x in ("in", "out", "losses", "restored", "r2"))
                subprocess.run([str(BOMSMITH), "convert", direction, CONTEXT, str(source), str(out), str(WORK / "r"),
                                "--loss-list", str(losses)], capture_output=True, check=True)
                command = [str(BOMSMITH), "restore", CONTEXT, str(out), str(losses), str(restored), str(report)]
                self.assertEqual(subprocess.run(command, capture_output=True).returncode, 0)
                restored.unlink()
                out.write_text(out.read_text().replace('"name":', '"zz": ' + json.dumps(nested(64)) + ', "name":', 1))
                p = subprocess.run(command, capture_output=True, text=True)
                self.assertEqual((p.returncode, "64 levels" in p.stderr, restored.exists()), (2, True, False), p.stderr)

    def test_the_loss_list_of_an_input_with_long_licenses_restores_it(self):
        info = {"type": "CreationInfo", "@id": "_:c", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z", "createdBy": ["https://e.org/x#a"]}
        element = lambda kind, name, /, **more: {"type": kind, "spdxId": f"https://e.org/x#{name}", "creationInfo": "_:c", **more}
        for direction, expressions in (("spdx3", ["LicenseRef-" + "a" * 40_000]), ("spdx3-to-cdx", [letter * (3 << 20) for letter in "bcd"])):
            with self.subTest(direction):
                licenses = [element("simplelicensing_LicenseExpression", f"l{i}", simplelicensing_licenseExpression=expression)
                            for i, expression in enumerate(expressions)]
                source, out, losses, restored, report = (WORK / f"long.{x}" for x in ("in", "out", "losses", "restored", "r2"))
                WORK.mkdir(parents=True, exist_ok=True)
                source.write_text(json.dumps({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
                    info, element("Person", "a", name="A"), element("software_Package", "p", name="p"), *licenses,
                    element("SpdxDocument", "d", name="d", rootElement=["https://e.org/x#p"]),
                    element("Relationship", "r", relationshipType="hasDeclaredLicense",
                            **{"from": "https://e.org/x#p", "to": [x["spdxId"] for x in licenses]})]}))
                for command in (["convert", direction, CONTEXT, source, out, WORK / "r", "--loss-list", losses],
                                ["restore", CONTEXT, out, losses, restored, report]):
                    p = subprocess.run([str(BOMSMITH), *map(str, command)], capture_output=True, text=True)
                    self.assertEqual(p.returncode, 0, p.stderr[:300])
                self.assertIn("givesInputBack=true", p.stdout)

    def test_the_names_and_the_long_strings_of_a_loss_list(self):
        source, out, losses, restored, report = (WORK / f"names.{x}" for x in ("in", "out", "losses", "restored", "r2"))
        WORK.mkdir(parents=True, exist_ok=True)
        source.write_text(spdx2({"homepage": "www.example.org"}))
        names = lambda count: [{f"n{i}-{j}": 1 for j in range(250)} for i in range(count // 250)]
        subprocess.run([str(BOMSMITH), "convert", "json", CONTEXT, str(source), str(out), str(WORK / "r"), "--loss-list", str(losses)],
                       capture_output=True, check=True)
        written = json.loads(losses.read_text())
        entry = next(e for e in written["losses"] if e.get("original") == "www.example.org")
        for original, code in (("x" * (9 << 20), 0), (names(8000), 0), (names(8500), 2)):
            entry["original"] = original
            losses.write_text(json.dumps(written))
            p = subprocess.run([str(BOMSMITH), "restore", CONTEXT, str(out), str(losses), str(restored), str(report)], capture_output=True, text=True)
            self.assertEqual(p.returncode, code, p.stderr[:300])


if __name__ == "__main__":
    unittest.main()
