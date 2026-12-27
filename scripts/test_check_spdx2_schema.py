#!/usr/bin/env python3
"""Tests of scripts/check_spdx2_schema.py. Usage: python3 scripts/test_check_spdx2_schema.py"""

import contextlib
import hashlib
import http.server
import io
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import check_spdx2_schema

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_spdx2_schema.py"
SCHEMA = ROOT / "target" / "spdx-schema-2.3.json"
(ROOT / "target").mkdir(exist_ok=True)


def document(**extra):
    doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "doc",
        "documentNamespace": "https://example.com/doc",
        "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: t"]},
        "packages": [{"SPDXID": "SPDXRef-P", "name": "p", "downloadLocation": "NOASSERTION"}],
        "relationships": [
            {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-P"}
        ],
    }
    doc.update(extra)
    return doc


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=ROOT / "target")
        self.dir = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def run_check(self, doc, report=None, *extra):
        path = self.dir / "doc.spdx.json"
        path.write_text(json.dumps(doc))
        cmd = [sys.executable, str(SCRIPT), str(path)]
        if report is not None:
            rpath = self.dir / "report.json"
            rpath.write_text(json.dumps(report))
            cmd += ["--report", str(rpath)]
        r = subprocess.run(cmd + list(extra), capture_output=True, text=True)
        return r.returncode, r.stdout.splitlines(), r.stderr

    def test_valid(self):
        code, out, _ = self.run_check(document())
        self.assertEqual((code, out), (0, ["violations=0\twaived=0"]))

    def test_package_without_name(self):
        doc = document()
        del doc["packages"][0]["name"]
        code, out, _ = self.run_check(doc)
        self.assertEqual(code, 1)
        self.assertEqual(len(out), 2)
        self.assertTrue(out[0].startswith("/packages/0\t"))
        self.assertEqual(out[1], "violations=1\twaived=0")

    def test_unknown_property(self):
        doc = document()
        doc["packages"][0]["x"] = 1
        code, out, _ = self.run_check(doc)
        self.assertEqual(code, 1)
        self.assertEqual(len(out), 2)
        self.assertTrue(out[0].startswith("/packages/0/x\t"))
        self.assertEqual(out[1], "violations=1\twaived=0")

    def test_value_of_the_wrong_type(self):
        doc = document()
        doc["packages"][0]["filesAnalyzed"] = "false"
        code, out, _ = self.run_check(doc)
        self.assertEqual(code, 1)
        self.assertEqual(len(out), 2)
        self.assertTrue(out[0].startswith("/packages/0/filesAnalyzed\t"))
        self.assertEqual(out[1], "violations=1\twaived=0")

    def test_value_of_the_right_type(self):
        doc = document()
        doc["packages"][0]["filesAnalyzed"] = False
        self.assertEqual(self.run_check(doc)[:2], (0, ["violations=0\twaived=0"]))

    def test_empty_array_that_needs_a_member(self):
        doc = document()
        doc["creationInfo"]["creators"] = []
        code, out, _ = self.run_check(doc)
        self.assertEqual(code, 1)
        self.assertEqual(len(out), 2)
        self.assertTrue(out[0].startswith("/creationInfo/creators\t"))
        self.assertEqual(out[1], "violations=1\twaived=0")

    def test_relationship_type_outside_enumeration(self):
        doc = document()
        doc["relationships"][0]["relationshipType"] = "FROBNICATES"
        code, out, _ = self.run_check(doc)
        self.assertEqual(code, 1)
        self.assertTrue(out[0].startswith("/relationships/0/relationshipType\t"))
        self.assertEqual(out[-1], "violations=1\twaived=0")

    def test_waiver_operating_system(self):
        doc = document()
        doc["packages"][0]["primaryPackagePurpose"] = "OPERATING-SYSTEM"
        code, out, _ = self.run_check(doc)
        self.assertEqual(code, 0)
        self.assertEqual(len(out), 2)
        self.assertTrue(out[0].startswith("waived\t/packages/0/primaryPackagePurpose\t"))
        self.assertEqual(out[1], "violations=0\twaived=1")

    def test_waiver_snippet_without_name(self):
        snippet = {"SPDXID": "SPDXRef-S", "snippetFromFile": "SPDXRef-F", "ranges": [{"startPointer": {"reference": "SPDXRef-F", "offset": 1}, "endPointer": {"reference": "SPDXRef-F", "offset": 2}}]}
        code, out, _ = self.run_check(document(snippets=[snippet]))
        self.assertEqual(code, 0)
        self.assertTrue(out[0].startswith("waived\t/snippets/0\t"))
        self.assertEqual(out[-1], "violations=0\twaived=1")

    def ref_document(self):
        ref = {"externalDocumentId": "DocumentRef-a", "spdxDocument": "https://example.com/a"}
        return document(externalDocumentRefs=[ref])

    def test_waiver_external_document_checksum(self):
        report = {"losses": [{"pattern": "spdx3-to-spdx2/external-document-checksum", "detail": "DocumentRef-a https://example.com/a"}]}
        code, out, _ = self.run_check(self.ref_document(), report)
        self.assertEqual(code, 0)
        self.assertTrue(out[0].startswith("waived\t/externalDocumentRefs/0\t"))
        self.assertEqual(out[-1], "violations=0\twaived=1")

    def test_external_document_checksum_without_report(self):
        code, out, _ = self.run_check(self.ref_document())
        self.assertEqual(code, 1)
        self.assertTrue(out[0].startswith("/externalDocumentRefs/0\t"))
        self.assertEqual(out[-1], "violations=1\twaived=0")

    def test_external_document_checksum_report_for_another_reference(self):
        report = {"losses": [{"pattern": "spdx3-to-spdx2/external-document-checksum", "detail": "DocumentRef-b"}]}
        code, out, _ = self.run_check(self.ref_document(), report)
        self.assertEqual((code, out[-1]), (1, "violations=1\twaived=0"))

    def test_external_document_checksum_report_for_a_longer_name(self):
        report = {"losses": [{"pattern": "spdx3-to-spdx2/external-document-checksum", "detail": "DocumentRef-ab https://example.com/ab"}]}
        code, out, _ = self.run_check(self.ref_document(), report)
        self.assertEqual((code, out[-1]), (1, "violations=1\twaived=0"))

    def test_wrong_schema_hash(self):
        bad = self.dir / "schema.json"
        bad.write_text(SCHEMA.read_text() + " ")
        code, out, err = self.run_check(document(), None, "--schema", str(bad))
        self.assertEqual((code, out), (2, []))
        self.assertIn("SHA-256", err)

    def test_unknown_keyword(self):
        schema = json.loads(SCHEMA.read_text())
        schema["properties"]["name"]["pattern"] = "^x$"
        bad = self.dir / "schema.json"
        text = json.dumps(schema)
        bad.write_text(text)
        sha = hashlib.sha256(text.encode()).hexdigest()
        code, out, err = self.run_check(document(), None, "--schema", str(bad), "--expect-sha256", sha)
        self.assertEqual((code, out), (2, []))
        self.assertIn("'pattern'", err)


class Download(unittest.TestCase):
    def download_after(self, failures):
        requests = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                fails = len(requests) <= failures
                self.send_response(503 if fails and len(requests) == 1 else 200)
                self.send_header("Content-Length", "6")
                self.end_headers()
                self.wfile.write(b"sch" if fails else b"schema")

            def log_message(self, *_):
                pass

        with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            url = f"http://127.0.0.1:{server.server_port}/"
            with (mock.patch.multiple(check_spdx2_schema, URL=url, PAUSES=(0, 0, 0)),
                  contextlib.redirect_stderr(io.StringIO())):
                try:
                    return check_spdx2_schema.download(), len(requests)
                except check_spdx2_schema.Failed as e:
                    return str(e), len(requests)
                finally:
                    server.shutdown()

    def test_an_error_and_a_cut_answer_are_tried_again(self):
        self.assertEqual(self.download_after(2), (b"schema", 3))

    def test_a_schema_that_cannot_be_written_ends_the_check(self):
        with (tempfile.NamedTemporaryFile() as file, mock.patch.object(check_spdx2_schema, "download", return_value=b"")):
            with self.assertRaisesRegex(check_spdx2_schema.Failed, "cannot write"):
                check_spdx2_schema.load_schema(Path(file.name) / "schema.json", "", True)

    def test_the_fourth_failure_ends_the_check(self):
        message, count = self.download_after(9)
        self.assertEqual((message, count), ("cannot download the SPDX 2.3 schema in 4 attempts", 4))


if __name__ == "__main__":
    unittest.main()
