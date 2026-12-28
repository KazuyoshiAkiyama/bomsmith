#!/usr/bin/env python3
"""Check R9 of docs/development/p1/e4-contract.md: an SPDX 2.3 JSON document is valid against the official schema.

  check_spdx2_schema.py DOCUMENT.spdx.json [--report REPORT.json]

The schema is schemas/spdx-schema.json of https://github.com/spdx/spdx-spec at commit
aadf3b0b8dbbabdb4d880b0fc714255fea436ff7 (tag v2.3). It is downloaded into target/ and its SHA-256 is
compared on every run. The three waivers are in section 5 of the contract.

Prints one line per violation (JSON Pointer, tab, message), one line per waived result
(`waived`, tab, JSON Pointer, tab, reason), then `violations=<n>\\twaived=<m>`.
Exit 0: no violation. Exit 1: a violation. Exit 2: the check could not run.
"""

import argparse
import hashlib
import http.client
import json
import sys
import time
import urllib.request
from typing import NamedTuple
from pathlib import Path

COMMIT = "aadf3b0b8dbbabdb4d880b0fc714255fea436ff7"
URL = f"https://raw.githubusercontent.com/spdx/spdx-spec/{COMMIT}/schemas/spdx-schema.json"
SHA256 = "239208b7ac287b3cf5d9a9af23f9d69863971102a5e1587a27a398b43490b89b"
PAUSES = (2, 10, 30)
DEFAULT_SCHEMA = Path(__file__).resolve().parent.parent / "target" / "spdx-schema-2.3.json"

ANNOTATIONS = {"description", "title", "$schema", "$id"}
KEYWORDS = ANNOTATIONS | {"type", "properties", "required", "additionalProperties", "enum", "items", "minItems"}
TYPES = {"object", "array", "string", "integer", "boolean"}

REASON_PURPOSE = "primaryPackagePurpose OPERATING-SYSTEM: the schema lists OPERATING_SYSTEM, clause 7.24 writes OPERATING-SYSTEM"
REASON_SNIPPET = "snippet without name: the schema requires it, clause 9.9 gives it cardinality 0..1"
REASON_CHECKSUM = "external document reference without checksum: the report declares spdx3-to-spdx2/external-document-checksum"


class Failed(Exception):
    pass


class Violation(NamedTuple):
    path: tuple
    rule: str
    message: str
    required_property: str | None = None


def pointer(path):
    return "".join("/" + str(p).replace("~", "~0").replace("/", "~1") for p in path)


def load_json(path, what):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise Failed(f"cannot read {what} {path}: {e}")


def download():
    for pause in (*PAUSES, None):
        try:
            with urllib.request.urlopen(URL, timeout=60) as r:
                return r.read()
        except (OSError, http.client.HTTPException) as e:
            print(f"check_spdx2_schema: {URL}: {e}", file=sys.stderr)
            if pause is None:
                raise Failed(f"cannot download the SPDX 2.3 schema in {len(PAUSES) + 1} attempts")
        time.sleep(pause)


def load_schema(path, expected_sha, downloadable):
    if not path.exists():
        if not downloadable:
            raise Failed(f"schema file {path} does not exist")
        data = download()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        except OSError as e:
            raise Failed(f"cannot write the SPDX 2.3 schema: {e}")
    data = path.read_bytes()
    got = hashlib.sha256(data).hexdigest()
    if got != expected_sha:
        raise Failed(f"schema {path} has SHA-256 {got}, expected {expected_sha}")
    return json.loads(data.decode("utf-8"))


def check_keywords(schema, where=""):
    if not isinstance(schema, dict):
        raise Failed(f"schema {where or '/'} is not an object")
    for k, v in schema.items():
        if k not in KEYWORDS:
            raise Failed(f"schema keyword {k!r} at {where or '/'} is not implemented")
        if k == "type" and v not in TYPES:
            raise Failed(f"schema type {v!r} at {where or '/'} is not implemented")
        if k == "additionalProperties" and v is not False:
            raise Failed(f"schema additionalProperties other than false at {where or '/'} is not implemented")
        if k == "properties":
            for name, sub in v.items():
                check_keywords(sub, f"{where}/properties/{name}")
        elif k == "items":
            check_keywords(v, f"{where}/items")


def has_type(value, t):
    if t == "object":
        return isinstance(value, dict)
    if t == "array":
        return isinstance(value, list)
    if t == "string":
        return isinstance(value, str)
    if t == "boolean":
        return isinstance(value, bool)
    return isinstance(value, int) and not isinstance(value, bool)


def validate(schema, value, path, out):
    t = schema.get("type")
    if t is not None and not has_type(value, t):
        out.append(Violation(path, "type", f"expected {t}"))
        return
    if "enum" in schema and value not in schema["enum"]:
        out.append(Violation(path, "enum", f"{json.dumps(value)} is not in the enumeration"))
    if isinstance(value, dict):
        props = schema.get("properties", {})
        for name in schema.get("required", []):
            if name not in value:
                out.append(Violation(path, "required", f"missing required property {name!r}", name))
        if schema.get("additionalProperties") is False:
            for name in value:
                if name not in props:
                    out.append(Violation(path + (name,), "extra", f"property {name!r} is not allowed"))
        for name, sub in props.items():
            if name in value:
                validate(sub, value[name], path + (name,), out)
    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            out.append(Violation(path, "minItems", f"fewer than {schema['minItems']} items"))
        if "items" in schema:
            for i, item in enumerate(value):
                validate(schema["items"], item, path + (i,), out)


def lookup(doc, path):
    for p in path:
        doc = doc[p]
    return doc


def checksum_losses(report):
    if report is None:
        return []
    return [
        l.get("detail", "")
        for l in report.get("losses", [])
        if l.get("pattern") == "spdx3-to-spdx2/external-document-checksum"
    ]


def waiver(doc, violation, value_losses):
    path = violation.path
    if violation.rule == "enum" and path[-1:] == ("primaryPackagePurpose",) and lookup(doc, path) == "OPERATING-SYSTEM":
        return REASON_PURPOSE
    if violation.rule == "required" and violation.required_property == "name" and len(path) == 2 and path[0] == "snippets":
        return REASON_SNIPPET
    if violation.rule == "required" and violation.required_property == "checksum" and len(path) == 2 and path[0] == "externalDocumentRefs":
        ref_id = lookup(doc, path).get("externalDocumentId")
        if isinstance(ref_id, str) and any(d.split(" ")[0] == ref_id for d in value_losses):
            return REASON_CHECKSUM
    return None


def run(args):
    schema = load_schema(Path(args.schema), args.expect_sha256, args.schema == str(DEFAULT_SCHEMA))
    check_keywords(schema)
    doc = load_json(args.document, "document")
    report = load_json(args.report, "report") if args.report else None
    found = []
    validate(schema, doc, (), found)
    losses = checksum_losses(report)
    violations, waived = [], []
    for violation in found:
        reason = waiver(doc, violation, losses)
        if reason:
            waived.append(f"waived\t{pointer(violation.path)}\t{reason}")
        else:
            violations.append(f"{pointer(violation.path)}\t{violation.message}")
    for line in violations + waived:
        print(line)
    print(f"violations={len(violations)}\twaived={len(waived)}")
    return 1 if violations else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("document")
    ap.add_argument("--report")
    ap.add_argument("--schema", default=str(DEFAULT_SCHEMA), help="schema file, for tests")
    ap.add_argument("--expect-sha256", default=SHA256, help="hash of the schema file, for tests")
    args = ap.parse_args()
    try:
        return run(args)
    except Failed as e:
        print(f"check_spdx2_schema: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
