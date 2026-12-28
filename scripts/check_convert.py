#!/usr/bin/env python3
"""Checks C9 and C10 of docs/development/p1/e3-contract.md for the SPDX 2.3 to SPDX 3.0.1 conversion.

  losses REPORT.json EXPECTED.tsv             C9: the losses of the report, each with its count and detail
  expect INPUT.spdx.json OUTPUT.json REPORT.json EXPECT.tsv
                                              C10: every row holds, and every input field has a row
  predict OUTPUT.json                         C10: recompute the generated IRIs of the output

Report format: docs/conversion-rules.md section 8. Hash and IRI rules: section 1 of the same page.
Each subcommand exits 0 or 1.
"""

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import NamedTuple

TERMS = "https://spdx.org/rdf/3.0.1/terms/"
NAMED = {
    "NoneElement": TERMS + "Core/NoneElement",
    "NoAssertionElement": TERMS + "Core/NoAssertionElement",
    "expandedlicensing_NoneLicense": TERMS + "ExpandedLicensing/NoneLicense",
    "expandedlicensing_NoAssertionLicense": TERMS + "ExpandedLicensing/NoAssertionLicense",
}
DOCUMENT_STRUCTURE_KEYS = {"creationInfo", "hasExtractedLicensingInfos", "packages", "files", "snippets", "relationships"}


class Failed(Exception):
    pass


def load_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise Failed(f"cannot read {path}: {e}")


def load_tsv(path):
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as e:
        raise Failed(f"cannot read {path}: {e}")
    return [line.split("\t") for line in text.splitlines() if line.strip() and not line.startswith("#")]


def location_string(loc):
    kind = loc.get("kind")
    if kind == "document":
        return f"document:{loc['field']}"
    if kind in ("package", "file", "snippet", "license"):
        return f"{kind}:{loc['id']}:{loc['field']}"
    if kind == "relationship":
        return f"relationship:{loc['spdxElementId']} {loc['relationshipType']} {loc['relatedSpdxElement']}"
    if kind == "input-path":
        return f"input-path:{loc['path']}"
    if kind == "input-line":
        return f"input-line:{loc['line']}"
    if kind == "input":
        return "input"
    if kind == "structure":
        return "structure"
    raise Failed(f"report has a location of unknown kind: {loc!r}")


def report_losses(report):
    if not isinstance(report, dict) or not isinstance(report.get("losses"), list):
        raise Failed("the report has no `losses` list")
    return [(l["pattern"], location_string(l["location"]), l["detail"]) for l in report["losses"]]


def input_locations(doc):
    locs = []
    for key, value in doc.items():
        if key == "creationInfo" and isinstance(value, dict):
            locs += [f"document:creationInfo/{k}" for k in value]
        elif key not in DOCUMENT_STRUCTURE_KEYS:
            locs.append(f"document:{key}")
    for lic in doc.get("hasExtractedLicensingInfos", []):
        locs += [f"license:{lic.get('licenseId', '?')}:{k}" for k in lic]
    for kind, key in (("package", "packages"), ("file", "files"), ("snippet", "snippets")):
        for item in doc.get(key, []):
            locs += [f"{kind}:{item.get('SPDXID', '?')}:{k}" for k in item]
    for r in doc.get("relationships", []):
        locs.append(
            f"relationship:{r.get('spdxElementId')} {r.get('relationshipType')} {r.get('relatedSpdxElement')}"
        )
    return locs


def cmd_losses(args):
    got = Counter(report_losses(load_json(args.report)))
    rows = load_tsv(args.expected)
    bad = [r for r in rows if len(r) != 3]
    if bad:
        raise Failed(f"{args.expected}: rows without exactly 3 columns: {bad[:3]}")
    want = Counter(tuple(r) for r in rows)
    extra, missing = sorted((got - want).elements()), sorted((want - got).elements())
    for row in extra:
        print("only in the report: " + "\t".join(row))
    for row in missing:
        print(f"only in {args.expected}: " + "\t".join(row))
    print(f"{sum(got.values())} losses in the report, {sum(want.values())} in the expected file")
    return not extra and not missing


class Graph:
    def __init__(self, out):
        if not isinstance(out, dict) or not isinstance(out.get("@graph"), list):
            raise Failed("the output has no `@graph` list")
        self.nodes = []
        self.by_id = {}
        self.strings = set()
        self._walk(out["@graph"])

    def _walk(self, v):
        if isinstance(v, dict):
            self.nodes.append(v)
            for key in ("spdxId", "@id"):
                if isinstance(v.get(key), str):
                    self.by_id.setdefault(v[key], v)
            for x in v.values():
                self._walk(x)
        elif isinstance(v, list):
            for x in v:
                self._walk(x)
        elif isinstance(v, str):
            self.strings.add(v)


def members(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def scalar_string(v):
    if isinstance(v, dict) and "@value" in v:
        v = v["@value"]
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (str, int, float)):
        return str(v)
    return None


def local(term):
    return term.rsplit("_", 1)[-1]


def same_term(v, term):
    if not isinstance(v, str):
        return False
    return v == term or (v.startswith(TERMS) and v.rsplit("/", 1)[-1] == local(term))


def split_selector(sel):
    kind, sep, rest = sel.partition(":")
    if not sep or kind not in ("iri", "term", "name", "expr", "lit", "has"):
        raise Failed(f"unknown selector {sel!r}")
    return kind, rest


def split_has(rest):
    term, sep, value = rest.partition("=")
    if not sep:
        raise Failed(f"selector has:{rest} has no `=`")
    return term, value


def resolve_ref(g, v):
    if isinstance(v, dict):
        return v
    if isinstance(v, str):
        return g.by_id.get(v)
    return None


def node_has(g, node, term, value):
    for m in members(node.get(term)):
        if scalar_string(m) == value or same_term(m, value):
            return True
    return False


def node_matches(g, kind, rest, node):
    if kind == "iri":
        return rest in (node.get("spdxId"), node.get("@id"))
    if kind == "name":
        return node.get("name") == rest
    if kind == "expr":
        return node.get("simplelicensing_licenseExpression") == rest
    if kind == "has":
        term, value = split_has(rest)
        return node_has(g, node, term, value)
    return False


def value_matches(g, sel, v):
    kind, rest = split_selector(sel)
    if kind == "lit":
        return scalar_string(v) == rest
    if kind == "term":
        return same_term(v, rest)
    if kind == "iri" and v == rest:
        return True
    node = resolve_ref(g, v)
    return node is not None and node_matches(g, kind, rest, node)


def subjects(g, sel):
    kind, rest = split_selector(sel)
    if kind in ("lit", "term"):
        raise Failed(f"selector {sel!r} cannot select a subject")
    return [n for n in g.nodes if node_matches(g, kind, rest, n)]


def check_row(g, losses, row):
    kind, args = row[1], row[2:]
    if kind == "noinfo":
        return None
    if kind == "loss":
        if len(args) != 1:
            raise Failed(f"loss row needs 1 argument: {row}")
        return None if (args[0], row[0]) in losses else f"the report has no {args[0]} at {row[0]}"
    if kind == "text":
        if len(args) != 1:
            raise Failed(f"text row needs 1 argument: {row}")
        return None if args[0] in g.strings else f"no string value equals {args[0]!r}"
    if kind == "prop":
        if len(args) != 3:
            raise Failed(f"prop row needs 3 arguments: {row}")
        subj, term, obj = args
        found = subjects(g, subj)
        if not found:
            return f"no node matches the subject {subj}"
        for n in found:
            if any(value_matches(g, obj, m) for m in members(n.get(term))):
                return None
        return f"{len(found)} node(s) match {subj}, and none has {term} equal to {obj}"
    if kind == "rel":
        if len(args) != 4:
            raise Failed(f"rel row needs 4 arguments: {row}")
        frm, typ, to, scope = args
        candidates = [n for n in g.nodes if n.get("relationshipType") == typ]
        for n in candidates:
            if not value_matches(g, frm, n.get("from")):
                continue
            if not any(value_matches(g, to, m) for m in members(n.get("to"))):
                continue
            if (n.get("scope") is None) if scope == "-" else (n.get("scope") == scope):
                return None
        return f"none of {len(candidates)} {typ} relationship(s) has from {frm}, to {to}, scope {scope}"
    raise Failed(f"unknown row kind {kind!r}: {row}")


def cmd_expect(args):
    doc = load_json(args.input)
    g = Graph(load_json(args.output))
    losses = {(pattern, location) for pattern, location, _ in report_losses(load_json(args.report))}
    rows = load_tsv(args.expect)
    bad = [r for r in rows if len(r) < 2]
    if bad:
        raise Failed(f"{args.expect}: rows with fewer than 2 columns: {bad[:3]}")

    ok = True
    failed_rows = 0
    for row in rows:
        reason = check_row(g, losses, row)
        if reason:
            failed_rows += 1
            print(f"FAILED row: {'  '.join(row)}\n    {reason}")
    ok &= failed_rows == 0

    fields = input_locations(doc)
    covered = {r[0] for r in rows}
    without = [f for f in fields if f not in covered]
    for f in without:
        print(f"field without a row: {f}")
    ok &= not without
    unused = sorted(covered - set(fields))
    for f in unused:
        print(f"row for a location that is not a field of the input: {f}")
    ok &= not unused
    print(
        f"{len(rows)} rows checked, {failed_rows} failed; "
        f"{len(fields)} input fields, {len(without)} without a row"
    )
    return ok




def fnv1a64(fields):
    h = 0xCBF29CE484222325
    for byte in b"\x1f".join(f.encode("utf-8") for f in fields):
        h = ((h ^ byte) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return f"{h:016x}"


def full_iri(ref):
    return NAMED.get(ref, ref)


def types_of(node):
    return members(node.get("type"))


def email_of(node):
    for x in members(node.get("externalIdentifier")):
        if isinstance(x, dict) and str(x.get("externalIdentifierType", "")).rsplit("/", 1)[-1] == "email":
            return x.get("identifier", "")
    return ""


class IriSpec(NamedTuple):
    marker: str
    fields: list
    digits: int


def predicted_iri(node):
    types = types_of(node)
    if "Relationship" in types or "LifecycleScopedRelationship" in types:
        to = members(node.get("to"))
        if len(to) != 1:
            raise Failed(f"{node.get('spdxId')}: a relationship with {len(to)} `to` members")
        frm = node.get("from")
        if not isinstance(frm, str) or not isinstance(node.get("relationshipType"), str):
            raise Failed(f"{node.get('spdxId')}: from or relationshipType is not a string")
        fields = [full_iri(frm), node["relationshipType"], node.get("scope", ""), full_iri(to[0])]
        fields += members(node.get("comment"))
        return IriSpec("SPDXRef-Relationship-", fields, 16)
    if "simplelicensing_LicenseExpression" in types:
        return IriSpec("SPDXRef-LicenseExpression-", [node.get("simplelicensing_licenseExpression", "")], 16)
    for kind in ("Person", "Organization", "Tool", "SoftwareAgent"):
        if kind in types:
            return IriSpec(f"SPDXRef-Actor-{kind}-", [node.get("name", ""), email_of(node)], 8)
    return None


def cmd_predict(args):
    g = Graph(load_json(args.output))
    ids = [n.get("spdxId") for n in g.nodes if isinstance(n.get("spdxId"), str)]
    count, bad = 0, 0
    for node in g.nodes:
        spec = predicted_iri(node)
        if spec is None:
            continue
        iri = node.get("spdxId")
        cut = iri.rfind("SPDXRef-") if isinstance(iri, str) else -1
        if cut <= 0 or iri[cut - 1] not in "#/":
            print(f"cannot find the base of the IRI {iri!r}")
            bad += 1
            continue
        want = iri[:cut] + spec.marker + fnv1a64(spec.fields)[:spec.digits]
        count += 1
        if spec.digits == 8 and re.fullmatch(re.escape(want) + r"-[1-9][0-9]*", iri) \
                and (want in ids or sum(i.startswith(want + "-") for i in ids) > 1):
            continue
        if iri != want:
            bad += 1
            print(f"IRI differs for {types_of(node)}\n    in the output: {iri}\n    recomputed:    {want}")
    print(f"recomputed {count} IRIs, {bad} differ")
    if count == 0:
        print("FAIL: no IRI was recomputed")
    return bad == 0 and count > 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("losses")
    p.add_argument("report")
    p.add_argument("expected")
    p.set_defaults(run=cmd_losses)
    p = sub.add_parser("expect")
    p.add_argument("input")
    p.add_argument("output")
    p.add_argument("report")
    p.add_argument("expect")
    p.set_defaults(run=cmd_expect)
    p = sub.add_parser("predict")
    p.add_argument("output")
    p.set_defaults(run=cmd_predict)
    args = ap.parse_args()
    try:
        ok = args.run(args)
    except Failed as e:
        print(f"error: {e}")
        return 1
    print("ok" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
