#!/usr/bin/env python3
"""Compare the result of `bomsmith convert spdx3` with the expected files of tests/convert.

  check_to_spdx2.py losses REPORT.json EXPECTED.tsv
  check_to_spdx2.py synthesized REPORT.json EXPECTED.tsv
  check_to_spdx2.py document OUTPUT.spdx.json EXPECTED.spdx.json
  check_to_spdx2.py markers INPUT.spdx3.json OUTPUT.spdx.json REPORT.json
  check_to_spdx2.py relabel INPUT.spdx3.json OUTPUT.spdx3.json
  check_to_spdx2.py checksums OUTPUT.spdx.json
  check_to_spdx2.py patterns RULES.tsv EXPECTED.tsv...
  check_to_spdx2.py declared INPUT.json LOSSES RESTORED.json ROUNDTRIP_REPORT.json

losses: the set of (pattern, node id, detail) rows of the report equals the rows of the TSV file.
synthesized: the set of synthesized (location, value) pairs of the report equals the lines of the file.
A line is a location, a tab, and the value. A location is written `document:<field>` or
`<kind>:<id>:<field>` or `relationship:<from> <type> <to>`, and a value that is not a string is written as JSON. The reason is not compared.
document: the two JSON documents are equal when the order of array members is ignored. A member
that is written twice is a member that the other document does not hold once more, and the mode
prints it as `extra member` or `missing member`.

markers (R12 of docs/development/p1/e4-contract.md): a marker is the value of a literal property of the input,
either a string that starts with `mk` and three digits, or any other literal that the input gives
exactly once and that EXEMPT does not name. Any other literal that EXEMPT does not name is unmarked,
and the mode fails on an unmarked value that ALLOWED_REPEATED does not name. It prints `unmarked=N`, the count
of unmarked values. The mode fails when one marker is a part of another.
Each marker must be a substring of the text of the output, or the report must hold a loss at the node
of the property that declares the property. The node of a property of a blank node is each node with
an IRI that reaches the blank node through blank nodes only. A loss declares the property when its
detail holds the marker, when the first word of its detail is the name of the property, or when its
pattern ends in `unsupported-element` or `relationship-type`.

relabel (R14): write a copy of the input in which every blank node label is replaced by a new one and
the members of every array, `@graph` included, are in reverse order. A blank node label is a value that some node gives as
its identifier (`spdxId` or `@id`) and that starts with `_:`. The copy renames that value where a node
gives it as an identifier and where a property whose context entry has the type @id or @vocab names it.
It renames no literal. The context has no `@list`, so an array is a set of values and the copy
reverses it at every depth. The new labels reverse the order of the old labels, so a conversion that sorts
by label sees another order.

checksums (R14): the SPDX 2.3 output of the fixture holds a file with checksums of two algorithms, so
that the reversed arrays of relabel give the conversion two checksums in another order. The mode
fails when no file holds two.

patterns (R11): each loss pattern of the `pattern` rows of `bomsmith rules-to-spdx2`, other than the validity step
pattern invalid-output, is the first column of a row of one of the tables of expected losses. The mode
fails when a pattern is in none of them, and when RULES.tsv lists no pattern.

declared (R7): each value that the round trip loses has a rule that declares it, so LOSSES has no entry of the
kinds `other-value` and `not-returned`. RESTORED equals INPUT except for the differences that docs/loss-list.md
allows: a repeated member of an array, and a key with an empty array. The conversion to SPDX 2.3 of an example
other than `lossy` declares no loss.

Each mode prints every difference and exits 1 when there is one. Exit 2: a file cannot be read.
"""

from __future__ import annotations

import json
import re
import sys
from collections import Counter
from typing import NamedTuple
from pathlib import Path


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def load_lines(path):
    with open(path, encoding="utf-8") as f:
        return [line.rstrip("\n") for line in f if line.strip()]


def single_losses(report):
    for loss in report["losses"]:
        if loss["location"]["kind"] != "nodes":
            yield loss
            continue
        for node in loss["location"]["ids"]:
            for detail in loss["details"]:
                yield {"pattern": loss["pattern"], "location": {"kind": "node", "id": node}, "detail": detail}


def loss_rows(report):
    return {(loss["pattern"], loss["location"]["id"], loss["detail"]) for loss in single_losses(report)}


def expected_loss_rows(lines):
    rows = set()
    for line in lines:
        parts = line.split("\t")
        if len(parts) == 2:
            parts.append("")
        if len(parts) != 3:
            raise ValueError(f"not a (pattern, node, detail) row: {line!r}")
        rows.add(tuple(parts))
    return rows


def location_text(loc):
    if loc["kind"] == "document":
        return f"document:{loc['field']}"
    if loc["kind"] == "relationship":
        return f"relationship:{loc['spdxElementId']} {loc['relationshipType']} {loc['relatedSpdxElement']}"
    return f"{loc['kind']}:{loc['id']}:{loc['field']}"


def synthesized_pairs(report):
    pairs = set()
    for entry in report["synthesized"]:
        pairs.add((location_text(entry["location"]), literal_text(entry["value"])))
    return pairs


def expected_synthesized_pairs(lines):
    pairs = set()
    for line in lines:
        parts = line.split("\t", 1)
        if len(parts) != 2:
            raise ValueError(f"not a (location, value) row: {line!r}")
        pairs.add(tuple(parts))
    return pairs


def diff_sets(want, got, show):
    problems = 0
    for item in sorted(want - got):
        print(f"missing\t{show(item)}")
        problems += 1
    for item in sorted(got - want):
        print(f"extra\t{show(item)}")
        problems += 1
    return problems


def order_free_key(value):
    if isinstance(value, dict):
        return ("object", tuple(sorted(((k, order_free_key(v)) for k, v in value.items()), key=lambda item: item[0])))
    if isinstance(value, list):
        return ("array", tuple(sorted((order_free_key(v) for v in value), key=repr)))
    return ("scalar", type(value).__name__, value)


def collect_differences(want, got, path, out):
    if isinstance(want, dict) and isinstance(got, dict):
        for key in sorted(set(want) | set(got)):
            if key not in want:
                out.append((f"{path}/{key}", "extra", json.dumps(got[key], sort_keys=True)))
            elif key not in got:
                out.append((f"{path}/{key}", "missing", json.dumps(want[key], sort_keys=True)))
            else:
                collect_differences(want[key], got[key], f"{path}/{key}", out)
    elif isinstance(want, list) and isinstance(got, list):
        members = {order_free_key(v): v for v in want + got}
        want_counts = Counter(order_free_key(v) for v in want)
        got_counts = Counter(order_free_key(v) for v in got)
        for k in sorted(members, key=repr):
            text = json.dumps(members[k], sort_keys=True)
            out.extend([(path, "missing member", text)] * max(want_counts[k] - got_counts[k], 0))
            out.extend([(path, "extra member", text)] * max(got_counts[k] - want_counts[k], 0))
    elif order_free_key(want) != order_free_key(got):
        out.append((path, "different", f"want {json.dumps(want)} got {json.dumps(got)}"))


CONTEXT = Path(__file__).resolve().parent.parent / "spec-sources" / "spdx-context.jsonld"
MARKER = re.compile(r"mk[0-9]{3}")
REFERENCE_TYPES = ("@id", "@vocab")

EXEMPT = {
    "specVersion": "it states the version of SPDX 3, and SPDX 2.3 has no place for it",
    ("NamespaceMap", "namespace"): "it comes back as the DocumentRef- name and the spdxDocument of its namespace",
    "externalSpdxId": "it comes back as the DocumentRef- name and the spdxDocument of its namespace",
}
ALLOWED_REPEATED = {
    "0707070707070707070707070707070707070707": "the SHA-1 of the document that two ExternalMap nodes of"
    " tests/convert/rich.spdx3.json name; SPDX 2.3 writes that document once with one checksum, so the two"
    " values must be equal, and a hex value cannot hold a marker",
}
WHOLE_NODE_LOSSES = ("unsupported-element", "relationship-type")
NOT_LITERAL_KEYS = ("type", "@type", "@id", "spdxId")


def literal_text(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    return value if isinstance(value, str) else json.dumps(value)


class Literal(NamedTuple):
    text: str
    key: str
    node: int
    exempt: str | None


class GraphLiterals(NamedTuple):
    literals: list[Literal]
    parents: dict[int, set[int]]
    iri_of: dict[int, str | None]


def collect_literals(graph, context):
    objects, parents, refs, named = [], {}, [], {}
    literals = []

    def add(obj, parent):
        index = len(objects)
        objects.append(obj)
        parents[index] = {parent} if parent is not None else set()
        ident = obj.get("spdxId", obj.get("@id"))
        if isinstance(ident, str) and ident.startswith("_:"):
            named[ident] = index
        for key, value in obj.items():
            if key in NOT_LITERAL_KEYS:
                continue
            entry = context.get(key)
            if entry is None:
                raise ValueError(f"property {key!r} is not in the context")
            kind = entry.get("@type") if isinstance(entry, dict) else None
            for item in value if isinstance(value, list) else [value]:
                if isinstance(item, dict):
                    add(item, index)
                elif kind in REFERENCE_TYPES:
                    if isinstance(item, str) and item.startswith("_:"):
                        refs.append((index, item))
                else:
                    owner = obj.get("type")
                    exempt = EXEMPT.get((owner, key)) or EXEMPT.get(key)
                    literals.append(Literal(literal_text(item), key, index, exempt))
        return index

    for obj in graph:
        add(obj, None)
    for index, label in refs:
        if label in named:
            parents[named[label]].add(index)
    iri_of = {}
    for i, obj in enumerate(objects):
        ident = obj.get("spdxId", obj.get("@id"))
        iri_of[i] = ident if isinstance(ident, str) and not ident.startswith("_:") else None
    return GraphLiterals(literals, parents, iri_of)


def owners(index, parents, iri_of):
    found, seen, todo = set(), set(), [index]
    while todo:
        i = todo.pop()
        if i in seen:
            continue
        seen.add(i)
        if iri_of[i] is not None:
            found.add(iri_of[i])
        else:
            todo.extend(parents[i])
    return found


def declares(loss, marker, key):
    detail = loss["detail"]
    words = detail.split(None, 1)
    return (
        marker in detail
        or (bool(words) and words[0] == key)
        or loss["pattern"].endswith(WHOLE_NODE_LOSSES)
    )


def check_markers(input_path, output_path, report_path):
    context = load_json(CONTEXT)["@context"]
    graph = load_json(input_path)["@graph"]
    with open(output_path, encoding="utf-8") as f:
        output_text = f.read()
    losses = list(single_losses(load_json(report_path)))
    literals, parents, iri_of = collect_literals(graph, context)
    counts = {}
    for lit in literals:
        if not lit.exempt:
            counts[lit.text] = counts.get(lit.text, 0) + 1
    markers = sorted(t for t, n in counts.items() if n == 1 or MARKER.match(t))
    unmarked = sorted(set(counts) - set(markers))
    problems = 0
    for text in unmarked:
        if text not in ALLOWED_REPEATED:
            keys = sorted({lit.key for lit in literals if lit.text == text and not lit.exempt})
            print(f"unmarked\t{text}\t{','.join(keys)}")
            problems += 1
    for a in markers:
        for b in markers:
            if a != b and a in b:
                print(f"part-of\t{a}\t{b}")
                problems += 1
    in_output = declared = missing = 0
    for marker in markers:
        if marker in output_text:
            in_output += 1
            continue
        places = [(owners(lit.node, parents, iri_of), lit.key) for lit in literals if lit.text == marker and not lit.exempt]
        undeclared = [
            (nodes, key)
            for nodes, key in places
            if not any(loss["location"]["id"] in nodes and declares(loss, marker, key) for loss in losses)
        ]
        if not undeclared:
            declared += 1
            continue
        missing += 1
        for nodes, key in undeclared:
            print(f"missing\t{marker}\t{','.join(sorted(nodes)) or '(no node)'}\t{key}")
    print(f"markers={len(markers)}\tin-output={in_output}\tdeclared={declared}\tmissing={missing}\tunmarked={len(unmarked)}")
    return problems + missing


def check_checksums(output_path):
    files = [
        f["SPDXID"]
        for f in load_json(output_path).get("files", [])
        if len({c["algorithm"] for c in f.get("checksums", [])}) >= 2
    ]
    print(f"files-with-two-checksums={len(files)}\t{','.join(files)}")
    return len(files) == 0


VALIDITY_STEP_PATTERN = "spdx3-to-spdx2/invalid-output"


def check_patterns(rules_path, expected_paths):
    patterns = [
        parts[1]
        for parts in (line.split("\t") for line in load_lines(rules_path))
        if parts[0] == "pattern" and len(parts) > 1 and parts[1] != VALIDITY_STEP_PATTERN
    ]
    covered = {line.split("\t", 1)[0] for path in expected_paths for line in load_lines(path)}
    uncovered = [p for p in patterns if p not in covered]
    for p in uncovered:
        print(f"uncovered\t{p}")
    print(f"patterns={len(patterns)}\tuncovered={len(uncovered)}")
    return not patterns or bool(uncovered)


def relabel_graph(graph, context):
    labels = set()

    def find(obj):
        ident = obj.get("spdxId", obj.get("@id"))
        if isinstance(ident, str) and ident.startswith("_:"):
            labels.add(ident)
        for value in obj.values():
            for item in value if isinstance(value, list) else [value]:
                if isinstance(item, dict):
                    find(item)

    for obj in graph:
        find(obj)
    ordered = sorted(labels)
    new = {old: f"_:relabelled{len(ordered) - i:04d}" for i, old in enumerate(ordered)}
    clash = [label for label in new.values() if label in labels]
    if clash:
        raise ValueError(f"the input already holds the label {clash[0]!r}")

    def rename(obj):
        out = {}
        for key, value in obj.items():
            if key in ("spdxId", "@id"):
                out[key] = new.get(value, value) if isinstance(value, str) else value
                continue
            if key in NOT_LITERAL_KEYS:
                out[key] = value
                continue
            entry = context.get(key)
            if entry is None:
                raise ValueError(f"property {key!r} is not in the context")
            kind = entry.get("@type") if isinstance(entry, dict) else None

            def item_of(item):
                if isinstance(item, dict):
                    return rename(item)
                if kind in REFERENCE_TYPES and isinstance(item, str):
                    return new.get(item, item)
                return item

            out[key] = [item_of(i) for i in reversed(value)] if isinstance(value, list) else item_of(value)
        return out

    return list(reversed([rename(obj) for obj in graph]))


def relabel(input_path, output_path):
    context = load_json(CONTEXT)["@context"]
    document = load_json(input_path)
    document["@graph"] = relabel_graph(document["@graph"], context)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(document, f, indent=1)
        f.write("\n")


def as_restored(value):
    if isinstance(value, dict):
        return {key: as_restored(member) for key, member in value.items() if member != []}
    if isinstance(value, list):
        return list({json.dumps(m, sort_keys=True): m for m in map(as_restored, value)}.values())
    return value


def check_declared(input_path, losses_path, restored_path, report_path):
    problems = [e for e in load_json(losses_path)["losses"] if e["kind"] in ("other-value", "not-returned")]
    differences = []
    collect_differences(as_restored(load_json(input_path)), as_restored(load_json(restored_path)), "", differences)
    problems += differences
    if Path(report_path).parent.name != "lossy":
        problems += load_json(report_path)["losses"]
    for problem in problems:
        print(json.dumps(problem))
    return len(problems)


def main(argv):
    if len(argv) == 4 and argv[1] == "relabel":
        try:
            relabel(*argv[2:])
            return 0
        except (OSError, ValueError, KeyError) as e:
            print(f"check_to_spdx2.py: {e}", file=sys.stderr)
            return 2
    if len(argv) == 3 and argv[1] == "checksums":
        try:
            return 1 if check_checksums(argv[2]) else 0
        except (OSError, ValueError, KeyError) as e:
            print(f"check_to_spdx2.py: {e}", file=sys.stderr)
            return 2
    if len(argv) >= 4 and argv[1] == "patterns":
        try:
            return 1 if check_patterns(argv[2], argv[3:]) else 0
        except OSError as e:
            print(f"check_to_spdx2.py: {e}", file=sys.stderr)
            return 2
    if len(argv) == 6 and argv[1] == "declared":
        try:
            return 1 if check_declared(*argv[2:]) else 0
        except (OSError, ValueError, KeyError) as e:
            print(f"check_to_spdx2.py: {e}", file=sys.stderr)
            return 2
    if len(argv) == 5 and argv[1] == "markers":
        try:
            return 1 if check_markers(*argv[2:]) else 0
        except (OSError, ValueError, KeyError) as e:
            print(f"check_to_spdx2.py: {e}", file=sys.stderr)
            return 2
    if len(argv) != 4 or argv[1] not in ("losses", "synthesized", "document"):
        print(__doc__, file=sys.stderr)
        return 2
    mode, actual_path, expected_path = argv[1:]
    try:
        if mode == "losses":
            want = expected_loss_rows(load_lines(expected_path))
            got = loss_rows(load_json(actual_path))
            problems = diff_sets(want, got, lambda r: "\t".join(r))
        elif mode == "synthesized":
            want = expected_synthesized_pairs(load_lines(expected_path))
            got = synthesized_pairs(load_json(actual_path))
            problems = diff_sets(want, got, lambda r: "\t".join(r))
        else:
            diffs = []
            collect_differences(load_json(expected_path), load_json(actual_path), "", diffs)
            for path, kind, text in diffs:
                print(f"{kind}\t{path or '/'}\t{text}")
            problems = len(diffs)
    except (OSError, ValueError, KeyError) as e:
        print(f"check_to_spdx2.py: {e}", file=sys.stderr)
        return 2
    print(f"{mode}: {problems} difference(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
