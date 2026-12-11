#!/usr/bin/env python3
"""Compare the result of `oracle convert spdx3` with the expected files of tests/convert.

  check_back.py losses REPORT.json EXPECTED.tsv
  check_back.py synthesized REPORT.json EXPECTED.tsv
  check_back.py document OUTPUT.spdx.json EXPECTED.spdx.json
  check_back.py markers INPUT.spdx3.json OUTPUT.spdx.json REPORT.json
  check_back.py relabel INPUT.spdx3.json OUTPUT.spdx3.json

losses: the set of (pattern, node id, detail) rows of the report equals the rows of the TSV file.
synthesized: the set of synthesized locations of the report, written `document:<field>` or
`<kind>:<id>:<field>`, equals the lines of the file.
document: the two JSON documents are equal when the order and the repetition of array members
are ignored.

markers (R12 of docs/p1/e4-contract.md): a marker is the value of a literal property of the input,
either a string that starts with `mk` and three digits, or any other literal that the input gives
exactly once and that EXEMPT does not name. The mode fails when one marker is a part of another.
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

Each mode prints every difference and exits 1 when there is one. Exit 2: a file cannot be read.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def load_lines(path):
    with open(path, encoding="utf-8") as f:
        return [line.rstrip("\n") for line in f if line.strip()]


def loss_rows(report):
    rows = set()
    for loss in report["losses"]:
        rows.add((loss["pattern"], loss["location"]["id"], loss["detail"]))
    return rows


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
    return f"{loc['kind']}:{loc['id']}:{loc['field']}"


def diff_sets(want, got, show):
    problems = 0
    for item in sorted(want - got):
        print(f"missing\t{show(item)}")
        problems += 1
    for item in sorted(got - want):
        print(f"extra\t{show(item)}")
        problems += 1
    return problems


def freeze(value):
    """A hashable form of a JSON value that ignores array order and repetition."""
    if isinstance(value, dict):
        return ("object", frozenset((k, freeze(v)) for k, v in value.items()))
    if isinstance(value, list):
        return ("array", frozenset(freeze(v) for v in value))
    return ("scalar", type(value).__name__, value)


def thaw_path(want, got, path, out):
    """Collect the paths where two JSON values differ, ignoring array order and repetition."""
    if isinstance(want, dict) and isinstance(got, dict):
        for key in sorted(set(want) | set(got)):
            if key not in want:
                out.append((f"{path}/{key}", "extra", json.dumps(got[key], sort_keys=True)))
            elif key not in got:
                out.append((f"{path}/{key}", "missing", json.dumps(want[key], sort_keys=True)))
            else:
                thaw_path(want[key], got[key], f"{path}/{key}", out)
    elif isinstance(want, list) and isinstance(got, list):
        want_keys = {freeze(v): v for v in want}
        got_keys = {freeze(v): v for v in got}
        for k in sorted(set(want_keys) - set(got_keys), key=repr):
            out.append((path, "missing member", json.dumps(want_keys[k], sort_keys=True)))
        for k in sorted(set(got_keys) - set(want_keys), key=repr):
            out.append((path, "extra member", json.dumps(got_keys[k], sort_keys=True)))
    elif freeze(want) != freeze(got):
        out.append((path, "different", f"want {json.dumps(want)} got {json.dumps(got)}"))


CONTEXT = Path(__file__).resolve().parent.parent / "spec-sources" / "spdx-context.jsonld"
MARKER = re.compile(r"mk[0-9]{3}")
REFERENCE_TYPES = ("@id", "@vocab")

# Literal properties that carry no marker, with the reason. A key is a property name, or the pair
# of the type of the owner and the property name. A property whose context entry has the type
# @vocab or @id holds enumerated IRI values or references to nodes, so it holds no literal; the
# type terms of the nodes (`type`) and their identifiers (`spdxId`, `@id`) are no literals either.
EXEMPT = {
    "specVersion": "it states the version of SPDX 3, and SPDX 2.3 has no place for it",
    ("NamespaceMap", "namespace"): "it comes back as the DocumentRef- name and the spdxDocument of its namespace",
    "externalSpdxId": "it comes back as the DocumentRef- name and the spdxDocument of its namespace",
}
WHOLE_NODE_LOSSES = ("unsupported-element", "relationship-type")
NOT_LITERAL_KEYS = ("type", "@type", "@id", "spdxId")


def literal_text(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    return value if isinstance(value, str) else json.dumps(value)


def collect_literals(graph, context):
    """The literal properties of the input and the IRI nodes each one belongs to.

    Returns (literals, parents, iri_of), where literals is a list of (text, property, owner index,
    exempt), parents maps an object index to the indices of the objects that hold it or name it,
    and iri_of maps an object index to its IRI or None for a blank node."""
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
                    literals.append((literal_text(item), key, index, exempt))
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
    return literals, parents, iri_of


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
    losses = [loss for loss in load_json(report_path)["losses"] if "id" in loss["location"]]
    literals, parents, iri_of = collect_literals(graph, context)
    counts = {}
    for text, _, _, exempt in literals:
        if not exempt:
            counts[text] = counts.get(text, 0) + 1
    markers = sorted(t for t, n in counts.items() if n == 1 or MARKER.match(t))
    problems = 0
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
        places = [(owners(i, parents, iri_of), key) for text, key, i, exempt in literals if text == marker and not exempt]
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
    print(f"markers={len(markers)}\tin-output={in_output}\tdeclared={declared}\tmissing={missing}")
    return problems + missing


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
        json.dump(document, f, indent=1, ensure_ascii=False)
        f.write("\n")


def main(argv):
    if len(argv) == 4 and argv[1] == "relabel":
        try:
            relabel(*argv[2:])
            return 0
        except (OSError, ValueError, KeyError) as e:
            print(f"check_back.py: {e}", file=sys.stderr)
            return 2
    if len(argv) == 5 and argv[1] == "markers":
        try:
            return 1 if check_markers(*argv[2:]) else 0
        except (OSError, ValueError, KeyError) as e:
            print(f"check_back.py: {e}", file=sys.stderr)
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
            want = set(load_lines(expected_path))
            got = {location_text(s["location"]) for s in load_json(actual_path)["synthesized"]}
            problems = diff_sets(want, got, lambda r: r)
        else:
            diffs = []
            thaw_path(load_json(expected_path), load_json(actual_path), "", diffs)
            for path, kind, text in diffs:
                print(f"{kind}\t{path or '/'}\t{text}")
            problems = len(diffs)
    except (OSError, ValueError, KeyError) as e:
        print(f"check_back.py: {e}", file=sys.stderr)
        return 2
    print(f"{mode}: {problems} difference(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
