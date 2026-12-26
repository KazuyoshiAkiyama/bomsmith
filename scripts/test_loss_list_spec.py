#!/usr/bin/env python3
"""A second implementation of the restoration, from the text of docs/loss-list.md alone."""

import hashlib
import json
import pathlib
import re
import subprocess
import sys
import unittest
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_loss_list import CASES, CONTEXT, ORACLE, ROOT, Run, one_package_document  # noqa: E402
from test_roundtrip_compare import NS  # noqa: E402

SPEC = (ROOT / "docs" / "loss-list.md").read_text(encoding="utf-8")
TERMS = json.loads(pathlib.Path(CONTEXT).read_text(encoding="utf-8"))["@context"]
RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
XSD = "http://www.w3.org/2001/XMLSchema#"
CREATION_INFO = "https://spdx.org/rdf/3.0.1/terms/Core/CreationInfo"
ALWAYS_ARRAY = set(re.search(r"<!-- array properties -->\n```text\n(.*?)```", SPEC, re.S).group(1).split())
IDENTIFIERS = {"SPDX2": ("SPDXID", "licenseId"), "SPDX3": ("spdxId", "@id"), "CycloneDX": ("bom-ref",)}


# --- Canonical text

def number_text(n):
    text = format(Decimal(str(n)), "f")
    text = text.rstrip("0").rstrip(".") if "." in text else text
    return "0" if text in ("-0", "") else text


def canonical(v):
    if isinstance(v, bool) or v is None:
        return json.dumps(v)
    if isinstance(v, (int, Decimal)):
        return number_text(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ",".join(sorted({canonical(x) for x in v})) + "]"
    return "{" + ",".join(f"{canonical(k)}:{canonical(v[k])}" for k in sorted(v)) + "}"


def digest(v):
    return hashlib.sha256(canonical(v).encode()).hexdigest()


def without_empty(v):
    if isinstance(v, list):
        return [without_empty(x) for x in v]
    if isinstance(v, dict):
        return {k: x for k, x in ((k, without_empty(x)) for k, x in v.items()) if x != []}
    return v


# --- SPDX 3 documents. A term is ("iri", iri), ("blank", label), or ("literal", text, datatype).

def triples_of(document):
    out, count = set(), 0

    def reference(s):
        term = TERMS.get(s)
        return ("blank", s[2:]) if s.startswith("_:") else ("iri", s if term is None else term if isinstance(term, str) else term["@id"])

    def literal(v, datatype):
        if isinstance(v, bool):
            return ("literal", json.dumps(v), datatype or XSD + "boolean")
        if isinstance(v, str):
            return ("literal", v, datatype or XSD + "string")
        return ("literal", number_text(v), datatype or XSD + ("integer" if v == int(v) else "decimal"))

    def value(term, v):
        kind = term.get("@type")
        if isinstance(v, dict):
            return node(v)
        if isinstance(v, str) and kind == "@id":
            return reference(v)
        if isinstance(v, str) and kind == "@vocab":
            own = term.get("@context", {}).get("@vocab")
            return reference(v) if v in TERMS or own is None or ":" in v else ("iri", own + v)
        return literal(v, None if kind in ("@id", "@vocab") else kind)

    def node(fields):
        nonlocal count
        name = fields.get("spdxId", fields.get("@id"))
        count += name is None
        subject = ("blank", f" {count}") if name is None else reference(name)
        for k, v in fields.items():
            if k in ("spdxId", "@id"):
                continue
            term = TERMS.get(k, k)
            term = {"@id": term} if isinstance(term, str) else term
            for x in v if isinstance(v, list) else [v]:
                out.add((subject, RDF_TYPE, reference(x)) if k in ("type", "@type") else (subject, term["@id"], value(term, x)))
        return subject
    for fields in document["@graph"]:
        node(fields)
    return out


def by_subject(triples):
    out = defaultdict(set)
    for s, p, o in triples:
        out[s].add((p, o))
    return out


def renamed(triples, names):
    return {(names.get(s, s), p, names.get(o, o)) for s, p, o in triples}


def labels(triples):
    nodes = by_subject(triples)
    blanks = {t for s, _, o in triples for t in (s, o) if t[0] == "blank"}

    def label(node, known):
        rows = []
        for p, o in nodes.get(node, ()):
            value = {"iri": o[1]} if o[0] == "iri" else {"label": known[o][1]} if o[0] == "blank" else {"text": o[1], "datatype": o[2]}
            rows.append({"property": p, **value})
        return ("blank", "b" + digest(rows)[:32])
    inner = {b for b in blanks if any(o[0] == "blank" for _, o in nodes.get(b, ()))}
    known = {b: ("blank", "b") if b in inner else label(b, {}) for b in blanks}
    for _ in range(65):
        following = {b: label(b, known) for b in inner}
        if all(known[b] == following[b] for b in inner):
            break
        known.update(following)
    return known


def copied(nodes):
    is_info = lambda n: (RDF_TYPE, ("iri", CREATION_INFO)) in nodes.get(n, ())
    sizes = {}
    for _ in range(17):
        for node, rows in nodes.items():
            if node[0] == "blank" and node not in sizes and not is_info(node):
                parts = [o for _, o in rows if o[0] == "blank" and o in nodes and not is_info(o)]
                if all(o in sizes for o in parts):
                    size = 1 + sum(len(o[1].encode()) for _, o in rows if o[0] != "blank") // 1024 + sum(sizes[o] for o in parts)
                    if size <= 16:
                        sizes[node] = size
    return set(sizes)


NAMES = {}
for _name in sorted((k for k in TERMS if not k.startswith("@")), reverse=True):
    _iri = TERMS[_name] if isinstance(TERMS[_name], str) else TERMS[_name].get("@id", _name)
    if not _iri.startswith("@"):
        NAMES[_iri] = _name


def written_form(triples):
    nodes = by_subject(triples)
    copies = copied(nodes)
    holders = Counter(o for _, _, o in triples if o[0] == "blank")
    held = lambda o: o in nodes and (o in copies or holders[o] == 1)

    def value(name, o):
        term = TERMS.get(name)
        kind, own = (term.get("@type"), term.get("@context", {}).get("@vocab")) if isinstance(term, dict) else (None, None)
        reference = kind in ("@id", "@vocab")
        if o[0] == "blank":
            return fields(o) if held(o) else "_:" + o[1] if reference else {"@id": "_:" + o[1]}
        if o[0] == "iri":
            if not reference:
                return {"spdxId": o[1]}
            rest = o[1][len(own):] if kind == "@vocab" and own and o[1].startswith(own) else ""
            return rest if rest and ":" not in rest and rest not in TERMS else NAMES.get(o[1], o[1])
        _, text, datatype = o
        if datatype in (XSD + "integer", XSD + "nonNegativeInteger", XSD + "positiveInteger"):
            return int(text) if re.fullmatch(r"0|-?[1-9][0-9]*", text) else text
        if datatype == XSD + "boolean" and text in ("true", "false"):
            return text == "true"
        if datatype == XSD + "decimal" and kind is None and re.fullmatch(r"-?[0-9]+\.[0-9]+", text) and number_text(text) == text:
            return Decimal(text)
        return text

    def fields(node):
        reached.add(node)
        values = defaultdict(list)
        for p, o in nodes[node]:
            name = "type" if p == RDF_TYPE else NAMES.get(p, p)
            values[name].append(NAMES.get(o[1], o[1]) if p == RDF_TYPE else value(name, o))
        return {k: vs if len(vs) > 1 or k in ALWAYS_ARRAY else vs[0] for k, vs in values.items()}
    reached, graph = set(), []
    top = [n for n in nodes if n[0] == "iri" or not (n in holders and held(n))]
    write = lambda n: graph.append({**({"spdxId": n[1]} if n[0] == "iri" else {"@id": "_:" + n[1]}), **fields(n)})
    for n in top:
        write(n)
    ring = [n for n in nodes if n not in reached]
    held = lambda o: False  # noqa: E731
    for n in ring:
        write(n)
    return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": graph}


def spdx3_form(triples, pairs):
    term = lambda s: ("blank", s[2:]) if s.startswith("_:") else ("iri", s)
    names = {term(r["converted"]): term(r["original"]) for r in pairs}
    triples = renamed(triples, names)
    triples = renamed(triples, labels(triples))
    return without_empty(written_form(renamed(triples, names)))


# --- Facts. A fact is ((element, path, is_member), kind, text), with its JSON value beside it.

def identifier(v, keys):
    return next((v[k] for k in keys if isinstance(v.get(k), str)), None) if isinstance(v, dict) else None


def identifiers(v, keys):
    if isinstance(v, dict):
        if (i := identifier(v, keys)) is not None:
            yield i
        for x in v.values():
            yield from identifiers(x, keys)
    elif isinstance(v, list):
        for x in v:
            yield from identifiers(x, keys)


def facts(document, elements, keys):
    out = {}

    def fields(element, path, v):
        for k, x in v.items():
            at((element, (*path, k), False), x)

    def at(place, v):
        name = identifier(v, keys)
        if name in elements:
            out[(place, "element", name)] = name
            fields(name, (), v)
        elif not place[2] and isinstance(v, dict) and v:
            fields(place[0], place[1], v)
        elif not place[2] and isinstance(v, list) and v:
            for x in v:
                at((*place[:2], True), x)
        else:
            out[(place, "value", canonical(v))] = v
    fields("", (), document)
    return out


def document_from(found):
    rows = defaultdict(list)
    for (place, kind, _), v in found.items():
        rows[place[0]].append((place[1], place[2], kind, v))

    def element(name):
        out = {}
        for path, is_member, kind, v in rows[name]:
            here = out
            for k in path[:-1]:
                here = here.setdefault(k, {})
            v = element(v) if kind == "element" else v
            if is_member:
                here.setdefault(path[-1], []).append(v)
            else:
                here[path[-1]] = v
        return out
    return element("")


def place_of(location):
    *path, last = location["field"].split("/")[1:]
    unescape = lambda k: k.replace("~1", "/").replace("~0", "~")
    path = tuple(map(unescape, path))
    if last == "-":
        return location["element"], path, True
    return location["element"], (*path, "-" if last == "~2" else unescape(last)), False


# --- Restoration of an output that nobody changed

def restored(losses, back):
    source = losses["from"]
    keys = IDENTIFIERS["CycloneDX" if source["format"] == "CycloneDX" else "SPDX2" if source["version"] == "2.3" else "SPDX3"]
    once = {i for i, n in Counter(identifiers(back, keys)).items() if n == 1 and i}
    found = facts(back, once - set(losses["convertedOnly"]), keys)

    def fact(entry, key):
        place = place_of(entry["location"])
        if key + "Element" in entry:
            return (place, "element", entry[key + "Element"]), entry[key + "Element"]
        return ((place, "value", canonical(entry[key])), entry[key]) if key in entry else None
    for entry in losses["losses"]:
        if removed := fact(entry, "converted"):
            del found[removed[0]]
    for entry in losses["losses"]:
        if added := fact(entry, "original"):
            found[added[0]] = added[1]
    return document_from(found)


BACK = {"json": "spdx3", "tv": "spdx3", "spdx3": "json", "spdx3-to-cdx": "cdx", "cdx": "spdx3-to-cdx"}


def read(path):
    return json.loads(path.read_text(encoding="utf-8"), parse_float=Decimal)


def oracle(*args):
    return subprocess.run([str(ORACLE), *map(str, args)], capture_output=True, text=True, timeout=60, check=True).stdout


def content(run, direction):
    document = read(run.source)
    if direction.startswith("spdx3"):
        return spdx3_form(triples_of(document), [])
    return document if direction == "cdx" else without_empty(document)


def restored_by_this_file(run, direction):
    losses, back = read(run.path("losses")), run.path("back")
    oracle("convert", BACK[direction], CONTEXT, run.path("out"), back, run.path("back-report"))
    if direction.startswith("spdx3"):
        return losses, restored(losses, spdx3_form(triples_of(read(back)), losses["renamed"]))
    return losses, restored(losses, read(back))


def limits_document():
    """Values on both sides of each limit and rule of the section SPDX 3 documents."""
    def chain(name, length, **last):
        link = lambda i: {"x": {"@id": f"_:{name}{i + 1}"}} if i < length else {"name": name, **last}
        return [{"@id": f"_:{name}{i}", "type": "Foo", **link(i)} for i in range(1, length + 1)]
    chains = {"n16": chain("n16", 16), "n17": chain("n17", 17), "n40": chain("n40", 40),
              "b15": chain("b15", 1, text="x" * 15000), "b16": chain("b16", 1, text="x" * 16000), "b17": chain("b17", 1, text="x" * 17000),
              "utf8": chain("utf8", 1, text="\u3042" * 5400)}
    shared = [{"type": "Foo", "spdxId": f"{NS}#{i}", **{k: {"@id": f"_:{k}1"} for k in chains}, "nothing": {"@id": "_:nothing"}} for i in "ab"]
    texts = {"type": "Foo", "spdxId": NS + "#c", "decimals": [1.5, "1.5", 2, "2", True, "true"], "ai_energyQuantity": 1.5,
             "software_primaryPurpose": ["library", "a:b", "Agent", "https://spdx.org/rdf/3.0.1/terms/Software/SoftwarePurpose/a:b",
                                         "https://spdx.org/rdf/3.0.1/terms/Software/SoftwarePurpose/Agent"], "a-/b~": {"-": {"-": 1}}}
    return one_package_document(*shared, texts, *(n for c in chains.values() for n in c))


class Specification(unittest.TestCase):

    def test_the_canonical_text(self):
        value = json.loads('{"b":[3,1.50,5.0,1e2,1E-3,-0.0,3,"\\t\\u0001\\"\\u007f"],"A":null,"\U0001f600":1,"\uffff":true}', parse_float=Decimal)
        self.assertEqual(canonical(value), '{"A":null,"b":["\\t\\u0001\\"\x7f",0,0.001,1.5,100,3,5],"\uffff":true,"\U0001f600":1}')

    def test_every_document_comes_back_with_the_digest_of_its_loss_list(self):
        cases = [(direction, f"spec-{direction}-{name}", source) for direction, sources in CASES for name, source in sources().items()]
        cases += [(direction, f"spec-{direction}-limits", limits_document()) for direction in ("spdx3", "spdx3-to-cdx")]

        def check(case):
            direction, name, source = case
            run = Run(name, direction, source)
            if run.code == 2:
                return None
            losses, document = restored_by_this_file(run, direction)
            wanted = losses["input"].get("contentSha256")
            digests = {digest(document)} | ({digest(content(run, direction))} if direction != "tv" else set())
            return None if wanted is None or digests == {wanted} else f"{direction} {name}"
        with ThreadPoolExecutor() as pool:
            results = list(pool.map(check, cases))
        self.assertGreater(len(results), 200)
        self.assertEqual([r for r in results if r], [])

    def test_each_property_of_the_context_has_the_array_form_of_the_specification(self):
        properties = [k for k, v in TERMS.items() if isinstance(v, dict) and k not in ("type", "spdxId")]
        node = {"type": "Foo", "spdxId": NS + "#v", **{k: "x" for k in properties}}
        run = Run("spec-array-properties", "spdx3", one_package_document(node))
        losses, document = restored_by_this_file(run, "spdx3")
        self.assertGreater(len(properties), 100)
        self.assertEqual(digest(document), losses["input"]["contentSha256"])
        back = next(n for n in document["@graph"] if n.get("spdxId") == NS + "#v")
        self.assertEqual({k for k in properties if isinstance(back.get(k), list)}, ALWAYS_ARRAY)


if __name__ == "__main__":
    unittest.main()
