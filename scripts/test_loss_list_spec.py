#!/usr/bin/env python3
import hashlib
import itertools
import json
import pathlib
import random
import re
import subprocess
import unittest
from collections import Counter, defaultdict, namedtuple
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal

from test_loss_list import CASES, CONTEXT, BOMSMITH, ROOT, Run, one_package_document
from test_round_trip import NS, doc, pkg

SPEC = (ROOT / "docs" / "loss-list.md").read_text(encoding="utf-8")
TERMS = json.loads(pathlib.Path(CONTEXT).read_text(encoding="utf-8"))["@context"]
RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
XSD = "http://www.w3.org/2001/XMLSchema#"
CREATION_INFO = "https://spdx.org/rdf/3.0.1/terms/Core/CreationInfo"
ALWAYS_ARRAY = set(re.search(r"<!-- array properties -->\n```text\n(.*?)```", SPEC, re.S).group(1).split())
CLASSES_WITH_ID = set(re.search(r"<!-- classes with @id -->\n```text\n(.*?)```", SPEC, re.S).group(1).split())
IDENTIFIERS = {"SPDX2": ("SPDXID", "licenseId"), "SPDX3": ("spdxId", "@id"), "CycloneDX": ("bom-ref",)}


Term = namedtuple("Term", "kind text datatype", defaults=[None])
Place = namedtuple("Place", "element path is_member")
Fact = namedtuple("Fact", "place kind text")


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


def triples_of(document):
    out, count = set(), 0

    def reference(s):
        term = TERMS.get(s)
        return Term("blank", s[2:]) if s.startswith("_:") else Term("iri", s if term is None else term if isinstance(term, str) else term["@id"])

    def literal(v, datatype):
        if isinstance(v, bool):
            return Term("literal", json.dumps(v), datatype or XSD + "boolean")
        if isinstance(v, str):
            return Term("literal", v, datatype or XSD + "string")
        return Term("literal", number_text(v), datatype or XSD + ("integer" if v == int(v) else "decimal"))

    def value(term, v):
        kind = term.get("@type")
        if isinstance(v, dict):
            return node(v)
        if isinstance(v, str) and kind == "@id":
            return reference(v)
        if isinstance(v, str) and kind == "@vocab":
            own = term.get("@context", {}).get("@vocab")
            return reference(v) if v in TERMS or own is None or ":" in v else Term("iri", own + v)
        return literal(v, None if kind in ("@id", "@vocab") else kind)

    def node(fields):
        nonlocal count
        name = fields.get("spdxId", fields.get("@id"))
        count += name is None
        subject = Term("blank", f" {count}") if name is None else reference(name)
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
    blanks = {t for s, _, o in triples for t in (s, o) if t.kind == "blank"}

    def label(node, known):
        rows = []
        for p, o in nodes.get(node, ()):
            value = {"iri": o.text} if o.kind == "iri" else {"label": known[o].text} if o.kind == "blank" else {"text": o.text, "datatype": o.datatype}
            rows.append({"property": p, **value})
        return Term("blank", "b" + digest(rows)[:32])
    known, waiting = {}, blanks
    while ready := {b for b in waiting if all(o in known for _, o in nodes.get(b, ()) if o.kind == "blank")}:
        known.update({b: label(b, known) for b in ready})
        waiting = waiting - ready
    known.update({b: Term("blank", "b") for b in waiting})
    for _ in range(65):
        known.update({b: label(b, known) for b in waiting})
    return known


def copied(nodes):
    types = {o for rows in nodes.values() for p, o in rows if p == RDF_TYPE}
    has_no_size = lambda n: n not in nodes or n in types or (RDF_TYPE, Term("iri", CREATION_INFO)) in nodes[n]
    sizes = {}
    for _ in range(17):
        for node, rows in nodes.items():
            if node.kind == "blank" and node not in sizes and not has_no_size(node):
                parts = [o for _, o in rows if o.kind == "blank" and not has_no_size(o)]
                if all(o in sizes for o in parts):
                    size = 1 + sum(len(o.text.encode()) for _, o in rows if o.kind != "blank") // 1024 + sum(sizes[o] for o in parts)
                    if size <= 16:
                        sizes[node] = size
    return set(sizes)


def with_copies(triples):
    nodes, out, count = by_subject(triples), set(), itertools.count()
    copies, held = copied(nodes), {o for _, _, o in triples}

    def add(subject, rows):
        for p, o in rows:
            if o in copies:
                copy = Term("blank", f"copy {next(count)}")
                add(copy, nodes[o])
                o = copy
            out.add((subject, p, o))
    for node, rows in nodes.items():
        if node not in copies or node not in held:
            add(node, rows)
    return out


NAMES = {}
for _name in sorted((k for k in TERMS if not k.startswith("@")), reverse=True):
    _iri = TERMS[_name] if isinstance(TERMS[_name], str) else TERMS[_name].get("@id", _name)
    if not _iri.startswith("@"):
        NAMES[_iri] = _name


def written_form(triples):
    triples = with_copies(triples)
    nodes = by_subject(triples)
    holders = Counter(o for _, _, o in triples if o.kind == "blank")
    types = {o for _, p, o in triples if p == RDF_TYPE}
    is_held_once = lambda o: holders[o] == 1 and o not in types
    from_graph = [n for n in nodes if n.kind == "iri" or not (n in holders and is_held_once(n))]
    inside = []
    for n in from_graph:
        for _, o in nodes.get(n, ()):
            if o.kind == "blank" and is_held_once(o):
                inside.append(o)
                from_graph.append(o)
    levels = {}
    for n in reversed(inside):
        level = 1 + max((levels.get(o, 0) for _, o in nodes.get(n, ())), default=0)
        levels[n] = level if level < 30 else 0
    held = lambda o: is_held_once(o) and levels.get(o) != 0

    def value(name, o, is_nested):
        term = TERMS.get(name)
        kind, own = (term.get("@type"), term.get("@context", {}).get("@vocab")) if isinstance(term, dict) else (None, None)
        reference = kind in ("@id", "@vocab")
        if o.kind == "blank":
            return fields(o, is_nested) if is_nested(o) else "_:" + o.text if reference else {"@id": "_:" + o.text}
        if o.kind == "iri":
            if not reference:
                return {"spdxId": o.text}
            rest = o.text[len(own):] if kind == "@vocab" and own and o.text.startswith(own) else ""
            return rest if rest and ":" not in rest and rest not in TERMS else NAMES.get(o.text, o.text)
        text, datatype = o.text, o.datatype
        if datatype in (XSD + "integer", XSD + "nonNegativeInteger", XSD + "positiveInteger"):
            return int(text) if re.fullmatch(r"0|-?[1-9][0-9]*", text) else text
        if datatype == XSD + "boolean" and text in ("true", "false"):
            return text == "true"
        if datatype == XSD + "decimal" and (kind is None or reference) and re.fullmatch(r"-?[0-9]+\.[0-9]+", text) and number_text(text) == text:
            return Decimal(text)
        return text

    def fields(node, is_nested):
        reached.add(node)
        values = defaultdict(list)
        for p, o in nodes[node]:
            name = "type" if p == RDF_TYPE else NAMES.get(p, p)
            values[name].append(("_:" + o.text if o.kind == "blank" else NAMES.get(o.text, o.text)) if p == RDF_TYPE else value(name, o, is_nested))
        return {k: vs if len(vs) > 1 or k in ALWAYS_ARRAY else vs[0] for k, vs in values.items()}
    def write(node, is_nested):
        has_id = any(p == RDF_TYPE and NAMES.get(o.text) in CLASSES_WITH_ID for p, o in nodes[node])
        name = {"@id" if has_id else "spdxId": node.text} if node.kind == "iri" else {"@id": "_:" + node.text}
        graph.append({**name, **fields(node, is_nested)})
    reached, graph = set(), []
    for node in [n for n in nodes if n.kind == "iri" or not (n in holders and held(n))]:
        write(node, held)
    for node in [n for n in nodes if n not in reached]:
        write(node, lambda o: False)
    return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": graph}


def spdx3_form(triples, pairs):
    term = lambda s: Term("blank", s[2:]) if s.startswith("_:") else Term("iri", s)
    names = lambda is_label: {term(r["converted"]): term(r["original"]) for r in pairs if r["converted"].startswith("_:") == is_label}
    triples = renamed(triples, names(False))
    triples = renamed(triples, labels(triples))
    return without_empty(written_form(renamed(triples, names(True))))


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
            at(Place(element, (*path, k), False), x)

    def at(place, v):
        name = identifier(v, keys)
        if name in elements:
            out[Fact(place, "element", name)] = name
            fields(name, (), v)
        elif not place.is_member and isinstance(v, dict) and v:
            fields(place.element, place.path, v)
        elif not place.is_member and isinstance(v, list) and v:
            for x in v:
                at(place._replace(is_member=True), x)
        else:
            out[Fact(place, "value", canonical(v))] = v
    fields("", (), document)
    return out


def document_from(found):
    rows = defaultdict(list)
    for fact, v in found.items():
        rows[fact.place.element].append((fact.place.path, fact.place.is_member, fact.kind, v))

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
        return Place(location["element"], path, True)
    return Place(location["element"], (*path, "-" if last == "~2" else unescape(last)), False)


def restored(losses, back, output_is_changed=False):
    source = losses["from"]
    keys = IDENTIFIERS["CycloneDX" if source["format"] == "CycloneDX" else "SPDX2" if source["version"] == "2.3" else "SPDX3"]
    once = {i for i, n in Counter(identifiers(back, keys)).items() if n == 1 and i}
    elements = once - set(losses["convertedOnly"])
    found = facts(back, elements, keys)

    def fact(entry, key):
        place = place_of(entry["location"])
        if key + "Element" in entry:
            return Fact(place, "element", entry[key + "Element"]), entry[key + "Element"]
        return (Fact(place, "value", canonical(entry[key])), entry[key]) if key in entry else (None, None)
    rows = [(entry, fact(entry, "original"), fact(entry, "converted")) for entry in losses["losses"]]
    applied = applicable(rows, found, elements, keys) if output_is_changed else rows
    for _, _, (converted, _) in applied:
        if converted:
            del found[converted]
    for _, (original, value), _ in applied:
        if original:
            found[original] = value
    document = document_from(found)
    there = facts(document, elements, keys)
    applied = [entry for entry, (original, _), _ in applied if original is None or original in there]
    return document, [entry for entry, _, _ in rows if entry not in applied]


def applicable(rows, found, elements, keys):
    type_of = lambda v: canonical("Relationship" if v["type"] == "LifecycleScopedRelationship" else v["type"]) if isinstance(v, dict) and "type" in v else ""
    group = lambda entry, v: (entry["location"]["element"], entry["location"]["field"], type_of(v))
    changed = {group(e, v) for e, _, (converted, v) in rows if converted and converted.place.is_member and converted not in found}
    in_changed_group = lambda e, fact, v: fact is not None and fact.place.is_member and group(e, v) in changed
    rows = [r for r in rows if not in_changed_group(r[0], *r[1]) and not in_changed_group(r[0], *r[2])]
    removed = {converted for _, _, (converted, _) in rows}
    places = {f.place for f in found if f not in removed}
    single = {(p.element, p.path[:n]) for p in places for n in range(len(p.path))} | {p[:2] for p in places if not p.is_member}
    filled = single | {p[:2] for p in places}

    related = [v for f, v in found.items() if f.place.path == ("relationships",) and isinstance(v, dict)]
    bare = lambda i: i.split(":", 1)[1] if isinstance(i, str) and i.startswith("DocumentRef-") and ":" in i else i
    ends = {(bare(r.get("spdxElementId")), r.get("relationshipType"), bare(r.get("relatedSpdxElement"))) for r in related}
    became = {("documentDescribes",): ("DESCRIBES", "DESCRIBED_BY"), ("hasFiles",): ("CONTAINS", "CONTAINED_BY")}

    def has_relationship(place, member):
        kind, inverse = became[place.path]
        owner, member = place.element or "SPDXRef-DOCUMENT", bare(member)
        return (owner, kind, member) in ends or (member, inverse, owner) in ends

    def fits(entry, original, converted):
        if converted[0]:
            return converted[0] in found
        if keys == IDENTIFIERS["SPDX2"] and entry["kind"] != "unresolved-reference" and original[0].place.path in became and isinstance(original[1], str) and not has_relationship(original[0].place, original[1]):
            return False
        if original[0].kind == "value" and identifier(original[1], keys) in elements:
            return False
        place = original[0].place
        return place[:2] not in (single if place.is_member else filled)
    return [row for row in rows if fits(*row)]


BACK = {"json": "spdx3", "tv": "spdx3", "spdx3": "json", "spdx3-to-cdx": "cdx", "cdx": "spdx3-to-cdx"}


def read(path):
    return json.loads(path.read_text(encoding="utf-8"), parse_float=Decimal)


def bomsmith(*args):
    return subprocess.run([str(BOMSMITH), *map(str, args)], capture_output=True, text=True, timeout=60, check=True).stdout


def content(run, direction):
    document = read(run.source)
    if direction.startswith("spdx3"):
        return spdx3_form(triples_of(document), [])
    return document if direction == "cdx" else without_empty(document)


def restored_by_this_file(run, direction, output_is_changed=False):
    losses, back = read(run.path("losses")), run.path("back")
    bomsmith("convert", BACK[direction], CONTEXT, run.path("out"), back, run.path("back-report"))
    document = spdx3_form(triples_of(read(back)), losses["renamed"]) if direction.startswith("spdx3") else read(back)
    return losses, *restored(losses, document, output_is_changed)


def random_graph(seed):
    r = random.Random(seed)
    names = [f"_:n{i}" for i in range(r.randint(1, 9))]
    keys = ["x", "to", "comment", "software_primaryPurpose", "ai_energyQuantity", "verifiedUsing", "createdBy", "creationInfo"]
    scalars = ["1", 1, 1.5, 2.0, -0.0, True, "true", "", "\u0001\t\u3042", "library", "a:b", "https://e.org/x", "y" * 1100, 10 ** 20, 0.000001]

    def value(depth):
        pick = r.random()
        if pick < 0.45:
            return r.choice(scalars)
        return {"@id": r.choice(names)} if pick < 0.8 or depth > 2 else fields(depth + 1)

    def fields(depth):
        kinds = r.choice(["Foo", "Foo", "Hash", "CreationInfo", ["Foo", "Hash"], [r.choice(names), "Foo"]])
        return {**({"type": kinds} if r.random() < 0.8 else {}),
                **{k: [value(depth) for _ in range(r.randint(1, 3))] if r.random() < 0.4 else value(depth) for k in r.sample(keys, r.randint(0, 3))}}
    tops = [{"spdxId": f"{NS}#{i}", **fields(0), "type": "Foo"} for i in range(3)]
    return one_package_document(*tops, *({"@id": n, **fields(0)} for n in names if r.random() < 0.8))


def change_one_value(seed):
    def change(document):
        r, places = random.Random(seed), []

        def walk(v):
            for k in v if isinstance(v, dict) else range(len(v)):
                if k not in ("@context", "spdxVersion", "bomFormat", "specVersion", "SPDXID", "spdxId", "@id", "bom-ref", "type"):
                    places.append((v, k))
                    if isinstance(v[k], (dict, list)):
                        walk(v[k])
        walk(document)
        holder, key = r.choice(places)
        if isinstance(holder[key], str) and r.random() < 0.6:
            holder[key] += "-changed"
        else:
            del holder[key]
    return change


def limits_document():
    def chain(name, length, **last):
        link = lambda i: {"x": {"@id": f"_:{name}{i + 1}"}} if i < length else {"name": name, **last}
        return [{"@id": f"_:{name}{i}", "type": "Foo", **link(i)} for i in range(1, length + 1)]
    chains = {"n16": chain("n16", 16), "n17": chain("n17", 17), "n40": chain("n40", 40), "n70": chain("n70", 70),
              "b15": chain("b15", 1, text="x" * 15000), "b16": chain("b16", 1, text="x" * 16000), "b17": chain("b17", 1, text="x" * 17000),
              "utf8": chain("utf8", 1, text="\u3042" * 5400)}
    shared = [{"type": "Foo", "spdxId": f"{NS}#{i}", **{k: {"@id": f"_:{k}1"} for k in chains}, "nothing": {"@id": "_:nothing"}} for i in "ab"]
    texts = {"type": "Foo", "spdxId": NS + "#c", "decimals": [1.5, "1.5", 2, "2", True, "true"], "ai_energyQuantity": 1.5,
             "software_primaryPurpose": ["library", "a:b", "Agent", "https://spdx.org/rdf/3.0.1/terms/Software/SoftwarePurpose/a:b",
                                         "https://spdx.org/rdf/3.0.1/terms/Software/SoftwarePurpose/Agent"], "a-/b~": {"-": {"-": 1}}}
    return one_package_document(*shared, texts, *(n for c in chains.values() for n in c))


class SecondImplementation(unittest.TestCase):

    def test_the_canonical_text(self):
        value = json.loads('{"b":[3,1.50,5.0,1e2,1E-3,-0.0,3,"\\t\\u0001\\"\\u007f"],"A":null,"\U0001f600":1,"\uffff":true}', parse_float=Decimal)
        self.assertEqual(canonical(value), '{"A":null,"b":["\\t\\u0001\\"\x7f",0,0.001,1.5,100,3,5],"\uffff":true,"\U0001f600":1}')

    def test_every_document_comes_back_with_the_digest_of_its_loss_list(self):
        cases = [(direction, f"spec-{direction}-{name}", source) for direction, sources in CASES for name, source in sources().items()]
        graphs = {"limits": limits_document(), **{f"graph-{seed}": random_graph(seed) for seed in range(150)}}
        cases += [(direction, f"spec-{direction}-{name}", graph) for direction in ("spdx3", "spdx3-to-cdx") for name, graph in graphs.items()]

        def check(case):
            direction, name, source = case
            run = Run(name, direction, source)
            if run.code == 2:
                return None
            losses, document, _ = restored_by_this_file(run, direction)
            wanted = losses["input"].get("contentSha256")
            digests = {digest(document)} | ({digest(content(run, direction))} if direction != "tv" else set())
            return None if wanted is None or digests == {wanted} else f"{direction} {name}"
        with ThreadPoolExecutor() as pool:
            results = list(pool.map(check, cases))
        self.assertGreater(len(results), 200)
        self.assertEqual([r for r in results if r], [])

    def test_the_same_entries_apply_to_a_changed_output(self):
        cases = [(direction, name, source, seed) for direction, sources in CASES for name, source in sources().items()
                 if not name.startswith("random") for seed in range(8)]

        def check(case):
            direction, name, source, seed = case
            run = Run(f"changed-{direction}-{name}-{seed}", direction, source, change_output=change_one_value(seed))
            if run.code == 2 or run.restore().restore_code == 2:
                return None
            try:
                _, document, not_applied = restored_by_this_file(run, direction, output_is_changed=True)
            except subprocess.CalledProcessError:
                return None
            theirs = read(run.path("restored")) if not direction.startswith("spdx3") else None
            same = canonical(run.report["notApplied"]) == canonical(not_applied) and (theirs is None or canonical(theirs) == canonical(document))
            return same or f"{direction} {name} {seed}"
        with ThreadPoolExecutor() as pool:
            results = list(pool.map(check, cases))
        self.assertGreater(results.count(True), 250)
        self.assertEqual([r for r in results if isinstance(r, str)], [])

    def test_a_value_above_or_below_a_change_does_not_apply(self):
        def change_output(output):
            next(n for n in output["@graph"] if n["type"] == "CreationInfo")["created"] = "2020-01-01T00:00:00Z"

        def lost(field, value):
            return {"kind": "other-form", "action": "dropped", "location": {"element": "", "field": field}, "original": value, "detail": ""}
        for field, value in (("/creationInfo", {}), ("/creationInfo", "x"), ("/creationInfo/-", "x"), ("/creationInfo/created/-", "x"), ("/free/-", "x")):
            with self.subTest(field=field, value=value):
                run = Run("spec-above", "json", doc(packages=[pkg()]), change_output=change_output,
                          change_losses=lambda losses: losses["losses"].append(lost(field, value))).restore()
                _, document, not_applied = restored_by_this_file(run, "json", output_is_changed=True)
                self.assertEqual(canonical(document), canonical(read(run.path("restored"))))
                self.assertEqual(canonical(not_applied), canonical(run.report["notApplied"]))
                self.assertEqual([e["original"] for e in not_applied if e["location"]["field"] == field], [] if field == "/free/-" else [value])

    def test_each_property_of_the_context_has_the_array_form_of_the_specification(self):
        properties = [k for k, v in TERMS.items() if isinstance(v, dict) and k not in ("type", "spdxId")]
        node = {"type": "Foo", "spdxId": NS + "#v", **{k: "x" for k in properties}}
        run = Run("spec-array-properties", "spdx3", one_package_document(node))
        losses, document, _ = restored_by_this_file(run, "spdx3")
        self.assertGreater(len(properties), 100)
        self.assertEqual(digest(document), losses["input"]["contentSha256"])
        back = next(n for n in document["@graph"] if n.get("spdxId") == NS + "#v")
        self.assertEqual({k for k in properties if isinstance(back.get(k), list)}, ALWAYS_ARRAY)

    def test_each_class_of_the_context_has_the_key_of_the_specification(self):
        classes = sorted(k for k, v in TERMS.items() if isinstance(v, str) and k.split("_")[-1][:1].isupper())
        nodes = [{"type": c, "spdxId": f"{NS}#class-{c}"} for c in classes]
        run = Run("spec-classes", "spdx3", one_package_document(*nodes))
        losses, document, _ = restored_by_this_file(run, "spdx3")
        self.assertEqual(digest(document), losses["input"]["contentSha256"])
        self.assertLess(CLASSES_WITH_ID, set(classes))
        found = {n["type"] for n in document["@graph"] if n.get("@id", "").startswith(NS + "#class-")}
        self.assertEqual(found, CLASSES_WITH_ID)


if __name__ == "__main__":
    unittest.main()
