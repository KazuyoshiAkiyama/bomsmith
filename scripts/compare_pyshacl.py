#!/usr/bin/env python3
"""Compare `check` with pyshacl: compare_pyshacl.py [--documents N] [--seed N]

BOMSMITH names the binary. Needs `pip install pyshacl==0.40.2`.
Exit 0: equal results in each run that pyshacl finishes.
"""

import argparse
import json
import logging
import pathlib
import re
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import date

import pyshacl
import rdflib
from rdflib import OWL, RDF, RDFS, BNode, Graph, Literal, URIRef
from rdflib.collection import Collection
from rdflib.namespace import SH, XSD
from rdflib.plugins.sparql.operators import register_custom_function

from binary import BOMSMITH, ROOT
from random_checked import CONTEXT, CORE, random_checked

rdflib.NORMALIZE_LITERALS = False
rdflib.term._is_valid_uri = lambda _: True
logging.disable(logging.CRITICAL)
SOURCES = ROOT / "spec-sources"
CONTEXT_TYPES = {d["@id"]: d.get("@type") for d in CONTEXT.values() if isinstance(d, dict)}
PACKS = {"spdx-3.0.1": ["spdx-model.ttl"], **{name: [f"packs/{folder}/shapes/{folder}.ttl", "packs/lib/components.ttl"]
         for name, folder in (("core", "core"), ("ntia", "ntia"), ("cisa", "cisa"), ("cisa-vex", "cisa-vex"), ("bsi-tr-03183-2", "bsi"),
                              *((product, product) for product in ("blackduck", "checkmarx", "gitlab", "mend", "snyk")))}}
IDENTIFIERS = {kind: {i.lower() for i in ids} for kind, ids in json.loads((SOURCES / "spdx-license-ids.json").read_text(encoding="utf-8")).items() if isinstance(ids, list)}
DIGITS = {"adler32": 8, "md2": 32, "md4": 32, "md5": 32, "sha1": 40, "blake2b256": 64, "blake2b384": 96, "blake2b512": 128, "sha224": 56, "sha256": 64, "sha384": 96,
          "sha512": 128, "sha3_224": 56, "sha3_256": 64, "sha3_384": 96, "sha3_512": 128}
COMPONENTS_WITHOUT_VALUE = ("urn:bomsmith:sh:PurlConstraintComponent",)
FORMS = (("boolean", "true|false|True|False", "true"), ("decimal", r"-?[0-9]+(\.[0-9]+)?", "0.5"), ("Integer", "-?[0-9]+", "1"))
KEYWORDS = {"(", ")", "AND", "and", "OR", "or", "WITH", "with"}


def words(text):
    return re.findall(r"[()]|[^ \t\r\n()]+", text)


def is_license(word):
    known = IDENTIFIERS["licenses"]
    return word.lower() in known or word.endswith("+") and word[:-1].lower() in known or bool(re.fullmatch(r"(DocumentRef-[A-Za-z0-9.-]+:)?LicenseRef-[A-Za-z0-9.-]+", word))


def is_addition(word):
    return word.lower() in IDENTIFIERS["exceptions"] or bool(re.fullmatch(r"(DocumentRef-[A-Za-z0-9.-]+:)?AdditionRef-[A-Za-z0-9.-]+", word))


def is_expression(text):
    kinds = "".join("(" if w == "(" else ")" if w == ")" else "&" if w in ("AND", "and", "OR", "or") else "w" if w in ("WITH", "with")
                    else "b" if is_license(w) and is_addition(w) else "l" if is_license(w) else "a" if is_addition(w) else "?" for w in words(text))
    kinds, before = re.sub("[lb]w[ab]", "e", kinds), None
    kinds = re.sub("[lb]", "e", kinds)
    while kinds != before:
        kinds, before = re.sub(r"\(e\)|e&e", "e", kinds), kinds
    return kinds == "e"


def problem(text):
    unknown = [w for w in words(text) if w not in KEYWORDS and not is_license(w) and not is_addition(w)]
    return "" if is_expression(text) else f"unknown identifier {unknown[0]}" if unknown else "syntax error"


def digits(algorithm):
    return DIGITS.get(algorithm.removeprefix(CORE + "HashAlgorithm/"), 0)


def is_package_url(text):
    path, _, query = text.partition("#")[0].partition("?")
    kind, _, rest = path.removeprefix("pkg:").lstrip("/").partition("/")
    names = [rest, *(rest[:m.start()] for m in re.finditer("@", rest))]
    return (text.startswith("pkg:") and bool(re.fullmatch("[A-Za-z][A-Za-z0-9.-]*", kind)) and any(re.search("(^|/)[^/@]+/*$", n) for n in names)
            and all(re.fullmatch("([A-Za-z][A-Za-z0-9._-]*(=.*)?)?", q, re.S) for q in query.split("&")))


def package_url_type(text):
    return re.match("pkg:/*([^/]*)", text)[1].lower() if is_package_url(text) else ""


def is_cpe(text):
    value = r"((\?*|\*?)([a-zA-Z0-9._-]|\\[\\*?!\"#$%&'()+,/:;<=>@\[\]^`{|}~])+(\?*|\*?)|[*-])"
    parts = re.split(r"(?<!\\):", text)
    if text[:7] == "cpe:2.3":
        language = r"[a-zA-Z]{2,3}(-([a-zA-Z]{2}|[0-9]{3}))?|[*-]"
        return len(parts) == 13 and bool(re.fullmatch("[aho*-]", parts[2])) and all(re.fullmatch(language if i == 8 else value, p) for i, p in enumerate(parts) if i > 2)
    return bool(re.fullmatch(r"c[pP][eE]:/[AHOaho]?(:[A-Za-z0-9._~%-]*){0,6}", text))


def is_semantic_version(text):
    core, _, build = text.partition("+")
    numbers, _, before = core.partition("-")
    is_name = lambda part: bool(re.fullmatch("[0-9A-Za-z-]+", part))
    is_number = lambda part: bool(re.fullmatch("0|[1-9][0-9]*", part))
    return (numbers.count(".") == 2 and all(map(is_number, numbers.split("."))) and ("+" not in text or all(map(is_name, build.split("."))))
            and ("-" not in core or all(is_name(p) and (not p.isdigit() or is_number(p)) for p in before.split("."))))


def is_within(text, allowed):
    allowed = {i.lower() for i in re.split("[ ,]", allowed)}
    return is_expression(text) and all(w in KEYWORDS or is_addition(w) or w.lower() in allowed for w in words(text))


SETS = {file.stem: {line for line in file.read_text(encoding="utf-8").splitlines() if line and line[0] != "#"} for file in SOURCES.glob("packs/*/sets/*.txt")}
FUNCTIONS = {"purl.valid": is_package_url, "purl.type": package_url_type, "cpe.valid": is_cpe, "semver.valid": is_semantic_version, "license.valid": is_expression, "license.problem": problem,
             "license.within": is_within, "hash.digits": digits, "hash.valid": lambda a, value: len(value) == digits(a) and bool(re.fullmatch("[0-9a-fA-F]*", value)),
             "set.contains": lambda name, value: value in SETS[name]}


def register(name, function):
    register_custom_function(URIRef("urn:bomsmith:fn:" + name), lambda *terms: Literal(function(*map(str, terms))), override=True)


def shapes(files):
    graph = Graph()
    for file in files:
        graph.parse(data=(SOURCES / file).read_text(encoding="utf-8").replace("urn:bomsmith:sh:", "urn:bomsmith:sh#"), format="turtle")
    return graph


def with_equal_reading(value, name=None):
    """JSON-LD resolves a relative IRI.
    rdflib gives some ill-formed booleans and numbers a value."""
    if isinstance(value, dict):
        return {k: with_equal_reading(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [with_equal_reading(v, name) for v in value]
    definition = CONTEXT.get(name)
    kind = definition.get("@type", "") if isinstance(definition, dict) else ""
    if kind in ("@id", "@vocab") and "://" not in str(value):
        return "https://e.org/text/" + re.sub("[^A-Za-z0-9]", "-", str(value))
    form, other = next((f for end, *f in FORMS if kind.endswith(end)), (".*", ""))
    if not re.fullmatch(form, str(value), re.ASCII | re.DOTALL):
        return other
    return str(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else value


def key(node):
    return "_:" if isinstance(node, BNode) else str(node)


def with_added_triples(document, model):
    data = Graph() + document
    for triple in model.triples((None, RDFS.subClassOf, None)):
        data.add(triple)
    for individual in model.subjects(RDF.type, OWL.NamedIndividual):
        for kind in model.objects(individual, RDF.type):
            if kind != OWL.NamedIndividual:
                data.add((individual, RDF.type, kind))
    for relationship, _, kind in document.triples((None, URIRef(CORE + "relationshipType"), None)):
        for source in document.objects(relationship, URIRef(CORE + "from")):
            for target in document.objects(relationship, URIRef(CORE + "to")):
                if isinstance(kind, URIRef) and not isinstance(source, Literal):
                    data.add((source, URIRef("urn:bomsmith:rel:" + kind.rpartition("/RelationshipType/")[2]), target))
    return data


def component(iri):
    name = iri.removeprefix(str(SH)).removesuffix("ConstraintComponent")
    return {"SPARQL": "sparql", "QualifiedMinCount": "qualifiedMinCount"}.get(name, name[:1].lower() + name[1:] if iri.startswith(str(SH)) else iri.replace("sh#", "sh:"))


def expected(document, data, rules):
    _, report, _ = pyshacl.validate(data, shacl_graph=rules, advanced=False, inference="none", meta_shacl=False)
    individuals = {i for i in data.subjects(RDF.type) if (i, RDF.type, None) not in document}
    described = {*document.subjects(), *document.objects()} - individuals
    declared = {str(o) for o in document.objects(None, URIRef(CORE + "externalSpdxId")) if (URIRef(str(o)), RDF.type, None) not in document}

    def path(node):
        if node is None or isinstance(node, URIRef):
            return str(node or "")
        return " ".join(next(filter(None, ([str(i) for i in Collection(g, node)] for g in (report, rules)))))

    def rule_of(shape):
        while isinstance(shape, BNode):
            shape = rules.value(None, SH.property, shape)
        return str(shape).replace("sh#", "sh:")

    found = defaultdict(set)
    for result in report.subjects(RDF.type, SH.ValidationResult):
        focus, value = report.value(result, SH.focusNode), report.value(result, SH.value)
        name = component(str(report.value(result, SH.sourceConstraintComponent)))
        if (None, SH.detail, result) in report or focus not in described or name == "class" and isinstance(value, URIRef) and str(value) in declared:
            continue
        value = None if name in COMPONENTS_WITHOUT_VALUE else value
        shape, constraint = report.value(result, SH.sourceShape), report.value(result, SH.sourceConstraint)
        row = (key(focus), name, path(report.value(result, SH.resultPath)), "" if value is None else key(value),
               str(report.value(result, SH.resultSeverity)).rpartition("#")[2].lower(), rule_of(shape))
        # pyshacl gives each result of a component of a rule pack the message of the first one.
        has_message = ":" not in name and any(node and (node, SH.message, None) in rules for node in (shape, constraint))
        found[row].add(str(report.value(result, SH.resultMessage)) if has_message else None)
    return found


def is_date_time_stamp(text):
    zone = r"(Z|[+-](0[0-9]|1[0-3]):[0-5][0-9]|[+-]14:00)"
    time = r"(([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]+)?|24:00:00(\.0+)?)"
    if not re.fullmatch(f"[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}T{time}{zone}", text):
        return False
    try:
        return bool(date.fromisoformat(text[:10]))
    except ValueError:
        return False


def is_only_stricter(row, document):
    """rdflib accepts each text as an `xsd:dateTimeStamp`."""
    focus, name, path, value, *_ = row
    if name == "lessThanOrEquals":
        times = document.objects(None if focus == "_:" else URIRef(focus))
        return any(getattr(o, "datatype", None) == XSD.dateTimeStamp and not is_date_time_stamp(str(o)) for o in times)
    return name == "datatype" and CONTEXT_TYPES.get(path) == str(XSD.dateTimeStamp) and not is_date_time_stamp(value)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--documents", type=int, default=30)
    parser.add_argument("--seed", type=int, default=0)
    options = parser.parse_args()
    for name, function in FUNCTIONS.items():
        register(name, function)
    rules = {pack: shapes(files) for pack, files in PACKS.items()}
    count = Counter()
    with tempfile.TemporaryDirectory() as folder:
        source, report = pathlib.Path(folder, "in.json"), pathlib.Path(folder, "report.json")
        for seed in range(options.seed, options.seed + options.documents):
            text = with_equal_reading(random_checked(seed))
            source.write_text(json.dumps(text), encoding="utf-8")
            arguments = [a for pack in PACKS for a in ("--pack", pack)]
            done = subprocess.run([BOMSMITH, "check", "spdx3", SOURCES / "spdx-context.jsonld", source, report, *arguments], capture_output=True, text=True)
            if done.returncode not in (0, 1):
                raise SystemExit(f"seed {seed}: {done.stderr}")
            document = Graph().parse(data=json.dumps({**text, "@context": CONTEXT}), format="json-ld")
            data = with_added_triples(document, rules["spdx-3.0.1"])
            for pack in json.loads(report.read_text(encoding="utf-8"))["checks"]:
                actual = defaultdict(set)
                for r in pack["results"]:
                    value = "" if r["component"] in COMPONENTS_WITHOUT_VALUE else re.sub("^_:.*", "_:", r.get("value", ""))
                    actual[re.sub("^_:.*", "_:", r["focus"]), r["component"], " ".join(r["path"]), value, r["severity"], r["rule"]].add(r["message"])
                try:
                    wanted = expected(document, data, rules[pack["id"]])
                except TypeError:  # pyshacl stops at sh:lessThanOrEquals with two values that have no order.
                    count["unfinished"] += 1
                    continue
                extra = {row for row in actual.keys() - wanted.keys() if not is_only_stricter(row, document)}
                missing = wanted.keys() - actual.keys()
                other_message = {row for row in wanted.keys() & actual.keys() if None not in wanted[row] and wanted[row] != actual[row]}
                count.update(runs=1, results=len(wanted), stricter=len(actual.keys() - wanted.keys() - extra), differences=len(extra) + len(missing) + len(other_message))
                for side, rows in (("only check", extra), ("only pyshacl", missing), ("other message", other_message)):
                    for row in sorted(rows)[:3]:
                        print(f"seed {seed}, {pack['id']}, {side}: {row} {wanted.get(row, '')} {actual.get(row, '')}")
    print("\t".join(f"{name}={count[name]}" for name in ("runs", "unfinished", "results", "stricter", "differences")))
    return 1 if count["differences"] or not count["results"] else 0


if __name__ == "__main__":
    sys.exit(main())
