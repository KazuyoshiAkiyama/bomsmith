#!/usr/bin/env python3
"""Inventory of the SPARQL queries in the rule packs (P1 stage 2, item I1).

Reads every Turtle file under spec-sources/packs with rdflib, finds the
SHACL-SPARQL queries (sh:select / sh:ask), parses each with rdflib's SPARQL
parser and prints one JSON object per query with the features used. The
same features are computed independently with spargebra by
`cargo run -p xtask -- sparql-features`; `--compare FILE` checks that both
agree.

Usage:
  python3 -I scripts/sparql_inventory.py [--compare rust.json] [--markdown]
"""

import hashlib
import json
import sys
from pathlib import Path

from rdflib import BNode, Graph, Literal, Namespace, RDF, URIRef, Variable
from rdflib.paths import AlternativePath, InvPath, MulPath, NegatedPath, SequencePath
from rdflib.plugins.sparql.algebra import translateGroupGraphPattern
from rdflib.plugins.sparql.parser import parseQuery
from rdflib.plugins.sparql.algebra import translateQuery
from rdflib.plugins.sparql.parserutils import CompValue

SH = Namespace("http://www.w3.org/ns/shacl#")
ROOT = Path(__file__).resolve().parent.parent
PACKS = ROOT / "spec-sources" / "packs"
PATH_PLACEHOLDER = "<urn:bomsmith:inventory:PATH>"

# Operators counted exactly; the others are reported as present or absent.
COUNTED = {"union", "exists", "not-exists", "values", "minus", "leftjoin",
           "service", "subquery", "group", "distinct", "extend"}


def owner_of(g, node):
    """The shape or constraint component a query belongs to, and its role."""
    for s, p in g.subject_predicates(node):
        if p == SH.sparql:
            return s, "constraint"
        if p in (SH.validator, SH.nodeValidator, SH.propertyValidator):
            role = {SH.validator: "validator", SH.nodeValidator: "node-validator",
                    SH.propertyValidator: "property-validator"}[p]
            return s, role
    return None, "unknown"


def parameters(g, component):
    names = []
    for param in g.objects(component, SH.parameter):
        for path in g.objects(param, SH.path):
            names.append(str(path).rsplit(":", 1)[-1].rsplit("#", 1)[-1].rsplit("/", 1)[-1])
    return sorted(names)


def prebound(role, kind, params):
    """Variables SHACL 1.0 pre-binds (sections 5.3.1 and 6.3)."""
    names = {"this", "currentShape", "shapesGraph"}
    if role != "constraint":
        names |= set(params)
        if kind == "ask":
            names.add("value")
    return names


class Walk:
    def __init__(self):
        self.ops = {}
        self.functions = set()
        self.paths = set()
        self.vars = set()
        self.own = set()       # variables outside the EXISTS bodies
        self.exists = []       # per EXISTS body: (kind, body Walk, enclosing Walks)
        self.ancestors = []
        self.bound = set()   # variables bound with AS (BIND, SELECT expressions)

    def var(self, v):
        self.vars.add(str(v))
        self.own.add(str(v))

    def exists_body(self, kind, graph):
        """Walk an EXISTS body separately, to see which variables it shares
        with the rest of the query (the substitution in SPARQL 1.1 section
        18.6 matters only for those), then merge it."""
        if graph.name.startswith("GroupGraph"):
            graph = translateGroupGraphPattern(graph)
        sub = Walk()
        sub.ancestors = [self] + self.ancestors
        sub.visit(graph)
        self.exists.append((kind, sub, sub.ancestors))
        for k, n in sub.ops.items():
            self.ops[k] = self.ops.get(k, 0) + n
        self.functions |= sub.functions
        self.paths |= sub.paths
        self.vars |= sub.vars
        self.bound |= sub.bound
        self.exists.extend(sub.exists)

    def op(self, name):
        self.ops[name] = self.ops.get(name, 0) + 1

    def path(self, p, closure=False):
        """Record the path operators. A sequence outside a closure (`*`, `+`,
        `?`) is rewritten to a join of triple patterns by the algebra
        translation (SPARQL 1.1 section 18.2.2.4), so spargebra never sees it;
        `seq-closure` marks the sequences that survive translation."""
        if isinstance(p, SequencePath):
            self.paths.add("seq-closure" if closure else "seq")
            for x in p.args:
                self.path(x, closure)
        elif isinstance(p, AlternativePath):
            self.paths.add("alt")
            for x in p.args:
                self.path(x, closure)
        elif isinstance(p, InvPath):
            self.paths.add("inv")
            self.path(p.arg, closure)
        elif isinstance(p, MulPath):
            self.paths.add({"*": "zero-or-more", "+": "one-or-more", "?": "zero-or-one"}[p.mod])
            self.path(p.path, True)
        elif isinstance(p, NegatedPath):
            self.paths.add("negated")

    def triple(self, t):
        for x in t:
            if isinstance(x, Variable):
                self.var(x)
        if not isinstance(t[1], (URIRef, Variable)):
            self.path(t[1])

    def visit(self, v, top=False):
        if isinstance(v, Variable):
            self.var(v)
        elif isinstance(v, (list, tuple, set)):
            for x in v:
                self.visit(x)
        elif isinstance(v, dict) and not isinstance(v, CompValue):
            for x in v.values():
                self.visit(x)
        elif isinstance(v, CompValue):
            self.comp(v, top)

    def comp(self, c, top):
        n = c.name
        if n in ("SelectQuery", "AskQuery"):
            if not top:
                self.op("subquery")
        elif n == "BGP":
            if c.get("triples"):
                self.op("bgp")
            for t in c.get("triples") or []:
                self.triple(t)
            return
        elif n == "Filter":
            self.op("filter")
        elif n == "Join":
            # rdflib joins with an empty group; count only real joins
            if not (is_empty(c.get("p1")) or is_empty(c.get("p2"))):
                self.op("join")
        elif n == "LeftJoin":
            self.op("leftjoin")
        elif n == "Union":
            self.op("union")
        elif n == "Minus":
            self.op("minus")
        elif n == "Extend":
            self.op("extend")
            self.bound.add(str(c.get("var")))
        elif n == "Project":
            self.op("project")
        elif n == "Distinct":
            self.op("distinct")
        elif n == "Reduced":
            self.op("reduced")
        elif n in ("Group", "AggregateJoin"):
            if n == "Group":
                self.op("group")
        elif n == "OrderBy":
            self.op("orderby")
        elif n == "Slice":
            self.op("slice")
        elif n == "Graph":
            self.op("graph")
        elif n == "ServiceGraphPattern":
            self.op("service")
        elif n in ("values", "InlineData", "InlineDataFull"):
            self.op("values")
        elif n == "Builtin_EXISTS":
            self.op("exists")
            self.exists_body("EXISTS", c.graph)
            return
        elif n == "Builtin_NOTEXISTS":
            self.op("not-exists")
            self.exists_body("NOT EXISTS", c.graph)
            return
        elif n == "RelationalExpression":
            # spargebra writes != as !(=) and NOT IN as !(IN); name them alike
            op = str(c.op)
            self.functions.update({"=": ["op:="], "!=": ["op:=", "op:!"], "IN": ["op:IN"],
                                   "NOT IN": ["op:IN", "op:!"]}.get(op, ["op:" + op]))
        elif n == "ConditionalAndExpression":
            self.functions.add("op:&&")
        elif n == "ConditionalOrExpression":
            self.functions.add("op:||")
        elif n == "UnaryNot":
            self.functions.add("op:!")
        elif n == "UnaryMinus":
            self.functions.add("op:u-")
        elif n == "UnaryPlus":
            self.functions.add("op:u+")
        elif n in ("AdditiveExpression", "MultiplicativeExpression"):
            self.functions.update("op:" + o for o in (c.get("op") or []))
        elif n.startswith("Builtin_"):
            self.functions.add(n[len("Builtin_"):].upper())
        elif n == "Function":
            self.functions.add(str(c.iri))
        for k, x in c.items():
            if k in ("_vars", "PV", "_vars_"):
                if k == "PV":
                    self.visit(x)
                continue
            self.visit(x)


def is_empty(p):
    return isinstance(p, CompValue) and p.name == "BGP" and not p.get("triples")


def features(text, kind):
    q = text.replace("$PATH", PATH_PLACEHOLDER)
    algebra = translateQuery(parseQuery(q)).algebra
    w = Walk()
    w.visit(algebra, top=True)
    if "$PATH" in text:
        w.paths.add("$PATH")
    return w


def inventory():
    rows = []
    for ttl in sorted(PACKS.rglob("*.ttl")):
        g = Graph()
        g.parse(ttl, format="turtle")
        for pred, kind in ((SH.select, "select"), (SH.ask, "ask")):
            for node, text in g.subject_objects(pred):
                owner, role = owner_of(g, node)
                params = parameters(g, owner) if role != "constraint" and owner is not None else []
                w = features(str(text), kind)
                pre = prebound(role, kind, params)
                ops = {k: v for k, v in sorted(w.ops.items())}
                violations = []
                for forbidden in ("minus", "service", "values"):
                    if forbidden in ops:
                        violations.append(forbidden.upper())
                rebound = sorted(w.bound & pre)
                if rebound:
                    violations.append("AS ?" + ",".join(rebound))
                if "subquery" in ops:
                    violations.append("SUBQUERY(check projection)")
                bodies = []
                for ekind, sub, ancestors in w.exists:
                    outside = set().union(*(a.own for a in ancestors))
                    shared = sorted(sub.vars & outside)
                    bodies.append({
                        "kind": ekind,
                        "shared": shared,
                        "shared_not_prebound": [v for v in shared if v not in pre],
                        "body_ops": sorted(sub.ops),
                    })
                rows.append({
                    "file": str(ttl.relative_to(PACKS)),
                    "key": hashlib.sha256(str(text).encode()).hexdigest()[:12],
                    "owner": str(owner) if isinstance(owner, URIRef) else "_:blank",
                    "role": role,
                    "form": kind,
                    "ops": ops,
                    "functions": sorted(w.functions),
                    "paths": sorted(w.paths),
                    "prebound_used": sorted((w.vars | ({"PATH"} if "$PATH" in w.paths else set())) & (pre | {"PATH"})),
                    "parameters": params,
                    "appendix_a": violations,
                    "exists_bodies": bodies,
                })
    rows.sort(key=lambda r: (r["file"], r["key"]))
    return rows


def comparable(r):
    ops = r["ops"]
    return {
        "form": r["form"],
        "counted": {k: v for k, v in ops.items() if k in COUNTED},
        "present": sorted(k for k in ops if k not in COUNTED
                          and not (r["form"] == "ask" and k == "project")),
        "functions": r["functions"],
        # see Walk.path: only sequences inside closures survive translation
        "paths": sorted({"seq" if x == "seq-closure" else x for x in r["paths"] if x != "seq"}),
    }


def compare(rows, other_path):
    other = {(o["file"], o["key"]): o for o in json.loads(Path(other_path).read_text())}
    mine = {(r["file"], r["key"]): r for r in rows}
    problems = []
    for k in sorted(set(mine) | set(other)):
        if k not in other:
            problems.append(f"{k}: only rdflib found it")
        elif k not in mine:
            problems.append(f"{k}: only spargebra found it")
        else:
            a, b = comparable(mine[k]), other[k]
            for field in ("form", "counted", "present", "functions", "paths"):
                if a[field] != b[field]:
                    problems.append(f"{k} {field}: rdflib={a[field]} spargebra={b[field]}")
    return problems


def short(iri):
    for prefix, name in (("urn:bomsmith:sh:", "bsm:"), ("urn:bomsmith:fn:", "fn:")):
        if iri.startswith(prefix):
            return name + iri[len(prefix):]
    for sep in ("#", "/"):
        if sep in iri:
            return iri.rsplit(sep, 1)[-1]
    return iri


def markdown(rows):
    out = ["| File | Owner | Role | Form | Operation | Function | Path | Pre-bound | Appendix A |",
           "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for r in rows:
        ops = ", ".join(f"{k}×{v}" if v > 1 else k for k, v in r["ops"].items())
        fns = ", ".join(short(f) for f in r["functions"] if not f.startswith("op:"))
        out.append("| {} | {} | {} | {} | {} | {} | {} | {} | {} |".format(
            r["file"], short(r["owner"]), r["role"], r["form"].upper(), ops, fns,
            ", ".join(r["paths"]) or "—",
            ", ".join("$" + v for v in r["prebound_used"]),
            ", ".join(r["appendix_a"]) or "conforms"))
    return "\n".join(out)


def main(argv):
    rows = inventory()
    if "--compare" in argv:
        problems = compare(rows, argv[argv.index("--compare") + 1])
        for p in problems:
            print(p)
        print(f"{len(rows)} queries, {len(problems)} disagreements")
        return 1 if problems else 0
    if "--markdown" in argv:
        print(markdown(rows))
        return 0
    print(json.dumps(rows, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
