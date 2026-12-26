use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use oxttl::TurtleParser;
use regex_syntax::hir::{Class, Hir, HirKind, Look};
use serde_json::Value;
use spargebra::algebra::{Expression, Function, GraphPattern, PropertyPathExpression};
use spargebra::term::{NamedNodePattern, TermPattern};
use spargebra::{Query, SparqlParser};

use crate::genlean::{Graph, MODEL, Node, OWL, RDF, RDFS, SH, lean_str, node_kind};

const PACKS: &str = "spec-sources/packs";
const LICENSES: &str = "spec-sources/spdx-license-ids.json";
const OUT: &str = "formal/Bomsmith/Generated";
const HOST: &str = "urn:bomsmith:fn:";
const LEAN_PATTERNS: [&str; 3] = [
    "formal/Bomsmith/Shacl/Semantics.lean",
    "formal/Bomsmith/Shacl/Host.lean",
    "formal/Bomsmith/Shacl/LicenseExpression.lean",
];

fn list<T>(items: impl IntoIterator<Item = T>, f: impl Fn(T) -> String) -> String {
    let v: Vec<String> = items.into_iter().map(f).collect();
    format!("[{}]", v.join(", "))
}

fn literal(value: &str, datatype: &str, language: Option<&str>) -> String {
    let lang = language.map_or("none".to_owned(), |l| format!("(some {})", lean_str(l)));
    format!(
        "(.literal {} {} {lang})",
        lean_str(value),
        lean_str(datatype)
    )
}

fn node(n: &Node) -> Result<String, String> {
    match n {
        Node::Iri(i) => Ok(format!("(.iri {})", lean_str(i))),
        Node::Literal(v, d) => Ok(literal(v, d, None)),
        Node::Blank(_) => Err("a blank node as a value of a constraint".to_owned()),
    }
}

#[derive(Default)]
struct QueryWriter {
    blanks: BTreeMap<String, usize>,
}

impl QueryWriter {
    fn slot(&mut self, t: &TermPattern) -> Result<String, String> {
        Ok(match t {
            TermPattern::Variable(v) => format!("(.var {})", lean_str(v.as_str())),
            TermPattern::NamedNode(n) => format!("(.term (.iri {}))", lean_str(n.as_str())),
            TermPattern::Literal(l) => format!(
                "(.term {})",
                literal(l.value(), l.datatype().as_str(), l.language())
            ),
            TermPattern::BlankNode(b) => {
                let next = self.blanks.len();
                let n = self.blanks.entry(b.as_str().to_owned()).or_insert(next);
                format!("(.var {})", lean_str(&format!("_:{n}")))
            }
        })
    }

    fn triple(&mut self, s: &TermPattern, verb: &str, o: &TermPattern) -> Result<String, String> {
        Ok(format!("⟨{}, {verb}, {}⟩", self.slot(s)?, self.slot(o)?))
    }

    fn path(p: &PropertyPathExpression) -> Result<Vec<String>, String> {
        match p {
            PropertyPathExpression::NamedNode(n) => Ok(vec![n.as_str().to_owned()]),
            PropertyPathExpression::Alternative(a, b) => {
                let mut v = Self::path(a)?;
                v.extend(Self::path(b)?);
                Ok(v)
            }
            _ => Err(format!("unknown property path {p}")),
        }
    }

    fn pattern(&mut self, g: &GraphPattern) -> Result<String, String> {
        Ok(match g {
            GraphPattern::Bgp { patterns } => {
                let mut v = Vec::new();
                for t in patterns {
                    let verb = match &t.predicate {
                        NamedNodePattern::NamedNode(n) => {
                            format!("(.anyOf [{}])", lean_str(n.as_str()))
                        }
                        NamedNodePattern::Variable(x) => format!("(.var {})", lean_str(x.as_str())),
                    };
                    v.push(self.triple(&t.subject, &verb, &t.object)?);
                }
                format!("(.bgp [{}])", v.join(", "))
            }
            GraphPattern::Path {
                subject,
                path,
                object,
            } => {
                let verb = format!("(.anyOf {})", list(Self::path(path)?, |i| lean_str(&i)));
                format!("(.bgp [{}])", self.triple(subject, &verb, object)?)
            }
            GraphPattern::Join { left, right } => {
                format!("(.join {} {})", self.pattern(left)?, self.pattern(right)?)
            }
            GraphPattern::Union { left, right } => {
                format!("(.union {} {})", self.pattern(left)?, self.pattern(right)?)
            }
            GraphPattern::Filter { expr, inner } => {
                let inner = self.pattern(inner)?;
                self.filter(expr, inner)?
            }
            GraphPattern::Extend {
                inner,
                variable,
                expression,
            } => format!(
                "(.extend {} {} {})",
                self.pattern(inner)?,
                lean_str(variable.as_str()),
                self.expr(expression)?
            ),
            GraphPattern::Project { inner, variables } => format!(
                "(.project {} {})",
                list(variables, |v| lean_str(v.as_str())),
                self.pattern(inner)?
            ),
            // J36: solutions are a set.
            GraphPattern::Distinct { inner } => self.pattern(inner)?,
            _ => return Err(format!("unknown operator in {g}")),
        })
    }

    fn filter(&mut self, e: &Expression, inner: String) -> Result<String, String> {
        Ok(match e {
            Expression::And(a, b) => {
                let inner = self.filter(a, inner)?;
                self.filter(b, inner)?
            }
            Expression::Exists(p) => format!("(.filterExists true {} {inner})", self.pattern(p)?),
            Expression::Not(n) => match &**n {
                Expression::Exists(p) => {
                    format!("(.filterExists false {} {inner})", self.pattern(p)?)
                }
                _ => format!("(.filter {} {inner})", self.expr(e)?),
            },
            _ => format!("(.filter {} {inner})", self.expr(e)?),
        })
    }

    fn expr(&mut self, e: &Expression) -> Result<String, String> {
        let two = |w: &mut Self, name: &str, a: &Expression, b: &Expression| {
            Ok::<_, String>(format!("(.{name} {} {})", w.expr(a)?, w.expr(b)?))
        };
        Ok(match e {
            Expression::Variable(v) => format!("(.var {})", lean_str(v.as_str())),
            Expression::NamedNode(n) => format!("(.term (.iri {}))", lean_str(n.as_str())),
            Expression::Literal(l) => format!(
                "(.term {})",
                literal(l.value(), l.datatype().as_str(), l.language())
            ),
            Expression::Not(a) => format!("(.not {})", self.expr(a)?),
            Expression::And(a, b) => two(self, "and", a, b)?,
            Expression::Or(a, b) => two(self, "or", a, b)?,
            Expression::Equal(a, b) => two(self, "eq", a, b)?,
            Expression::Greater(a, b) => two(self, "gt", a, b)?,
            Expression::If(c, a, b) => format!(
                "(.ite {} {} {})",
                self.expr(c)?,
                self.expr(a)?,
                self.expr(b)?
            ),
            Expression::In(a, items) => {
                let mut v = Vec::new();
                for i in items {
                    v.push(match i {
                        Expression::NamedNode(n) => format!("(.iri {})", lean_str(n.as_str())),
                        _ => return Err(format!("unknown member of IN: {i}")),
                    });
                }
                format!("(.isIn {} [{}])", self.expr(a)?, v.join(", "))
            }
            Expression::FunctionCall(f, args) => {
                let name = match f {
                    Function::Str => ".str".to_owned(),
                    Function::IsLiteral => ".isLiteral".to_owned(),
                    Function::IsIri => ".isIri".to_owned(),
                    Function::Iri => ".iri".to_owned(),
                    Function::StrAfter => ".strAfter".to_owned(),
                    Function::StrStarts => ".strStarts".to_owned(),
                    Function::Contains => ".contains".to_owned(),
                    Function::StrDt => ".strDt".to_owned(),
                    Function::Regex => ".regex".to_owned(),
                    Function::Custom(n) => n
                        .as_str()
                        .strip_prefix(HOST)
                        .map(|h| format!("(.host {})", lean_str(h)))
                        .ok_or_else(|| format!("unknown function {n}"))?,
                    _ => return Err(format!("unknown function {f}")),
                };
                match args.as_slice() {
                    [a] => format!("(.call1 {name} {})", self.expr(a)?),
                    [a, b] => format!("(.call2 {name} {} {})", self.expr(a)?, self.expr(b)?),
                    _ => return Err(format!("{f} with {} arguments", args.len())),
                }
            }
            _ => return Err(format!("unknown expression {e}")),
        })
    }
}

fn query(text: &str) -> Result<String, String> {
    let q = SparqlParser::new()
        .parse_query(text)
        .map_err(|e| format!("{e}\n{text}"))?;
    match &q {
        Query::Select { pattern, .. } | Query::Ask { pattern, .. } => {
            QueryWriter::default().pattern(pattern)
        }
        _ => Err("only SELECT and ASK are used by SHACL-SPARQL".to_owned()),
    }
}

fn regex(h: &Hir) -> Result<String, String> {
    let sequence = |items: Vec<String>| {
        items
            .into_iter()
            .rev()
            .reduce(|acc, x| format!("(.seq {x} {acc})"))
            .unwrap_or_else(|| ".empty".to_owned())
    };
    let char = |lo: u32, hi: u32| format!("({lo}, {hi})");
    Ok(match h.kind() {
        HirKind::Empty => ".empty".to_owned(),
        HirKind::Literal(l) => {
            let text = std::str::from_utf8(&l.0).map_err(|e| e.to_string())?;
            sequence(
                text.chars()
                    .map(|c| format!("(.char [{}])", char(c as u32, c as u32)))
                    .collect(),
            )
        }
        HirKind::Class(Class::Unicode(c)) => format!(
            "(.char {})",
            list(c.ranges(), |r| char(r.start() as u32, r.end() as u32))
        ),
        HirKind::Capture(c) => regex(&c.sub)?,
        HirKind::Concat(v) => sequence(v.iter().map(regex).collect::<Result<_, _>>()?),
        HirKind::Alternation(v) => v
            .iter()
            .map(regex)
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .rev()
            .reduce(|acc, x| format!("(.alt {x} {acc})"))
            .ok_or("an empty alternation")?,
        HirKind::Repetition(r) => {
            let sub = regex(&r.sub)?;
            let rest = match r.max {
                None => format!("(.star {sub})"),
                Some(max) => format!("(.upTo {sub} {})", max - r.min),
            };
            format!("(.seq (.rep {sub} {}) {rest})", r.min)
        }
        _ => return Err(format!("unknown part of a pattern: {h:?}")),
    })
}

fn whole_text_regex(pattern: &str) -> Result<String, String> {
    let h = regex_syntax::parse(pattern).map_err(|e| format!("{pattern}: {e}"))?;
    let HirKind::Concat(parts) = h.kind() else {
        return Err(format!("{pattern}: not anchored"));
    };
    match parts.as_slice() {
        [first, middle @ .., last]
            if *first.kind() == HirKind::Look(Look::Start)
                && *last.kind() == HirKind::Look(Look::End) =>
        {
            regex(&Hir::concat(middle.to_vec())).map_err(|e| format!("{pattern}: {e}"))
        }
        _ => Err(format!("{pattern}: not anchored at both ends")),
    }
}

fn strings_that_start_with_anchor(lean_or_sparql: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = lean_or_sparql.chars();
    while let Some(c) = chars.next() {
        if c != '"' {
            continue;
        }
        let mut s = String::new();
        while let Some(c) = chars.next() {
            match c {
                '"' => break,
                '\\' => s.extend(chars.next()),
                c => s.push(c),
            }
        }
        if s.starts_with('^') {
            out.push(s);
        }
    }
    out
}

struct Shapes<'a> {
    g: &'a Graph,
    patterns: BTreeSet<String>,
}

impl Shapes<'_> {
    fn one(&self, s: &Node, p: &str) -> Result<Option<&Node>, String> {
        match self.g.objects(s, p) {
            [] => Ok(None),
            [x] => Ok(Some(x)),
            _ => Err(format!("{s:?}: several values of {p}")),
        }
    }

    fn text(&self, s: &Node, p: &str) -> Result<Option<String>, String> {
        Ok(self
            .one(s, &format!("{SH}{p}"))?
            .and_then(Node::literal)
            .map(str::to_owned))
    }

    fn message(&self, s: &Node) -> Result<String, String> {
        Ok(self
            .text(s, "message")?
            .map_or("none".to_owned(), |m| format!("(some {})", lean_str(&m))))
    }

    fn path(&self, s: &Node) -> Result<Vec<String>, String> {
        let Some(p) = self.one(s, &format!("{SH}path"))? else {
            return Ok(Vec::new());
        };
        match p {
            Node::Iri(i) => Ok(vec![i.clone()]),
            Node::Blank(_) => self
                .g
                .list(p)?
                .iter()
                .map(|n| {
                    n.iri()
                        .map(str::to_owned)
                        .ok_or("a path that is no sequence of IRIs".to_owned())
                })
                .collect(),
            Node::Literal(..) => Err("a literal as a path".to_owned()),
        }
    }

    fn shapes(&mut self, rule: &str, head: &Node) -> Result<String, String> {
        let members = self.g.list(head)?;
        let mut v = Vec::new();
        for m in &members {
            v.push(self.shape(rule, m)?);
        }
        Ok(format!("[{}]", v.join(", ")))
    }

    fn component(&mut self, s: &Node, key: &str, value: &Node) -> Result<String, String> {
        let component = self
            .g
            .subjects_of_type(&format!("{SH}ConstraintComponent"))
            .into_iter()
            .find(|c| {
                self.g
                    .objects(c, &format!("{SH}parameter"))
                    .iter()
                    .any(|p| self.g.one(p, &format!("{SH}path")).and_then(Node::iri) == Some(key))
            })
            .ok_or_else(|| format!("no constraint component has the parameter {key}"))?;
        let name = component.iri().ok_or("a component without an IRI")?;
        let parameter = key.rsplit([':', '#', '/']).next().unwrap_or(key);
        let parameters = format!("[({}, {})]", lean_str(parameter), node(value)?);
        let path = self.path(s)?;
        if let ([path], Some(v)) = (
            path.as_slice(),
            self.one(&component, &format!("{SH}propertyValidator"))?,
        ) {
            let text = self
                .text(v, "select")?
                .ok_or("a property validator without sh:select")?
                .replace("$PATH", &format!("<{path}>"));
            return Ok(format!(
                ".select ⟨{}, {}, {parameters}, {}⟩",
                lean_str(name),
                self.message(v)?,
                query(&text)?
            ));
        }
        let v = self
            .one(&component, &format!("{SH}validator"))?
            .ok_or("a component without sh:validator")?;
        let text = self.text(v, "ask")?.ok_or("a validator without sh:ask")?;
        Ok(format!(
            ".value (.ask {} {} {parameters} {})",
            lean_str(name),
            self.message(v)?,
            query(&text)?
        ))
    }

    fn shape(&mut self, rule: &str, s: &Node) -> Result<String, String> {
        let severity = match self
            .one(s, &format!("{SH}severity"))?
            .and_then(Node::iri)
            .and_then(|i| i.strip_prefix(SH))
        {
            None | Some("Violation") => ".violation",
            Some("Warning") => ".warning",
            Some("Info") => ".info",
            Some(x) => return Err(format!("unknown severity {x}")),
        };
        let mut constraints = Vec::new();
        let predicates: Vec<String> = self.g.predicates(s).cloned().collect();
        for p in &predicates {
            let Some(key) = p.strip_prefix(SH) else {
                if p.starts_with("urn:bomsmith:sh:") {
                    for v in self.g.objects(s, p).to_vec() {
                        constraints.push(self.component(s, p, &v)?);
                    }
                } else if !p.starts_with(RDF) && !p.starts_with(RDFS) {
                    return Err(format!("{rule}: unknown key {p}"));
                }
                continue;
            };
            for v in self.g.objects(s, p).to_vec() {
                let iri = || {
                    v.iri()
                        .map(lean_str)
                        .ok_or_else(|| format!("{rule}: sh:{key} is no IRI"))
                };
                let number = || {
                    v.literal()
                        .and_then(|l| l.parse::<u64>().ok())
                        .ok_or_else(|| format!("{rule}: sh:{key} is no number"))
                };
                constraints.push(match key {
                    "path" | "message" | "severity" | "qualifiedMinCount" => continue,
                    "targetClass" | "targetSubjectsOf" | "targetObjectsOf"
                        if s.iri() == Some(rule) =>
                    {
                        continue;
                    }
                    "class" => format!(".value (.cls {})", iri()?),
                    "datatype" => format!(".value (.datatype {})", iri()?),
                    "nodeKind" => format!(
                        ".value (.nodeKind {})",
                        node_kind(v.iri().ok_or("sh:nodeKind is no IRI")?)?.lean()
                    ),
                    "in" => {
                        let members = self.g.list(&v)?;
                        let terms: Vec<String> =
                            members.iter().map(node).collect::<Result<_, _>>()?;
                        format!(".value (.isIn [{}])", terms.join(", "))
                    }
                    "pattern" => {
                        let text = v.literal().ok_or("sh:pattern is no literal")?;
                        self.patterns.insert(text.to_owned());
                        format!(".value (.pattern {})", lean_str(text))
                    }
                    "minInclusive" => format!(".value (.minInclusive {})", node(&v)?),
                    "maxInclusive" => format!(".value (.maxInclusive {})", node(&v)?),
                    "minCount" => format!(".quantity (.minCount {})", number()?),
                    "maxCount" => format!(".quantity (.maxCount {})", number()?),
                    "hasValue" => format!(".quantity (.hasValue {})", node(&v)?),
                    "lessThanOrEquals" => format!(".lessThanOrEquals {}", iri()?),
                    "property" => format!(".property {}", self.shape(rule, &v)?),
                    "not" => format!(".not {}", self.shape(rule, &v)?),
                    "and" => format!(".and {}", self.shapes(rule, &v)?),
                    "or" => format!(".or {}", self.shapes(rule, &v)?),
                    "qualifiedValueShape" => {
                        let min = self
                            .text(s, "qualifiedMinCount")?
                            .and_then(|l| l.parse::<u64>().ok())
                            .ok_or("sh:qualifiedValueShape without sh:qualifiedMinCount")?;
                        format!(".qualifiedMin {} {min}", self.shape(rule, &v)?)
                    }
                    "sparql" => {
                        let text = self
                            .text(&v, "select")?
                            .ok_or("sh:sparql without sh:select")?;
                        self.patterns.extend(strings_that_start_with_anchor(&text));
                        format!(
                            ".select ⟨\"sparql\", {}, [], {}⟩",
                            self.message(&v)?,
                            query(&text).map_err(|e| format!("{rule}: {e}"))?
                        )
                    }
                    _ => return Err(format!("{rule}: unknown key sh:{key}")),
                });
            }
        }
        Ok(format!(
            "(.mk ⟨{}, {severity}, {}⟩ {}\n    [{}])",
            lean_str(rule),
            self.message(s)?,
            list(self.path(s)?, |i| lean_str(&i)),
            constraints.join(",\n     ")
        ))
    }

    fn rules(&mut self, name: &str, out: &mut String) -> Result<(), String> {
        let class_name = format!("{OWL}Class");
        let class = Node::Iri(class_name.clone());
        let mut names = Vec::new();
        let mut shapes: Vec<Node> = self.g.subjects_of_type(&format!("{SH}NodeShape"));
        // J44: some classes of the model have constraints and no type `sh:NodeShape`.
        shapes.extend(
            self.g
                .subjects_of_type(&class_name)
                .into_iter()
                .filter(|c| self.g.predicates(c).any(|p| p.starts_with(SH))),
        );
        shapes.sort();
        shapes.dedup();
        let has_target = |s: &Node| {
            self.g
                .predicates(s)
                .any(|p| p.strip_prefix(SH).is_some_and(|k| k.starts_with("target")))
        };
        if let Some(s) = self
            .g
            .subjects()
            .find(|s| has_target(s) && !shapes.contains(s))
        {
            return Err(format!("{s:?} has a target and is no named sh:NodeShape"));
        }
        for s in &shapes {
            let Some(iri) = s.iri().map(str::to_owned) else {
                if self.g.is_object(s) && !has_target(s) {
                    continue;
                }
                return Err(format!("{s:?} is a rule with no name"));
            };
            let mut targets = Vec::new();
            if self.g.objects(s, &format!("{RDF}type")).contains(&class) {
                targets.push(format!(".cls {}", lean_str(&iri)));
            }
            for (key, target) in [
                ("targetClass", "cls"),
                ("targetSubjectsOf", "subjectsOf"),
                ("targetObjectsOf", "objectsOf"),
            ] {
                for t in self.g.objects(s, &format!("{SH}{key}")) {
                    let t = t.iri().ok_or("a target that is no IRI")?;
                    targets.push(format!(".{target} {}", lean_str(t)));
                }
            }
            if targets.is_empty() {
                if self.g.is_object(s) && !has_target(s) {
                    continue;
                }
                return Err(format!("{iri} selects no element"));
            }
            let id = format!("{name}{}", names.len());
            let shape = self.shape(&iri, s)?;
            write!(
                out,
                "def {id} : Rule :=\n  {{ targets := [{}]\n    shape := {shape} }}\n\n",
                targets.join(", ")
            )
            .map_err(|e| e.to_string())?;
            names.push(id);
        }
        write!(out, "def {name} : List Rule := [{}]\n\n", names.join(", "))
            .map_err(|e| e.to_string())
    }
}

fn header(source: &str, import: &str) -> String {
    format!(
        "import {import}\n\n/-!\nGenerated by `cargo run -p xtask -- gen-lean` from {source}.\nDo not edit.\n-/\n\nnamespace Bomsmith.Generated\n\n"
    )
}

fn super_classes(g: &Graph) -> Vec<(String, String)> {
    let parent = |c: &Node| g.objects(c, &format!("{RDFS}subClassOf")).to_vec();
    let mut pairs = Vec::new();
    for c in g.subjects_of_type(&format!("{OWL}Class")) {
        let Some(iri) = c.iri() else { continue };
        let mut seen = BTreeSet::new();
        let mut todo = parent(&c);
        while let Some(p) = todo.pop() {
            if let Some(i) = p.iri()
                && seen.insert(i.to_owned())
            {
                todo.extend(parent(&p));
            }
        }
        pairs.extend(seen.into_iter().map(|p| (iri.to_owned(), p)));
    }
    pairs.sort();
    pairs
}

fn individuals(g: &Graph) -> Vec<(String, String)> {
    let mut v: Vec<_> = g
        .subjects_of_type(&format!("{OWL}NamedIndividual"))
        .iter()
        .flat_map(|i| {
            g.objects(i, &format!("{RDF}type"))
                .iter()
                .filter_map(|t| Some((i.iri()?.to_owned(), t.iri()?.to_owned())))
                .collect::<Vec<_>>()
        })
        .filter(|(_, t)| !t.starts_with(OWL))
        .collect();
    v.sort();
    v
}

fn pack_graph(root: &Path, files: &[PathBuf]) -> Result<Graph, String> {
    let mut triples = Vec::new();
    for f in files {
        let bytes = fs::read(root.join(f)).map_err(|e| format!("{}: {e}", f.display()))?;
        for t in TurtleParser::new().for_slice(&bytes) {
            triples.push(t.map_err(|e| format!("{}: {e}", f.display()))?);
        }
    }
    Graph::from_triples(triples.into_iter().map(Ok::<_, String>), &PACKS)
}

pub fn run() -> Result<(), String> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("no workspace root")?
        .to_path_buf();
    let write = |name: &str, text: String| {
        fs::write(root.join(OUT).join(name), text.trim_end().to_owned() + "\n")
            .map_err(|e| format!("{name}: {e}"))
    };
    let mut patterns = BTreeSet::new();

    let (model, _) = Graph::load(&root.join(MODEL))?;
    let mut out =
        header(&format!("`{MODEL}`"), "Bomsmith.Shacl.Syntax") + "open Bomsmith.Shacl\n\n";
    let pair = |(a, b): (String, String)| format!("\n  ({}, {})", lean_str(&a), lean_str(&b));
    let table = |v: Vec<(String, String)>| {
        let rows: Vec<String> = v.into_iter().map(pair).collect();
        format!("[{}]", rows.join(","))
    };
    write!(
        out,
        "def superClasses : List (String × String) := {}\n\ndef individuals : List (String × String) := {}\n\n",
        table(super_classes(&model)),
        table(individuals(&model))
    )
    .map_err(|e| e.to_string())?;
    let mut shapes = Shapes {
        g: &model,
        patterns: BTreeSet::new(),
    };
    shapes.rules("model", &mut out)?;
    patterns.append(&mut shapes.patterns);
    write("ModelShapes.lean", out + "end Bomsmith.Generated\n")?;

    let mut out =
        header(&format!("`{PACKS}`"), "Bomsmith.Shacl.Syntax") + "open Bomsmith.Shacl\n\n";
    let components = PathBuf::from(PACKS).join("lib/components.ttl");
    for (name, pack) in [
        ("core", "core"),
        ("ntia", "ntia"),
        ("cisa", "cisa"),
        ("cisaVex", "cisa-vex"),
        ("bsi", "bsi"),
    ] {
        let file = PathBuf::from(PACKS)
            .join(pack)
            .join("shapes")
            .join(format!("{pack}.ttl"));
        let g = pack_graph(&root, &[file, components.clone()])?;
        let mut shapes = Shapes {
            g: &g,
            patterns: BTreeSet::new(),
        };
        shapes
            .rules(name, &mut out)
            .map_err(|e| format!("{pack}: {e}"))?;
        patterns.append(&mut shapes.patterns);
    }
    let set = "bsi/sets/hash-algorithms.txt";
    let algorithms =
        fs::read_to_string(root.join(PACKS).join(set)).map_err(|e| format!("{set}: {e}"))?;
    let members = algorithms
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    writeln!(
        out,
        "def sets : List (String × List String) := [(\"hash-algorithms\", {})]\n\nend Bomsmith.Generated",
        list(members, lean_str)
    )
    .map_err(|e| e.to_string())?;
    write("Packs.lean", out)?;

    for f in LEAN_PATTERNS {
        let text = fs::read_to_string(root.join(f)).map_err(|e| format!("{f}: {e}"))?;
        patterns.extend(strings_that_start_with_anchor(&text));
    }
    let mut out = header(
        "the patterns of the shapes and of `Bomsmith/Shacl`",
        "Bomsmith.Sparql.Regex",
    );
    let mut rows = Vec::new();
    for (n, p) in patterns.iter().enumerate() {
        write!(
            out,
            "def pattern{n} : Regex :=\n  {}\n\n",
            whole_text_regex(p)?
        )
        .map_err(|e| e.to_string())?;
        rows.push(format!("\n  ({}, pattern{n})", lean_str(p)));
    }
    write!(
        out,
        "def patterns : List (String × Regex) := [{}]\n\nend Bomsmith.Generated\n",
        rows.join(",")
    )
    .map_err(|e| e.to_string())?;
    write("Patterns.lean", out)?;

    let bytes = fs::read(root.join(LICENSES)).map_err(|e| format!("{LICENSES}: {e}"))?;
    let ids: Value = serde_json::from_slice(&bytes).map_err(|e| format!("{LICENSES}: {e}"))?;
    let names = |key: &str| {
        ids[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(|s| format!("\n  {}", lean_str(s)))
            .collect::<Vec<_>>()
            .join(",")
    };
    write(
        "LicenseIds.lean",
        format!(
            "/-!\nGenerated by `cargo run -p xtask -- gen-lean` from `{LICENSES}`.\nDo not edit.\n-/\n\nnamespace Bomsmith.Generated\n\ndef licenseIds : List String := [{}]\n\ndef exceptionIds : List String := [{}]\n\nend Bomsmith.Generated\n",
            names("licenses"),
            names("exceptions")
        ),
    )?;
    eprintln!("wrote {OUT}/ModelShapes.lean, Packs.lean, Patterns.lean, LicenseIds.lean");
    Ok(())
}
