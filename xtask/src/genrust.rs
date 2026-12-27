use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use oxttl::TurtleParser;
use regex_syntax::hir::{Hir, HirKind, Look};
use spargebra::algebra::{Expression, Function, GraphPattern, PropertyPathExpression};
use spargebra::term::{Literal, NamedNodePattern, TermPattern};
use spargebra::{Query, SparqlParser};

use crate::model::{Graph, MODEL, Node, OWL, RDF, RDFS, SH, node_kind};

const PACKS: &str = "spec-sources/packs";
const OUT: &str = "crates/bomsmith-check/src/generated.rs";
const HOST: &str = "urn:bomsmith:fn:";
const SPDX: &str = "https://spdx.org/rdf/3.0.1/terms/";

fn text(s: &str) -> String {
    format!("{s:?}")
}

fn list<T>(items: impl IntoIterator<Item = T>, f: impl Fn(T) -> String) -> String {
    let v: Vec<String> = items.into_iter().map(f).collect();
    format!("&[{}]", v.join(", "))
}

fn iri(iri: &str) -> String {
    format!("Constant::Iri({iri:?})")
}

fn literal(value: &str, datatype: &str) -> String {
    format!("Constant::Literal {{ text: {value:?}, datatype: {datatype:?} }}")
}

fn node(n: &Node) -> Result<String, String> {
    match n {
        Node::Iri(i) => Ok(iri(i)),
        Node::Literal(v, d) => Ok(literal(v, d)),
        Node::Blank(_) => Err("a blank node as a value of a constraint".to_owned()),
    }
}

fn query_literal(l: &Literal) -> Result<String, String> {
    match l.language() {
        None => Ok(literal(l.value(), l.datatype().as_str())),
        Some(_) => Err(format!("a language tag in {l}")),
    }
}

#[derive(Default)]
struct QueryWriter {
    blanks: BTreeMap<String, usize>,
}

impl QueryWriter {
    fn slot(&mut self, t: &TermPattern) -> Result<String, String> {
        Ok(match t {
            TermPattern::Variable(v) => format!("Slot::Variable({:?})", v.as_str()),
            TermPattern::NamedNode(n) => format!("Slot::Constant({})", iri(n.as_str())),
            TermPattern::Literal(l) => format!("Slot::Constant({})", query_literal(l)?),
            TermPattern::BlankNode(b) => {
                let next = self.blanks.len();
                let n = self.blanks.entry(b.as_str().to_owned()).or_insert(next);
                format!("Slot::Variable(\"_:{n}\")")
            }
        })
    }

    fn triple(&mut self, s: &TermPattern, verb: &str, o: &TermPattern) -> Result<String, String> {
        Ok(format!(
            "TriplePattern {{ subject: {}, verb: {verb}, object: {} }}",
            self.slot(s)?,
            self.slot(o)?
        ))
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
                            format!("Verb::AnyOf(&[{:?}])", n.as_str())
                        }
                        NamedNodePattern::Variable(x) => {
                            format!("Verb::Variable({:?})", x.as_str())
                        }
                    };
                    v.push(self.triple(&t.subject, &verb, &t.object)?);
                }
                format!("Pattern::Triples(&[{}])", v.join(", "))
            }
            GraphPattern::Path {
                subject,
                path,
                object,
            } => {
                let verb = format!("Verb::AnyOf({})", list(Self::path(path)?, |i| text(&i)));
                format!(
                    "Pattern::Triples(&[{}])",
                    self.triple(subject, &verb, object)?
                )
            }
            GraphPattern::Join { left, right } => {
                format!(
                    "Pattern::Join(&{}, &{})",
                    self.pattern(left)?,
                    self.pattern(right)?
                )
            }
            GraphPattern::Union { left, right } => {
                format!(
                    "Pattern::Union(&{}, &{})",
                    self.pattern(left)?,
                    self.pattern(right)?
                )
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
                "Pattern::Extend(&{}, {:?}, {})",
                self.pattern(inner)?,
                variable.as_str(),
                self.expr(expression)?
            ),
            GraphPattern::Project { inner, variables } => format!(
                "Pattern::Project({}, &{})",
                list(variables, |v| text(v.as_str())),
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
            Expression::Exists(p) => format!(
                "Pattern::FilterExists(true, &{}, &{inner})",
                self.pattern(p)?
            ),
            Expression::Not(n) => match &**n {
                Expression::Exists(p) => {
                    format!(
                        "Pattern::FilterExists(false, &{}, &{inner})",
                        self.pattern(p)?
                    )
                }
                _ => format!("Pattern::Filter({}, &{inner})", self.expr(e)?),
            },
            _ => format!("Pattern::Filter({}, &{inner})", self.expr(e)?),
        })
    }

    fn expr(&mut self, e: &Expression) -> Result<String, String> {
        let two = |w: &mut Self, name: &str, a: &Expression, b: &Expression| {
            Ok::<_, String>(format!(
                "Expression::{name}(&{}, &{})",
                w.expr(a)?,
                w.expr(b)?
            ))
        };
        Ok(match e {
            Expression::Variable(v) => format!("Expression::Variable({:?})", v.as_str()),
            Expression::NamedNode(n) => format!("Expression::Constant({})", iri(n.as_str())),
            Expression::Literal(l) => format!("Expression::Constant({})", query_literal(l)?),
            Expression::Not(a) => format!("Expression::Not(&{})", self.expr(a)?),
            Expression::And(a, b) => two(self, "And", a, b)?,
            Expression::Or(a, b) => two(self, "Or", a, b)?,
            Expression::Equal(a, b) => two(self, "Equal", a, b)?,
            Expression::Greater(a, b) => two(self, "Greater", a, b)?,
            Expression::If(c, a, b) => format!(
                "Expression::If(&{}, &{}, &{})",
                self.expr(c)?,
                self.expr(a)?,
                self.expr(b)?
            ),
            Expression::In(a, items) => {
                let mut v = Vec::new();
                for i in items {
                    v.push(match i {
                        Expression::NamedNode(n) => iri(n.as_str()),
                        _ => return Err(format!("unknown member of IN: {i}")),
                    });
                }
                format!("Expression::IsIn(&{}, &[{}])", self.expr(a)?, v.join(", "))
            }
            Expression::FunctionCall(f, args) => {
                let arity = if args.len() == 1 { "Unary" } else { "Binary" };
                let name = match f {
                    Function::Str => "Unary::Str".to_owned(),
                    Function::IsLiteral => "Unary::IsLiteral".to_owned(),
                    Function::IsIri => "Unary::IsIri".to_owned(),
                    Function::Iri => "Unary::Iri".to_owned(),
                    Function::StrAfter => "Binary::StrAfter".to_owned(),
                    Function::StrStarts => "Binary::StrStarts".to_owned(),
                    Function::Contains => "Binary::Contains".to_owned(),
                    Function::StrDt => "Binary::StrDt".to_owned(),
                    Function::Regex => "Binary::Regex".to_owned(),
                    Function::Custom(n) => n
                        .as_str()
                        .strip_prefix(HOST)
                        .map(|h| format!("{arity}::Host({h:?})"))
                        .ok_or_else(|| format!("unknown function {n}"))?,
                    _ => return Err(format!("unknown function {f}")),
                };
                match args.as_slice() {
                    [a] => format!("Expression::Unary({name}, &{})", self.expr(a)?),
                    [a, b] => format!(
                        "Expression::Binary({name}, &{}, &{})",
                        self.expr(a)?,
                        self.expr(b)?
                    ),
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

fn check_that_it_matches_whole_texts(pattern: &str) -> Result<(), String> {
    let hir = regex_syntax::parse(pattern).map_err(|e| format!("{pattern}: {e}"))?;
    let looks = |part: &Hir, look| *part.kind() == HirKind::Look(look);
    match hir.kind() {
        HirKind::Concat(parts)
            if parts.first().is_some_and(|p| looks(p, Look::Start))
                && parts.last().is_some_and(|p| looks(p, Look::End)) =>
        {
            Ok(())
        }
        _ => Err(format!("{pattern}: not anchored at both ends")),
    }
}

fn strings_that_start_with_anchor(query: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = query.chars();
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
            .map_or("None".to_owned(), |m| format!("Some({m:?})")))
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
        Ok(format!("&[{}]", v.join(", ")))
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
        let parameters = format!("&[({parameter:?}, {})]", node(value)?);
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
                "Constraint::Select(Select {{ component: {name:?}, message: {}, parameters: {parameters}, query: {} }})",
                self.message(v)?,
                query(&text)?
            ));
        }
        let v = self
            .one(&component, &format!("{SH}validator"))?
            .ok_or("a component without sh:validator")?;
        let text = self.text(v, "ask")?.ok_or("a validator without sh:ask")?;
        Ok(format!(
            "Constraint::Value(ValueTest::Ask(Select {{ component: {name:?}, message: {}, parameters: {parameters}, query: {} }}))",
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
            None | Some("Violation") => "Severity::Violation",
            Some("Warning") => "Severity::Warning",
            Some("Info") => "Severity::Info",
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
                        .map(text)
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
                    "class" => format!("Constraint::Value(ValueTest::Class({}))", iri()?),
                    "datatype" => format!("Constraint::Value(ValueTest::Datatype({}))", iri()?),
                    "nodeKind" => format!(
                        "Constraint::Value(ValueTest::Kind(NodeKind::{:?}))",
                        node_kind(v.iri().ok_or("sh:nodeKind is no IRI")?)?
                    ),
                    "in" => {
                        let members = self.g.list(&v)?;
                        let terms: Vec<String> =
                            members.iter().map(node).collect::<Result<_, _>>()?;
                        format!("Constraint::Value(ValueTest::IsIn(&[{}]))", terms.join(", "))
                    }
                    "pattern" => {
                        let pattern = v.literal().ok_or("sh:pattern is no literal")?;
                        self.patterns.insert(pattern.to_owned());
                        format!("Constraint::Value(ValueTest::Pattern({pattern:?}))")
                    }
                    "minInclusive" => format!("Constraint::Value(ValueTest::AtLeast({}))", node(&v)?),
                    "maxInclusive" => format!("Constraint::Value(ValueTest::AtMost({}))", node(&v)?),
                    "minCount" => format!("Constraint::MinCount({})", number()?),
                    "maxCount" => format!("Constraint::MaxCount({})", number()?),
                    "hasValue" => format!("Constraint::HasValue({})", node(&v)?),
                    "lessThanOrEquals" => format!("Constraint::LessThanOrEquals({})", iri()?),
                    "property" => format!("Constraint::Property({})", self.shape(rule, &v)?),
                    "not" => format!("Constraint::Not({})", self.shape(rule, &v)?),
                    "and" => format!("Constraint::And({})", self.shapes(rule, &v)?),
                    "or" => format!("Constraint::Or({})", self.shapes(rule, &v)?),
                    "qualifiedValueShape" => {
                        let min = self
                            .text(s, "qualifiedMinCount")?
                            .and_then(|l| l.parse::<u64>().ok())
                            .ok_or("sh:qualifiedValueShape without sh:qualifiedMinCount")?;
                        format!("Constraint::QualifiedMin({}, {min})", self.shape(rule, &v)?)
                    }
                    "sparql" => {
                        let text = self
                            .text(&v, "select")?
                            .ok_or("sh:sparql without sh:select")?;
                        self.patterns.extend(strings_that_start_with_anchor(&text));
                        format!(
                            "Constraint::Select(Select {{ component: \"sparql\", message: {}, parameters: &[], query: {} }})",
                            self.message(&v)?,
                            query(&text).map_err(|e| format!("{rule}: {e}"))?
                        )
                    }
                    _ => return Err(format!("{rule}: unknown key sh:{key}")),
                });
            }
        }
        Ok(format!(
            "Shape {{ id: {rule:?}, severity: {severity}, message: {}, path: {}, constraints: &[\n    {}] }}",
            self.message(s)?,
            list(self.path(s)?, |i| text(&i)),
            constraints.join(",\n    ")
        ))
    }

    fn rules(&mut self, name: &str, out: &mut String) -> Result<(), String> {
        let class_name = format!("{OWL}Class");
        let class = Node::Iri(class_name.clone());
        let mut rules = Vec::new();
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
                targets.push(format!("Target::Class({iri:?})"));
            }
            for (key, target) in [
                ("targetClass", "Class"),
                ("targetSubjectsOf", "SubjectsOf"),
                ("targetObjectsOf", "ObjectsOf"),
            ] {
                for t in self.g.objects(s, &format!("{SH}{key}")) {
                    let t = t.iri().ok_or("a target that is no IRI")?;
                    if !t.starts_with(SPDX) {
                        return Err(format!("{iri}: the check adds triples with {t}"));
                    }
                    targets.push(format!("Target::{target}({t:?})"));
                }
            }
            if targets.is_empty() {
                if self.g.is_object(s) && !has_target(s) {
                    continue;
                }
                return Err(format!("{iri} selects no element"));
            }
            let shape = self.shape(&iri, s)?;
            rules.push(format!(
                "\n  Rule {{ targets: &[{}], shape: {shape} }}",
                targets.join(", ")
            ));
        }
        write!(
            out,
            "pub(super) static {name}: &[Rule] = &[{}];\n\n",
            rules.join(",")
        )
        .map_err(|e| e.to_string())
    }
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
    let mut patterns = BTreeSet::new();
    let (model, _) = Graph::load(&root.join(MODEL))?;
    let table = |rows: Vec<(String, String)>| list(rows, |(a, b)| format!("\n  ({a:?}, {b:?})"));
    let mut out = format!(
        "//! Generated by `cargo run -p xtask -- gen-rust` from `{MODEL}` and `{PACKS}`. Do not edit.\n\nuse super::rules::*;\n\npub(super) static SUPER_CLASSES: &[(&str, &str)] = {};\n\npub(super) static INDIVIDUALS: &[(&str, &str)] = {};\n\n",
        table(super_classes(&model)),
        table(individuals(&model))
    );
    let mut shapes = Shapes {
        g: &model,
        patterns: BTreeSet::new(),
    };
    shapes.rules("MODEL", &mut out)?;
    patterns.append(&mut shapes.patterns);

    let components = PathBuf::from(PACKS).join("lib/components.ttl");
    for pack in ["core", "ntia", "cisa", "cisa-vex", "bsi"] {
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
            .rules(&pack.to_uppercase().replace('-', "_"), &mut out)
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
    for p in &patterns {
        check_that_it_matches_whole_texts(p)?;
    }
    write!(
        out,
        "pub(super) static HASH_ALGORITHMS: &[&str] = {};\n\npub(super) static PATTERNS: &[&str] = {};\n",
        list(members, text),
        list(&patterns, |p| format!("\n  {p:?}"))
    )
    .map_err(|e| e.to_string())?;
    fs::write(root.join(OUT), out).map_err(|e| format!("{OUT}: {e}"))?;
    eprintln!("wrote {OUT}");
    Ok(())
}
