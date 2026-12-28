use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use oxrdf::{BlankNode, NamedOrBlankNode, Term};
use oxttl::TurtleParser;
use regex::Regex;
use regex_syntax::hir::{Hir, HirKind, Look};
use spargebra::algebra::{Expression, Function, GraphPattern, PropertyPathExpression};
use spargebra::term::{Literal, NamedNodePattern, TermPattern};
use spargebra::{Query, SparqlParser};

use crate::model::{Graph, MODEL, Node, OWL, RDF, RDFS, SH, node_kind};
use crate::pack_lint::Lint;

const PACKS: &str = "spec-sources/packs";
const OUT: &str = "crates/bomsmith-check/src/generated.rs";
pub(crate) const HOST: &str = "urn:bomsmith:fn:";
pub(crate) const SPDX: &str = "https://spdx.org/rdf/3.0.1/terms/";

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
    bound: HashSet<String>,
    used: BTreeSet<String>,
    /// The check compiles each pattern before it runs, so each one is a text of the query.
    patterns: BTreeSet<String>,
    has_other_pattern: bool,
    sets: BTreeSet<String>,
    verbs: BTreeSet<String>,
    calls: BTreeSet<(String, usize)>,
}

impl QueryWriter {
    fn slot(&mut self, t: &TermPattern) -> Result<String, String> {
        Ok(match t {
            TermPattern::Variable(v) => {
                self.bound.insert(v.as_str().to_owned());
                format!("Slot::Variable({:?})", v.as_str())
            }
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
                            self.verbs.insert(n.as_str().to_owned());
                            format!("Verb::AnyOf(&[{:?}])", n.as_str())
                        }
                        NamedNodePattern::Variable(x) => {
                            self.bound.insert(x.as_str().to_owned());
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
                let path = Self::path(path)?;
                let verb = format!("Verb::AnyOf({})", list(&path, |i| text(i)));
                self.verbs.extend(path);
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
            } => {
                self.bound.insert(variable.as_str().to_owned());
                format!(
                    "Pattern::Extend(&{}, {:?}, {})",
                    self.pattern(inner)?,
                    variable.as_str(),
                    self.expr(expression)?
                )
            }
            GraphPattern::Project { inner, variables } => {
                self.used
                    .extend(variables.iter().map(|v| v.as_str().to_owned()));
                format!(
                    "Pattern::Project({}, &{})",
                    list(variables, |v| text(v.as_str())),
                    self.pattern(inner)?
                )
            }
            // J36: solutions are a set.
            GraphPattern::Distinct { inner } => self.pattern(inner)?,
            _ => return Err(format!("unknown operator in {g}")),
        })
    }

    /// A variable that only the pattern of EXISTS binds has no value outside it.
    fn exists(&mut self, pattern: &GraphPattern) -> Result<String, String> {
        let bound = std::mem::take(&mut self.bound);
        let used = std::mem::take(&mut self.used);
        let written = self.pattern(pattern)?;
        let inner = std::mem::replace(&mut self.bound, bound);
        let of_inner = std::mem::replace(&mut self.used, used);
        self.used
            .extend(of_inner.into_iter().filter(|name| !inner.contains(name)));
        Ok(written)
    }

    fn filter(&mut self, e: &Expression, inner: String) -> Result<String, String> {
        Ok(match e {
            Expression::And(a, b) => {
                let inner = self.filter(a, inner)?;
                self.filter(b, inner)?
            }
            Expression::Exists(p) => format!(
                "Pattern::FilterExists(true, &{}, &{inner})",
                self.exists(p)?
            ),
            Expression::Not(n) => match &**n {
                Expression::Exists(p) => {
                    format!(
                        "Pattern::FilterExists(false, &{}, &{inner})",
                        self.exists(p)?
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
            Expression::Variable(v) => {
                self.used.insert(v.as_str().to_owned());
                format!("Expression::Variable({:?})", v.as_str())
            }
            Expression::NamedNode(n) => format!("Expression::Constant({})", iri(n.as_str())),
            Expression::Literal(l) => {
                if l.value().starts_with('^') {
                    self.patterns.insert(l.value().to_owned());
                }
                format!("Expression::Constant({})", query_literal(l)?)
            }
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
                match (f, args.as_slice()) {
                    (Function::Regex, [_, Expression::Literal(pattern)]) => {
                        self.patterns.insert(pattern.value().to_owned());
                    }
                    (Function::Regex, _) => self.has_other_pattern = true,
                    (Function::Custom(n), [set, _])
                        if n.as_str().strip_prefix(HOST) == Some("set.contains") =>
                    {
                        let Expression::Literal(set) = set else {
                            return Err("set.contains takes the name of a set in quotes".to_owned());
                        };
                        self.sets.insert(set.value().to_owned());
                    }
                    _ => {}
                }
                if let Function::Custom(n) = f {
                    self.calls.insert((n.as_str().to_owned(), args.len()));
                }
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

pub(crate) struct UserQuery {
    source: String,
    pub(crate) iris: Vec<String>,
    pub(crate) sets: BTreeSet<String>,
    pub(crate) verbs: BTreeSet<String>,
    /// Each function with the number of its arguments.
    pub(crate) calls: BTreeSet<(String, usize)>,
    pub(crate) patterns: BTreeSet<String>,
    /// The variables that the query uses and that neither it nor its caller gives a value.
    pub(crate) unbound: Vec<String>,
}

pub(crate) fn query(text: &str, given: &[&str]) -> Result<UserQuery, String> {
    let q = SparqlParser::new()
        .parse_query(text)
        .map_err(|e| format!("{e}\n{text}"))?;
    let (Query::Select { pattern, .. } | Query::Ask { pattern, .. }) = &q else {
        return Err("only SELECT and ASK are used by SHACL-SPARQL".to_owned());
    };
    let mut writer = QueryWriter::default();
    let source = writer.pattern(pattern)?;
    if writer.has_other_pattern && writer.patterns.is_empty() {
        return Err("no pattern in quotes for REGEX that starts with ^".to_owned());
    }
    let iri = Regex::new(r"<([^<>\s]+)>").map_err(|e| e.to_string())?;
    let is_given = |name: &String| writer.bound.contains(name) || given.contains(&name.as_str());
    let unbound = writer.used.iter().filter(|name| !is_given(name)).cloned();
    Ok(UserQuery {
        source,
        iris: iri
            .captures_iter(&q.to_string())
            .map(|c| c[1].to_owned())
            .collect(),
        unbound: unbound.collect(),
        sets: writer.sets,
        verbs: writer.verbs,
        calls: writer.calls,
        patterns: writer.patterns,
    })
}

pub(crate) fn check_that_it_matches_whole_texts(pattern: &str) -> Result<(), String> {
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

    fn query(&mut self, text: &str) -> Result<String, String> {
        let mut query = query(text, &[])?;
        self.patterns.append(&mut query.patterns);
        Ok(query.source)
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
                self.query(&text)?
            ));
        }
        let v = self
            .one(&component, &format!("{SH}validator"))?
            .ok_or("a component without sh:validator")?;
        let text = self.text(v, "ask")?.ok_or("a validator without sh:ask")?;
        Ok(format!(
            "Constraint::Value(ValueTest::Ask(Select {{ component: {name:?}, message: {}, parameters: {parameters}, query: {} }}))",
            self.message(v)?,
            self.query(&text)?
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
                    return Err(format!("unknown key {p}"));
                }
                continue;
            };
            for v in self.g.objects(s, p).to_vec() {
                let iri = || {
                    v.iri()
                        .map(text)
                        .ok_or_else(|| format!("sh:{key} is no IRI"))
                };
                let number = || {
                    v.literal()
                        .and_then(|l| l.parse::<u64>().ok())
                        .ok_or_else(|| format!("sh:{key} is no number"))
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
                        format!(
                            "Constraint::Select(Select {{ component: \"sparql\", message: {}, parameters: &[], query: {} }})",
                            self.message(&v)?,
                            self.query(&text)?
                        )
                    }
                    _ => return Err(format!("unknown key sh:{key}")),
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

    /// Writes the rules and returns their names.
    fn rules(&mut self, name: &str, out: &mut String) -> Result<Vec<String>, String> {
        let class_name = format!("{OWL}Class");
        let class = Node::Iri(class_name.clone());
        let mut rules = Vec::new();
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
            let shape = self.shape(&iri, s).map_err(|e| format!("{iri}: {e}"))?;
            rules.push(format!(
                "\n  Rule {{ targets: &[{}], shape: {shape} }}",
                targets.join(", ")
            ));
            names.push(iri);
        }
        write!(
            out,
            "pub(super) static {name}: &[Rule] = &[{}];\n\n",
            rules.join(",")
        )
        .map_err(|e| e.to_string())?;
        Ok(names)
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

fn read(file: &Path) -> Result<String, String> {
    fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))
}

fn entries_of(directory: &Path) -> Result<Vec<PathBuf>, String> {
    let entries = fs::read_dir(directory).map_err(|e| format!("{}: {e}", directory.display()))?;
    let mut paths = Vec::new();
    for entry in entries {
        paths.push(entry.map_err(|e| e.to_string())?.path());
    }
    paths.sort();
    Ok(paths)
}

/// The files of a directory of a pack. A file with another extension is a mistake that the user does not see.
fn files_with(directory: &Path, extension: &str) -> Result<Vec<PathBuf>, String> {
    if !directory.is_dir() {
        return Ok(Vec::new());
    }
    let files = entries_of(directory)?;
    match files
        .iter()
        .find(|file| file.extension().is_none_or(|e| e != extension))
    {
        Some(file) => Err(format!("{} is no .{extension} file", file.display())),
        None => Ok(files),
    }
}

/// `core` comes first, because `check` applies the model and `core` when the user names no pack.
fn pack_directories(packs: &Path) -> Result<Vec<PathBuf>, String> {
    let mut directories = entries_of(packs)?;
    directories.retain(|directory| directory.is_dir() && !directory.ends_with("lib"));
    directories.sort_by_key(|directory| !directory.ends_with("core"));
    Ok(directories)
}

fn pack_id(settings: &str) -> Result<String, String> {
    let line = Regex::new(r#"(?m)^\s*id\s*=\s*(?:"([^"]+)"|'([^']+)')\s*(?:#.*)?$"#)
        .map_err(|e| e.to_string())?;
    line.captures(settings)
        .and_then(|c| c.get(1).or(c.get(2)))
        .map(|id| id.as_str().to_owned())
        .ok_or_else(|| "pack.toml has no line `id = \"...\"`".to_owned())
}

fn set_members(text: &str) -> impl Iterator<Item = &str> {
    let lines = text.lines().map(str::trim);
    lines.filter(|line| !line.is_empty() && !line.starts_with('#'))
}

fn pack_graph(files: &[PathBuf]) -> Result<Graph, String> {
    let mut triples = Vec::new();
    for (n, f) in files.iter().enumerate() {
        let bytes = fs::read(f).map_err(|e| format!("{}: {e}", f.display()))?;
        // The label of a blank node belongs to its file.
        let own = |b: &BlankNode| BlankNode::new_unchecked(format!("f{n}-{}", b.as_str()));
        for t in TurtleParser::new().for_slice(&bytes) {
            let mut t = t.map_err(|e| format!("{}: {e}", f.display()))?;
            if let NamedOrBlankNode::BlankNode(b) = &t.subject {
                t.subject = own(b).into();
            }
            if let Term::BlankNode(b) = &t.object {
                t.object = own(b).into();
            }
            triples.push(t);
        }
    }
    Graph::from_triples(triples.into_iter().map(Ok::<_, String>), &PACKS)
}

struct PackSource {
    id: String,
    names: Vec<String>,
    rules: String,
    entry: String,
}

fn pack(
    directory: &Path,
    library: &Path,
    model: &Graph,
    patterns: &mut BTreeSet<String>,
) -> Result<PackSource, String> {
    let name = directory.file_name().and_then(|name| name.to_str());
    let is_name = |name: &&str| {
        name.starts_with(|c: char| c.is_ascii_lowercase())
            && name
                .chars()
                .all(|c| matches!(c, 'a'..='z' | '0'..='9' | '-'))
            && !["individuals", "model", "packs", "patterns", "super-classes"].contains(name)
    };
    let constant = name
        .filter(is_name)
        .ok_or("the name of the directory needs lowercase letters, digits, and `-`, and must not be individuals, model, packs, patterns, or super-classes")?
        .to_uppercase()
        .replace('-', "_");
    let id = pack_id(&read(&directory.join("pack.toml"))?)?;
    if let Some(file) = entries_of(directory)?
        .iter()
        .find(|file| file.extension().is_some_and(|e| e == "ttl"))
    {
        return Err(format!("{} is not in shapes/", file.display()));
    }
    let mut files = files_with(&directory.join("shapes"), "ttl")?;
    if files.is_empty() {
        return Err("shapes/ has no Turtle file".to_owned());
    }
    let mut sets = Vec::new();
    let mut set_names = Vec::new();
    for file in files_with(&directory.join("sets"), "txt")? {
        let set = file.file_stem().and_then(|stem| stem.to_str());
        let set = set.ok_or("a set with no name")?;
        let words = read(&file)?;
        if set_members(&words).next().is_none() {
            return Err(format!("{} has no member", file.display()));
        }
        let members = list(set_members(&words), text);
        sets.push(format!("({set:?}, {members})"));
        set_names.push(set.to_owned());
    }
    let mut written = BTreeMap::new();
    for file in &files {
        for subject in pack_graph(std::slice::from_ref(file))?.subjects() {
            let Some(iri) = subject.iri() else { continue };
            if let Some(other) = written.insert(iri.to_owned(), file) {
                return Err(format!(
                    "{iri} is in {} and in {}",
                    other.display(),
                    file.display()
                ));
            }
        }
    }
    let own = pack_graph(&files)?;
    files.push(library.to_owned());
    let all = pack_graph(&files)?;
    let lint = Lint {
        model,
        all: &all,
        sets: &set_names,
    };
    lint.check(&own)?;
    let mut shapes = Shapes {
        g: &all,
        patterns: BTreeSet::new(),
    };
    let mut rules = String::new();
    let names = shapes.rules(&constant, &mut rules)?;
    patterns.append(&mut shapes.patterns);
    let entry = format!(
        "\n  Pack {{ id: {id:?}, rules: {constant}, sets: &[{}] }},",
        sets.join(", ")
    );
    Ok(PackSource {
        id,
        names,
        rules,
        entry,
    })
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
        "//! Generated by `cargo run -p xtask -- gen-rust` from `{MODEL}` and `{PACKS}`. Do not edit.\n\nuse super::Pack;\nuse super::rules::*;\n\npub(super) static SUPER_CLASSES: &[(&str, &str)] = {};\n\npub(super) static INDIVIDUALS: &[(&str, &str)] = {};\n\n",
        table(super_classes(&model)),
        table(individuals(&model))
    );
    let mut shapes = Shapes {
        g: &model,
        patterns: BTreeSet::new(),
    };
    shapes.rules("MODEL", &mut out)?;
    patterns.append(&mut shapes.patterns);

    let mut packs = String::new();
    let mut names = HashSet::new();
    let library = root.join(PACKS).join("lib/components.ttl");
    for directory in pack_directories(&root.join(PACKS))? {
        let made = pack(&directory, &library, &model, &mut patterns)
            .map_err(|e| format!("{}: {e}", directory.display()))?;
        if packs.contains(&format!("id: {:?},", made.id)) || made.id == "spdx-3.0.1" {
            return Err(format!("two packs have the id {:?}", made.id));
        }
        for name in made.names {
            if names.contains(&name) {
                return Err(format!(
                    "{}: another pack has the rule {name}",
                    directory.display()
                ));
            }
            names.insert(name);
        }
        out += &made.rules;
        packs += &made.entry;
    }
    for p in &patterns {
        check_that_it_matches_whole_texts(p)?;
    }
    write!(
        out,
        "pub static PACKS: &[Pack] = &[\n  Pack {{ id: \"spdx-3.0.1\", rules: MODEL, sets: &[] }},{packs}\n];\n\npub(super) static PATTERNS: &[&str] = {};\n",
        list(&patterns, |p| format!("\n  {p:?}"))
    )
    .map_err(|e| e.to_string())?;
    fs::write(root.join(OUT), out).map_err(|e| format!("{OUT}: {e}"))?;
    eprintln!("wrote {OUT}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_id_of_a_pack_comes_from_its_settings() {
        assert_eq!(
            pack_id("[pack]\nversion = \"1\"\nid = \"acme\"\n"),
            Ok("acme".to_owned())
        );
        assert_eq!(pack_id("id = 'acme' # our name"), Ok("acme".to_owned()));
        assert!(pack_id("[pack]\nid = \"\"").is_err());
        assert!(pack_id("[pack]").is_err());
    }

    fn made(name: &str, files: &[(&str, &str)]) -> Result<PackSource, String> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let directory = root.join("target/packs-of-tests").join(name);
        if directory.exists() {
            fs::remove_dir_all(&directory).map_err(|e| e.to_string())?;
        }
        for (name, text) in files {
            let file = directory.join(name);
            fs::create_dir_all(file.parent().ok_or("no parent")?).map_err(|e| e.to_string())?;
            fs::write(file, text).map_err(|e| e.to_string())?;
        }
        let (model, _) = Graph::load(&root.join(MODEL))?;
        let library = root.join(PACKS).join("lib/components.ttl");
        pack(&directory, &library, &model, &mut BTreeSet::new())
    }

    const HEAD: &str = "@prefix sh: <http://www.w3.org/ns/shacl#> .
        PREFIX core: <https://spdx.org/rdf/3.0.1/terms/Core/>
        @prefix software: <https://spdx.org/rdf/3.0.1/terms/Software/> . @prefix bsm: <urn:bomsmith:sh:> .
        @prefix xsd: <http://www.w3.org/2001/XMLSchema#> . @prefix a: <urn:acme:> .\n";

    fn error_of(name: &str, rule: &str) -> String {
        let shapes = format!("{HEAD}{rule}");
        let files = [
            ("pack.toml", "id = \"acme\""),
            ("shapes/a.ttl", &shapes),
            ("sets/s.txt", "x"),
        ];
        made(name, &files).err().unwrap_or_default()
    }

    #[test]
    fn a_rule_that_would_never_apply_is_an_error() {
        let rule = "a:R a sh:NodeShape ; sh:targetClass software:Package ;";
        let select = |text: &str| {
            format!(
                "{rule} sh:sparql [ sh:select 'SELECT $this ?v WHERE {{ $this <https://spdx.org/rdf/3.0.1/terms/Core/name> ?v . {text} }}' ] ."
            )
        };
        let cases = [
            ("a:R a sh:NodeShape ; sh:targetClass software:Pakage ; sh:property [ sh:path core:name ; sh:minCount 1 ] .".to_owned(), "Pakage is no class"),
            ("a:R a sh:NodeShape ; sh:targetClass core:name ; sh:property [ sh:path core:name ; sh:minCount 1 ] .".to_owned(), "name is no class"),
            ("a:R a sh:NodeShape ; sh:targetSubjectsOf software:Package ; sh:property [ sh:path core:name ; sh:minCount 1 ] .".to_owned(), "Package is no property"),
            (format!("{rule} sh:property [ sh:path core:nmae ; sh:minCount 1 ] ."), "nmae is no property"),
            (format!("{rule} sh:property [ sh:path ( core:name core:nmae ) ; sh:minCount 1 ] ."), "nmae is no property"),
            (format!("{rule} sh:property [ sh:minCount 1 ] ."), "without sh:path"),
            (format!("{rule} sh:property [ sh:path core:name ] ."), "no constraint"),
            (format!("{rule} sh:property [ sh:path core:name ; sh:qualifiedMinCount 1 ] ."), "without sh:qualifiedValueShape"),
            (format!("{rule} sh:property [ sh:path core:name ; sh:qualifiedValueShape bsm:Statd ; sh:qualifiedMinCount 1 ] ."), "bsm:Statd does not exist"),
            (format!("{rule} sh:and ( a:Nope ) ."), "urn:acme:Nope does not exist"),
            (format!("{rule} sh:message \"m\" ."), "no constraint"),
            (format!("{rule} sh:property [ sh:path core:name ; sh:severity \"Warning\" ; sh:minCount 1 ] ."), "\"Warning\" is none of"),
            (format!("{rule} sh:property [ sh:path core:name ; sh:message \"a\"@en, \"b\"@ja ; sh:minCount 1 ] ."), "more than one sh:message"),
            (format!("{rule} sh:property [ sh:path core:name ; sh:nodeKind sh:IRIOrLiteral ] ."), "sh:IRIOrLiteral is none of"),
            (format!("{rule} sh:property [ sh:path core:name ; sh:datatype xsd:strng ] ."), "xsd:strng is none of"),
            (format!("{rule} sh:property [ sh:path core:name ; sh:pattern \"x\" ] ."), "urn:acme:R: sh:property: sh:pattern: x: not anchored"),
            (format!("{rule} sh:property [ sh:path core:builtTime ; sh:minInclusive \"2025-01-01T00:00:00+09:00\"^^xsd:dateTimeStamp ] ."), "no time such as"),
            (format!("{rule} sh:property [ sh:path core:relationshipType ; sh:in ( <https://spdx.org/rdf/3.0.1/terms/Core/RelationshipType/uses> ) ] ."), "the SPDX 3.0.1 model has no"),
            (format!("{rule} sh:sparql [ sh:severity sh:Warning ; sh:select 'SELECT $this WHERE {{ $this a ?c }}' ] ."), "sh:severity goes beside"),
            (select("FILTER(REGEX(?v, \"bad\"))"), "not anchored"),
            (select("BIND(\"bad\" AS ?p) FILTER(REGEX(?v, ?p))"), "no pattern in quotes"),
            (select("FILTER(?w = \"bad\")"), "gives ?w a value"),
            (select("FILTER(!<urn:bomsmith:fn:set.contains>(\"t\", ?v))"), "no sets/t.txt"),
            (select("FILTER(<urn:bomsmith:fn:purl.vald>(?v))"), "unknown function"),
            (select("$this <urn:bomsmith:rel:dependsOnn> ?w"), "no relationship type dependsOnn"),
            (select("$this <https://spdx.org/rdf/3.0.1/term/Core/name> ?w"), "the SPDX 3.0.1 model has no"),
            ("a:R sh:property [ sh:path core:name ; sh:minCount 1 ] .".to_owned(), "urn:acme:R"),
            (format!("{rule} sh:not a:R ."), "uses itself"),
            (format!("{rule} sh:not a:S . a:S sh:not a:R ."), "uses itself"),
            (format!("{rule} sh:minCount 1 ."), "sh:minCount without sh:path"),
            (format!("{rule} sh:property [ sh:path core:name ; sh:minCount 0 ] ."), "always true"),
            (format!("{rule} sh:and () ."), "empty list"),
            (format!("{rule} sh:property [ sh:path software:packageUrl ; bsm:purl false ] ."), "bsm:purl false checks nothing"),
            (format!("{rule} sh:severity sh:Warning ; sh:property [ sh:path core:name ; sh:minCount 1 ] ."), "sh:severity has no effect"),
            ("a:R a sh:PropertyShape ; sh:path core:summary ; sh:minCount 1 .".to_owned(), "no target"),
            ("a:R a sh:NodeShape ; sh:property [ sh:path core:name ; sh:minCount 1 ] . a:S <urn:x> a:R .".to_owned(), "no target"),
            ("a:R a <http://www.w3.org/2002/07/owl#Class>, sh:NodeShape ; sh:property [ sh:path core:name ; sh:minCount 1 ] .".to_owned(), "a class as a rule"),
            ("a:R a sh:NodeShape ; sh:targetClass core:HashAlgorithm ; sh:property [ sh:path core:name ; sh:minCount 1 ] .".to_owned(), "is a vocabulary"),
            (select("$this <https://spdx.org/rdf/3.0.1/terms/Software/Package> ?w"), "Package is no property"),
            (select("$this <https://spdx.org/rdf/3.0.1/terms/Core/nmae/> ?w"), "is no property"),
            (select("$this <http://www.w3.org/1999/02/22-rdf-syntax-ns#typ> ?w"), "is no property"),
            (select("$this <urn:bomsmith:relation:dependsOn> ?w"), "bomsmith has no"),
            (select("$this $PATH ?w"), "instead of $PATH"),
            (select("FILTER(!<urn:bomsmith:fn:purl.valid>(?v, ?v))"), "takes 1 arguments"),
            (select("FILTER EXISTS { $this <https://spdx.org/rdf/3.0.1/terms/Core/summary> ?w } FILTER(?w = \"a\")"), "gives ?w a value"),
            ("[] sh:path core:name ; sh:minCount 1 .".to_owned(), "no name"),
            ("a:R a core:X .".to_owned(), "no rule"),
        ];
        for (n, (rule, wanted)) in cases.iter().enumerate() {
            let error = error_of(&format!("never-{n}"), rule);
            assert!(error.contains(wanted), "{rule}\n  gave: {error}");
        }
    }

    #[test]
    fn a_file_that_the_generator_would_skip_is_an_error() {
        let rule = |name: &str| {
            format!(
                "{HEAD}a:{name} a sh:NodeShape ; sh:targetClass software:Package ; sh:property [ sh:path core:name ; sh:minCount 1 ] ."
            )
        };
        let (r, id) = (rule("R"), ("pack.toml", "id = \"acme\""));
        for (name, other, text) in [
            ("extension", "shapes/b.TTL", rule("S")),
            ("place", "b.ttl", rule("S")),
            ("set", "sets/s.text", "x".to_owned()),
            ("again", "shapes/b.ttl", rule("R")),
            ("empty-set", "sets/s.txt", "# nothing\n".to_owned()),
        ] {
            assert!(
                made(name, &[id, ("shapes/a.ttl", &r), (other, &text)]).is_err(),
                "{name}"
            );
        }
        assert!(made("no-settings", &[("shapes/a.ttl", &r)]).is_err());
        assert!(
            made(
                "both",
                &[id, ("shapes/a.ttl", &r), ("shapes/b.ttl", &rule("S"))]
            )
            .is_ok()
        );
    }

    #[test]
    fn unusual_rules_are_no_error() {
        let rule = "a:R a sh:NodeShape ; sh:targetClass software:Package ;";
        let mit = "<https://spdx.org/licenses/MIT>";
        for (n, rest) in [
            format!("sh:not [ sh:path core:name ; sh:hasValue {mit} ] ."),
            "sh:property [ sh:path core:name ; sh:hasValue \"a\", \"b\" ] .".to_owned(),
            "sh:not a:S ; sh:or ( a:S a:T ) . a:S sh:property a:T . a:T sh:path core:name ; sh:minCount 1 .".to_owned(),
            "sh:sparql [ sh:select 'SELECT $this ?v WHERE { $this <https://spdx.org/rdf/3.0.1/terms/Core/name> ?v . FILTER(STRSTARTS(STR(?v), \"^\")) FILTER NOT EXISTS { $this <https://spdx.org/rdf/3.0.1/terms/Core/summary> ?v } }' ] .".to_owned(),
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(error_of(&format!("unusual-{n}"), &format!("{rule} {rest}")), "", "{rest}");
        }
    }

    #[test]
    fn a_blank_node_belongs_to_its_file() {
        let rule = |name: &str| {
            format!(
                "{HEAD}a:{name} a sh:NodeShape ; sh:targetClass software:Package ; sh:property _:p . _:p sh:path core:name ; sh:minCount 1 ."
            )
        };
        let id = ("pack.toml", "id = \"acme\"");
        let files = [
            id,
            ("shapes/a.ttl", &rule("R")),
            ("shapes/b.ttl", &rule("S")),
        ];
        assert!(made("blank", &files).is_ok());
    }

    #[test]
    fn a_text_or_a_comment_with_another_name_is_no_error() {
        let rule = "# see core:foo\na:R a sh:NodeShape ; sh:targetClass software:Package ;
            sh:property [ sh:path core:name ; sh:minCount 1 ; sh:message \"give core:supplier here\" ] .";
        assert_eq!(error_of("comment", rule), "");
    }

    #[test]
    fn the_generator_accepts_the_example_of_the_guide() -> Result<(), String> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let guide = read(&root.join("docs/custom-packs.md"))?;
        let mut files = Vec::new();
        for name in ["pack.toml", "shapes/acme.ttl", "sets/hash-algorithms.txt"] {
            let (_, rest) = guide
                .split_once(&format!("### `{name}`\n"))
                .ok_or(format!("the guide has no {name}"))?;
            let block = rest.split("```").nth(1).ok_or("no code block")?;
            files.push((name, block.split_once('\n').ok_or("an empty code block")?.1));
        }
        let made = made("guide", &files)?;
        assert_eq!(made.id, "acme");
        assert!(made.entry.contains("hash-algorithms"));
        let names =
            ["HashAlgorithm", "License", "Supplier"].map(|rule| format!("urn:acme:sbom:{rule}"));
        assert_eq!(made.names, names);
        Ok(())
    }
}
