//! `sparql-features`: the SPARQL features each rule-pack query uses, parsed
//! with spargebra. `scripts/sparql_inventory.py --compare` checks the result
//! against the same inventory made with rdflib (P1 stage 2, item I1).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use oxrdf::Term;
use oxttl::TurtleParser;
use serde_json::json;
use sha2::{Digest, Sha256};
use spargebra::algebra::{Expression, Function, GraphPattern, PropertyPathExpression};
use spargebra::{Query, SparqlParser};

const SH: &str = "http://www.w3.org/ns/shacl#";
const PATH_PLACEHOLDER: &str = "<urn:bomsmith:inventory:PATH>";
/// Operators counted exactly; the others are reported as present or absent.
const COUNTED: [&str; 11] = [
    "union",
    "exists",
    "not-exists",
    "values",
    "minus",
    "leftjoin",
    "service",
    "subquery",
    "group",
    "distinct",
    "extend",
];

#[derive(Default)]
struct Features {
    ops: BTreeMap<&'static str, usize>,
    functions: BTreeSet<String>,
    paths: BTreeSet<&'static str>,
}

impl Features {
    fn op(&mut self, name: &'static str) {
        *self.ops.entry(name).or_default() += 1;
    }

    fn path(&mut self, p: &PropertyPathExpression) {
        match p {
            PropertyPathExpression::NamedNode(_) => {}
            PropertyPathExpression::Reverse(x) => {
                self.paths.insert("inv");
                self.path(x);
            }
            PropertyPathExpression::Sequence(a, b) => {
                // only sequences inside closures survive the algebra
                // translation (SPARQL 1.1 section 18.2.2.4)
                self.paths.insert("seq");
                self.path(a);
                self.path(b);
            }
            PropertyPathExpression::Alternative(a, b) => {
                self.paths.insert("alt");
                self.path(a);
                self.path(b);
            }
            PropertyPathExpression::ZeroOrMore(x) => {
                self.paths.insert("zero-or-more");
                self.path(x);
            }
            PropertyPathExpression::OneOrMore(x) => {
                self.paths.insert("one-or-more");
                self.path(x);
            }
            PropertyPathExpression::ZeroOrOne(x) => {
                self.paths.insert("zero-or-one");
                self.path(x);
            }
            PropertyPathExpression::NegatedPropertySet(_) => {
                self.paths.insert("negated");
            }
        }
    }

    fn pattern(&mut self, g: &GraphPattern, top: bool) {
        match g {
            GraphPattern::Bgp { patterns } => {
                if !patterns.is_empty() {
                    self.op("bgp");
                }
            }
            GraphPattern::Path { path, .. } => {
                self.op("bgp");
                self.path(path);
            }
            GraphPattern::Join { left, right } => {
                if !is_empty(left) && !is_empty(right) {
                    self.op("join");
                }
                self.pattern(left, false);
                self.pattern(right, false);
            }
            GraphPattern::LeftJoin {
                left,
                right,
                expression,
            } => {
                self.op("leftjoin");
                self.pattern(left, false);
                self.pattern(right, false);
                if let Some(e) = expression {
                    self.expr(e);
                }
            }
            GraphPattern::Filter { expr, inner } => {
                self.op("filter");
                self.expr(expr);
                self.pattern(inner, false);
            }
            GraphPattern::Union { left, right } => {
                self.op("union");
                self.pattern(left, false);
                self.pattern(right, false);
            }
            GraphPattern::Graph { inner, .. } => {
                self.op("graph");
                self.pattern(inner, false);
            }
            GraphPattern::Extend {
                inner, expression, ..
            } => {
                self.op("extend");
                self.pattern(inner, false);
                self.expr(expression);
            }
            GraphPattern::Minus { left, right } => {
                self.op("minus");
                self.pattern(left, false);
                self.pattern(right, false);
            }
            GraphPattern::Values { .. } => self.op("values"),
            GraphPattern::OrderBy { inner, .. } => {
                self.op("orderby");
                self.pattern(inner, false);
            }
            GraphPattern::Project { inner, .. } => {
                if !top {
                    self.op("subquery");
                }
                self.op("project");
                self.pattern(inner, false);
            }
            GraphPattern::Distinct { inner } => {
                self.op("distinct");
                self.pattern(inner, top);
            }
            GraphPattern::Reduced { inner } => {
                self.op("reduced");
                self.pattern(inner, top);
            }
            GraphPattern::Slice { inner, .. } => {
                self.op("slice");
                self.pattern(inner, top);
            }
            GraphPattern::Group { inner, .. } => {
                self.op("group");
                self.pattern(inner, false);
            }
            GraphPattern::Service { inner, .. } => {
                self.op("service");
                self.pattern(inner, false);
            }
        }
    }

    fn named(&mut self, name: &str) {
        self.functions.insert(name.to_owned());
    }

    fn exprs(&mut self, es: &[Expression]) {
        for e in es {
            self.expr(e);
        }
    }

    fn expr(&mut self, e: &Expression) {
        match e {
            Expression::NamedNode(_) | Expression::Literal(_) | Expression::Variable(_) => {}
            Expression::Or(a, b) => self.binary("op:||", a, b),
            Expression::And(a, b) => self.binary("op:&&", a, b),
            Expression::Equal(a, b) => self.binary("op:=", a, b),
            Expression::SameTerm(a, b) => self.binary("SAMETERM", a, b),
            Expression::Greater(a, b) => self.binary("op:>", a, b),
            Expression::GreaterOrEqual(a, b) => self.binary("op:>=", a, b),
            Expression::Less(a, b) => self.binary("op:<", a, b),
            Expression::LessOrEqual(a, b) => self.binary("op:<=", a, b),
            Expression::Add(a, b) => self.binary("op:+", a, b),
            Expression::Subtract(a, b) => self.binary("op:-", a, b),
            Expression::Multiply(a, b) => self.binary("op:*", a, b),
            Expression::Divide(a, b) => self.binary("op:/", a, b),
            Expression::In(a, list) => {
                self.named("op:IN");
                self.expr(a);
                self.exprs(list);
            }
            Expression::UnaryPlus(a) => {
                self.named("op:u+");
                self.expr(a);
            }
            Expression::UnaryMinus(a) => {
                self.named("op:u-");
                self.expr(a);
            }
            Expression::Not(a) => {
                if let Expression::Exists(p) = &**a {
                    self.op("not-exists");
                    self.pattern(p, false);
                } else {
                    self.named("op:!");
                    self.expr(a);
                }
            }
            Expression::Exists(p) => {
                self.op("exists");
                self.pattern(p, false);
            }
            Expression::Bound(_) => self.named("BOUND"),
            Expression::If(a, b, c) => {
                self.named("IF");
                self.expr(a);
                self.expr(b);
                self.expr(c);
            }
            Expression::Coalesce(es) => {
                self.named("COALESCE");
                self.exprs(es);
            }
            Expression::FunctionCall(f, args) => {
                let name = match f {
                    Function::Custom(iri) => iri.as_str().to_owned(),
                    other => builtin_name(other),
                };
                self.functions.insert(name);
                self.exprs(args);
            }
        }
    }

    fn binary(&mut self, name: &str, a: &Expression, b: &Expression) {
        self.named(name);
        self.expr(a);
        self.expr(b);
    }
}

/// The SPARQL keyword of a built-in function, upper-cased (as rdflib names
/// them: `Builtin_STR` → `STR`).
fn builtin_name(f: &Function) -> String {
    // `Function`'s Display gives the SPARQL keyword, e.g. `STR` or `isIRI`.
    f.to_string().to_uppercase()
}

fn is_empty(g: &GraphPattern) -> bool {
    matches!(g, GraphPattern::Bgp { patterns } if patterns.is_empty())
}

fn features(text: &str) -> Result<(&'static str, Features), String> {
    let q = text.replace("$PATH", PATH_PLACEHOLDER);
    let query = SparqlParser::new()
        .parse_query(&q)
        .map_err(|e| format!("{e}\n{q}"))?;
    let mut f = Features::default();
    let form = match &query {
        Query::Select { pattern, .. } => {
            f.pattern(pattern, true);
            "select"
        }
        Query::Ask { pattern, .. } => {
            f.pattern(pattern, true);
            "ask"
        }
        _ => return Err("only SELECT and ASK are used by SHACL-SPARQL".to_owned()),
    };
    if text.contains("$PATH") {
        f.paths.insert("$PATH");
    }
    Ok((form, f))
}

fn ttl_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            ttl_files(&p, out)?;
        } else if p.extension().is_some_and(|x| x == "ttl") {
            out.push(p);
        }
    }
    Ok(())
}

pub fn run() -> Result<(), String> {
    let packs = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("spec-sources")
        .join("packs");
    let mut files = Vec::new();
    ttl_files(&packs, &mut files)?;
    let mut rows = Vec::new();
    for file in files {
        let bytes = fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        let rel = file
            .strip_prefix(&packs)
            .map_err(|e| e.to_string())?
            .to_string_lossy()
            .into_owned();
        for t in TurtleParser::new().for_slice(&bytes) {
            let t = t.map_err(|e| format!("{}: {e}", file.display()))?;
            let p = t.predicate.as_str();
            if p != format!("{SH}select") && p != format!("{SH}ask") {
                continue;
            }
            let Term::Literal(lit) = &t.object else {
                return Err(format!("{rel}: {p} with a non-literal value"));
            };
            let text = lit.value();
            let (form, f) = features(text).map_err(|e| format!("{rel}: {e}"))?;
            let key: String = Sha256::digest(text.as_bytes())
                .iter()
                .take(6)
                .map(|b| format!("{b:02x}"))
                .collect();
            let counted: BTreeMap<_, _> =
                f.ops.iter().filter(|(k, _)| COUNTED.contains(k)).collect();
            let present: Vec<_> = f
                .ops
                .keys()
                .filter(|k| !COUNTED.contains(k) && !(form == "ask" && **k == "project"))
                .collect();
            rows.push(json!({
                "file": rel,
                "key": key,
                "form": form,
                "counted": counted,
                "present": present,
                "functions": f.functions,
                "paths": f.paths,
            }));
        }
    }
    let out = serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?;
    println!("{out}");
    Ok(())
}
