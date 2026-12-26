use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use oxrdf::{NamedOrBlankNode, Term, Triple};
use oxttl::TurtleParser;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub(crate) const MODEL: &str = "spec-sources/spdx-model.ttl";
const OUT: &str = "formal/Bomsmith/Generated/Model.lean";
const OUT_JSON: &str = "formal/Bomsmith/Generated/model.json";
pub(crate) const TERMS: &str = "https://spdx.org/rdf/3.0.1/terms/";
const PROFILES: &[(&str, &str)] = &[
    ("Core", ""),
    ("Software", "software_"),
    ("SimpleLicensing", "simplelicensing_"),
    ("Extension", "extension_"),
    ("Security", "security_"),
];

pub(crate) const RDF: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";
pub(crate) const RDFS: &str = "http://www.w3.org/2000/01/rdf-schema#";
pub(crate) const OWL: &str = "http://www.w3.org/2002/07/owl#";
pub(crate) const SH: &str = "http://www.w3.org/ns/shacl#";

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Node {
    Iri(String),
    Blank(String),
    Literal(String, String),
}

impl Node {
    pub(crate) fn iri(&self) -> Option<&str> {
        match self {
            Node::Iri(s) => Some(s),
            _ => None,
        }
    }
    pub(crate) fn literal(&self) -> Option<&str> {
        match self {
            Node::Literal(s, _) => Some(s),
            _ => None,
        }
    }
}

pub(crate) struct Graph {
    pub(crate) edges: BTreeMap<Node, BTreeMap<String, Vec<Node>>>,
}

impl Graph {
    pub(crate) fn load(path: &Path) -> Result<(Graph, Vec<u8>), String> {
        let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let g = Graph::from_triples(TurtleParser::new().for_slice(&bytes), &path.display())?;
        Ok((g, bytes))
    }

    pub(crate) fn from_triples<E: std::fmt::Display>(
        triples: impl IntoIterator<Item = Result<Triple, E>>,
        what: &dyn std::fmt::Display,
    ) -> Result<Graph, String> {
        let mut edges: BTreeMap<Node, BTreeMap<String, Vec<Node>>> = BTreeMap::new();
        for t in triples {
            let t = t.map_err(|e| format!("{what}: {e}"))?;
            let s = match t.subject {
                NamedOrBlankNode::NamedNode(n) => Node::Iri(n.into_string()),
                NamedOrBlankNode::BlankNode(b) => Node::Blank(b.into_string()),
            };
            let o = match t.object {
                Term::NamedNode(n) => Node::Iri(n.into_string()),
                Term::BlankNode(b) => Node::Blank(b.into_string()),
                Term::Literal(l) => {
                    Node::Literal(l.value().to_owned(), l.datatype().as_str().to_owned())
                }
            };
            let objects = edges
                .entry(s)
                .or_default()
                .entry(t.predicate.into_string())
                .or_default();
            if !objects.contains(&o) {
                objects.push(o);
            }
        }
        Ok(Graph { edges })
    }

    pub(crate) fn objects(&self, s: &Node, p: &str) -> &[Node] {
        self.edges
            .get(s)
            .and_then(|m| m.get(p))
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub(crate) fn one(&self, s: &Node, p: &str) -> Option<&Node> {
        self.objects(s, p).first()
    }

    pub(crate) fn subjects(&self) -> impl Iterator<Item = &Node> {
        self.edges.keys()
    }

    pub(crate) fn is_object(&self, n: &Node) -> bool {
        self.edges
            .values()
            .flat_map(BTreeMap::values)
            .flatten()
            .any(|o| o == n)
    }

    pub(crate) fn predicates(&self, s: &Node) -> impl Iterator<Item = &String> {
        self.edges.get(s).into_iter().flat_map(|m| m.keys())
    }

    pub(crate) fn subjects_of_type(&self, ty: &str) -> Vec<Node> {
        let rdf_type = format!("{RDF}type");
        self.edges
            .iter()
            .filter(|(_, m)| {
                m.get(&rdf_type)
                    .is_some_and(|os| os.iter().any(|o| o.iri() == Some(ty)))
            })
            .map(|(s, _)| s.clone())
            .collect()
    }

    pub(crate) fn list(&self, head: &Node) -> Result<Vec<Node>, String> {
        let mut out = Vec::new();
        let mut cur = head.clone();
        let nil = Node::Iri(format!("{RDF}nil"));
        for _ in 0..10_000 {
            if cur == nil {
                return Ok(out);
            }
            let first = self
                .one(&cur, &format!("{RDF}first"))
                .ok_or_else(|| format!("RDF list node {cur:?} has no rdf:first"))?;
            out.push(first.clone());
            cur = self
                .one(&cur, &format!("{RDF}rest"))
                .ok_or_else(|| format!("RDF list node {cur:?} has no rdf:rest"))?
                .clone();
        }
        Err("RDF list too long".to_owned())
    }
}

/// The Lean name (the JSON-LD context term) of an IRI in an in-scope profile.
fn term(iri: &str) -> Option<String> {
    let rest = iri.strip_prefix(TERMS)?;
    let (profile, local) = rest.split_once('/')?;
    let prefix = PROFILES.iter().find(|(p, _)| *p == profile)?.1;
    (!local.is_empty() && !local.contains('/')).then(|| format!("{prefix}{local}"))
}

pub(crate) fn lean_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NodeKind {
    Iri,
    BlankNode,
    Literal,
    BlankNodeOrIri,
    IriOrLiteral,
    BlankNodeOrLiteral,
}

impl NodeKind {
    pub(crate) fn lean(self) -> &'static str {
        match self {
            NodeKind::Iri => ".iri",
            NodeKind::BlankNode => ".blankNode",
            NodeKind::Literal => ".literal",
            NodeKind::BlankNodeOrIri => ".blankNodeOrIri",
            NodeKind::IriOrLiteral => ".iriOrLiteral",
            NodeKind::BlankNodeOrLiteral => ".blankNodeOrLiteral",
        }
    }

    fn name(self) -> &'static str {
        self.lean().trim_start_matches('.')
    }

    pub(crate) fn allows(self, n: &Node) -> bool {
        match n {
            Node::Iri(_) => matches!(
                self,
                NodeKind::Iri | NodeKind::BlankNodeOrIri | NodeKind::IriOrLiteral
            ),
            Node::Blank(_) => matches!(
                self,
                NodeKind::BlankNode | NodeKind::BlankNodeOrIri | NodeKind::BlankNodeOrLiteral
            ),
            Node::Literal(..) => matches!(
                self,
                NodeKind::Literal | NodeKind::IriOrLiteral | NodeKind::BlankNodeOrLiteral
            ),
        }
    }
}

pub(crate) fn node_kind(iri: &str) -> Result<NodeKind, String> {
    Ok(match iri.strip_prefix(SH) {
        Some("IRI") => NodeKind::Iri,
        Some("BlankNode") => NodeKind::BlankNode,
        Some("Literal") => NodeKind::Literal,
        Some("BlankNodeOrIRI") => NodeKind::BlankNodeOrIri,
        Some("IRIOrLiteral") => NodeKind::IriOrLiteral,
        Some("BlankNodeOrLiteral") => NodeKind::BlankNodeOrLiteral,
        _ => return Err(format!("unknown sh:nodeKind {iri}")),
    })
}

#[derive(Default)]
pub(crate) struct Shape {
    pub(crate) path: String,
    pub(crate) class: Option<String>,
    pub(crate) datatype: Option<String>,
    pub(crate) min_count: u64,
    pub(crate) max_count: Option<u64>,
    pub(crate) node_kind: Option<NodeKind>,
    pub(crate) allowed: Vec<String>,
    pub(crate) pattern: Option<String>,
    pub(crate) not_classes: Vec<String>,
}

struct Class {
    iri: String,
    name: String,
    parent: Option<String>,
    node_kind: Option<NodeKind>,
    is_abstract: bool,
    shapes: Vec<Shape>,
}

fn count(g: &Graph, s: &Node, p: &str) -> Result<Option<u64>, String> {
    g.one(s, &format!("{SH}{p}"))
        .map(|n| {
            n.literal()
                .and_then(|v| v.parse().ok())
                .ok_or_else(|| format!("sh:{p} is not a number: {n:?}"))
        })
        .transpose()
}

pub(crate) fn read_shape(g: &Graph, class_iri: &str, ps: &Node) -> Result<Option<Shape>, String> {
    let known = [
        "path", "class", "datatype", "minCount", "maxCount", "nodeKind", "in", "pattern",
        "message", "not",
    ];
    for p in g.predicates(ps) {
        let ok = p.strip_prefix(SH).is_some_and(|k| known.contains(&k));
        if !ok {
            return Err(format!("{class_iri}: unknown key {p} in a property shape"));
        }
        if g.objects(ps, p).len() != 1 {
            return Err(format!(
                "{class_iri}: property shape with several values of {p}"
            ));
        }
    }
    let path = g
        .one(ps, &format!("{SH}path"))
        .and_then(Node::iri)
        .ok_or_else(|| format!("{class_iri}: property shape without an IRI sh:path"))?
        .to_owned();
    // The abstract-class marker: sh:path rdf:type, sh:not [ sh:hasValue C ].
    if path == format!("{RDF}type") {
        let not = g
            .one(ps, &format!("{SH}not"))
            .ok_or_else(|| format!("{class_iri}: rdf:type shape without sh:not"))?;
        let v = g.one(not, &format!("{SH}hasValue")).and_then(Node::iri);
        if v != Some(class_iri) || g.predicates(not).count() != 1 {
            return Err(format!("{class_iri}: unknown form of the rdf:type shape"));
        }
        return Ok(None);
    }
    let mut shape = Shape {
        path,
        class: g
            .one(ps, &format!("{SH}class"))
            .and_then(Node::iri)
            .map(str::to_owned),
        datatype: g
            .one(ps, &format!("{SH}datatype"))
            .and_then(Node::iri)
            .map(str::to_owned),
        min_count: count(g, ps, "minCount")?.unwrap_or(0),
        max_count: count(g, ps, "maxCount")?,
        node_kind: g
            .one(ps, &format!("{SH}nodeKind"))
            .and_then(Node::iri)
            .map(node_kind)
            .transpose()?,
        pattern: g
            .one(ps, &format!("{SH}pattern"))
            .and_then(Node::literal)
            .map(str::to_owned),
        ..Shape::default()
    };
    if let Some(head) = g.one(ps, &format!("{SH}in")) {
        for m in g.list(head)? {
            let iri = m
                .iri()
                .ok_or_else(|| format!("{class_iri}: sh:in member is not an IRI"))?;
            shape.allowed.push(iri.to_owned());
        }
    }
    // sh:not [ sh:or ( [ sh:class C ] ... ) ]: the classes a value must not have.
    if let Some(not) = g.one(ps, &format!("{SH}not")) {
        let or = g
            .one(not, &format!("{SH}or"))
            .filter(|_| g.predicates(not).count() == 1)
            .ok_or_else(|| format!("{class_iri}: unknown form of sh:not"))?;
        for alt in g.list(or)? {
            let c = g
                .one(&alt, &format!("{SH}class"))
                .and_then(Node::iri)
                .filter(|_| g.predicates(&alt).count() == 1)
                .ok_or_else(|| format!("{class_iri}: unknown member of sh:not/sh:or"))?;
            shape.not_classes.push(c.to_owned());
        }
        shape.not_classes.sort();
    }
    Ok(Some(shape))
}

fn opt_str(v: &Option<String>) -> String {
    v.as_deref()
        .map_or_else(|| "none".to_owned(), |s| format!("some {}", lean_str(s)))
}

fn str_list(v: &[String]) -> String {
    let items: Vec<String> = v.iter().map(|s| lean_str(s)).collect();
    format!("[{}]", items.join(", "))
}

pub fn run() -> Result<(), String> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("no workspace root")?
        .to_path_buf();
    let (g, bytes) = Graph::load(&root.join(MODEL))?;
    let digest = Sha256::digest(&bytes);
    let sha: String = digest.iter().map(|b| format!("{b:02x}")).collect();

    let node_shape = format!("{SH}NodeShape");
    let shapes: BTreeSet<Node> = g.subjects_of_type(&node_shape).into_iter().collect();
    let known_node_keys = [
        format!("{RDF}type"),
        format!("{RDFS}comment"),
        format!("{RDFS}subClassOf"),
        format!("{SH}nodeKind"),
        format!("{SH}property"),
    ];

    let mut classes: Vec<Class> = Vec::new();
    let mut vocabs: Vec<(String, String)> = Vec::new();
    for c in g.subjects_of_type(&format!("{OWL}Class")) {
        let Some(iri) = c.iri() else { continue };
        let Some(name) = term(iri) else { continue };
        // A vocabulary is a class with no shape, no property, and no parent (its values are
        // named individuals); a class without a shape but with a parent
        // (SimpleLicensing/AnyLicenseInfo, say) or a property (Extension/Extension) is an
        // ordinary class.
        if !shapes.contains(&c)
            && g.objects(&c, &format!("{SH}property")).is_empty()
            && g.objects(&c, &format!("{RDFS}subClassOf")).is_empty()
        {
            vocabs.push((iri.to_owned(), name));
            continue;
        }
        for p in g.predicates(&c) {
            if !known_node_keys.contains(p) {
                return Err(format!("{iri}: unknown key {p} on a class"));
            }
        }
        let parent = match g.objects(&c, &format!("{RDFS}subClassOf")) {
            [] => None,
            [p] => {
                let p = p.iri().ok_or_else(|| format!("{iri}: blank parent"))?;
                if term(p).is_none() {
                    return Err(format!("{iri}: parent {p} is outside the profiles"));
                }
                Some(p.to_owned())
            }
            _ => return Err(format!("{iri}: more than one parent")),
        };
        let mut is_abstract = false;
        let mut class_shapes = Vec::new();
        for ps in g.objects(&c, &format!("{SH}property")) {
            match read_shape(&g, iri, ps)? {
                Some(s) => class_shapes.push(s),
                None => is_abstract = true,
            }
        }
        class_shapes.sort_by(|a, b| {
            (&a.path, &a.class, &a.datatype).cmp(&(&b.path, &b.class, &b.datatype))
        });
        classes.push(Class {
            iri: iri.to_owned(),
            name,
            parent,
            node_kind: g
                .one(&c, &format!("{SH}nodeKind"))
                .and_then(Node::iri)
                .map(node_kind)
                .transpose()?,
            is_abstract,
            shapes: class_shapes,
        });
    }
    classes.sort_by(|a, b| a.iri.cmp(&b.iri));
    vocabs.sort();

    let name_of: BTreeMap<&str, &str> = classes
        .iter()
        .map(|c| (c.iri.as_str(), c.name.as_str()))
        .collect();
    let mut members: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for (viri, _) in &vocabs {
        let mut ms: Vec<String> = g
            .subjects_of_type(viri)
            .into_iter()
            .filter_map(|n| n.iri().map(str::to_owned))
            .collect();
        ms.sort();
        members.insert(viri.as_str(), ms);
    }

    let mut properties: Vec<(String, bool, String)> = Vec::new();
    for (ty, object) in [
        (format!("{OWL}ObjectProperty"), true),
        (format!("{OWL}DatatypeProperty"), false),
    ] {
        for p in g.subjects_of_type(&ty) {
            let Some(iri) = p.iri() else { continue };
            if term(iri).is_none() {
                continue;
            }
            let range = match g.objects(&p, &format!("{RDFS}range")) {
                [r] => r
                    .iri()
                    .ok_or_else(|| format!("{iri}: blank rdfs:range"))?
                    .to_owned(),
                _ => return Err(format!("{iri}: not exactly one rdfs:range")),
            };
            properties.push((iri.to_owned(), object, range));
        }
    }
    properties.sort();

    let mut o = String::new();
    let w = |o: &mut String, s: &str| {
        o.push_str(s);
        o.push('\n');
    };
    w(&mut o, "/-");
    w(
        &mut o,
        "Generated by `cargo run -p xtask -- gen-lean`. Do not edit.",
    );
    w(&mut o, "");
    w(
        &mut o,
        &format!("Input: {MODEL} (SPDX 3.0.1), sha256 {sha}"),
    );
    w(
        &mut o,
        &format!(
            "Generator: xtask {} (xtask/src/genlean.rs)",
            env!("CARGO_PKG_VERSION")
        ),
    );
    let profiles: Vec<&str> = PROFILES.iter().map(|(name, _)| *name).collect();
    let profile_list = profiles.join(", ");
    w(&mut o, &format!("Profiles: {profile_list}"));
    w(&mut o, "-/");
    w(&mut o, "import Bomsmith.Model.Schema");
    w(&mut o, "");
    w(&mut o, "namespace Bomsmith.Model");
    w(&mut o, "");
    w(
        &mut o,
        &format!("/-- The classes of the profiles {profile_list}. -/"),
    );
    w(&mut o, "inductive Class where");
    for c in &classes {
        w(&mut o, &format!("  | «{}»", c.name));
    }
    w(&mut o, "  deriving DecidableEq, Repr, Inhabited");
    w(&mut o, "");
    w(&mut o, "namespace Class");
    w(&mut o, "");
    w(&mut o, "def all : List Class :=");
    let all: Vec<String> = classes.iter().map(|c| format!(".«{}»", c.name)).collect();
    w(&mut o, &format!("  [{}]", all.join(", ")));
    w(&mut o, "");
    w(&mut o, "def iri : Class → String");
    for c in &classes {
        w(
            &mut o,
            &format!("  | .«{}» => {}", c.name, lean_str(&c.iri)),
        );
    }
    w(&mut o, "");
    w(&mut o, "def parent : Class → Option Class");
    for c in &classes {
        let p = match &c.parent {
            Some(p) => format!(
                "some .«{}»",
                name_of
                    .get(p.as_str())
                    .ok_or_else(|| format!("{}: parent {p} has no shape", c.iri))?
            ),
            None => "none".to_owned(),
        };
        w(&mut o, &format!("  | .«{}» => {p}", c.name));
    }
    w(&mut o, "");
    w(&mut o, "def isAbstract : Class → Bool");
    for c in &classes {
        w(&mut o, &format!("  | .«{}» => {}", c.name, c.is_abstract));
    }
    w(&mut o, "");
    w(&mut o, "def nodeKind? : Class → Option NodeKind");
    for c in &classes {
        let k = c
            .node_kind
            .map_or("none".to_owned(), |k| format!("some {}", k.lean()));
        w(&mut o, &format!("  | .«{}» => {k}", c.name));
    }
    w(&mut o, "");
    w(
        &mut o,
        "/-- The property shapes declared on the class itself (not inherited). -/",
    );
    w(&mut o, "def shapes : Class → List PropertyShape");
    for c in &classes {
        if c.shapes.is_empty() {
            w(&mut o, &format!("  | .«{}» => []", c.name));
            continue;
        }
        w(&mut o, &format!("  | .«{}» => [", c.name));
        for (i, s) in c.shapes.iter().enumerate() {
            let mut line = String::new();
            let _ = write!(
                line,
                "      {{ path := {}, class? := {}, datatype? := {}, minCount := {}, maxCount? := {}, nodeKind? := {}, allowed := {}, pattern? := {}, notClasses := {} }}",
                lean_str(&s.path),
                opt_str(&s.class),
                opt_str(&s.datatype),
                s.min_count,
                s.max_count
                    .map_or("none".to_owned(), |m| format!("some {m}")),
                s.node_kind
                    .map_or("none".to_owned(), |k| format!("some {}", k.lean())),
                str_list(&s.allowed),
                opt_str(&s.pattern),
                str_list(&s.not_classes),
            );
            if i + 1 < c.shapes.len() {
                line.push(',');
            } else {
                line.push(']');
            }
            w(&mut o, &line);
        }
    }
    w(&mut o, "");
    w(&mut o, "end Class");
    w(&mut o, "");
    w(
        &mut o,
        "/-- The vocabularies (classes whose values are named individuals). -/",
    );
    w(&mut o, "inductive Vocab where");
    for (_, n) in &vocabs {
        w(&mut o, &format!("  | «{n}»"));
    }
    w(&mut o, "  deriving DecidableEq, Repr, Inhabited");
    w(&mut o, "");
    w(&mut o, "def Vocab.iri : Vocab → String");
    for (i, n) in &vocabs {
        w(&mut o, &format!("  | .«{n}» => {}", lean_str(i)));
    }
    w(&mut o, "");
    w(&mut o, "def Vocab.members : Vocab → List String");
    for (i, n) in &vocabs {
        let ms = members.get(i.as_str()).map(Vec::as_slice).unwrap_or(&[]);
        w(&mut o, &format!("  | .«{n}» => {}", str_list(ms)));
    }
    w(&mut o, "");
    w(
        &mut o,
        "/-! One type per vocabulary, so that mappings can only name members of",
    );
    w(
        &mut o,
        "the official vocabulary. `all.map iri = Vocab.members` is checked below. -/",
    );
    w(&mut o, "namespace V");
    for (i, n) in &vocabs {
        let ms = members.get(i.as_str()).map(Vec::as_slice).unwrap_or(&[]);
        if ms.is_empty() {
            return Err(format!("{i}: a vocabulary without members"));
        }
        let mut locals = Vec::new();
        for m in ms {
            let local = m
                .strip_prefix(i.as_str())
                .and_then(|r| r.strip_prefix('/'))
                .filter(|l| !l.is_empty() && !l.contains('/'))
                .ok_or_else(|| format!("{m}: not a member IRI under {i}"))?;
            locals.push(local);
        }
        w(&mut o, "");
        w(&mut o, &format!("inductive «{n}» where"));
        for l in &locals {
            w(&mut o, &format!("  | «{l}»"));
        }
        w(&mut o, "  deriving DecidableEq, Repr, Inhabited");
        w(&mut o, "");
        w(&mut o, &format!("def «{n}».iri : «{n}» → String"));
        for (l, m) in locals.iter().zip(ms) {
            w(&mut o, &format!("  | .«{l}» => {}", lean_str(m)));
        }
        w(&mut o, "");
        let all: Vec<String> = locals.iter().map(|l| format!(".«{l}»")).collect();
        w(
            &mut o,
            &format!("def «{n}».all : List «{n}» := [{}]", all.join(", ")),
        );
        w(&mut o, "");
        w(
            &mut o,
            &format!(
                "theorem «{n}».all_iri : «{n}».all.map «{n}».iri = Vocab.members .«{n}» := rfl"
            ),
        );
        w(&mut o, "");
        w(
            &mut o,
            &format!("theorem «{n}».mem_all (x : «{n}») : x ∈ «{n}».all := by cases x <;> decide"),
        );
    }
    w(&mut o, "");
    w(&mut o, "end V");
    w(&mut o, "");
    w(
        &mut o,
        "/-- The properties of the profiles: IRI, kind and `rdfs:range`. -/",
    );
    w(&mut o, "def properties : List Property := [");
    for (i, (iri, object, range)) in properties.iter().enumerate() {
        let kind = if *object { ".object" } else { ".datatype" };
        let end = if i + 1 < properties.len() { "," } else { "]" };
        w(
            &mut o,
            &format!(
                "  {{ iri := {}, kind := {kind}, range := {} }}{end}",
                lean_str(iri),
                lean_str(range)
            ),
        );
    }
    w(&mut o, "");
    w(&mut o, "end Bomsmith.Model");

    let json_classes: Vec<Value> = classes
        .iter()
        .map(|c| {
            let shapes: Vec<Value> = c
                .shapes
                .iter()
                .map(|s| {
                    json!({
                        "path": s.path, "class": s.class, "datatype": s.datatype,
                        "minCount": s.min_count, "maxCount": s.max_count,
                        "nodeKind": s.node_kind.map(NodeKind::name), "in": s.allowed,
                        "pattern": s.pattern, "notClasses": s.not_classes,
                    })
                })
                .collect();
            json!({
                "iri": c.iri, "name": c.name, "parent": c.parent, "abstract": c.is_abstract,
                "nodeKind": c.node_kind.map(NodeKind::name), "shapes": shapes,
            })
        })
        .collect();
    let json_properties: Vec<Value> = properties
        .iter()
        .map(|(iri, object, range)| {
            json!({"iri": iri, "kind": if *object { "object" } else { "datatype" }, "range": range})
        })
        .collect();
    let table = json!({
        "description": "The tables of Model.lean as JSON, for programs that are not in Lean. Generated by cargo run -p xtask -- gen-lean. The shapes of a class are the ones that the class declares itself.",
        "source": {"path": MODEL, "spdxVersion": "3.0.1", "sha256": sha},
        "profiles": profiles,
        "classes": json_classes,
        "vocabularies": members,
        "properties": json_properties,
    });
    let table_text = serde_json::to_string_pretty(&table).map_err(|e| e.to_string())? + "\n";

    let out = root.join(OUT);
    if let Some(dir) = out.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    fs::write(root.join(OUT_JSON), table_text).map_err(|e| format!("{OUT_JSON}: {e}"))?;
    fs::write(&out, o).map_err(|e| format!("{}: {e}", out.display()))?;
    eprintln!(
        "wrote {OUT}: {} classes, {} vocabularies, {} properties",
        classes.len(),
        vocabs.len(),
        properties.len()
    );
    Ok(())
}
