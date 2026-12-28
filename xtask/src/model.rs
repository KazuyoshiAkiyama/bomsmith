use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use oxrdf::{NamedOrBlankNode, Term, Triple};
use oxttl::TurtleParser;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub(crate) const MODEL: &str = "spec-sources/spdx-model.ttl";
const OUT: &str = "schema/spdx3-model.json";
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

fn context_term(iri: &str) -> Option<String> {
    let rest = iri.strip_prefix(TERMS)?;
    let (profile, local) = rest.split_once('/')?;
    let prefix = PROFILES.iter().find(|(p, _)| *p == profile)?.1;
    (!local.is_empty() && !local.contains('/')).then(|| format!("{prefix}{local}"))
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
    fn name(self) -> &'static str {
        match self {
            NodeKind::Iri => "iri",
            NodeKind::BlankNode => "blankNode",
            NodeKind::Literal => "literal",
            NodeKind::BlankNodeOrIri => "blankNodeOrIri",
            NodeKind::IriOrLiteral => "iriOrLiteral",
            NodeKind::BlankNodeOrLiteral => "blankNodeOrLiteral",
        }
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

/// The properties that can have several values, and the classes that are not elements, in every profile.
fn json_forms(g: &Graph) -> Result<(BTreeSet<String>, BTreeSet<String>), String> {
    let (mut lists, mut not_elements) = (BTreeSet::new(), BTreeSet::new());
    let parent_key = format!("{RDFS}subClassOf");
    for class in g.subjects_of_type(&format!("{SH}NodeShape")) {
        let Some(iri) = class.iri().filter(|iri| iri.starts_with(TERMS)) else {
            continue;
        };
        for shape in g.objects(&class, &format!("{SH}property")) {
            let shape = read_shape(g, iri, shape)?;
            lists.extend(shape.filter(|s| s.max_count != Some(1)).map(|s| s.path));
        }
        let mut top = &class;
        while let Some(parent) = g.one(top, &parent_key) {
            top = parent;
        }
        if top.iri() != Some(&format!("{TERMS}Core/Element")) {
            not_elements.insert(iri.to_owned());
        }
    }
    Ok((lists, not_elements))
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
        let Some(name) = context_term(iri) else {
            continue;
        };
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
                if context_term(p).is_none() {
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
            if context_term(iri).is_none() {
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

    let profiles: Vec<&str> = PROFILES.iter().map(|(name, _)| *name).collect();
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
    let (lists, not_elements) = json_forms(&g)?;
    let table = json!({
        "description": "The classes, vocabularies, and properties of the SPDX 3.0.1 model. Generated by cargo run -p xtask -- gen-rust. The shapes of a class are the ones that the class declares itself.",
        "source": {"path": MODEL, "spdxVersion": "3.0.1", "sha256": sha},
        "profiles": profiles,
        "classes": json_classes,
        "vocabularies": members,
        "properties": json_properties,
        "lists": lists,
        "notElements": not_elements,
    });
    let table_text = serde_json::to_string_pretty(&table).map_err(|e| e.to_string())? + "\n";

    fs::write(root.join(OUT), table_text).map_err(|e| format!("{OUT}: {e}"))
}
