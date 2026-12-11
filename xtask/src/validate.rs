//! `validate-spdx3`: checks N-Triples files against the SHACL shapes of the
//! official SPDX 3.0.1 model (`spec-sources/spdx-model.ttl`).
//!
//! The waiver follows `docs/p1/e3-contract.md` section 4 and
//! `docs/open-questions.md` B18.
//!
//! A literal that matches the `sh:datatype` IRI of a shape must also have a
//! lexical form in the lexical space of that datatype, as defined in
//! <https://www.w3.org/TR/xmlschema11-2/> (W3C XML Schema Definition Language
//! 1.1 Part 2: Datatypes). `xsd:string` and `xsd:anyURI` accept every form.
//! `xsd:dateTimeStamp` is checked structurally: a required time zone, month,
//! hour, minute and second ranges, and no day-of-month calendar check.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use oxttl::NTriplesParser;
use regex::Regex;

use crate::genlean::{self, Graph, MODEL, Node, NodeKind, OWL, RDF, RDFS, SH, Shape, TERMS};

const XSD: &str = "http://www.w3.org/2001/XMLSchema#";

enum Lexical {
    Any,
    Pattern(&'static str),
}

const LEXICAL: [(&str, Lexical); 7] = [
    ("string", Lexical::Any),
    ("anyURI", Lexical::Any),
    ("positiveInteger", Lexical::Pattern(r"^\+?0*[1-9][0-9]*$")),
    ("nonNegativeInteger", Lexical::Pattern(r"^(\+?[0-9]+|-0+)$")),
    (
        "decimal",
        Lexical::Pattern(r"^[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)$"),
    ),
    ("boolean", Lexical::Pattern(r"^(true|false|1|0)$")),
    (
        "dateTimeStamp",
        Lexical::Pattern(
            r"^-?([1-9][0-9]{3,}|0[0-9]{3})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T(([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]+)?|24:00:00(\.0+)?)(Z|[+-]((0[0-9]|1[0-3]):[0-5][0-9]|14:00))$",
        ),
    ),
];

struct Class {
    parents: Vec<String>,
    node_kind: Option<NodeKind>,
    is_abstract: bool,
    shapes: Vec<Shape>,
}

pub struct Model {
    g: Graph,
    classes: BTreeMap<String, Class>,
    properties: BTreeSet<String>,
    patterns: BTreeMap<String, Regex>,
    lexical: BTreeMap<String, Regex>,
}

impl Model {
    pub fn load(root: &Path) -> Result<Model, String> {
        let (g, _) = Graph::load(&root.join(MODEL))?;
        let rdf_type = format!("{RDF}type");
        let sh_property = format!("{SH}property");
        let known_class_keys = [
            rdf_type.clone(),
            format!("{RDFS}comment"),
            format!("{RDFS}subClassOf"),
            format!("{SH}nodeKind"),
            sh_property.clone(),
        ];
        let mut classes = BTreeMap::new();
        let mut patterns = BTreeMap::new();
        let mut lexical = BTreeMap::new();
        for c in g.subjects_of_type(&format!("{OWL}Class")) {
            let Some(iri) = c.iri() else { continue };
            for p in g.predicates(&c) {
                if !known_class_keys.contains(p) {
                    return Err(format!("{iri}: unknown key {p} on a class"));
                }
            }
            let mut parents = Vec::new();
            for p in g.objects(&c, &format!("{RDFS}subClassOf")) {
                parents.push(
                    p.iri()
                        .ok_or_else(|| format!("{iri}: blank parent"))?
                        .to_owned(),
                );
            }
            let mut is_abstract = false;
            let mut shapes = Vec::new();
            for ps in g.objects(&c, &sh_property) {
                for p in g.predicates(ps) {
                    if g.objects(ps, p).len() != 1 {
                        return Err(format!("{iri}: property shape with several values of {p}"));
                    }
                }
                match genlean::read_shape(&g, iri, ps)? {
                    Some(s) => {
                        if let Some(pat) = &s.pattern {
                            let re = Regex::new(pat).map_err(|e| {
                                format!("{iri}: pattern {pat:?} does not compile: {e}")
                            })?;
                            patterns.insert(pat.clone(), re);
                        }
                        if let Some(dt) = &s.datatype
                            && !lexical.contains_key(dt)
                        {
                            let name = dt.strip_prefix(XSD).unwrap_or(dt);
                            let (_, pat) = LEXICAL
                                .iter()
                                .find(|(n, _)| *n == name)
                                .ok_or_else(|| format!("{iri}: unsupported datatype {dt}"))?;
                            if let Lexical::Pattern(pat) = pat {
                                let re = Regex::new(pat).map_err(|e| format!("{dt}: {e}"))?;
                                lexical.insert(dt.clone(), re);
                            }
                        }
                        shapes.push(s);
                    }
                    None => is_abstract = true,
                }
            }
            let node_kind = g
                .one(&c, &format!("{SH}nodeKind"))
                .and_then(Node::iri)
                .map(genlean::node_kind)
                .transpose()?;
            classes.insert(
                iri.to_owned(),
                Class {
                    parents,
                    node_kind,
                    is_abstract,
                    shapes,
                },
            );
        }
        for (s, m) in &g.edges {
            if m.contains_key(&sh_property) && s.iri().is_none_or(|i| !classes.contains_key(i)) {
                return Err(format!(
                    "{s:?}: sh:property on something that is not a class"
                ));
            }
        }
        let mut properties = BTreeSet::new();
        for ty in ["ObjectProperty", "DatatypeProperty"] {
            for p in g.subjects_of_type(&format!("{OWL}{ty}")) {
                if let Some(iri) = p.iri() {
                    properties.insert(iri.to_owned());
                }
            }
        }
        Ok(Model {
            g,
            classes,
            properties,
            patterns,
            lexical,
        })
    }

    fn is_subclass(&self, class: &str, of: &str) -> bool {
        let mut seen = BTreeSet::new();
        let mut todo = vec![class];
        while let Some(c) = todo.pop() {
            if c == of {
                return true;
            }
            if seen.insert(c)
                && let Some(k) = self.classes.get(c)
            {
                todo.extend(k.parents.iter().map(String::as_str));
            }
        }
        false
    }

    fn closure<'a>(&'a self, types: impl IntoIterator<Item = &'a str>) -> BTreeSet<&'a str> {
        let mut out = BTreeSet::new();
        let mut todo: Vec<&str> = types.into_iter().collect();
        while let Some(c) = todo.pop() {
            if let Some((name, k)) = self.classes.get_key_value(c)
                && out.insert(name.as_str())
            {
                todo.extend(k.parents.iter().map(String::as_str));
            }
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub waived: bool,
    pub constraint: String,
    pub focus: String,
    pub path: String,
    pub value: String,
    pub message: String,
}

#[derive(Debug)]
pub struct Report {
    pub file: String,
    pub findings: Vec<Finding>,
    pub nodes: usize,
    pub triples: usize,
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn show(n: &Node) -> String {
    match n {
        Node::Iri(s) => s.clone(),
        Node::Blank(b) => format!("_:{b}"),
        Node::Literal(v, dt) => format!("\"{v}\"^^{dt}"),
    }
}

impl Report {
    pub fn violations(&self) -> usize {
        self.findings.iter().filter(|f| !f.waived).count()
    }

    pub fn waived(&self) -> usize {
        self.findings.iter().filter(|f| f.waived).count()
    }

    pub fn render(&self) -> String {
        let mut lines: Vec<String> = self
            .findings
            .iter()
            .map(|f| {
                [
                    esc(&self.file),
                    (if f.waived { "waived" } else { "violation" }).to_owned(),
                    f.constraint.clone(),
                    esc(&f.focus),
                    esc(&f.path),
                    esc(&f.value),
                    esc(&f.message),
                ]
                .join("\t")
            })
            .collect();
        lines.sort();
        lines.push(format!(
            "{}\tnodes={}\ttriples={}\tviolations={}\twaived={}",
            esc(&self.file),
            self.nodes,
            self.triples,
            self.violations(),
            self.waived()
        ));
        lines.join("\n")
    }
}

struct Checker<'a> {
    model: &'a Model,
    data: &'a Graph,
    external_ids: BTreeSet<String>,
    out: Vec<Finding>,
}

impl Checker<'_> {
    fn add(&mut self, constraint: &str, focus: &Node, path: &str, value: &str, message: String) {
        self.out.push(Finding {
            waived: false,
            constraint: constraint.to_owned(),
            focus: show(focus),
            path: path.to_owned(),
            value: value.to_owned(),
            message,
        });
    }

    fn types_of(&self, n: &Node) -> Vec<&str> {
        let t = format!("{RDF}type");
        let mut v: Vec<&str> = self
            .data
            .objects(n, &t)
            .iter()
            .filter_map(Node::iri)
            .collect();
        v.extend(self.model.g.objects(n, &t).iter().filter_map(Node::iri));
        v
    }

    fn has_class(&self, value: &Node, class: &str) -> bool {
        matches!(value, Node::Iri(_) | Node::Blank(_))
            && self
                .types_of(value)
                .into_iter()
                .any(|t| self.model.is_subclass(t, class))
    }

    fn check_value(&mut self, focus: &Node, s: &Shape, v: &Node) {
        let path = s.path.as_str();
        let shown = show(v);
        if let Some(dt) = &s.datatype {
            match v {
                Node::Literal(text, d) if d == dt => {
                    if self
                        .model
                        .lexical
                        .get(dt)
                        .is_some_and(|re| !re.is_match(text))
                    {
                        self.add(
                            "sh:datatype",
                            focus,
                            path,
                            &shown,
                            format!("the lexical form is not valid for datatype {dt}"),
                        );
                    }
                }
                _ => self.add(
                    "sh:datatype",
                    focus,
                    path,
                    &shown,
                    format!("the value is not a literal of datatype {dt}"),
                ),
            }
        }
        if let Some(k) = s.node_kind
            && !k.allows(v)
        {
            self.add(
                "sh:nodeKind",
                focus,
                path,
                &shown,
                format!("the value is not of node kind {k:?}"),
            );
        }
        if let Some(c) = &s.class
            && !self.has_class(v, c)
        {
            let waived = v.iri().is_some_and(|i| self.external_ids.contains(i));
            self.add(
                "sh:class",
                focus,
                path,
                &shown,
                format!("the value has no type that is {c} or a subclass of it"),
            );
            if let Some(f) = self.out.last_mut() {
                f.waived = waived;
            }
        }
        if !s.allowed.is_empty() && v.iri().is_none_or(|i| !s.allowed.iter().any(|a| a == i)) {
            self.add(
                "sh:in",
                focus,
                path,
                &shown,
                "the value is not one of the allowed values".to_owned(),
            );
        }
        if let Some(pat) = &s.pattern {
            let text = match v {
                Node::Iri(i) => Some(i.as_str()),
                Node::Literal(l, _) => Some(l.as_str()),
                Node::Blank(_) => None,
            };
            let ok = text
                .zip(self.model.patterns.get(pat))
                .is_some_and(|(t, re)| re.is_match(t));
            if !ok {
                self.add(
                    "sh:pattern",
                    focus,
                    path,
                    &shown,
                    format!("the value does not match {pat}"),
                );
            }
        }
        for c in &s.not_classes {
            if self.has_class(v, c) {
                self.add(
                    "sh:not",
                    focus,
                    path,
                    &shown,
                    format!("the value has a type that is {c} or a subclass of it"),
                );
            }
        }
    }

    fn check_node(&mut self, node: &Node) {
        let rdf_type = format!("{RDF}type");
        let types: Vec<&Node> = self.data.objects(node, &rdf_type).iter().collect();
        if types.is_empty() {
            self.add(
                "untyped-subject",
                node,
                "",
                "",
                "the node has no rdf:type".to_owned(),
            );
        }
        let model = self.model;
        let mut direct = Vec::new();
        for t in types {
            let Some(iri) = t.iri() else {
                self.add(
                    "sh:nodeKind",
                    node,
                    &rdf_type,
                    &show(t),
                    "an rdf:type that is not an IRI".to_owned(),
                );
                continue;
            };
            match model.classes.get(iri) {
                Some(c) => {
                    direct.push(iri);
                    if c.is_abstract {
                        self.add(
                            "sh:not",
                            node,
                            &rdf_type,
                            iri,
                            format!("{iri} is an abstract class and has a direct instance"),
                        );
                    }
                }
                None if iri.starts_with(TERMS) => self.add(
                    "unknown-class",
                    node,
                    &rdf_type,
                    iri,
                    "the model does not declare this class".to_owned(),
                ),
                None => {}
            }
        }
        let classes = model.closure(direct.iter().copied());
        for name in &classes {
            let class = &model.classes[*name];
            if let Some(k) = class.node_kind
                && !k.allows(node)
            {
                self.add(
                    "sh:nodeKind",
                    node,
                    "",
                    &show(node),
                    format!("a {name} must be of node kind {k:?}"),
                );
            }
            for s in &class.shapes {
                let values = self.data.objects(node, &s.path);
                let n = values.len() as u64;
                if n < s.min_count {
                    self.add(
                        "sh:minCount",
                        node,
                        &s.path,
                        "",
                        format!("{n} values, at least {} required", s.min_count),
                    );
                }
                if let Some(m) = s.max_count
                    && n > m
                {
                    self.add(
                        "sh:maxCount",
                        node,
                        &s.path,
                        "",
                        format!("{n} values, at most {m} allowed"),
                    );
                }
                for v in values {
                    self.check_value(node, s, v);
                }
            }
        }
        let shaped: BTreeSet<&str> = classes
            .iter()
            .flat_map(|c| model.classes[*c].shapes.iter().map(|s| s.path.as_str()))
            .collect();
        for p in self.data.predicates(node) {
            if !p.starts_with(TERMS) {
                continue;
            }
            if !model.properties.contains(p) {
                self.add(
                    "unknown-property",
                    node,
                    p,
                    "",
                    "the model does not declare this property".to_owned(),
                );
            } else if !classes.is_empty() && !shaped.contains(p.as_str()) {
                self.add(
                    "property-not-on-class",
                    node,
                    p,
                    "",
                    "no class of the node has a shape for this property".to_owned(),
                );
            }
        }
    }
}

pub fn validate(model: &Model, file: &str, bytes: &[u8]) -> Result<Report, String> {
    let data = Graph::from_triples(NTriplesParser::new().for_slice(bytes), &file)?;
    if data.edges.is_empty() {
        return Err(format!("{file}: no triples"));
    }
    let map_class = format!("{}Core/ExternalMap", TERMS);
    let external_id = format!("{}Core/externalSpdxId", TERMS);
    let external_ids: BTreeSet<String> = data
        .subjects_of_type(&map_class)
        .iter()
        .flat_map(|m| data.objects(m, &external_id))
        .filter_map(|o| match o {
            Node::Literal(v, _) | Node::Iri(v) => Some(v.clone()),
            Node::Blank(_) => None,
        })
        .collect();
    let mut checker = Checker {
        model,
        data: &data,
        external_ids,
        out: Vec::new(),
    };
    for node in data.edges.keys() {
        checker.check_node(node);
    }
    let triples = data
        .edges
        .values()
        .flat_map(|m| m.values())
        .map(Vec::len)
        .sum();
    Ok(Report {
        file: file.to_owned(),
        findings: checker.out,
        nodes: data.edges.len(),
        triples,
    })
}

pub enum Outcome {
    Clean,
    Violations,
}

pub fn run(files: &[String]) -> Result<Outcome, String> {
    if files.is_empty() {
        return Err("usage: cargo xtask validate-spdx3 FILE.nt...".to_owned());
    }
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("no workspace root")?
        .to_path_buf();
    let model = Model::load(&root)?;
    let mut outcome = Outcome::Clean;
    for f in files {
        let bytes = fs::read(f).map_err(|e| format!("{f}: {e}"))?;
        let report = validate(&model, f, &bytes)?;
        println!("{}", report.render());
        if report.violations() > 0 {
            outcome = Outcome::Violations;
        }
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: &str = "https://spdx.org/rdf/3.0.1/terms/";
    const D: &str = "https://example.org/doc/";

    fn report(fixture: &str) -> Result<Report, String> {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let model = Model::load(root.parent().ok_or("no workspace root")?)?;
        let name = format!("{fixture}.nt");
        let bytes = fs::read(root.join("tests/data/validate").join(&name))
            .map_err(|e| format!("{name}: {e}"))?;
        validate(&model, &name, &bytes)
    }

    fn violations(r: &Report) -> Vec<(&str, &str, &str)> {
        let mut v: Vec<_> = r
            .findings
            .iter()
            .filter(|f| !f.waived)
            .map(|f| (f.constraint.as_str(), f.focus.as_str(), f.path.as_str()))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn valid_document_has_no_violation_and_one_waiver() -> Result<(), String> {
        let r = report("valid")?;
        assert_eq!(violations(&r), vec![]);
        let waived: Vec<_> = r.findings.iter().filter(|f| f.waived).collect();
        assert_eq!(waived.len(), 1);
        assert_eq!(waived[0].constraint, "sh:class");
        assert_eq!(waived[0].focus, format!("{D}rel6"));
        assert_eq!(waived[0].value, "https://example.org/other/pkg-x");
        let text = r.render();
        assert!(text.ends_with("violations=0\twaived=1"), "{text}");
        assert!(text.contains("\twaived\tsh:class\t"), "{text}");
        Ok(())
    }

    fn assert_one(fixture: &str, constraint: &str, focus: &str, path: &str) -> Result<(), String> {
        let r = report(fixture)?;
        let want = (constraint, focus, path);
        let got = violations(&r);
        assert!(got.contains(&want), "{fixture}: {want:?} not in {got:?}");
        assert!(
            got.iter().all(|g| g.1 == focus),
            "{fixture}: a result on another node: {got:?}"
        );
        assert_eq!(r.violations(), got.len());
        Ok(())
    }

    #[test]
    fn relationship_without_from_breaks_min_count() -> Result<(), String> {
        assert_one(
            "no-from",
            "sh:minCount",
            &format!("{D}rel1"),
            &format!("{T}Core/from"),
        )
    }

    #[test]
    fn relationship_type_outside_the_vocabulary_breaks_in() -> Result<(), String> {
        assert_one(
            "bad-relationship-type",
            "sh:in",
            &format!("{D}rel1"),
            &format!("{T}Core/relationshipType"),
        )
    }

    #[test]
    fn undefined_property_is_reported() -> Result<(), String> {
        assert_one(
            "unknown-property",
            "unknown-property",
            &format!("{D}pkg"),
            &format!("{T}Software/noSuchProperty"),
        )
    }

    #[test]
    fn undefined_class_is_reported() -> Result<(), String> {
        assert_one(
            "unknown-class",
            "unknown-class",
            &format!("{D}pkg"),
            "http://www.w3.org/1999/02/22-rdf-syntax-ns#type",
        )
    }

    #[test]
    fn file_kind_on_a_package_is_not_on_the_class() -> Result<(), String> {
        assert_one(
            "property-not-on-class",
            "property-not-on-class",
            &format!("{D}pkg"),
            &format!("{T}Software/fileKind"),
        )
    }

    #[test]
    fn two_created_values_break_max_count() -> Result<(), String> {
        assert_one(
            "two-created",
            "sh:maxCount",
            "_:ci",
            &format!("{T}Core/created"),
        )
    }

    #[test]
    fn created_outside_the_pattern_breaks_pattern() -> Result<(), String> {
        assert_one(
            "bad-created-pattern",
            "sh:pattern",
            "_:ci",
            &format!("{T}Core/created"),
        )
    }

    #[test]
    fn hash_value_that_is_an_iri_breaks_datatype_and_node_kind() -> Result<(), String> {
        let r = report("hash-value-iri")?;
        let path = format!("{T}Core/hashValue");
        assert_eq!(
            violations(&r),
            vec![
                ("sh:datatype", "_:hash", path.as_str()),
                ("sh:nodeKind", "_:hash", path.as_str())
            ]
        );
        Ok(())
    }

    #[test]
    fn zero_is_not_a_positive_integer() -> Result<(), String> {
        let r = report("range-zero")?;
        assert_eq!(
            violations(&r),
            vec![(
                "sh:datatype",
                "_:range",
                format!("{T}Core/beginIntegerRange").as_str()
            )]
        );
        let f = r.findings.iter().find(|f| !f.waived).ok_or("no finding")?;
        assert!(
            f.message.contains("XMLSchema#positiveInteger"),
            "{}",
            f.message
        );
        assert!(
            f.message.contains("lexical form is not valid"),
            "{}",
            f.message
        );
        Ok(())
    }

    #[test]
    fn lexical_spaces_of_the_other_datatypes() -> Result<(), String> {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let model = Model::load(root.parent().ok_or("no workspace root")?)?;
        let cases: [(&str, &[&str], &[&str]); 4] = [
            ("nonNegativeInteger", &["0", "+7", "-0"], &["-1", "1.0", ""]),
            (
                "decimal",
                &["1", "-1.5", ".5", "2."],
                &["", ".", "1e3", "NaN"],
            ),
            ("boolean", &["true", "0"], &["True", "yes", ""]),
            (
                "dateTimeStamp",
                &["2026-01-02T03:04:05Z", "2026-01-02T03:04:05.5+09:00"],
                &["2026-01-02T03:04:05", "2026-13-02T03:04:05Z", "2026-01-02"],
            ),
        ];
        for (name, good, bad) in cases {
            let re = model.lexical.get(&format!("{XSD}{name}")).ok_or(name)?;
            for g in good {
                assert!(re.is_match(g), "{name}: {g:?} should be valid");
            }
            for b in bad {
                assert!(!re.is_match(b), "{name}: {b:?} should be invalid");
            }
        }
        Ok(())
    }

    #[test]
    fn one_is_a_positive_integer() -> Result<(), String> {
        assert_eq!(violations(&report("range-one")?), vec![]);
        Ok(())
    }

    #[test]
    fn target_without_type_and_declaration_breaks_class_unwaived() -> Result<(), String> {
        let r = report("untyped-target")?;
        assert_eq!(
            violations(&r),
            vec![(
                "sh:class",
                format!("{D}rel6").as_str(),
                format!("{T}Core/to").as_str()
            )]
        );
        assert_eq!(r.waived(), 0);
        Ok(())
    }

    #[test]
    fn direct_instance_of_an_abstract_class_is_reported() -> Result<(), String> {
        assert_one(
            "abstract-instance",
            "sh:not",
            &format!("{D}abs"),
            "http://www.w3.org/1999/02/22-rdf-syntax-ns#type",
        )
    }

    #[test]
    fn empty_input_is_an_error() -> Result<(), String> {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let model = Model::load(root.parent().ok_or("no workspace root")?)?;
        assert!(validate(&model, "empty.nt", b"").is_err());
        Ok(())
    }

    #[test]
    fn subject_without_type_is_reported() -> Result<(), String> {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let model = Model::load(root.parent().ok_or("no workspace root")?)?;
        let nt = format!("<{D}x> <{T}Core/name> \"n\" .\n");
        let r = validate(&model, "x.nt", nt.as_bytes())?;
        assert_eq!(
            violations(&r),
            vec![("untyped-subject", format!("{D}x").as_str(), "")]
        );
        Ok(())
    }
}
