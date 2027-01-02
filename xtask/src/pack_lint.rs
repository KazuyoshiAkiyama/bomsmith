//! Finds the mistakes in a rule pack that give a rule that never applies, or that applies wrongly.

use std::collections::BTreeSet;

use regex::Regex;

use crate::genrust::{
    HOST, SPDX, UserQuery, check_that_it_matches_whole_texts as check_pattern, query,
};
use crate::model::{Graph, Node, OWL, RDF, RDFS, SH};

const PARAMETER: &str = "urn:bomsmith:sh:";
const RELATION: &str = "urn:bomsmith:rel:";
const XSD: &str = "http://www.w3.org/2001/XMLSchema#";
/// Each function with the number of its arguments.
const FUNCTIONS: [(&str, usize); 10] = [
    ("cpe.valid", 1),
    ("hash.digits", 1),
    ("hash.valid", 2),
    ("license.problem", 1),
    ("license.valid", 1),
    ("license.within", 2),
    ("purl.type", 1),
    ("purl.valid", 1),
    ("semver.valid", 1),
    ("set.contains", 2),
];
const DATATYPES: [&str; 8] = [
    "anyURI",
    "boolean",
    "dateTimeStamp",
    "decimal",
    "integer",
    "nonNegativeInteger",
    "positiveInteger",
    "string",
];

pub(crate) struct Lint<'a> {
    pub(crate) model: &'a Graph,
    /// The files of the pack and the shared parts.
    pub(crate) all: &'a Graph,
    pub(crate) sets: &'a [String],
}

impl Lint<'_> {
    /// `pack` holds the files of the pack without the shared parts.
    pub(crate) fn check(&self, pack: &Graph) -> Result<(), String> {
        let mut rules = 0;
        for shape in pack.subjects().filter(|s| is_shape(pack, s)) {
            if let Some(name) = shape.iri() {
                rules += 1;
                let types = pack.objects(shape, &format!("{RDF}type"));
                if types
                    .iter()
                    .filter_map(Node::iri)
                    .any(|t| t.starts_with(OWL))
                {
                    return Err(format!(
                        "{name}: a class as a rule. Give the rule a sh:targetClass"
                    ));
                }
                let is_rule = has_key(pack, shape, |key| key.starts_with("target"));
                if !is_rule && !is_used(pack, shape) {
                    return Err(format!(
                        "{name}: it has no target, such as sh:targetClass, and no rule uses it"
                    ));
                }
                self.shape(shape, &mut Vec::new())
                    .map_err(|e| format!("{name}: {e}"))?;
            } else if !is_used(pack, shape) {
                return Err(format!(
                    "a shape has no name and no rule uses it: {}",
                    summary(pack, shape)
                ));
            }
        }
        if rules == 0 {
            return Err(format!("shapes/ has no rule. The prefix sh: is <{SH}>"));
        }
        Ok(())
    }

    fn is_a(&self, iri: &str, types: &[&str]) -> bool {
        let of = self
            .model
            .objects(&Node::Iri(iri.to_owned()), &format!("{RDF}type"));
        of.iter()
            .filter_map(Node::iri)
            .any(|t| types.iter().any(|name| t.strip_prefix(OWL) == Some(name)))
    }

    fn class(&self, node: &Node) -> Result<(), String> {
        match node.iri() {
            Some(iri) if self.is_a(iri, &["Class"]) => Ok(()),
            _ => Err(format!("{} is no class of SPDX 3.0.1", shown(node))),
        }
    }

    fn property(&self, node: &Node) -> Result<(), String> {
        let is_property = node.iri().is_some_and(|iri| {
            iri == format!("{RDF}type")
                || iri.starts_with(RELATION) && self.name(iri).is_ok()
                || self.is_a(iri, &["ObjectProperty", "DatatypeProperty"])
        });
        is_property
            .then_some(())
            .ok_or_else(|| format!("{} is no property of SPDX 3.0.1", shown(node)))
    }

    /// Refuses an IRI of SPDX or of bomsmith that names nothing.
    fn name(&self, iri: &str) -> Result<(), String> {
        let in_model = |iri: &str| {
            let node = Node::Iri(iri.to_owned());
            self.model.predicates(&node).next().is_some()
        };
        if let Some(kind) = iri.strip_prefix(RELATION) {
            return in_model(&format!("{SPDX}Core/RelationshipType/{kind}"))
                .then_some(())
                .ok_or_else(|| format!("SPDX 3.0.1 has no relationship type {kind}"));
        }
        if let Some(function) = iri.strip_prefix(HOST) {
            return FUNCTIONS
                .iter()
                .any(|(name, _)| *name == function)
                .then_some(())
                .ok_or_else(|| format!("unknown function {iri}"));
        }
        if iri.starts_with("urn:bomsmith:") && !iri.starts_with(PARAMETER) {
            return Err(format!("bomsmith has no {iri}"));
        }
        // A query can use a part of a name, such as the start of the names of a vocabulary.
        let is_start = iri.starts_with(SPDX) && iri.ends_with('/');
        if iri.contains("spdx.org/rdf/") && !is_start && !in_model(iri) {
            return Err(format!("the SPDX 3.0.1 model has no {iri}"));
        }
        Ok(())
    }

    /// `around` holds the shapes that lead to this one.
    fn shape(&self, shape: &Node, around: &mut Vec<Node>) -> Result<(), String> {
        if around.contains(shape) {
            return Err(format!("{} uses itself", shown(shape)));
        }
        let predicates: Vec<&String> = self.all.predicates(shape).collect();
        if predicates.is_empty() {
            return Err(format!("the shape {} does not exist", shown(shape)));
        }
        let has = |key: &str| predicates.iter().any(|p| p.strip_prefix(SH) == Some(key));
        if has("qualifiedMinCount") && !has("qualifiedValueShape") {
            return Err("sh:qualifiedMinCount without sh:qualifiedValueShape".to_owned());
        }
        if !predicates.iter().any(|p| is_constraint(p)) {
            return Err(format!("no constraint in {}", summary(self.all, shape)));
        }
        if !has("path") {
            let needs_path = [
                "minCount",
                "maxCount",
                "qualifiedValueShape",
                "lessThanOrEquals",
            ];
            if let Some(key) = needs_path.iter().find(|key| has(key)) {
                return Err(format!("sh:{key} without sh:path"));
            }
        }
        // SHACL does not hand these two down to the shapes in sh:property.
        let is_for_property_only = !predicates
            .iter()
            .any(|p| is_constraint(p) && p.strip_prefix(SH) != Some("property"));
        if let Some(key) = ["severity", "message"].iter().find(|key| has(key))
            && is_for_property_only
        {
            return Err(format!(
                "sh:{key} has no effect here. Write it in the brackets of sh:property"
            ));
        }
        around.push(shape.clone());
        for predicate in predicates {
            let values = self.all.objects(shape, predicate);
            let Some(key) = predicate.strip_prefix(SH) else {
                if predicate.starts_with(PARAMETER)
                    && values.iter().any(|value| value.literal() == Some("false"))
                {
                    let key = shown(&Node::Iri(predicate.clone()));
                    return Err(format!("{key} false checks nothing. Leave it out"));
                }
                continue;
            };
            if !key.starts_with("target")
                && !matches!(
                    key,
                    "property" | "not" | "and" | "or" | "sparql" | "class" | "hasValue"
                )
                && values.len() > 1
            {
                return Err(format!("more than one sh:{key}"));
            }
            for value in values {
                self.value(key, value, around)
                    .map_err(|e| format!("sh:{key}: {e}"))?;
            }
        }
        around.pop();
        Ok(())
    }

    fn members(&self, list: &Node) -> Result<Vec<Node>, String> {
        let members = self.all.list(list)?;
        if members.is_empty() {
            return Err("an empty list".to_owned());
        }
        Ok(members)
    }

    /// A vocabulary is a class too, but its values are IRIs and no elements.
    fn target(&self, node: &Node) -> Result<(), String> {
        self.class(node)?;
        let start = format!("{}/", node.iri().unwrap_or_default());
        let mut names = self.model.subjects().filter_map(Node::iri);
        match names.any(|name| name.starts_with(&start)) {
            true => Err(format!(
                "{} is a vocabulary, and no element has this class",
                shown(node)
            )),
            false => Ok(()),
        }
    }

    fn value(&self, key: &str, value: &Node, around: &mut Vec<Node>) -> Result<(), String> {
        let one_of = |names: &[&str]| {
            let name = value.iri().and_then(|iri| iri.strip_prefix(SH));
            name.is_some_and(|name| names.contains(&name))
                .then_some(())
                .ok_or_else(|| {
                    let names = names.join(", sh:");
                    format!("{} is none of sh:{names}", shown(value))
                })
        };
        match key {
            "targetClass" => self.target(value),
            "class" => self.class(value),
            "minCount" | "qualifiedMinCount" if value.literal() == Some("0") => {
                Err("0 is always true".to_owned())
            }
            "targetSubjectsOf" | "targetObjectsOf" | "lessThanOrEquals" => self.property(value),
            "path" if value.iri().is_some() => self.property(value),
            "path" => {
                let path = self
                    .all
                    .list(value)
                    .map_err(|_| "a path is a property or a list of properties")?;
                path.iter().try_for_each(|p| self.property(p))
            }
            "severity" => one_of(&["Violation", "Warning", "Info"]),
            "nodeKind" => one_of(&["IRI", "Literal", "BlankNodeOrIRI"]),
            "datatype" => {
                let name = value.iri().and_then(|iri| iri.strip_prefix(XSD));
                name.is_some_and(|name| DATATYPES.contains(&name))
                    .then_some(())
                    .ok_or_else(|| {
                        let names = DATATYPES.join(", xsd:");
                        format!("{} is none of xsd:{names}", shown(value))
                    })
            }
            "message" => value
                .literal()
                .map(|_| ())
                .ok_or_else(|| "the message is no text".to_owned()),
            "pattern" => check_pattern(value.literal().ok_or("the pattern is no text")?),
            "minInclusive" | "maxInclusive" => limit(value),
            "hasValue" => value.iri().map_or(Ok(()), |iri| self.name(iri)),
            "in" => {
                let members = self.members(value)?;
                members
                    .iter()
                    .filter_map(Node::iri)
                    .try_for_each(|iri| self.name(iri))
            }
            "property" => {
                self.shape(value, around)?;
                let path = self.all.objects(value, &format!("{SH}path"));
                (!path.is_empty())
                    .then_some(())
                    .ok_or_else(|| "the brackets have no sh:path".to_owned())
            }
            "not" | "qualifiedValueShape" => self.shape(value, around),
            "and" | "or" => {
                let members = self.members(value)?;
                members
                    .iter()
                    .try_for_each(|member| self.shape(member, around))
            }
            "sparql" => self.sparql(value),
            _ => Ok(()),
        }
    }

    fn sparql(&self, constraint: &Node) -> Result<(), String> {
        for predicate in self.all.predicates(constraint) {
            let is_known = ["select", "message"]
                .iter()
                .any(|key| predicate.strip_prefix(SH) == Some(key));
            if !is_known && !predicate.starts_with(RDF) {
                return Err(format!(
                    "{} is not possible here. The brackets hold sh:select and sh:message, and sh:severity goes beside sh:sparql",
                    shown(&Node::Iri(predicate.clone()))
                ));
            }
            if self.all.objects(constraint, predicate).len() > 1 {
                return Err(format!(
                    "more than one {}",
                    shown(&Node::Iri(predicate.clone()))
                ));
            }
        }
        let text = self.all.one(constraint, &format!("{SH}select"));
        let text = text
            .and_then(Node::literal)
            .ok_or("the brackets have no sh:select")?;
        if text.contains("$PATH") || text.contains("?PATH") {
            return Err("write the property in the query instead of $PATH".to_owned());
        }
        let UserQuery {
            iris,
            sets,
            verbs,
            calls,
            patterns,
            unbound,
            ..
        } = query(text, &["this"])?;
        iris.iter().try_for_each(|iri| self.name(iri))?;
        verbs
            .into_iter()
            .try_for_each(|verb| self.property(&Node::Iri(verb)))?;
        for (function, count) in calls {
            let known = FUNCTIONS
                .iter()
                .find(|(name, _)| function.strip_prefix(HOST) == Some(name));
            if let Some((name, wanted)) = known
                && *wanted != count
            {
                return Err(format!("{name} takes {wanted} arguments, and not {count}"));
            }
        }
        if text.to_ascii_uppercase().contains("REGEX") {
            patterns.iter().try_for_each(|p| check_pattern(p))?;
        }
        if let Some(name) = unbound.first() {
            return Err(format!("nothing in the query gives ?{name} a value"));
        }
        match sets.iter().find(|set| !self.sets.contains(set)) {
            Some(set) => Err(format!("the pack has no sets/{set}.txt")),
            None => Ok(()),
        }
    }
}

fn is_constraint(predicate: &str) -> bool {
    let is_other = |key: &str| {
        key.starts_with("target")
            || matches!(key, "path" | "message" | "severity" | "qualifiedMinCount")
    };
    predicate.starts_with(PARAMETER) || predicate.strip_prefix(SH).is_some_and(|key| !is_other(key))
}

fn has_key(graph: &Graph, node: &Node, wanted: impl Fn(&str) -> bool) -> bool {
    let mut keys = graph.predicates(node).filter_map(|p| p.strip_prefix(SH));
    keys.any(wanted)
}

/// Whether a shape or a list has the node as a value.
fn is_used(graph: &Graph, node: &Node) -> bool {
    graph.edges.values().flatten().any(|(predicate, objects)| {
        (predicate.starts_with(SH) || *predicate == format!("{RDF}first")) && objects.contains(node)
    })
}

fn is_shape(graph: &Graph, node: &Node) -> bool {
    let is_part = |p: &String| matches!(p.strip_prefix(SH), Some("select" | "ask" | "parameter"));
    let has_key = |p: &String| p.starts_with(SH) || p.starts_with(PARAMETER);
    let types = graph.objects(node, &format!("{RDF}type"));
    let is_node_shape = types
        .iter()
        .any(|t| t.iri() == Some(&format!("{SH}NodeShape")));
    is_node_shape || graph.predicates(node).any(has_key) && !graph.predicates(node).any(is_part)
}

fn limit(value: &Node) -> Result<(), String> {
    let Node::Literal(text, datatype) = value else {
        return Err("the limit is no number and no time".to_owned());
    };
    let form = match datatype.strip_prefix(XSD) {
        Some("integer" | "decimal") => r"^[+-]?[0-9]+(\.[0-9]+)?$",
        Some("dateTimeStamp") => r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$",
        _ => {
            return Err(format!(
                "{text:?} is no integer, decimal, or xsd:dateTimeStamp"
            ));
        }
    };
    let form = Regex::new(form).map_err(|e| e.to_string())?;
    form.is_match(text)
        .then_some(())
        .ok_or_else(|| format!("{text:?} is no number, and no time such as 2026-01-01T00:00:00Z"))
}

/// An IRI in the form that a pack writes, such as `sh:path`.
fn shown(node: &Node) -> String {
    let iri = match node {
        Node::Iri(iri) => iri,
        Node::Literal(text, _) => return format!("{text:?}"),
        Node::Blank(_) => return "a node without a name".to_owned(),
    };
    [
        (SH, "sh:"),
        (PARAMETER, "bsm:"),
        (XSD, "xsd:"),
        (RDFS, "rdfs:"),
    ]
    .iter()
    .find_map(|(base, prefix)| Some(format!("{prefix}{}", iri.strip_prefix(base)?)))
    .unwrap_or_else(|| iri.clone())
}

fn summary(graph: &Graph, node: &Node) -> String {
    let keys: BTreeSet<String> = graph
        .predicates(node)
        .map(|p| shown(&Node::Iri(p.clone())))
        .collect();
    format!("the brackets with {}", Vec::from_iter(keys).join(", "))
}
