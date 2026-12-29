use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use bomsmith_model::graph::{Graph, Iri, Objects, Properties, Term, key, rdf_type};
use bomsmith_model::json::{self, Json, Number};
use bomsmith_model::vocabulary::{iri, member, short};

use crate::component::{Component, Field, Sbom};
use crate::diff::label;
use crate::document::{
    NewDocument, Rest, document_ids, is_a, literal, objects, remove_unused_nodes,
    remove_with_dependents,
};
use crate::drift::fits;
use crate::identity::package_of;
use crate::merge::Settings;
use crate::text::{canonical_purl, digest};

const PARTS: [&str; 28] = [
    "contains",
    "dependsOn",
    "descendantOf",
    "expandsTo",
    "hasAddedFile",
    "hasDataFile",
    "hasDependencyManifest",
    "hasDistributionArtifact",
    "hasDocumentation",
    "hasDynamicLink",
    "hasEvidence",
    "hasExample",
    "hasHost",
    "hasInput",
    "hasMetadata",
    "hasOptionalComponent",
    "hasOptionalDependency",
    "hasPrerequisite",
    "hasProvidedDependency",
    "hasRequirement",
    "hasSpecification",
    "hasStaticLink",
    "hasTest",
    "hasTestCase",
    "patchedBy",
    "testedOn",
    "trainedOn",
    "usesTool",
];
/// `to` comes from `from`.
const PRODUCTS: [&str; 4] = ["ancestorOf", "copiedTo", "generates", "hasOutput"];
/// `from` is a vulnerability, and `to` has the statement about it.
const ASSESSMENTS: [&str; 5] = [
    "affects",
    "doesNotAffect",
    "fixedIn",
    "hasAssessmentFor",
    "underInvestigationFor",
];
const NOT_FOLLOWED: [&str; 3] = ["amendedBy", "hasVariant", "packagedBy"];
const SCOPES: [&str; 6] = ["build", "design", "development", "other", "runtime", "test"];
const COLLECTIONS: [&str; 5] = [
    "SpdxDocument",
    "software_Sbom",
    "Bom",
    "Bundle",
    "ElementCollection",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// What the chosen components are made of.
    Down,
    /// What uses the chosen components.
    Up,
}

#[derive(Debug)]
pub struct Choice<'s> {
    /// A name, a name with a version, a Package URL, or an IRI. A `*` at the end stands for any rest.
    pub roots: Vec<&'s str>,
    pub direction: Direction,
    pub depth: Option<usize>,
    /// The relationship types to follow. When empty, every type that names a part is followed.
    pub types: Vec<&'s str>,
    /// The scopes to follow. A relationship without a scope is always followed.
    pub scopes: Vec<&'s str>,
    pub drops_references: bool,
}

pub struct Slice {
    pub graph: Graph,
    roots: Vec<String>,
    read: usize,
    components: usize,
    references: usize,
    dropped_references: usize,
    shortened: usize,
    left_out: BTreeSet<String>,
}

struct Edge<'g> {
    from: &'g Term,
    kind: &'g str,
    scope: Option<&'g str>,
    to: Vec<&'g Term>,
}

fn edge(properties: &Properties) -> Option<Edge<'_>> {
    let value = |property: &str, of: &str| {
        objects(properties, property).find_map(|value| match value {
            Term::Iri(value) => member(of, value),
            _ => None,
        })
    };
    Some(Edge {
        from: objects(properties, "from").next()?,
        kind: value("relationshipType", "RelationshipType")?,
        scope: value("scope", "LifecycleScopeType"),
        to: objects(properties, "to").collect(),
    })
}

struct Parts<'g> {
    parts: HashSet<&'g Term>,
    collections: HashSet<&'g Term>,
}

struct Slicer<'g> {
    graph: &'g Graph,
    drops_references: bool,
    parts: Parts<'g>,
    chosen: HashSet<&'g Term>,
    attached: HashSet<&'g Term>,
}

/// The components that `pattern` names. The IRI names an element of any class.
fn find<'g>(graph: &'g Graph, components: &[Component], pattern: &str) -> Vec<&'g Term> {
    let node = Term::Iri(pattern.into());
    if let Some((node, _)) = graph.nodes.get_key_value(&node) {
        return vec![node];
    }
    let is_purl = pattern.starts_with("pkg:");
    let purl = canonical_purl(pattern);
    let fits_component = |component: &&Component| {
        if is_purl {
            return component.all(Field::PackageUrl).any(|value| {
                let without_qualifiers = value.compared.split(['?', '#']).next();
                let forms = [&*value.compared, package_of(&value.compared)];
                let mut forms = forms.into_iter().chain(without_qualifiers);
                forms.any(|form| fits(&purl, Some(form)))
            });
        }
        fits(pattern, component.shown(Field::Name))
            || fits(pattern, Some(&label(component)))
            || fits(pattern, Some(&key(&component.node)))
    };
    let found = components.iter().filter(fits_component);
    found
        .filter_map(|component| Some(graph.nodes.get_key_value(&component.node)?.0))
        .collect()
}

pub fn slice(graph: &Graph, choice: &Choice, settings: &Settings) -> Result<Slice, String> {
    let ids: Vec<String> = document_ids(graph).collect();
    let namespace = match settings.namespace {
        Some(namespace) => namespace.to_owned(),
        None => {
            let choice = format!("{}\n{choice:?}", ids.join("\n"));
            format!("urn:bomsmith:slice:{}#", &digest(&choice)[..32])
        }
    };
    let new = NewDocument::new(&namespace);
    let rest = new.take_out("s-", graph);
    let graph = &rest.graph;
    let components = Sbom::new(graph, settings.classes).components;
    let mut parts = Parts {
        parts: Sbom::component_nodes(graph).collect(),
        collections: HashSet::new(),
    };
    for (node, properties) in &graph.nodes {
        if is_a(properties, "build_Build") {
            parts.parts.insert(node);
        }
        if COLLECTIONS.iter().any(|class| is_a(properties, class)) {
            parts.collections.insert(node);
        }
        if let Some(edge) = edge(properties) {
            let is_external = |node: &&Term| !graph.nodes.contains_key(*node);
            let is_assessment = ASSESSMENTS.contains(&edge.kind);
            if !is_assessment {
                parts.parts.extend(Some(edge.from).filter(is_external));
            }
            let kinds = [&PARTS[..], &PRODUCTS[..], &NOT_FOLLOWED[..]];
            if is_assessment || kinds.iter().any(|kinds| kinds.contains(&edge.kind)) {
                parts.parts.extend(edge.to.into_iter().filter(is_external));
            }
        }
    }
    let types = [&PARTS[..], &PRODUCTS[..]].concat();
    for (option, names, known) in [
        ("--type", &choice.types, &types[..]),
        ("--scope", &choice.scopes, &SCOPES[..]),
    ] {
        if let Some(name) = names.iter().find(|name| !known.contains(*name)) {
            return Err(format!(
                "{option} {name} is not one of {}",
                known.join(", ")
            ));
        }
    }
    let (mut roots, mut is_root) = (Vec::new(), HashSet::new());
    for pattern in &choice.roots {
        let found = find(graph, &components, pattern);
        if found.is_empty() {
            return Err(format!("no component fits {pattern}"));
        }
        if let Some(other) = found.iter().find(|node| !parts.parts.contains(**node)) {
            return Err(format!("{} is no component", key(other)));
        }
        for node in found {
            if is_root.insert(node) {
                roots.push(node);
            }
        }
    }
    let of_document = rest.of_document.iter().filter_map(|(_, value)| {
        let (node, _) = graph.nodes.get_key_value(value)?;
        matches!(node, Term::Iri(_)).then_some(node)
    });
    let mut slicer = Slicer {
        graph,
        drops_references: choice.drops_references,
        parts,
        chosen: HashSet::new(),
        attached: of_document.collect(),
    };
    slicer.follow(&roots, choice);
    let is_cut = slicer.chosen.len() < slicer.parts.parts.len();
    slicer.attach();
    let is_chosen = |component: &&Component| slicer.chosen.contains(&component.node);
    let mut out = Out {
        graph: Graph::default(),
        references: BTreeSet::new(),
        statements_without_part: Vec::new(),
        dropped_references: 0,
        shortened: 0,
        drops_references: choice.drops_references,
        left_out: rest.left_out.clone(),
        is_cut,
    };
    slicer.write(&mut out);
    slicer.remove_annotations_without_subject(&mut out.graph);
    remove_with_dependents(
        &mut out.graph,
        std::mem::take(&mut out.statements_without_part),
    );
    let labels = components
        .iter()
        .map(|component| (&component.node, label(component)));
    let labels: HashMap<&Term, String> = labels.collect();
    let shown = |node: &&Term| {
        let label = labels.get(*node).cloned();
        label.unwrap_or_else(|| key(node).into_owned())
    };
    let shown: Vec<String> = roots.iter().map(shown).collect();
    let of_input = objects_in(&rest.of_sbom, "rootElement");
    let tops: Vec<&Term> = match choice.direction {
        Direction::Down => roots,
        Direction::Up => {
            let tops: Vec<&Term> = of_input
                .filter(|node| slicer.chosen.contains(node))
                .collect();
            if tops.is_empty() { roots } else { tops }
        }
    };
    for top in tops {
        out.graph
            .insert(&new.sbom, &iri("rootElement"), top.clone());
    }
    for (property, value) in &rest.of_sbom {
        if short(property) != "rootElement" {
            out.graph.insert(&new.sbom, property, value.clone());
        }
    }
    slicer.write_document(&mut out, &new, &rest);
    let comment = "A part of a larger SBOM. Components and relationships are left out.";
    out.graph
        .insert(&new.document, &iri("comment"), literal(comment, "string"));
    let name = settings
        .name
        .map_or_else(|| shown.join(", "), str::to_owned);
    new.write(&name, settings.time, &mut out.graph);
    remove_unused_nodes(&mut out.graph);
    let mut left_out = out.left_out;
    if !slicer.parts.collections.is_empty() {
        left_out.insert("collections".to_owned());
    }
    Ok(Slice {
        graph: out.graph,
        roots: shown,
        read: components.len(),
        components: components.iter().filter(is_chosen).count(),
        references: out.references.len(),
        dropped_references: out.dropped_references,
        shortened: out.shortened,
        left_out,
    })
}

fn objects_in<'p>(pairs: &'p [(Iri, Term)], property: &str) -> impl Iterator<Item = &'p Term> {
    let property = iri(property);
    let pairs = pairs.iter().filter(move |(of, _)| *of == property);
    pairs.map(|(_, value)| value)
}

struct Out {
    graph: Graph,
    references: BTreeSet<Term>,
    statements_without_part: Vec<Term>,
    dropped_references: usize,
    shortened: usize,
    drops_references: bool,
    left_out: BTreeSet<String>,
    is_cut: bool,
}

impl Out {
    fn refer(&mut self, node: &Term) -> bool {
        if self.drops_references {
            self.dropped_references += 1;
        } else {
            self.references.insert(node.clone());
        }
        !self.drops_references
    }
}

impl<'g> Slicer<'g> {
    fn follow(&mut self, roots: &[&'g Term], choice: &Choice) {
        let mut next: HashMap<&Term, Vec<&'g Term>> = HashMap::new();
        for properties in self.graph.nodes.values() {
            let Some(edge) = edge(properties) else {
                continue;
            };
            let is_type = choice.types.is_empty() || choice.types.contains(&edge.kind);
            let is_scope = choice.scopes.is_empty()
                || edge
                    .scope
                    .is_none_or(|scope| choice.scopes.contains(&scope));
            let is_down = PARTS.contains(&edge.kind);
            if !is_type || !is_scope || !(is_down || PRODUCTS.contains(&edge.kind)) {
                continue;
            }
            let goes_from = is_down == (choice.direction == Direction::Down);
            for to in edge.to {
                let (start, end) = if goes_from {
                    (edge.from, to)
                } else {
                    (to, edge.from)
                };
                next.entry(start).or_default().push(end);
            }
        }
        let mut open: VecDeque<(&Term, usize)> = roots.iter().map(|root| (*root, 0)).collect();
        self.chosen.extend(roots);
        for node in open.clone() {
            self.add_file_of_snippet(node.0);
        }
        while let Some((node, depth)) = open.pop_front() {
            if choice.depth.is_some_and(|most| depth >= most) {
                continue;
            }
            for end in next.get(node).into_iter().flatten() {
                let is_dropped = choice.drops_references && !self.graph.nodes.contains_key(*end);
                if !is_dropped && self.parts.parts.contains(end) && self.chosen.insert(end) {
                    self.add_file_of_snippet(end);
                    open.push_back((end, depth + 1));
                }
            }
        }
    }

    /// SPDX 3 requires the file of a snippet.
    fn add_file_of_snippet(&mut self, node: &Term) {
        let properties = self.graph.nodes.get(node);
        let file = properties.and_then(|of| objects(of, "software_snippetFromFile").next());
        self.chosen.extend(file);
    }

    fn remove_annotations_without_subject(&self, out: &mut Graph) {
        loop {
            let has_no_subject = |properties: &Properties| {
                objects(properties, "subject").any(|subject| {
                    self.graph.nodes.contains_key(subject) && !out.nodes.contains_key(subject)
                })
            };
            let nodes = out.nodes.iter();
            let lost = nodes.filter(|(_, properties)| has_no_subject(properties));
            let lost: Vec<Term> = lost.map(|(node, _)| node.clone()).collect();
            if lost.is_empty() {
                return;
            }
            for node in lost {
                out.nodes.remove(&node);
            }
        }
    }

    fn is_outside(&self, node: &Term) -> bool {
        self.parts.collections.contains(node)
            || (self.parts.parts.contains(node) && !self.chosen.contains(node))
    }

    fn is_kept(&self, node: &Term) -> bool {
        self.chosen.contains(node) || self.attached.contains(node)
    }

    fn attach(&mut self) {
        let mut open: Vec<&'g Term> = self.chosen.union(&self.attached).copied().collect();
        loop {
            while let Some(node) = open.pop() {
                let Some(properties) = self.graph.nodes.get(node) else {
                    continue;
                };
                for object in properties.iter().flat_map(|(_, objects)| objects.iter()) {
                    let object = match object {
                        Term::Literal { text, .. } => &Term::Iri(text.as_ref().into()),
                        object => object,
                    };
                    let Some((object, _)) = self.graph.nodes.get_key_value(object) else {
                        continue;
                    };
                    if !self.parts.parts.contains(object)
                        && !self.parts.collections.contains(object)
                        && self.attached.insert(object)
                    {
                        open.push(object);
                    }
                }
            }
            for (node, properties) in &self.graph.nodes {
                if !self.attached.contains(node) && self.belongs(properties) {
                    self.attached.insert(node);
                    open.push(node);
                }
            }
            if open.is_empty() {
                return;
            }
        }
    }

    fn belongs(&self, properties: &Properties) -> bool {
        if let Some(subject) = objects(properties, "subject").next() {
            return self.is_kept(subject);
        }
        let Some(edge) = edge(properties) else {
            return false;
        };
        if self.loses_assessed_element(properties) {
            return false;
        }
        let names_part = edge.to.iter().any(|to| self.chosen.contains(*to));
        let is_from_kept = self.is_kept(edge.from);
        let has_rest = edge.to.iter().any(|to| !self.is_outside(to));
        if self.is_outside(edge.from) {
            return names_part
                && PRODUCTS.contains(&edge.kind)
                && self.parts.parts.contains(edge.from);
        }
        let is_cut = self.chosen.contains(edge.from) && PARTS.contains(&edge.kind);
        names_part || (is_from_kept && (has_rest || is_cut))
    }

    fn assessed_element_outside<'p>(&self, properties: &'p Properties) -> Option<&'p Term> {
        let element = objects(properties, "security_assessedElement").next();
        element.filter(|element| !self.chosen.contains(element))
    }

    /// Without the part that it assesses, a statement would be about the whole product.
    fn loses_assessed_element(&self, properties: &Properties) -> bool {
        self.drops_references && self.assessed_element_outside(properties).is_some()
    }

    fn write(&self, out: &mut Out) {
        for node in &self.graph.subjects_in_insertion_order {
            let Some((node, properties)) = self.graph.nodes.get_key_value(node) else {
                continue;
            };
            if self.loses_assessed_element(properties) {
                let names_part = objects(properties, "to").any(|to| self.chosen.contains(to));
                out.dropped_references += usize::from(names_part);
                out.statements_without_part.push(node.clone());
                continue;
            }
            if matches!(node, Term::Blank(_)) || !self.is_kept(node) {
                continue;
            }
            match edge(properties) {
                Some(edge) => self.write_relationship(node, properties, &edge, out),
                None => self.write_properties(node, properties, out),
            }
        }
    }

    fn write_relationship(&self, node: &Term, properties: &Properties, edge: &Edge, out: &mut Out) {
        if self.is_outside(edge.from) && !out.refer(edge.from) {
            return;
        }
        let names_parts = self.chosen.contains(edge.from) && PARTS.contains(&edge.kind);
        let mut kept = Vec::new();
        for to in &edge.to {
            let is_part = self.parts.parts.contains(to);
            if !self.is_outside(to) || (is_part && names_parts && out.refer(to)) {
                kept.push((*to).clone());
            }
        }
        if kept.is_empty() {
            return;
        }
        let is_shorter = kept.len() < edge.to.len();
        let outside = self.assessed_element_outside(properties);
        let own = properties.iter().filter(|(property, _)| {
            let property = short(property);
            property != "to"
                && property != "from"
                && !(is_shorter && property == "completeness")
                && !(outside.is_some() && property == "security_assessedElement")
        });
        let own: Vec<(&Iri, &Objects)> = own.collect();
        if let Some(element) = outside {
            if self.graph.nodes.contains_key(element) {
                out.refer(element);
            }
            let property = iri("security_assessedElement");
            out.graph.insert(node, &property, element.clone());
        }
        out.graph.insert(node, &iri("from"), edge.from.clone());
        for to in kept {
            out.graph.insert(node, &iri("to"), to);
        }
        self.write_properties(node, own, out);
        if is_shorter {
            out.shortened += 1;
            let incomplete = Term::Iri(iri("RelationshipCompleteness/incomplete"));
            out.graph.insert(node, &iri("completeness"), incomplete);
        }
    }

    fn write_properties<'p>(
        &self,
        node: &Term,
        properties: impl IntoIterator<Item = (&'p Iri, &'p Objects)>,
        out: &mut Out,
    ) {
        for (property, objects) in properties {
            for object in objects.in_insertion_order() {
                if self.is_outside(object) {
                    out.dropped_references += usize::from(self.parts.parts.contains(object));
                    continue;
                }
                let nested = match object {
                    Term::Blank(_) => self.graph.nodes.get(object),
                    _ => None,
                };
                if let Some(mut fields) = nested.filter(|_| out.is_cut).and_then(vulnerability) {
                    fields.remove("affects");
                    if fields.remove("tools").is_some() {
                        out.left_out
                            .insert("cyclonedx.vulnerability.tools".to_owned());
                    }
                    let json = Json::Object(fields).to_string();
                    let value = iri("extension_cdxPropValue");
                    for (of, objects) in nested.into_iter().flatten() {
                        for of_entry in objects.iter().filter(|_| *of != value) {
                            out.graph.insert(object, of, of_entry.clone());
                        }
                    }
                    out.graph.insert(object, &value, literal(&json, "string"));
                    out.graph.insert(node, property, object.clone());
                    continue;
                }
                let left_out_entry = nested.filter(|_| out.is_cut).and_then(left_out_entry);
                if let Some(name) = left_out_entry {
                    out.left_out.insert(name);
                    continue;
                }
                let is_new = !out.graph.nodes.contains_key(object);
                if let Some(nested) = nested.filter(|_| is_new) {
                    self.write_properties(object, nested, out);
                    let written = out.graph.nodes.get(object);
                    if written.is_none_or(|written| written.iter().count() < 2)
                        && nested.iter().count() > 1
                    {
                        out.graph.nodes.remove(object);
                        continue;
                    }
                }
                out.graph.insert(node, property, object.clone());
            }
        }
    }

    fn write_document(&self, out: &mut Out, new: &NewDocument, rest: &Rest) {
        let named: HashSet<&str> = (out.graph.objects())
            .filter_map(|(_, object)| match object {
                Term::Iri(iri) => Some(&**iri),
                _ => None,
            })
            .collect();
        let is_named = |import: &Term| {
            let import = self.graph.nodes.get(import)?;
            let id = objects(import, "externalSpdxId").next()?;
            named.contains(&*key(id)).then_some(())
        };
        let is_used = |map: &Term| {
            let map = self.graph.nodes.get(map)?;
            let namespace = key(objects(map, "namespace").next()?);
            let mut names = named.iter();
            names
                .any(|name| name.starts_with(&*namespace))
                .then_some(())
        };
        let mut kept = Vec::new();
        for (property, value) in &rest.of_document {
            let is_kept = match &*short(property) {
                "import" => is_named(value).is_some(),
                "namespaceMap" => is_used(value).is_some(),
                "dataLicense" => true,
                _ if !out.is_cut => true,
                other => {
                    out.left_out.insert(other.to_owned());
                    false
                }
            };
            if is_kept {
                kept.push((property, value));
            }
        }
        for (property, value) in kept {
            let value = Objects::One(value.clone());
            self.write_properties(&new.document, [(property, &value)], out);
        }
        for profile in &rest.profiles {
            out.graph
                .insert(&new.document, &iri("profileConformance"), profile.clone());
        }
        for (place, node) in std::mem::take(&mut out.references).iter().enumerate() {
            let import = Term::Blank(format!("cut{place}").into());
            let id = literal(&key(node), "anyURI");
            out.graph
                .insert(&import, &rdf_type(), Term::Iri(iri("ExternalMap")));
            out.graph.insert(&import, &iri("externalSpdxId"), id);
            out.graph.insert(&new.document, &iri("import"), import);
            out.references.insert(node.clone());
        }
    }
}

fn vulnerability(properties: &Properties) -> Option<json::Object> {
    let text = |property| Some(key(objects(properties, property).next()?));
    text("extension_cdxPropName").filter(|name| name == "bomsmith:cdx:vulnerability")?;
    let json = json::parse(text("extension_cdxPropValue")?.as_bytes()).ok()?;
    json.as_object().cloned()
}

fn left_out_entry(properties: &Properties) -> Option<String> {
    let text = |property| Some(key(objects(properties, property).next()?));
    let name = text("extension_cdxPropName").filter(|name| name.starts_with("bomsmith:"))?;
    let value = text("extension_cdxPropValue").unwrap_or_default();
    match name.strip_prefix("bomsmith:cdx:") {
        Some("nestedService") => Some("cyclonedx.nestedService".to_owned()),
        Some(_) if !value.starts_with(['{', '[']) => None,
        Some(of_cyclonedx) => Some(format!("cyclonedx.{of_cyclonedx}")),
        None => Some(name.trim_start_matches("bomsmith:").replace(':', ".")),
    }
}

impl Slice {
    pub fn summary(&self) -> String {
        format!(
            "components: read={} written={}\nreferences to other components: kept={} dropped={}\nrelationships with fewer elements: {}\n",
            self.read, self.components, self.references, self.dropped_references, self.shortened
        )
    }

    pub fn report(&self) -> String {
        let count = |count: usize| Json::Number(Number::from_count(count));
        let texts = |texts: Vec<&str>| Json::Array(texts.into_iter().map(Json::from).collect());
        let report = Json::object([
            (
                "roots",
                texts(self.roots.iter().map(String::as_str).collect()),
            ),
            ("componentsRead", count(self.read)),
            ("componentsWritten", count(self.components)),
            ("referencesKept", count(self.references)),
            ("referencesDropped", count(self.dropped_references)),
            ("relationshipsShortened", count(self.shortened)),
            (
                "leftOut",
                texts(self.left_out.iter().map(String::as_str).collect()),
            ),
        ]);
        report.pretty(&[
            "roots",
            "componentsRead",
            "componentsWritten",
            "referencesKept",
            "referencesDropped",
            "relationshipsShortened",
            "leftOut",
        ])
    }
}
