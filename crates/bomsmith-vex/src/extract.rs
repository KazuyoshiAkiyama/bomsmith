use std::collections::{BTreeMap, HashSet};

use bomsmith_compare::document::{
    is_a, literal, objects, remove_unused_nodes, remove_with_dependents, retain_objects, types,
};
use bomsmith_compare::{cyclonedx_vulnerability, is_vex_statement};
use bomsmith_model::graph::{Graph, Properties, Term, key};
use bomsmith_model::json::{self, Json};
use bomsmith_model::vocabulary::{iri, member, short};

use crate::Note;

const CREATORS: [&str; 5] = ["Agent", "Organization", "Person", "SoftwareAgent", "Tool"];

pub type CountOfClass = BTreeMap<String, usize>;

pub(crate) fn is_security(properties: &Properties) -> bool {
    types(properties).any(|class| short(&key(class)).starts_with("security_"))
}

fn is_creator(properties: &Properties) -> bool {
    CREATORS.iter().any(|class| is_a(properties, class))
}

/// The relationships and the annotations that say something about a VEX statement or its vulnerability.
pub(crate) fn lost_dependents(graph: &Graph, pattern: &'static str) -> Vec<Note> {
    let mut about: HashSet<&Term> = HashSet::new();
    let mut products_of: HashSet<(&Term, &Term)> = HashSet::new();
    for (node, properties) in &graph.nodes {
        if is_vex_statement(properties) {
            about.insert(node);
            for vulnerability in objects(properties, "from") {
                about.insert(vulnerability);
                products_of.extend(objects(properties, "to").map(|to| (vulnerability, to)));
            }
        }
    }
    let mut lost = Vec::new();
    for (node, properties) in graph.nodes.iter().filter(|(_, of)| !is_security(of)) {
        let ends = ["from", "to", "subject"];
        let mut ends = ends.iter().flat_map(|end| objects(properties, end));
        if !ends.any(|end| about.contains(end)) {
            continue;
        }
        let text = |property| objects(properties, property).map(|of| short(&key(of)));
        let kind = objects(properties, "relationshipType").next().map(key);
        let kind = kind.as_deref();
        let kind = kind.and_then(|kind| member("RelationshipType", kind));
        let is_said = objects(properties, "from")
            .all(|from| objects(properties, "to").all(|to| products_of.contains(&(to, from))));
        if kind == Some("hasAssociatedVulnerability") && is_said {
            continue;
        }
        let detail = types(properties).map(|class| short(&key(class)));
        let detail = detail
            .chain(kind.map(str::to_owned))
            .chain(text("statement"))
            .chain(text("to"));
        lost.push(Note {
            pattern,
            location: key(node).into_owned(),
            detail: detail.collect::<Vec<_>>().join(" "),
        });
    }
    lost
}

fn creators_in_use(graph: &Graph, is_start: impl Fn(&Term, &Properties) -> bool) -> HashSet<Term> {
    let lists_of_document = [iri("element"), iri("rootElement")];
    let start = graph.nodes.iter();
    let start = start.filter(|(node, of)| matches!(node, Term::Iri(_)) && is_start(node, of));
    let mut open: Vec<&Term> = start.map(|(node, _)| node).collect();
    let mut seen: HashSet<&Term> = open.iter().copied().collect();
    let mut used = HashSet::new();
    while let Some(node) = open.pop() {
        let Some(properties) = graph.nodes.get(node) else {
            continue;
        };
        if is_creator(properties) {
            used.insert(node.clone());
        }
        let properties = properties
            .iter()
            .filter(|(name, _)| !lists_of_document.contains(name));
        for object in properties.flat_map(|(_, objects)| objects.iter()) {
            if !matches!(object, Term::Literal { .. }) && seen.insert(object) {
                open.push(object);
            }
        }
    }
    used
}

fn collections_with_a_root(graph: &Graph) -> Vec<Term> {
    let root = iri("rootElement");
    let collections = graph.nodes.iter();
    let collections = collections.filter(|(_, of)| of.contains_key(&root));
    collections.map(|(node, _)| node.clone()).collect()
}

const ABOUT_VULNERABILITIES: [&str; 2] = ["bomsmith:cdx:annotations", "bomsmith:cdx:compositions"];

fn without_references(entry: Json, references: &HashSet<String>) -> Option<Json> {
    let Json::Object(mut entry) = entry else {
        return Some(entry);
    };
    let mut is_empty = false;
    for name in ["subjects", "vulnerabilities"] {
        let Some(Json::Array(mut values)) = entry.remove(name) else {
            continue;
        };
        values.retain(|value| value.as_text().is_none_or(|of| !references.contains(of)));
        if values.is_empty() {
            is_empty = true;
        } else {
            entry.insert(name.to_owned(), Json::Array(values));
        }
    }
    let has_others = ["assemblies", "dependencies"];
    let has_others = has_others.iter().any(|name| entry.contains_key(*name));
    (!is_empty || has_others).then_some(Json::Object(entry))
}

/// The JSON that bomsmith keeps from CycloneDX names the vulnerabilities by their `bom-ref`.
fn remove_kept_references(graph: &mut Graph, references: &HashSet<String>) {
    let (name, value) = (iri("extension_cdxPropName"), iri("extension_cdxPropValue"));
    let mut changes = Vec::new();
    for (node, properties) in &graph.nodes {
        let first = |property| Some(key(properties.get(property)?.iter().next()?));
        if !first(&name).is_some_and(|name| ABOUT_VULNERABILITIES.contains(&&*name)) {
            continue;
        }
        let kept = first(&value).and_then(|text| json::parse(text.as_bytes()).ok());
        if let Some(Json::Array(entries)) = kept {
            let count = entries.len();
            let left = entries.into_iter();
            let left: Vec<Json> = left
                .filter_map(|entry| without_references(entry, references))
                .collect();
            let is_empty = left.is_empty() && count > 0;
            changes.push((
                node.clone(),
                (!is_empty).then(|| Json::Array(left).to_string()),
            ));
        }
    }
    for (node, text) in changes {
        retain_objects(graph, &node, "extension_cdxPropValue", |_| false);
        match text {
            Some(text) => graph.insert(&node, &value, literal(&text, "string")),
            None => drop(remove_with_dependents(graph, vec![node])),
        }
    }
}

fn bom_refs(graph: &Graph) -> HashSet<String> {
    let kept = graph.nodes.values().filter_map(cyclonedx_vulnerability);
    let kept = kept.filter_map(|fields| Some(fields.get("bom-ref")?.as_text()?.to_owned()));
    kept.collect()
}

fn remove_unused_imports(graph: &mut Graph, was_used: &HashSet<Term>) {
    let is_used = external_ends(graph);
    let imports = graph.nodes.iter().filter_map(|(node, of)| {
        let external = objects(of, "externalSpdxId").next()?;
        let external = Term::Iri(key(external).as_ref().into());
        (was_used.contains(&external) && !is_used.contains(&external)).then(|| node.clone())
    });
    let imports: Vec<Term> = imports.collect();
    remove_with_dependents(graph, imports);
}

fn external_ends(graph: &Graph) -> HashSet<Term> {
    let nodes = graph.nodes.iter();
    let nodes = nodes.filter(|(_, of)| !is_a(of, "ExternalMap"));
    let objects = nodes.flat_map(|(_, of)| of.values().flat_map(|of| of.iter()));
    let external =
        objects.filter(|of| matches!(of, Term::Iri(_)) && !graph.nodes.contains_key(*of));
    external.cloned().collect()
}

/// An error when only VEX statements are the roots of a collection, because nothing is left to describe.
pub fn without_security(graph: &mut Graph) -> Result<CountOfClass, String> {
    let with_root = collections_with_a_root(graph);
    let (references, was_used) = (bom_refs(graph), external_ends(graph));
    let before = creators_in_use(graph, |_, of| !is_creator(of));
    let association = Term::Iri(iri("RelationshipType/hasAssociatedVulnerability"));
    let is_about_vulnerability = |of: &Properties| {
        is_security(of) || objects(of, "relationshipType").any(|kind| *kind == association)
    };
    let of_security = graph.nodes.iter();
    let of_security = of_security.filter(|(_, of)| is_about_vulnerability(of));
    let of_security = of_security.map(|(node, _)| node.clone()).collect();
    let mut removed = remove_with_dependents(graph, of_security);
    remove_unused_nodes(graph);
    let after = creators_in_use(graph, |node, of| !is_creator(of) || !before.contains(node));
    let unused = before.difference(&after).cloned().collect();
    removed.extend(remove_with_dependents(graph, unused));
    remove_unused_nodes(graph);
    let security = Term::Iri(iri("ProfileIdentifierType/security"));
    let collections: Vec<Term> = graph
        .nodes
        .iter()
        .filter(|(_, of)| of.contains_key(&iri("profileConformance")))
        .map(|(node, _)| node.clone())
        .collect();
    for collection in collections {
        retain_objects(graph, &collection, "profileConformance", |of| {
            *of != security
        });
    }
    remove_kept_references(graph, &references);
    remove_unused_imports(graph, &was_used);
    remove_unused_nodes(graph);
    let left = collections_with_a_root(graph).into_iter();
    let left: HashSet<Term> = left.collect();
    let lost = with_root
        .iter()
        .find(|collection| !left.contains(*collection));
    if let Some(collection) = lost {
        return Err(format!(
            "{}: only security elements are in rootElement, so no SBOM is left without them",
            key(collection)
        ));
    }
    let mut count = CountOfClass::new();
    for class in removed.values().flat_map(types) {
        *count.entry(short(&key(class))).or_default() += 1;
    }
    Ok(count)
}
