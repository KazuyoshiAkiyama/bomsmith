use std::collections::{BTreeMap, HashSet};

use bomsmith_compare::document::{
    is_a, remove_unused_nodes, remove_with_dependents, retain_objects, types,
};
use bomsmith_model::graph::{Graph, Properties, Term, key};
use bomsmith_model::vocabulary::{iri, short};

const CREATORS: [&str; 5] = ["Agent", "Organization", "Person", "SoftwareAgent", "Tool"];

pub type CountOfClass = BTreeMap<String, usize>;

pub(crate) fn is_security(properties: &Properties) -> bool {
    types(properties).any(|class| short(&key(class)).starts_with("security_"))
}

fn is_creator(properties: &Properties) -> bool {
    CREATORS.iter().any(|class| is_a(properties, class))
}

fn creators_of_other_elements(graph: &Graph) -> HashSet<Term> {
    let lists_of_document = [iri("element"), iri("rootElement")];
    let start = graph.nodes.iter();
    let start = start.filter(|(node, of)| matches!(node, Term::Iri(_)) && !is_creator(of));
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

pub fn without_security(graph: &mut Graph) -> CountOfClass {
    let before = creators_of_other_elements(graph);
    let of_security = graph.nodes.iter().filter(|(_, of)| is_security(of));
    let of_security = of_security.map(|(node, _)| node.clone()).collect();
    let mut removed = remove_with_dependents(graph, of_security);
    remove_unused_nodes(graph);
    let after = creators_of_other_elements(graph);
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
    let mut count = CountOfClass::new();
    for class in removed.values().flat_map(types) {
        *count.entry(short(&key(class))).or_default() += 1;
    }
    count
}
