use std::collections::{HashMap, HashSet};

use super::generated::{INDIVIDUALS, SUPER_CLASSES};
use bomsmith_model::graph::{Graph, Iri, Objects, Properties, RDF_TYPE, Term};
use bomsmith_model::json::ELEMENTS;

const CORE: &str = "https://spdx.org/rdf/3.0.1/terms/Core/";
const RELATION: &str = "urn:bomsmith:rel:";

pub(super) fn text(term: &Term) -> Option<&str> {
    match term {
        Term::Iri(text) | Term::Literal { text, .. } => Some(text),
        Term::Blank(_) => None,
    }
}

pub(super) type Node<'g> = (&'g Term, Option<&'g Properties>);

pub(super) fn objects<'g>(
    graph: &'g Graph,
    node: &Term,
    predicate: &str,
) -> impl Iterator<Item = &'g Term> {
    let objects = graph.nodes.get(node).and_then(|p| p.get(predicate));
    objects.into_iter().flat_map(Objects::iter)
}

fn values<'g>(properties: &'g Properties, predicate: &str) -> impl Iterator<Item = &'g Term> {
    let objects = properties.get(predicate);
    objects.into_iter().flat_map(Objects::iter)
}

pub(super) fn data_graph(document: &Graph) -> Result<Graph, String> {
    let core = |name: &str| format!("{CORE}{name}");
    let (from, to, kind) = (core("from"), core("to"), core("relationshipType"));
    let relationships = || {
        document
            .nodes
            .values()
            .flat_map(|properties| values(properties, &kind).map(move |kind| (properties, kind)))
    };
    let pairs: usize = relationships()
        .map(|(p, _)| values(p, &from).count() * values(p, &to).count())
        .sum();
    if pairs > ELEMENTS {
        return Err(format!(
            "the relationships have {pairs} pairs of `from` and `to`, more than {ELEMENTS}"
        ));
    }
    let mut data = document.clone();
    for (properties, kind) in relationships() {
        let Term::Iri(kind) = kind else { continue };
        let name = kind.split("/RelationshipType/").last().unwrap_or(kind);
        let edge: Iri = format!("{RELATION}{name}").into();
        for source in values(properties, &from) {
            for target in values(properties, &to) {
                data.insert(source, &edge, target.clone());
            }
        }
    }
    let is_a: Iri = RDF_TYPE.into();
    for (individual, class) in INDIVIDUALS {
        let individual = Term::Iri((*individual).into());
        data.insert(&individual, &is_a, Term::Iri((*class).into()));
    }
    Ok(data)
}

pub(super) fn untyped_external_iris(document: &Graph) -> HashSet<&str> {
    let declared = document.nodes.values().filter_map(|properties| {
        let ids = properties.get(format!("{CORE}externalSpdxId").as_str())?;
        Some(ids.iter())
    });
    let texts = declared.flatten().filter_map(text);
    texts
        .filter(|iri| {
            let node = document.nodes.get(&Term::Iri((*iri).into()));
            !node.is_some_and(|properties| properties.contains_key(RDF_TYPE))
        })
        .collect()
}

pub(super) struct Index<'g> {
    pub data: &'g Graph,
    pub nodes_with_predicate: HashMap<&'g str, Vec<(Node<'g>, &'g Objects)>>,
    pub holders: HashMap<&'g Term, Vec<(&'g Term, &'g Iri)>>,
    pub document_nodes_of_class: HashMap<&'g str, Vec<Node<'g>>>,
}

impl<'g> Index<'g> {
    pub(crate) fn new(
        document: &Graph,
        data: &'g Graph,
        targeted: impl Iterator<Item = &'static str>,
    ) -> Index<'g> {
        let mut super_classes: HashMap<&str, Vec<&'static str>> = HashMap::new();
        for (class, above) in SUPER_CLASSES {
            super_classes.entry(class).or_default().push(above);
        }
        let mut holders: HashMap<_, Vec<_>> = HashMap::new();
        let mut document_nodes_of_class: HashMap<_, Vec<_>> = HashMap::new();
        let mut nodes_with_predicate: HashMap<&str, Vec<_>> =
            targeted.map(|predicate| (predicate, Vec::new())).collect();
        let mut document_nodes_in_term_order = document.nodes.keys().peekable();
        for (node, properties) in &data.nodes {
            for (predicate, objects) in properties {
                if let Some(with) = nodes_with_predicate.get_mut(&**predicate) {
                    with.push(((node, Some(properties)), objects));
                }
                for object in objects.iter() {
                    holders.entry(object).or_default().push((node, predicate));
                }
            }
            if document_nodes_in_term_order.next_if_eq(&node).is_none() {
                continue;
            }
            for class in values(properties, RDF_TYPE) {
                let Term::Iri(class) = class else { continue };
                let above = super_classes.get(&**class).into_iter().flatten().copied();
                for class in std::iter::once(&**class).chain(above) {
                    let nodes: &mut Vec<Node> = document_nodes_of_class.entry(class).or_default();
                    if nodes
                        .last()
                        .is_none_or(|(last, _)| !std::ptr::eq(*last, node))
                    {
                        nodes.push((node, Some(properties)));
                    }
                }
            }
        }
        Index {
            data,
            nodes_with_predicate,
            holders,
            document_nodes_of_class,
        }
    }

    pub(crate) fn node(&self, term: &'g Term) -> Node<'g> {
        (term, self.data.nodes.get(term))
    }

    pub(crate) fn is_instance(&self, node: &Term, class: &str) -> bool {
        objects(self.data, node, RDF_TYPE).any(|one| {
            matches!(one, Term::Iri(one) if **one == *class || SUPER_CLASSES.contains(&(&**one, class)))
        })
    }
}
