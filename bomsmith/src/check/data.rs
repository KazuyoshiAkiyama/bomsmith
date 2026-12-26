//! The data graph: section "The data" of `docs/p1/shacl-contract.md`.

use std::collections::{HashMap, HashSet};

use super::generated::{INDIVIDUALS, SUPER_CLASSES};
use crate::graph::{Graph, Iri, Objects, RDF_TYPE, Term};
use crate::json::ELEMENTS;

const CORE: &str = "https://spdx.org/rdf/3.0.1/terms/Core/";
const RELATION: &str = "urn:bomsmith:rel:";

/// `None` for a blank node.
pub(super) fn text(term: &Term) -> Option<&str> {
    match term {
        Term::Iri(text) | Term::Literal { text, .. } => Some(text),
        Term::Blank(_) => None,
    }
}

pub(super) fn objects<'g>(
    graph: &'g Graph,
    node: &Term,
    predicate: &str,
) -> impl Iterator<Item = &'g Term> {
    let objects = graph.nodes.get(node).and_then(|p| p.get(predicate));
    objects.into_iter().flat_map(Objects::iter)
}

/// The document with the types of the individuals of the model and one edge for each pair of a relationship.
pub(super) fn data_graph(document: &Graph) -> Result<Graph, String> {
    let core = |name: &str| format!("{CORE}{name}");
    let (from, to, kind) = (core("from"), core("to"), core("relationshipType"));
    let relationships = || {
        document.nodes.keys().flat_map(|node| {
            let kinds = objects(document, node, &kind);
            kinds.map(move |kind| (node, kind))
        })
    };
    let pairs: usize = relationships()
        .map(|(node, _)| {
            objects(document, node, &from).count() * objects(document, node, &to).count()
        })
        .sum();
    if pairs > ELEMENTS {
        return Err(format!(
            "the relationships have {pairs} pairs of `from` and `to`, more than {ELEMENTS}"
        ));
    }
    let mut data = document.clone();
    for (node, kind) in relationships() {
        let Term::Iri(kind) = kind else { continue };
        let name = kind.rsplit("/RelationshipType/").next().unwrap_or(kind);
        let edge: Iri = format!("{RELATION}{name}").into();
        for source in objects(document, node, &from) {
            for target in objects(document, node, &to) {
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

/// The IRIs that an `ExternalMap` declares and that have no type in the document (B18, J46).
pub(super) fn untyped_external_iris(document: &Graph) -> HashSet<&str> {
    let declared = document.nodes.values().filter_map(|properties| {
        let ids = properties.get(format!("{CORE}externalSpdxId").as_str())?;
        Some(ids.iter())
    });
    let texts = declared.flatten().map(|id| text(id).unwrap_or_default());
    texts
        .filter(|iri| {
            let node = document.nodes.get(&Term::Iri((*iri).into()));
            !node.is_some_and(|properties| properties.contains_key(RDF_TYPE))
        })
        .collect()
}

pub(super) struct Index<'g> {
    pub data: &'g Graph,
    /// The subjects and predicates of the triples with this object.
    pub holders: HashMap<&'g Term, Vec<(&'g Term, &'g Iri)>>,
    /// The nodes of the document in each class, which includes those of its subclasses.
    pub described: HashMap<&'g str, Vec<&'g Term>>,
}

impl<'g> Index<'g> {
    pub fn new(document: &Graph, data: &'g Graph) -> Index<'g> {
        let mut super_classes: HashMap<&str, Vec<&'static str>> = HashMap::new();
        for (class, above) in SUPER_CLASSES {
            super_classes.entry(class).or_default().push(above);
        }
        let mut holders: HashMap<_, Vec<_>> = HashMap::new();
        let mut described: HashMap<_, Vec<_>> = HashMap::new();
        for (node, properties) in &data.nodes {
            for (predicate, objects) in properties {
                for object in objects.iter() {
                    holders.entry(object).or_default().push((node, predicate));
                }
            }
            if !document.nodes.contains_key(node) {
                continue;
            }
            let mut classes = HashSet::new();
            for class in objects(data, node, RDF_TYPE) {
                if let Term::Iri(class) = class {
                    classes.insert(&**class);
                    classes.extend(super_classes.get(&**class).into_iter().flatten().copied());
                }
            }
            for class in classes {
                described.entry(class).or_default().push(node);
            }
        }
        Index {
            data,
            holders,
            described,
        }
    }

    pub fn is_instance(&self, node: &Term, class: &str) -> bool {
        objects(self.data, node, RDF_TYPE).any(|one| {
            matches!(one, Term::Iri(one) if **one == *class || SUPER_CLASSES.contains(&(&**one, class)))
        })
    }
}
