//! The triples of an SPDX 3 document, grouped by node.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub type Iri = Arc<str>;

pub const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";

pub const XSD: &str = "http://www.w3.org/2001/XMLSchema#";

pub fn xsd(name: &str) -> Iri {
    format!("{XSD}{name}").into()
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Term {
    Iri(Iri),
    Blank(Arc<str>),
    Literal { text: Arc<str>, datatype: Iri },
}

/// The objects of one property. Most properties have one, and a set takes memory for eleven.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Objects {
    One(Term),
    Many(BTreeSet<Term>),
}

impl Objects {
    fn insert(&mut self, object: Term) {
        match self {
            Objects::One(one) if *one == object => {}
            Objects::One(one) => *self = Objects::Many(BTreeSet::from([one.clone(), object])),
            Objects::Many(many) => drop(many.insert(object)),
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &Term> {
        let (one, many) = match self {
            Objects::One(one) => (Some(one), None),
            Objects::Many(many) => (None, Some(many)),
        };
        one.into_iter().chain(many.into_iter().flatten())
    }

    pub fn is_one(&self) -> bool {
        matches!(self, Objects::One(_))
    }
}

pub type Properties = BTreeMap<Iri, Objects>;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Graph {
    pub nodes: BTreeMap<Term, Properties>,
}

impl Graph {
    pub fn insert(&mut self, subject: &Term, predicate: &Iri, object: Term) {
        let properties = match self.nodes.get_mut(subject) {
            Some(properties) => properties,
            None => self.nodes.entry(subject.clone()).or_default(),
        };
        match properties.get_mut(predicate) {
            Some(objects) => objects.insert(object),
            None => drop(properties.insert(predicate.clone(), Objects::One(object))),
        }
    }

    pub fn objects(&self) -> impl Iterator<Item = (&Iri, &Term)> {
        self.nodes
            .values()
            .flatten()
            .flat_map(|(predicate, objects)| objects.iter().map(move |object| (predicate, object)))
    }
}
