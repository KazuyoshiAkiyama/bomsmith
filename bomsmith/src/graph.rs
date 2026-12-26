//! The triples of an SPDX 3 document, grouped by node.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub type Iri = Arc<str>;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Term {
    Iri(Iri),
    Blank(Arc<str>),
    Literal { text: Arc<str>, datatype: Iri },
}

pub type Properties = BTreeMap<Iri, BTreeSet<Term>>;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Graph {
    pub nodes: BTreeMap<Term, Properties>,
}

impl Graph {
    pub fn insert(&mut self, subject: &Term, predicate: &Iri, object: Term) {
        self.nodes
            .entry(subject.clone())
            .or_default()
            .entry(predicate.clone())
            .or_default()
            .insert(object);
    }

    pub fn objects(&self) -> impl Iterator<Item = (&Iri, &Term)> {
        self.nodes
            .values()
            .flatten()
            .flat_map(|(predicate, objects)| objects.iter().map(move |object| (predicate, object)))
    }
}
