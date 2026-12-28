//! The triples of an SPDX 3 document, grouped by node.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use crate::small_map::SmallMap;

pub type Iri = Arc<str>;

pub const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";

pub const XSD: &str = "http://www.w3.org/2001/XMLSchema#";

pub fn xsd(name: &str) -> Iri {
    thread_local! {
        static MADE: RefCell<HashMap<String, Iri>> = RefCell::default();
    }
    MADE.with_borrow_mut(|made| made_once(made, name, || format!("{XSD}{name}").into()))
}

pub fn rdf_type() -> Iri {
    thread_local! {
        static MADE: Iri = RDF_TYPE.into();
    }
    MADE.with(Iri::clone)
}

pub(crate) fn made_once(
    made: &mut HashMap<String, Iri>,
    name: &str,
    new: impl FnOnce() -> Iri,
) -> Iri {
    match made.get(name) {
        Some(iri) => iri.clone(),
        None => made.entry(name.to_owned()).or_insert(new()).clone(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Term {
    Iri(Iri),
    Blank(Arc<str>),
    Literal { text: Arc<str>, datatype: Iri },
}

pub fn key(term: &Term) -> Cow<'_, str> {
    match term {
        Term::Iri(iri) => Cow::Borrowed(iri),
        Term::Blank(label) => Cow::Owned(format!("_:{label}")),
        Term::Literal { text, .. } => Cow::Borrowed(text),
    }
}

/// Most properties have one, and a map takes memory for eleven.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Objects {
    One(Term),
    /// Each with its place in the order of insertion.
    Many(BTreeMap<Term, usize>),
}

impl Objects {
    fn insert(&mut self, object: Term) {
        match self {
            Objects::One(one) if *one == object => {}
            Objects::One(one) => *self = Objects::Many([(one.clone(), 0), (object, 1)].into()),
            Objects::Many(many) => {
                let place = many.len();
                many.entry(object).or_insert(place);
            }
        }
    }

    pub fn contains(&self, object: &Term) -> bool {
        match self {
            Objects::One(one) => one == object,
            Objects::Many(many) => many.contains_key(object),
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &Term> {
        let (one, many) = match self {
            Objects::One(one) => (Some(one), None),
            Objects::Many(many) => (None, Some(many)),
        };
        one.into_iter()
            .chain(many.into_iter().flat_map(BTreeMap::keys))
    }

    pub fn in_insertion_order(&self) -> Vec<&Term> {
        match self {
            Objects::One(one) => vec![one],
            Objects::Many(many) => {
                let mut objects: Vec<_> = many.iter().collect();
                objects.sort_unstable_by_key(|(_, place)| **place);
                objects.into_iter().map(|(object, _)| object).collect()
            }
        }
    }

    pub fn is_one(&self) -> bool {
        matches!(self, Objects::One(_))
    }
}

pub type Properties = SmallMap<Iri, Objects>;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Graph {
    pub nodes: BTreeMap<Term, Properties>,
    pub subjects_in_insertion_order: Vec<Term>,
}

fn insert_object(properties: &mut Properties, predicate: &Iri, object: Term) {
    match properties.get_mut(predicate) {
        Some(objects) => objects.insert(object),
        None => drop(properties.insert(predicate.clone(), Objects::One(object))),
    }
}

impl Graph {
    pub fn insert(&mut self, subject: &Term, predicate: &Iri, mut object: Term) {
        self.share(&mut object);
        self.change(subject, |properties| {
            insert_object(properties, predicate, object)
        });
    }

    /// Like [`Graph::insert`] for each entry, with one search for the subject. It empties `entries`.
    pub fn insert_all(&mut self, subject: &Term, entries: &mut Vec<(Iri, Term)>) {
        if entries.is_empty() {
            return;
        }
        for (_, object) in entries.iter_mut() {
            self.share(object);
        }
        self.change(subject, |properties| {
            for (predicate, object) in entries.drain(..) {
                insert_object(properties, &predicate, object);
            }
        });
    }

    /// An object that names a node holds the text of that node.
    fn share(&self, object: &mut Term) {
        if let Some((node, _)) = self.nodes.get_key_value(object) {
            *object = node.clone();
        }
    }

    fn change(&mut self, subject: &Term, change: impl FnOnce(&mut Properties)) {
        match self.nodes.get_mut(subject) {
            Some(properties) => change(properties),
            None => {
                self.subjects_in_insertion_order.push(subject.clone());
                change(self.nodes.entry(subject.clone()).or_default());
            }
        }
    }

    pub fn map_terms(&self, new: impl Fn(&Term) -> Term) -> Graph {
        let mut out = Graph::default();
        for (subject, properties) in &self.nodes {
            let subject = new(subject);
            if !out.nodes.contains_key(&subject) {
                out.subjects_in_insertion_order.push(subject.clone());
            }
            let of_subject = out.nodes.entry(subject).or_default();
            for (predicate, objects) in properties {
                for object in objects.iter() {
                    insert_object(of_subject, predicate, new(object));
                }
            }
        }
        out
    }

    pub fn objects(&self) -> impl Iterator<Item = (&Iri, &Term)> {
        self.nodes
            .values()
            .flatten()
            .flat_map(|(predicate, objects)| objects.iter().map(move |object| (predicate, object)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nodes_with_one_new_name_become_one_node() {
        let [a, b, c] = ["a", "b", "c"].map(|name| Term::Iri(name.into()));
        let mut graph = Graph::default();
        graph.insert(&a, &"p".into(), c.clone());
        graph.insert(&b, &"p".into(), a.clone());
        graph.insert(&b, &"p".into(), c.clone());
        let mapped = graph.map_terms(|term| if *term == b { a.clone() } else { term.clone() });
        let mut expected = Graph::default();
        expected.insert(&a, &"p".into(), c);
        expected.insert(&a, &"p".into(), a.clone());
        assert_eq!(mapped, expected);
    }
}
