//! The solutions of a query: SPARQL 1.1 section 18, with the pre-bound variables of SHACL appendix A.

use std::borrow::Cow;

use super::data::Index;
use super::expression::{Bindings, evaluate, holds, value_of};
use super::host::Sets;
use super::rules::{Pattern, Slot, TriplePattern, Verb};
use crate::graph::{Iri, Term};

fn known<'b>(bindings: &'b Bindings, slot: &Slot) -> Option<Cow<'b, Term>> {
    match slot {
        Slot::Variable(name) => value_of(bindings, name).map(Cow::Borrowed),
        Slot::Constant(constant) => Some(Cow::Owned(constant.term())),
    }
}

fn bind(bindings: &mut Bindings, variable: &'static str, value: &Term) -> bool {
    match value_of(bindings, variable) {
        Some(known) => known == value,
        None => {
            bindings.push((variable, value.clone()));
            true
        }
    }
}

fn is_compatible(a: &Bindings, b: &Bindings) -> bool {
    a.iter()
        .all(|(name, value)| value_of(b, name).is_none_or(|other| other == value))
}

fn merged(a: &Bindings, b: &Bindings) -> Bindings {
    let of_b = b.iter().filter(|(name, _)| value_of(a, name).is_none());
    a.iter().chain(of_b).cloned().collect()
}

pub(super) struct Queries<'i, 'g> {
    pub index: &'i Index<'g>,
    pub sets: Sets,
}

impl Queries<'_, '_> {
    /// Each solution at least once. `bound` has the pre-bound variables.
    pub fn solutions(&self, pattern: &'static Pattern, bound: &Bindings) -> Vec<Bindings> {
        match pattern {
            Pattern::Triples(triples) => {
                let mut found = Vec::new();
                self.add_matches(triples, bound, &mut found);
                found
            }
            Pattern::Join(a, Pattern::Triples(triples)) => {
                let mut found = Vec::new();
                for left in self.solutions(a, bound) {
                    if is_compatible(&left, bound) {
                        self.add_matches(triples, &merged(&left, bound), &mut found);
                    }
                }
                found
            }
            Pattern::Join(a, b) => {
                let right = self.solutions(b, bound);
                let left = self.solutions(a, bound);
                let pairs = left.iter().flat_map(|a| right.iter().map(move |b| (a, b)));
                pairs
                    .filter(|(a, b)| is_compatible(a, b))
                    .map(|(a, b)| merged(a, b))
                    .collect()
            }
            Pattern::Union(a, b) => {
                let mut found = self.solutions(a, bound);
                found.extend(self.solutions(b, bound));
                found
            }
            Pattern::Filter(expression, inner) => {
                let mut found = self.solutions(inner, bound);
                found.retain(|solution| holds(self.sets, solution, expression));
                found
            }
            Pattern::FilterExists(is_wanted, exists, inner) => {
                let mut found = self.solutions(inner, bound);
                found.retain(|solution| {
                    let inner = self.solutions(exists, &merged(solution, bound));
                    inner.is_empty() != *is_wanted
                });
                found
            }
            Pattern::Extend(inner, variable, expression) => {
                let mut found = self.solutions(inner, bound);
                for solution in &mut found {
                    if let Some(value) = evaluate(self.sets, solution, expression) {
                        solution.retain(|(name, _)| name != variable);
                        solution.push((variable, value));
                    }
                }
                found
            }
            Pattern::Project(variables, inner) => {
                let mut found = self.solutions(inner, bound);
                for solution in &mut found {
                    solution.retain(|(name, _)| variables.contains(name));
                }
                found
            }
        }
    }

    fn add_matches(
        &self,
        triples: &'static [TriplePattern],
        bindings: &Bindings,
        found: &mut Vec<Bindings>,
    ) {
        let Some((first, others)) = triples.split_first() else {
            found.push(bindings.clone());
            return;
        };
        let mut add = |subject: &Term, predicate: &Iri, object: &Term| {
            let mut bindings = bindings.clone();
            let is_match = match first.verb {
                Verb::AnyOf(iris) => iris.contains(&&**predicate),
                Verb::Variable(name) => bind(&mut bindings, name, &Term::Iri(predicate.clone())),
            } && [(&first.subject, subject), (&first.object, object)]
                .into_iter()
                .all(|(slot, term)| match slot {
                    Slot::Variable(name) => bind(&mut bindings, name, term),
                    Slot::Constant(constant) => constant == term,
                });
            if is_match {
                self.add_matches(others, &bindings, found);
            }
        };
        let object = known(bindings, &first.object);
        let nodes = &self.index.data.nodes;
        match (known(bindings, &first.subject), object) {
            (Some(subject), object) => {
                let Some(properties) = nodes.get(&*subject) else {
                    return;
                };
                let of_iris = |iris: &[&str]| -> Vec<_> {
                    let found = iris.iter().map(|iri| properties.get_key_value(*iri));
                    found.flatten().collect()
                };
                let candidates = match first.verb {
                    Verb::AnyOf(iris) => of_iris(iris),
                    Verb::Variable(_) => properties.iter().collect(),
                };
                for (predicate, objects) in candidates {
                    match &object {
                        Some(object) if objects.contains(object) => {
                            add(&subject, predicate, object);
                        }
                        Some(_) => {}
                        None => objects.iter().for_each(|o| add(&subject, predicate, o)),
                    }
                }
            }
            (None, Some(object)) => {
                for (subject, predicate) in self.index.holders.get(&*object).into_iter().flatten() {
                    add(subject, predicate, &object);
                }
            }
            (None, None) => {
                for (subject, properties) in nodes {
                    for (predicate, objects) in properties {
                        objects.iter().for_each(|o| add(subject, predicate, o));
                    }
                }
            }
        }
    }
}
