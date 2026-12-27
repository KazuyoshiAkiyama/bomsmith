//! The solutions of a query: SPARQL 1.1 section 18, with the pre-bound variables of SHACL appendix A.

use std::borrow::Cow;
use std::ops::ControlFlow;

use super::data::Index;
use super::expression::{Bindings, evaluate, holds, value_of};
use super::host::Sets;
use super::rules::{Pattern, Slot, TriplePattern, Verb};
use bomsmith_model::graph::{Iri, Term};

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

type Visit<'v> = &'v mut dyn FnMut(Bindings) -> ControlFlow<()>;

impl Queries<'_, '_> {
    pub(crate) fn solutions(&self, pattern: &'static Pattern, bound: &Bindings) -> Vec<Bindings> {
        let mut found = Vec::new();
        let _ = self.visit(pattern, bound, &mut |solution| {
            found.push(solution);
            ControlFlow::Continue(())
        });
        found
    }

    pub(crate) fn has_solution(&self, pattern: &'static Pattern, bound: &Bindings) -> bool {
        self.visit(pattern, bound, &mut |_| ControlFlow::Break(()))
            .is_break()
    }

    fn visit(&self, pattern: &'static Pattern, bound: &Bindings, each: Visit) -> ControlFlow<()> {
        match pattern {
            Pattern::Triples(triples) => self.visit_matches(triples, bound, each),
            Pattern::Join(a, Pattern::Triples(triples)) => self.visit(a, bound, &mut |left| {
                if is_compatible(&left, bound) {
                    self.visit_matches(triples, &merged(&left, bound), each)?;
                }
                ControlFlow::Continue(())
            }),
            Pattern::Join(a, b) => {
                let right = self.solutions(b, bound);
                self.visit(a, bound, &mut |left| {
                    let mut fitting = right.iter().filter(|right| is_compatible(&left, right));
                    fitting.try_for_each(|right| each(merged(&left, right)))
                })
            }
            Pattern::Union(a, b) => {
                self.visit(a, bound, each)?;
                self.visit(b, bound, each)
            }
            Pattern::Filter(expression, inner) => self.visit(inner, bound, &mut |solution| {
                if holds(self.sets, &solution, expression) {
                    each(solution)?;
                }
                ControlFlow::Continue(())
            }),
            Pattern::FilterExists(is_wanted, exists, inner) => {
                self.visit(inner, bound, &mut |solution| {
                    if self.has_solution(exists, &merged(&solution, bound)) == *is_wanted {
                        each(solution)?;
                    }
                    ControlFlow::Continue(())
                })
            }
            Pattern::Extend(inner, variable, expression) => {
                self.visit(inner, bound, &mut |mut solution| {
                    if let Some(value) = evaluate(self.sets, &solution, expression) {
                        solution.retain(|(name, _)| name != variable);
                        solution.push((variable, value));
                    }
                    each(solution)
                })
            }
            Pattern::Project(variables, inner) => self.visit(inner, bound, &mut |mut solution| {
                solution.retain(|(name, _)| variables.contains(name));
                each(solution)
            }),
        }
    }

    fn visit_matches(
        &self,
        triples: &'static [TriplePattern],
        bindings: &Bindings,
        each: Visit,
    ) -> ControlFlow<()> {
        let Some((first, others)) = triples.split_first() else {
            return each(bindings.clone());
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
                self.visit_matches(others, &bindings, each)?;
            }
            ControlFlow::Continue(())
        };
        let object = known(bindings, &first.object);
        let nodes = &self.index.data.nodes;
        match (known(bindings, &first.subject), object) {
            (Some(subject), object) => {
                let Some(properties) = nodes.get(&*subject) else {
                    return ControlFlow::Continue(());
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
                            add(&subject, predicate, object)?;
                        }
                        Some(_) => {}
                        None => objects
                            .iter()
                            .try_for_each(|o| add(&subject, predicate, o))?,
                    }
                }
            }
            (None, Some(object)) => {
                for (subject, predicate) in self.index.holders.get(&*object).into_iter().flatten() {
                    add(subject, predicate, &object)?;
                }
            }
            (None, None) => {
                for (subject, properties) in nodes {
                    for (predicate, objects) in properties {
                        objects
                            .iter()
                            .try_for_each(|o| add(subject, predicate, o))?;
                    }
                }
            }
        }
        ControlFlow::Continue(())
    }
}
