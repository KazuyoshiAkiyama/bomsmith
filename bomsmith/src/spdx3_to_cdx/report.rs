use std::collections::{HashMap, HashSet};

use super::returned::Losses;
use crate::graph::{Graph, Iri, Term};
use crate::json::Json;
use crate::spdx3_to_spdx2::nodes::{is_blank, sorted};
use crate::vocabulary::short;

const DEPTH: usize = 64;

fn loss(pattern: &str, subject: &str, detail: &str) -> Json {
    Json::object([
        ("pattern", format!("spdx3-to-cdx/{pattern}").as_str().into()),
        ("subject", subject.into()),
        ("detail", detail.into()),
    ])
}

/// Shows a blank node in the value that holds it, because its label says nothing to a reader.
struct Shown<'a> {
    graph: &'a Graph,
    /// The one node that names each blank node.
    holder: HashMap<&'a Term, &'a Term>,
    is_shared_creation: &'a HashSet<Term>,
}

impl<'a> Shown<'a> {
    fn new(graph: &'a Graph, is_shared_creation: &'a HashSet<Term>) -> Shown<'a> {
        let mut holders: HashMap<&Term, Option<&Term>> = HashMap::new();
        for (subject, properties) in &graph.nodes {
            for object in properties.values().flat_map(|objects| objects.iter()) {
                if is_blank(object) {
                    let holder = holders.entry(object);
                    holder
                        .and_modify(|holder| *holder = None)
                        .or_insert(Some(subject));
                }
            }
        }
        let holders = holders.into_iter();
        Shown {
            graph,
            holder: holders
                .filter_map(|(blank, holder)| Some((blank, holder?)))
                .collect(),
            is_shared_creation,
        }
    }

    fn is_nested(&self, term: &Term) -> bool {
        is_blank(term)
            && self.graph.nodes.contains_key(term)
            && self.holder.contains_key(term)
            && !self.is_shared_creation.contains(term)
    }

    fn content(&self, term: &Term) -> impl Iterator<Item = (&'a Iri, &'a Term)> {
        let properties = self.graph.nodes.get(term).into_iter().flatten();
        properties.flat_map(|(property, objects)| objects.iter().map(move |o| (property, o)))
    }

    fn text(&self, term: &Term, depth: usize) -> String {
        match term {
            Term::Iri(iri) => iri.to_string(),
            Term::Literal { text, .. } => text.to_string(),
            Term::Blank(_) if self.is_shared_creation.contains(term) => {
                "(the creation information of the document)".to_owned()
            }
            Term::Blank(_) if depth > 0 && self.is_nested(term) => {
                let parts = self.content(term);
                let parts = parts.map(|(property, o)| {
                    format!("{} {}", short(property), self.text(o, depth - 1))
                });
                format!("{{{}}}", sorted(parts).join(", "))
            }
            Term::Blank(label) => format!("_:{label}"),
        }
    }

    fn owner(&self, term: &'a Term) -> &'a Term {
        let mut owner = term;
        for _ in 0..DEPTH {
            match self.holder.get(owner).filter(|_| is_blank(owner)) {
                Some(holder) => owner = holder,
                None => return owner,
            }
        }
        term
    }

    /// The blank nodes whose content the text of a value of `terms` has.
    fn shown_in(&self, terms: impl Iterator<Item = &'a Term>) -> HashSet<&'a Term> {
        let mut shown = HashSet::new();
        let mut level: Vec<&Term> = terms.filter(|term| self.is_nested(term)).collect();
        for _ in 0..DEPTH {
            let inner = level
                .iter()
                .flat_map(|term| self.content(term).map(|(_, object)| object));
            let inner = inner.filter(|term| self.is_nested(term)).collect();
            shown.extend(level);
            level = inner;
        }
        shown
    }
}

fn of_triples(graph: &Graph, losses: &Losses) -> Vec<Json> {
    let shown = Shown::new(graph, &losses.is_shared_creation);
    let lost_objects: HashSet<&Term> = losses.triples.iter().map(|(_, _, object)| object).collect();
    let is_inner = |subject: &Term| shown.is_nested(subject) && lost_objects.contains(subject);
    let (inner, outer): (Vec<_>, Vec<_>) = losses
        .triples
        .iter()
        .partition(|(subject, _, _)| is_inner(subject));
    let is_shown = shown.shown_in(outer.iter().map(|(_, _, object)| object));
    let inner = inner
        .into_iter()
        .filter(|(subject, _, _)| !is_shown.contains(subject));
    let rows = outer
        .into_iter()
        .map(|row| (row, DEPTH))
        .chain(inner.map(|row| (row, 0)));
    let rows = rows.map(|((subject, property, object), depth)| {
        let owner = shown.text(shown.owner(subject), 0);
        [owner, short(property), shown.text(object, depth)]
    });
    let mut rows: Vec<[String; 3]> = rows.collect();
    rows.sort_by_cached_key(|row| row.join("\0"));
    rows.dedup();
    let loss = |[subject, property, detail]: [String; 3]| {
        Json::object([
            ("pattern", "spdx3-to-cdx/unsupported".into()),
            ("subject", Json::Text(subject)),
            ("property", Json::Text(property)),
            ("detail", Json::Text(detail)),
        ])
    };
    rows.into_iter().map(loss).collect()
}

pub(super) fn report(
    graph: &Graph,
    losses: &Losses,
    unread: &[(String, &Json)],
    lone_surrogates: &[(String, Json)],
) -> Json {
    let iris = losses
        .iris
        .iter()
        .map(|(iri, back)| loss("node-iri", iri, back));
    let unread = unread
        .iter()
        .map(|(path, value)| loss("unread-input", path, &value.to_string()));
    let surrogates = lone_surrogates.iter();
    let surrogates =
        surrogates.map(|(path, value)| loss("lone-surrogate", path, &value.to_string()));
    let all = of_triples(graph, losses)
        .into_iter()
        .chain(iris)
        .chain(unread)
        .chain(surrogates);
    Json::object([("losses", Json::Array(all.collect()))])
}
