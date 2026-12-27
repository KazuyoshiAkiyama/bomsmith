use std::collections::{HashMap, HashSet};

use super::context::{ActorInfo, Context};
use super::identifiers::digits;
use super::loss_kind::LossKind;
use super::nodes::{Node, is_blank, key, literal, sorted};
use crate::spdx2_to_spdx3::Place;
use crate::spdx2_to_spdx3::identifiers::{ActorKind, Identifiers};
use bomsmith_model::graph::{Iri, RDF_TYPE, Term};
use bomsmith_model::vocabulary::{iri, short};

const CLASSES_BY_PREFERENCE: [&str; 6] = [
    "Person",
    "Organization",
    "Tool",
    "SoftwareAgent",
    "Agent",
    "CreationInfo",
];
const ELEMENT_PROPERTIES: [&str; 10] = [
    "from",
    "to",
    "subject",
    "software_snippetFromFile",
    "element",
    "rootElement",
    "createdBy",
    "createdUsing",
    "suppliedBy",
    "originatedBy",
];

#[derive(Debug, Clone, PartialEq)]
pub struct Loss {
    pub(crate) kind: LossKind,
    pub(crate) node: Term,
    pub(crate) detail: String,
    pub(crate) property: Option<Iri>,
    pub(crate) unplaced: Option<Term>,
    pub(crate) is_reported_with_creation_info: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct LostCreators {
    pub(crate) annotations: Vec<Term>,
    pub(crate) details: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Synthesized {
    pub(crate) place: Place,
    pub(crate) value: String,
    pub(crate) reason: String,
}

#[derive(Debug, Clone)]
pub(super) struct Site {
    pub(crate) node: Term,
    pub(crate) path: String,
    pub(crate) first_property: Option<Iri>,
}

impl Site {
    pub(crate) fn of(node: &Node) -> Site {
        Site {
            node: node.subject.clone(),
            path: String::new(),
            first_property: None,
        }
    }

    pub(crate) fn under(&self, property: &str, value: &Term) -> Site {
        self.under_iri(&iri(property), value)
    }

    pub(crate) fn under_iri(&self, property: &Iri, value: &Term) -> Site {
        if is_blank(value) {
            Site {
                node: self.node.clone(),
                path: format!("{}{}/", self.path, short(property)),
                first_property: self
                    .first_property
                    .clone()
                    .or_else(|| Some(property.clone())),
            }
        } else {
            Site {
                node: value.clone(),
                path: String::new(),
                first_property: None,
            }
        }
    }
}

pub(super) struct Reading<'g> {
    pub(crate) site: Site,
    pub(crate) node: &'g Node,
    read: Vec<Iri>,
}

impl<'g> Reading<'g> {
    pub(crate) fn values(&mut self, property: &str) -> &'g [Term] {
        self.read.push(iri(property));
        self.node.values(property)
    }
}

#[derive(Debug, Clone, Default)]
pub(super) struct State {
    pub(crate) losses: Vec<Loss>,
    pub(crate) synthesized: Vec<Synthesized>,
    visited: HashSet<Term>,
    in_visit_order: Vec<Term>,
    pub(crate) unwritten: HashSet<Term>,
    pub(crate) lost_by_creation_info: HashMap<Term, LostCreators>,
}

pub(super) struct Mark {
    losses: usize,
    synthesized: usize,
    visited: usize,
}

impl State {
    fn visit(&mut self, node: &Term) -> bool {
        let is_new = self.visited.insert(node.clone());
        if is_new {
            self.in_visit_order.push(node.clone());
        }
        is_new
    }

    pub(crate) fn has_visited(&self, node: &Term) -> bool {
        self.visited.contains(node)
    }

    pub(crate) fn mark(&self) -> Mark {
        Mark {
            losses: self.losses.len(),
            synthesized: self.synthesized.len(),
            visited: self.in_visit_order.len(),
        }
    }

    pub(crate) fn go_back(&mut self, mark: &Mark) {
        self.losses.truncate(mark.losses);
        self.synthesized.truncate(mark.synthesized);
        for node in self.in_visit_order.drain(mark.visited..) {
            self.visited.remove(&node);
        }
    }
}

pub(super) fn reach_parts<'g>(
    context: &Context<'g>,
    nodes: impl IntoIterator<Item = &'g Term>,
    mut insert: impl FnMut(&'g Term) -> bool,
) {
    let mut open: Vec<&Term> = nodes.into_iter().collect();
    while let Some(node) = open.pop() {
        for (property, value) in context.node(node).into_iter().flat_map(Node::objects) {
            let is_part = is_blank(value)
                && **property != *RDF_TYPE
                && !ELEMENT_PROPERTIES.iter().any(|name| iri(name) == *property);
            if is_part && insert(value) {
                open.push(value);
            }
        }
    }
}

pub(super) struct Converter<'c, 'g> {
    pub(crate) context: &'c Context<'g>,
    pub(crate) ids_of_spdx3: &'c Identifiers<'c>,
    pub(crate) state: State,
}

impl<'c, 'g> Converter<'c, 'g> {
    pub(crate) fn lose(
        &mut self,
        kind: LossKind,
        node: &Term,
        detail: impl Into<String>,
        property: Option<Iri>,
    ) {
        self.state.losses.push(Loss {
            kind,
            node: node.clone(),
            detail: detail.into(),
            property,
            unplaced: None,
            is_reported_with_creation_info: false,
        });
    }

    pub(crate) fn lose_node(&mut self, node: &Term, detail: impl Into<String>) {
        self.lose(LossKind::UnsupportedElement, node, detail, None);
        self.state.unwritten.insert(node.clone());
    }

    pub(crate) fn lose_at(&mut self, site: &Site, property: &Iri, detail: String) {
        let first = site
            .first_property
            .clone()
            .unwrap_or_else(|| property.clone());
        self.lose(
            LossKind::UnsupportedProperty,
            &site.node,
            format!("{}{detail}", site.path),
            Some(first),
        );
    }

    fn lose_property(&mut self, site: &Site, property: &Iri, value: &Term) {
        let detail = format!("{} {}", short(property), self.context.describe(value));
        self.lose_at(site, property, detail);
    }

    pub(crate) fn lose_value(&mut self, site: &Site, property: &str, value: &Term) {
        self.lose_property(site, &iri(property), value);
    }

    pub(crate) fn synthesize(
        &mut self,
        place: Place,
        value: impl Into<String>,
        reason: impl Into<String>,
    ) {
        self.state.synthesized.push(Synthesized {
            place,
            value: value.into(),
            reason: reason.into(),
        });
    }

    pub(crate) fn visit(&mut self, node: &Term) {
        self.state.visit(node);
    }

    pub(crate) fn read(&mut self, site: Site, node: &'g Node) -> Reading<'g> {
        self.visit(&node.subject);
        Reading {
            site,
            node,
            read: Vec::new(),
        }
    }

    pub(crate) fn read_node(&mut self, node: &'g Node) -> Reading<'g> {
        self.read(Site::of(node), node)
    }

    pub(crate) fn read_once(&mut self, node: &'g Node) -> Option<Reading<'g>> {
        (!self.state.has_visited(&node.subject)).then(|| self.read_node(node))
    }

    pub(crate) fn finish(&mut self, reading: &Reading<'g>, class: &str) {
        self.finish_with(reading, Some(iri(class)));
    }

    fn finish_with_written_class(&mut self, reading: &Reading<'g>) {
        let becomes_tool = !matches!(&reading.node.subject, Term::Iri(iri) if !iri.contains("SPDXRef-Actor-Tool-"));
        let is_said = |class: &&str| {
            reading.node.is_a(&[class]) && !(*class == "SoftwareAgent" && becomes_tool)
        };
        self.finish_with(
            reading,
            CLASSES_BY_PREFERENCE
                .iter()
                .find(|class| is_said(class))
                .map(|class| iri(class)),
        );
    }

    fn finish_with(&mut self, reading: &Reading<'g>, said: Option<Iri>) {
        for (property, value) in reading.node.objects() {
            if &**property == RDF_TYPE {
                let class = match value {
                    Term::Iri(class) if Some(class) == said.as_ref() => continue,
                    Term::Iri(class) => short(class).to_string(),
                    other => match self.context.describe(other) {
                        text if text.is_empty() => "(a blank node with no content)".to_owned(),
                        text => text,
                    },
                };
                self.lose_at(&reading.site, property, format!("type {class}"));
            } else if !reading.read.contains(property) {
                self.lose_property(&reading.site, property, value);
            }
        }
    }

    pub(crate) fn child(
        &mut self,
        site: &Site,
        property: &str,
        class: &str,
        value: &'g Term,
    ) -> Option<Reading<'g>> {
        match self.context.node(value).filter(|node| node.is_a(&[class])) {
            Some(node) => Some(self.read(site.under(property, value), node)),
            None => {
                self.lose_value(site, property, value);
                None
            }
        }
    }

    pub(crate) fn one(
        &mut self,
        site: &Site,
        property: &str,
        values: impl IntoIterator<Item = &'g Term>,
    ) -> Option<&'g Term> {
        let mut values = values.into_iter();
        let first = values.next();
        for value in values {
            self.lose_value(site, property, value);
        }
        first
    }

    pub(crate) fn only(&mut self, reading: &mut Reading<'g>, property: &str) -> Option<&'g Term> {
        let values = reading.values(property);
        self.one(&reading.site, property, values)
    }

    pub(crate) fn wanted(
        &mut self,
        site: &Site,
        property: &str,
        values: &'g [Term],
        is_wanted: impl Fn(&Term) -> bool,
    ) -> Vec<&'g Term> {
        let (wanted, others): (Vec<_>, Vec<_>) = values.iter().partition(|value| is_wanted(value));
        for value in others {
            self.lose_value(site, property, value);
        }
        wanted
    }

    pub(crate) fn text_if(
        &mut self,
        reading: &mut Reading<'g>,
        property: &str,
        is_valid: impl Fn(&str) -> bool,
    ) -> Option<String> {
        let values = reading.values(property);
        let texts = self.wanted(&reading.site, property, values, |value| {
            literal(value).is_some_and(&is_valid)
        });
        self.one(&reading.site, property, texts)
            .and_then(literal)
            .map(str::to_owned)
    }

    pub(crate) fn text(&mut self, reading: &mut Reading<'g>, property: &str) -> Option<String> {
        self.text_if(reading, property, |_| true)
    }

    pub(crate) fn texts(&mut self, reading: &mut Reading<'g>, property: &str) -> Vec<String> {
        let values = reading.values(property);
        let texts = self.wanted(&reading.site, property, values, |value| {
            literal(value).is_some()
        });
        sorted(texts.into_iter().filter_map(literal))
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    /// The first number is the one that `identifiers::range` gives.
    pub(crate) fn range_ends(&mut self, mut reading: Reading<'g>) {
        for property in ["beginIntegerRange", "endIntegerRange"] {
            let values = reading.values(property);
            let numbers = self.wanted(&reading.site, property, values, |value| {
                digits(value).is_some()
            });
            self.one(&reading.site, property, numbers);
        }
        self.finish(&reading, "PositiveIntegerRange");
    }

    fn has_creation_of_document(&self, creation: &Term) -> bool {
        let content = |creation: &Term| {
            let node = self.context.node(creation)?;
            Some(sorted(node.objects().map(|(property, value)| {
                format!("{property} {}", key(value))
            })))
        };
        self.context.creation.is_some_and(|of_document| {
            of_document == creation
                || content(creation).is_some_and(|c| Some(c) == content(of_document))
        })
    }

    /// SPDX 2.3 has one creation information, which is the one of the document (clause 6).
    pub(crate) fn creation_of_document(&mut self, reading: &mut Reading<'g>) {
        for value in reading.values("creationInfo") {
            let is_creation = self.context.is_a(value, &["CreationInfo"]);
            if is_creation {
                self.visit(value);
            }
            if !is_creation || !self.has_creation_of_document(value) {
                self.lose_value(&reading.site, "creationInfo", value);
            }
        }
    }

    pub(crate) fn visit_with_parts(&mut self, node: &'g Node) {
        self.visit(&node.subject);
        reach_parts(self.context, [&node.subject], |part| self.state.visit(part));
    }

    pub(crate) fn actor(&mut self, actor: &'g Term, is_contributor: bool) {
        let context = self.context;
        let (Some(node), Some(info)) = (context.node(actor), context.actors.get(actor)) else {
            return;
        };
        let Some(mut reading) = self.read_once(node) else {
            return;
        };
        self.text(&mut reading, "name");
        let has_email = is_contributor
            || matches!(info.kind, Some(ActorKind::Person | ActorKind::Organization));
        let email = info.email.filter(|_| has_email);
        for value in reading.values("externalIdentifier") {
            let email_type = "ExternalIdentifierType/email";
            let said = email.filter(|email| {
                context.node(value).is_some_and(|identifier| {
                    identifier.has("externalIdentifierType", email_type)
                        && identifier
                            .values("identifier")
                            .iter()
                            .any(|value| key(value) == **email)
                })
            });
            let Some(mut identifier) = self.child(
                &reading.site,
                "externalIdentifier",
                "ExternalIdentifier",
                value,
            ) else {
                continue;
            };
            for property in ["externalIdentifierType", "identifier"] {
                let values = identifier.values(property);
                let is_said = |value: &Term| match said {
                    None => values.first() == Some(value),
                    Some(_) if property == "externalIdentifierType" => {
                        *value == Term::Iri(iri(email_type))
                    }
                    Some(email) => key(value) == email,
                };
                self.wanted(&identifier.site, property, values, is_said);
            }
            self.finish(&identifier, "ExternalIdentifier");
            if said.is_none() {
                self.lose_value(&reading.site, "externalIdentifier", value);
            }
        }
        self.creation_of_document(&mut reading);
        self.finish_with_written_class(&reading);
    }

    pub(crate) fn actor_info(&self, actor: &Term) -> Option<&'c ActorInfo<'g>> {
        self.context.actors.get(actor)
    }
}
