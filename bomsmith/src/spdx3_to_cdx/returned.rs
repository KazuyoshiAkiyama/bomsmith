//! Converts the output back to SPDX 3 and gives the elements of both graphs the same names, to find what the output lacks.

use std::collections::{HashMap, HashSet};

use super::read::{
    NESTED_COMPONENTS, NESTED_SERVICE, Plan, custom_license_id, is_generated_name, is_relationship,
};
use super::rules::Agent;
use crate::cdx_to_spdx3::input::{Input, ROOT_COMPONENT, digest, is_uuid_urn, text};
use crate::cdx_to_spdx3::{self, agent_iri, creation_info};
use crate::graph::{Graph, Iri, Term, xsd};
use crate::json::Object;
use crate::spdx3_to_spdx2::context::LICENSES;
use crate::spdx3_to_spdx2::nodes::{Node, is_blank, key, sorted};
use crate::vocabulary::iri;

const COLOR_ROUNDS: usize = 8;

pub(super) type Triple = (Term, Iri, Term);
type Names = HashMap<Term, Term>;

fn renamed(names: &Names, term: &Term) -> Term {
    names.get(term).unwrap_or(term).clone()
}

fn triples(graph: &Graph) -> impl Iterator<Item = (&Term, &Iri, &Term)> {
    graph
        .subjects_in_insertion_order
        .iter()
        .flat_map(|subject| {
            let properties = graph.nodes.get(subject).into_iter().flatten();
            properties.flat_map(move |(property, objects)| {
                objects
                    .iter()
                    .map(move |object| (subject, property, object))
            })
        })
}

/// Names each blank node by its content, so that the same content has the same name in both graphs.
fn blank_names(graph: &Graph, names: &Names, creation: Option<&Term>) -> Names {
    #[derive(Default)]
    struct Content {
        texts: Vec<String>,
        blanks: Vec<(Iri, Term)>,
    }
    let end = |property: &Iri, object: &Term| match object {
        Term::Iri(iri) => digest(&[&**property, "iri", iri]),
        Term::Blank(label) => digest(&[&**property, "blank", label]),
        Term::Literal { text, datatype } => digest(&[&**property, "literal", text, datatype]),
    };
    let mut content: HashMap<Term, Content> = HashMap::new();
    for (subject, property, object) in triples(graph) {
        let (subject, object) = (renamed(names, subject), renamed(names, object));
        if is_blank(&object) {
            content.entry(object.clone()).or_default();
        }
        if is_blank(&subject) {
            let of_subject = content.entry(subject).or_default();
            if is_blank(&object) {
                of_subject.blanks.push((property.clone(), object));
            } else {
                of_subject.texts.push(end(property, &object));
            }
        }
    }
    let named = |of_blank: &Names, content: &Content| {
        let blanks = content.blanks.iter();
        let blanks = blanks.map(|(property, blank)| end(property, &renamed(of_blank, blank)));
        let ends = content.texts.iter().cloned().chain(blanks);
        Term::Blank(digest(&sorted(ends)).into())
    };
    let start: Names = content
        .keys()
        .map(|blank| (blank.clone(), Term::Blank("".into())))
        .collect();
    let mut of_blank: Names = content
        .iter()
        .map(|(blank, content)| (blank.clone(), named(&start, content)))
        .collect();
    for _ in 1..COLOR_ROUNDS {
        let holders = content
            .iter()
            .filter(|(_, content)| !content.blanks.is_empty());
        let next: Vec<(Term, Term)> = holders
            .map(|(blank, content)| (blank.clone(), named(&of_blank, content)))
            .collect();
        of_blank.extend(next);
    }
    if let Some(shared) = creation
        .and_then(|creation| of_blank.get(creation))
        .cloned()
    {
        let same = of_blank.values_mut().filter(|name| **name == shared);
        same.for_each(|name| *name = creation_info());
    }
    let extension = iri("extension");
    for (subject, property, object) in triples(graph) {
        if *property == extension {
            let (subject, object) = (renamed(names, subject), renamed(names, object));
            if let Some(name) = of_blank.get_mut(&object) {
                *name = Term::Blank(format!("extension of {}", key(&subject)).into());
            }
        }
    }
    of_blank
}

/// From the exact targets to none, because a target can be missing in the output.
fn target_keys(to: &[Term]) -> Vec<String> {
    let all = sorted(to.iter().map(key)).join("\0");
    let each = to.iter().map(|to| format!("one\0{}", key(to)));
    std::iter::once(format!("all\0{all}"))
        .chain(each)
        .chain([String::new()])
        .collect()
}

fn annotation_keys(
    annotation: &Term,
    subject: &Term,
    statement: &Term,
    created: Vec<Term>,
    mut agents: Vec<Term>,
) -> [Vec<Term>; 3] {
    agents.sort_by(|a, b| key(a).cmp(&key(b)));
    let about = [subject.clone(), statement.clone()];
    [
        [std::slice::from_ref(annotation), &about].concat(),
        [&about[..], &created, &agents].concat(),
        about.to_vec(),
    ]
}

/// The elements of the reverse conversion by what they say.
#[derive(Default)]
struct Index {
    licenses: HashMap<Term, Term>,
    relationships: HashMap<(Term, Term, String), Term>,
    annotations: HashMap<Vec<Term>, Term>,
}

impl Index {
    fn new(graph: &Graph) -> Index {
        let values = |subject: &Term, property: &str| -> Vec<Term> {
            let objects = graph
                .nodes
                .get(subject)
                .and_then(|node| node.get(&iri(property)));
            objects
                .into_iter()
                .flat_map(|objects| objects.iter().cloned())
                .collect()
        };
        let mut index = Index::default();
        for subject in &graph.subjects_in_insertion_order {
            for expression in values(subject, "simplelicensing_licenseExpression") {
                index
                    .licenses
                    .entry(expression)
                    .or_insert_with(|| subject.clone());
            }
            for from in values(subject, "from") {
                let targets = target_keys(&values(subject, "to"));
                for kind in values(subject, "relationshipType") {
                    for targets in &targets {
                        let key = (from.clone(), kind.clone(), targets.clone());
                        index
                            .relationships
                            .entry(key)
                            .or_insert_with(|| subject.clone());
                    }
                }
            }
            for about in values(subject, "subject") {
                let infos = values(subject, "creationInfo");
                let of_infos = |property: &str| {
                    infos
                        .iter()
                        .flat_map(|info| values(info, property))
                        .collect::<Vec<_>>()
                };
                for statement in values(subject, "statement") {
                    let (created, agents) = (of_infos("created"), of_infos("createdBy"));
                    for key in annotation_keys(subject, &about, &statement, created, agents) {
                        index
                            .annotations
                            .entry(key)
                            .or_insert_with(|| subject.clone());
                    }
                }
            }
        }
        index
    }
}

fn name_components(
    plan: &Plan,
    back: &Input,
    at: usize,
    pointer: &str,
    depth: usize,
    names: &mut Names,
) {
    let subject = &plan.placed[at].node.subject;
    if let Some(iri) = back.iri_of_pointer.get(pointer) {
        names.insert(subject.clone(), Term::Iri(iri.as_str().into()));
    }
    let children = plan
        .children
        .get(subject)
        .filter(|_| depth < NESTED_COMPONENTS);
    for (k, child) in children.into_iter().flatten().enumerate() {
        let pointer = format!("{pointer}/components/{k}");
        name_components(plan, back, *child, &pointer, depth + 1, names);
    }
}

fn element_names(
    plan: &Plan,
    back: &Input,
    index: &Index,
    vulnerabilities: &[(&Term, Object)],
) -> Names {
    let source = &plan.source;
    let mut names = Names::new();
    let mut name =
        |node: &Node, iri: &str| names.insert(node.subject.clone(), Term::Iri(iri.into()));
    if let Some(document) = source.document {
        name(document, &back.document());
    }
    if let Some(sbom) = source.sbom {
        name(sbom, &back.sbom());
    }
    if let Some(root) = plan.root {
        name_components(plan, back, root, ROOT_COMPONENT, 0, &mut names);
    }
    for (k, component) in plan.components.iter().enumerate() {
        name_components(
            plan,
            back,
            *component,
            &format!("/components/{k}"),
            0,
            &mut names,
        );
    }
    for node in source.nodes.iter().filter(|node| !is_blank(&node.subject)) {
        let mut classes = node.classes();
        let (class, more) = (classes.next(), classes.next());
        let class = ["Person", "Organization", "Tool", "SoftwareAgent"]
            .into_iter()
            .find(|name| class == Some(&iri(name)) && more.is_none());
        if let Some(class) = class
            && let Some(Agent { name, email }) = plan.agent(node)
        {
            let email = email.filter(|_| class == "Person");
            let agent = agent_iri(back, class, &name, email);
            names.insert(node.subject.clone(), Term::Iri(agent.into()));
        }
    }
    for node in source.nodes {
        let of_license = if node.is_a(&["expandedlicensing_CustomLicense"]) {
            Some(Term::Iri(back.local(&custom_license_id(node)).into()))
        } else if node.is_a(&LICENSES) {
            plan.license_of(&node.subject).and_then(|license| {
                let expression = Term::Literal {
                    text: license.expression.into(),
                    datatype: xsd("string"),
                };
                index.licenses.get(&expression).cloned()
            })
        } else {
            None
        };
        names.extend(of_license.map(|license| (node.subject.clone(), license)));
    }
    for node in source
        .nodes
        .iter()
        .filter(|node| source.has_entry(node, NESTED_SERVICE))
    {
        if let Term::Iri(iri) = &node.subject
            && let Some(name) = source.local_name(iri)
        {
            names.insert(node.subject.clone(), Term::Iri(back.local(name).into()));
        }
    }
    let of_back = back.services.iter().filter(|service| !service.is_nested);
    for (service, of_back) in plan.services.iter().zip(of_back) {
        names.insert(
            service.node.subject.clone(),
            Term::Iri(of_back.iri.as_str().into()),
        );
    }
    for ((element, _), of_back) in vulnerabilities.iter().zip(&back.vulnerabilities).rev() {
        names.insert((*element).clone(), Term::Iri(of_back.iri.as_str().into()));
    }
    names
}

fn statement_names<'g>(
    plan: &Plan<'g>,
    back: &Input,
    index: &Index,
    elements: &Names,
) -> Vec<(&'g Term, Term)> {
    let source = &plan.source;
    let mut names = Vec::new();
    for r in &plan.relationships {
        let to: Vec<Term> = r.to.iter().map(|to| renamed(elements, to)).collect();
        let from = renamed(elements, r.from);
        let found = target_keys(&to).into_iter().find_map(|targets| {
            index
                .relationships
                .get(&(from.clone(), r.kind.clone(), targets))
        });
        names.extend(found.map(|name| (&r.node.subject, name.clone())));
    }
    for node in source
        .nodes
        .iter()
        .filter(|node| node.is_a(&["Annotation"]))
    {
        let (Some(subject), Some(statement)) = (node.first("subject"), node.first("statement"))
        else {
            continue;
        };
        let of_infos = |property: &str| -> Vec<Term> {
            let infos = source.nodes_at(node, "creationInfo");
            infos
                .flat_map(|info| info.values(property))
                .cloned()
                .collect()
        };
        let local = match &node.subject {
            Term::Iri(iri) => source.local_name(iri),
            _ => None,
        };
        let own = local.map_or(node.subject.clone(), |name| {
            Term::Iri(back.local(name).into())
        });
        let agents = of_infos("createdBy")
            .iter()
            .map(|agent| renamed(elements, agent))
            .collect();
        let subject = renamed(elements, subject);
        let keys = annotation_keys(&own, &subject, statement, of_infos("created"), agents);
        let found = keys.iter().find_map(|key| index.annotations.get(key));
        names.extend(found.map(|name| (&node.subject, name.clone())));
    }
    names
}

fn names_in_back(
    plan: &Plan,
    back: &Input,
    graph: &Graph,
    vulnerabilities: &[(&Term, Object)],
) -> Names {
    let index = Index::new(graph);
    let mut names = element_names(plan, back, &index, vulnerabilities);
    let of_statements = statement_names(plan, back, &index, &names);
    names.extend(
        of_statements
            .into_iter()
            .map(|(node, name)| (node.clone(), name)),
    );
    let taken: HashSet<Term> = names
        .iter()
        .filter(|(term, name)| term != name)
        .map(|(_, name)| name.clone())
        .collect();
    for Node { subject, .. } in plan.source.nodes {
        if taken.contains(subject) && !names.contains_key(subject) {
            let other = format!("{}\0other", key(subject));
            names.insert(subject.clone(), Term::Iri(other.into()));
        }
    }
    names
}

fn base_of_output(namespace: &str, fields: &Object) -> String {
    match text(fields, "serialNumber").filter(|serial| is_uuid_urn(serial)) {
        Some(serial) => format!("{serial}#"),
        None if namespace.starts_with("urn:bomsmith:cdx:") => namespace.to_owned(),
        None => "urn:bomsmith:cdx:#".to_owned(),
    }
}

pub(super) struct Losses {
    pub triples: Vec<Triple>,
    /// Each IRI that changes, with the new one.
    pub iris: Vec<(String, String)>,
    /// The blank nodes that become the creation information of the document.
    pub is_shared_creation: HashSet<Term>,
}

fn changed_iri(namespace: &str, base: &str, iri: &str, back: &str) -> bool {
    let name = iri.strip_prefix(namespace);
    let are_generated = name.is_some_and(is_generated_name)
        && back.get(base.len()..).is_some_and(is_generated_name);
    let is_same_name = name.is_some_and(|name| back.strip_prefix(base) == Some(name));
    !are_generated && !is_same_name && iri != back
}

pub(super) fn losses(plan: &Plan, fields: &Object, vulnerabilities: &[(&Term, Object)]) -> Losses {
    let namespace = &plan.source.namespace;
    let base = base_of_output(namespace, fields);
    let back = Input::new(fields, base.clone());
    let graph = cdx_to_spdx3::convert_input(&back);
    let names = names_in_back(plan, &back, &graph, vulnerabilities);

    let creation = plan.creation().map(|creation| &creation.subject);
    let blanks = blank_names(plan.source.graph, &names, creation);
    let of_back = blank_names(&graph, &Names::new(), Some(&creation_info()));
    let of_back: HashSet<Triple> = triples(&graph)
        .map(|(s, p, o)| (renamed(&of_back, s), p.clone(), renamed(&of_back, o)))
        .collect();
    let subjects: HashSet<&Term> = of_back.iter().map(|(subject, _, _)| subject).collect();
    let root = plan
        .root
        .and_then(|root| names.get(&plan.placed[root].node.subject))
        .cloned();
    let mut names = names;
    names.extend(blanks);

    let collections = [back.document(), back.sbom()].map(|iri| Term::Iri(iri.into()));
    let (element, root_element) = (iri("element"), iri("rootElement"));
    let is_held = |(subject, property, object): &(&Term, &Iri, &Term)| {
        let triple = (
            renamed(&names, subject),
            (*property).clone(),
            renamed(&names, object),
        );
        let is_implied = || {
            collections.contains(&triple.0)
                && (triple.1 == element && subjects.contains(&triple.2)
                    || triple.1 == root_element && root.as_ref() == Some(&triple.2))
        };
        of_back.contains(&triple) || is_implied()
    };
    let lost = triples(plan.source.graph).filter(|triple| !is_held(triple));
    let lost = lost
        .map(|(s, p, o)| (s.clone(), p.clone(), o.clone()))
        .collect();

    let nodes = plan.source.nodes.iter();
    let named: Vec<(&Term, &Term)> = nodes
        .clone()
        .filter(|node| !is_blank(&node.subject) && !is_relationship(node))
        .filter_map(|node| Some((&node.subject, names.get(&node.subject)?)))
        .collect();
    let mut count: HashMap<&Term, usize> = HashMap::new();
    named
        .iter()
        .for_each(|(_, name)| *count.entry(name).or_default() += 1);
    let merged = named
        .iter()
        .filter(|(term, name)| count.get(name) > Some(&1) && term != name);
    let merged: HashSet<&Term> = merged.map(|(term, _)| *term).collect();
    let of_nodes = nodes.filter_map(|node| {
        let name = names
            .get(&node.subject)
            .filter(|name| subjects.contains(name))?;
        let (Term::Iri(iri), Term::Iri(back)) = (&node.subject, name) else {
            return None;
        };
        let is_loss = merged.contains(&node.subject) || changed_iri(namespace, &base, iri, back);
        is_loss.then(|| (iri.to_string(), back.to_string()))
    });
    let of_namespace = (base != *namespace).then(|| (namespace.clone(), base.clone()));
    let iris = of_namespace.into_iter().chain(of_nodes).collect();
    let is_shared_creation = names
        .iter()
        .filter(|(_, name)| **name == creation_info())
        .map(|(term, _)| term.clone());
    Losses {
        triples: lost,
        iris,
        is_shared_creation: is_shared_creation.collect(),
    }
}
