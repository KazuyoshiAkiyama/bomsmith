use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use super::read::{
    NESTED_COMPONENTS, NESTED_SERVICE, Plan, custom_license_id, is_generated_name, is_relationship,
};
use super::rules::Agent;
use crate::cdx_to_spdx3::input::{Input, ROOT_COMPONENT, digest, is_uuid_urn, text};
use crate::cdx_to_spdx3::{self, agent_iri, creation_info};
use crate::package_url::{self, PACKAGE_URL};
use crate::spdx2_to_spdx3::identifiers::Actor;
use crate::spdx3_to_spdx2::context::{LICENSES, SharedExpression};
use crate::spdx3_to_spdx2::nodes::{Node, is_blank, key, sorted};
use bomsmith_model::graph::{Graph, Iri, Objects, Properties, Term, xsd};
use bomsmith_model::json::Object;
use bomsmith_model::vocabulary::iri;

const COLOR_ROUNDS: usize = 8;

pub(crate) type Triple = (Term, Iri, Term);
pub(crate) type Names = HashMap<Term, Term>;

fn renamed<'a>(names: &'a Names, term: &'a Term) -> &'a Term {
    names.get(term).unwrap_or(term)
}

fn triples_of<'a>(
    subject: &'a Term,
    properties: &'a Properties,
) -> impl Iterator<Item = (&'a Term, &'a Iri, &'a Term)> {
    properties.iter().flat_map(move |(property, objects)| {
        objects
            .iter()
            .map(move |object| (subject, property, object))
    })
}

fn triples(graph: &Graph) -> impl Iterator<Item = (&Term, &Iri, &Term)> {
    graph
        .nodes
        .iter()
        .flat_map(|(subject, properties)| triples_of(subject, properties))
}

fn triples_in_insertion_order(graph: &Graph) -> impl Iterator<Item = (&Term, &Iri, &Term)> {
    let subjects = graph.subjects_in_insertion_order.iter();
    subjects
        .filter_map(|subject| graph.nodes.get_key_value(subject))
        .flat_map(|(subject, properties)| triples_of(subject, properties))
}

fn blank_names(graph: &Graph, names: &Names, creation: Option<&Term>) -> Names {
    #[derive(Default)]
    struct Content<'a> {
        ends: Vec<String>,
        blanks: Vec<(&'a Iri, usize)>,
    }
    fn place<'a>(places: &mut HashMap<&'a Term, usize>, blank: &'a Term) -> usize {
        let next = places.len();
        *places.entry(blank).or_insert(next)
    }
    let mut places: HashMap<&Term, usize> = HashMap::new();
    let mut contents: Vec<Content> = Vec::new();
    for (subject, property, object) in triples(graph) {
        let (subject, object) = (renamed(names, subject), renamed(names, object));
        let object_place = is_blank(object).then(|| place(&mut places, object));
        let subject_place = is_blank(subject).then(|| place(&mut places, subject));
        contents.resize_with(places.len(), Content::default);
        let Some(of_subject) = subject_place.map(|place| &mut contents[place]) else {
            continue;
        };
        match object {
            Term::Iri(iri) => of_subject.ends.push(digest(&[&**property, "iri", iri])),
            Term::Literal { text, datatype } => {
                let end = digest(&[&**property, "literal", text, datatype]);
                of_subject.ends.push(end);
            }
            Term::Blank(_) => of_subject
                .blanks
                .extend(object_place.map(|place| (property, place))),
        }
    }
    let label = |labels: &[String], content: &Content| {
        let blanks = content.blanks.iter();
        let blanks: Vec<String> = blanks
            .map(|(property, place)| digest(&[&**property, "blank", &labels[*place]]))
            .collect();
        digest(&sorted(content.ends.iter().chain(&blanks)))
    };
    let start = vec![String::new(); contents.len()];
    let mut labels: Vec<String> = contents
        .iter()
        .map(|content| label(&start, content))
        .collect();
    for _ in 1..COLOR_ROUNDS {
        let holders = contents
            .iter()
            .enumerate()
            .filter(|(_, content)| !content.blanks.is_empty());
        let next: Vec<(usize, String)> = holders
            .map(|(place, content)| (place, label(&labels, content)))
            .filter(|(place, label)| labels[*place] != *label)
            .collect();
        if next.is_empty() {
            break;
        }
        for (place, label) in next {
            labels[place] = label;
        }
    }
    let shared = creation.and_then(|creation| places.get(creation));
    let shared = shared.map(|place| labels[*place].clone());
    let name = |label: &String| match &shared {
        Some(shared) if shared == label => creation_info(),
        _ => Term::Blank(label.as_str().into()),
    };
    let mut of_blank: Names = places
        .iter()
        .map(|(blank, place)| ((*blank).clone(), name(&labels[*place])))
        .collect();
    let extension = iri("extension");
    for (subject, property, object) in triples_in_insertion_order(graph) {
        if *property == extension {
            let (subject, object) = (renamed(names, subject), renamed(names, object));
            if let Some(name) = of_blank.get_mut(object) {
                *name = Term::Blank(format!("extension of {}", key(subject)).into());
            }
        }
    }
    of_blank
}

#[derive(PartialEq, Eq, Hash)]
enum Targets<'a> {
    All(String),
    One(Cow<'a, str>),
    Any,
}

impl<'a> Targets<'a> {
    fn from_exact_to_any(to: &[&'a Term]) -> Vec<Targets<'a>> {
        let all = sorted(to.iter().map(|to| key(to))).join("\0");
        let each = to.iter().map(|to| Targets::One(key(to)));
        std::iter::once(Targets::All(all))
            .chain(each)
            .chain([Targets::Any])
            .collect()
    }
}

fn annotation_keys<'a>(
    annotation: &'a Term,
    subject: &'a Term,
    statement: &'a Term,
    created: &[&'a Term],
    mut agents: Vec<&'a Term>,
) -> Vec<Vec<&'a Term>> {
    agents.sort_by(|a, b| key(a).cmp(&key(b)));
    let by = |agents: &[&'a Term]| [&[subject, statement], created, agents].concat();
    let mut keys = vec![vec![annotation, subject, statement], by(&agents)];
    keys.extend(agents.iter().map(|agent| by(&[*agent])));
    keys.push(vec![subject, statement]);
    keys
}

#[derive(Default)]
struct Index<'a> {
    licenses: HashMap<&'a Term, &'a Term>,
    relationships: HashMap<(&'a Term, &'a Term, Targets<'a>), &'a Term>,
    annotations: HashMap<Vec<&'a Term>, &'a Term>,
}

impl<'a> Index<'a> {
    fn new(graph: &'a Graph) -> Index<'a> {
        let values = |subject: &Term, property: &str| -> Vec<&'a Term> {
            let objects = graph
                .nodes
                .get(subject)
                .and_then(|node| node.get(&iri(property)));
            objects.into_iter().flat_map(Objects::iter).collect()
        };
        let mut index = Index::default();
        let subjects = graph.subjects_in_insertion_order.iter();
        for subject in subjects.filter(|subject| !is_blank(subject)) {
            for expression in values(subject, "simplelicensing_licenseExpression") {
                index.licenses.entry(expression).or_insert(subject);
            }
            for from in values(subject, "from") {
                let to = values(subject, "to");
                for kind in values(subject, "relationshipType") {
                    for targets in Targets::from_exact_to_any(&to) {
                        let key = (from, kind, targets);
                        index.relationships.entry(key).or_insert(subject);
                    }
                }
            }
            for about in values(subject, "subject") {
                let infos = values(subject, "creationInfo");
                let of_infos = |property: &str| {
                    let infos = infos.iter();
                    infos
                        .flat_map(|info| values(info, property))
                        .collect::<Vec<_>>()
                };
                for statement in values(subject, "statement") {
                    let (created, agents) = (of_infos("created"), of_infos("createdBy"));
                    for key in annotation_keys(subject, about, statement, &created, agents) {
                        index.annotations.entry(key).or_insert(subject);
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
    graph: &Graph,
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
    let suppliers = source
        .nodes
        .iter()
        .flat_map(|node| node.values("suppliedBy"));
    let suppliers: HashSet<&Term> = suppliers.collect();
    for node in source.nodes.iter().filter(|node| !is_blank(&node.subject)) {
        let mut classes = node.classes();
        let (class, more) = (classes.next(), classes.next());
        let class = ["Person", "Organization", "Tool", "SoftwareAgent", "Agent"]
            .into_iter()
            .find(|name| class == Some(&iri(name)) && more.is_none());
        if let Some(class) = class
            && let Some(Agent { name, email }) = plan.agent(node)
        {
            let of_text = name
                .as_deref()
                .filter(|_| class != "Person" && suppliers.contains(&node.subject));
            let of_text = of_text.map(Actor::from_contributor);
            let of_text = of_text.as_ref().and_then(|actor| actor.email.as_deref());
            let agent = |email| Term::Iri(agent_iri(back, class, name.as_deref(), email).into());
            let with_email = Some(agent(email.or(of_text)))
                .filter(|agent| class == "Person" || graph.nodes.contains_key(agent));
            let agent = with_email.unwrap_or_else(|| agent(None));
            names.insert(node.subject.clone(), agent);
        }
    }
    let mut license_in_back: HashMap<SharedExpression, Option<&Term>> = HashMap::new();
    for node in source.nodes {
        let of_license = if node.is_a(&["expandedlicensing_CustomLicense"]) {
            Some(Term::Iri(back.local(&custom_license_id(node)).into()))
        } else if node.is_a(&LICENSES) {
            plan.license_of(&node.subject).and_then(|license| {
                let in_back = license_in_back
                    .entry(license.expression)
                    .or_insert_with_key(|expression| {
                        let expression = Term::Literal {
                            text: (**expression).into(),
                            datatype: xsd("string"),
                        };
                        index.licenses.get(&expression).copied()
                    });
                in_back.cloned()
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
        let to: Vec<&Term> = r.to.iter().map(|to| renamed(elements, to)).collect();
        let from = renamed(elements, r.from);
        let found = Targets::from_exact_to_any(&to)
            .into_iter()
            .find_map(|targets| index.relationships.get(&(from, r.kind, targets)));
        names.extend(found.map(|name| (&r.node.subject, (*name).clone())));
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
        let of_infos = |property: &str| -> Vec<&Term> {
            let infos = source.nodes_at(node, "creationInfo");
            infos.flat_map(|info| info.values(property)).collect()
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
        let keys = annotation_keys(&own, subject, statement, &of_infos("created"), agents);
        let found = keys.iter().find_map(|key| index.annotations.get(key));
        names.extend(found.map(|name| (&node.subject, (*name).clone())));
    }
    names
}

pub(super) fn names_in_back(
    plan: &Plan,
    back: &Input,
    graph: &Graph,
    vulnerabilities: &[(&Term, Object)],
) -> Names {
    let index = Index::new(graph);
    let mut names = element_names(plan, back, &index, graph, vulnerabilities);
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

pub(crate) fn base_of_output(namespace: &str, fields: &Object) -> String {
    match text(fields, "serialNumber").filter(|serial| is_uuid_urn(serial)) {
        Some(serial) => format!("{serial}#"),
        None if namespace.starts_with("urn:bomsmith:cdx:") => namespace.to_owned(),
        None => "urn:bomsmith:cdx:#".to_owned(),
    }
}

pub(crate) struct Losses {
    pub(crate) base: String,
    pub(crate) names: Names,
    pub(crate) triples: Vec<Triple>,
    pub(crate) iris: Vec<(String, String)>,
    pub(crate) shared_creation_nodes: HashSet<Term>,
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
    let graph = cdx_to_spdx3::reconvert(&back, None);
    let names = names_in_back(plan, &back, &graph, vulnerabilities);

    let creation = plan.creation().map(|creation| &creation.subject);
    let blanks = blank_names(plan.source.graph, &names, creation);
    let blanks_of_back = blank_names(&graph, &Names::new(), Some(&creation_info()));
    let mut with_blanks: Vec<(&Term, &Iri, &Term)> = triples(&graph)
        .filter(|(subject, _, object)| is_blank(subject) || is_blank(object))
        .map(|(s, p, o)| (renamed(&blanks_of_back, s), p, renamed(&blanks_of_back, o)))
        .collect();
    with_blanks.sort_unstable();
    let is_in_back = |subject: &Term, property: &Iri, object: &Term| {
        if is_blank(subject) || is_blank(object) {
            return with_blanks
                .binary_search(&(subject, property, object))
                .is_ok();
        }
        let objects = graph.nodes.get(subject).and_then(|node| node.get(property));
        objects.is_some_and(|objects| objects.contains(object))
    };
    let is_subject_in_back = |term: &Term| match term {
        Term::Blank(_) => with_blanks
            .binary_search_by_key(&term, |(s, _, _)| *s)
            .is_ok(),
        _ => graph.nodes.contains_key(term),
    };
    let root = plan
        .root
        .and_then(|root| names.get(&plan.placed[root].node.subject))
        .cloned();
    let names_in_back = names.clone();
    let mut names = names;
    names.extend(blanks);

    let collections = [back.document(), back.sbom()].map(|iri| Term::Iri(iri.into()));
    let (element, root_element) = (iri("element"), iri("rootElement"));
    let is_held = |(subject, property, object): &(&Term, &Iri, &Term)| {
        let (subject, object) = (renamed(&names, subject), renamed(&names, object));
        let is_implied = || {
            collections.contains(subject)
                && (**property == element && is_subject_in_back(object)
                    || **property == root_element && root.as_ref() == Some(object))
        };
        is_in_back(subject, property, object) || is_implied()
    };
    let source = plan.source.graph;
    let mut repeated: HashSet<&Term> = HashSet::new();
    for (element, properties) in &source.nodes {
        let property = iri(PACKAGE_URL);
        for url in properties
            .get(&property)
            .into_iter()
            .flat_map(Objects::iter)
        {
            if is_held(&(element, &property, url)) {
                let nodes = package_url::identifiers(source, properties, url);
                repeated.extend(nodes.filter(|(_, is_all)| *is_all).map(|(node, _)| node));
            }
        }
    }
    let is_repeated = |term: &Term| is_blank(term) && repeated.contains(term);
    let lost = triples(source)
        .filter(|(s, _, o)| !is_repeated(s) && !is_repeated(o))
        .filter(|triple| !is_held(triple));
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
            .filter(|name| is_subject_in_back(name))?;
        let (Term::Iri(iri), Term::Iri(back)) = (&node.subject, name) else {
            return None;
        };
        let is_loss = merged.contains(&node.subject) || changed_iri(namespace, &base, iri, back);
        is_loss.then(|| (iri.to_string(), back.to_string()))
    });
    let of_namespace = (base != *namespace).then(|| (namespace.clone(), base.clone()));
    let iris = of_namespace.into_iter().chain(of_nodes).collect();
    let shared_creation_nodes = names
        .iter()
        .filter(|(_, name)| **name == creation_info())
        .map(|(term, _)| term.clone());
    Losses {
        names: names_in_back,
        triples: lost,
        iris,
        shared_creation_nodes: shared_creation_nodes.collect(),
        base,
    }
}
