//! The section "SPDX 3 documents" of `docs/loss-list.md`.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, HashSet};

use super::canonical;
use crate::spdx3_to_spdx2::nodes::{by_key, is_blank, key};
use bomsmith_fmt_spdx3::{self as spdx3, Model};
use bomsmith_model::graph::{Graph, Iri, RDF_TYPE, Term};
use bomsmith_model::json::Json;
use bomsmith_model::vocabulary::iri;

pub(super) type Names = HashMap<Term, Term>;

const RING_ROUNDS: usize = 65;
const COPIED_NODES: usize = 16;
const BYTES_OF_A_NODE: usize = 1024;

fn renamed<'n>(names: &'n Names, term: &'n Term) -> &'n Term {
    match term {
        Term::Literal { .. } => term,
        _ => names.get(term).unwrap_or(term),
    }
}

fn labeled<'n>(labels: &'n Names, term: &'n Term) -> &'n Term {
    if is_blank(term) {
        renamed(labels, term)
    } else {
        term
    }
}

fn triples(graph: &Graph) -> impl Iterator<Item = (&Term, &Iri, &Term)> {
    graph.nodes.iter().flat_map(|(subject, properties)| {
        properties.iter().flat_map(move |(property, objects)| {
            objects
                .iter()
                .map(move |object| (subject, property, object))
        })
    })
}

pub(super) fn with_names(graph: &Graph, names: &Names) -> Graph {
    graph.map_terms(|term| renamed(names, term).clone())
}

pub(super) fn with_labels(graph: &Graph, labels: &Names) -> Graph {
    graph.map_terms(|term| labeled(labels, term).clone())
}

pub(super) type PropertiesOf<'g> = HashMap<&'g Term, Vec<(&'g Iri, &'g Term)>>;

pub(super) fn properties_of<'g>(graph: &'g Graph, names: Option<&'g Names>) -> PropertiesOf<'g> {
    let renamed = |term| names.map_or(term, |names| renamed(names, term));
    let mut properties = PropertiesOf::new();
    for (subject, of_subject) in &graph.nodes {
        let values = of_subject.iter().flat_map(|(property, objects)| {
            objects
                .iter()
                .map(move |object| (property, renamed(object)))
        });
        properties
            .entry(renamed(subject))
            .or_default()
            .extend(values);
    }
    properties
}

fn described_value(property: &str, object: &Term) -> String {
    let property = ("property", property.into());
    let object = match object {
        Term::Iri(iri) => Json::object([property, ("iri", (&**iri).into())]),
        Term::Blank(label) => Json::object([property, ("label", (&**label).into())]),
        Term::Literal { text, datatype } => Json::object([
            property,
            ("text", (&**text).into()),
            ("datatype", (&**datatype).into()),
        ]),
    };
    canonical::text(&object)
}

fn label(values: Vec<String>) -> Term {
    let digest = canonical::sha256(canonical::array(values).as_bytes());
    Term::Blank(format!("b{}", &digest[..32]).into())
}

struct BlankNodes<'g> {
    values_first: Vec<&'g Term>,
    of_or_above_a_ring: Vec<&'g Term>,
}

fn blank_nodes<'g>(properties: &PropertiesOf<'g>) -> BlankNodes<'g> {
    let mut holders: HashMap<&Term, Vec<&Term>> = HashMap::new();
    let mut open_values: HashMap<&Term, usize> = HashMap::new();
    for (node, values) in properties {
        for (_, object) in values.iter().filter(|(_, object)| is_blank(object)) {
            open_values.entry(object).or_default();
            if is_blank(node) {
                holders.entry(object).or_default().push(node);
                *open_values.entry(node).or_default() += 1;
            }
        }
        if is_blank(node) {
            open_values.entry(node).or_default();
        }
    }
    let has_no_open_value = |(node, count): (&&'g Term, &usize)| (*count == 0).then_some(*node);
    let mut order: Vec<&Term> = open_values.iter().filter_map(has_no_open_value).collect();
    let mut next = 0;
    while let Some(node) = order.get(next) {
        for holder in holders.remove(node).into_iter().flatten() {
            let count = open_values.entry(holder).or_default();
            *count -= 1;
            if *count == 0 {
                order.push(holder);
            }
        }
        next += 1;
    }
    open_values.retain(|_, count| *count > 0);
    BlankNodes {
        values_first: order,
        of_or_above_a_ring: open_values.into_keys().collect(),
    }
}

fn content_labels(properties: &PropertiesOf) -> Names {
    let values_of = |node: &Term| properties.get(node).into_iter().flatten();
    let nodes = blank_nodes(properties);
    let mut labels = Names::new();
    for node in nodes.values_first {
        let texts = values_of(node).map(|(p, object)| described_value(p, renamed(&labels, object)));
        let label = label(texts.collect());
        labels.insert(node.clone(), label);
    }
    let without_label = nodes.of_or_above_a_ring.into_iter().map(|node| {
        let (open, others): (Vec<_>, Vec<_>) = values_of(node)
            .partition(|(_, object)| is_blank(object) && !labels.contains_key(*object));
        let others = others.into_iter();
        let texts = others.map(|(p, object)| described_value(p, renamed(&labels, object)));
        (node, texts.collect::<Vec<_>>(), open)
    });
    let without_label: Vec<_> = without_label.collect();
    let first = without_label.iter();
    labels.extend(first.map(|(node, ..)| ((*node).clone(), Term::Blank("b".into()))));
    for _ in 0..RING_ROUNDS {
        let next = without_label.iter().map(|(node, texts, open)| {
            let open = open.iter();
            let open = open.map(|(p, object)| described_value(p, renamed(&labels, object)));
            let label = label(texts.iter().cloned().chain(open).collect());
            ((*node).clone(), label)
        });
        let next: Vec<(Term, Term)> = next.collect();
        labels.extend(next);
    }
    labels
}

pub(super) fn labels_of(graph: &Graph) -> Names {
    content_labels(&properties_of(graph, None))
}

pub fn with_content_labels(graph: &Graph) -> Graph {
    with_labels(graph, &labels_of(graph))
}

const IDENTIFYING_PROPERTIES: [&str; 8] = [
    "name",
    "from",
    "relationshipType",
    "to",
    "subject",
    "annotationType",
    "statement",
    "simplelicensing_licenseExpression",
];

fn named_nodes(graph: &Graph) -> Vec<&Term> {
    let mut nodes: Vec<&Term> = graph.nodes.keys().filter(|node| !is_blank(node)).collect();
    nodes.sort_by(|a, b| by_key(a, b));
    nodes
}

fn match_nodes(known: &Names, input: &Graph, back: &Graph) -> Names {
    let (of_input, of_back) = (named_nodes(input), named_nodes(back));
    let in_back: HashSet<&Term> = of_back.iter().copied().collect();
    let mut names = Names::new();
    for node in &of_input {
        let name = known.get(node).unwrap_or(node);
        if in_back.contains(name) {
            names.insert((*node).clone(), name.clone());
        }
    }
    let identifying: HashSet<Iri> = IDENTIFYING_PROPERTIES
        .into_iter()
        .map(iri)
        .chain([RDF_TYPE.into()])
        .collect();
    let content = |properties: &PropertiesOf, labels: &Names, node: &Term, is_all: bool| {
        let values = properties.get(node).into_iter().flatten();
        let values = values.filter(|(property, _)| is_all || identifying.contains(*property));
        let mut values: Vec<String> = values
            .map(|(property, object)| format!("{property}\u{1f}{}", key(renamed(labels, object))))
            .collect();
        values.sort_unstable();
        values
    };
    let back_properties = properties_of(back, None);
    let back_labels = content_labels(&back_properties);
    let mut labels_with_names = None;
    let mut names_at_last_search = [None; 2];
    for is_all in [true, true, false, true, false, false] {
        if names.len() == of_input.len() || names.len() == of_back.len() {
            break;
        }
        let last = names_at_last_search[usize::from(is_all)].replace(names.len());
        if last == Some(names.len()) {
            continue;
        }
        let found = {
            let properties = properties_of(input, Some(&names));
            let labels = labels_with_names.get_or_insert_with(|| content_labels(&properties));
            let taken: HashSet<&Term> = names.values().collect();
            let mut free: HashMap<Vec<String>, Vec<&Term>> = HashMap::new();
            for node in of_back.iter().rev().filter(|node| !taken.contains(*node)) {
                let content = content(&back_properties, &back_labels, node, is_all);
                free.entry(content).or_default().push(node);
            }
            let open = of_input.iter().filter(|node| !names.contains_key(*node));
            let pairs = open.filter_map(|node| {
                let same = free.get_mut(&content(&properties, labels, node, is_all))?;
                Some(((*node).clone(), same.pop()?.clone()))
            });
            pairs.collect::<Vec<_>>()
        };
        if !found.is_empty() {
            labels_with_names = None;
        }
        names.extend(found);
    }
    let kept_apart = names_of_displaced_nodes(&names, &of_back);
    names.extend(kept_apart);
    names.retain(|node, name| node != name);
    names
}

/// A node of `back` can have the name of an input node that is paired with another node. It takes a free name, so that the two do not become one node and hide a loss.
fn names_of_displaced_nodes(names: &Names, of_back: &[&Term]) -> Names {
    let taken: HashSet<&Term> = names.values().collect();
    let displaced = of_back.iter().filter(|node| !taken.contains(*node));
    let with_free_name = displaced.filter_map(|node| {
        let chain = std::iter::successors(names.get(*node), |name| names.get(*name));
        let free = chain.take(names.len()).last()?;
        (!names.contains_key(free)).then(|| (free.clone(), (*node).clone()))
    });
    with_free_name.collect()
}

type ElementAndInfo<'g> = (&'g Term, &'g Term);

fn creation_infos(graph: &Graph) -> impl Iterator<Item = ElementAndInfo<'_>> {
    let creation_info = iri("creationInfo");
    triples(graph)
        .filter(move |(_, property, info)| **property == creation_info && is_blank(info))
        .map(|(element, _, info)| (element, info))
}

fn match_creation_infos(of_input: &[ElementAndInfo], of_back: &HashSet<ElementAndInfo>) -> Names {
    let info_of: HashMap<&Term, &Term> = of_input.iter().copied().collect();
    let in_input: HashSet<&Term> = of_input.iter().map(|(_, info)| *info).collect();
    let in_back: HashSet<&Term> = of_back.iter().map(|(_, info)| *info).collect();
    let mut count: HashMap<(&Term, &Term), usize> = HashMap::new();
    for (element, info) in of_back.iter().filter(|(_, info)| !in_input.contains(info)) {
        if let Some(original) = info_of.get(element).filter(|info| !in_back.contains(*info)) {
            *count.entry((info, original)).or_default() += 1;
        }
    }
    let mut pairs: Vec<_> = count.into_iter().collect();
    pairs.sort_by_key(|(pair, count)| (Reverse(*count), *pair));
    let (mut names, mut taken) = (Names::new(), HashSet::new());
    for ((info, original), _) in pairs {
        if !names.contains_key(info) && taken.insert(original) {
            names.insert(info.clone(), original.clone());
        }
    }
    names
}

pub(super) type Renamed = BTreeSet<(String, String)>;

fn term(id: &str) -> Term {
    match id.strip_prefix("_:") {
        Some(label) => Term::Blank(label.into()),
        None => Term::Iri(id.into()),
    }
}

pub(super) fn originals(renamed: &Renamed) -> Names {
    let pairs = renamed.iter();
    pairs
        .map(|(original, converted)| (term(converted), term(original)))
        .collect()
}

pub(super) fn align_nodes(
    known: &Names,
    input: &Graph,
    labeled_input: &Graph,
    back: Graph,
) -> (Renamed, Graph) {
    let names = match_nodes(known, input, &back);
    let pair = |(original, converted): (&Term, &Term)| {
        (key(original).into_owned(), key(converted).into_owned())
    };
    let mut renamed: Renamed = names.iter().map(pair).collect();
    let originals = originals(&renamed);
    let labels = content_labels(&properties_of(&back, Some(&originals)));
    let of_input: Vec<_> = creation_infos(labeled_input).collect();
    let of_back = creation_infos(&back).map(|(element, info)| {
        let original = |term| labeled(&labels, self::renamed(&originals, term));
        (original(element), original(info))
    });
    let creation_infos = match_creation_infos(&of_input, &of_back.collect());
    renamed.extend(
        creation_infos
            .iter()
            .map(|(b, original)| pair((original, b))),
    );
    let aligned = back.map_terms(|term| {
        let original = labeled(&labels, self::renamed(&originals, term));
        labeled(&creation_infos, original).clone()
    });
    (renamed, aligned)
}

pub(super) fn has_ring(graph: &Graph) -> bool {
    let nodes = blank_nodes(&properties_of(graph, None));
    !nodes.of_or_above_a_ring.is_empty()
}

fn copied_sizes(graph: &Graph) -> HashMap<&Term, usize> {
    let types: HashSet<&Term> = triples(graph)
        .filter(|(_, property, _)| ***property == *RDF_TYPE)
        .map(|(_, _, class)| class)
        .collect();
    let creation_info = Term::Iri(iri("CreationInfo"));
    let mut open = properties_of(graph, None);
    open.retain(|node, properties| {
        let is_creation_info = properties
            .iter()
            .any(|(property, class)| ***property == *RDF_TYPE && **class == creation_info);
        is_blank(node) && !types.contains(node) && !is_creation_info
    });
    let candidates: HashSet<&Term> = open.keys().copied().collect();
    let mut sizes: HashMap<&Term, usize> = HashMap::new();
    for _ in 0..COPIED_NODES {
        let size = |properties: &Vec<(&Iri, &Term)>| -> Option<usize> {
            let (mut bytes, mut size) = (0, 1);
            for (_, object) in properties {
                match object {
                    Term::Blank(_) if candidates.contains(object) => size += sizes.get(object)?,
                    Term::Blank(_) => {}
                    Term::Iri(text) | Term::Literal { text, .. } => bytes += text.len(),
                }
            }
            Some(size + bytes / BYTES_OF_A_NODE)
        };
        let sized = open
            .iter()
            .filter_map(|(node, ps)| Some((*node, size(ps)?)));
        let sized: Vec<(&Term, usize)> = sized.collect();
        let mut has_new = false;
        for (node, size) in sized {
            open.remove(node);
            if size <= COPIED_NODES {
                sizes.insert(node, size);
                has_new = true;
            }
        }
        if !has_new {
            break;
        }
    }
    sizes
}

struct Copier<'g> {
    graph: &'g Graph,
    sizes: HashMap<&'g Term, usize>,
    copies: usize,
    out: Graph,
}

impl<'g> Copier<'g> {
    fn place(&mut self, subject: &Term, property: &Iri, object: &'g Term) {
        if !(is_blank(object) && self.sizes.contains_key(object)) {
            self.out.insert(subject, property, object.clone());
            return;
        }
        let copy = Term::Blank(format!("c{}", self.copies).into());
        self.copies += 1;
        self.out.insert(subject, property, copy.clone());
        let graph = self.graph;
        for (property, objects) in graph.nodes.get(object).into_iter().flatten() {
            objects
                .iter()
                .for_each(|object| self.place(&copy, property, object));
        }
    }
}

fn with_copies(graph: &Graph) -> Graph {
    let objects = triples(graph).map(|(_, _, object)| object);
    let held: HashSet<&Term> = objects.filter(|object| is_blank(object)).collect();
    let mut copier = Copier {
        graph,
        sizes: copied_sizes(graph),
        copies: 0,
        out: Graph::default(),
    };
    for (subject, property, object) in triples(graph) {
        let is_copied = |node| copier.sizes.contains_key(node) && held.contains(node);
        if !(is_blank(subject) && is_copied(subject)) {
            copier.place(subject, property, object);
        }
    }
    copier.out
}

/// `names` has the original of each converted node.
pub(super) fn written_form(model: &Model, names: Names, graph: &Graph) -> Json {
    let (of_labels, of_iris): (Names, Names) =
        names.into_iter().partition(|(node, _)| is_blank(node));
    let labeled = with_content_labels(&with_names(graph, &of_iris));
    written_form_of_labeled(model, &with_names(&labeled, &of_labels))
}

pub(super) fn written_form_of_labeled(model: &Model, labeled: &Graph) -> Json {
    model.write(&with_copies(labeled))
}

fn without_datatypes(graph: &Graph) -> Graph {
    let none: Iri = "".into();
    with_content_labels(&graph.map_terms(|term| match term {
        Term::Literal { text, .. } => Term::Literal {
            text: text.clone(),
            datatype: none.clone(),
        },
        _ => term.clone(),
    }))
}

/// Whether the reader accepts the written form, and each link is still a link.
pub(super) fn reads_back(model: &Model, written: &Json, graph: &Graph) -> bool {
    let read = spdx3::read(&model.context, written.to_string().as_bytes());
    read.is_ok_and(|read| {
        let (read, graph) = (without_datatypes(&read), without_datatypes(graph));
        triples(&read).eq(triples(&graph))
    })
}
