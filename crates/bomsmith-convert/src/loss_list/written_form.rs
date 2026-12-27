//! The section "SPDX 3 documents" of `docs/loss-list.md`.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, HashSet};

use super::canonical;
use crate::spdx3_to_spdx2::nodes::{by_key, is_blank, key};
use bomsmith_fmt_spdx3::{self as spdx3, Model};
use bomsmith_model::graph::{Graph, Iri, RDF_TYPE, Term};
use bomsmith_model::json::{DEPTH, Json};
use bomsmith_model::vocabulary::iri;

pub(super) type Names = HashMap<Term, Term>;

const COPIED_NODES: usize = 16;
const BYTES_OF_A_NODE: usize = 1024;

fn renamed<'n>(names: &'n Names, term: &'n Term) -> &'n Term {
    match term {
        Term::Literal { .. } => term,
        _ => names.get(term).unwrap_or(term),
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

pub(super) type PropertiesOf<'g> = HashMap<&'g Term, Vec<(&'g Iri, &'g Term)>>;

pub(super) fn properties_of<'g>(graph: &'g Graph, names: Option<&'g Names>) -> PropertiesOf<'g> {
    let renamed = |term| names.map_or(term, |names| renamed(names, term));
    let mut properties = PropertiesOf::new();
    for (subject, property, object) in triples(graph) {
        let of_subject = properties.entry(renamed(subject)).or_default();
        of_subject.push((property, renamed(object)));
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

fn content_labels(properties: &PropertiesOf) -> Names {
    let mut labels = Names::new();
    let mut holders = Vec::new();
    let objects = properties.values().flatten().map(|(_, object)| *object);
    let blanks = objects.chain(properties.keys().copied());
    let blanks: HashSet<&Term> = blanks.filter(|term| is_blank(term)).collect();
    for blank in blanks {
        let of_blank = properties.get(blank).map_or(&[][..], Vec::as_slice);
        let (inner, others): (Vec<_>, Vec<_>) =
            of_blank.iter().partition(|(_, object)| is_blank(object));
        let texts = others.iter().map(|(p, object)| described_value(p, object));
        let texts: Vec<String> = texts.collect();
        if inner.is_empty() {
            labels.insert(blank.clone(), label(texts));
        } else {
            labels.insert(blank.clone(), Term::Blank("b".into()));
            holders.push((blank, texts, inner));
        }
    }
    for _ in 0..=DEPTH {
        let next: Vec<(&Term, Term)> = holders
            .iter()
            .map(|(blank, texts, inner)| {
                let inner = inner
                    .iter()
                    .map(|(p, o)| described_value(p, renamed(&labels, o)));
                (*blank, label(texts.iter().cloned().chain(inner).collect()))
            })
            .collect();
        if next
            .iter()
            .all(|(blank, label)| labels.get(blank) == Some(label))
        {
            break;
        }
        labels.extend(
            next.into_iter()
                .map(|(blank, label)| (blank.clone(), label)),
        );
    }
    labels
}

pub(super) fn labels_of(graph: &Graph) -> Names {
    content_labels(&properties_of(graph, None))
}

pub fn with_content_labels(graph: &Graph) -> Graph {
    with_names(graph, &labels_of(graph))
}

const IDENTIFYING_PROPERTIES: [&str; 7] = [
    "name",
    "from",
    "relationshipType",
    "to",
    "subject",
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
    for is_all in [true, true, false, true, false, false] {
        if names.len() == of_input.len() || names.len() == of_back.len() {
            break;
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
    names.retain(|node, name| node != name);
    names
}

fn creation_infos(graph: &Graph) -> Vec<(&Term, &Term)> {
    let creation_info = iri("creationInfo");
    triples(graph)
        .filter(|(_, property, info)| **property == creation_info && is_blank(info))
        .map(|(element, _, info)| (element, info))
        .collect()
}

fn match_creation_infos(input: &Graph, back: &Graph) -> Names {
    let (of_input, of_back) = (creation_infos(input), creation_infos(back));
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
    let back = with_content_labels(&with_names(&back, &originals(&renamed)));
    let creation_infos = match_creation_infos(labeled_input, &back);
    renamed.extend(
        creation_infos
            .iter()
            .map(|(b, original)| pair((original, b))),
    );
    (renamed, with_names(&back, &creation_infos))
}

pub(super) fn are_labels_exact(graph: &Graph) -> bool {
    let mut open: HashMap<&Term, Vec<&Term>> = HashMap::new();
    for (subject, _, object) in triples(graph).filter(|(subject, ..)| is_blank(subject)) {
        open.entry(subject).or_default().push(object);
    }
    for _ in 0..DEPTH {
        let is_done = |objects: &Vec<&Term>| !objects.iter().any(|o| open.contains_key(o));
        let done = open.iter().filter(|(_, objects)| is_done(objects));
        let done: Vec<&Term> = done.map(|(node, _)| *node).collect();
        if done.is_empty() {
            break;
        }
        for node in done {
            open.remove(node);
        }
    }
    open.is_empty()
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
        if !self.sizes.contains_key(object) {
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
    let held: HashSet<&Term> = triples(graph).map(|(_, _, object)| object).collect();
    let mut copier = Copier {
        graph,
        sizes: copied_sizes(graph),
        copies: 0,
        out: Graph::default(),
    };
    for (subject, property, object) in triples(graph) {
        if !(copier.sizes.contains_key(subject) && held.contains(subject)) {
            copier.place(subject, property, object);
        }
    }
    copier.out
}

/// `names` has the original of each converted node.
pub(super) fn written_form(model: &Model, names: Names, graph: &Graph) -> Result<Json, String> {
    let (of_labels, of_iris): (Names, Names) =
        names.into_iter().partition(|(node, _)| is_blank(node));
    let labeled = with_content_labels(&with_names(graph, &of_iris));
    written_form_of_labeled(model, &with_names(&labeled, &of_labels))
}

pub(super) fn written_form_of_labeled(model: &Model, labeled: &Graph) -> Result<Json, String> {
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
