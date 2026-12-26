use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

use crate::graph::{Graph, Iri, RDF_TYPE, Term};
use crate::vocabulary::iri;

pub(crate) fn key(term: &Term) -> Cow<'_, str> {
    match term {
        Term::Iri(iri) => Cow::Borrowed(iri),
        Term::Blank(label) => Cow::Owned(format!("_:{label}")),
        Term::Literal { text, .. } => Cow::Borrowed(text),
    }
}

pub(crate) fn by_key(a: &Term, b: &Term) -> Ordering {
    key(a).cmp(&key(b)).then_with(|| a.cmp(b))
}

pub(crate) fn literal(term: &Term) -> Option<&str> {
    match term {
        Term::Literal { text, .. } => Some(text),
        _ => None,
    }
}

pub(crate) fn is_blank(term: &Term) -> bool {
    matches!(term, Term::Blank(_))
}

pub(crate) fn sorted<T: Ord>(items: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut items: Vec<T> = items.into_iter().collect();
    items.sort();
    items.dedup();
    items
}

#[derive(Debug)]
pub(crate) struct Node {
    pub subject: Term,
    pub properties: BTreeMap<Iri, Vec<Term>>,
}

impl Node {
    pub fn values(&self, property: &str) -> &[Term] {
        self.properties
            .get(&iri(property))
            .map_or(&[], Vec::as_slice)
    }

    pub fn first(&self, property: &str) -> Option<&Term> {
        self.values(property).first()
    }

    pub fn only(&self, property: &str) -> Option<&Term> {
        match self.values(property) {
            [value] => Some(value),
            _ => None,
        }
    }

    pub fn first_literal(&self, property: &str) -> Option<&Term> {
        self.values(property)
            .iter()
            .find(|value| literal(value).is_some())
    }

    pub fn text(&self, property: &str) -> Option<&str> {
        self.first_literal(property).and_then(literal)
    }

    pub fn texts(&self, property: &str) -> Vec<&str> {
        sorted(self.values(property).iter().filter_map(literal))
    }

    pub fn has(&self, property: &str, value: &str) -> bool {
        self.values(property).contains(&Term::Iri(iri(value)))
    }

    pub fn classes(&self) -> impl Iterator<Item = &Iri> {
        let values = self.properties.get(RDF_TYPE).map_or(&[][..], Vec::as_slice);
        values.iter().filter_map(|value| match value {
            Term::Iri(iri) => Some(iri),
            _ => None,
        })
    }

    pub fn is_a(&self, classes: &[&str]) -> bool {
        self.classes()
            .any(|class| classes.iter().any(|name| iri(name) == *class))
    }

    pub fn has_only(&self, allowed: &[&str]) -> bool {
        self.properties.keys().all(|property| {
            &**property == RDF_TYPE || allowed.iter().any(|name| iri(name) == *property)
        })
    }

    pub fn objects(&self) -> impl Iterator<Item = (&Iri, &Term)> {
        self.properties
            .iter()
            .flat_map(|(property, values)| values.iter().map(move |value| (property, value)))
    }
}

fn escaped(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('\u{1f}', "\\u")
        .replace('\n', "\\n")
}

/// The class of each blank node. A round gives each blank node a text of its class, its properties, and the triples that
/// name it, and numbers the classes in the order of these texts. No label of the input is in a text.
fn blank_classes(graph: &Graph, place_of: &HashMap<&Term, usize>) -> Vec<usize> {
    enum End {
        Blank(usize),
        Text(String),
    }
    let end = |term: &Term| match term {
        Term::Iri(iri) => End::Text(format!("I\u{1f}{}\u{1f}\u{1f}", escaped(iri))),
        Term::Literal { text, datatype } => End::Text(format!(
            "L\u{1f}{}\u{1f}{}\u{1f}",
            escaped(text),
            escaped(datatype)
        )),
        Term::Blank(_) => End::Blank(place_of.get(term).copied().unwrap_or_default()),
    };
    let count = place_of.len();
    let mut outgoing: Vec<Vec<(String, End)>> = (0..count).map(|_| Vec::new()).collect();
    let mut incoming: Vec<Vec<(End, String)>> = (0..count).map(|_| Vec::new()).collect();
    for (subject, properties) in &graph.nodes {
        for (property, object) in properties
            .iter()
            .flat_map(|(p, objects)| objects.iter().map(move |o| (p, o)))
        {
            if let Some(place) = place_of.get(subject) {
                outgoing[*place].push((escaped(property), end(object)));
            }
            if let Some(place) = place_of.get(object) {
                incoming[*place].push((end(subject), escaped(property)));
            }
        }
    }
    let width = count.to_string().len();
    let mut classes = vec![0; count];
    let mut class_count = 0;
    for _ in 0..=count {
        let text = |end: &End| match end {
            End::Blank(place) => format!("B{:0width$}", classes[*place]),
            End::Text(text) => text.clone(),
        };
        let signature = |place: usize| {
            let mut properties: Vec<String> = outgoing[place]
                .iter()
                .map(|(p, o)| format!(">{p}\u{1f}{}", text(o)))
                .collect();
            properties.sort();
            let mut names: Vec<String> = incoming[place]
                .iter()
                .map(|(s, p)| format!("<{}\u{1f}{p}", text(s)))
                .collect();
            names.sort();
            let class = format!("{:0width$}", classes[place]);
            std::iter::once(class)
                .chain(properties)
                .chain(names)
                .collect::<Vec<_>>()
                .join("\n")
        };
        let signatures: Vec<String> = (0..count).map(signature).collect();
        let in_order = sorted(&signatures);
        let next = signatures
            .iter()
            .map(|signature| in_order.binary_search(&signature).unwrap_or_default())
            .collect();
        let next_count = in_order.len();
        classes = next;
        if next_count == class_count {
            break;
        }
        class_count = next_count;
    }
    classes
}

pub(crate) fn relabeled(graph: &Graph) -> Vec<Node> {
    let terms = graph
        .nodes
        .keys()
        .chain(graph.objects().map(|(_, object)| object));
    let blanks = sorted(terms.filter(|term| is_blank(term)));
    let place_of: HashMap<&Term, usize> = blanks
        .iter()
        .enumerate()
        .map(|(place, blank)| (*blank, place))
        .collect();
    let classes = blank_classes(graph, &place_of);
    let width = blanks.len().to_string().len();
    let mut sizes: HashMap<usize, usize> = HashMap::new();
    let labels: Vec<Term> = classes
        .iter()
        .map(|class| {
            let size = sizes.entry(*class).or_default();
            *size += 1;
            Term::Blank(format!("c{class:0width$}.{:0width$}", *size - 1).into())
        })
        .collect();
    let new = |term: &Term| {
        place_of
            .get(term)
            .map_or_else(|| term.clone(), |place| labels[*place].clone())
    };
    nodes_with(graph, new)
}

/// The nodes in the order of their names, with the labels of the graph.
pub(crate) fn in_order(graph: &Graph) -> Vec<Node> {
    nodes_with(graph, Term::clone)
}

fn nodes_with(graph: &Graph, new: impl Fn(&Term) -> Term) -> Vec<Node> {
    let mut nodes: Vec<Node> = graph
        .nodes
        .iter()
        .map(|(subject, properties)| Node {
            subject: new(subject),
            properties: properties
                .iter()
                .map(|(property, objects)| {
                    let mut objects: Vec<Term> = objects.iter().map(&new).collect();
                    objects.sort_by(by_key);
                    (property.clone(), objects)
                })
                .collect(),
        })
        .collect();
    nodes.sort_by(|a, b| by_key(&a.subject, &b.subject));
    nodes
}
