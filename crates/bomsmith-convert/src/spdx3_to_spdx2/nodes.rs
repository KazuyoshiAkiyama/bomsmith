use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

pub(crate) use bomsmith_model::graph::key;
use bomsmith_model::graph::{Graph, Iri, RDF_TYPE, Term};
use bomsmith_model::small_map::SmallMap;
use bomsmith_model::vocabulary::iri;

pub(crate) fn by_key(a: &Term, b: &Term) -> Ordering {
    match (a, b) {
        (Term::Blank(a), Term::Blank(b)) => a.cmp(b),
        _ => key(a).cmp(&key(b)).then_with(|| a.cmp(b)),
    }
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
    pub(crate) subject: Term,
    pub(crate) properties: SmallMap<Iri, Vec<Term>>,
}

impl Node {
    pub(crate) fn values(&self, property: &str) -> &[Term] {
        self.properties
            .get(&iri(property))
            .map_or(&[], Vec::as_slice)
    }

    pub(crate) fn first(&self, property: &str) -> Option<&Term> {
        self.values(property).first()
    }

    pub(crate) fn only(&self, property: &str) -> Option<&Term> {
        match self.values(property) {
            [value] => Some(value),
            _ => None,
        }
    }

    pub(crate) fn first_literal(&self, property: &str) -> Option<&Term> {
        self.values(property)
            .iter()
            .find(|value| literal(value).is_some())
    }

    pub(crate) fn text(&self, property: &str) -> Option<&str> {
        self.first_literal(property).and_then(literal)
    }

    pub(crate) fn texts(&self, property: &str) -> Vec<&str> {
        sorted(self.values(property).iter().filter_map(literal))
    }

    pub(crate) fn has(&self, property: &str, value: &str) -> bool {
        self.values(property).contains(&Term::Iri(iri(value)))
    }

    pub(crate) fn classes(&self) -> impl Iterator<Item = &Iri> {
        let values = self.properties.get(RDF_TYPE).map_or(&[][..], Vec::as_slice);
        values.iter().filter_map(|value| match value {
            Term::Iri(iri) => Some(iri),
            _ => None,
        })
    }

    pub(crate) fn is_a(&self, classes: &[&str]) -> bool {
        self.classes()
            .any(|class| classes.iter().any(|name| is_iri_of(class, name)))
    }

    pub(crate) fn has_only(&self, allowed: &[&str]) -> bool {
        self.properties.keys().all(|property| {
            &**property == RDF_TYPE || allowed.iter().any(|name| is_iri_of(property, name))
        })
    }

    pub(crate) fn objects(&self) -> impl Iterator<Item = (&Iri, &Term)> {
        self.properties
            .iter()
            .flat_map(|(property, values)| values.iter().map(move |value| (property, value)))
    }
}

/// A test of the end of the text first, because `iri` hashes the name.
fn is_iri_of(text: &Iri, name: &str) -> bool {
    text.ends_with(name.rsplit('_').next().unwrap_or(name)) && *text == iri(name)
}

fn escaped(text: &str) -> Cow<'_, str> {
    if !text.contains(['\\', '\u{1f}', '\n']) {
        return Cow::Borrowed(text);
    }
    let text = text.replace('\\', "\\\\").replace('\u{1f}', "\\u");
    Cow::Owned(text.replace('\n', "\\n"))
}

enum End {
    Blank(usize),
    Text(String),
}

struct Triples {
    outgoing: Vec<Vec<(String, End)>>,
    incoming: Vec<Vec<(End, String)>>,
}

impl Triples {
    fn new(graph: &Graph, place_of: &HashMap<&Term, usize>) -> Triples {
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
        let mut triples = Triples {
            outgoing: (0..count).map(|_| Vec::new()).collect(),
            incoming: (0..count).map(|_| Vec::new()).collect(),
        };
        for (subject, properties) in &graph.nodes {
            for (property, object) in properties
                .iter()
                .flat_map(|(p, objects)| objects.iter().map(move |o| (p, o)))
            {
                if let Some(place) = place_of.get(subject) {
                    triples.outgoing[*place].push((escaped(property).into_owned(), end(object)));
                }
                if let Some(place) = place_of.get(object) {
                    triples.incoming[*place].push((end(subject), escaped(property).into_owned()));
                }
            }
        }
        triples
    }

    fn signature(&self, place: usize, classes: &BlankClasses) -> String {
        let width = classes.class_of.len().to_string().len();
        let text = |end: &End| match end {
            End::Blank(place) => format!("B{:0width$}", classes.nodes_before(*place)),
            End::Text(text) => text.clone(),
        };
        let properties = self.outgoing[place].iter();
        let mut properties: Vec<String> = properties
            .map(|(p, o)| format!(">{p}\u{1f}{}", text(o)))
            .collect();
        properties.sort();
        let names = self.incoming[place].iter();
        let mut names: Vec<String> = names
            .map(|(s, p)| format!("<{}\u{1f}{p}", text(s)))
            .collect();
        names.sort();
        properties.append(&mut names);
        properties.join("\n")
    }
}

struct BlankClasses {
    class_of: Vec<usize>,
    place_in_class: Vec<usize>,
    members: Vec<Vec<usize>>,
    nodes_before_class: Vec<usize>,
}

struct Split {
    class: usize,
    parts_before_staying: Vec<Vec<usize>>,
    parts_after_staying: Vec<Vec<usize>>,
}

struct Moved {
    node: usize,
    old_class: usize,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct MovedNeighbor<'t> {
    is_object: bool,
    property: &'t str,
    old_class: usize,
    new_class: usize,
}

type Changes<'t> = BTreeMap<usize, Vec<MovedNeighbor<'t>>>;

impl BlankClasses {
    fn nodes_before(&self, place: usize) -> usize {
        self.nodes_before_class[self.class_of[place]]
    }

    fn changes<'t>(&self, triples: &'t Triples, moved: &[Moved]) -> Changes<'t> {
        let mut changes = Changes::new();
        for Moved { node, old_class } in moved {
            let new_class = self.class_of[*node];
            let mut add = |end: &End, is_object: bool, property: &'t str| {
                if let End::Blank(neighbor) = end
                    && self.members[self.class_of[*neighbor]].len() > 1
                {
                    let of_neighbor = changes.entry(*neighbor).or_default();
                    of_neighbor.push(MovedNeighbor {
                        is_object,
                        property,
                        old_class: *old_class,
                        new_class,
                    });
                }
            };
            for (property, object) in &triples.outgoing[*node] {
                add(object, false, property);
            }
            for (subject, property) in &triples.incoming[*node] {
                add(subject, true, property);
            }
        }
        changes.values_mut().for_each(|rows| rows.sort_unstable());
        changes
    }

    fn split_all(&mut self, triples: &Triples, changes: Option<&Changes>) -> Vec<Moved> {
        let nodes: Vec<usize> = match changes {
            Some(changes) => changes.keys().copied().collect(),
            None => (0..self.class_of.len()).collect(),
        };
        let mut nodes_of_class: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for node in nodes {
            let class = self.class_of[node];
            nodes_of_class.entry(class).or_default().push(node);
        }
        let still_have_equal_signatures = |class: usize, nodes: &[usize]| {
            let is_whole_class = nodes.len() == self.members[class].len();
            let have_equal_changes = |changes: &Changes| {
                let mut pairs = nodes.windows(2);
                pairs.all(|pair| changes.get(&pair[0]) == changes.get(&pair[1]))
            };
            is_whole_class && changes.is_some_and(have_equal_changes)
        };
        let splits: Vec<Split> = nodes_of_class
            .iter()
            .filter(|(class, _)| self.members[**class].len() > 1)
            .filter(|(class, nodes)| !still_have_equal_signatures(**class, nodes))
            .map(|(class, nodes)| self.split(triples, *class, nodes))
            .collect();
        splits.iter().for_each(|split| self.apply(split));
        let moved = splits.into_iter().flat_map(|split| {
            let parts = [split.parts_before_staying, split.parts_after_staying];
            let nodes = parts.into_iter().flatten().flatten();
            nodes.map(move |node| Moved {
                node,
                old_class: split.class,
            })
        });
        moved.collect()
    }

    fn split(&self, triples: &Triples, class: usize, compared: &[usize]) -> Split {
        let mut parts: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for place in compared {
            let part = parts.entry(triples.signature(*place, self)).or_default();
            part.push(*place);
        }
        let not_compared = |member: &&usize| compared.binary_search(member).is_err();
        let staying = match self.members[class].iter().find(not_compared) {
            Some(member) => triples.signature(*member, self),
            None => parts
                .iter()
                .max_by_key(|(_, part)| part.len())
                .map(|(signature, _)| signature.clone())
                .unwrap_or_default(),
        };
        parts.remove(&staying);
        let after = parts.split_off(&staying);
        Split {
            class,
            parts_before_staying: parts.into_values().collect(),
            parts_after_staying: after.into_values().collect(),
        }
    }

    fn apply(&mut self, split: &Split) {
        let mut nodes_before = self.nodes_before_class[split.class];
        for part in &split.parts_before_staying {
            self.move_to_new_class(part, nodes_before);
            nodes_before += part.len();
        }
        self.nodes_before_class[split.class] = nodes_before;
        let leaving: usize = split.parts_after_staying.iter().map(Vec::len).sum();
        nodes_before += self.members[split.class].len() - leaving;
        for part in &split.parts_after_staying {
            self.move_to_new_class(part, nodes_before);
            nodes_before += part.len();
        }
    }

    fn move_to_new_class(&mut self, part: &[usize], nodes_before: usize) {
        for (new_place, node) in part.iter().enumerate() {
            let old_place = self.place_in_class[*node];
            let old_members = &mut self.members[self.class_of[*node]];
            old_members.swap_remove(old_place);
            if let Some(swapped) = old_members.get(old_place) {
                self.place_in_class[*swapped] = old_place;
            }
            self.class_of[*node] = self.members.len();
            self.place_in_class[*node] = new_place;
        }
        self.members.push(part.to_vec());
        self.nodes_before_class.push(nodes_before);
    }
}

fn blank_classes(graph: &Graph, place_of: &HashMap<&Term, usize>) -> Vec<usize> {
    let triples = Triples::new(graph, place_of);
    let count = place_of.len();
    let mut classes = BlankClasses {
        class_of: vec![0; count],
        place_in_class: (0..count).collect(),
        members: vec![(0..count).collect()],
        nodes_before_class: vec![0],
    };
    let mut moved = classes.split_all(&triples, None);
    while !moved.is_empty() {
        let changes = classes.changes(&triples, &moved);
        moved = classes.split_all(&triples, Some(&changes));
    }
    let in_order = sorted(&classes.nodes_before_class);
    (0..count)
        .map(|place| {
            in_order
                .binary_search(&&classes.nodes_before(place))
                .unwrap_or_default()
        })
        .collect()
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
        Some(term)
            .filter(|term| is_blank(term))
            .and_then(|term| place_of.get(term))
            .map_or_else(|| term.clone(), |place| labels[*place].clone())
    };
    nodes_with(graph, new)
}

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
                    let mut values = Vec::with_capacity(objects.iter().count());
                    values.extend(objects.iter().map(&new));
                    values.sort_by(by_key);
                    (property.clone(), values)
                })
                .collect(),
        })
        .collect();
    nodes.sort_by(|a, b| by_key(&a.subject, &b.subject));
    nodes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classes_from_comparing_every_node(triples: &Triples, count: usize) -> Vec<usize> {
        let mut class_of = vec![0; count];
        for _ in 0..count {
            let classes = BlankClasses {
                class_of: class_of.clone(),
                place_in_class: Vec::new(),
                members: Vec::new(),
                nodes_before_class: (0..count).collect(),
            };
            let texts = (0..count).map(|node| (class_of[node], triples.signature(node, &classes)));
            let texts: Vec<_> = texts.collect();
            let in_order = sorted(&texts);
            let new = texts.iter().map(|text| in_order.binary_search(&text));
            class_of = new.map(Result::unwrap_or_default).collect();
        }
        class_of
    }

    #[test]
    fn blank_nodes_have_the_classes_that_comparing_every_node_gives() {
        let mut state = 1_u64;
        let mut random = |below: usize| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            (state >> 33) as usize % below
        };
        let mut sizes_seen = HashMap::new();
        for _ in 0..500 {
            let count = 1 + random(20);
            let mut edges: Vec<_> = (0..random(2 * count))
                .map(|_| (random(count), ["p", "q"][random(2)], random(count)))
                .collect();
            let holders_of_all = 0..random(4).min(count);
            edges.extend(
                holders_of_all.flat_map(|holder| (0..count).map(move |n| (holder, "r", n))),
            );
            let classes_with = |place_of_node: &dyn Fn(usize) -> usize| {
                let blank = |node| Term::Blank(format!("b{:02}", place_of_node(node)).into());
                let mut graph = Graph::default();
                for node in 0..count {
                    graph.insert(&blank(node), &"p".into(), Term::Iri("a".into()));
                }
                for (subject, property, object) in &edges {
                    graph.insert(&blank(*subject), &(*property).into(), blank(*object));
                }
                let blanks: Vec<&Term> = graph.nodes.keys().collect();
                let place_of = blanks
                    .iter()
                    .enumerate()
                    .map(|(i, term)| (*term, i))
                    .collect();
                let classes = blank_classes(&graph, &place_of);
                let triples = Triples::new(&graph, &place_of);
                assert_eq!(classes, classes_from_comparing_every_node(&triples, count));
                (0..count)
                    .map(|node| classes[place_of_node(node)])
                    .collect::<Vec<_>>()
            };
            let classes = classes_with(&|node| node);
            assert_eq!(classes, classes_with(&|node| count - 1 - node));
            *sizes_seen
                .entry(sorted(&classes).len() == count)
                .or_insert(0) += 1;
        }
        assert!(sizes_seen.values().all(|graphs| *graphs > 50) && sizes_seen.len() == 2);
    }
}
