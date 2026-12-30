use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::Hash;

use bomsmith_model::graph::{Graph, Iri, Term, key};

use crate::component::{Component, Field, Sbom, Value};
use crate::diff::label;

const WEAK_HASHES: [&str; 7] = [
    "adler32:",
    "md2:",
    "md4:",
    "md5:",
    "md6:",
    "other:",
    "packageVerificationCode:",
];
/// SHA-1, SHA-256, and SHA-512 of an empty file, which many unrelated files share.
const OF_NOTHING: [&str; 3] = ["sha1:da39a3ee", "sha256:e3b0c442", "sha512:cf83e135"];

pub(crate) fn package_of(purl: &str) -> &str {
    let end = purl.find(['?', '#']).unwrap_or(purl.len());
    let purl = &purl[..end];
    match purl.rfind('@') {
        Some(at) if !purl[at..].contains('/') => &purl[..at],
        _ => purl,
    }
}

pub(crate) struct Group {
    pub old: Vec<usize>,
    pub new: Vec<usize>,
}

pub(crate) struct Match {
    pub new_of_old: Vec<Option<usize>>,
    pub ambiguous: Vec<Group>,
}

struct Matcher<'c> {
    old: &'c [Component],
    new: &'c [Component],
    new_of_old: Vec<Option<usize>>,
    is_old_open: Vec<bool>,
    is_new_open: Vec<bool>,
    ambiguous: Vec<Group>,
    makes_one: bool,
}

/// The evidence, from the strongest to the weakest. A component keeps its first match.
pub(crate) fn matches(old: &[Component], new: &[Component]) -> Match {
    let mut matcher = Matcher::new(old, new);
    matcher.pass(false, |c| vec![(c.kind, &c.values)]);
    matcher.pass_one_version(|_| None);
    matcher.pass(false, |c| vec![(key(&c.node), c.compared(Field::Name))]);
    matcher.pass(true, |c| packages(c).into_iter().collect());
    matcher.pass(true, |c| {
        let name = c.compared(Field::Name).map(|name| (c.kind, name));
        name.into_iter().collect()
    });
    Match {
        new_of_old: matcher.new_of_old,
        ambiguous: matcher.ambiguous,
    }
}

#[derive(Clone)]
pub struct SharedComponent {
    pub first_node: Term,
    pub label: String,
    /// The Package URLs and the IRI.
    pub identifiers: Vec<String>,
}

pub fn same_components(
    graphs: &[&Graph],
    classes: &HashSet<Iri>,
) -> Vec<HashMap<Term, SharedComponent>> {
    let mut known: Vec<Component> = Vec::new();
    let mut names: Vec<SharedComponent> = Vec::new();
    let mut of_graphs = Vec::new();
    for graph in graphs {
        let components = Sbom::new(graph, classes).components;
        let mut same_as: Vec<Option<usize>> = vec![None; components.len()];
        for (of_known, of_new) in same(&known, &components).into_iter().enumerate() {
            if let Some(of_new) = of_new {
                same_as[of_new] = Some(of_known);
            }
        }
        let mut of_graph = HashMap::new();
        for (component, same_as) in components.into_iter().zip(same_as) {
            let place = same_as.unwrap_or(names.len());
            let node = component.node.clone();
            if same_as.is_none() {
                let purls = component.all(Field::PackageUrl);
                let purls = purls.map(|purl| purl.shown.clone());
                let identifiers = purls.chain([key(&node).into_owned()]).collect();
                names.push(SharedComponent {
                    first_node: node.clone(),
                    label: label(&component),
                    identifiers,
                });
                known.push(component);
            }
            of_graph.insert(node, names[place].clone());
        }
        of_graphs.push(of_graph);
    }
    of_graphs
}

pub(crate) fn same(first: &[Component], last: &[Component]) -> Vec<Option<usize>> {
    let mut matcher = Matcher::new(first, last);
    matcher.makes_one = true;
    matcher.pass_one_version(|c| c.compared(Field::Name));
    matcher.new_of_old
}

impl<'c> Matcher<'c> {
    fn new(old: &'c [Component], new: &'c [Component]) -> Matcher<'c> {
        Matcher {
            old,
            new,
            new_of_old: vec![None; old.len()],
            is_old_open: vec![true; old.len()],
            is_new_open: vec![true; new.len()],
            ambiguous: Vec::new(),
            makes_one: false,
        }
    }

    fn pass_one_version(&mut self, beside_hash: impl Fn(&'c Component) -> Option<&'c str>) {
        let makes_one = self.makes_one;
        self.pass(false, |c| {
            let version = c.compared(Field::Version);
            let purls = c.all(Field::PackageUrl).filter_map(|purl| {
                let has_version = purl
                    .compared
                    .contains(&format!("{}@", package_of(&purl.compared)));
                Some((purl, if has_version { "" } else { version? }))
            });
            purls.collect()
        });
        // SPDX 2 and CycloneDX use an identifier such as `1` again for another component.
        self.pass(false, |c| {
            let (name, version) = (c.compared(Field::Name), c.compared(Field::Version));
            vec![(key(&c.node), name, version)]
        });
        self.pass(false, |c| {
            let starts = |hash: &Value, starts: &[&str]| {
                starts.iter().any(|start| hash.compared.starts_with(start))
            };
            if c.all(Field::Hashes).any(|hash| starts(hash, &OF_NOTHING)) {
                return Vec::new();
            }
            let is_strong = |hash: &&Value| {
                !starts(hash, &WEAK_HASHES) && !(makes_one && starts(hash, &["sha1:"]))
            };
            let strong = c.all(Field::Hashes).filter(is_strong);
            strong.map(|hash| (c.kind, hash, beside_hash(c))).collect()
        });
        self.pass(false, |c| {
            let (name, version) = (c.compared(Field::Name), c.compared(Field::Version));
            let key = name.zip(version).zip(c.compared(Field::Supplier));
            key.map(|key| (c.kind, key)).into_iter().collect()
        });
    }

    fn pass<K: Ord>(&mut self, reports_ambiguous: bool, keys: impl Fn(&'c Component) -> Vec<K>) {
        let mut groups: BTreeMap<K, Group> = BTreeMap::new();
        let sides = [(self.old, &self.is_old_open), (self.new, &self.is_new_open)];
        for (side, (components, is_open)) in sides.into_iter().enumerate() {
            for (place, component) in components.iter().enumerate().filter(|(p, _)| is_open[*p]) {
                for key in keys(component) {
                    let group = groups.entry(key).or_insert(Group {
                        old: Vec::new(),
                        new: Vec::new(),
                    });
                    let members = [&mut group.old, &mut group.new];
                    members
                        .into_iter()
                        .nth(side)
                        .into_iter()
                        .for_each(|m| m.push(place));
                }
            }
        }
        for group in groups.into_values() {
            self.settle(group, reports_ambiguous);
        }
    }

    fn settle(&mut self, mut group: Group, reports_ambiguous: bool) {
        self.pair_by(&mut group, true, |c| Some((c.kind, &c.values)));
        self.pair_by(&mut group, false, |c| c.values.get(&Field::Hashes));
        self.pair_by(&mut group, false, |c| {
            Some((c.compared(Field::Name)?, c.compared(Field::Version)))
        });
        self.pair_by(&mut group, false, |c| c.compared(Field::Name));
        self.retain_open(&mut group);
        let (old, new) = (self.old, self.new);
        match (&group.old[..], &group.new[..]) {
            ([], _) | (_, []) => {}
            ([a], [b]) => {
                if self.can_pair(*a, *b) {
                    self.pair(*a, *b);
                }
            }
            (of_old, of_new) => {
                let mut pairs = of_old
                    .iter()
                    .flat_map(|a| of_new.iter().map(move |b| (a, b)));
                let is_possible =
                    reports_ambiguous && pairs.any(|(a, b)| can_be_same(&old[*a], &new[*b]));
                if is_possible {
                    of_old.iter().for_each(|a| self.is_old_open[*a] = false);
                    of_new.iter().for_each(|b| self.is_new_open[*b] = false);
                    self.ambiguous.push(group);
                }
            }
        }
    }

    fn retain_open(&self, group: &mut Group) {
        group.old.retain(|a| self.is_old_open[*a]);
        group.new.retain(|b| self.is_new_open[*b]);
    }

    /// Several components with one key are pairs in their order only when nothing tells them apart.
    fn pair_by<K: Eq + Hash>(
        &mut self,
        group: &mut Group,
        are_equal: bool,
        key: impl Fn(&'c Component) -> Option<K>,
    ) {
        self.retain_open(group);
        if group.old.len() < 2 && group.new.len() < 2 {
            return;
        }
        let mut parts: HashMap<K, Group> = HashMap::new();
        for (places, components, is_old) in
            [(&group.old, self.old, true), (&group.new, self.new, false)]
        {
            for place in places {
                let Some(key) = key(&components[*place]) else {
                    continue;
                };
                let part = parts.entry(key).or_insert(Group {
                    old: Vec::new(),
                    new: Vec::new(),
                });
                let side = if is_old { &mut part.old } else { &mut part.new };
                side.push(*place);
            }
        }
        for part in parts.into_values() {
            if are_equal || (part.old.len() == 1 && part.new.len() == 1) {
                for (a, b) in part.old.iter().zip(&part.new) {
                    if self.can_pair(*a, *b) {
                        self.pair(*a, *b);
                    }
                }
            }
        }
    }

    fn can_pair(&self, old: usize, new: usize) -> bool {
        let (old, new) = (&self.old[old], &self.new[new]);
        let classes = [old, new].map(|c| c.compared(Field::Class).filter(|c| *c != "Package"));
        let has_one_class = matches!(classes, [None, _] | [_, None]) || classes[0] == classes[1];
        can_be_same(old, new) && (has_one_class || !self.makes_one)
    }

    fn pair(&mut self, old: usize, new: usize) {
        self.new_of_old[old] = Some(new);
        self.is_old_open[old] = false;
        self.is_new_open[new] = false;
    }
}

pub(crate) fn packages(component: &Component) -> BTreeSet<&str> {
    let purls = component.all(Field::PackageUrl);
    purls.map(|purl| package_of(&purl.compared)).collect()
}

/// Two Package URLs that name different packages contradict every other evidence.
fn can_be_same(a: &Component, b: &Component) -> bool {
    let (packages_of_a, packages_of_b) = (packages(a), packages(b));
    let is_one_package = packages_of_a.is_empty()
        || packages_of_b.is_empty()
        || !packages_of_a.is_disjoint(&packages_of_b);
    a.kind == b.kind && is_one_package
}

#[cfg(test)]
mod tests {
    use super::package_of;

    #[test]
    fn a_package_url_without_its_version() {
        for (purl, package) in [
            ("pkg:npm/@a/b@1?x=y@2#s", "pkg:npm/@a/b"),
            ("pkg:npm/@a/b", "pkg:npm/@a/b"),
            ("pkg:deb/debian/zlib@1:2%2Bx", "pkg:deb/debian/zlib"),
        ] {
            assert_eq!(package_of(purl), package);
        }
    }
}
