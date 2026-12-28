//! Which component of one SBOM is which component of another.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::Hash;

use crate::component::{Component, Field};

const STRONG_HASHES: [&str; 8] = [
    "sha512:",
    "sha384:",
    "sha256:",
    "sha3_512:",
    "sha3_384:",
    "sha3_256:",
    "blake2b512:",
    "sha1:",
];

/// A Package URL without its version, qualifiers, and subpath.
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
    /// The place in the new SBOM of each old component.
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
}

/// The evidence, from the strongest to the weakest. A component keeps its first match.
pub(crate) fn matches(old: &[Component], new: &[Component]) -> Match {
    let mut matcher = Matcher {
        old,
        new,
        new_of_old: vec![None; old.len()],
        is_old_open: vec![true; old.len()],
        is_new_open: vec![true; new.len()],
        ambiguous: Vec::new(),
    };
    matcher.pass(false, |c| Some(vec![bomsmith_model::graph::key(&c.node)]));
    matcher.pass(false, |c| Some(vec![c.value(Field::PackageUrl)?]));
    for algorithm in STRONG_HASHES {
        matcher.pass(false, |c| {
            Some(c.hashes().filter(|h| h.starts_with(algorithm)).collect())
        });
    }
    matcher.pass(false, |c| {
        let version = c.value(Field::Version)?;
        let supplier = c.value(Field::Supplier)?;
        Some(vec![(&c.class, c.value(Field::Name)?, version, supplier)])
    });
    matcher.pass(true, |c| {
        Some(vec![package_of(c.value(Field::PackageUrl)?)])
    });
    matcher.pass(true, |c| Some(vec![(&c.class, c.value(Field::Name)?)]));
    Match {
        new_of_old: matcher.new_of_old,
        ambiguous: matcher.ambiguous,
    }
}

impl<'c> Matcher<'c> {
    fn pass<K: Ord>(
        &mut self,
        reports_ambiguous: bool,
        keys: impl Fn(&'c Component) -> Option<Vec<K>>,
    ) {
        let mut groups: BTreeMap<K, Group> = BTreeMap::new();
        let sides = [(self.old, &self.is_old_open), (self.new, &self.is_new_open)];
        for (side, (components, is_open)) in sides.into_iter().enumerate() {
            for (place, component) in components.iter().enumerate().filter(|(p, _)| is_open[*p]) {
                for key in keys(component).into_iter().flatten() {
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
        self.pair_by(&mut group, true, |c| Some((&c.class, &c.values)));
        self.pair_by(&mut group, false, |c| c.values.get(&Field::Hashes));
        self.pair_by(&mut group, false, |c| {
            Some((c.value(Field::Name)?, c.value(Field::Version)))
        });
        self.pair_by(&mut group, false, |c| c.value(Field::Name));
        self.retain_open(&mut group);
        let (old, new) = (self.old, self.new);
        match (&group.old[..], &group.new[..]) {
            ([], _) | (_, []) => {}
            ([a], [b]) => {
                if can_be_same(&old[*a], &new[*b]) {
                    self.pair(*a, *b);
                }
            }
            (of_old, of_new) => {
                let packages = |components: &'c [Component], places: &[usize]| {
                    let purls = places
                        .iter()
                        .map(|p| components[*p].value(Field::PackageUrl));
                    purls
                        .map(|purl| purl.map(package_of))
                        .collect::<HashSet<_>>()
                };
                let (a, b) = (packages(old, of_old), packages(new, of_new));
                let is_possible = a.contains(&None) || b.contains(&None) || !a.is_disjoint(&b);
                if reports_ambiguous && is_possible {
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
                    if can_be_same(&self.old[*a], &self.new[*b]) {
                        self.pair(*a, *b);
                    }
                }
            }
        }
    }

    fn pair(&mut self, old: usize, new: usize) {
        self.new_of_old[old] = Some(new);
        self.is_old_open[old] = false;
        self.is_new_open[new] = false;
    }
}

/// Two Package URLs that name different packages contradict every other evidence but the identifier.
fn can_be_same(a: &Component, b: &Component) -> bool {
    if a.node == b.node {
        return true;
    }
    match (a.value(Field::PackageUrl), b.value(Field::PackageUrl)) {
        (Some(a), Some(b)) => package_of(a) == package_of(b),
        _ => true,
    }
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
