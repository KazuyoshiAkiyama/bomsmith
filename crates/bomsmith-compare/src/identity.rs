use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::Hash;

use bomsmith_model::graph::{Term, key};

use crate::component::{Component, Field, PACKAGE, Sbom, Value, is_no_assertion};
use crate::diff::label;
use crate::purl::{name_and_version, with_normal_epoch_and_distro};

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

/// One component of several graphs, with every name, Package URL, and IRI that they give it.
pub struct SharedComponent {
    pub label: String,
    pub names: BTreeSet<String>,
}

pub struct SharedComponents {
    pub shared: Vec<SharedComponent>,
    /// The place in `shared` of each component of each graph.
    pub place_of_node: Vec<HashMap<Term, usize>>,
}

struct Groups<'c> {
    parent: Vec<usize>,
    packages: Vec<BTreeSet<&'c str>>,
    class: Vec<Option<&'c str>>,
}

impl Groups<'_> {
    fn root(&self, mut place: usize) -> usize {
        while self.parent[place] != place {
            place = self.parent[place];
        }
        place
    }

    fn unite(&mut self, a: usize, b: usize) {
        let (a, b) = (self.root(a), self.root(b));
        let is_one_class = match (self.class[a], self.class[b]) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        };
        let packages = &self.packages;
        let is_one_package = packages[a].is_empty()
            || packages[b].is_empty()
            || !packages[a].is_disjoint(&packages[b]);
        if a == b || !is_one_class || !is_one_package {
            return;
        }
        self.parent[b] = a;
        let packages = std::mem::take(&mut self.packages[b]);
        self.packages[a].extend(packages);
        self.class[a] = self.class[a].or(self.class[b]);
    }

    fn unite_by<'c, K: Ord>(
        &mut self,
        components: &[&'c Component],
        keys: impl Fn(&'c Component) -> Vec<K>,
    ) {
        let mut members: BTreeMap<K, Vec<usize>> = BTreeMap::new();
        for (place, component) in components.iter().enumerate() {
            for key in keys(component) {
                members.entry(key).or_default().push(place);
            }
        }
        for members in members.into_values() {
            for place in &members[1..] {
                self.unite(members[0], *place);
            }
        }
    }
}

/// Unlike `same`, this joins any number of components, also those of one graph.
pub fn shared_components(sboms: &[Sbom]) -> SharedComponents {
    let components = sboms.iter().flat_map(|sbom| &sbom.components);
    let components: Vec<&Component> = components.collect();
    let mut groups = Groups {
        parent: (0..components.len()).collect(),
        packages: components.iter().map(|c| packages(c)).collect(),
        class: components.iter().map(|c| special_class(c)).collect(),
    };
    groups.unite_by(&components, purl_keys);
    groups.unite_by(&components, keys_without_version);
    groups.unite_by(&components, id_keys);
    groups.unite_by(&components, |c| hash_keys(c, true, c.compared(Field::Name)));
    groups.unite_by(&components, supplier_keys);
    let mut place_of_root = HashMap::new();
    let mut shared: Vec<SharedComponent> = Vec::new();
    let mut places = Vec::new();
    for (place, component) in components.iter().enumerate() {
        let place = *place_of_root.entry(groups.root(place)).or_insert_with(|| {
            shared.push(SharedComponent {
                label: label(component),
                names: BTreeSet::new(),
            });
            shared.len() - 1
        });
        let purls = component.all(Field::PackageUrl);
        let names = purls.map(|purl| purl.shown.clone());
        let names = names.chain([label(component), key(&component.node).into_owned()]);
        shared[place].names.extend(names);
        places.push(place);
    }
    let mut places = places.into_iter();
    let place_of_node = sboms.iter().map(|sbom| {
        let nodes = sbom.components.iter().map(|c| c.node.clone());
        nodes.zip(places.by_ref()).collect()
    });
    SharedComponents {
        place_of_node: place_of_node.collect(),
        shared,
    }
}

fn special_class(component: &Component) -> Option<&str> {
    component
        .compared(Field::Class)
        .filter(|class| *class != "Package")
}

fn purl_keys(c: &Component) -> Vec<(&Value, &str)> {
    let version = c.compared(Field::Version);
    let purls = c.all(Field::PackageUrl).filter_map(|purl| {
        let has_version = purl
            .compared
            .contains(&format!("{}@", package_of(&purl.compared)));
        Some((purl, if has_version { "" } else { version? }))
    });
    purls.collect()
}

/// The version field and the version of a Package URL can be two notations of one version.
fn known_versions(c: &Component) -> BTreeSet<String> {
    let purls = c.all(Field::PackageUrl);
    let purls = purls.map(|purl| with_normal_epoch_and_distro(&purl.compared));
    let of_purls = purls.filter_map(|purl| name_and_version(&purl)?.1);
    let version = c.compared(Field::Version).map(str::to_owned);
    version.into_iter().chain(of_purls).collect()
}

fn versions_agree(a: &Component, b: &Component) -> bool {
    if let Some((a, b)) = a.compared(Field::Version).zip(b.compared(Field::Version)) {
        return a == b;
    }
    let (a, b) = (known_versions(a), known_versions(b));
    a.is_empty() || b.is_empty() || !a.is_disjoint(&b)
}

/// Syft gives one CPE to several packages, so a CPE counts only beside the name and without a Package URL.
fn keys_without_version(c: &Component) -> Vec<(&str, Option<&str>)> {
    let mut purls = c.all(Field::PackageUrl).peekable();
    if purls.peek().is_none() {
        let cpes = c.cpes.iter();
        return cpes
            .map(|cpe| (cpe.as_str(), c.compared(Field::Name)))
            .collect();
    }
    if c.compared(Field::Version).is_some() {
        return Vec::new();
    }
    purls.map(|purl| (purl.compared.as_str(), None)).collect()
}

/// SPDX 2 and CycloneDX use an identifier such as `1` again for another component.
fn id_keys(c: &Component) -> Vec<(Cow<'_, str>, Option<&str>, Option<&str>)> {
    let (name, version) = (c.compared(Field::Name), c.compared(Field::Version));
    vec![(key(&c.node), name, version)]
}

fn hash_keys<'c>(
    c: &'c Component,
    makes_one: bool,
    beside: Option<&'c str>,
) -> Vec<(&'static str, &'c Value, Option<&'c str>)> {
    let starts =
        |hash: &Value, starts: &[&str]| starts.iter().any(|start| hash.compared.starts_with(start));
    if c.all(Field::Hashes).any(|hash| starts(hash, &OF_NOTHING)) {
        return Vec::new();
    }
    let is_strong =
        |hash: &&Value| !starts(hash, &WEAK_HASHES) && !(makes_one && starts(hash, &["sha1:"]));
    let strong = c.all(Field::Hashes).filter(is_strong);
    strong.map(|hash| (c.kind, hash, beside)).collect()
}

fn supplier_keys(c: &Component) -> Vec<(&'static str, [&str; 3])> {
    let (name, version) = (c.compared(Field::Name), c.compared(Field::Version));
    let key = name.zip(version).zip(c.compared(Field::Supplier));
    let key = key.map(|((name, version), supplier)| (c.kind, [name, version, supplier]));
    key.into_iter().collect()
}

fn has_known_supplier(c: &Component) -> bool {
    let supplier = c.compared(Field::Supplier);
    supplier.is_some_and(|supplier| !supplier.is_empty() && !is_no_assertion(supplier))
}

pub(crate) type ContainersOfContent = HashMap<Term, BTreeSet<Term>>;

pub(crate) struct Contained<'c> {
    pub in_first: &'c ContainersOfContent,
    pub in_last: &'c ContainersOfContent,
    pub name_in_first: &'c HashMap<Term, Term>,
}

pub(crate) fn same(
    first: &[Component],
    last: &[Component],
    contained: &Contained,
) -> Vec<Option<usize>> {
    let mut matcher = Matcher::new(first, last);
    matcher.makes_one = true;
    matcher.pass_one_version(|c| c.compared(Field::Name));
    matcher.pair_one_to_one(|purl, c| {
        let fields = [
            Field::Hashes,
            Field::DeclaredLicense,
            Field::ConcludedLicense,
        ];
        (purl, fields.map(|field| c.values.get(&field)))
    });
    matcher.pair_one_to_one(|purl, c| (purl, c.values.get(&Field::Hashes)));
    matcher.pair_one_to_one(|purl, _| purl);
    while matcher.pair_in_same_container(contained) || matcher.pair_without_container(contained) {}
    matcher.new_of_old
}

#[derive(Clone, Copy)]
enum Side {
    Old,
    New,
}

fn content_keys(c: &Component) -> Vec<(&'static str, &Value, Option<&str>)> {
    match c.kind {
        PACKAGE => Vec::new(),
        _ => hash_keys(c, true, c.compared(Field::Name)),
    }
}

fn containers_of<'t>(
    containers: &'t ContainersOfContent,
    component: &Component,
    name: impl Fn(&'t Term) -> &'t Term,
) -> BTreeSet<Option<Term>> {
    let containers = containers.get(&component.node).into_iter().flatten();
    let containers: BTreeSet<_> = containers.map(|of| Some(name(of).clone())).collect();
    if containers.is_empty() {
        return BTreeSet::from([None]);
    }
    containers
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
        self.pass(false, purl_keys);
        self.pass(false, id_keys);
        if makes_one {
            self.pair_one_iri_with_one_version();
        }
        self.pass(false, |c| {
            if makes_one && c.kind != PACKAGE {
                return Vec::new();
            }
            hash_keys(c, makes_one, beside_hash(c))
        });
        self.pass(false, |c| {
            if makes_one && !has_known_supplier(c) {
                return Vec::new();
            }
            supplier_keys(c)
        });
    }

    fn pair_in_same_container(&mut self, contained: &Contained) -> bool {
        let pairs = self.new_of_old.iter().enumerate();
        let pairs = pairs.filter_map(|(a, b)| Some((&self.new[(*b)?].node, &self.old[a].node)));
        let paired: HashMap<&Term, &Term> = pairs.collect();
        let name_in_first = |node| match paired.get(node) {
            Some(first) => first,
            None => contained.name_in_first.get(node).unwrap_or(node),
        };
        let in_first: HashSet<&Term> = self.old.iter().map(|c| &c.node).collect();
        let groups = self.groups_by_side(|c, side| {
            let containers = match side {
                Side::Old => containers_of(contained.in_first, c, |node| {
                    match in_first.contains(node) {
                        true => node,
                        false => name_in_first(node),
                    }
                }),
                Side::New => containers_of(contained.in_last, c, name_in_first),
            };
            let hashes = content_keys(c);
            let keys = containers.into_iter();
            let keys = keys.flat_map(|of| hashes.iter().map(move |hash| (of.clone(), *hash)));
            keys.collect()
        });
        let before = paired.len();
        for group in groups.into_values() {
            self.settle(group, false);
        }
        self.new_of_old.iter().flatten().count() > before
    }

    fn pair_without_container(&mut self, contained: &Contained) -> bool {
        let mut has_pair = false;
        for group in self.groups(content_keys).into_values() {
            let ([a], [b]) = (&group.old[..], &group.new[..]) else {
                continue;
            };
            let has_container = contained.in_first.contains_key(&self.old[*a].node)
                && contained.in_last.contains_key(&self.new[*b].node);
            let is_open = self.is_old_open[*a] && self.is_new_open[*b];
            if is_open && !has_container && self.can_pair(*a, *b) {
                self.pair(*a, *b);
                has_pair = true;
            }
        }
        has_pair
    }

    fn pair_one_iri_with_one_version(&mut self) {
        let name = |c: &'c Component| vec![(key(&c.node), c.compared(Field::Name))];
        for group in self.groups(name).into_values() {
            if let ([a], [b]) = (&group.old[..], &group.new[..])
                && versions_agree(&self.old[*a], &self.new[*b])
                && self.can_pair(*a, *b)
            {
                self.pair(*a, *b);
            }
        }
    }

    fn pass<K: Ord>(&mut self, reports_ambiguous: bool, keys: impl Fn(&'c Component) -> Vec<K>) {
        for group in self.groups(keys).into_values() {
            self.settle(group, reports_ambiguous);
        }
    }

    fn groups<K: Ord>(&self, keys: impl Fn(&'c Component) -> Vec<K>) -> BTreeMap<K, Group> {
        self.groups_by_side(|c, _| keys(c))
    }

    fn groups_by_side<K: Ord>(
        &self,
        keys: impl Fn(&'c Component, Side) -> Vec<K>,
    ) -> BTreeMap<K, Group> {
        let mut groups: BTreeMap<K, Group> = BTreeMap::new();
        let sides = [
            (Side::Old, self.old, &self.is_old_open),
            (Side::New, self.new, &self.is_new_open),
        ];
        for (side, components, is_open) in sides {
            for (place, component) in components.iter().enumerate().filter(|(p, _)| is_open[*p]) {
                for key in keys(component, side) {
                    let group = groups.entry(key).or_insert(Group {
                        old: Vec::new(),
                        new: Vec::new(),
                    });
                    match side {
                        Side::Old => group.old.push(place),
                        Side::New => group.new.push(place),
                    }
                }
            }
        }
        groups
    }

    fn pair_one_to_one<K: Ord>(&mut self, key: impl Fn((&'c Value, &'c str), &'c Component) -> K) {
        let keys = |c: &'c Component| {
            let purls = purl_keys(c).into_iter();
            purls.map(|purl| key(purl, c)).collect::<Vec<K>>()
        };
        for mut group in self.groups(keys).into_values() {
            self.retain_open(&mut group);
            for a in group.old {
                let fits = |b: &usize| self.can_pair(a, *b);
                if let Some(place) = group.new.iter().position(fits) {
                    self.pair(a, group.new.remove(place));
                }
            }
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
        let classes = [old, new].map(special_class);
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
