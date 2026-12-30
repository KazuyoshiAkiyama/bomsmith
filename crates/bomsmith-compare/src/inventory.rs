use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::component::{Component, End, Field, Sbom};
use crate::diff::label;
use crate::identity::package_of;

const DEPENDENCIES: [&str; 8] = [
    "contains",
    "dependsOn",
    "hasDynamicLink",
    "hasStaticLink",
    "hasOptionalComponent",
    "hasOptionalDependency",
    "hasPrerequisite",
    "hasProvidedDependency",
];
const SCOPES_BEFORE_USE: [&str; 4] = ["(design)", "(development)", "(build)", "(test)"];

/// Other qualifiers, such as `distro` and `tag`, change with an update or with the tool.
const VARIANTS: [&str; 5] = ["arch", "classifier", "os", "platform", "type"];

pub enum Found {
    Here(Vec<usize>),
    OtherVersion(Vec<usize>),
    Gone,
}

pub struct Inventory<'s> {
    components: &'s [Component],
    by_package: HashMap<&'s str, Vec<usize>>,
    by_name: HashMap<&'s str, Vec<usize>>,
    needs: Vec<Vec<usize>>,
}

type Hashes<'s> = BTreeMap<&'s str, BTreeSet<&'s str>>;
type Versions<'s> = BTreeMap<Option<Cow<'s, str>>, Hashes<'s>>;

/// Trivy writes the epoch of a Debian or RPM package in a qualifier, and Syft writes it in the version.
fn version(component: &Component) -> Option<Cow<'_, str>> {
    let of_purl = component.all(Field::PackageUrl).find_map(|purl| {
        let path = purl.compared.split(['?', '#']).next()?;
        let version = path[package_of(path).len()..].strip_prefix('@')?;
        let version = match version.contains('%') {
            true => Cow::Owned(version.replace("%3A", ":").replace("%3a", ":")),
            false => Cow::Borrowed(version),
        };
        let epoch = qualifiers(&purl.compared).remove("epoch");
        Some(match epoch.filter(|epoch| *epoch != "0") {
            Some(epoch) if !version.starts_with(&format!("{epoch}:")) => {
                Cow::Owned(format!("{epoch}:{version}"))
            }
            _ => version,
        })
    });
    of_purl.or_else(|| component.compared(Field::Version).map(Cow::Borrowed))
}

fn qualifiers(purl: &str) -> BTreeMap<&str, &str> {
    let (_, rest) = purl.split_once('?').unwrap_or_default();
    let rest = rest.split('#').next().unwrap_or_default();
    rest.split('&').filter_map(|q| q.split_once('=')).collect()
}

fn can_be_one_package(a: &Component, b: &Component) -> bool {
    a.all(Field::PackageUrl).any(|a| {
        let of_a = qualifiers(&a.compared);
        b.all(Field::PackageUrl).any(|b| {
            let of_b = qualifiers(&b.compared);
            let agrees = |name: &&str| match (of_a.get(name), of_b.get(name)) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            };
            package_of(&a.compared) == package_of(&b.compared) && VARIANTS.iter().all(agrees)
        })
    })
}

impl<'s> Inventory<'s> {
    pub fn new(sbom: &'s Sbom) -> Inventory<'s> {
        let mut inventory = Inventory {
            components: &sbom.components,
            by_package: HashMap::new(),
            by_name: HashMap::new(),
            needs: vec![Vec::new(); sbom.components.len()],
        };
        for (place, component) in sbom.components.iter().enumerate() {
            for purl in component.all(Field::PackageUrl) {
                let of_package = inventory.by_package.entry(package_of(&purl.compared));
                of_package.or_default().push(place);
            }
            if let Some(name) = component.compared(Field::Name) {
                inventory.by_name.entry(name).or_default().push(place);
            }
        }
        for relationship in &sbom.relationships {
            let mut words = relationship.kind.split(' ');
            let is_dependency = words
                .next()
                .is_some_and(|kind| DEPENDENCIES.contains(&kind));
            let is_in_use = words.all(|scope| !SCOPES_BEFORE_USE.contains(&scope));
            if let (End::Component(from), End::Component(to)) =
                (&relationship.from, &relationship.to)
                && is_dependency
                && is_in_use
            {
                inventory.needs[*from].push(*to);
            }
        }
        inventory
    }

    /// The epoch of a package is only in the Package URL, so that tells it from another with the same label.
    pub fn label(&self, place: usize, other: &str) -> String {
        let component = &self.components[place];
        let label = label(component);
        match component.shown(Field::PackageUrl) {
            Some(purl) if label == other => purl.to_owned(),
            _ => label,
        }
    }

    pub fn find(&self, wanted: &Component) -> Found {
        let has_purl = |component: &Component| component.all(Field::PackageUrl).next().is_some();
        let purls = wanted.all(Field::PackageUrl);
        let of_package = purls.filter_map(|purl| self.by_package.get(package_of(&purl.compared)));
        let mut places: BTreeSet<usize> = of_package.flatten().copied().collect();
        places.retain(|place| can_be_one_package(wanted, &self.components[*place]));
        let name = wanted.compared(Field::Name);
        let of_name = name.and_then(|name| self.by_name.get(name));
        let of_name = of_name.into_iter().flatten().filter(|place| {
            let component = &self.components[**place];
            component.kind == wanted.kind && !(has_purl(wanted) && has_purl(component))
        });
        places.extend(of_name);
        let Some(wanted) = version(wanted) else {
            let places: Vec<usize> = places.into_iter().collect();
            return if places.is_empty() {
                Found::Gone
            } else {
                Found::Here(places)
            };
        };
        let places = places
            .into_iter()
            .filter_map(|place| Some((place, version(&self.components[place])?)));
        let (here, others): (Vec<_>, Vec<_>) = places.partition(|(_, version)| *version == wanted);
        let only_places =
            |found: Vec<(usize, Cow<str>)>| found.into_iter().map(|of| of.0).collect();
        match (here.is_empty(), others.is_empty()) {
            (false, _) => Found::Here(only_places(here)),
            (true, false) => Found::OtherVersion(only_places(others)),
            (true, true) => Found::Gone,
        }
    }

    /// The places themselves, and everything that they need directly or indirectly.
    pub fn with_dependencies(&self, places: &[usize]) -> BTreeSet<usize> {
        let mut found: BTreeSet<usize> = places.iter().copied().collect();
        let mut open = places.to_vec();
        while let Some(place) = open.pop() {
            let new = self.needs[place]
                .iter()
                .filter(|place| found.insert(**place));
            open.extend(new);
        }
        found
    }

    fn has_files(&self) -> bool {
        self.components
            .iter()
            .any(|component| component.kind == "file")
    }

    fn packages(
        &self,
        places: &BTreeSet<usize>,
        with_files: bool,
    ) -> BTreeMap<&'s str, Versions<'s>> {
        let mut packages: BTreeMap<&str, Versions> = BTreeMap::new();
        for place in places {
            let component = &self.components[*place];
            if component.kind == "file" && !with_files {
                continue;
            }
            let purl = component.compared(Field::PackageUrl).map(package_of);
            let name = purl.or_else(|| component.compared(Field::Name));
            let versions = packages.entry(name.unwrap_or("a component without a name"));
            let version = version(component);
            let hashes = versions.or_default().entry(version).or_default();
            for hash in component.all(Field::Hashes) {
                let (algorithm, value) = hash.compared.split_once(':').unwrap_or_default();
                hashes.entry(algorithm).or_default().insert(value);
            }
        }
        packages
    }

    pub fn changes_of_dependencies_by_package(
        &self,
        places: &[usize],
        old: &Inventory,
        old_places: &[usize],
    ) -> Vec<String> {
        // CycloneDX of Trivy and Syft has no files, and their SPDX 2 has them.
        let with_files = self.has_files() && old.has_files();
        let after = self.packages(&self.with_dependencies(places), with_files);
        let before = old.packages(&old.with_dependencies(old_places), with_files);
        let names: BTreeSet<&str> = before.keys().chain(after.keys()).copied().collect();
        let nothing = Versions::new();
        let mut changes = Vec::new();
        for name in names {
            let before = before.get(name).unwrap_or(&nothing);
            let after = after.get(name).unwrap_or(&nothing);
            let only = |these: &Versions, others: &Versions| {
                let versions = these
                    .keys()
                    .filter(|version| !others.contains_key(*version));
                let versions = versions.map(|version| version.as_deref().unwrap_or("no version"));
                versions.collect::<Vec<_>>().join(", ")
            };
            let gone = only(before, after);
            let new = only(after, before);
            match (gone.as_str(), new.as_str()) {
                ("", "") => {}
                ("", "no version") => changes.push(format!("{name} is new")),
                ("no version", "") => changes.push(format!("{name} is gone")),
                ("", new) => changes.push(format!("{name} {new} is new")),
                (gone, "") => changes.push(format!("{name} {gone} is gone")),
                (gone, new) => changes.push(format!("{name} {gone} -> {new}")),
            }
            for (version, before) in before {
                let Some(after) = after.get(version) else {
                    continue;
                };
                let differs = |(algorithm, before): (&&str, &BTreeSet<&str>)| {
                    after.get(*algorithm).is_some_and(|after| after != before)
                };
                if before.iter().any(differs) {
                    let version = version.as_ref();
                    let version = version.map_or(String::new(), |version| format!(" {version}"));
                    changes.push(format!("{name}{version} has another hash"));
                }
            }
        }
        changes
    }
}
