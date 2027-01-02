use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use bomsmith_convert::cdx_to_spdx3::to_utc;
use bomsmith_model::graph::{Graph, Iri, Objects, Properties, RDF_TYPE, Term, key, xsd};
use bomsmith_model::json::{Json, Number};
use bomsmith_model::vocabulary::{iri, member, short};
use toml::{Table, Value as Toml};

use crate::component::{Component, Field, Licenses, NO_ASSERTIONS, Sbom, is_no_assertion, texts};
use crate::cyclonedx_licenses::more_detailed_list;
use crate::dependencies::{Corrected, is_none, reconcile_dependencies};
use crate::diff::label;
use crate::document::{
    Content, NewDocument, Rest, document_ids, is_a, objects, remove_unused_nodes,
    remove_with_dependents, retain_objects, types,
};
use crate::drift::{fits_with_wildcard, one_of, text};
use crate::identity::{Contained, ContainersOfContent, same};
use crate::input_statements::{OfInput, WHOLE, quote};
use crate::purl::{name_and_version, qualifiers_only_add_details, with_normal_epoch_and_distro};
use crate::text::{canonical_purl, digest};
use crate::vex::{
    About, Claim, Claims, Identities, claims, take_out_products, vulnerability_names,
};

const AGENTS: [&str; 5] = ["Person", "Organization", "SoftwareAgent", "Agent", "Tool"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Use {
    First,
    Last,
}

#[derive(Debug)]
struct Resolve {
    field: String,
    name: Option<String>,
    decides: Use,
}

#[derive(Debug, Default)]
pub struct Resolutions {
    resolve: Vec<Resolve>,
    has_decided_statuses: bool,
}

impl Resolutions {
    /// For VEX documents that no longer disagree in a status. The first input wins in every other field.
    pub fn for_decided_vex() -> Resolutions {
        Resolutions {
            resolve: vec![Resolve {
                field: "*".to_owned(),
                name: None,
                decides: Use::First,
            }],
            has_decided_statuses: true,
        }
    }

    pub fn parse(text: &str) -> Result<Resolutions, String> {
        let mut file: Table = text.parse().map_err(|e: toml::de::Error| e.to_string())?;
        let entries = match file.remove("resolve") {
            None => Vec::new(),
            Some(Toml::Array(entries)) => entries,
            Some(_) => return Err("resolve needs the form [[resolve]]".to_owned()),
        };
        if let Some(key) = file.keys().next() {
            return Err(format!("unknown key {key}"));
        }
        let entries = entries.into_iter().enumerate().map(|(place, entry)| {
            let Toml::Table(entry) = entry else {
                return Err("resolve needs the form [[resolve]]".to_owned());
            };
            Resolve::parse(entry).map_err(|e| format!("resolve entry {}: {e}", place + 1))
        });
        Ok(Resolutions {
            resolve: entries.collect::<Result<_, _>>()?,
            has_decided_statuses: false,
        })
    }
}

impl Resolve {
    fn parse(mut entry: Table) -> Result<Resolve, String> {
        let field = text(&mut entry, "field")?.ok_or("field is absent")?;
        let decides = text(&mut entry, "use")?.ok_or("use is absent")?;
        let decides = one_of(
            &[("first", Use::First), ("last", Use::Last)],
            "use",
            &decides,
        )?;
        text(&mut entry, "reason")?.ok_or("reason is absent")?;
        let name = text(&mut entry, "name")?;
        if let Some(key) = entry.keys().next() {
            return Err(format!("unknown key {key}"));
        }
        Ok(Resolve {
            field,
            name,
            decides,
        })
    }
}

pub struct Part {
    pub name: String,
    pub graph: Graph,
}

pub struct Settings<'s> {
    pub name: Option<&'s str>,
    pub namespace: Option<&'s str>,
    pub time: &'s str,
    pub classes: &'s HashSet<Iri>,
    pub has_one_value: &'s dyn Fn(&str) -> bool,
}

struct Conflict {
    label: String,
    field: String,
    first: String,
    last: String,
    input: String,
    is_resolved: bool,
}

/// A value that the output does not have, because a newer input has another one.
struct Replaced {
    label: String,
    field: String,
    older: String,
    older_created: Option<String>,
    newer: String,
    newer_created: Option<String>,
    newer_input: String,
    /// The dates are equal, or one is absent, so the order of the inputs decided.
    by_order: bool,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct JoinedEnds {
    component: String,
    relationship_type: String,
}

struct Input {
    name: String,
    components: usize,
    merged: usize,
    left_out: BTreeSet<String>,
    in_annotation: BTreeSet<String>,
    has_only_vex: bool,
}

pub struct Merged {
    /// `None` when a conflict has no resolution.
    pub graph: Option<Graph>,
    conflicts: Vec<Conflict>,
    replaced: Vec<Replaced>,
    inputs: Vec<Input>,
    components: usize,
    unused: Vec<usize>,
    only_in_vex: Vec<String>,
    repeated: BTreeMap<String, usize>,
    repeated_files: Vec<(FileInComponent, usize)>,
    repeated_vulnerabilities: BTreeMap<String, usize>,
    joined_ends: BTreeSet<JoinedEnds>,
    corrected_statement_of_component: Vec<(String, &'static str)>,
}

fn count_by_repeated_label(components: &[Component]) -> BTreeMap<String, usize> {
    let mut found: BTreeMap<(&str, String), usize> = BTreeMap::new();
    let has_version = |c: &&Component| c.compared(Field::Version).is_some();
    for component in components.iter().filter(has_version) {
        *found.entry((component.kind, label(component))).or_default() += 1;
    }
    let mut repeated = BTreeMap::new();
    for ((_, label), count) in found.into_iter().filter(|(_, count)| *count > 1) {
        *repeated.entry(label).or_default() += count;
    }
    repeated
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct FileInComponent {
    file: String,
    component: Option<String>,
}

fn that_can_be_one_file<'g>(
    files: BTreeSet<&'g Term>,
    containers: &'g ContainersOfContent,
) -> BTreeMap<Option<&'g Term>, BTreeSet<&'g Term>> {
    if files.iter().any(|file| !containers.contains_key(file)) {
        return BTreeMap::from([(None, files)]);
    }
    let mut in_container: BTreeMap<_, BTreeSet<&Term>> = BTreeMap::new();
    for file in files {
        for container in &containers[file] {
            in_container
                .entry(Some(container))
                .or_default()
                .insert(file);
        }
    }
    in_container
}

fn count_connected(groups: Vec<BTreeSet<&Term>>) -> Vec<usize> {
    let mut connected: Vec<BTreeSet<&Term>> = Vec::new();
    let mut place_of: HashMap<&Term, usize> = HashMap::new();
    for mut group in groups {
        let places = group.iter().filter_map(|node| place_of.get(node).copied());
        for place in places.collect::<BTreeSet<usize>>() {
            group.append(&mut connected[place]);
        }
        place_of.extend(group.iter().map(|node| (*node, connected.len())));
        connected.push(group);
    }
    let counts = connected.iter().map(BTreeSet::len);
    counts.filter(|count| *count > 0).collect()
}

fn count_repeated_files(
    containers: &ContainersOfContent,
    components: &[Component],
    label_of: &HashMap<&Term, String>,
) -> Vec<(FileInComponent, usize)> {
    let mut equal: BTreeMap<(&str, &str), Vec<&Component>> = BTreeMap::new();
    for file in components.iter().filter(|c| c.kind == "file") {
        if let Some(name) = file.compared(Field::Name) {
            for hash in file.all(Field::Hashes) {
                let files = equal.entry((name, &hash.compared)).or_default();
                files.push(file);
            }
        }
    }
    let mut found: BTreeMap<FileInComponent, Vec<BTreeSet<&Term>>> = BTreeMap::new();
    for files in equal.values().filter(|files| files.len() > 1) {
        let name = files[0].shown(Field::Name).unwrap_or_default();
        let files: BTreeSet<&Term> = files.iter().map(|file| &file.node).collect();
        for (container, files) in that_can_be_one_file(files, containers) {
            if files.len() > 1 {
                let named = |node: &Term| match label_of.get(node) {
                    Some(label) => label.clone(),
                    None => key(node).into(),
                };
                let place = FileInComponent {
                    file: name.to_owned(),
                    component: container.map(named),
                };
                found.entry(place).or_default().push(files);
            }
        }
    }
    let found = found.into_iter().flat_map(|(place, groups)| {
        let counts = count_connected(groups).into_iter();
        counts.map(move |count| (place.clone(), count))
    });
    found.collect()
}

fn count_repeated_vulnerabilities(graph: &Graph) -> BTreeMap<String, usize> {
    let mut nodes_of: BTreeMap<String, (String, BTreeSet<&Term>)> = BTreeMap::new();
    let nodes = graph.nodes.iter();
    for (node, _) in nodes.filter(|(_, of)| is_a(of, "security_Vulnerability")) {
        let names = vulnerability_names(graph, node);
        let has_only_titles = !names.iter().any(|name| is_identifier(name));
        for name in names {
            if has_only_titles || is_identifier(&name) {
                let entry = nodes_of.entry(name.to_uppercase());
                entry.or_insert((name, BTreeSet::new())).1.insert(node);
            }
        }
    }
    let mut seen = HashSet::new();
    let repeated = nodes_of.into_values();
    let repeated = repeated.filter(|(_, nodes)| nodes.len() > 1 && seen.insert(nodes.clone()));
    repeated.map(|(name, nodes)| (name, nodes.len())).collect()
}

/// `CVE-2026-0001` and `GHSA-jfh8-c2jp-5v3q`, and not `Log4Shell`.
fn is_identifier(name: &str) -> bool {
    let has_digit = name.contains(|c: char| c.is_ascii_digit());
    has_digit && name.contains('-') && !name.contains(char::is_whitespace)
}

fn says_nothing(term: &Term) -> bool {
    match term {
        Term::Literal { text, .. } => matches!(text.trim(), "" | "NOASSERTION"),
        Term::Iri(iri) => is_no_assertion(iri),
        Term::Blank(_) => false,
    }
}

fn is_unknown(objects: &Objects) -> bool {
    objects.iter().all(says_nothing)
}

fn equals_value_in_purl(properties: &Properties, property: &str) -> bool {
    let purl = objects(properties, "software_packageUrl").next();
    let Some((name, version)) = purl.and_then(|purl| name_and_version(&key(purl))) else {
        return false;
    };
    let guess = match &*field_name(property) {
        "name" => Some(name),
        "version" => version,
        _ => None,
    };
    let value = properties.get(property).and_then(|of| of.iter().next());
    guess.is_some_and(|guess| value.is_some_and(|value| key(value) == guess))
}

fn authors(graph: &Graph, properties: &Properties) -> BTreeSet<String> {
    let infos = objects(properties, "creationInfo").filter_map(|info| graph.nodes.get(info));
    let agents = infos.flat_map(|info| objects(info, "createdBy"));
    agents.map(|agent| shown_in_full(graph, agent)).collect()
}

fn external_products(graph: &Graph) -> BTreeSet<&Term> {
    let statements = graph.nodes.values().filter(|of| is_statement(of));
    let products =
        statements.flat_map(|of| objects(of, "to").chain(objects(of, "security_assessedElement")));
    products
        .filter(|product| !graph.nodes.contains_key(*product))
        .collect()
}

pub(crate) fn field_name(property: &str) -> String {
    let short = short(property);
    let name = short.rsplit('_').next().unwrap_or(&short);
    match name {
        "type" => "class",
        "packageVersion" => "version",
        "packageUrl" => "purl",
        "suppliedBy" => "supplier",
        name => name,
    }
    .to_owned()
}

/// SPDX 3 writes the IRI of an element as a text in these properties.
fn has_iri_as_text(property: &str) -> bool {
    matches!(&*short(property), "value" | "externalSpdxId")
}

fn renamed(new_name: &HashMap<Term, Term>, property: &str, term: &Term) -> Term {
    if let Term::Literal { text, datatype } = term {
        let is_iri = has_iri_as_text(property);
        let new = is_iri.then(|| new_name.get(&Term::Iri(text.as_ref().into())));
        if let Some(Some(new)) = new {
            return Term::Literal {
                text: key(new).as_ref().into(),
                datatype: datatype.clone(),
            };
        }
    }
    new_name.get(term).unwrap_or(term).clone()
}

fn is_statement(properties: &Properties) -> bool {
    let is_assessment = |class: &Term| key(class).ends_with("VulnAssessmentRelationship");
    is_a(properties, "Annotation") || types(properties).any(is_assessment)
}

fn is_license(properties: &Properties) -> bool {
    let is_of_profile = |class: &Term| {
        let class = short(&key(class));
        class.starts_with("simplelicensing_") || class.starts_with("expandedlicensing_")
    };
    types(properties).any(is_of_profile)
}

struct Contents<'g> {
    graph: &'g Graph,
    new_name: &'g HashMap<Term, Term>,
    reads_licenses: bool,
}

impl Contents<'_> {
    fn of(&self, properties: &Properties) -> String {
        let mut text = String::new();
        self.write(properties, &mut Vec::new(), &mut text);
        digest(&text)
    }

    fn write(&self, properties: &Properties, path: &mut Vec<Term>, out: &mut String) {
        let creation = iri("creationInfo");
        let mut lines: Vec<String> = Vec::new();
        for (property, objects) in properties {
            if *property == creation && !is_statement(properties) {
                continue;
            }
            for object in objects.iter() {
                lines.push(format!(
                    "{}:{property}{}",
                    property.len(),
                    self.object(property, object, path)
                ));
            }
        }
        lines.sort_unstable();
        out.push_str(&lines.join("\n"));
    }

    fn object(&self, property: &str, object: &Term, path: &mut Vec<Term>) -> String {
        let license = self
            .reads_licenses
            .then(|| Term::Iri(key(object).as_ref().into()));
        let license = license.filter(|node| self.graph.nodes.get(node).is_some_and(is_license));
        let is_read = license.is_some() || matches!(object, Term::Blank(_));
        let object = license.as_ref().unwrap_or(object);
        match self.graph.nodes.get(object) {
            Some(properties) if is_read && !path.contains(object) => {
                path.push(object.clone());
                let mut text = String::new();
                self.write(properties, path, &mut text);
                path.pop();
                format!("[{}]", digest(&text))
            }
            _ => match &renamed(self.new_name, property, object) {
                Term::Blank(id) => format!("B{}:{id}", id.len()),
                Term::Iri(iri) => format!("I{}:{iri}", iri.len()),
                Term::Literal { text, datatype } => format!("L{}:{text}{datatype}", text.len()),
            },
        }
    }
}

type InputsAndOutputs = HashMap<Term, BTreeSet<(&'static str, Term)>>;

fn inputs_and_outputs(graph: &Graph) -> InputsAndOutputs {
    let mut found = InputsAndOutputs::new();
    for properties in graph.nodes.values() {
        for kind in objects(properties, "relationshipType") {
            let kind = match member("RelationshipType", &key(kind)) {
                Some("hasInput") => "hasInput",
                Some("hasOutput") => "hasOutput",
                _ => continue,
            };
            for from in objects(properties, "from") {
                let to = objects(properties, "to").map(|to| (kind, to.clone()));
                found.entry(from.clone()).or_default().extend(to);
            }
        }
    }
    found
}

fn is_collection(properties: &Properties) -> bool {
    let classes = ["SpdxDocument", "software_Sbom", "Bom", "Bundle"];
    classes.iter().any(|class| is_a(properties, class))
}

fn containers(graph: &Graph, collections: &HashSet<Term>) -> ContainersOfContent {
    let components: HashSet<&Term> = Sbom::component_nodes(graph).collect();
    let is_external = |of: &Term| !graph.nodes.contains_key(of) && !collections.contains(of);
    let can_contain = |of: &&Term| components.contains(of) || is_external(of);
    let mut found = ContainersOfContent::new();
    for (node, properties) in &graph.nodes {
        for file in objects(properties, "software_snippetFromFile") {
            let files = found.entry(node.clone()).or_default();
            files.insert(file.clone());
        }
        let mut kinds = objects(properties, "relationshipType");
        let contains = kinds.any(|kind| member("RelationshipType", &key(kind)) == Some("contains"));
        if contains || is_distribution(properties) {
            for from in objects(properties, "from").filter(can_contain) {
                for to in objects(properties, "to") {
                    let containers = found.entry(to.clone()).or_default();
                    containers.insert(from.clone());
                }
            }
        }
    }
    found
}

/// Elements with an equal identity are one. A build without a known input or output has none,
/// because builds of different products can have equal properties.
fn identity(
    contents: &Contents,
    of_builds: &InputsAndOutputs,
    node: &Term,
    properties: &Properties,
) -> Option<String> {
    let mut text = contents.of(properties);
    if !is_a(properties, "build_Build") {
        return Some(text);
    }
    let ends = of_builds.get(node)?;
    let is_known = |to: &Term| !is_none(to) && !NO_ASSERTIONS.contains(&&*short(&key(to)));
    if !ends.iter().any(|(_, to)| is_known(to)) {
        return None;
    }
    let ends = ends.iter().map(|(kind, to)| {
        let to = contents.new_name.get(to).unwrap_or(to);
        format!("\n{kind} {}", key(to))
    });
    text.extend(ends.collect::<BTreeSet<String>>());
    Some(text)
}

/// The inputs that state a value, and the newest date of these statements.
#[derive(Default)]
struct Stated {
    places: BTreeSet<usize>,
    newest: Option<(String, usize)>,
    has_undated: bool,
}

impl Stated {
    fn add(&mut self, place: usize, date: Option<String>) {
        self.places.insert(place);
        self.has_undated |= date.is_none();
        self.newest = self.newest.take().max(date.map(|date| (date, place)));
    }
}

/// A property whose values change over time.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct DatedField {
    node: Term,
    property: &'static str,
    /// The key of a `DictionaryEntry`.
    key: Option<String>,
}

/// What one input states about a `DatedField`.
#[derive(Debug, Clone, Default)]
struct Claimed {
    values: BTreeSet<String>,
    date: Option<String>,
}

struct Merger<'s> {
    settings: &'s Settings<'s>,
    resolutions: &'s Resolutions,
    used: HashSet<usize>,
    new: NewDocument,
    collections: HashSet<Term>,
    out: Graph,
    names: Vec<String>,
    profiles: Vec<BTreeSet<Term>>,
    replaced_by: HashMap<Term, Term>,
    conflicts: Vec<Conflict>,
    distribution_files: BTreeMap<(Term, Term), Stated>,
    dated_values: BTreeMap<DatedField, BTreeMap<usize, Claimed>>,
    /// The names of the components with a dated value or a distribution file, in each input.
    names_of: HashMap<Term, Vec<String>>,
    not_in_an_sbom_yet: BTreeMap<Term, String>,
    stated_by_inputs: Vec<OfInput>,
    joined_ends: BTreeSet<JoinedEnds>,
    removed: HashSet<Term>,
}

type LicenseOf = (Term, Field);

fn license_of(properties: &Properties) -> Option<LicenseOf> {
    let kind = objects(properties, "relationshipType").next()?;
    let Term::Iri(kind) = kind else { return None };
    let field = match member("RelationshipType", kind)? {
        "hasDeclaredLicense" => Field::DeclaredLicense,
        "hasConcludedLicense" => Field::ConcludedLicense,
        _ => return None,
    };
    Some((objects(properties, "from").next()?.clone(), field))
}

fn licensed(graph: &Graph) -> HashMap<LicenseOf, Vec<Term>> {
    let mut found: HashMap<LicenseOf, Vec<Term>> = HashMap::new();
    for (node, properties) in &graph.nodes {
        if let Some(license) = license_of(properties) {
            found.entry(license).or_default().push(node.clone());
        }
    }
    found
}

struct License<'g> {
    node: &'g Term,
    licenses: BTreeSet<String>,
    other_properties: BTreeMap<&'g Iri, Vec<String>>,
}

impl License<'_> {
    fn is_equal(&self, other: &License) -> bool {
        self.licenses == other.licenses && self.other_properties == other.other_properties
    }

    fn agrees(&self, other: &License) -> bool {
        let mut properties = self.other_properties.iter();
        properties.all(|(property, values)| {
            let other = other.other_properties.get(property);
            other.is_none_or(|other| other == values)
        })
    }
}

fn read_license<'g>(contents: &Contents<'g>, licenses: &Licenses, node: &'g Term) -> License<'g> {
    let properties = &contents.graph.nodes[node];
    let values = objects(properties, "to").filter(|license| !says_nothing(license));
    let values = values.map(|license| licenses.value(license));
    let values = values.filter(|value| !NO_ASSERTIONS.contains(&&*value.shown));
    let other = properties.iter().filter(|(property, _)| {
        let property = short(property);
        property != "to" && property != "creationInfo"
    });
    License {
        node,
        licenses: values.map(|value| value.compared).collect(),
        other_properties: other
            .map(|(property, values)| (property, sorted_contents(contents, values)))
            .collect(),
    }
}

type OfOneLicense = (Vec<Term>, Vec<Term>);

fn pair_by_content(first: &[License], last: &[License]) -> Vec<(Term, Term)> {
    let mut is_used = vec![false; first.len()];
    let mut pairs = Vec::new();
    let mut open = Vec::from_iter(last);
    for is_partner in [
        |a: &License, b: &License| a.node == b.node,
        |a: &License, b: &License| a.is_equal(b),
        |a: &License, b: &License| a.licenses == b.licenses && a.agrees(b),
        |a: &License, b: &License| a.licenses == b.licenses && !b.licenses.is_empty(),
    ] {
        open.retain(|b| {
            let found = (0..first.len()).find(|a| !is_used[*a] && is_partner(&first[*a], b));
            if let Some(a) = found {
                is_used[a] = true;
                pairs.push((b.node.clone(), first[a].node.clone()));
            }
            found.is_none()
        });
    }
    for b in open {
        let says_all = |a: &License| {
            let mut properties = b.other_properties.iter();
            a.licenses.is_superset(&b.licenses)
                && properties
                    .all(|(property, values)| a.other_properties.get(property) == Some(values))
        };
        let has_equal_license = first.iter().any(|a| a.licenses == b.licenses);
        let partner = match first.iter().position(says_all) {
            None if has_equal_license || b.licenses.is_empty() => None,
            None => is_used.iter().position(|is_used| !is_used),
            found => found,
        };
        if let Some(a) = partner {
            is_used[a] = true;
            pairs.push((b.node.clone(), first[a].node.clone()));
        }
    }
    pairs
}

struct WithJoinedEnds {
    relationship: Term,
    component: Term,
    kind: String,
    has_other_targets: bool,
}

fn remove_joined_targets(graph: &mut Graph, new_name: &HashMap<Term, Term>) -> Vec<WithJoinedEnds> {
    let mut found = Vec::new();
    for (node, properties) in &graph.nodes {
        let Some(from) = objects(properties, "from").next() else {
            continue;
        };
        let new_from = new_name.get(from).unwrap_or(from);
        let is_joined = |to: &&Term| *to != from && new_name.get(*to).unwrap_or(to) == new_from;
        let joined: HashSet<Term> = objects(properties, "to")
            .filter(is_joined)
            .cloned()
            .collect();
        if !joined.is_empty() {
            let kind = objects(properties, "relationshipType").next().map(key);
            let kind = kind.unwrap_or_default();
            let kind = member("RelationshipType", &kind)
                .unwrap_or(&kind)
                .to_owned();
            found.push((node.clone(), new_from.clone(), kind, joined));
        }
    }
    let found = found
        .into_iter()
        .map(|(relationship, component, kind, joined)| {
            retain_objects(graph, &relationship, "to", |to| !joined.contains(to));
            let left = graph.nodes.get(&relationship);
            WithJoinedEnds {
                has_other_targets: left.is_some_and(|of| objects(of, "to").next().is_some()),
                relationship,
                component,
                kind,
            }
        });
    found.collect()
}

struct Pair<'c> {
    first: &'c Component,
    last: &'c Component,
}

pub fn merge(
    parts: Vec<Part>,
    resolutions: &Resolutions,
    settings: &Settings,
) -> Result<Merged, String> {
    let ids = parts.iter().flat_map(|part| document_ids(&part.graph));
    let ids: Vec<String> = ids.collect();
    let namespace = match settings.namespace {
        Some(namespace) => namespace.to_owned(),
        None => format!("urn:bomsmith:merge:{}#", &digest(&ids.join("\n"))[..32]),
    };
    let new = NewDocument::new(&namespace);
    let nodes = parts.iter().flat_map(|part| &part.graph.nodes);
    let collections = nodes.filter(|(_, properties)| is_collection(properties));
    let collections = collections.map(|(node, _)| node);
    let collections = collections.chain([&new.document, &new.sbom]).cloned();
    let mut merger = Merger {
        settings,
        resolutions,
        used: HashSet::new(),
        collections: collections.collect(),
        new,
        out: Graph::default(),
        names: Vec::new(),
        profiles: Vec::new(),
        replaced_by: HashMap::new(),
        conflicts: Vec::new(),
        distribution_files: BTreeMap::new(),
        dated_values: BTreeMap::new(),
        names_of: HashMap::new(),
        not_in_an_sbom_yet: BTreeMap::new(),
        stated_by_inputs: Vec::new(),
        joined_ends: BTreeSet::new(),
        removed: HashSet::new(),
    };
    let mut inputs = Vec::new();
    for (place, part) in parts.into_iter().enumerate() {
        inputs.push(merger.add(place, part)?);
    }
    let input_names: Vec<&str> = inputs.iter().map(|input| &*input.name).collect();
    let replaced = merger.drop_older_statements(&input_names);
    let components = Sbom::new(&merger.out, settings.classes).components;
    let is_complete = merger.conflicts.iter().all(|conflict| conflict.is_resolved);
    let repeated = match is_complete {
        true => count_by_repeated_label(&components),
        false => BTreeMap::new(),
    };
    let corrected = match is_complete {
        true => reconcile_dependencies(&mut merger.out),
        false => Corrected::default(),
    };
    let label_of: HashMap<&Term, String> = components.iter().map(|c| (&c.node, label(c))).collect();
    let (repeated_files, repeated_vulnerabilities) = match is_complete {
        true => (
            count_repeated_files(
                &containers(&merger.out, &merger.collections),
                &components,
                &label_of,
            ),
            count_repeated_vulnerabilities(&merger.out),
        ),
        false => Default::default(),
    };
    let named = |node: &Term| {
        label_of
            .get(node)
            .cloned()
            .unwrap_or_else(|| key(node).into())
    };
    let none = corrected
        .contradicted_none
        .iter()
        .map(|node| (named(node), "none"));
    let complete = corrected
        .contradicted_complete
        .iter()
        .map(|node| (named(node), "complete"));
    let mut corrected: Vec<_> = none.chain(complete).collect();
    corrected.sort_unstable();
    let components = components.len();
    let unused = (0..resolutions.resolve.len()).filter(|place| !merger.used.contains(place));
    let unused = unused.map(|place| place + 1).collect();
    let is_only_vex = inputs.iter().all(|input| input.has_only_vex);
    let content = if is_only_vex {
        Content::OnlyVex
    } else {
        Content::Sbom
    };
    let of_sboms = inputs.iter().zip(&merger.profiles);
    let of_sboms = of_sboms.filter(|(input, _)| is_only_vex || !input.has_only_vex);
    let profiles = of_sboms.map(|(_, profiles)| profiles.clone());
    let profiles = profiles.reduce(|a, b| &a & &b).unwrap_or_default();
    for (input, of_input) in inputs.iter_mut().zip(&merger.profiles) {
        if !input.has_only_vex && *of_input != profiles {
            input.left_out.insert("profileConformance".to_owned());
        }
    }
    for profile in profiles {
        let property = iri("profileConformance");
        merger.out.insert(&merger.new.document, &property, profile);
    }
    let names = || merger.names.join(", ");
    let name = settings.name.map_or_else(names, str::to_owned);
    if is_complete {
        if content == Content::Sbom {
            let is_sbom: Vec<bool> = inputs.iter().map(|input| !input.has_only_vex).collect();
            let (stated, new) = (&merger.stated_by_inputs, &merger.new);
            let quoted = quote(stated, &is_sbom, new, &mut merger.out);
            for (input, quoted) in inputs.iter_mut().zip(quoted) {
                input.in_annotation = quoted.in_annotation;
                input.left_out.extend(quoted.left_out);
            }
        } else {
            for (input, stated) in inputs.iter_mut().zip(&merger.stated_by_inputs) {
                input.left_out.extend(stated.names_of_texts());
            }
        }
        merger.remove_imports_of_removed();
        remove_unused_nodes(&mut merger.out);
        merger
            .new
            .write(&name, settings.time, content, &mut merger.out);
    }
    Ok(Merged {
        graph: is_complete.then_some(merger.out),
        conflicts: merger.conflicts,
        replaced,
        inputs,
        components,
        repeated,
        repeated_files,
        repeated_vulnerabilities,
        joined_ends: merger.joined_ends,
        corrected_statement_of_component: corrected,
        unused,
        only_in_vex: if is_only_vex {
            Vec::new()
        } else {
            merger.not_in_an_sbom_yet.into_values().collect()
        },
    })
}

impl Merger<'_> {
    fn add(&mut self, place: usize, part: Part) -> Result<Input, String> {
        let Rest {
            mut graph,
            of_document,
            mut of_sbom,
            mut left_out,
            texts,
            names,
            profiles,
            has_only_vex,
        } = self.new.take_out(&format!("m{place}-"), &part.graph, true);
        self.names.extend(names);
        self.profiles.push(profiles);
        let mut stated = OfInput::new(&part.graph, texts);
        drop(part.graph);
        let classes = self.settings.classes;
        let of_first = Sbom::new(&self.out, classes).components;
        let of_last = Sbom::new(&graph, classes).components;
        let keeps_its_name = |(node, _): &(&Term, &Term)| {
            let own = graph.nodes.get(node);
            own.is_none_or(|properties| is_a(properties, "build_Build"))
        };
        let replaced = self.replaced_by.iter().filter(keeps_its_name);
        let mut new_name: HashMap<Term, Term> = replaced
            .map(|(node, new)| (node.clone(), new.clone()))
            .collect();
        let contained = Contained {
            in_first: &containers(&self.out, &self.collections),
            in_last: &containers(&graph, &self.collections),
            name_in_first: &new_name,
        };
        let pairs: Vec<Pair> = same(&of_first, &of_last, &contained)
            .into_iter()
            .enumerate()
            .filter_map(|(a, b)| {
                let (first, last) = (&of_first[a], &of_last[b?]);
                Some(Pair { first, last })
            })
            .collect();
        let of_pairs = pairs.iter();
        new_name.extend(of_pairs.map(|pair| (pair.last.node.clone(), pair.first.node.clone())));
        let mut dropped = Dropped::default();
        let joins_first =
            self.decide_licenses(&graph, &pairs, &part.name, &mut new_name, &mut dropped);
        if !self.resolutions.has_decided_statuses {
            self.decide_statuses(&mut graph, &pairs, &part.name, &new_name, &mut dropped);
        }
        let mut remove = |from: &mut Graph, lost: Vec<Term>| -> Vec<Term> {
            let removed = remove_with_dependents(from, lost.clone());
            let lost: HashSet<Term> = lost.into_iter().collect();
            for (_, of) in removed.iter().filter(|(node, _)| !lost.contains(node)) {
                let kind = match is_a(of, "Annotation") {
                    true => "annotation",
                    false => "relationship",
                };
                left_out.insert(format!("{kind} of a relationship"));
            }
            of_sbom.retain(|(_, value)| !removed.contains_key(value));
            removed.into_keys().collect()
        };
        self.removed.extend(remove(&mut self.out, dropped.of_first));
        self.removed.extend(remove(&mut graph, dropped.of_last));
        // Without the joined targets, more relationships are equal, and equal elements join more ends.
        let mut has_equal_elements = false;
        loop {
            let external = self.external_names(&new_name);
            let mut has_joined_ends = false;
            for (of, names) in [(&mut self.out, &external), (&mut graph, &new_name)] {
                let found = remove_joined_targets(of, names);
                has_joined_ends |= !found.is_empty();
                let without_target = found.iter().filter(|of| !of.has_other_targets);
                let without_target = without_target.map(|of| of.relationship.clone());
                self.removed.extend(remove(of, without_target.collect()));
                self.joined_ends.extend(found.into_iter().map(|found| {
                    let mut components = of_first.iter().chain(&of_last);
                    let component = components.find(|c| c.node == found.component);
                    JoinedEnds {
                        component: component
                            .map_or_else(|| key(&found.component).into_owned(), label),
                        relationship_type: found.kind,
                    }
                }));
            }
            if has_equal_elements && !has_joined_ends {
                break;
            }
            self.find_equal_elements(&graph, &of_last, &mut new_name);
            has_equal_elements = true;
        }
        while !self.removed.is_empty() {
            let has_gone_name = |(_, new): &(&Term, &Term)| self.removed.contains(new);
            let other_names = new_name.iter().filter(has_gone_name).map(|(node, _)| node);
            let is_gone = |node: &&Term| {
                !self.out.nodes.contains_key(*node) && !graph.nodes.contains_key(*node)
            };
            let names = self.removed.iter().chain(other_names);
            let gone: Vec<Term> = names.filter(is_gone).cloned().collect();
            let mut users = remove(&mut self.out, gone.clone());
            users.extend(remove(&mut graph, gone));
            if users.is_empty() {
                break;
            }
            self.removed.extend(users);
        }
        of_sbom.retain(|(_, value)| {
            let is_left = |graph: &Graph| graph.nodes.contains_key(value);
            !self.removed.contains(value) || is_left(&self.out) || is_left(&graph)
        });
        let external = self.external_names(&new_name);
        self.check_identifiers(&graph, &of_last, &pairs, &new_name, &part.name)?;
        self.rename_external(&external);
        self.replaced_by.extend(new_name.clone());
        stated.add_elements(&graph, &self.new, &new_name);
        let in_out = |node: &Term| new_name.get(node).unwrap_or(node).clone();
        let mut named: BTreeSet<&Term> = BTreeSet::new();
        for (_, field, value) in dated_values(&graph) {
            let node = field.node.clone();
            named.extend(graph.nodes.get_key_value(&node).map(|(node, _)| node));
            let field = DatedField {
                node: in_out(&node),
                ..field
            };
            let claimed = self.dated_values.entry(field).or_default();
            let claimed = claimed.entry(place).or_default();
            claimed.values.insert(value);
            claimed.date = claimed.date.take().max(created(&graph, &node));
        }
        for (package, file) in distribution_files(&graph) {
            named.insert(package);
            let link = (in_out(package), in_out(file));
            let stated = self.distribution_files.entry(link).or_default();
            stated.add(place, created(&graph, file));
        }
        for component in of_last.iter().filter(|c| named.contains(&c.node)) {
            let names = self.names_of.entry(in_out(&component.node)).or_default();
            names.push(label(component));
        }
        let of_pair: HashMap<&Term, &Pair> =
            pairs.iter().map(|pair| (&pair.last.node, pair)).collect();
        for (node, properties) in &graph.nodes {
            if matches!(node, Term::Blank(_)) {
                continue;
            }
            let target = new_name.get(node).unwrap_or(node).clone();
            let copy = Copy {
                graph: &graph,
                new_name: &new_name,
                skipped: HashSet::new(),
            };
            match (self.out.nodes.contains_key(&target), of_pair.get(node)) {
                (false, _) => copy.all(properties, &target, &mut self.out),
                (true, Some(pair)) => {
                    self.combine(
                        copy,
                        &target,
                        properties,
                        Some(pair),
                        &part.name,
                        has_only_vex,
                    );
                }
                (true, None) => {
                    let own;
                    let properties = if joins_first.contains(node) {
                        own = without(properties, "to");
                        &own
                    } else {
                        properties
                    };
                    self.combine(copy, &target, properties, None, &part.name, has_only_vex);
                }
            }
        }
        if has_only_vex {
            let paired: HashSet<&Term> = pairs.iter().map(|pair| &pair.last.node).collect();
            let new = of_last.iter().filter(|of| !paired.contains(&of.node));
            let new = new.map(|component| (component.node.clone(), label(component)));
            let external = external_products(&graph).into_iter();
            let external = external.map(|node| new_name.get(node).unwrap_or(node));
            let external = external.filter(|node| !self.out.nodes.contains_key(*node));
            let external = external.map(|node| (node.clone(), key(node).into_owned()));
            self.not_in_an_sbom_yet.extend(new.chain(external));
        } else {
            self.not_in_an_sbom_yet.retain(|node, _| {
                !graph.nodes.contains_key(node) && pairs.iter().all(|pair| pair.first.node != *node)
            });
        }
        let copy = Copy {
            graph: &graph,
            new_name: &new_name,
            skipped: HashSet::new(),
        };
        for (target, properties) in [
            (self.new.document.clone(), of_document),
            (self.new.sbom.clone(), of_sbom),
        ] {
            let mut values = Graph::default();
            for (property, value) in properties {
                values.insert(&target, &property, value);
            }
            for (property, values) in values.nodes.get(&target).into_iter().flatten() {
                if *property == iri("extension") {
                    left_out.insert("extension".to_owned());
                    continue;
                }
                if let Some(whole) = WHOLE.iter().find(|whole| *property == iri(whole)) {
                    stated.add_values(&graph, whole, values);
                }
                self.add_to_document(&copy, &target, property, values, &part.name);
            }
        }
        self.stated_by_inputs.push(stated);
        Ok(Input {
            name: part.name,
            components: of_last.len(),
            merged: pairs.len(),
            left_out,
            in_annotation: BTreeSet::new(),
            has_only_vex,
        })
    }

    fn remove_imports_of_removed(&mut self) {
        let document = self.document_properties();
        let is_gone = |import: &&Term| {
            let map = self.out.nodes.get(*import);
            let id = map.and_then(|map| objects(map, "externalSpdxId").next());
            let id = id.map(|id| Term::Iri(key(id).as_ref().into()));
            id.is_some_and(|id| self.removed.contains(&id) && !self.out.nodes.contains_key(&id))
        };
        let gone: HashSet<&Term> = objects(&document, "import").filter(is_gone).collect();
        retain_objects(&mut self.out, &self.new.document, "import", |import| {
            !gone.contains(import)
        });
    }

    fn external_names(&self, new_name: &HashMap<Term, Term>) -> HashMap<Term, Term> {
        let document = self.document_properties();
        let external = objects(&document, "import")
            .filter_map(|import| objects(self.out.nodes.get(import)?, "externalSpdxId").next())
            .map(|id| Term::Iri(key(id).as_ref().into()))
            .filter_map(|id| Some((id.clone(), new_name.get(&id)?.clone())));
        external.filter(|(id, new)| id != new).collect()
    }

    fn rename_external(&mut self, external: &HashMap<Term, Term>) {
        if external.is_empty() {
            return;
        }
        let mut out = Graph::default();
        for node in &self.out.subjects_in_insertion_order {
            let Some(properties) = self.out.nodes.get(node) else {
                continue;
            };
            for (property, objects) in properties {
                for object in objects.in_insertion_order() {
                    out.insert(node, property, renamed(external, property, object));
                }
            }
        }
        self.out = out;
    }

    fn document_properties(&self) -> Properties {
        let properties = self.out.nodes.get(&self.new.document);
        properties.cloned().unwrap_or_default()
    }

    fn add_to_document(
        &mut self,
        copy: &Copy,
        target: &Term,
        property: &Iri,
        value: &Objects,
        input: &str,
    ) {
        let first = self.out.nodes.get(target).and_then(|of| of.get(property));
        let Some(first) = first.cloned() else {
            copy.objects(property, value, target, &mut self.out);
            return;
        };
        if !(self.settings.has_one_value)(property) {
            self.add_new(copy, property, value, target, &HashSet::new());
            return;
        }
        // One data license can be a listed license in one input and an expression in another.
        let (of_first, of_last) = (shown_in(&self.out, &first), shown_in(copy.graph, value));
        if of_first == of_last || is_unknown(value) {
            return;
        }
        let field = field_name(property);
        let labels = ["the document".to_owned()];
        if is_unknown(&first) || self.decide(&labels, &field, of_first, of_last, input) == Use::Last
        {
            if let Some(properties) = self.out.nodes.get_mut(target) {
                properties.remove(property);
            }
            copy.objects(property, value, target, &mut self.out);
        }
    }

    fn check_identifiers(
        &self,
        graph: &Graph,
        components: &[Component],
        pairs: &[Pair],
        new_name: &HashMap<Term, Term>,
        input: &str,
    ) -> Result<(), String> {
        let paired: HashSet<&Term> = pairs.iter().map(|pair| &pair.last.node).collect();
        let components: HashSet<&Term> = components.iter().map(|c| &c.node).collect();
        let nothing = HashMap::new();
        let of_first = Contents {
            graph: &self.out,
            new_name: &nothing,
            reads_licenses: true,
        };
        let of_last = Contents {
            graph,
            new_name,
            reads_licenses: true,
        };
        let is_one = |first: &Properties, last: &Properties| {
            let name = iri("name");
            let is_named = first.get(&name).is_some() || last.get(&name).is_some();
            let is_class = |of: &Properties| types(of).cloned().collect::<Vec<_>>();
            if is_class(first) != is_class(last) || first.get(&name) != last.get(&name) {
                return false;
            }
            if is_statement(first) && authors(&self.out, first) != authors(graph, last) {
                return false;
            }
            let mut of_both = last.iter().filter_map(|(property, last)| {
                (!CAN_DIFFER.contains(&&*short(property))).then_some((
                    property,
                    first.get(property)?,
                    last,
                ))
            });
            is_named
                || of_both.all(|(property, first, last)| {
                    let has_unknown = is_unknown(first) || is_unknown(last);
                    let first = sorted_contents(&of_first, first);
                    let last = sorted_contents(&of_last, last);
                    first == last
                        || (*property != iri("to")
                            && (has_unknown || last.iter().any(|value| first.contains(value))))
                })
        };
        for (node, properties) in &graph.nodes {
            let is_checked = !matches!(node, Term::Blank(_))
                && !paired.contains(node)
                && new_name.get(node).is_none_or(|new| new == node);
            let Some(first) = self.out.nodes.get(node).filter(|_| is_checked) else {
                continue;
            };
            if components.contains(node) || !is_one(first, properties) {
                return Err(format!(
                    "{input}: {} is another element in an input before it",
                    key(node)
                ));
            }
        }
        Ok(())
    }

    fn drop_older_statements(&mut self, input_names: &[&str]) -> Vec<Replaced> {
        let files = std::mem::take(&mut self.distribution_files);
        let values = std::mem::take(&mut self.dated_values);
        if files.is_empty() && values.is_empty() {
            return Vec::new();
        }
        let components = Sbom::new(&self.out, self.settings.classes).components;
        let components: HashMap<&Term, &Component> =
            components.iter().map(|c| (&c.node, c)).collect();
        let mut replaced = self.drop_older_files(&files, &components, input_names);
        replaced.extend(self.drop_older_values(values, input_names));
        replaced
    }

    fn drop_older_files(
        &mut self,
        stated: &BTreeMap<(Term, Term), Stated>,
        components: &HashMap<&Term, &Component>,
        input_names: &[&str],
    ) -> Vec<Replaced> {
        let mut by_name: BTreeMap<(&Term, &str), Vec<(&Component, &Stated)>> = BTreeMap::new();
        for ((package, file), stated) in stated {
            if let Some(file) = components.get(file)
                && let Some(name) = file.shown(Field::Name)
            {
                let files = by_name.entry((package, name)).or_default();
                files.push((file, stated));
            }
        }
        let mut replaced = Vec::new();
        let mut lost: HashSet<(Term, Term)> = HashSet::new();
        for ((package, name), files) in by_name {
            let shown_file = |file| format!("{name} {}", shown(file, Field::Hashes));
            let values = files.iter().map(|(file, of)| (shown_file(file), *of));
            let differ =
                |a: usize, b: usize| !different_algorithms(files[a].0, files[b].0).is_empty();
            let (older, of_package) = self.older_files(
                &self.labels_of(package),
                &Vec::from_iter(values),
                differ,
                input_names,
            );
            let older = older.into_iter().map(|place| files[place].0.node.clone());
            lost.extend(older.map(|file| (package.clone(), file)));
            replaced.extend(of_package);
        }
        remove_distribution_files(&mut self.out, &lost);
        replaced
    }

    fn labels_of(&self, node: &Term) -> Vec<String> {
        let names = self.names_of.get(node).cloned();
        names.unwrap_or_else(|| vec![key(node).into_owned()])
    }

    /// The newest input that states a field decides about all its values.
    fn drop_older_values(
        &mut self,
        stated: BTreeMap<DatedField, BTreeMap<usize, Claimed>>,
        input_names: &[&str],
    ) -> Vec<Replaced> {
        let mut replaced = Vec::new();
        let mut kept: BTreeMap<DatedField, BTreeSet<String>> = BTreeMap::new();
        for (field, mut claims) in stated {
            if !self.out.nodes.contains_key(&field.node) {
                continue;
            }
            let says_something = |claimed: &Claimed| claimed.values.iter().any(|v| v != NO_SUPPORT);
            if field.property == "supportLevel" && claims.values().any(says_something) {
                for claimed in claims.values_mut() {
                    claimed.values.remove(NO_SUPPORT);
                }
                claims.retain(|_, claimed| !claimed.values.is_empty());
            }
            let values = self.newest_values(&field, &claims, input_names, &mut replaced);
            kept.insert(field, values);
        }
        for (object, field, value) in dated_values(&self.out) {
            if kept.get(&field).is_some_and(|kept| !kept.contains(&value)) {
                let is_other = |of: &Term| *of != object;
                retain_objects(&mut self.out, &field.node, field.property, is_other);
            }
        }
        replaced
    }

    fn newest_values(
        &mut self,
        field: &DatedField,
        claims: &BTreeMap<usize, Claimed>,
        input_names: &[&str],
        replaced: &mut Vec<Replaced>,
    ) -> BTreeSet<String> {
        let name = field_name(&iri(field.property));
        let shown = |values: &BTreeSet<String>| {
            let values = values.iter().map(|value| match &field.key {
                Some(key) => format!("{key} {value}"),
                None => value.clone(),
            });
            Vec::from_iter(values).join(", ")
        };
        let labels = self.labels_of(&field.node);
        let has_entry = self.entry_for(&name, &labels).is_some();
        if has_entry {
            let Some((_, first)) = claims.first_key_value() else {
                return BTreeSet::new();
            };
            let mut decides = first;
            for (place, last) in claims.iter().filter(|(_, of)| of.values != first.values) {
                let (a, b) = (shown(&first.values), shown(&last.values));
                if self.decide(&labels, &name, a, b, input_names[*place]) == Use::Last {
                    decides = claims.values().next_back().unwrap_or(first);
                }
            }
            return decides.values.clone();
        }
        let is_dated = claims.values().all(|of| of.date.is_some());
        let newest = (claims.iter())
            .max_by_key(|(place, of)| (of.date.as_ref().filter(|_| is_dated), **place));
        let Some((place, newest)) = newest else {
            return BTreeSet::new();
        };
        let lost = claims.values().flat_map(|of| &of.values);
        let lost: BTreeSet<&String> = lost.filter(|v| !newest.values.contains(*v)).collect();
        for value in lost {
            let of_value = claims.values().filter(|of| of.values.contains(value));
            let older_created = of_value.filter_map(|of| of.date.clone()).max();
            replaced.push(Replaced {
                label: labels[0].clone(),
                field: name.clone(),
                older: shown(&BTreeSet::from([value.clone()])),
                by_order: !is_dated || older_created == newest.date,
                older_created,
                newer: shown(&newest.values),
                newer_created: newest.date.clone(),
                newer_input: input_names[*place].to_owned(),
            });
        }
        newest.values.clone()
    }

    /// The places of the files that leave the output: a file stays unless a newer input without it has other checksums.
    fn older_files(
        &mut self,
        labels: &[String],
        files: &[(String, &Stated)],
        differ: impl Fn(usize, usize) -> bool,
        input_names: &[&str],
    ) -> (BTreeSet<usize>, Vec<Replaced>) {
        let has_entry = self.entry_for("hashes", labels).is_some();
        let mut by_input: Vec<usize> = (0..files.len()).collect();
        by_input.sort_by_key(|place| files[*place].1.places.first().copied());
        let is_dated = files.iter().all(|(_, of)| !of.has_undated);
        let age = |file: usize| match &files[file].1.newest {
            Some((date, place)) if is_dated => (Some(date), Some(place)),
            _ => (None, files[file].1.places.last()),
        };
        let mut newer_of: BTreeMap<usize, usize> = BTreeMap::new();
        let mut lost = BTreeSet::new();
        for (at, &a) in by_input.iter().enumerate() {
            for &b in &by_input[at + 1..] {
                let (of_a, of_b) = (&files[a].1.places, &files[b].1.places);
                if !of_a.is_disjoint(of_b) || !differ(a, b) {
                    continue;
                }
                if has_entry {
                    let input = input_names[of_b.last().copied().unwrap_or_default()];
                    let (first, last) = (files[a].0.clone(), files[b].0.clone());
                    let decides = self.decide(labels, "hashes", first, last, input);
                    let is_first_lost = decides == Use::Last && of_a.last() < of_b.last();
                    lost.insert(if is_first_lost { a } else { b });
                    continue;
                }
                let (older, newer) = if age(a) < age(b) { (a, b) } else { (b, a) };
                let newest = newer_of.entry(older).or_insert(newer);
                if age(*newest) < age(newer) {
                    *newest = newer;
                }
            }
        }
        lost.extend(newer_of.keys());
        let replaced = newer_of.into_iter().map(|(older, newer)| {
            let date = |file: usize| files[file].1.newest.as_ref().map(|(date, _)| date.clone());
            let place = age(newer).1.copied().unwrap_or_default();
            Replaced {
                label: labels[0].clone(),
                field: "hashes".to_owned(),
                older: files[older].0.clone(),
                by_order: !is_dated || date(older) == date(newer),
                older_created: date(older),
                newer: files[newer].0.clone(),
                newer_created: date(newer),
                newer_input: input_names[place].to_owned(),
            }
        });
        let replaced = replaced.collect();
        (lost, replaced)
    }

    fn decide_licenses(
        &mut self,
        graph: &Graph,
        pairs: &[Pair],
        input: &str,
        new_name: &mut HashMap<Term, Term>,
        dropped: &mut Dropped,
    ) -> HashSet<Term> {
        let mut equal: Vec<OfOneLicense> = Vec::new();
        let (of_first, of_last) = (licensed(&self.out), licensed(graph));
        for pair in pairs {
            for field in [Field::DeclaredLicense, Field::ConcludedLicense] {
                let of = |of: &HashMap<LicenseOf, Vec<Term>>, component: &Component| {
                    of.get(&(component.node.clone(), field)).cloned()
                };
                let (Some(first), Some(last)) =
                    (of(&of_first, pair.first), of(&of_last, pair.last))
                else {
                    continue;
                };
                let values = |c: &Component| c.values.get(&field).cloned().unwrap_or_default();
                let (value_of_first, value_of_last) = (values(pair.first), values(pair.last));
                let is_equal = value_of_first == value_of_last || value_of_last.is_empty();
                if !is_equal && value_of_first.is_empty() {
                    dropped.of_first.extend(first);
                    continue;
                }
                if !is_equal {
                    let shown = |c: &Component| shown(c, field);
                    let (a, b) = (shown(pair.first), shown(pair.last));
                    match self.decide(&labels(pair), field.name(), a, b, input) {
                        Use::First => dropped.of_last.extend(last),
                        Use::Last => dropped.of_first.extend(first),
                    }
                    continue;
                }
                equal.push((first, last));
            }
        }
        let pairs = self.pair_licenses(graph, &equal, new_name);
        let joins_first = pairs.iter().map(|(last, _)| last.clone()).collect();
        new_name.extend(pairs);
        joins_first
    }

    fn pair_licenses(
        &self,
        graph: &Graph,
        equal: &[OfOneLicense],
        new_name: &HashMap<Term, Term>,
    ) -> Vec<(Term, Term)> {
        let mut pairs = Vec::new();
        let (single, several): (Vec<_>, Vec<_>) =
            (equal.iter()).partition(|(first, last)| first.len() == 1 && last.len() == 1);
        for (first, last) in single {
            pairs.push((last[0].clone(), first[0].clone()));
        }
        if several.is_empty() {
            return pairs;
        }
        let nothing = HashMap::new();
        let contents = |graph, new_name| Contents {
            graph,
            new_name,
            reads_licenses: false,
        };
        let (of_first, of_last) = (contents(&self.out, &nothing), contents(graph, new_name));
        let licenses_of_first = Licenses::new(&self.out, self.settings.classes);
        let licenses_of_last = Licenses::new(graph, self.settings.classes);
        for (first, last) in several {
            let first = first
                .iter()
                .map(|node| read_license(&of_first, &licenses_of_first, node));
            let last = last
                .iter()
                .map(|node| read_license(&of_last, &licenses_of_last, node));
            let (first, last): (Vec<_>, Vec<_>) = (first.collect(), last.collect());
            pairs.extend(pair_by_content(&first, &last));
        }
        pairs
    }

    fn decide_statuses(
        &mut self,
        graph: &mut Graph,
        pairs: &[Pair],
        input: &str,
        new_name: &HashMap<Term, Term>,
        dropped: &mut Dropped,
    ) {
        let identities = Identities::new(&[&self.out, graph]);
        let of_last = claims(graph, new_name, &identities);
        let of_first = claims(&self.out, new_name, &identities);
        let of_pair: HashMap<&Term, &Pair> =
            pairs.iter().map(|pair| (&pair.first.node, pair)).collect();
        let labels_of = |node: &Term| match of_pair.get(node) {
            Some(pair) => labels(pair),
            None => vec![key(node).into_owned()],
        };
        let (mut lost_of_first, mut lost_of_last) = (Vec::new(), Vec::new());
        for (about, last) in &of_last {
            let first = of_first.get(about);
            let Some(first) = first.filter(|first| first.statuses != last.statuses) else {
                continue;
            };
            let part = about.part.as_ref();
            let part = part.map_or(String::new(), |part| format!(" in {}", labels_of(part)[0]));
            let shown = |claim: &Claim| {
                let texts = |texts: &BTreeSet<String>| Vec::from_iter(texts.clone()).join(", ");
                format!(
                    "{}{part}: {}",
                    texts(&claim.vulnerability_names),
                    texts(&claim.statuses)
                )
            };
            let mut labels = labels_of(&about.product);
            labels.extend(
                first
                    .vulnerability_names
                    .union(&last.vulnerability_names)
                    .cloned(),
            );
            match self.decide(&labels, "vexStatus", shown(first), shown(last), input) {
                Use::First => lost_of_last.push(about.clone()),
                Use::Last => lost_of_first.push(about.clone()),
            }
        }
        let said = |claims: &Claims, lost: &[About]| {
            let lost = lost
                .iter()
                .flat_map(|about| claims[about].statements.clone());
            lost.collect::<Vec<_>>()
        };
        let of_last = take_out_products(graph, &said(&of_last, &lost_of_last));
        dropped.of_last.extend(of_last);
        let of_first = take_out_products(&mut self.out, &said(&of_first, &lost_of_first));
        dropped.of_first.extend(of_first);
    }

    fn find_equal_elements(
        &self,
        graph: &Graph,
        components: &[Component],
        new_name: &mut HashMap<Term, Term>,
    ) {
        self.find_agents(graph, new_name);
        let nothing = HashMap::new();
        let of_first = Contents {
            graph: &self.out,
            new_name: &nothing,
            reads_licenses: false,
        };
        let is_element = |(node, properties): &(&Term, &Properties)| {
            matches!(node, Term::Iri(_)) && properties.get(&iri("creationInfo")).is_some()
        };
        let (mut builds_of_first, builds_of_last) =
            (inputs_and_outputs(&self.out), inputs_and_outputs(graph));
        let name_in_first = |node: &Term| new_name.get(node).unwrap_or(node).clone();
        for (build, ends) in &builds_of_last {
            let build = name_in_first(build);
            if self.out.nodes.contains_key(&build) {
                let ends = ends.iter().map(|(kind, to)| (*kind, name_in_first(to)));
                builds_of_first.entry(build).or_default().extend(ends);
            }
        }
        let known: HashSet<&Term> = Sbom::component_nodes(&self.out).collect();
        let first: HashMap<String, &Term> = (self.out.nodes.iter())
            .filter(is_element)
            .filter(|(node, _)| !known.contains(node))
            .filter_map(|(node, properties)| {
                Some((
                    identity(&of_first, &builds_of_first, node, properties)?,
                    node,
                ))
            })
            .collect();
        let components: HashSet<&Term> = components.iter().map(|c| &c.node).collect();
        let mut open: Vec<(&Term, &Properties)> = graph
            .nodes
            .iter()
            .filter(is_element)
            .filter(|(node, _)| !components.contains(node) && !self.out.nodes.contains_key(node))
            .collect();
        loop {
            let contents = Contents {
                graph,
                new_name: &*new_name,
                reads_licenses: false,
            };
            let found: Vec<(Term, Term)> = open
                .iter()
                .filter(|(node, _)| !new_name.contains_key(node))
                .filter_map(|(node, properties)| {
                    let first =
                        first.get(&identity(&contents, &builds_of_last, node, properties)?)?;
                    Some(((*node).clone(), (*first).clone()))
                })
                .collect();
            if found.is_empty() {
                return;
            }
            new_name.extend(found);
            open.retain(|(node, _)| !new_name.contains_key(node));
        }
    }

    fn find_agents(&self, graph: &Graph, new_name: &mut HashMap<Term, Term>) {
        let agents = |graph: &Graph| -> BTreeMap<(String, String), Vec<Term>> {
            let mut agents: BTreeMap<_, Vec<Term>> = BTreeMap::new();
            for (node, properties) in &graph.nodes {
                let class = AGENTS.iter().find(|class| is_a(properties, class));
                let name = objects(properties, "name").next();
                if let (Some(class), Some(name), Term::Iri(_)) = (class, name, node) {
                    let key = ((*class).to_owned(), key(name).into_owned());
                    agents.entry(key).or_default().push(node.clone());
                }
            }
            agents
        };
        let first = agents(&self.out);
        let nothing = HashMap::new();
        for (key, last) in agents(graph) {
            let (Some([a]), [b]) = (first.get(&key).map(|nodes| &nodes[..]), &last[..]) else {
                continue;
            };
            let (of_a, of_b) = (&self.out.nodes[a], &graph.nodes[b]);
            let identifiers = |graph: &Graph, properties: &Properties| -> HashSet<String> {
                let contents = Contents {
                    graph,
                    new_name: &nothing,
                    reads_licenses: false,
                };
                let identifiers = objects(properties, "externalIdentifier");
                identifiers
                    .map(|identifier| contents.object("", identifier, &mut Vec::new()))
                    .collect()
            };
            let (ids_of_a, ids_of_b) = (identifiers(&self.out, of_a), identifiers(graph, of_b));
            let can_be_one =
                ids_of_a.is_empty() || ids_of_b.is_empty() || !ids_of_a.is_disjoint(&ids_of_b);
            let creation = iri("creationInfo");
            let agrees = of_b.iter().all(|(property, objects)| {
                *property == creation
                    || !(self.settings.has_one_value)(property)
                    || of_a.get(property).is_none_or(|first| first == objects)
            });
            if a != b && can_be_one && agrees && !self.out.nodes.contains_key(b) {
                new_name.insert(b.clone(), a.clone());
            }
        }
    }

    fn entry_for(&self, field: &str, labels: &[String]) -> Option<(usize, Use)> {
        let mut entries = self.resolutions.resolve.iter().enumerate();
        let found = entries.find(|(_, entry)| {
            let is_field = entry.field == field || entry.field == "*";
            let fits_label = |name: &String| {
                labels
                    .iter()
                    .any(|label| fits_with_wildcard(name, Some(label)))
            };
            is_field && entry.name.as_ref().is_none_or(fits_label)
        });
        found.map(|(place, entry)| (place, entry.decides))
    }

    fn decide(
        &mut self,
        labels: &[String],
        field: &str,
        first: String,
        last: String,
        input: &str,
    ) -> Use {
        let entry = self.entry_for(field, labels);
        if let Some((place, _)) = entry {
            self.used.insert(place);
        }
        self.conflicts.push(Conflict {
            label: labels.first().cloned().unwrap_or_default(),
            field: field.to_owned(),
            first,
            last,
            input: input.to_owned(),
            is_resolved: entry.is_some(),
        });
        entry.map_or(Use::First, |(_, decides)| decides)
    }

    fn combine(
        &mut self,
        mut copy: Copy,
        target: &Term,
        properties: &Properties,
        pair: Option<&Pair>,
        input: &str,
        has_only_vex: bool,
    ) {
        let creation = iri("creationInfo");
        let labels = match pair {
            Some(pair) => labels(pair),
            None => vec![key(target).into_owned()],
        };
        self.decide_kept_values(&mut copy, target, properties, &labels, input);
        let hashes = pair.and_then(|pair| self.decide_hashes(pair, target, &labels, input));
        for (property, last) in properties {
            if *property == creation {
                continue;
            }
            let Some(first) = self.out.nodes[target].get(property).cloned() else {
                copy.objects(property, last, target, &mut self.out);
                continue;
            };
            if **property == *RDF_TYPE {
                // The other classes of a component are subclasses of a package.
                if first.contains(&Term::Iri(iri("software_Package"))) && first != *last {
                    if let Some(properties) = self.out.nodes.get_mut(target) {
                        properties.remove(property);
                    }
                    copy.objects(property, last, target, &mut self.out);
                }
                continue;
            }
            if !(self.settings.has_one_value)(property) {
                let of_contents = *property == iri("software_contentIdentifier");
                let skipped = match &hashes {
                    Some((Use::First, _)) if of_contents => continue,
                    Some((Use::Last, _)) if of_contents => {
                        retain_objects(&mut self.out, target, "software_contentIdentifier", |_| {
                            false
                        });
                        HashSet::new()
                    }
                    Some((Use::First, other)) if *property == iri("verifiedUsing") => other.clone(),
                    _ => HashSet::new(),
                };
                self.add_new(&copy, property, last, target, &skipped);
                continue;
            }
            let has_one_name = pair.is_some_and(|pair| has_one_name(pair.first, pair.last));
            let is_equal = self.is_equal(property, &first, &copy, last, has_one_name);
            let field = field_name(property);
            let has_entry = self.entry_for(&field, &labels).is_some();
            let more_exact = match &*field {
                "supplier"
                    if !is_equal && (!has_entry || self.resolutions.has_decided_statuses) =>
                {
                    self.side_with_more_exact_agent(&first, &copy, last)
                }
                _ if has_entry => None,
                "purl" if !is_equal && !self.resolutions.has_decided_statuses => {
                    side_with_more_exact_purl(&first, last)
                }
                _ => None,
            };
            if let Some(more_exact) = more_exact {
                if more_exact == Use::Last {
                    if let Some(properties) = self.out.nodes.get_mut(target) {
                        properties.remove(property);
                    }
                    copy.objects(property, last, target, &mut self.out);
                }
                continue;
            }
            let is_last_guessed = has_only_vex && equals_value_in_purl(properties, property);
            if is_equal || (pair.is_some() && is_last_guessed) || is_unknown(last) {
                continue;
            }
            let is_first_guessed = self.not_in_an_sbom_yet.contains_key(target)
                && equals_value_in_purl(&self.out.nodes[target], property);
            let is_replaced = pair.is_some() && is_first_guessed;
            let decides = if is_replaced || is_unknown(&first) {
                Use::Last
            } else {
                let (mut a, mut b) = (shown_in(&self.out, &first), shown_in(copy.graph, last));
                if a == b {
                    let in_full = |graph: &Graph, objects: &Objects| {
                        let nodes = objects.iter().map(|node| shown_in_full(graph, node));
                        Vec::from_iter(nodes).join(", ")
                    };
                    (a, b) = (in_full(&self.out, &first), in_full(copy.graph, last));
                }
                let (first, last) = (a, b);
                self.decide(&labels, &field, first, last, input)
            };
            if decides == Use::Last {
                if let Some(properties) = self.out.nodes.get_mut(target) {
                    properties.remove(property);
                }
                copy.objects(property, last, target, &mut self.out);
            }
        }
    }

    fn is_equal(
        &self,
        property: &Iri,
        first: &Objects,
        copy: &Copy,
        last: &Objects,
        has_one_name: bool,
    ) -> bool {
        match &*field_name(property) {
            "supplier" => {
                let agents = agent_in(copy, &self.out, first).zip(agent_in(copy, copy.graph, last));
                agents.map_or_else(
                    || copy.contents(last) == contents_in(&self.out, first),
                    |(a, b)| a == b,
                )
            }
            "purl" => {
                let purl =
                    |objects: &Objects| objects.iter().map(|p| canonical_purl(&key(p))).next();
                purl(first) == purl(last)
            }
            "name" if has_one_name => true,
            _ => copy.contents(last) == contents_in(&self.out, first),
        }
    }

    /// SPDX 2 says whether a supplier is a person, and CycloneDX often does not.
    fn side_with_more_exact_agent(
        &self,
        first: &Objects,
        copy: &Copy,
        last: &Objects,
    ) -> Option<Use> {
        let agents = agent_in(copy, &self.out, first).zip(agent_in(copy, copy.graph, last));
        let Some((a, b)) = agents else {
            let is_equal = copy.contents(last) == contents_in(&self.out, first);
            return is_equal.then_some(Use::First);
        };
        let covers = |more: &AgentDetails, less: &AgentDetails| {
            more.name == less.name
                && (less.class == "Agent" || less.class == more.class)
                && less.identifiers.is_subset(&more.identifiers)
        };
        if covers(&a, &b) {
            Some(Use::First)
        } else {
            covers(&b, &a).then_some(Use::Last)
        }
    }

    fn decide_kept_values(
        &mut self,
        copy: &mut Copy,
        target: &Term,
        properties: &Properties,
        labels: &[String],
        input: &str,
    ) {
        let first = kept_values(&self.out, &self.out.nodes[target]);
        if first.is_empty() {
            return;
        }
        for (name, last) in kept_values(copy.graph, properties) {
            let Some(first) = first.get(&name).filter(|first| first.value != last.value) else {
                continue;
            };
            let field = name.rsplit(':').next().unwrap_or(&name);
            let format = match name.starts_with("bomsmith:csaf:") {
                true => "csaf",
                false => "cyclonedx",
            };
            let decides = match field {
                "bom-ref" | "product_id" | "cdx-supplier-text" => Use::First,
                "relationship" | "relationship_id" => continue,
                "licenses"
                    if !self.resolutions.has_decided_statuses
                        && self.entry_for("cyclonedx.licenses", labels).is_none()
                        && let Some(value) = more_detailed_list(&first.value, &last.value) =>
                {
                    let property = iri("extension_cdxPropValue");
                    if let Some(entry) = self.out.nodes.get_mut(&first.entry) {
                        entry.remove(&property);
                    }
                    let value = Term::Literal {
                        text: value.as_str().into(),
                        datatype: xsd("string"),
                    };
                    self.out.insert(&first.entry, &property, value);
                    Use::First
                }
                _ => {
                    let (a, b) = (first.value.clone(), last.value);
                    self.decide(labels, &format!("{format}.{field}"), a, b, input)
                }
            };
            if decides == Use::First {
                copy.skipped.insert(last.entry);
            } else {
                let is_other = |entry: &Term| *entry != first.entry;
                retain_objects(&mut self.out, &first.extension, ENTRIES, is_other);
                if objects(&self.out.nodes[&first.extension], ENTRIES)
                    .next()
                    .is_none()
                {
                    let is_other = |extension: &Term| *extension != first.extension;
                    retain_objects(&mut self.out, target, "extension", is_other);
                }
            }
        }
    }

    fn add_new(
        &mut self,
        copy: &Copy,
        property: &Iri,
        last: &Objects,
        target: &Term,
        skipped: &HashSet<String>,
    ) {
        let nothing = HashMap::new();
        let of_first = Contents {
            graph: &self.out,
            new_name: &nothing,
            reads_licenses: false,
        };
        let first = self.out.nodes[target].get(property);
        let known: HashSet<String> = (first.into_iter().flat_map(Objects::iter))
            .map(|object| of_first.object(property, object, &mut Vec::new()))
            .collect();
        let of_last = copy.as_contents();
        for object in last.in_insertion_order() {
            let is_skipped = algorithm(copy.graph, object).is_some_and(|a| skipped.contains(&a));
            if !is_skipped && !known.contains(&of_last.object(property, object, &mut Vec::new())) {
                copy.one(property, object, target, &mut self.out);
            }
        }
        let all = self.out.nodes[target].get(property);
        // An unknown target beside a known one says that the list has more targets.
        if *property != iri("to")
            && all.is_some_and(|all| all.iter().any(says_nothing) && !is_unknown(all))
        {
            let is_known = |object: &Term| !says_nothing(object);
            retain_objects(&mut self.out, target, &short(property), is_known);
        }
    }

    fn decide_hashes(
        &mut self,
        pair: &Pair,
        target: &Term,
        labels: &[String],
        input: &str,
    ) -> Option<(Use, HashSet<String>)> {
        let other = different_algorithms(pair.first, pair.last);
        if other.is_empty() {
            return None;
        }
        let shown = |component| shown(component, Field::Hashes);
        let (of_first, of_last) = (shown(pair.first), shown(pair.last));
        let decides = self.decide(labels, "hashes", of_first, of_last, input);
        if decides == Use::Last {
            let graph = &self.out;
            let of_first = objects(&graph.nodes[target], "verifiedUsing");
            let is_other =
                |hash: &&Term| algorithm(graph, hash).is_some_and(|a| other.contains(&a));
            let lost: HashSet<Term> = of_first.filter(is_other).cloned().collect();
            retain_objects(&mut self.out, target, "verifiedUsing", |hash| {
                !lost.contains(hash)
            });
        }
        Some((decides, other))
    }
}

const ENTRIES: &str = "extension_cdxProperty";
const CAN_DIFFER: [&str; 6] = [
    "comment",
    "completeness",
    "creationInfo",
    "description",
    "endTime",
    "summary",
];

#[derive(PartialEq)]
struct AgentDetails {
    class: &'static str,
    name: Option<String>,
    identifiers: HashSet<String>,
}

fn agent_in(copy: &Copy, graph: &Graph, objects: &Objects) -> Option<AgentDetails> {
    let agent = graph.nodes.get(objects.iter().next()?)?;
    let class = AGENTS.iter().find(|class| is_a(agent, class))?;
    let contents = Contents {
        graph,
        new_name: copy.new_name,
        reads_licenses: false,
    };
    let identifiers = self::objects(agent, "externalIdentifier");
    let identifiers = identifiers.map(|id| contents.object("", id, &mut Vec::new()));
    let name = self::objects(agent, "name").next();
    Some(AgentDetails {
        class,
        name: name.map(|name| key(name).into_owned()),
        identifiers: identifiers.collect(),
    })
}

fn side_with_more_exact_purl(first: &Objects, last: &Objects) -> Option<Use> {
    let of = |objects: &Objects| {
        Some(with_normal_epoch_and_distro(&canonical_purl(&key(objects
            .iter()
            .next()?))))
    };
    let (first, last) = (of(first)?, of(last)?);
    let path = |purl: &str| purl.split(['?', '#']).next().map(str::to_owned);
    if path(&first) != path(&last) {
        None
    } else if qualifiers_only_add_details(&last, &first) {
        Some(Use::First)
    } else {
        qualifiers_only_add_details(&first, &last).then_some(Use::Last)
    }
}

#[derive(Default)]
struct Dropped {
    of_first: Vec<Term>,
    of_last: Vec<Term>,
}

struct KeptValue {
    extension: Term,
    entry: Term,
    value: String,
}

fn kept_values(graph: &Graph, properties: &Properties) -> BTreeMap<String, KeptValue> {
    let mut found = BTreeMap::new();
    for extension in objects(properties, "extension") {
        let entries = graph.nodes.get(extension);
        for entry in entries.into_iter().flat_map(|of| objects(of, ENTRIES)) {
            let text = |property| {
                let value = objects(graph.nodes.get(entry)?, property).next()?;
                Some(key(value).into_owned())
            };
            let name = text("extension_cdxPropName").filter(|name| name.starts_with("bomsmith:"));
            if let Some((name, value)) = name.zip(text("extension_cdxPropValue")) {
                let (extension, entry) = (extension.clone(), entry.clone());
                found.insert(
                    name,
                    KeptValue {
                        extension,
                        entry,
                        value,
                    },
                );
            }
        }
    }
    found
}

fn without(properties: &Properties, property: &str) -> Properties {
    let mut properties = properties.clone();
    properties.remove(&iri(property));
    properties
}

fn has_one_name(a: &Component, b: &Component) -> bool {
    a.compared(Field::Name) == b.compared(Field::Name)
}

fn labels(pair: &Pair) -> Vec<String> {
    vec![label(pair.first), label(pair.last)]
}

fn shown(component: &Component, field: Field) -> String {
    Vec::from_iter(component.all(field).map(|value| &*value.shown)).join(", ")
}

pub(crate) fn shown_in(graph: &Graph, objects: &Objects) -> String {
    let shown = objects.iter().map(|object| shown_term(graph, object));
    Vec::from_iter(shown).join(", ")
}

fn shown_term(graph: &Graph, term: &Term) -> String {
    let Some(node) = graph.nodes.get(term) else {
        let id = key(term);
        return short(id.strip_prefix("https://spdx.org/licenses/").unwrap_or(&id));
    };
    let names = ["name", "simplelicensing_licenseExpression"];
    let name = names.iter().find_map(|name| objects(node, name).next());
    match name {
        None if matches!(term, Term::Blank(_)) => shown_in_full(graph, term),
        name => key(name.unwrap_or(term)).into_owned(),
    }
}

fn shown_in_full(graph: &Graph, term: &Term) -> String {
    let Some(node) = graph.nodes.get(term) else {
        return key(term).into_owned();
    };
    let is_said = |(property, _): &(&Iri, &Objects)| ***property != *iri("creationInfo");
    let said = node.iter().filter(is_said);
    let said = said.map(|(property, objects)| {
        format!("{}: {}", field_name(property), shown_in(graph, objects))
    });
    format!("({})", Vec::from_iter(said).join(", "))
}

/// The algorithms for which both components have a hash and no value is equal.
fn different_algorithms(first: &Component, last: &Component) -> HashSet<String> {
    let by_algorithm = |component: &Component| {
        let mut found: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for hash in component.all(Field::Hashes) {
            if let Some((algorithm, value)) = hash.compared.split_once(':') {
                let values = found.entry(algorithm.to_owned()).or_default();
                values.insert(value.to_owned());
            }
        }
        found
    };
    let (first, last) = (by_algorithm(first), by_algorithm(last));
    let other = first.into_iter().filter(|(algorithm, values)| {
        let last = last.get(algorithm);
        last.is_some_and(|last| values.is_disjoint(last))
    });
    other.map(|(algorithm, _)| algorithm).collect()
}

const NO_SUPPORT: &str = "noAssertion";

/// The values of `supportLevel` and of the dictionaries with measured or chosen numbers, each with its object.
fn dated_values(graph: &Graph) -> Vec<(Term, DatedField, String)> {
    let mut found = Vec::new();
    for (node, properties) in &graph.nodes {
        let field = |property, key| DatedField {
            node: node.clone(),
            property,
            key,
        };
        for object in objects(properties, "supportLevel") {
            if let Term::Iri(level) = object
                && let Some(level) = member("SupportType", level)
            {
                found.push((
                    object.clone(),
                    field("supportLevel", None),
                    level.to_owned(),
                ));
            }
        }
        for property in ["ai_metric", "ai_hyperparameter"] {
            for object in objects(properties, property) {
                let entry = graph.nodes.get(object);
                let text = |name| entry.and_then(|entry| texts(entry, name).next());
                if let (Some(key), Some(value)) = (text("key"), text("value")) {
                    found.push((object.clone(), field(property, Some(key)), value));
                }
            }
        }
    }
    found
}

fn is_distribution(properties: &Properties) -> bool {
    let kind = Term::Iri(iri("RelationshipType/hasDistributionArtifact"));
    objects(properties, "relationshipType").any(|of| *of == kind)
}

/// Each package with each of its distribution files.
fn distribution_files(graph: &Graph) -> impl Iterator<Item = (&Term, &Term)> {
    let relationships = graph.nodes.values().filter(|of| is_distribution(of));
    relationships.flat_map(|of| {
        objects(of, "from").flat_map(|from| objects(of, "to").map(move |to| (from, to)))
    })
}

/// A file goes too when nothing but its own statements refers to it any more.
fn remove_distribution_files(graph: &mut Graph, lost: &HashSet<(Term, Term)>) {
    let mut without_target = Vec::new();
    let relationships = graph.nodes.iter().filter(|(_, of)| is_distribution(of));
    let relationships: Vec<(Term, Vec<Term>)> = relationships
        .map(|(node, of)| {
            let is_lost = |to: &&Term| {
                objects(of, "from").any(|from| lost.contains(&(from.clone(), (*to).clone())))
            };
            let files = objects(of, "to").filter(is_lost).cloned().collect();
            (node.clone(), files)
        })
        .collect();
    for (node, files) in relationships
        .into_iter()
        .filter(|(_, files)| !files.is_empty())
    {
        retain_objects(graph, &node, "to", |to| !files.contains(to));
        if objects(&graph.nodes[&node], "to").next().is_none() {
            without_target.push(node);
        }
    }
    remove_with_dependents(graph, without_target);
    let mut unused: HashSet<&Term> = lost.iter().map(|(_, file)| file).collect();
    for properties in graph.nodes.values() {
        for property in ["to", "rootElement"] {
            for used in objects(properties, property) {
                unused.remove(used);
            }
        }
    }
    let snippets = graph.nodes.iter().filter(|(_, of)| {
        objects(of, "software_snippetFromFile").any(|file| unused.contains(file))
    });
    let mut elements: Vec<Term> = snippets.map(|(node, _)| node.clone()).collect();
    elements.extend(unused.into_iter().cloned());
    remove_with_dependents(graph, elements);
}

/// The date of the creation information of an element, in a form that sorts by time.
pub(crate) fn created(graph: &Graph, node: &Term) -> Option<String> {
    let infos = objects(graph.nodes.get(node)?, "creationInfo");
    let infos = infos.filter_map(|info| graph.nodes.get(info));
    let dates = infos.flat_map(|info| texts(info, "created"));
    dates.filter_map(|date| to_utc(&date)).max()
}

fn algorithm(graph: &Graph, hash: &Term) -> Option<String> {
    if is_a(graph.nodes.get(hash)?, "PackageVerificationCode") {
        return Some("packageVerificationCode".to_owned());
    }
    let algorithm = objects(graph.nodes.get(hash)?, "algorithm").next()?;
    let Term::Iri(algorithm) = algorithm else {
        return None;
    };
    member("HashAlgorithm", algorithm).map(str::to_owned)
}

fn contents_in(graph: &Graph, objects: &Objects) -> Vec<String> {
    let nothing = HashMap::new();
    let contents = Contents {
        graph,
        new_name: &nothing,
        reads_licenses: false,
    };
    sorted_contents(&contents, objects)
}

pub(crate) fn content_of(graph: &Graph, object: &Term) -> String {
    let nothing = HashMap::new();
    let contents = Contents {
        graph,
        new_name: &nothing,
        reads_licenses: false,
    };
    contents.object("", object, &mut Vec::new())
}

fn sorted_contents(contents: &Contents, objects: &Objects) -> Vec<String> {
    let texts = objects
        .iter()
        .map(|object| contents.object("", object, &mut Vec::new()));
    let mut texts: Vec<String> = texts.collect();
    texts.sort_unstable();
    texts
}

struct Copy<'g> {
    graph: &'g Graph,
    new_name: &'g HashMap<Term, Term>,
    skipped: HashSet<Term>,
}

impl Copy<'_> {
    fn is_skipped(&self, node: &Term) -> bool {
        let entries = self.graph.nodes.get(node).map(|of| objects(of, ENTRIES));
        let mut entries = entries.into_iter().flatten().peekable();
        let has_entries = entries.peek().is_some();
        self.skipped.contains(node)
            || (has_entries && entries.all(|entry| self.skipped.contains(entry)))
    }

    fn as_contents(&self) -> Contents<'_> {
        Contents {
            graph: self.graph,
            new_name: self.new_name,
            reads_licenses: false,
        }
    }

    fn contents(&self, objects: &Objects) -> Vec<String> {
        sorted_contents(&self.as_contents(), objects)
    }

    fn all(&self, properties: &Properties, target: &Term, out: &mut Graph) {
        for (property, objects) in properties {
            self.objects(property, objects, target, out);
        }
    }

    fn objects(&self, property: &Iri, objects: &Objects, target: &Term, out: &mut Graph) {
        for object in objects.in_insertion_order() {
            self.one(property, object, target, out);
        }
    }

    fn one(&self, property: &Iri, object: &Term, target: &Term, out: &mut Graph) {
        if self.is_skipped(object) {
            return;
        }
        out.insert(target, property, renamed(self.new_name, property, object));
        if let (Term::Blank(_), Some(properties)) = (object, self.graph.nodes.get(object))
            && !out.nodes.contains_key(object)
        {
            self.all(properties, object, out);
        }
    }
}

impl Merged {
    pub fn summary(&self) -> String {
        let mut out = String::new();
        let mut line = |text: String| {
            out.push_str(&crate::diff::one_line(&text));
            out.push('\n');
        };
        for conflict in self
            .conflicts
            .iter()
            .filter(|conflict| !conflict.is_resolved)
        {
            let Conflict {
                label,
                field,
                first,
                last,
                input,
                ..
            } = conflict;
            line(format!("! {label}: {field}: {first} | {last} ({input})"));
        }
        for input in &self.inputs {
            if !input.left_out.is_empty() {
                let left_out = Vec::from_iter(input.left_out.iter().map(String::as_str));
                line(format!(
                    "{}: left out of the document: {}",
                    input.name,
                    left_out.join(", ")
                ));
            }
            if !input.in_annotation.is_empty() {
                let stated = Vec::from_iter(input.in_annotation.iter().map(String::as_str));
                line(format!(
                    "info: {}: an annotation has its statements about itself that not every input makes: {}",
                    input.name,
                    stated.join(", ")
                ));
            }
        }
        for replaced in &self.replaced {
            let Replaced {
                label,
                field,
                older,
                older_created,
                newer,
                newer_created,
                newer_input,
                by_order,
            } = replaced;
            line(match (older_created, newer_created) {
                (Some(before), Some(after)) if !by_order => format!(
                    "warning: {label}: {field}: {newer} of {after} replaces {older} of {before} ({newer_input})"
                ),
                _ => format!(
                    "warning: {label}: {field}: {newer} replaces {older}, because the dates do not decide and its input is the later one ({newer_input})"
                ),
            });
        }
        for JoinedEnds {
            component,
            relationship_type,
        } in &self.joined_ends
        {
            line(format!(
                "warning: {component}: {relationship_type}: the output does not have this relationship, because its two ends are now one component"
            ));
        }
        for name in &self.only_in_vex {
            line(format!("warning: only a VEX document has {name}"));
        }
        let files = self.repeated_files.iter().map(|(place, count)| {
            let component = place.component.iter().map(|of| format!(" in {of}"));
            let component: String = component.collect();
            (format!("{}{component}", place.file), *count)
        });
        let components = self
            .repeated
            .iter()
            .map(|(name, count)| (name.clone(), *count));
        let vulnerabilities = self.repeated_vulnerabilities.iter();
        let vulnerabilities = vulnerabilities.map(|(name, count)| (name.clone(), *count));
        for (text, found) in [
            (
                "names and versions are on several components",
                Vec::from_iter(components),
            ),
            (
                "files are in the output more than once",
                Vec::from_iter(files),
            ),
            (
                "vulnerabilities are in the output more than once",
                Vec::from_iter(vulnerabilities),
            ),
        ] {
            if found.is_empty() {
                continue;
            }
            let first = found.iter().take(3);
            let first = first.map(|(name, count)| format!("{name} ({count})"));
            let rest = if found.len() > 3 { ", ..." } else { "" };
            line(format!(
                "info: {} {text}: {}{rest}",
                found.len(),
                Vec::from_iter(first).join(", ")
            ));
        }
        for (kind, text) in [
            (
                "none",
                "have a statement of no dependencies and also dependencies",
            ),
            (
                "complete",
                "have a complete list of dependencies that lacks another stated one",
            ),
        ] {
            let found = self
                .corrected_statement_of_component
                .iter()
                .filter(|(_, of)| *of == kind);
            let found = Vec::from_iter(found.map(|(label, _)| label.as_str()));
            if !found.is_empty() {
                let rest = if found.len() > 3 { ", ..." } else { "" };
                let first = found[..found.len().min(3)].join(", ");
                line(format!(
                    "info: {} components {text}: {first}{rest}",
                    found.len()
                ));
            }
        }
        for place in &self.unused {
            line(format!("resolve entry {place} fits no conflict"));
        }
        let read: usize = self.inputs.iter().map(|input| input.components).sum();
        let merged: usize = self.inputs.iter().map(|input| input.merged).sum();
        line(format!(
            "components: read={read} merged={merged} written={}",
            if self.graph.is_some() {
                self.components
            } else {
                0
            }
        ));
        let resolved = self.conflicts.iter().filter(|c| c.is_resolved).count();
        line(format!(
            "conflicts: open={} resolved={resolved}",
            self.conflicts.len() - resolved
        ));
        out
    }

    pub fn conflicts_json(&self) -> Json {
        let conflicts = self.conflicts.iter().map(|conflict| {
            Json::object([
                ("component", conflict.label.as_str().into()),
                ("field", conflict.field.as_str().into()),
                ("first", conflict.first.as_str().into()),
                ("last", conflict.last.as_str().into()),
                ("input", conflict.input.as_str().into()),
                ("resolved", Json::Bool(conflict.is_resolved)),
            ])
        });
        Json::Array(conflicts.collect())
    }

    pub fn report(&self) -> String {
        let count = |count: usize| Json::Number(Number::from_count(count));
        let inputs = self.inputs.iter().map(|input| {
            let left_out = input.left_out.iter().map(|name| name.as_str().into());
            let in_annotation = input.in_annotation.iter().map(|name| name.as_str().into());
            Json::object([
                ("input", input.name.as_str().into()),
                ("components", count(input.components)),
                ("merged", count(input.merged)),
                ("leftOut", Json::Array(left_out.collect())),
                ("inAnnotation", Json::Array(in_annotation.collect())),
            ])
        });
        let replaced = self.replaced.iter().map(|replaced| {
            let decided_by = if replaced.by_order {
                "order"
            } else {
                "created"
            };
            let date = |date: &Option<String>| date.as_deref().map_or(Json::Null, Json::from);
            Json::object([
                ("component", replaced.label.as_str().into()),
                ("field", replaced.field.as_str().into()),
                ("newer", replaced.newer.as_str().into()),
                ("newerCreated", date(&replaced.newer_created)),
                ("older", replaced.older.as_str().into()),
                ("olderCreated", date(&replaced.older_created)),
                ("newerInput", replaced.newer_input.as_str().into()),
                ("decidedBy", decided_by.into()),
            ])
        });
        let replaced = Json::Array(replaced.collect());
        let only_in_vex = self.only_in_vex.iter().map(|name| name.as_str().into());
        let repeated = self.repeated.iter().map(|(label, times)| {
            Json::object([
                ("component", label.as_str().into()),
                ("count", count(*times)),
            ])
        });
        let repeated_files = self.repeated_files.iter().map(|(place, times)| {
            let component = place.component.as_deref().map_or(Json::Null, Into::into);
            Json::object([
                ("file", place.file.as_str().into()),
                ("component", component),
                ("count", count(*times)),
            ])
        });
        let repeated_vulnerabilities = self.repeated_vulnerabilities.iter().map(|(name, times)| {
            Json::object([
                ("vulnerability", name.as_str().into()),
                ("count", count(*times)),
            ])
        });
        let joined_ends = self.joined_ends.iter().map(|ends| {
            Json::object([
                ("component", ends.component.as_str().into()),
                ("relationshipType", ends.relationship_type.as_str().into()),
            ])
        });
        let corrected = self
            .corrected_statement_of_component
            .iter()
            .map(|(label, statement)| {
                Json::object([
                    ("component", label.as_str().into()),
                    ("statement", (*statement).into()),
                ])
            });
        let report = Json::object([
            ("inputs", Json::Array(inputs.collect())),
            ("conflicts", self.conflicts_json()),
            ("replaced", replaced),
            ("onlyInVex", Json::Array(only_in_vex.collect())),
            ("repeated", Json::Array(repeated.collect())),
            ("repeatedFiles", Json::Array(repeated_files.collect())),
            (
                "repeatedVulnerabilities",
                Json::Array(repeated_vulnerabilities.collect()),
            ),
            ("dependencies", Json::Array(corrected.collect())),
            ("joinedEnds", Json::Array(joined_ends.collect())),
        ]);
        report.pretty(&[
            "inputs",
            "conflicts",
            "replaced",
            "onlyInVex",
            "repeated",
            "repeatedFiles",
            "repeatedVulnerabilities",
            "dependencies",
            "joinedEnds",
            "input",
            "components",
            "merged",
            "leftOut",
            "inAnnotation",
            "file",
            "vulnerability",
            "component",
            "relationshipType",
            "field",
            "newer",
            "newerCreated",
            "newerInput",
            "older",
            "olderCreated",
            "decidedBy",
            "count",
            "statement",
            "first",
            "last",
            "resolved",
        ])
    }
}
