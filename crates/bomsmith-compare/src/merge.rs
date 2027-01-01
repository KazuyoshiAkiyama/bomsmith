use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use bomsmith_model::graph::{Graph, Iri, Objects, Properties, RDF_TYPE, Term, key, xsd};
use bomsmith_model::json::{Json, Number};
use bomsmith_model::vocabulary::{iri, member, short};
use toml::{Table, Value as Toml};

use crate::component::{Component, Field, NO_ASSERTIONS, Sbom};
use crate::cyclonedx_licenses::more_detailed_list;
use crate::dependencies::{Corrected, is_none, reconcile_dependencies};
use crate::diff::label;
use crate::document::{
    Content, NewDocument, Rest, document_ids, is_a, objects, remove_unused_nodes,
    remove_with_dependents, retain_objects, types,
};
use crate::drift::{fits_with_wildcard, one_of, text};
use crate::identity::same;
use crate::purl::{name_and_version, qualifiers_only_add_details, with_normal_epoch_and_distro};
use crate::text::{canonical_purl, digest};
use crate::vex::{About, Claim, Claims, Identities, claims, take_out_products};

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

struct Input {
    name: String,
    components: usize,
    merged: usize,
    left_out: BTreeSet<String>,
    has_only_vex: bool,
}

pub struct Merged {
    /// `None` when a conflict has no resolution.
    pub graph: Option<Graph>,
    conflicts: Vec<Conflict>,
    inputs: Vec<Input>,
    components: usize,
    unused: Vec<usize>,
    only_in_vex: Vec<String>,
    repeated: BTreeMap<String, usize>,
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

fn says_nothing(term: &Term) -> bool {
    match term {
        Term::Literal { text, .. } => matches!(text.trim(), "" | "NOASSERTION"),
        _ => false,
    }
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

fn field_name(property: &str) -> String {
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

struct Merger<'s> {
    settings: &'s Settings<'s>,
    resolutions: &'s Resolutions,
    used: HashSet<usize>,
    new: NewDocument,
    out: Graph,
    names: Vec<String>,
    profiles: Vec<BTreeSet<Term>>,
    replaced_by: HashMap<Term, Term>,
    conflicts: Vec<Conflict>,
    not_in_an_sbom_yet: BTreeMap<Term, String>,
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
    let mut merger = Merger {
        settings,
        resolutions,
        used: HashSet::new(),
        new: NewDocument::new(&namespace),
        out: Graph::default(),
        names: Vec::new(),
        profiles: Vec::new(),
        replaced_by: HashMap::new(),
        conflicts: Vec::new(),
        not_in_an_sbom_yet: BTreeMap::new(),
    };
    let mut inputs = Vec::new();
    for (place, part) in parts.into_iter().enumerate() {
        inputs.push(merger.add(place, part)?);
    }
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
        remove_unused_nodes(&mut merger.out);
        merger
            .new
            .write(&name, settings.time, content, &mut merger.out);
    }
    Ok(Merged {
        graph: is_complete.then_some(merger.out),
        conflicts: merger.conflicts,
        inputs,
        components,
        repeated,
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
            names,
            profiles,
            has_only_vex,
        } = self.new.take_out(&format!("m{place}-"), &part.graph);
        self.names.extend(names);
        self.profiles.push(profiles);
        drop(part.graph);
        let classes = self.settings.classes;
        let of_first = Sbom::new(&self.out, classes).components;
        let of_last = Sbom::new(&graph, classes).components;
        let pairs: Vec<Pair> = same(&of_first, &of_last)
            .into_iter()
            .enumerate()
            .filter_map(|(a, b)| {
                let (first, last) = (&of_first[a], &of_last[b?]);
                Some(Pair { first, last })
            })
            .collect();
        let keeps_its_name = |(node, _): &(&Term, &Term)| {
            let own = graph.nodes.get(node);
            own.is_none_or(|properties| is_a(properties, "build_Build"))
        };
        let replaced = self.replaced_by.iter().filter(keeps_its_name);
        let mut new_name: HashMap<Term, Term> = replaced
            .map(|(node, new)| (node.clone(), new.clone()))
            .collect();
        let of_pairs = pairs.iter();
        new_name.extend(of_pairs.map(|pair| (pair.last.node.clone(), pair.first.node.clone())));
        let mut dropped = Dropped::default();
        let joins_first =
            self.decide_licenses(&graph, &pairs, &part.name, &mut new_name, &mut dropped);
        if !self.resolutions.has_decided_statuses {
            self.decide_statuses(&mut graph, &pairs, &part.name, &new_name, &mut dropped);
        }
        for (from, lost) in [
            (&mut self.out, dropped.of_first),
            (&mut graph, dropped.of_last),
        ] {
            let removed = remove_with_dependents(from, lost.clone());
            for (_, of) in removed.iter().filter(|(node, _)| !lost.contains(node)) {
                let kind = match is_a(of, "Annotation") {
                    true => "annotation",
                    false => "relationship",
                };
                left_out.insert(format!("{kind} of a relationship"));
            }
            of_sbom.retain(|(_, value)| !removed.contains_key(value));
        }
        self.find_equal_elements(&graph, &of_last, &mut new_name);
        self.check_identifiers(&graph, &of_last, &pairs, &new_name, &part.name)?;
        self.rename_external(&new_name);
        self.replaced_by.extend(new_name.clone());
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
                self.add_to_document(&copy, &target, property, values, &part.name);
            }
        }
        Ok(Input {
            name: part.name,
            components: of_last.len(),
            merged: pairs.len(),
            left_out,
            has_only_vex,
        })
    }

    fn rename_external(&mut self, new_name: &HashMap<Term, Term>) {
        let document = self.document_properties();
        let external = objects(&document, "import")
            .filter_map(|import| objects(self.out.nodes.get(import)?, "externalSpdxId").next())
            .map(|id| Term::Iri(key(id).as_ref().into()))
            .filter_map(|id| Some((id.clone(), new_name.get(&id)?.clone())));
        let external: HashMap<Term, Term> = external.filter(|(id, new)| id != new).collect();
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
                    out.insert(node, property, renamed(&external, property, object));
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
        if of_first == of_last {
            return;
        }
        let field = field_name(property);
        if self.decide(
            &["the document".to_owned()],
            &field,
            of_first,
            of_last,
            input,
        ) == Use::Last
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
                    let first = sorted_contents(&of_first, first);
                    let last = sorted_contents(&of_last, last);
                    first == last
                        || (*property != iri("to")
                            && last.iter().any(|value| first.contains(value)))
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

    fn decide_licenses(
        &mut self,
        graph: &Graph,
        pairs: &[Pair],
        input: &str,
        new_name: &mut HashMap<Term, Term>,
        dropped: &mut Dropped,
    ) -> HashSet<Term> {
        let mut joins_first = HashSet::new();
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
                for (place, last) in last.into_iter().enumerate() {
                    let target = first.get(place).or(first.last());
                    let Some(target) = target.cloned() else {
                        continue;
                    };
                    joins_first.insert(last.clone());
                    new_name.insert(last, target);
                }
            }
        }
        joins_first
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
            if is_equal || (pair.is_some() && is_last_guessed) || last.iter().all(says_nothing) {
                continue;
            }
            let is_first_guessed = self.not_in_an_sbom_yet.contains_key(target)
                && equals_value_in_purl(&self.out.nodes[target], property);
            let is_replaced = pair.is_some() && is_first_guessed;
            let decides = if is_replaced || first.iter().all(says_nothing) {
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
    }

    fn decide_hashes(
        &mut self,
        pair: &Pair,
        target: &Term,
        labels: &[String],
        input: &str,
    ) -> Option<(Use, HashSet<String>)> {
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
        let (first, last) = (by_algorithm(pair.first), by_algorithm(pair.last));
        let other = first.keys().filter(|algorithm| {
            let last = last.get(*algorithm);
            last.is_some_and(|last| first[*algorithm].is_disjoint(last))
        });
        let other: HashSet<String> = other.cloned().collect();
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

fn shown_in(graph: &Graph, objects: &Objects) -> String {
    let name = |term: &Term| {
        let Some(node) = graph.nodes.get(term) else {
            let id = key(term);
            return short(id.strip_prefix("https://spdx.org/licenses/").unwrap_or(&id));
        };
        let names = ["name", "simplelicensing_licenseExpression"];
        let name = names
            .iter()
            .find_map(|name| self::objects(node, name).next());
        match name {
            None if matches!(term, Term::Blank(_)) => shown_in_full(graph, term),
            name => key(name.unwrap_or(term)).into_owned(),
        }
    };
    Vec::from_iter(objects.iter().map(name)).join(", ")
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
        }
        for name in &self.only_in_vex {
            line(format!("warning: only a VEX document has {name}"));
        }
        if !self.repeated.is_empty() {
            let count = self.repeated.len();
            let first = self.repeated.iter().take(3);
            let first = first.map(|(label, count)| format!("{label} ({count})"));
            let rest = if count > 3 { ", ..." } else { "" };
            line(format!(
                "info: {count} names and versions are on several components: {}{rest}",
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
            Json::object([
                ("input", input.name.as_str().into()),
                ("components", count(input.components)),
                ("merged", count(input.merged)),
                ("leftOut", Json::Array(left_out.collect())),
            ])
        });
        let only_in_vex = self.only_in_vex.iter().map(|name| name.as_str().into());
        let repeated = self.repeated.iter().map(|(label, times)| {
            Json::object([
                ("component", label.as_str().into()),
                ("count", count(*times)),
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
            ("onlyInVex", Json::Array(only_in_vex.collect())),
            ("repeated", Json::Array(repeated.collect())),
            ("dependencies", Json::Array(corrected.collect())),
        ]);
        report.pretty(&[
            "inputs",
            "conflicts",
            "onlyInVex",
            "repeated",
            "dependencies",
            "input",
            "components",
            "merged",
            "leftOut",
            "component",
            "count",
            "statement",
            "field",
            "first",
            "last",
            "resolved",
        ])
    }
}
