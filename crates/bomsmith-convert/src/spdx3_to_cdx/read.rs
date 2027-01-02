use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use super::TypeWithoutPurpose;
use crate::cdx_to_spdx3::input::{bom_link, is_hex, items, text};
use crate::cdx_to_spdx3::licenses::license_ref;
use crate::cdx_to_spdx3::{KEPT, NESTED_IN_METADATA, ROOTS};
use crate::spdx3_to_spdx2::context::{ReadLicenses, most_used_namespace, murmur, namespace_of_iri};
use crate::spdx3_to_spdx2::identifiers::Nodes;
use crate::spdx3_to_spdx2::nodes::{Node, key};
use bomsmith_fmt_cdx as cdx;
use bomsmith_fmt_cdx::tables::VexStatus;
use bomsmith_model::graph::{Graph, Iri, RDF_TYPE, Term};
use bomsmith_model::json::{Json, Object};
use bomsmith_model::vocabulary::iri;

const PACKAGES: [&str; 3] = ["software_Package", "ai_AIPackage", "dataset_DatasetPackage"];
const SERVICE: &str = "bomsmith:cdx:service";
pub(super) const NESTED_SERVICE: &str = "bomsmith:cdx:nestedService";
/// A nested component takes two levels of JSON, and an SBOM has at most 64.
pub(super) const NESTED_COMPONENTS: usize = 24;

type Entry = (String, Option<String>);

pub(super) struct Source<'g> {
    pub graph: &'g Graph,
    pub nodes: &'g [Node],
    pub node_of: Nodes<'g>,
    pub document: Option<&'g Node>,
    pub sbom: Option<&'g Node>,
    pub namespace: String,
    entries: HashMap<&'g Term, Vec<Entry>>,
    kept: HashMap<&'g Term, Vec<(String, Json)>>,
}

fn hash_namespace(graph: &Graph) -> String {
    let subjects = graph.subjects_in_insertion_order.iter();
    let subjects: Vec<_> = subjects.map(key).collect();
    let hash = murmur(subjects.join(" ").as_bytes());
    format!("https://spdx.org/spdxdocs/bomsmith-{hash:x}#")
}

fn namespace(graph: &Graph, nodes: &[Node], classes: &HashSet<Iri>) -> String {
    let first_class = |node: &Node| {
        let values = graph.nodes.get(&node.subject)?.get(RDF_TYPE)?;
        values
            .in_insertion_order()
            .into_iter()
            .find_map(|value| match value {
                Term::Iri(class) if classes.contains(class) => Some(class),
                _ => None,
            })
    };
    let first_of = |class: &str| {
        let class = iri(class);
        nodes.iter().find(|node| first_class(node) == Some(&class))
    };
    let document = first_of("SpdxDocument").or_else(|| first_of("software_Sbom"));
    let of_document = document.and_then(|document| match &document.subject {
        Term::Iri(iri) => namespace_of_iri(iri).map(str::to_owned),
        _ => None,
    });
    of_document
        .or_else(|| most_used_namespace(nodes))
        .unwrap_or_else(|| hash_namespace(graph))
}

impl<'g> Source<'g> {
    pub(crate) fn new(
        graph: &'g Graph,
        nodes: &'g [Node],
        classes: &HashSet<Iri>,
        uses_kept: bool,
    ) -> Source<'g> {
        let node_of: Nodes = nodes.iter().map(|node| (&node.subject, node)).collect();
        let document = nodes.iter().find(|node| node.is_a(&["SpdxDocument"]));
        let is_sbom = |node: &&Node| node.is_a(&["software_Sbom"]);
        let sbom = match document {
            Some(document) => {
                let roots = document.values("rootElement").iter();
                roots
                    .filter_map(|root| node_of.get(root).copied())
                    .find(is_sbom)
            }
            None => nodes.iter().find(is_sbom),
        };
        let mut source = Source {
            graph,
            nodes,
            node_of,
            document,
            sbom,
            namespace: namespace(graph, nodes, classes),
            entries: HashMap::new(),
            kept: HashMap::new(),
        };
        for node in nodes
            .iter()
            .filter(|node| node.first("extension").is_some())
        {
            let entries = source.read_entries(node);
            if uses_kept {
                let kept = entries.iter().filter_map(|(name, value)| {
                    let value = cdx::json_of(value.as_ref()?.as_bytes()).ok()?;
                    Some((name.strip_prefix(KEPT)?.to_owned(), value))
                });
                source.kept.insert(&node.subject, kept.collect());
            }
            source.entries.insert(&node.subject, entries);
        }
        source
    }

    fn read_entries(&self, node: &'g Node) -> Vec<Entry> {
        let extensions = self.nodes_at(node, "extension");
        let entries =
            extensions.flat_map(|extension| self.nodes_at(extension, "extension_cdxProperty"));
        let mut entries: Vec<Entry> = entries
            .filter_map(|entry| {
                let value = entry.text("extension_cdxPropValue").map(str::to_owned);
                Some((entry.text("extension_cdxPropName")?.to_owned(), value))
            })
            .collect();
        entries.sort_by_cached_key(|(name, value)| {
            format!("{name}\0{}", value.as_deref().unwrap_or_default())
        });
        entries
    }

    pub(crate) fn nodes_at(
        &self,
        node: &'g Node,
        property: &str,
    ) -> impl Iterator<Item = &'g Node> {
        let values = node.values(property).iter();
        values.filter_map(|value| self.node_of.get(value).copied())
    }

    pub(crate) fn entries(&self, node: &Node) -> &[Entry] {
        self.entries.get(&node.subject).map_or(&[], Vec::as_slice)
    }

    pub(crate) fn has_entry(&self, node: &Node, name: &str) -> bool {
        self.entries(node)
            .iter()
            .any(|(of_entry, _)| of_entry == name)
    }

    pub(crate) fn kept(&self, node: &Node) -> &[(String, Json)] {
        self.kept.get(&node.subject).map_or(&[], Vec::as_slice)
    }

    pub(crate) fn kept_value(&self, node: &Node, name: &str) -> Option<&Json> {
        let mut kept = self.kept(node).iter();
        kept.find(|(of_value, _)| of_value == name)
            .map(|(_, value)| value)
    }

    pub(crate) fn is_component(&self, node: &Node) -> bool {
        matches!(node.subject, Term::Iri(_))
            && (node.is_a(&["software_File"]) || node.is_a(&PACKAGES))
            && !self.has_entry(node, SERVICE)
            && !self.has_entry(node, NESTED_SERVICE)
    }

    pub(crate) fn local_name<'a>(&self, iri: &'a str) -> Option<&'a str> {
        iri.strip_prefix(&*self.namespace)
    }

    pub(crate) fn has_generated_name(&self, iri: &str) -> bool {
        self.local_name(iri).is_some_and(is_generated_name)
    }

    fn ref_of(&self, iri: &str) -> String {
        self.local_name(iri)
            .map_or_else(|| iri.to_owned(), percent_decode)
    }

    fn root(&self) -> Option<&'g Node> {
        if self
            .document
            .is_some_and(|document| self.has_entry(document, ROOTS))
        {
            return None;
        }
        let collections = self.document.into_iter().chain(self.sbom);
        let mut roots = collections.flat_map(|node| self.nodes_at(node, "rootElement"));
        roots.find(|node| self.is_component(node))
    }
}

pub(super) fn is_generated_name(name: &str) -> bool {
    name.strip_prefix("bomsmith-")
        .is_some_and(|hash| hash.len() == 16 && is_hex(hash))
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(byte) = bytes.get(at) {
        let escaped = text
            .get(at + 1..at + 3)
            .filter(|hex| *byte == b'%' && is_hex(hex));
        let escaped = escaped.and_then(|hex| u8::from_str_radix(hex, 16).ok());
        out.push(escaped.unwrap_or(*byte));
        at += if escaped.is_some() { 3 } else { 1 };
    }
    String::from_utf8(out).unwrap_or_else(|_| text.to_owned())
}

#[derive(Clone, Copy)]
pub(super) struct Relationship<'g> {
    pub node: &'g Node,
    pub from: &'g Term,
    pub kind: &'g Term,
    pub to: &'g [Term],
}

pub(super) fn is_relationship(node: &Node) -> bool {
    node.is_a(&["Relationship", "LifecycleScopedRelationship"])
        || VexStatus::ALL
            .iter()
            .any(|status| node.is_a(&[status.class()]))
}

impl<'g> Relationship<'g> {
    fn new(node: &'g Node) -> Option<Relationship<'g>> {
        is_relationship(node).then_some(())?;
        Some(Relationship {
            node,
            from: node.first("from")?,
            kind: node.first("relationshipType")?,
            to: node.values("to"),
        })
    }

    pub(crate) fn is(&self, kind: &str) -> bool {
        *self.kind == Term::Iri(iri(&format!("RelationshipType/{kind}")))
    }
}

pub(super) struct Placed<'g> {
    pub node: &'g Node,
    pub bom_ref: Option<String>,
}

pub(super) struct WithObject<'g> {
    pub node: &'g Node,
    pub object: Option<Object>,
}

pub(super) struct Plan<'g> {
    pub source: Source<'g>,
    pub relationships: Vec<Relationship<'g>>,
    pub placed: Vec<Placed<'g>>,
    pub root: Option<usize>,
    pub components: Vec<usize>,
    pub children: HashMap<&'g Term, Vec<usize>>,
    pub placed_in_root: HashSet<&'g Term>,
    pub services: Vec<WithObject<'g>>,
    pub vulnerabilities: Vec<WithObject<'g>>,
    refs: HashMap<&'g Term, Option<String>>,
    pub element_refs: HashSet<String>,
    pub from: HashMap<&'g Term, Vec<Relationship<'g>>>,
    pub to: HashMap<&'g Term, Vec<Relationship<'g>>>,
    pub license_ids: HashMap<&'g Term, String>,
    pub known_licenses: RefCell<ReadLicenses<'g>>,
    pub spec_version: &'static str,
    pub without_purpose: TypeWithoutPurpose,
}

fn named_by_a_reference<'g>(
    source: &Source<'g>,
    relationships: &[Relationship<'g>],
) -> HashSet<&'g Term> {
    let mut named = HashSet::new();
    if let Some(root) = source.root()
        && !source.has_entry(root, NESTED_IN_METADATA)
        && relationships
            .iter()
            .any(|r| r.is("contains") && *r.from == root.subject)
    {
        named.insert(&root.subject);
    }
    let without_ref = ["contains", "hasDeclaredLicense", "hasConcludedLicense"]
        .map(|kind| format!("RelationshipType/{kind}"));
    for node in source.nodes {
        if !without_ref
            .iter()
            .any(|kind| node.has("relationshipType", kind))
        {
            for property in ["from", "to", "subject"] {
                named.extend(node.values(property));
            }
        }
    }
    named
}

fn place<'g>(source: &Source<'g>, named: &HashSet<&Term>) -> Vec<Placed<'g>> {
    let mut used: HashSet<String> = HashSet::new();
    let mut bom_ref = |node: &Node| {
        let iri = key(&node.subject);
        if source.has_generated_name(&iri) && !named.contains(&node.subject) {
            return None;
        }
        let short = Some(source.ref_of(&iri)).filter(|name| bom_link(name).is_none());
        let mut names = short.into_iter().chain([iri.into_owned()]);
        names.find(|name| used.insert(name.clone()))
    };
    let components = source.nodes.iter().filter(|node| source.is_component(node));
    let mut placed: Vec<Placed> = components
        .map(|node| Placed {
            node,
            bom_ref: bom_ref(node),
        })
        .collect();
    placed.sort_by_cached_key(|placed| {
        let iri = key(&placed.node.subject);
        match source
            .kept_value(placed.node, "bom-ref")
            .and_then(Json::as_text)
        {
            Some(kept) => format!("{kept}\x001\0{iri}"),
            None => format!("{}\x000\0{iri}", placed.bom_ref.as_deref().unwrap_or(&iri)),
        }
    });
    placed
}

fn only_parents<'g>(
    placed: &[Placed<'g>],
    relationships: &[Relationship<'g>],
) -> HashMap<&'g Term, &'g Term> {
    let is_placed: HashSet<&Term> = placed.iter().map(|placed| &placed.node.subject).collect();
    let mut parents: HashMap<&Term, Option<&Term>> = HashMap::new();
    for r in relationships {
        if r.is("contains") && is_placed.contains(r.from) {
            for to in r.to.iter().filter(|to| is_placed.contains(to)) {
                let parent = parents.entry(to).or_insert(Some(r.from));
                *parent = parent.filter(|parent| *parent == r.from);
            }
        }
    }
    let parents = parents.into_iter();
    parents
        .filter_map(|(child, parent)| Some((child, parent?)))
        .collect()
}

fn is_within_nesting_limit(
    parents: &HashMap<&Term, &Term>,
    root: Option<&Term>,
    component: &Term,
) -> bool {
    let mut at = component;
    for _ in 0..NESTED_COMPONENTS {
        match parents.get(at) {
            None => return true,
            Some(parent) if Some(*parent) == root => return true,
            Some(parent) => at = parent,
        }
    }
    false
}

fn add_service_refs(service: &Object, refs: &mut HashSet<String>) {
    refs.extend(text(service, "bom-ref").map(str::to_owned));
    for service in items(service, "services")
        .iter()
        .filter_map(Json::as_object)
    {
        add_service_refs(service, refs);
    }
}

pub(super) fn custom_license_id(license: &Node) -> String {
    let text = license
        .text("simplelicensing_licenseText")
        .filter(|text| !text.is_empty());
    license_ref(license.text("name").unwrap_or_default(), text)
}

impl<'g> Plan<'g> {
    pub(crate) fn new(source: Source<'g>) -> Plan<'g> {
        let nodes = source.nodes;
        let relationships: Vec<Relationship> = nodes.iter().filter_map(Relationship::new).collect();
        let named = named_by_a_reference(&source, &relationships);
        let placed = place(&source, &named);
        let root = source.root();
        let root = root.and_then(|root| placed.iter().position(|p| p.node.subject == root.subject));
        let root_term = root.map(|root| &placed[root].node.subject);
        let nests_in_root =
            root.is_some_and(|root| source.has_entry(placed[root].node, NESTED_IN_METADATA));
        let parents = only_parents(&placed, &relationships);
        let (mut components, mut placed_in_root) = (Vec::new(), HashSet::new());
        let mut children: HashMap<&Term, Vec<usize>> = HashMap::new();
        for (at, placed) in placed
            .iter()
            .enumerate()
            .filter(|(at, _)| Some(*at) != root)
        {
            let subject = &placed.node.subject;
            let parent = parents.get(subject).copied();
            match parent.filter(|_| is_within_nesting_limit(&parents, root_term, subject)) {
                Some(parent) if nests_in_root || Some(parent) != root_term => {
                    children.entry(parent).or_default().push(at);
                }
                parent => {
                    components.push(at);
                    placed_in_root.extend(parent.map(|_| subject));
                }
            }
        }

        let with_objects = |nodes: Vec<&'g Node>, name: &str| {
            let with_object = |node| WithObject {
                node,
                object: source
                    .kept_value(node, name)
                    .and_then(Json::as_object)
                    .cloned(),
            };
            let mut nodes: Vec<WithObject> = nodes.into_iter().map(with_object).collect();
            nodes.sort_by_cached_key(|WithObject { node, object }| {
                let bom_ref = object.as_ref().and_then(|object| text(object, "bom-ref"));
                format!("{}\0{}", bom_ref.unwrap_or_default(), key(&node.subject))
            });
            nodes
        };
        let packages = nodes.iter().filter(|node| node.is_a(&PACKAGES));
        let mut services = with_objects(packages.clone().collect(), "service");
        services.retain(|service| service.object.is_some());
        let vulnerabilities = nodes
            .iter()
            .filter(|node| node.is_a(&["security_Vulnerability"]));
        let vulnerabilities = with_objects(vulnerabilities.collect(), "vulnerability");

        let component_refs: HashSet<&str> = placed
            .iter()
            .filter_map(|placed| placed.bom_ref.as_deref())
            .collect();
        let mut service_refs = HashSet::new();
        for service in services
            .iter()
            .filter_map(|service| service.object.as_ref())
        {
            add_service_refs(service, &mut service_refs);
        }
        let own_ref = |node: &Node| {
            let iri = key(&node.subject);
            let has_ref = !source.has_generated_name(&iri) || named.contains(&node.subject);
            has_ref.then(|| source.ref_of(&iri))
        };
        let ref_of_object = |object: &Object| text(object, "bom-ref").map(str::to_owned);
        let mut refs: HashMap<&Term, Option<String>> = HashMap::new();
        for Placed { node, bom_ref } in &placed {
            let written = match source.kept_value(node, "bom-ref").and_then(Json::as_text) {
                Some(kept) => {
                    let is_of_another =
                        component_refs.contains(kept) && bom_ref.as_deref() != Some(kept);
                    (!is_of_another).then(|| kept.to_owned())
                }
                None => bom_ref.clone(),
            };
            refs.insert(&node.subject, written);
        }
        for WithObject { node, object } in &services {
            refs.insert(&node.subject, object.as_ref().and_then(ref_of_object));
        }
        for node in packages.filter(|node| source.has_entry(node, NESTED_SERVICE)) {
            if let Some(own) = own_ref(node).filter(|own| service_refs.contains(own)) {
                refs.insert(&node.subject, Some(own));
            }
        }
        for WithObject { node, object } in &vulnerabilities {
            let written = match object {
                Some(object) => ref_of_object(object),
                None => own_ref(node).map(|own| {
                    if component_refs.contains(&*own) || service_refs.contains(&own) {
                        key(&node.subject).into_owned()
                    } else {
                        own
                    }
                }),
            };
            refs.insert(&node.subject, written);
        }

        let mut from: HashMap<&Term, Vec<Relationship>> = HashMap::new();
        let mut to: HashMap<&Term, Vec<Relationship>> = HashMap::new();
        for r in &relationships {
            from.entry(r.from).or_default().push(*r);
            for target in r.to {
                to.entry(target).or_default().push(*r);
            }
        }
        let customs = nodes
            .iter()
            .filter(|node| node.is_a(&["expandedlicensing_CustomLicense"]));
        let spec_version = source
            .document
            .and_then(|document| source.kept_value(document, "specVersion"))
            .and_then(Json::as_text);
        Plan {
            root,
            components,
            children,
            placed_in_root,
            services,
            vulnerabilities,
            element_refs: refs.values().flatten().cloned().collect(),
            refs,
            from,
            to,
            known_licenses: RefCell::default(),
            license_ids: customs
                .map(|node| (&node.subject, custom_license_id(node)))
                .collect(),
            spec_version: if spec_version == Some("1.7") {
                "1.7"
            } else {
                "1.6"
            },
            without_purpose: TypeWithoutPurpose::default(),
            relationships,
            placed,
            source,
        }
    }

    pub(crate) fn ref_to(&self, element: &Term) -> Option<String> {
        if let Some(of_element) = self.refs.get(element) {
            return of_element.clone();
        }
        match element {
            Term::Iri(iri) if !self.source.node_of.contains_key(element) => {
                bom_link(iri).filter(|link| **link == **iri)
            }
            _ => None,
        }
    }

    pub(crate) fn relationships_from(&self, element: &Term, kind: &str) -> Vec<Relationship<'g>> {
        let all = self.from.get(element).into_iter().flatten();
        all.filter(|r| r.is(kind)).copied().collect()
    }

    pub(crate) fn creation(&self) -> Option<&'g Node> {
        let element = self.source.document.or(self.source.sbom)?;
        self.source.nodes_at(element, "creationInfo").next()
    }
}
