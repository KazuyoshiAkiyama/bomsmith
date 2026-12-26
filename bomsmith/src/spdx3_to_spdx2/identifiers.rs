use std::collections::{BTreeMap, HashMap, HashSet};

use super::nodes::{Node, literal, sorted};
use crate::graph::{RDF_TYPE, Term};
use crate::mapping;
use crate::spdx2::document::Checksum;
use crate::spdx2_to_spdx3::identifiers::{hash16, without_end_hash};
use crate::vocabulary::{iri, member};

pub(super) const DOCUMENT_ID: &str = "SPDXRef-DOCUMENT";
pub(super) const DOCUMENT_REF: &str = "DocumentRef-";

pub(super) type Nodes<'g> = HashMap<&'g Term, &'g Node>;

/// The part of an IRI after the namespace, when SPDX 2.3 accepts it as an identifier.
fn id_of_iri(namespace: &str, prefix: &str, iri: &str) -> Option<String> {
    let id = iri.strip_prefix(namespace)?;
    let end = id.strip_prefix(prefix)?.strip_prefix('-')?;
    let is_id = !end.is_empty()
        && end
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    (is_id && id != DOCUMENT_ID).then(|| id.to_owned())
}

fn new_id(taken: &HashSet<String>, prefix: &str, iri: &str) -> String {
    let first = format!("{prefix}-{}", hash16(&[iri]));
    let others = (1_usize..).map(|n| format!("{prefix}-{}", hash16(&[iri, &n.to_string()])));
    std::iter::once(first.clone())
        .chain(others)
        .find(|id| !taken.contains(id))
        .unwrap_or(first)
}

pub(super) struct AssignedIds {
    pub ids: HashMap<String, String>,
    /// The IRIs that got an identifier made from a hash.
    pub generated: Vec<(String, String)>,
}

/// The first of two IRIs keeps the identifier that both have. Then each other IRI gets the first identifier made from its
/// hash that no element has and that is not in `reserved`.
pub(super) fn assign_ids(
    namespace: &str,
    prefix: &str,
    iris: Vec<&str>,
    reserved: &[&str],
) -> AssignedIds {
    let mut taken = HashSet::new();
    let mut assigned = AssignedIds {
        ids: HashMap::new(),
        generated: Vec::new(),
    };
    let mut others = Vec::new();
    for iri in sorted(iris) {
        match id_of_iri(namespace, prefix, iri).filter(|id| taken.insert(id.clone())) {
            Some(id) => drop(assigned.ids.insert(iri.to_owned(), id)),
            None => others.push(iri),
        }
    }
    taken.extend(reserved.iter().map(|id| (*id).to_owned()));
    for iri in others {
        let id = new_id(&taken, prefix, iri);
        taken.insert(id.clone());
        assigned.ids.insert(iri.to_owned(), id.clone());
        assigned.generated.push((iri.to_owned(), id));
    }
    assigned
}

fn checksum(hash: &Node) -> Option<Checksum> {
    let algorithm = match hash.first("algorithm")? {
        Term::Iri(algorithm) => member("HashAlgorithm", algorithm)?,
        _ => return None,
    };
    let value = hash.text("hashValue")?;
    let (algorithm, _) = mapping::HASHES
        .iter()
        .find(|(_, spdx3)| *spdx3 == algorithm)?;
    hash.is_a(&["Hash"]).then(|| Checksum {
        algorithm: (*algorithm).to_owned(),
        value: value.to_ascii_lowercase(),
    })
}

pub(super) fn checksum_of(nodes: &Nodes, hash: &Term) -> Option<Checksum> {
    checksum(nodes.get(hash)?)
}

pub(super) fn sort_checksums(checksums: &mut Vec<Checksum>) {
    checksums.sort_by_cached_key(|c| format!("{}:{}", c.algorithm, c.value));
    checksums.dedup();
}

pub(super) fn checksums_of(nodes: &Nodes, node: &Node) -> Vec<Checksum> {
    let mut checksums = node
        .values("verifiedUsing")
        .iter()
        .filter_map(|hash| checksum_of(nodes, hash))
        .collect();
    sort_checksums(&mut checksums);
    checksums
}

pub(super) struct ExternalDocument<'g> {
    /// The namespace with its end.
    pub base: String,
    pub names: Vec<String>,
    /// The names that `namespaceMap` gives.
    pub prefixes: Vec<String>,
    pub maps: Vec<&'g Term>,
    elements: Vec<String>,
    pub checksum: Option<Checksum>,
}

/// The namespace of an `ExternalMap`: what is before `SPDXRef-` in `externalSpdxId`, or else `locationHint`.
pub(super) fn namespace_of_map(map: &Node) -> Option<&str> {
    let of_id = map
        .text("externalSpdxId")
        .and_then(|id| id.split_once("SPDXRef-"))
        .map(|(namespace, _)| namespace)
        .filter(|namespace| namespace.ends_with(['#', '/']));
    of_id.or_else(|| map.text("locationHint"))
}

/// SPDX 2.3 requires a namespace, so one that is only `#` names no document.
pub(super) fn is_document(namespace: &str) -> bool {
    !without_end_hash(namespace).is_empty()
}

fn checksum_of_document(nodes: &Nodes, maps: &[(&Term, &Node)]) -> Option<Checksum> {
    let is_of_document = |map: &Node| {
        map.text("externalSpdxId")
            .is_some_and(|id| id.ends_with(DOCUMENT_ID))
    };
    let (of_document, of_elements): (Vec<_>, Vec<_>) =
        maps.iter().partition(|(_, map)| is_of_document(map));
    let mut checksums: Vec<_> = of_document
        .iter()
        .flat_map(|(_, map)| checksums_of(nodes, map))
        .collect();
    sort_checksums(&mut checksums);
    if let Some(first) = checksums.into_iter().next() {
        return Some(first);
    }
    let mut of_elements = of_elements.iter().map(|(_, map)| checksums_of(nodes, map));
    let first = of_elements.next()?;
    of_elements
        .fold(first, |mut common, checksums| {
            common.retain(|checksum| checksums.contains(checksum));
            common
        })
        .into_iter()
        .next()
}

/// The names of each external document. The first namespace keeps a prefix that two have, and a namespace with no prefix
/// gets a name made from its hash.
fn name_documents(documents: &mut [ExternalDocument], reserved: &[&str]) {
    let mut taken = HashSet::new();
    for document in documents.iter_mut() {
        document.names = document
            .prefixes
            .iter()
            .filter(|prefix| !taken.contains(*prefix))
            .cloned()
            .collect();
        taken.extend(document.names.iter().cloned());
    }
    taken.extend(reserved.iter().map(|name| (*name).to_owned()));
    for document in documents
        .iter_mut()
        .filter(|document| document.names.is_empty())
    {
        let name = new_id(&taken, "DocumentRef", &document.base);
        taken.insert(name.clone());
        document.names.push(name);
    }
}

pub(super) fn external_documents<'g>(
    nodes: &Nodes<'g>,
    document: &'g Node,
    reserved: &[&str],
) -> Vec<ExternalDocument<'g>> {
    #[derive(Default)]
    struct Found<'g> {
        maps: Vec<(&'g Term, &'g Node)>,
        namespaces: Vec<&'g str>,
        prefixes: Vec<&'g str>,
    }
    let mut found: BTreeMap<&str, Found> = BTreeMap::new();
    for value in document.values("import") {
        let map = nodes.get(value).filter(|map| map.is_a(&["ExternalMap"]));
        let Some((map, namespace)) =
            map.and_then(|map| Some((*map, namespace_of_map(map).filter(|n| is_document(n))?)))
        else {
            continue;
        };
        let of_namespace = found.entry(without_end_hash(namespace)).or_default();
        of_namespace.maps.push((value, map));
        of_namespace.namespaces.push(namespace);
    }
    for value in document.values("namespaceMap") {
        let entry = nodes
            .get(value)
            .filter(|entry| entry.is_a(&["NamespaceMap"]));
        let Some((prefix, namespace)) =
            entry.and_then(|entry| Some((entry.text("prefix")?, entry.text("namespace")?)))
        else {
            continue;
        };
        if prefix.starts_with(DOCUMENT_REF) && is_document(namespace) {
            let of_namespace = found.entry(without_end_hash(namespace)).or_default();
            of_namespace.namespaces.push(namespace);
            of_namespace.prefixes.push(prefix);
        }
    }
    let mut documents: Vec<_> = found
        .into_iter()
        .map(|(namespace, found)| ExternalDocument {
            base: found
                .namespaces
                .into_iter()
                .min()
                .unwrap_or(namespace)
                .to_owned(),
            names: Vec::new(),
            prefixes: sorted(found.prefixes)
                .into_iter()
                .map(str::to_owned)
                .collect(),
            checksum: checksum_of_document(nodes, &found.maps),
            elements: found
                .maps
                .iter()
                .filter_map(|(_, map)| map.text("externalSpdxId"))
                .map(str::to_owned)
                .collect(),
            maps: found.maps.into_iter().map(|(value, _)| value).collect(),
        })
        .collect();
    name_documents(&mut documents, reserved);
    documents
}

/// How SPDX 2.3 names an external element.
pub(super) struct ExternalElement {
    pub reference: String,
    pub generated_id: Option<String>,
}

/// An IRI belongs to the external document with the longest namespace that starts it, or else to the document of the map
/// that names it.
pub(super) fn external_elements(
    documents: &[ExternalDocument],
    nodes: &Nodes,
) -> HashMap<String, ExternalElement> {
    let place_of_base: HashMap<&str, usize> = documents
        .iter()
        .enumerate()
        .map(|(place, d)| (d.base.as_str(), place))
        .collect();
    let lengths: Vec<usize> = sorted(documents.iter().map(|d| d.base.len()));
    let place_of_element: HashMap<&str, usize> = documents
        .iter()
        .enumerate()
        .flat_map(|(place, d)| {
            d.elements
                .iter()
                .map(move |element| (element.as_str(), place))
        })
        .collect();
    let owner = |iri: &str| {
        let of_namespace = lengths
            .iter()
            .rev()
            .find_map(|length| place_of_base.get(iri.get(..*length)?));
        of_namespace.or_else(|| place_of_element.get(iri)).copied()
    };
    let mut iris: HashSet<&str> = documents
        .iter()
        .flat_map(|d| &d.elements)
        .map(String::as_str)
        .collect();
    for (subject, node) in nodes {
        let values = node
            .objects()
            .filter(|(property, _)| &***property != RDF_TYPE)
            .map(|(_, value)| value);
        iris.extend(values.chain([*subject]).filter_map(|term| match term {
            Term::Iri(iri) => Some(&**iri),
            _ => None,
        }));
    }
    let has_class = |iri: &str| {
        nodes
            .get(&Term::Iri(iri.into()))
            .is_some_and(|node| node.classes().next().is_some())
    };
    let mut owned: Vec<Vec<&str>> = documents.iter().map(|_| Vec::new()).collect();
    for iri in iris {
        if let Some(place) = owner(iri).filter(|_| !has_class(iri)) {
            owned[place].push(iri);
        }
    }
    let mut elements = HashMap::new();
    for (document, iris) in documents.iter().zip(owned) {
        let name = document.names.first().map_or("", String::as_str);
        let itself = format!("{}{DOCUMENT_ID}", document.base);
        let (documents, others): (Vec<_>, Vec<_>) =
            iris.into_iter().partition(|iri| *iri == itself);
        for iri in documents {
            let reference = format!("{name}:{DOCUMENT_ID}");
            elements.insert(
                iri.to_owned(),
                ExternalElement {
                    reference,
                    generated_id: None,
                },
            );
        }
        let mut assigned = assign_ids(&document.base, "SPDXRef", others, &[]);
        let mut generated: HashMap<_, _> = assigned.generated.drain(..).collect();
        for (iri, id) in assigned.ids {
            let generated_id = generated.remove(&iri);
            elements.insert(
                iri,
                ExternalElement {
                    reference: format!("{name}:{id}"),
                    generated_id,
                },
            );
        }
    }
    elements
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Written {
    Package,
    File,
    Snippet,
}

pub(super) const PACKAGES: [&str; 3] =
    ["software_Package", "ai_AIPackage", "dataset_DatasetPackage"];

fn is_iri(term: &Term) -> bool {
    matches!(term, Term::Iri(_))
}

/// The digits of a literal that is a number.
pub(super) fn number(term: &Term) -> Option<&str> {
    literal(term).filter(|text| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
}

/// Of each end, the first number.
pub(super) fn range<'g>(nodes: &Nodes<'g>, value: &Term) -> Option<(&'g str, &'g str)> {
    let range = nodes
        .get(value)
        .filter(|range| range.is_a(&["PositiveIntegerRange"]))?;
    let end = |property| range.values(property).iter().find_map(number);
    Some((end("beginIntegerRange")?, end("endIntegerRange")?))
}

pub(super) const RANGES: [&str; 2] = ["software_byteRange", "software_lineRange"];

pub(super) fn has_range(nodes: &Nodes, snippet: &Node) -> bool {
    RANGES
        .iter()
        .flat_map(|property| snippet.values(property))
        .any(|value| range(nodes, value).is_some())
}

/// The elements that SPDX 2.3 writes. A blank node is not one, because its identifier would come from its label.
pub(super) fn written_elements<'g>(nodes: &Nodes<'g>) -> HashMap<&'g Term, Written> {
    let mut written = HashMap::new();
    for (subject, node) in nodes.iter().filter(|(subject, _)| is_iri(subject)) {
        if node.is_a(&PACKAGES) {
            written.insert(*subject, Written::Package);
        } else if node.is_a(&["software_File"]) && !checksums_of(nodes, node).is_empty() {
            written.insert(*subject, Written::File);
        }
    }
    let is_file = |file: &Term| written.get(file) == Some(&Written::File);
    let snippets: Vec<_> = nodes
        .iter()
        .filter(|(subject, node)| {
            is_iri(subject)
                && node.is_a(&["software_Snippet"])
                && node.first("software_snippetFromFile").is_some_and(is_file)
                && has_range(nodes, node)
        })
        .map(|(subject, _)| (*subject, Written::Snippet))
        .collect();
    written.extend(snippets);
    written
}

/// The file that the conversion to SPDX 3 makes of `packageFileName` (G24 of `docs/ambiguities.md`).
pub(super) struct DistributionFile<'g> {
    pub relationship: &'g Term,
    pub file: &'g Term,
    pub name: &'g str,
}

pub(super) const RELATIONSHIPS: [&str; 2] = ["Relationship", "LifecycleScopedRelationship"];

/// Whether one checksum of the package, or one loss, can state all of the hash.
fn is_plain_hash(hash: &Node) -> bool {
    hash.is_a(&["Hash"])
        && hash.has_only(&["algorithm", "hashValue"])
        && hash.values("algorithm").len() == 1
        && hash.values("hashValue").len() == 1
}

fn name_of_plain_file<'g>(nodes: &Nodes<'g>, file: &'g Node) -> Option<&'g str> {
    let is_plain = file
        .properties
        .get(RDF_TYPE)
        .is_some_and(|classes| classes.len() == 1)
        && file.is_a(&["software_File"])
        && file.has_only(&["creationInfo", "name", "software_fileKind", "verifiedUsing"])
        && file
            .values("software_fileKind")
            .iter()
            .all(|kind| *kind == Term::Iri(iri("software_FileKindType/file")))
        && file
            .values("verifiedUsing")
            .iter()
            .all(|hash| nodes.get(hash).is_some_and(|hash| is_plain_hash(hash)))
        && file.values("name").len() == 1;
    file.text("name").filter(|_| is_plain)
}

pub(super) fn distribution_files<'g>(
    in_order: &'g [Node],
    nodes: &Nodes<'g>,
    namespace: &str,
    written: &HashMap<&'g Term, Written>,
    ids: &HashMap<&'g Term, String>,
) -> HashMap<&'g Term, DistributionFile<'g>> {
    let mut naming: HashMap<&Term, Vec<(&Term, &str)>> = HashMap::new();
    for node in in_order {
        for (property, value) in node
            .objects()
            .filter(|(property, _)| &***property != RDF_TYPE)
        {
            naming
                .entry(value)
                .or_default()
                .push((&node.subject, property));
        }
    }
    let kind = [Term::Iri(iri("RelationshipType/hasDistributionArtifact"))];
    let found = in_order.iter().filter_map(|relationship| {
        let is_of_file = relationship.is_a(&RELATIONSHIPS)
            && relationship.values("relationshipType") == kind
            && relationship.has_only(&["from", "to", "relationshipType", "creationInfo"]);
        let ([package], [file], true) = (
            relationship.values("from"),
            relationship.values("to"),
            is_of_file,
        ) else {
            return None;
        };
        let (id, Some(Written::Package)) = (ids.get(package)?, written.get(package)) else {
            return None;
        };
        let mut hashes = nodes.get(package)?.values("verifiedUsing").iter();
        let has_hash = hashes.any(|hash| nodes.get(hash).is_some_and(|hash| hash.is_a(&["Hash"])));
        let name = name_of_plain_file(nodes, nodes.get(file)?)?;
        let made = format!("{namespace}SPDXRef-File-{}", hash16(&[id, name]));
        let mut names = naming.get(file)?.iter();
        let is_named_only_here = names.all(|(subject, property)| {
            (*subject == &relationship.subject && **property == *iri("to"))
                || **property == *iri("element")
        });
        let is_made = matches!(file, Term::Iri(iri) if **iri == *made);
        (!has_hash && is_made && is_named_only_here).then_some((
            package,
            DistributionFile {
                relationship: &relationship.subject,
                file,
                name,
            },
        ))
    });
    found.collect()
}
