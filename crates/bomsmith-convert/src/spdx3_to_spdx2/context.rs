use std::collections::{HashMap, HashSet};
use std::fmt::Write;
use std::hash::{Hash, Hasher};
use std::ops::Deref;
use std::rc::Rc;

use super::ScopedDependency;
use super::identifiers::{
    AssignedIds, DOCUMENT_ID, DOCUMENT_REF, DistributionFile, ExternalDocument, ExternalElement,
    Nodes, Written, assign_ids, distribution_files, external_documents, external_elements,
    written_elements,
};
use super::nodes::{Node, by_key, is_blank, key, literal, sorted};
use crate::mapping;
use crate::spdx2_to_spdx3::identifiers::{Actor, ActorKind, contributor_text, is_email};
use crate::spdx2_to_spdx3::operands;
use bomsmith_fmt_spdx2::document::{Document, ExternalDocumentRef};
use bomsmith_model::graph::{Iri, Term, xsd};
use bomsmith_model::json::STRING_BYTES;
use bomsmith_model::vocabulary::{iri, member, short};

const COLLECTIONS: [&str; 4] = ["software_Sbom", "Bom", "Bundle", "ElementCollection"];
const LISTED: [&str; 2] = [
    "expandedlicensing_ListedLicense",
    "expandedlicensing_ListedLicenseException",
];
pub(crate) const LICENSES: [&str; 9] = [
    "simplelicensing_LicenseExpression",
    "expandedlicensing_CustomLicense",
    "expandedlicensing_ListedLicense",
    "expandedlicensing_ListedLicenseException",
    "expandedlicensing_CustomLicenseAddition",
    "expandedlicensing_ConjunctiveLicenseSet",
    "expandedlicensing_DisjunctiveLicenseSet",
    "expandedlicensing_OrLaterOperator",
    "expandedlicensing_WithAdditionOperator",
];
const LICENSE_LEVELS: usize = 64;

pub(super) struct ActorInfo<'g> {
    /// `None` is an `Agent`, which SPDX 2.3 has no text for.
    pub kind: Option<ActorKind>,
    pub name: Option<&'g str>,
    pub email: Option<&'g str>,
}

impl ActorInfo<'_> {
    pub(crate) fn text(&self) -> Option<String> {
        let (kind, email) = match self.kind? {
            kind @ (ActorKind::Person | ActorKind::Organization) => {
                (kind, self.email.map(str::to_owned))
            }
            ActorKind::Tool | ActorKind::SoftwareAgent => (ActorKind::Tool, None),
        };
        Some(
            Actor {
                kind,
                name: self.name?.to_owned(),
                email,
            }
            .text(),
        )
    }

    pub(crate) fn contributor(&self) -> Option<String> {
        Some(contributor_text(self.name?, self.email))
    }

    pub(crate) fn is_contributor_misread(&self) -> bool {
        self.contributor().is_some_and(|text| {
            let read = Actor::from_contributor(&text);
            (Some(read.name.as_str()), read.email.as_deref()) != (self.name, self.email)
        })
    }
}

fn actor<'g>(nodes: &Nodes<'g>, node: &'g Node) -> Option<ActorInfo<'g>> {
    let kinds = [
        ("Person", Some(ActorKind::Person)),
        ("Organization", Some(ActorKind::Organization)),
        ("Tool", Some(ActorKind::Tool)),
        ("SoftwareAgent", Some(ActorKind::SoftwareAgent)),
        ("Agent", None),
    ];
    let (_, kind) = kinds.into_iter().find(|(class, _)| node.is_a(&[class]))?;
    let email_type = Term::Iri(iri("ExternalIdentifierType/email"));
    let emails = node
        .values("externalIdentifier")
        .iter()
        .filter_map(|value| {
            let identifier = nodes
                .get(value)
                .filter(|identifier| identifier.is_a(&["ExternalIdentifier"]))?;
            let is_of_type = identifier.first("externalIdentifierType") == Some(&email_type);
            identifier
                .text("identifier")
                .filter(|text| is_of_type && is_email(text))
        });
    Some(ActorInfo {
        kind,
        name: node.text("name"),
        email: emails.min(),
    })
}

#[derive(Clone)]
pub(crate) struct SharedExpression {
    text: Rc<str>,
    has_space: bool,
}

impl SharedExpression {
    pub(crate) fn new(text: &str) -> SharedExpression {
        SharedExpression {
            text: text.into(),
            has_space: text.contains([' ', '\t', '\r', '\n']),
        }
    }
}

impl Deref for SharedExpression {
    type Target = str;

    fn deref(&self) -> &str {
        &self.text
    }
}

impl PartialEq for SharedExpression {
    fn eq(&self, other: &SharedExpression) -> bool {
        Rc::ptr_eq(&self.text, &other.text)
    }
}

impl Eq for SharedExpression {}

impl Hash for SharedExpression {
    fn hash<H: Hasher>(&self, state: &mut H) {
        Rc::as_ptr(&self.text).cast::<u8>().hash(state);
    }
}

#[derive(Clone)]
pub(crate) struct License<'g> {
    pub(crate) expression: SharedExpression,
    pub(crate) nodes: Rc<[&'g Term]>,
    levels: usize,
}

pub(crate) enum ReadLicense<'g> {
    Written(License<'g>),
    Refused { from_level: usize },
}

#[derive(Default)]
pub(crate) struct ReadLicenses<'g> {
    of_node: HashMap<&'g Term, ReadLicense<'g>>,
    of_parts: HashMap<(&'static str, Vec<SharedExpression>), SharedExpression>,
}

impl License<'_> {
    fn keyword(license: &Term) -> Option<Self> {
        let keywords = [
            ("expandedlicensing_NoAssertionLicense", "NOASSERTION"),
            ("expandedlicensing_NoneLicense", "NONE"),
        ];
        let (_, keyword) = keywords
            .into_iter()
            .find(|(name, _)| *license == Term::Iri(iri(name)))?;
        Some(License {
            expression: SharedExpression::new(keyword),
            nodes: Rc::default(),
            levels: 1,
        })
    }
}

fn listed_license(license: &Term) -> Option<&str> {
    let Term::Iri(iri) = license else { return None };
    let id = iri
        .strip_prefix("https://spdx.org/licenses/")
        .or_else(|| iri.strip_prefix("http://spdx.org/licenses/"))?;
    let is_id = !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'));
    is_id.then_some(id)
}

struct LicenseReader<'a, 'g> {
    nodes: &'a Nodes<'g>,
    ids: &'a HashMap<&'g Term, String>,
    path: Vec<&'g Term>,
    known: &'a mut ReadLicenses<'g>,
}

impl<'g> LicenseReader<'_, 'g> {
    fn read(&mut self, license: &Term) -> Option<License<'g>> {
        if self.path.len() == LICENSE_LEVELS || self.path.contains(&license) {
            return None;
        }
        if License::keyword(license).is_some() {
            return License::keyword(license).filter(|_| self.path.is_empty());
        }
        match self.known.of_node.get(license) {
            Some(ReadLicense::Written(known)) => {
                let is_in_reach = self.path.len() + known.levels <= LICENSE_LEVELS;
                return is_in_reach.then(|| known.clone());
            }
            Some(ReadLicense::Refused { from_level }) if self.path.len() >= *from_level => {
                return None;
            }
            _ => {}
        }
        let node = *self.nodes.get(license)?;
        let level = self.path.len();
        self.path.push(&node.subject);
        let read = match self.read_node(node) {
            None => ReadLicense::Refused { from_level: level },
            Some(read) if read.expression.len() > STRING_BYTES => {
                ReadLicense::Refused { from_level: 0 }
            }
            Some(read) => ReadLicense::Written(read),
        };
        self.path.pop();
        let written = match &read {
            ReadLicense::Written(license) => Some(license.clone()),
            ReadLicense::Refused { .. } => None,
        };
        self.known.of_node.insert(&node.subject, read);
        written
    }

    fn read_node(&mut self, node: &'g Node) -> Option<License<'g>> {
        let of_node = |expression: &str| License {
            expression: SharedExpression::new(expression),
            nodes: [&node.subject].into(),
            levels: 1,
        };
        let only = |property| node.only(property);
        if node.is_a(&["simplelicensing_LicenseExpression"]) {
            let expression = literal(only("simplelicensing_licenseExpression")?)?;
            (!expression.trim_matches([' ', '\t', '\r', '\n']).is_empty())
                .then(|| of_node(expression))
        } else if node.is_a(&LISTED) {
            listed_license(&node.subject).map(of_node)
        } else if node.is_a(&["expandedlicensing_CustomLicense"]) {
            self.ids.get(&node.subject).map(|id| of_node(id))
        } else if node.is_a(&["expandedlicensing_ConjunctiveLicenseSet"]) {
            self.read_set(node, " AND ")
        } else if node.is_a(&["expandedlicensing_DisjunctiveLicenseSet"]) {
            self.read_set(node, " OR ")
        } else if node.is_a(&["expandedlicensing_OrLaterOperator"]) {
            let license = self.read(only("expandedlicensing_subjectLicense")?)?;
            (!license.expression.has_space).then(|| {
                self.license_of_parts(node, "+", &[license], |parts| {
                    SharedExpression::new(&format!("{}+", &*parts[0]))
                })
            })
        } else if node.is_a(&["expandedlicensing_WithAdditionOperator"]) {
            let addition = only("expandedlicensing_subjectAddition")?;
            let license = self.read(only("expandedlicensing_subjectExtendableLicense")?)?;
            let is_exception = self
                .nodes
                .get(addition)?
                .is_a(&["expandedlicensing_ListedLicenseException"]);
            if license.expression.has_space || !is_exception {
                return None;
            }
            let addition = self.read(addition)?;
            Some(
                self.license_of_parts(node, " WITH ", &[license, addition], |parts| {
                    SharedExpression::new(&format!("{} WITH {}", &*parts[0], &*parts[1]))
                }),
            )
        } else {
            None
        }
    }

    fn read_set(&mut self, node: &'g Node, separator: &'static str) -> Option<License<'g>> {
        let members = node.values("expandedlicensing_member").iter();
        let members = members
            .map(|member| self.read(member))
            .collect::<Option<Vec<_>>>()?;
        if members.is_empty() {
            return None;
        }
        Some(self.license_of_parts(node, separator, &members, |members| {
            let mut members = members.to_vec();
            members.sort_by(|a, b| a.text.cmp(&b.text));
            members.dedup_by(|a, b| a.text == b.text);
            match &members[..] {
                [one] => one.clone(),
                _ => SharedExpression::new(&join_until_too_long(&members, separator)),
            }
        }))
    }

    fn license_of_parts(
        &mut self,
        node: &'g Node,
        operator: &'static str,
        parts: &[License<'g>],
        join: impl FnOnce(&[SharedExpression]) -> SharedExpression,
    ) -> License<'g> {
        let expressions = parts.iter().map(|part| part.expression.clone()).collect();
        let key = (operator, expressions);
        let expression = match self.known.of_parts.get(&key) {
            Some(expression) => expression.clone(),
            None => {
                let expression = join(&key.1);
                if expression.len() <= STRING_BYTES {
                    self.known.of_parts.insert(key, expression.clone());
                }
                expression
            }
        };
        let nodes = parts.iter().flat_map(|part| part.nodes.iter().copied());
        License {
            expression,
            nodes: sorted(nodes.chain([&node.subject])).into(),
            levels: 1 + parts.iter().map(|part| part.levels).max().unwrap_or(0),
        }
    }
}

fn join_until_too_long(expressions: &[SharedExpression], separator: &str) -> String {
    let mut joined = String::new();
    for expression in expressions {
        if joined.len() > STRING_BYTES {
            break;
        }
        if !joined.is_empty() {
            joined.push_str(separator);
        }
        if expression.has_space {
            joined.extend(["(", expression, ")"]);
        } else {
            joined.push_str(expression);
        }
    }
    joined
}

pub(crate) fn read_license<'g>(
    nodes: &Nodes<'g>,
    ids: &HashMap<&'g Term, String>,
    known: &mut ReadLicenses<'g>,
    license: &Term,
) -> Option<License<'g>> {
    let mut reader = LicenseReader {
        nodes,
        ids,
        path: Vec::new(),
        known,
    };
    reader.read(license)
}

/// What the conversion decides once for a graph (`docs/development/mapping/spdx2-spdx3.md` section 10.1).
pub(super) struct Context<'g> {
    pub(crate) scoped_dependency: ScopedDependency,
    pub(crate) in_order: &'g [Node],
    pub(crate) nodes: Nodes<'g>,
    pub(crate) document: Option<&'g Node>,
    pub(crate) document_node: Term,
    pub(crate) namespace: String,
    pub(crate) is_namespace_given: bool,
    pub(crate) root_sbom: Option<&'g Node>,
    pub(crate) creation: Option<&'g Term>,
    pub(crate) roots: Vec<&'g Term>,
    pub(crate) external_documents: Vec<ExternalDocument<'g>>,
    place_of_document: HashMap<String, usize>,
    document_names: DocumentNames,
    pub(crate) external_elements: HashMap<String, ExternalElement>,
    pub(crate) written: HashMap<&'g Term, Written>,
    pub(crate) ids: HashMap<&'g Term, String>,
    pub(crate) generated_ids: Vec<(String, String)>,
    pub(crate) license_ids: HashMap<&'g Term, String>,
    pub(crate) generated_license_ids: Vec<(String, String)>,
    pub(crate) actors: HashMap<&'g Term, ActorInfo<'g>>,
    pub(crate) licenses: HashMap<&'g Term, License<'g>>,
    pub(crate) distribution_files: HashMap<&'g Term, DistributionFile<'g>>,
    pub(crate) distribution_relationships: HashSet<&'g Term>,
}

pub(crate) fn first_of_class<'g>(
    nodes: &'g [Node],
    classes: &HashSet<Iri>,
    class: &str,
) -> Option<&'g Node> {
    let class = iri(class);
    nodes
        .iter()
        .find(|node| node.classes().find(|class| classes.contains(*class)) == Some(&class))
}

pub(crate) fn namespace_of_iri(iri: &str) -> Option<&str> {
    let end = iri.rfind('#').or_else(|| iri.rfind("/SPDXRef-"))?;
    iri.get(..=end)
}

/// MurmurHash64A (https://github.com/aappleby/smhasher) with the seed 11.
pub(crate) fn murmur(bytes: &[u8]) -> u64 {
    const FACTOR: u64 = 0xc6a4_a793_5bd1_e995;
    let number = |bytes: &[u8]| {
        bytes
            .iter()
            .rev()
            .fold(0, |number, byte| number << 8 | u64::from(*byte))
    };
    let mix = |hash: u64| hash ^ (hash >> 47);
    let mut hash = 11 ^ (bytes.len() as u64).wrapping_mul(FACTOR);
    let (words, rest) = bytes.as_chunks::<8>();
    for word in words {
        hash = (hash ^ mix(number(word).wrapping_mul(FACTOR)).wrapping_mul(FACTOR))
            .wrapping_mul(FACTOR);
    }
    if !rest.is_empty() {
        hash = (hash ^ number(rest)).wrapping_mul(FACTOR);
    }
    mix(mix(hash).wrapping_mul(FACTOR))
}

fn made_namespace(nodes: &[Node]) -> String {
    let push_iri = |line: &mut String, iri: &str| {
        for c in iri.chars() {
            if c <= ' ' || "<>\"{}|^`\\".contains(c) {
                let _ = write!(line, "\\u{:04X}", u32::from(c));
            } else {
                line.push(c);
            }
        }
    };
    let push = |line: &mut String, term: &Term| match term {
        Term::Blank(_) => line.push_str("_:b"),
        Term::Iri(iri) => {
            line.push('<');
            push_iri(line, iri);
            line.push('>');
        }
        Term::Literal { text, datatype } => {
            line.push('"');
            for c in text.chars() {
                match c {
                    '\\' => line.push_str("\\\\"),
                    '"' => line.push_str("\\\""),
                    '\n' => line.push_str("\\n"),
                    '\r' => line.push_str("\\r"),
                    '\t' => line.push_str("\\t"),
                    c => line.push(c),
                }
            }
            line.push('"');
            if *datatype != xsd("string") {
                line.push_str("^^<");
                push_iri(line, datatype);
                line.push('>');
            }
        }
    };
    let lines = nodes.iter().flat_map(|node| {
        node.objects().map(|(property, value)| {
            let mut line = String::new();
            push(&mut line, &node.subject);
            line.push_str(" <");
            push_iri(&mut line, property);
            line.push_str("> ");
            push(&mut line, value);
            line.push_str(" .");
            line
        })
    });
    let mut lines: Vec<String> = lines.collect();
    lines.sort_unstable();
    format!(
        "https://spdx.org/spdxdocs/bomsmith-{:x}#",
        murmur(lines.join("\n").as_bytes())
    )
}

pub(crate) fn most_used_namespace(nodes: &[Node]) -> Option<String> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for node in nodes {
        if let Term::Iri(iri) = &node.subject
            && let Some(namespace) = namespace_of_iri(iri)
        {
            *counts.entry(namespace).or_default() += 1;
        }
    }
    let most = counts
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(a.0)));
    most.map(|(namespace, _)| namespace.to_owned())
}

fn document_of<'g>(in_order: &'g [Node], classes: &HashSet<Iri>) -> Option<&'g Node> {
    first_of_class(in_order, classes, "SpdxDocument")
        .or_else(|| first_of_class(in_order, classes, "software_Sbom"))
}

fn iri_of(node: &Node) -> Option<&str> {
    match &node.subject {
        Term::Iri(iri) => Some(iri),
        _ => None,
    }
}

fn namespace_of(in_order: &[Node], document: Option<&Node>) -> String {
    document
        .and_then(iri_of)
        .and_then(namespace_of_iri)
        .map(str::to_owned)
        .or_else(|| most_used_namespace(in_order))
        .unwrap_or_else(|| made_namespace(in_order))
}

fn assigned<'g>(
    in_order: &'g [Node],
    namespace: &str,
    prefix: &str,
    is_wanted: &dyn Fn(&Node) -> bool,
    reserved: &[&str],
) -> (HashMap<&'g Term, String>, Vec<(String, String)>) {
    let wanted = in_order.iter().filter(|node| is_wanted(node));
    let AssignedIds { mut ids, generated } = assign_ids(
        namespace,
        prefix,
        wanted.clone().filter_map(iri_of).collect(),
        reserved,
    );
    let ids = wanted
        .filter_map(|node| Some((&node.subject, ids.remove(iri_of(node)?)?)))
        .collect();
    (ids, generated)
}

const CUSTOM_LICENSE: &str = "expandedlicensing_CustomLicense";

pub(super) struct Licensing<'g> {
    pub(super) ids: HashMap<&'g Term, String>,
    generated_ids: Vec<(String, String)>,
    external_documents: Vec<ExternalDocument<'g>>,
    place_of_document: HashMap<String, usize>,
    document_names: DocumentNames,
    licenses: HashMap<&'g Term, License<'g>>,
}

impl<'g> Licensing<'g> {
    pub(super) fn of(in_order: &'g [Node], nodes: &Nodes<'g>, classes: &HashSet<Iri>) -> Self {
        let document = document_of(in_order, classes);
        let has_custom = in_order.iter().any(|node| node.is_a(&[CUSTOM_LICENSE]));
        let namespace = has_custom.then(|| namespace_of(in_order, document));
        Licensing::new(in_order, nodes, document, &namespace.unwrap_or_default())
    }

    fn new(
        in_order: &'g [Node],
        nodes: &Nodes<'g>,
        document: Option<&'g Node>,
        namespace: &str,
    ) -> Self {
        let expressions = in_order
            .iter()
            .flat_map(|node| node.texts("simplelicensing_licenseExpression"));
        let used: Vec<&str> = expressions.flat_map(operands).collect();
        let used_licenses: Vec<&str> = used
            .iter()
            .copied()
            .filter(|operand| operand.starts_with("LicenseRef-"))
            .collect();
        let is_custom = |node: &Node| node.is_a(&[CUSTOM_LICENSE]);
        let (ids, generated_ids) = assigned(
            in_order,
            namespace,
            "LicenseRef",
            &is_custom,
            &used_licenses,
        );
        let used_documents: Vec<&str> = used
            .iter()
            .filter(|operand| operand.starts_with(DOCUMENT_REF))
            .map(|operand| operand.split_once(':').map_or(*operand, |(name, _)| name))
            .collect();
        let external_documents = document.map_or_else(Vec::new, |document| {
            external_documents(nodes, document, &used_documents)
        });
        let mut place_of_document = HashMap::new();
        for (place, document) in external_documents.iter().enumerate() {
            for name in &document.names {
                place_of_document.entry(name.clone()).or_insert(place);
            }
        }
        let document_names = DocumentNames::new(place_of_document.keys());
        let mut known = ReadLicenses::default();
        let mut are_known: HashMap<SharedExpression, bool> = HashMap::new();
        let licenses = in_order
            .iter()
            .filter(|node| node.is_a(&LICENSES))
            .filter_map(|node| {
                let license = read_license(nodes, &ids, &mut known, &node.subject)?;
                let are_known = are_known
                    .entry(license.expression.clone())
                    .or_insert_with(|| document_names.has_documents_of(&license.expression));
                are_known.then_some((&node.subject, license))
            })
            .collect();
        Licensing {
            ids,
            generated_ids,
            external_documents,
            place_of_document,
            document_names,
            licenses,
        }
    }

    pub(super) fn license(&self, nodes: &Nodes<'g>, license: &Term) -> Option<License<'g>> {
        license_of(&self.licenses, nodes, license)
    }
}

fn license_of<'g>(
    licenses: &HashMap<&'g Term, License<'g>>,
    nodes: &Nodes<'g>,
    license: &Term,
) -> Option<License<'g>> {
    licenses.get(license).cloned().or_else(|| {
        License::keyword(license)
            .filter(|_| !nodes.get(license).is_some_and(|node| node.is_a(&LICENSES)))
    })
}

impl<'g> Context<'g> {
    pub(crate) fn new(in_order: &'g [Node], classes: &HashSet<Iri>) -> Context<'g> {
        let nodes: Nodes = in_order.iter().map(|node| (&node.subject, node)).collect();
        let document = document_of(in_order, classes);
        let namespace = namespace_of(in_order, document);
        let document_node = document.map_or_else(
            || Term::Iri(format!("{namespace}{DOCUMENT_ID}").into()),
            |d| d.subject.clone(),
        );
        let is_namespace_given = document.is_some_and(|document| {
            let rest = key(&document.subject)
                .strip_prefix(&*namespace)
                .map(str::to_owned);
            rest.is_some_and(|rest| namespace.ends_with('#') || rest.starts_with("SPDXRef-"))
        });
        let roots = document.map_or(&[][..], |document| document.values("rootElement"));
        let node = |term: &Term| nodes.get(term).copied();
        let mut roots_of_document: Vec<&Term> = roots
            .iter()
            .flat_map(
                |root| match node(root).filter(|node| node.is_a(&COLLECTIONS)) {
                    Some(collection) => collection.values("rootElement"),
                    None => std::slice::from_ref(root),
                },
            )
            .collect();
        roots_of_document.sort_by(|a, b| by_key(a, b));
        roots_of_document.dedup();

        let mut written = written_elements(&nodes);
        let is_written = |node: &Node| written.contains_key(&node.subject);
        let (mut ids, generated_ids) = assigned(in_order, &namespace, "SPDXRef", &is_written, &[]);
        let Licensing {
            ids: license_ids,
            generated_ids: generated_license_ids,
            external_documents,
            place_of_document,
            document_names,
            licenses,
        } = Licensing::new(in_order, &nodes, document, &namespace);
        let distribution_files = distribution_files(in_order, &nodes, &namespace, &written, &ids);
        for file in distribution_files.values() {
            written.remove(file.file);
            ids.remove(file.file);
        }
        let external_elements = external_elements(&external_documents, &nodes);
        let actors = in_order
            .iter()
            .filter_map(|node| Some((&node.subject, actor(&nodes, node)?)))
            .collect();
        Context {
            scoped_dependency: ScopedDependency::default(),
            in_order,
            document,
            document_node,
            is_namespace_given,
            root_sbom: roots
                .iter()
                .filter(|root| document.is_some_and(|document| document.subject != **root))
                .find_map(|root| node(root).filter(|node| node.is_a(&["software_Sbom"]))),
            creation: document.and_then(|document| document.first("creationInfo")),
            roots: roots_of_document,
            document_names,
            place_of_document,
            external_documents,
            external_elements,
            written,
            ids,
            generated_ids,
            license_ids,
            generated_license_ids,
            actors,
            licenses,
            distribution_relationships: distribution_files
                .values()
                .map(|file| file.relationship)
                .collect(),
            distribution_files,
            nodes,
            namespace,
        }
    }

    pub(crate) fn are_documents_known(&self, expression: &str) -> bool {
        self.document_names.has_documents_of(expression)
    }

    pub(crate) fn external_document(&self, name: &str) -> Option<&ExternalDocument<'g>> {
        self.external_documents
            .get(*self.place_of_document.get(name)?)
    }

    pub(crate) fn license(&self, license: &Term) -> Option<License<'g>> {
        license_of(&self.licenses, &self.nodes, license)
    }

    pub(crate) fn reference_document(&self) -> Document {
        let refs = self.external_documents.iter().flat_map(|document| {
            let of_name = |name: &String| ExternalDocumentRef {
                id: name.clone(),
                document: document.base.clone(),
                checksum: None,
            };
            document.names.iter().map(of_name)
        });
        Document {
            id: DOCUMENT_ID.to_owned(),
            namespace: self.namespace.clone(),
            external_document_refs: refs.collect(),
            ..Document::default()
        }
    }

    pub(crate) fn node(&self, term: &Term) -> Option<&'g Node> {
        self.nodes.get(term).copied()
    }

    pub(crate) fn is_a(&self, term: &Term, classes: &[&str]) -> bool {
        self.node(term).is_some_and(|node| node.is_a(classes))
    }

    pub(crate) fn is_document(&self, term: &Term) -> bool {
        *term == self.document_node || self.root_sbom.is_some_and(|sbom| sbom.subject == *term)
    }

    pub(crate) fn reference(&self, element: &Term) -> Option<(&str, Option<&str>)> {
        if self.is_document(element) {
            return Some((DOCUMENT_ID, None));
        }
        if let Some(id) = self.ids.get(element) {
            return Some((id, None));
        }
        let Term::Iri(element_iri) = element else {
            return None;
        };
        if *element_iri == iri("NoneElement") {
            return Some(("NONE", None));
        }
        if *element_iri == iri("NoAssertionElement") {
            return Some(("NOASSERTION", None));
        }
        if self
            .node(element)
            .is_some_and(|node| node.classes().next().is_some())
        {
            return None;
        }
        let external = self.external_elements.get(&**element_iri)?;
        Some((&external.reference, external.generated_id.as_deref()))
    }

    pub(crate) fn id_for_describes(&self, element: &Term) -> Option<&str> {
        let (id, _) = self.reference(element)?;
        (id != DOCUMENT_ID && !mapping::is_keyword(id)).then_some(id)
    }

    fn value_or_classes(&self, term: &Term) -> String {
        if is_blank(term) {
            self.node(term).map(classes_text).unwrap_or_default()
        } else {
            key(term).into_owned()
        }
    }

    /// A value as the detail of a loss gives it (`docs/conversion-rules.md` section 11, "The report").
    pub(crate) fn describe(&self, term: &Term) -> String {
        if !is_blank(term) {
            return key(term).into_owned();
        }
        let Some(node) = self.node(term) else {
            return String::new();
        };
        let value = |property| {
            node.first(property)
                .map(|value| self.value_or_classes(value))
                .unwrap_or_default()
        };
        let name = |property| {
            let value = value(property);
            if node.first(property).is_some_and(is_blank) {
                value
            } else {
                local_name(&value).to_owned()
            }
        };
        let all = |values: Vec<String>| sorted(values).join(" ");
        let inner = |property| {
            node.values(property)
                .iter()
                .map(|value| self.value_or_classes(value))
                .collect::<Vec<_>>()
        };
        if node.is_a(&["Hash", "PackageVerificationCode"]) {
            format!("{}:{}", name("algorithm"), value("hashValue"))
        } else if node.is_a(&["ExternalIdentifier"]) {
            format!("{} {}", name("externalIdentifierType"), value("identifier"))
        } else if node.is_a(&["ExternalRef"]) {
            format!("{} {}", name("externalRefType"), all(inner("locator")))
        } else if node.is_a(&["software_ContentIdentifier"]) {
            format!(
                "{} {}",
                name("software_contentIdentifierType"),
                value("software_contentIdentifierValue")
            )
        } else if node.is_a(&["ExternalMap"]) {
            value("externalSpdxId")
        } else if node.is_a(&["NamespaceMap"]) {
            format!("{} {}", value("prefix"), value("namespace"))
        } else if node.is_a(&["DictionaryEntry"]) {
            format!("{} {}", value("key"), value("value"))
        } else if node.is_a(&["extension_CdxPropertyEntry"]) {
            format!(
                "{} {}",
                value("extension_cdxPropName"),
                value("extension_cdxPropValue")
            )
        } else if node.is_a(&["PositiveIntegerRange"]) {
            format!(
                "{}-{}",
                value("beginIntegerRange"),
                value("endIntegerRange")
            )
        } else if node.is_a(&["CreationInfo"]) {
            format!(
                "{} {}",
                value("created"),
                all([inner("createdBy"), inner("createdUsing")].concat())
            )
        } else if node.classes().next().is_none() {
            all(node
                .objects()
                .map(|(_, value)| self.value_or_classes(value))
                .collect())
        } else {
            classes_text(node)
        }
    }
}

pub(super) fn local_name(iri: &str) -> &str {
    iri.rsplit('/').next().unwrap_or(iri)
}

pub(super) fn classes_text(node: &Node) -> String {
    sorted(node.classes().map(|class| short(class))).join(",")
}

pub(super) fn member_of<'t>(enumeration: &str, value: &'t Term) -> Option<&'t str> {
    match value {
        Term::Iri(iri) => member(enumeration, iri),
        _ => None,
    }
}

#[derive(Default)]
pub(super) struct DocumentNames(HashMap<String, Vec<String>>);

fn before_colon(text: &str) -> &str {
    text.split(':').next().unwrap_or_default()
}

impl DocumentNames {
    pub(crate) fn new<'a>(names: impl Iterator<Item = &'a String>) -> DocumentNames {
        let mut by_first_part: HashMap<String, Vec<String>> = HashMap::new();
        for name in names {
            by_first_part
                .entry(before_colon(name).to_owned())
                .or_default()
                .push(name.clone());
        }
        DocumentNames(by_first_part)
    }

    fn has_documents_of(&self, expression: &str) -> bool {
        operands(expression)
            .into_iter()
            .all(|operand| !operand.starts_with(DOCUMENT_REF) || self.has_document_of(operand))
    }

    pub(crate) fn has_document_of(&self, reference: &str) -> bool {
        let names = self.0.get(before_colon(reference));
        names.into_iter().flatten().any(|name| {
            reference
                .strip_prefix(&**name)
                .is_some_and(|rest| rest.starts_with(':'))
        })
    }
}
