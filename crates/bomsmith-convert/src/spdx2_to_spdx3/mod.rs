//! Converts SPDX 2.3 to SPDX 3.0.1 by the tables of `docs/development/mapping/spdx2-spdx3.md`.

pub(crate) mod identifiers;
pub(crate) mod loss_kind;
pub mod report;
pub mod rules;
pub mod unread;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops;
use std::rc::Rc;

use crate::mapping::{self, FileTarget, ReferenceTarget};
use bomsmith_fmt_spdx2::document::{
    Annotation, Checksum, CreationInfo, Document, ExternalDocumentRef, ExternalRef,
    ExtractedLicensingInfo, File, Natural, Package, PackageVerificationCode, Pointer, Range,
    Relationship, Review, Snippet, Value,
};
use bomsmith_fmt_spdx2::tag_value;
use bomsmith_model::graph::{Graph, Iri, Term, key, rdf_type, xsd};
use bomsmith_model::json::Json;
use bomsmith_model::vocabulary::iri;
use identifiers::{
    Actor, ActorKind, Identifiers, Reference, RelationshipNode, hash16, namespace_base,
    without_end_hash,
};
use loss_kind::LossKind;

pub(crate) const RETREATED_RELATIONSHIP: &str = "bomsmith:spdx2:relationship";
pub(crate) const RETREATED_REVIEW: &str = "bomsmith:spdx2:reviewed";
pub(crate) const RETREATED_ANNOTATION: &str = "bomsmith:spdx2:annotation";
/// The SPDX guide from 2.3 to 3.0 recommends this text (B35 of `docs/development/open-questions.md`).
pub(crate) const LICENSE_INFO_PREFIX: &str = "SPDX 2.X LicenseInfoInFiles: ";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Owner {
    Document,
    License,
    Package,
    File,
    Snippet,
}

impl Owner {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Owner::Document => "document",
            Owner::License => "license",
            Owner::Package => "package",
            Owner::File => "file",
            Owner::Snippet => "snippet",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Place {
    /// The document has no `id`.
    Field {
        owner: Owner,
        id: String,
        key: &'static str,
    },
    Relationship(Relationship),
    InputPath(String),
    InputLine(usize),
    Input,
    Structure,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Loss {
    pub(crate) kind: LossKind,
    pub(crate) place: Rc<Place>,
    pub(crate) detail: String,
}

pub struct UnreadPart<'a> {
    pub line: Option<usize>,
    pub detail: &'a str,
}

impl Loss {
    pub fn pattern(&self) -> String {
        self.kind.pattern()
    }

    pub fn unread_part(&self) -> Option<UnreadPart<'_>> {
        let line = match *self.place {
            Place::InputLine(line) => Some(line),
            Place::Input => None,
            _ => return None,
        };
        let detail = &self.detail;
        (self.kind == LossKind::UnreadInput).then_some(UnreadPart { line, detail })
    }
}

/// A node that no element of the input is, and the places that gave its triples.
#[derive(Debug, Default)]
pub(crate) struct SynthesizedNode {
    pub(crate) types: BTreeSet<String>,
    pub(crate) origins: Vec<Rc<Place>>,
}

pub struct Conversion {
    pub graph: Graph,
    pub losses: Vec<Loss>,
    pub(crate) synthesized: HashMap<Term, SynthesizedNode>,
}

struct Site<'a> {
    owner: Owner,
    id: &'a str,
    node: Term,
}

struct ConvertedAnnotations<'a> {
    annotations: &'a [Annotation],
    losses: ops::Range<usize>,
}

struct ConvertedLicense {
    license: Term,
    recorded_entry: Option<Term>,
    entries_with_the_same_origins: Vec<Term>,
}

/// The `from`, the type, and the `to` of a relationship without a scope.
type RelationshipKey = (String, &'static str, String);

struct Converter<'a> {
    document: &'a Document,
    ids: Identifiers<'a>,
    elements: HashSet<Term>,
    place: Rc<Place>,
    out: Conversion,
    origins: HashSet<(Term, Rc<Place>)>,
    converted_annotations: HashMap<(Owner, &'a str), ConvertedAnnotations<'a>>,
    converted_licenses: HashMap<String, Rc<ConvertedLicense>>,
    written_licenses: HashSet<Term>,
    /// Whether one of the entries that give the relationship has no comment.
    has_plain_entry: HashMap<RelationshipKey, bool>,
    described_by_members: HashSet<String>,
    keeps_origins: bool,
}

fn node(iri: &str) -> Term {
    Term::Iri(iri.into())
}

fn blank(kind: &str, fields: &[&str]) -> Term {
    Term::Blank(format!("{kind}-{}", hash16(fields)).into())
}

fn creation_info() -> Term {
    Term::Blank("creationinfo".into())
}

fn is_same_name(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// SPDX 2.3 writes the enumerations of clauses 7.21 and 7.24 with `_` and with `-`.
fn with_hyphens(text: &str) -> String {
    text.to_ascii_uppercase().replace('_', "-")
}

fn semantic_version(version: &str) -> String {
    let end = if version.matches('.').count() == 1 {
        ".0"
    } else {
        ""
    };
    format!("{version}{end}")
}

fn version_that_comes_back(version: &str) -> String {
    let version = semantic_version(version);
    match version.split('.').collect::<Vec<_>>()[..] {
        [major, minor, "0"] => format!("{major}.{minor}"),
        _ => version,
    }
}

fn states_license(text: &str) -> bool {
    !mapping::is_keyword(text) && !mapping::is_blank(text)
}

pub(crate) fn joined_licenses(licenses: &[String]) -> String {
    let stated: Vec<&String> = licenses
        .iter()
        .filter(|license| states_license(license))
        .collect();
    if stated.is_empty() {
        let is_unknown = licenses.iter().any(|license| license != "NONE");
        return if is_unknown { "NOASSERTION" } else { "NONE" }.to_owned();
    }
    let operand = |license: &&String| {
        if license.contains(' ') && stated.len() > 1 {
            format!("({license})")
        } else {
            (*license).clone()
        }
    };
    stated.iter().map(operand).collect::<Vec<_>>().join(" AND ")
}

fn joined<'a>(texts: impl IntoIterator<Item = &'a String>) -> String {
    texts
        .into_iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The completeness of SPDX 3 for a keyword in `relatedSpdxElement`.
pub(crate) fn completeness(related: &str) -> Option<&'static str> {
    match related {
        "NONE" => Some("complete"),
        "NOASSERTION" => Some("noAssertion"),
        _ => None,
    }
}

pub(crate) fn operands(expression: &str) -> Vec<&str> {
    let mut seen = HashSet::new();
    let operands = expression.split(['(', ')']).flat_map(tag_value::words);
    operands.filter(|operand| seen.insert(*operand)).collect()
}

pub fn convert(document: &Document) -> Conversion {
    converted(document, true)
}

pub(crate) fn graph_of(document: &Document) -> Graph {
    converted(document, false).graph
}

fn converted(document: &Document, keeps_origins: bool) -> Conversion {
    let ids = Identifiers::new(document);
    let nodes: Vec<(RelationshipNode, &Relationship)> = document
        .relationships
        .iter()
        .filter_map(|r| {
            Some((
                ids.relationship_node(identifiers::relationship_row(&r.kind)?, r)?,
                r,
            ))
        })
        .collect();
    let retreated = ids.retreated_relationships(&nodes);
    let mut has_plain_entry = HashMap::new();
    for (node, r) in nodes.iter().filter(|(node, _)| node.row.scope.is_none()) {
        let key = (node.from.clone(), node.row.spdx3, node.to.clone());
        *has_plain_entry.entry(key).or_default() |= r.comment.is_none();
    }
    drop(nodes);
    let packages = document.packages.iter().map(|p| &p.id);
    let files = document.files.iter().map(|f| &f.id);
    let snippets = document.snippets.iter().map(|s| &s.id);
    let licenses = document.licenses.iter().map(|l| &l.id);
    let elements = packages
        .chain(files)
        .chain(snippets)
        .chain(licenses)
        .chain([&document.id])
        .map(|id| node(&ids.iri(id)))
        .collect();
    let described_by_members = document
        .describes
        .iter()
        .filter_map(|member| ids.resolve(member).iri().map(str::to_owned))
        .collect();
    let mut converter = Converter {
        document,
        ids,
        elements,
        place: Rc::new(Place::Structure),
        out: Conversion {
            graph: Graph::default(),
            losses: Vec::new(),
            synthesized: HashMap::new(),
        },
        origins: HashSet::new(),
        converted_annotations: HashMap::new(),
        converted_licenses: HashMap::new(),
        written_licenses: HashSet::new(),
        has_plain_entry,
        described_by_members,
        keeps_origins,
    };
    converter.structure();
    converter.document_fields();
    converter.creation_info_fields(&document.creation_info);
    document.licenses.iter().for_each(|l| converter.license(l));
    document.packages.iter().for_each(|p| converter.package(p));
    document.files.iter().for_each(|f| converter.file(f));
    document.snippets.iter().for_each(|s| converter.snippet(s));
    document
        .relationships
        .iter()
        .for_each(|r| converter.relationship_entry(r, &retreated));
    converter.copy_origins_to_license_entries();
    converter.out
}

impl<'a> Converter<'a> {
    fn at(&mut self, site: &Site, key: &'static str) {
        self.place = Rc::new(Place::Field {
            owner: site.owner,
            id: site.id.to_owned(),
            key,
        });
    }

    fn add(&mut self, subject: &Term, predicate: Iri, object: Term) {
        self.record_origin(subject);
        self.out.graph.insert(subject, &predicate, object);
    }

    fn record_origin(&mut self, subject: &Term) {
        if !self.keeps_origins || self.elements.contains(subject) {
            return;
        }
        let synthesized = self.out.synthesized.entry(subject.clone()).or_default();
        let is_new = match synthesized.origins.as_slice() {
            // Most nodes have one place, which stays out of `origins`.
            [] => true,
            [first, .., last] if Rc::ptr_eq(last, &self.place) || *first == self.place => false,
            [only] if *only == self.place => false,
            _ => self.origins.insert((subject.clone(), self.place.clone())),
        };
        if is_new {
            synthesized.origins.push(self.place.clone());
        }
    }

    fn copy_origins_to_license_entries(&mut self) {
        let synthesized = &mut self.out.synthesized;
        for converted in self.converted_licenses.values() {
            let recorded = converted.recorded_entry.as_ref();
            let Some(recorded) = recorded.and_then(|entry| synthesized.get(entry)) else {
                continue;
            };
            let origins = recorded.origins.clone();
            for entry in &converted.entries_with_the_same_origins {
                if let Some(entry) = synthesized.get_mut(entry) {
                    entry.origins.clone_from(&origins);
                }
            }
        }
    }

    fn is_a(&mut self, subject: &Term, class: &str) {
        self.add(subject, rdf_type(), Term::Iri(iri(class)));
        if let Some(synthesized) = self.out.synthesized.get_mut(subject) {
            synthesized.types.insert(class.to_owned());
        }
    }

    fn typed(&mut self, subject: &Term, predicate: &str, text: &str, datatype: &str) {
        self.add(
            subject,
            iri(predicate),
            Term::Literal {
                text: text.into(),
                datatype: xsd(datatype),
            },
        );
    }

    fn text(&mut self, subject: &Term, predicate: &str, text: &str) {
        self.typed(subject, predicate, text, "string");
    }

    fn link(&mut self, subject: &Term, predicate: &str, object: &str) {
        self.add(subject, iri(predicate), node(object));
    }

    fn part(&mut self, subject: &Term, predicate: &str, part: &Term, class: &str) {
        self.add(subject, iri(predicate), part.clone());
        self.is_a(part, class);
    }

    fn value(&mut self, subject: &Term, predicate: &str, value: &str) {
        self.add(subject, iri(predicate), Term::Iri(iri(value)));
    }

    fn element(&mut self, element: &Term, class: &str) {
        self.is_a(element, class);
        self.add(element, iri("creationInfo"), creation_info());
        let document = node(&self.ids.document);
        self.add(&document, iri("element"), element.clone());
    }

    fn lose(&mut self, kind: LossKind, detail: impl Into<String>) {
        self.out.losses.push(Loss {
            kind,
            place: self.place.clone(),
            detail: detail.into(),
        });
    }

    fn lose_at(&mut self, owner: Owner, id: &str, key: &'static str, kind: LossKind, detail: &str) {
        let place = Rc::new(Place::Field {
            owner,
            id: id.to_owned(),
            key,
        });
        self.out.losses.push(Loss {
            kind,
            place,
            detail: detail.to_owned(),
        });
    }

    fn spelling(&mut self, written: &str, original: &str) {
        if written != original {
            self.lose(LossKind::Spelling, original);
        }
    }

    fn structure(&mut self) {
        let document = self.document;
        let (root, sbom, info) = (
            node(&self.ids.document),
            node(&self.ids.sbom),
            creation_info(),
        );
        self.is_a(&root, "SpdxDocument");
        self.add(&root, iri("creationInfo"), info.clone());
        self.add(&root, iri("rootElement"), sbom.clone());
        self.add(&root, iri("element"), sbom.clone());
        self.is_a(&info, "CreationInfo");
        self.text(&info, "specVersion", "3.0.1");
        self.is_a(&sbom, "software_Sbom");
        self.add(&sbom, iri("creationInfo"), info);
        let packages = document
            .packages
            .iter()
            .map(|p| (&p.id, "software_Package"));
        let files = document.files.iter().map(|f| (&f.id, "software_File"));
        let snippets = document
            .snippets
            .iter()
            .map(|s| (&s.id, "software_Snippet"));
        let licenses = document
            .licenses
            .iter()
            .map(|l| (&l.id, "expandedlicensing_CustomLicense"));
        for (id, class) in packages
            .clone()
            .chain(files.clone())
            .chain(snippets)
            .chain(licenses)
        {
            let element = node(&self.ids.iri(id));
            self.element(&element, class);
        }
        let of_relationships =
            document
                .relationships
                .iter()
                .filter_map(|r| match r.kind.as_str() {
                    "DESCRIBES" if r.element == document.id => Some(&r.related),
                    "DESCRIBED_BY" if r.related == document.id => Some(&r.element),
                    _ => None,
                });
        let is_other = |id: &String| {
            self.ids
                .resolve(id)
                .iri()
                .is_some_and(|iri| iri != self.ids.document)
        };
        if !document
            .describes
            .iter()
            .chain(of_relationships)
            .any(is_other)
        {
            let roots: Vec<_> = if document.packages.is_empty() {
                files.collect()
            } else {
                packages.collect()
            };
            for (id, _) in roots {
                let element = self.ids.iri(id);
                self.link(&sbom, "rootElement", &element);
            }
        }
    }

    fn copy<'v>(
        &mut self,
        site: &Site,
        key: &'static str,
        predicate: &str,
        datatype: &str,
        values: impl IntoIterator<Item = &'v String>,
    ) {
        self.at(site, key);
        for value in values {
            self.typed(&site.node, predicate, value, datatype);
        }
    }

    fn copy_unless_keyword(
        &mut self,
        site: &Site,
        key: &'static str,
        predicate: &str,
        value: &Option<String>,
    ) {
        self.at(site, key);
        match value {
            Some(value) if mapping::is_keyword(value) => self.lose(LossKind::NoAssertion, value),
            Some(value) if mapping::is_blank(value) => self.lose(LossKind::EmptyValue, value),
            value => value
                .iter()
                .for_each(|value| self.typed(&site.node, predicate, value, "anyURI")),
        }
    }

    fn copyright_text(&mut self, site: &Site, value: &Option<String>) {
        self.at(site, "copyrightText");
        let Some(value) = value else { return };
        let text = if mapping::is_blank(value) {
            self.lose(LossKind::EmptyValue, value);
            "NOASSERTION"
        } else {
            value
        };
        self.text(&site.node, "software_copyrightText", text);
    }

    fn lose_field(&mut self, site: &Site, key: &'static str, kind: LossKind, text: Option<String>) {
        self.at(site, key);
        text.into_iter().for_each(|text| self.lose(kind, text));
    }

    fn document_fields(&mut self) {
        let Document {
            version,
            data_license,
            id: _,
            name,
            namespace,
            external_document_refs,
            creation_info: _,
            comment,
            describes,
            annotations,
            reviews,
            licenses: _,
            packages: _,
            files: _,
            snippets: _,
            relationships: _,
        } = self.document;
        let root = node(&self.ids.document);
        let site = Site {
            owner: Owner::Document,
            id: "",
            node: root.clone(),
        };
        self.at(&site, "spdxVersion");
        if version != "SPDX-2.3" && !version.is_empty() {
            self.lose(LossKind::UnknownValue, version);
        }
        self.at(&site, "dataLicense");
        let license = self.license_expression(data_license);
        self.add(&root, iri("dataLicense"), license);
        self.copy(&site, "name", "name", "string", [name]);
        self.at(&site, "documentNamespace");
        self.spelling(without_end_hash(namespace), namespace);
        self.at(&site, "externalDocumentRefs");
        external_document_refs
            .iter()
            .for_each(|r| self.external_document_ref(&root, r));
        self.copy(&site, "comment", "comment", "string", comment);
        self.at(&site, "documentDescribes");
        describes.iter().for_each(|member| self.described(member));
        self.annotations(&site, annotations);
        self.at(&site, "revieweds");
        reviews.iter().for_each(|review| self.review(review));
    }

    fn external_document_ref(&mut self, document: &Term, r: &ExternalDocumentRef) {
        let base = namespace_base(&r.document);
        let element = format!("{base}SPDXRef-DOCUMENT");
        let import = blank("extmap", &[&element]);
        self.part(document, "import", &import, "ExternalMap");
        self.typed(&import, "externalSpdxId", &element, "anyURI");
        let namespace = blank("nsmap", &[&r.id]);
        self.part(document, "namespaceMap", &namespace, "NamespaceMap");
        self.text(&namespace, "prefix", &r.id);
        self.typed(&namespace, "namespace", &base, "anyURI");
        self.spelling(without_end_hash(&r.document), &r.document);
        if let Some(checksum) = &r.checksum {
            self.checksum(&import, checksum);
        }
    }

    fn described(&mut self, member: &str) {
        let Some(target) = self.target(member) else {
            return;
        };
        let (document, sbom) = (self.ids.document.clone(), node(&self.ids.sbom));
        let has_entry = self.relationship_of_field(&document, "describes", &target);
        if target != document {
            self.link(&sbom, "rootElement", &target);
        }
        if !has_entry {
            self.lose(LossKind::RelationshipSource, member);
        }
        self.spelling(&self.ids.reference_that_comes_back(member), member);
    }

    /// Returns whether an entry of `relationships` gives the relationship too.
    fn relationship_of_field(&mut self, from: &str, kind: &'static str, to: &str) -> bool {
        let key = (from.to_owned(), kind, to.to_owned());
        let has_plain_entry = self.has_plain_entry.get(&key).copied();
        if has_plain_entry != Some(false) {
            self.relationship(from, kind, to);
        }
        has_plain_entry.is_some()
    }

    fn target(&mut self, reference: &str) -> Option<String> {
        let target = self.ids.resolve(reference);
        self.external_map(&target);
        if target == Reference::Unresolved {
            self.lose(LossKind::UnresolvedReference, reference);
        }
        target.iri().map(str::to_owned)
    }

    fn external_map(&mut self, target: &Reference) {
        let Reference::External(element, entry) = target else {
            return;
        };
        let import = blank("extmap", &[element]);
        let document = node(&self.ids.document);
        self.part(&document, "import", &import, "ExternalMap");
        self.typed(&import, "externalSpdxId", element, "anyURI");
        self.typed(&import, "locationHint", &entry.document, "anyURI");
        if let Some(checksum) = &entry.checksum {
            self.hash(&import, checksum);
        }
    }

    fn hash(&mut self, owner: &Term, checksum: &Checksum) -> Option<&'static str> {
        let known = mapping::HASHES
            .iter()
            .find(|(name, _)| is_same_name(name, &checksum.algorithm));
        let hash = blank("hash", &[&key(owner), &checksum.algorithm, &checksum.value]);
        self.part(owner, "verifiedUsing", &hash, "Hash");
        self.value(
            &hash,
            "algorithm",
            &format!(
                "HashAlgorithm/{}",
                known.map_or("other", |(_, algorithm)| algorithm)
            ),
        );
        self.text(&hash, "hashValue", &checksum.value);
        known.map(|(name, _)| *name)
    }

    fn checksum(&mut self, owner: &Term, checksum: &Checksum) {
        match self.hash(owner, checksum) {
            None => self.lose(LossKind::UnknownValue, &checksum.algorithm),
            Some(name) => {
                self.spelling(name, &checksum.algorithm);
                self.spelling(&checksum.value.to_ascii_lowercase(), &checksum.value);
            }
        }
    }

    fn creation_info_fields(&mut self, info: &CreationInfo) {
        let CreationInfo {
            comment,
            created,
            creators,
            license_list_version,
        } = info;
        let site = Site {
            owner: Owner::Document,
            id: "",
            node: creation_info(),
        };
        self.copy(&site, "creationInfo/comment", "comment", "string", comment);
        self.copy(
            &site,
            "creationInfo/created",
            "created",
            "dateTimeStamp",
            created,
        );
        self.at(&site, "creationInfo/creators");
        self.creators(&site.node, &creators.0);
        self.at(&site, "creationInfo/licenseListVersion");
        if let Some(version) = license_list_version {
            self.license_list_version(version);
        }
    }

    fn license_list_version(&mut self, version: &str) {
        let expressions = self.written_license_expressions();
        let is_written = !expressions.is_empty();
        for expression in expressions {
            self.text(
                &expression,
                "simplelicensing_licenseListVersion",
                &semantic_version(version),
            );
        }
        let back = version_that_comes_back(version);
        self.spelling(&back, version);
        if !is_written && back == version {
            self.lose(
                LossKind::UnmappedField,
                Json::Text(version.to_owned()).to_string(),
            );
        }
    }

    fn written_license_expressions(&self) -> Vec<Term> {
        let d = self.document;
        let of_packages = d
            .packages
            .iter()
            .flat_map(|p| p.license_concluded.iter().chain(&p.license_declared))
            .cloned();
        let of_files = d.files.iter().flat_map(|f| {
            f.license_concluded
                .iter()
                .cloned()
                .chain([joined_licenses(&f.license_info_in_files)])
        });
        let of_snippets = d.snippets.iter().flat_map(|s| {
            s.license_concluded
                .iter()
                .cloned()
                .chain([joined_licenses(&s.license_info_in_snippets)])
        });
        let all = std::iter::once(d.data_license.clone())
            .chain(of_packages)
            .chain(of_files)
            .chain(of_snippets);
        all.filter(|expression| states_license(expression))
            .map(|expression| self.license_node(&expression))
            .collect()
    }

    fn license_node(&self, expression: &str) -> Term {
        node(&self.ids.iri(&format!(
            "SPDXRef-LicenseExpression-{}",
            hash16(&[expression])
        )))
    }

    fn license_expression(&mut self, expression: &str) -> Term {
        match expression {
            "NOASSERTION" => return Term::Iri(iri("expandedlicensing_NoAssertionLicense")),
            "NONE" => return Term::Iri(iri("expandedlicensing_NoneLicense")),
            blank if mapping::is_blank(blank) => {
                self.lose(LossKind::EmptyValue, blank);
                return Term::Iri(iri("expandedlicensing_NoAssertionLicense"));
            }
            _ => {}
        }
        if let Some(converted) = self.converted_licenses.get(expression).cloned() {
            self.record_origin(&converted.license);
            if let Some(entry) = &converted.recorded_entry {
                self.record_origin(entry);
            }
            return converted.license.clone();
        }
        let license = self.license_node(expression);
        let license_is_written_already = !self.written_licenses.insert(license.clone());
        if license_is_written_already {
            self.copy_origins_to_license_entries();
            let converted = std::mem::take(&mut self.converted_licenses);
            for entry in converted
                .values()
                .flat_map(|c| &c.entries_with_the_same_origins)
            {
                if let Some(node) = self.out.synthesized.get(entry) {
                    let origins = node
                        .origins
                        .iter()
                        .map(|place| (entry.clone(), place.clone()));
                    self.origins.extend(origins);
                }
            }
        }
        let mut entries = Vec::new();
        self.element(&license, "simplelicensing_LicenseExpression");
        self.text(&license, "simplelicensing_licenseExpression", expression);
        if let Some(version) = &self.document.creation_info.license_list_version {
            self.text(
                &license,
                "simplelicensing_licenseListVersion",
                &semantic_version(version),
            );
        }
        for operand in operands(expression) {
            let target = if operand.starts_with("LicenseRef-") {
                self.ids.iri(operand)
            } else if let Reference::External(target, _) = self.ids.resolve(operand) {
                target
            } else {
                continue;
            };
            let entry = blank("dict", &[&key(&license), operand]);
            self.part(
                &license,
                "simplelicensing_customIdToUri",
                &entry,
                "DictionaryEntry",
            );
            self.text(&entry, "key", operand);
            self.text(&entry, "value", &target);
            entries.push(entry);
        }
        if license_is_written_already {
            return license;
        }
        let mut entries = entries.into_iter();
        let converted = ConvertedLicense {
            license: license.clone(),
            recorded_entry: entries.next(),
            entries_with_the_same_origins: entries.collect(),
        };
        self.converted_licenses
            .insert(expression.to_owned(), Rc::new(converted));
        license
    }

    fn license_relationship(&mut self, owner: &Term, kind: &str, expression: &str) {
        let license = self.license_expression(expression);
        self.relationship(&key(owner), kind, &key(&license));
    }

    fn license_field(
        &mut self,
        site: &Site,
        key: &'static str,
        kind: &str,
        expression: &Option<String>,
    ) {
        self.at(site, key);
        expression
            .iter()
            .for_each(|expression| self.license_relationship(&site.node, kind, expression));
    }

    fn license_list(&mut self, site: &Site, key: &'static str, licenses: &[String]) {
        if licenses.is_empty() {
            return;
        }
        self.at(site, key);
        let written = joined_licenses(licenses);
        self.license_relationship(&site.node, "hasDeclaredLicense", &written);
        let (blanks, others): (Vec<&String>, Vec<&String>) = licenses
            .iter()
            .partition(|license| mapping::is_blank(license));
        if !blanks.is_empty() {
            self.lose(LossKind::EmptyValue, joined(blanks));
        }
        let (keywords, stated): (Vec<&String>, Vec<&String>) = others
            .into_iter()
            .partition(|license| mapping::is_keyword(license));
        if keywords.iter().any(|keyword| **keyword != written) {
            self.lose(LossKind::NoAssertion, joined(keywords));
        }
        if stated.len() > 1 {
            self.lose(LossKind::LicenseInfoJoined, joined(stated));
        }
    }

    fn relationship(&mut self, from: &str, kind: &str, to: &str) -> Term {
        self.relationship_with(from, kind, None, to, None)
    }

    fn relationship_with(
        &mut self,
        from: &str,
        kind: &str,
        scope: Option<&str>,
        to: &str,
        comment: Option<&str>,
    ) -> Term {
        let relationship = node(&self.ids.relationship(from, kind, scope, to, comment));
        self.element(
            &relationship,
            if scope.is_some() {
                "LifecycleScopedRelationship"
            } else {
                "Relationship"
            },
        );
        self.link(&relationship, "from", from);
        self.link(&relationship, "to", to);
        self.value(
            &relationship,
            "relationshipType",
            &format!("RelationshipType/{kind}"),
        );
        if let Some(scope) = scope {
            self.value(
                &relationship,
                "scope",
                &format!("LifecycleScopeType/{scope}"),
            );
        }
        if let Some(comment) = comment {
            self.text(&relationship, "comment", comment);
        }
        relationship
    }

    fn actor(&mut self, actor: &Actor) -> Term {
        let element = node(&self.ids.actor(actor));
        self.element(&element, actor.kind.class());
        self.text(&element, "name", &actor.name);
        if let Some(email) = &actor.email {
            let identifier = blank("extid", &[&key(&element), "email", email]);
            self.part(
                &element,
                "externalIdentifier",
                &identifier,
                "ExternalIdentifier",
            );
            self.value(
                &identifier,
                "externalIdentifierType",
                "ExternalIdentifierType/email",
            );
            self.text(&identifier, "identifier", email);
        }
        element
    }

    fn creators(&mut self, info: &Term, creators: &[String]) {
        for creator in creators
            .iter()
            .filter(|creator| Actor::from_text(creator).is_none())
        {
            self.lose(LossKind::Actor, creator);
        }
        for actor in identifiers::actors_of_creators(creators) {
            let element = self.actor(&actor);
            let predicate = if actor.kind.is_agent() {
                "createdBy"
            } else {
                "createdUsing"
            };
            self.add(info, iri(predicate), element);
        }
    }

    fn actor_field(
        &mut self,
        site: &Site,
        key: &'static str,
        predicate: &str,
        value: &Option<String>,
    ) {
        self.at(site, key);
        let Some(value) = value else { return };
        if value == "NOASSERTION" {
            return self.lose(LossKind::NoAssertion, value);
        }
        if mapping::is_blank(value) {
            return self.lose(LossKind::EmptyValue, value);
        }
        match Actor::from_text(value).filter(|actor| actor.kind != ActorKind::Tool) {
            None => self.lose(LossKind::Actor, value),
            Some(actor) => {
                let element = self.actor(&actor);
                self.add(&site.node, iri(predicate), element);
            }
        }
    }

    fn retreat(&mut self, element: &Term, name: &str, original: &Json) {
        let (id, original) = (key(element), original.to_string());
        let extension = blank("extension", &[&id]);
        let entry = blank("extprop", &[&id, name, &original]);
        self.part(
            element,
            "extension",
            &extension,
            "extension_CdxPropertiesExtension",
        );
        self.part(
            &extension,
            "extension_cdxProperty",
            &entry,
            "extension_CdxPropertyEntry",
        );
        self.text(&entry, "extension_cdxPropName", name);
        self.text(&entry, "extension_cdxPropValue", &original);
    }

    fn annotate(
        &mut self,
        key: &[String],
        kind: &str,
        statement: Option<&String>,
        annotator: Option<&String>,
    ) -> Term {
        let (subject, date) = (&key[0], &key[1]);
        let annotation = node(&self.ids.annotation(key));
        let info = blank(
            "creationinfo",
            &[date, annotator.map_or("", String::as_str)],
        );
        self.is_a(&info, "CreationInfo");
        self.text(&info, "specVersion", "3.0.1");
        self.typed(&info, "created", date, "dateTimeStamp");
        self.is_a(&annotation, "Annotation");
        self.add(&annotation, iri("creationInfo"), info.clone());
        let document = node(&self.ids.document);
        self.add(&document, iri("element"), annotation.clone());
        self.link(&annotation, "subject", subject);
        self.value(
            &annotation,
            "annotationType",
            &format!("AnnotationType/{kind}"),
        );
        if let Some(statement) = statement {
            self.text(&annotation, "statement", statement);
        }
        if let Some(annotator) = annotator {
            self.creators(&info, std::slice::from_ref(annotator));
        }
        annotation
    }

    fn repeat_losses_of_same_annotations(
        &mut self,
        site: &Site<'a>,
        annotations: &[Annotation],
    ) -> bool {
        let converted = self.converted_annotations.get(&(site.owner, site.id));
        let Some(same) = converted.filter(|converted| converted.annotations == annotations) else {
            return false;
        };
        self.out.losses.extend_from_within(same.losses.clone());
        true
    }

    fn annotations(&mut self, site: &Site<'a>, annotations: &'a [Annotation]) {
        self.at(site, "annotations");
        if annotations.is_empty() || self.repeat_losses_of_same_annotations(site, annotations) {
            return;
        }
        let start = self.out.losses.len();
        for a in annotations {
            let kind = if a.kind == "REVIEW" {
                "review"
            } else {
                "other"
            };
            let key = [
                key(&site.node).into_owned(),
                a.date.clone(),
                a.kind.clone(),
                a.annotator.clone(),
                a.comment.clone(),
            ];
            let annotation = self.annotate(&key, kind, Some(&a.comment), Some(&a.annotator));
            if a.kind != "REVIEW" && a.kind != "OTHER" {
                self.lose(LossKind::UnknownValue, &a.kind);
            }
            if self.ids.is_review(&key) {
                self.retreat(&annotation, RETREATED_ANNOTATION, &a.to_json());
            }
        }
        self.converted_annotations
            .entry((site.owner, site.id))
            .or_insert(ConvertedAnnotations {
                annotations,
                losses: start..self.out.losses.len(),
            });
    }

    fn review(&mut self, review: &Review) {
        let key = self.ids.review_key(review);
        let annotation = self.annotate(
            &key,
            "review",
            review.comment.as_ref(),
            review.reviewer.as_ref(),
        );
        self.retreat(&annotation, RETREATED_REVIEW, &review.to_json());
    }

    fn license(&mut self, license: &ExtractedLicensingInfo) {
        let ExtractedLicensingInfo {
            id,
            extracted_text,
            name,
            comment,
            see_alsos,
        } = license;
        let site = Site {
            owner: Owner::License,
            id,
            node: node(&self.ids.iri(id)),
        };
        self.copy(
            &site,
            "extractedText",
            "simplelicensing_licenseText",
            "string",
            extracted_text,
        );
        self.copy(&site, "name", "name", "string", name);
        self.copy(&site, "comment", "comment", "string", comment);
        self.copy(
            &site,
            "seeAlsos",
            "expandedlicensing_seeAlso",
            "anyURI",
            see_alsos,
        );
    }

    fn package(&mut self, package: &'a Package) {
        let Package {
            id,
            name,
            version_info,
            file_name,
            supplier,
            originator,
            download_location,
            files_analyzed,
            verification_code,
            checksums,
            homepage,
            source_info,
            license_concluded,
            license_info_from_files,
            license_declared,
            license_comments,
            copyright_text,
            summary,
            description,
            comment,
            external_refs,
            attribution_texts,
            primary_purpose,
            release_date,
            built_date,
            valid_until_date,
            annotations,
            has_files,
        } = package;
        let site = Site {
            owner: Owner::Package,
            id,
            node: node(&self.ids.iri(id)),
        };
        let element = key(&site.node);
        self.copy(&site, "name", "name", "string", [name]);
        self.copy(
            &site,
            "versionInfo",
            "software_packageVersion",
            "string",
            version_info,
        );
        self.at(&site, "packageFileName");
        if let Some(file_name) = file_name {
            let file = self.ids.package_file(id, file_name);
            self.element(&node(&file), "software_File");
            self.text(&node(&file), "name", file_name);
            self.relationship(&element, "hasDistributionArtifact", &file);
        }
        self.actor_field(&site, "supplier", "suppliedBy", supplier);
        self.actor_field(&site, "originator", "originatedBy", originator);
        self.copy_unless_keyword(
            &site,
            "downloadLocation",
            "software_downloadLocation",
            download_location,
        );
        self.lose_field(
            &site,
            "filesAnalyzed",
            LossKind::FilesAnalyzed,
            (*files_analyzed == Some(false)).then(|| "false".to_owned()),
        );
        self.at(&site, "packageVerificationCode");
        verification_code
            .iter()
            .for_each(|code| self.verification_code(&site.node, code));
        self.at(&site, "checksums");
        let file_name = self
            .ids
            .package(id)
            .and_then(|package| package.file_name.as_ref());
        let verified = file_name.map_or(site.node.clone(), |file_name| {
            node(&self.ids.package_file(id, file_name))
        });
        checksums
            .iter()
            .for_each(|checksum| self.checksum(&verified, checksum));
        self.copy_unless_keyword(&site, "homepage", "software_homePage", homepage);
        self.copy(
            &site,
            "sourceInfo",
            "software_sourceInfo",
            "string",
            source_info,
        );
        self.license_field(
            &site,
            "licenseConcluded",
            "hasConcludedLicense",
            license_concluded,
        );
        self.license_info_from_files(&site, license_info_from_files);
        self.license_field(
            &site,
            "licenseDeclared",
            "hasDeclaredLicense",
            license_declared,
        );
        self.lose_field(
            &site,
            "licenseComments",
            LossKind::LicenseComments,
            license_comments.clone(),
        );
        self.copyright_text(&site, copyright_text);
        self.copy(&site, "summary", "summary", "string", summary);
        self.copy(&site, "description", "description", "string", description);
        self.copy(&site, "comment", "comment", "string", comment);
        self.external_refs(&site, external_refs);
        self.copy(
            &site,
            "attributionTexts",
            "software_attributionText",
            "string",
            attribution_texts,
        );
        self.at(&site, "primaryPackagePurpose");
        primary_purpose
            .iter()
            .for_each(|purpose| self.primary_purpose(&site.node, purpose));
        self.copy(
            &site,
            "releaseDate",
            "releaseTime",
            "dateTimeStamp",
            release_date,
        );
        self.copy(&site, "builtDate", "builtTime", "dateTimeStamp", built_date);
        self.copy(
            &site,
            "validUntilDate",
            "validUntilTime",
            "dateTimeStamp",
            valid_until_date,
        );
        self.annotations(&site, annotations);
        self.at(&site, "hasFiles");
        for member in has_files {
            if let Some(target) = self.target(member) {
                self.relationship_of_field(&element, "contains", &target);
                self.lose(LossKind::RelationshipSource, member);
                self.spelling(&self.ids.reference_that_comes_back(member), member);
            }
        }
    }

    fn verification_code(&mut self, package: &Term, code: &PackageVerificationCode) {
        let verification = blank("pvc", &[&key(package), &code.value]);
        self.part(
            package,
            "verifiedUsing",
            &verification,
            "PackageVerificationCode",
        );
        self.value(&verification, "algorithm", "HashAlgorithm/sha1");
        self.text(&verification, "hashValue", &code.value);
        for file in &code.excluded_files {
            self.text(&verification, "packageVerificationCodeExcludedFile", file);
        }
    }

    fn license_info_from_files(&mut self, site: &Site, licenses: &[String]) {
        if licenses.is_empty() {
            return;
        }
        self.at(site, "licenseInfoFromFiles");
        let is_known = |operand: &str| {
            !operand.starts_with("DocumentRef-") || self.ids.has_name_with_namespace(operand)
        };
        let comes_back =
            |license: &String| !license.is_empty() && operands(license).into_iter().all(is_known);
        let list = joined(licenses);
        if !licenses.iter().all(comes_back) || !list.split(", ").eq(licenses) {
            return self.lose(LossKind::LicenseInfoFromFiles, list);
        }
        let statement = format!("{LICENSE_INFO_PREFIX}{list}");
        let annotation = node(
            &self
                .ids
                .annotation(&[key(&site.node).into_owned(), statement.clone()]),
        );
        self.element(&annotation, "Annotation");
        self.add(&annotation, iri("subject"), site.node.clone());
        self.value(&annotation, "annotationType", "AnnotationType/other");
        self.text(&annotation, "statement", &statement);
    }

    fn external_refs(&mut self, site: &Site, refs: &[ExternalRef]) {
        self.at(site, "externalRefs");
        let is_only_purl = refs.iter().filter(|r| r.kind == "purl").count() == 1;
        for r in refs {
            let known = mapping::EXTERNAL_REFERENCES
                .iter()
                .find(|(kind, _, _)| *kind == r.kind);
            let target = known.map_or(ReferenceTarget::Reference("other"), |(_, _, target)| {
                *target
            });
            if is_only_purl && r.kind == "purl" && r.comment.is_none() {
                self.typed(&site.node, "software_packageUrl", &r.locator, "anyURI");
            } else {
                self.external_ref(&site.node, r, target);
            }
            let detail = format!("{} {}", r.category, r.kind);
            match known {
                None => self.lose(LossKind::ExternalRefType, detail),
                Some((_, category, _)) if with_hyphens(&r.category) != *category => {
                    self.lose(LossKind::ExternalRefType, detail)
                }
                Some((_, category, _)) => self.spelling(category, &r.category),
            }
        }
    }

    fn external_ref(&mut self, package: &Term, r: &ExternalRef, target: ReferenceTarget) {
        let (tag, value) = match target {
            ReferenceTarget::Identifier(value) => ("extid", value),
            ReferenceTarget::Content(value) => ("cid", value),
            ReferenceTarget::Reference(value) => ("extref", value),
        };
        let of_comment = r
            .comment
            .as_ref()
            .map(|comment| format!("-{}", hash16(&[comment])))
            .unwrap_or_default();
        let reference = Term::Blank(
            format!(
                "{tag}-{}{of_comment}",
                hash16(&[&key(package), value, &r.locator])
            )
            .into(),
        );
        match target {
            ReferenceTarget::Identifier(_) => {
                self.part(
                    package,
                    "externalIdentifier",
                    &reference,
                    "ExternalIdentifier",
                );
                self.value(
                    &reference,
                    "externalIdentifierType",
                    &format!("ExternalIdentifierType/{value}"),
                );
                self.text(&reference, "identifier", &r.locator);
            }
            ReferenceTarget::Content(_) => {
                self.part(
                    package,
                    "software_contentIdentifier",
                    &reference,
                    "software_ContentIdentifier",
                );
                self.value(
                    &reference,
                    "software_contentIdentifierType",
                    &format!("software_ContentIdentifierType/{value}"),
                );
                self.typed(
                    &reference,
                    "software_contentIdentifierValue",
                    &r.locator,
                    "anyURI",
                );
            }
            ReferenceTarget::Reference(_) => {
                self.part(package, "externalRef", &reference, "ExternalRef");
                self.value(
                    &reference,
                    "externalRefType",
                    &format!("ExternalRefType/{value}"),
                );
                self.text(&reference, "locator", &r.locator);
            }
        }
        if let Some(comment) = &r.comment {
            self.text(&reference, "comment", comment);
        }
    }

    fn primary_purpose(&mut self, package: &Term, purpose: &str) {
        let name = with_hyphens(purpose);
        match mapping::PURPOSES.iter().find(|(spdx2, _)| *spdx2 == name) {
            None => self.lose(LossKind::UnknownValue, purpose),
            Some((spdx2, spdx3)) => {
                self.value(
                    package,
                    "software_primaryPurpose",
                    &format!("software_SoftwarePurpose/{spdx3}"),
                );
                self.spelling(spdx2, purpose);
            }
        }
    }

    fn file(&mut self, file: &'a File) {
        let File {
            id,
            name,
            types,
            checksums,
            license_concluded,
            license_info_in_files,
            license_comments,
            copyright_text,
            comment,
            notice_text,
            contributors,
            attribution_texts,
            annotations,
            dependencies,
        } = file;
        let site = Site {
            owner: Owner::File,
            id,
            node: node(&self.ids.iri(id)),
        };
        self.copy(&site, "fileName", "name", "string", [name]);
        self.value(
            &site.node,
            "software_fileKind",
            "software_FileKindType/file",
        );
        self.file_types(&site, types);
        self.at(&site, "checksums");
        checksums
            .iter()
            .for_each(|checksum| self.checksum(&site.node, checksum));
        self.license_field(
            &site,
            "licenseConcluded",
            "hasConcludedLicense",
            license_concluded,
        );
        self.license_list(&site, "licenseInfoInFiles", license_info_in_files);
        self.lose_field(
            &site,
            "licenseComments",
            LossKind::LicenseComments,
            license_comments.clone(),
        );
        self.copyright_text(&site, copyright_text);
        self.copy(&site, "comment", "comment", "string", comment);
        self.lose_field(
            &site,
            "noticeText",
            LossKind::NoticeText,
            notice_text.clone(),
        );
        self.at(&site, "fileContributors");
        for contributor in contributors {
            let person = Actor::from_contributor(contributor);
            let person = self.actor(&person);
            self.add(&site.node, iri("originatedBy"), person);
        }
        self.copy(
            &site,
            "attributionTexts",
            "software_attributionText",
            "string",
            attribution_texts,
        );
        self.annotations(&site, annotations);
        self.lose_field(
            &site,
            "fileDependencies",
            LossKind::DeprecatedField,
            (!dependencies.is_empty()).then(|| joined(dependencies)),
        );
    }

    fn file_types(&mut self, site: &Site, types: &[String]) {
        self.at(site, "fileTypes");
        let known = |kind: &String| {
            mapping::FILE_TYPES
                .iter()
                .find(|(name, _)| is_same_name(name, kind))
        };
        let mut predicate = "software_primaryPurpose";
        let mut contents = Vec::new();
        let mut misspelled = Vec::new();
        for kind in types {
            match known(kind) {
                None => self.lose(LossKind::UnknownValue, kind),
                Some((name, FileTarget::Purpose(purpose))) => {
                    self.value(
                        &site.node,
                        predicate,
                        &format!("software_SoftwarePurpose/{purpose}"),
                    );
                    predicate = "software_additionalPurpose";
                    misspelled.extend((name != kind).then_some(kind));
                }
                Some((name, FileTarget::ContentType(content))) => {
                    contents.push((name, kind, content))
                }
            }
        }
        if let Some((name, kind, content)) = contents.first() {
            self.text(&site.node, "contentType", content);
            misspelled.extend((**name != kind.as_str()).then_some(*kind));
        }
        misspelled
            .into_iter()
            .for_each(|kind| self.lose(LossKind::Spelling, kind));
        contents
            .into_iter()
            .skip(1)
            .for_each(|(_, kind, _)| self.lose(LossKind::FileContentType, kind));
    }

    fn snippet(&mut self, snippet: &'a Snippet) {
        let Snippet {
            id,
            from_file,
            ranges,
            license_concluded,
            license_info_in_snippets,
            license_comments,
            copyright_text,
            comment,
            name,
            attribution_texts,
            annotations,
        } = snippet;
        let site = Site {
            owner: Owner::Snippet,
            id,
            node: node(&self.ids.iri(id)),
        };
        let element = key(&site.node);
        self.at(&site, "snippetFromFile");
        if let Some(file) = self.target(from_file) {
            self.link(&site.node, "software_snippetFromFile", &file);
            self.relationship(&file, "contains", &element);
            if from_file.starts_with("DocumentRef-") {
                self.lose(LossKind::SnippetRange, from_file);
            }
            if self
                .ids
                .snippet(id)
                .is_some_and(|first| first.ranges.is_empty())
            {
                self.lose_at(
                    Owner::Snippet,
                    id,
                    "ranges",
                    LossKind::SnippetRange,
                    "no range",
                );
            }
        }
        self.at(&site, "ranges");
        self.ranges(&site, ranges);
        self.license_field(
            &site,
            "licenseConcluded",
            "hasConcludedLicense",
            license_concluded,
        );
        self.license_list(&site, "licenseInfoInSnippets", license_info_in_snippets);
        self.lose_field(
            &site,
            "licenseComments",
            LossKind::LicenseComments,
            license_comments.clone(),
        );
        self.copyright_text(&site, copyright_text);
        self.copy(&site, "comment", "comment", "string", comment);
        self.copy(&site, "name", "name", "string", name);
        self.copy(
            &site,
            "attributionTexts",
            "software_attributionText",
            "string",
            attribution_texts,
        );
        self.annotations(&site, annotations);
    }

    /// SPDX 3 has one byte range and one line range, and each starts at 1.
    fn ranges(&mut self, site: &Site, ranges: &[Range]) {
        let file = self.ids.snippet(site.id).map(|snippet| &snippet.from_file);
        let mut written: [Option<(Natural, Natural)>; 2] = [None, None];
        for range in ranges {
            let Range { start, end } = range;
            let bytes = start.offset.clone().zip(end.offset.clone());
            let lines = start.line_number.clone().zip(end.line_number.clone());
            let mut losses = Vec::new();
            let mut back = Vec::new();
            for (i, pair) in [&bytes, &lines].into_iter().enumerate() {
                let Some((first, last)) = pair else { continue };
                let is_bytes = i == 0;
                let kind = if is_bytes { "byte" } else { "line" };
                if written[i].is_none() && !first.is_zero() && !last.is_zero() {
                    self.range(&site.node, kind, first, last);
                    written[i].clone_from(pair);
                } else if written[i] != *pair {
                    losses.push(format!("{kind} {}-{}", first.text(), last.text()));
                    continue;
                }
                let pointer = |number: &Natural| {
                    let number = Some(number.clone());
                    let (offset, line_number) = if is_bytes {
                        (number, None)
                    } else {
                        (None, number)
                    };
                    Pointer {
                        reference: file.cloned(),
                        offset,
                        line_number,
                    }
                };
                back.push(Range {
                    start: pointer(first),
                    end: pointer(last),
                });
            }
            if let Some(other) = self.other_file(range, file).filter(|_| !back.is_empty()) {
                losses.insert(0, other.clone());
            }
            if bytes.is_none() && lines.is_none() {
                losses.push("no offset or line number".to_owned());
            }
            if losses.is_empty() && back != [range.clone()] {
                losses
                    .push("the conversion to SPDX 2.3 writes the range in another form".to_owned());
            }
            losses
                .into_iter()
                .for_each(|detail| self.lose(LossKind::SnippetRange, detail));
        }
    }

    fn other_file<'r>(&self, range: &'r Range, file: Option<&String>) -> Option<&'r String> {
        let is_other = |name: &&String| {
            !name.is_empty()
                && file.is_some_and(|file| file != *name || self.ids.own_element(name).is_some())
        };
        [&range.start, &range.end]
            .into_iter()
            .filter_map(|pointer| pointer.reference.as_ref())
            .find(is_other)
    }

    fn range(&mut self, snippet: &Term, kind: &str, first: &Natural, last: &Natural) {
        let (first, last) = (first.text(), last.text());
        let range = blank("range", &[&key(snippet), kind, &first, &last]);
        self.part(
            snippet,
            &format!("software_{kind}Range"),
            &range,
            "PositiveIntegerRange",
        );
        self.typed(&range, "beginIntegerRange", &first, "positiveInteger");
        self.typed(&range, "endIntegerRange", &last, "positiveInteger");
    }

    fn relationship_entry(&mut self, r: &Relationship, retreated: &HashSet<String>) {
        self.place = Rc::new(Place::Relationship(r.clone()));
        let Some(row) = identifiers::relationship_row(&r.kind) else {
            return self.lose(LossKind::RelationshipType, &r.kind);
        };
        let Some(entry) = self.ids.relationship_node(row, r) else {
            for id in [&r.element, &r.related] {
                if self.ids.resolve(id) == Reference::Unresolved {
                    self.lose(LossKind::UnresolvedReference, id);
                }
            }
            return;
        };
        self.external_map(&entry.element);
        self.external_map(&entry.related);
        let comment = r.comment.as_deref();
        let relationship =
            self.relationship_with(&entry.from, row.spdx3, row.scope, &entry.to, comment);
        if let Some(completeness) = completeness(&r.related) {
            let completeness = format!("RelationshipCompleteness/{completeness}");
            self.value(&relationship, "completeness", &completeness);
        }
        if retreated.contains(&entry.iri) {
            self.retreat(&relationship, RETREATED_RELATIONSHIP, &r.to_json());
        }
        if r.kind == "PATCH_APPLIED" {
            self.lose(LossKind::RelationshipType, &r.kind);
        }
        if self.ids.describes_from_document(&entry) {
            let sbom = node(&self.ids.sbom);
            self.link(&sbom, "rootElement", &entry.to);
            let has_keyword = mapping::is_keyword(&r.element) || mapping::is_keyword(&r.related);
            if !has_keyword && !self.described_by_members.contains(&entry.to) {
                let described = if row.is_swapped {
                    &r.element
                } else {
                    &r.related
                };
                self.lose_at(
                    Owner::Document,
                    "",
                    "documentDescribes",
                    LossKind::RelationshipSource,
                    described,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn converted(text: &str) -> Result<Conversion, String> {
        Ok(convert(&unread::read_json(text.as_bytes())?.document))
    }

    fn document(version: &str, license: &str, more: &str) -> String {
        format!(
            r#"{{"spdxVersion":"SPDX-2.3","dataLicense":"{license}","SPDXID":"SPDXRef-DOCUMENT","name":"n",
            "documentNamespace":"https://e.org/d","creationInfo":{{"licenseListVersion":"{version}"}}{more}}}"#
        )
    }

    #[test]
    fn a_license_list_version_with_no_license_expression_is_lost() -> Result<(), String> {
        for (version, license, lost) in [
            ("3.20", "NOASSERTION", vec![LossKind::UnmappedField]),
            ("3.20.0", "NONE", vec![LossKind::Spelling]),
            ("3.20", "CC0-1.0", vec![]),
        ] {
            let kinds: Vec<_> = converted(&document(version, license, ""))?
                .losses
                .iter()
                .map(|loss| loss.kind)
                .collect();
            assert_eq!(kinds, lost, "{version} {license}");
        }
        Ok(())
    }

    #[test]
    fn an_actor_with_the_identifier_of_an_element_gets_another_one() -> Result<(), String> {
        let names = |more: &str| -> Result<Vec<String>, String> {
            let graph = converted(&document("3.20", "CC0-1.0", more))?.graph;
            Ok(graph
                .nodes
                .keys()
                .map(|node| key(node).into_owned())
                .filter(|node| node.contains("Actor-Person"))
                .collect())
        };
        let file = |id: &str| {
            format!(
                r#","files":[{{"SPDXID":"{id}","fileName":"f","fileContributors":["Bob (b@e.org)"]}}]"#
            )
        };
        let alone = names(&file("SPDXRef-f"))?;
        let [actor] = &alone[..] else {
            return Err(format!("{alone:?}"));
        };
        let id = actor.trim_start_matches("https://e.org/d#");
        assert_eq!(names(&file(id))?, [actor.clone(), format!("{actor}-1")]);
        Ok(())
    }

    #[test]
    fn the_only_email_of_a_contributor_is_taken_apart() {
        for (text, name, email) in [
            ("Bob (b@e.org)", "Bob", Some("b@e.org")),
            ("Bob (ACME)", "Bob (ACME)", None),
            ("Bob (ACME) (b@e.org)", "Bob (ACME)", Some("b@e.org")),
            ("Bob(b@e.org)", "Bob", Some("b@e.org")),
            (" (b@e.org)", "b@e.org", Some("b@e.org")),
            ("Bob <b@e.org>", "Bob", Some("b@e.org")),
            ("Bob<b@e.org>", "Bob", Some("b@e.org")),
            ("Bob (ACME) <b@e.org>", "Bob (ACME)", Some("b@e.org")),
            ("Δ <δ@δδ.gr>", "Δ", Some("δ@δδ.gr")),
            (
                "Bob <b.o'b+x@mail.e-x.org>",
                "Bob",
                Some("b.o'b+x@mail.e-x.org"),
            ),
            ("<b@e.org>", "b@e.org", Some("b@e.org")),
            ("★ <b@e.org>", "★", Some("b@e.org")),
            ("- <b@e.org>,", "b@e.org", Some("b@e.org")),
            ("b@e.org", "b@e.org", Some("b@e.org")),
            (
                "Modified by Bob b@e.org",
                "Modified by Bob",
                Some("b@e.org"),
            ),
            ("Δ「y@e.jp」", "Δ", Some("y@e.jp")),
            ("Δ（ y@e.jp ）", "Δ", Some("y@e.jp")),
            ("Δy@e.jp", "Δy@e.jp", None),
            ("Bob (<b@e.org>)", "Bob", Some("b@e.org")),
            ("Bob (ACME <b@e.org>)", "Bob (ACME)", Some("b@e.org")),
            (
                "Bob <b@e.org>, Al <a@e.org>",
                "Bob <b@e.org>, Al <a@e.org>",
                None,
            ),
            ("Bob (ACME, b@e.org)", "Bob (ACME, b@e.org)", None),
            ("Bob <mailto:b@e.org>", "Bob <mailto:b@e.org>", None),
            ("https://b@e.org", "https://b@e.org", None),
            ("git@e.org:b/r", "git@e.org:b/r", None),
            ("lodash@4.17.21", "lodash@4.17.21", None),
            ("Bob <b@e.org> (ACME)", "Bob (ACME)", Some("b@e.org")),
            ("Bob <https://e.org/@b>", "Bob <https://e.org/@b>", None),
            ("Bob <@b>", "Bob <@b>", None),
            ("Bob <m.social/@b>", "Bob <m.social/@b>", None),
            ("actions/checkout@v4", "actions/checkout@v4", None),
            ("Bob <b@e.org>, ACME", "Bob, ACME", Some("b@e.org")),
            ("b@e.org ()", "b@e.org", Some("b@e.org")),
            ("Bob (@b)", "Bob (@b)", None),
            ("Bob <b@>", "Bob <b@>", None),
            ("Bob <b@e..org>", "Bob <b@e..org>", None),
            ("Bob <b@-e.org>", "Bob <b@-e.org>", None),
            ("Bob <b@e@x.org>", "Bob <b@e@x.org>", None),
            ("Bob <b at e.org>", "Bob <b at e.org>", None),
            ("Bob ()", "Bob ()", None),
        ] {
            let actor = Actor::from_contributor(text);
            let written = identifiers::contributor_text(&actor.name, actor.email.as_deref());
            assert_eq!(Actor::from_contributor(&written), actor, "{text}");
            assert_eq!(
                Actor::from_text(&actor.text()),
                Some(actor.clone()),
                "{text}"
            );
            assert_eq!(
                (actor.name.as_str(), actor.email.as_deref()),
                (name, email),
                "{text}"
            );
        }
    }

    #[test]
    fn actors_with_the_same_digits_get_numbers_in_the_order_of_their_names() -> Result<(), String> {
        for (id, numbers) in [
            ("SPDXRef-f", [1, 2]),
            ("SPDXRef-Actor-Person-af92c0f8-1", [2, 3]),
        ] {
            let files = format!(
                r#","files":[{{"SPDXID":"{id}","fileName":"f","fileContributors":["n312893","n199797"]}}]"#
            );
            let graph = converted(&document("3.20", "CC0-1.0", &files))?.graph;
            for (name, number) in ["n199797", "n312893"].iter().zip(numbers) {
                let actor = node(&format!(
                    "https://e.org/d#SPDXRef-Actor-Person-af92c0f8-{number}"
                ));
                let properties = graph.nodes.get(&actor).ok_or(format!("no {actor:?}"))?;
                let mut names = properties
                    .get(&iri("name"))
                    .into_iter()
                    .flat_map(|o| o.iter());
                assert!(names.any(|n| key(n) == *name), "{name} {id}");
            }
        }
        Ok(())
    }

    #[test]
    fn expressions_with_the_same_hash_keep_the_origins_of_each_entry() -> Result<(), String> {
        let (one, other) = ("LicenseRef-uFRELiEg6yL", "LicenseRef-qY9U7X8iHaG");
        for first_id in ["p", "LicenseExpression-07cb48542ad3f5fc"] {
            let ids = [first_id, "q", "t", "r", "s", "q"];
            let packages = ids.map(|id| (id, if id == "r" { other } else { one }));
            let packages = packages.map(|(id, first)| {
            format!(
                r#"{{"SPDXID":"SPDXRef-{id}","name":"p","licenseConcluded":"{first} AND LicenseRef-z"}}"#
            )
        });
            let more = format!(r#","packages":[{}]"#, packages.join(","));
            let conversion = converted(&document("3.20", "CC0-1.0", &more))?;
            let nodes = conversion.synthesized.values();
            let mut counts: Vec<_> = nodes
                .filter(|node| node.types.contains("DictionaryEntry"))
                .map(|node| node.origins.len())
                .collect();
            counts.sort();
            assert_eq!(counts, [1, 4, 5]);
        }
        Ok(())
    }

    #[test]
    fn each_package_with_the_same_license_is_an_origin_of_its_nodes() -> Result<(), String> {
        let package = |id: &str| {
            format!(
                r#"{{"SPDXID":"SPDXRef-{id}","name":"p","licenseConcluded":"LicenseRef-a AND LicenseRef-b AND LicenseRef-c"}}"#
            )
        };
        let packages = ["p", "q"].map(package).join(",");
        let more = format!(r#","packages":[{packages}]"#);
        let conversion = converted(&document("3.20", "CC0-1.0", &more))?;
        let origins_of = |class: &str| {
            let nodes = conversion.synthesized.values();
            let of_class = nodes.filter(|node| node.types.contains(class));
            let ids = of_class.map(|node| {
                let ids = node.origins.iter().filter_map(|place| match &**place {
                    Place::Field { id, key, .. } if *key == "licenseConcluded" => Some(id.as_str()),
                    _ => None,
                });
                ids.collect::<Vec<_>>()
            });
            ids.filter(|ids| !ids.is_empty()).collect::<Vec<_>>()
        };
        let both = ["SPDXRef-p", "SPDXRef-q"];
        assert_eq!(origins_of("DictionaryEntry"), [both, both, both]);
        assert_eq!(origins_of("simplelicensing_LicenseExpression"), [both]);
        Ok(())
    }

    #[test]
    fn elements_with_one_identifier_keep_the_annotations_and_the_losses_of_each()
    -> Result<(), String> {
        let annotation = |comment: &str| {
            format!(
                r#"{{"annotationDate":"2024-01-01T00:00:00Z","annotationType":"ODD","annotator":"nobody","comment":"{comment}"}}"#
            )
        };
        let package = |comment: &str| {
            let annotation = annotation(comment);
            format!(
                r#"{{"SPDXID":"SPDXRef-p","name":"p","fileName":"f","annotations":[{annotation}]}}"#
            )
        };
        for (comments, statements) in [(["a", "a"], 1), (["a", "b"], 2)] {
            let packages = comments.map(package).join(",");
            let more = format!(r#","packages":[{packages}]"#);
            let conversion = converted(&document("3.20", "CC0-1.0", &more))?;
            let lost = |kind| conversion.losses.iter().filter(|l| l.kind == kind).count();
            assert_eq!(
                (lost(LossKind::Actor), lost(LossKind::UnknownValue)),
                (2, 2)
            );
            let nodes = conversion.graph.nodes.values();
            let stated = nodes.filter(|properties| properties.contains_key(&iri("statement")));
            assert_eq!(stated.count(), statements, "{comments:?}");
        }
        let element = package("a");
        let more = format!(r#","packages":[{element}],"files":[{element}]"#);
        let losses = converted(&document("3.20", "CC0-1.0", &more))?.losses;
        let of_actor = losses.iter().filter(|loss| loss.kind == LossKind::Actor);
        let owners: Vec<_> = of_actor
            .map(|loss| match *loss.place {
                Place::Field { owner, .. } => Some(owner),
                _ => None,
            })
            .collect();
        assert_eq!(owners, [Some(Owner::Package), Some(Owner::File)]);
        Ok(())
    }
}
