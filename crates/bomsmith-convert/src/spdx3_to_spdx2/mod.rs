pub(crate) mod context;
mod elements;
pub(crate) mod identifiers;
pub(crate) mod loss_kind;
pub(crate) mod nodes;
mod read;
mod relationships;
pub mod report;
pub mod rules;
pub mod unread;
mod valid;

use std::collections::{HashMap, HashSet};

use crate::spdx2_to_spdx3::identifiers::{Identifiers, without_end_hash};
use crate::spdx2_to_spdx3::{self, Owner, Place};
use bomsmith_fmt_spdx2::document::{
    CreationInfo, Creators, Document, ExternalDocumentRef, ExtractedLicensingInfo, Relationship,
};
use bomsmith_model::graph::{Graph, Iri, RDF_TYPE, Term};
use bomsmith_model::vocabulary::iri;
use context::{Context, Licensing, classes_text};
use elements::Around;
use identifiers::{DOCUMENT_ID, DOCUMENT_REF, Written, checksum_of, is_document, namespace_of_map};
use loss_kind::LossKind;
use nodes::{Node, by_key, is_blank, key, literal, sorted};
use read::{Converter, Loss, LostCreators, Reading, Site, State, Synthesized, reach_parts};
use relationships::{Creation, Relationships};

const NO_ASSERTION: &str = "NOASSERTION";

/// The SPDX 2.3 type of a `dependsOn` relationship with a lifecycle scope.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum ScopedDependency {
    /// `DEPENDS_ON` without the scope, or `DEPENDENCY_OF` when the user is `NOASSERTION`.
    #[default]
    DependsOn,
    /// The type of the scope, such as `RUNTIME_DEPENDENCY_OF`.
    OfScope,
}

pub struct Conversion {
    pub document: Document,
    pub losses: Vec<Loss>,
    pub(crate) lost_creators: Vec<LostCreators>,
    pub(crate) synthesized: Vec<Synthesized>,
    pub(crate) document_node: Term,
    pub(crate) ids: HashMap<Term, String>,
}

fn field(owner: Owner, id: &str, key: &'static str) -> Place {
    Place::Field {
        owner,
        id: id.to_owned(),
        key,
    }
}

fn of_document(key: &'static str) -> Place {
    field(Owner::Document, "", key)
}

#[derive(Default)]
pub struct Expressions {
    pub of_license: HashMap<Term, String>,
    /// The `LicenseRef-` in the expressions, with the element that has the text.
    pub custom: HashMap<String, Term>,
}

/// `classes` as in `convert`.
pub fn license_expressions(graph: &Graph, classes: &HashSet<Iri>) -> Expressions {
    let nodes = nodes::in_order(graph);
    let by_subject = nodes.iter().map(|node| (&node.subject, node)).collect();
    let licensing = Licensing::of(&nodes, &by_subject, classes);
    let expressions = nodes.iter().filter_map(|node| {
        let license = licensing.license(&by_subject, &node.subject)?;
        Some((node.subject.clone(), license.expression.to_string()))
    });
    let custom = licensing.ids.iter();
    Expressions {
        of_license: expressions.collect(),
        custom: custom
            .map(|(node, id)| (id.clone(), (*node).clone()))
            .collect(),
    }
}

/// `classes` has the IRI of each class of the SPDX 3 model.
pub fn convert(
    graph: &Graph,
    classes: &HashSet<Iri>,
    scoped_dependency: ScopedDependency,
) -> Conversion {
    let nodes = nodes::relabeled(graph);
    let mut context = Context::new(&nodes, classes);
    context.scoped_dependency = scoped_dependency;
    let reference = context.reference_document();
    let mut converter = Converter {
        context: &context,
        ids_of_spdx3: &Identifiers::new(&reference),
        state: State::default(),
    };
    let mut document = converter.document();
    let document_node = match &context.document_node {
        Term::Iri(_) => context.document_node.clone(),
        _ => Term::Iri(format!("{}{DOCUMENT_ID}", context.namespace).into()),
    };
    let places = places_of_blank_nodes(&context);
    for loss in &mut converter.state.losses {
        relocate(loss, &places, &document_node);
    }
    valid::make_valid(&mut document, &document_node, &mut converter.state);
    let output = spdx2_to_spdx3::graph_of(&document);
    converter.lose_external_ids(&output, &document_node);
    converter.lose_iris(&output);
    let State {
        losses,
        lost_by_creation_info,
        synthesized,
        ..
    } = converter.state;
    let ids = context.ids.iter();
    Conversion {
        document,
        losses,
        lost_creators: lost_by_creation_info.into_values().collect(),
        synthesized,
        document_node,
        ids: ids
            .map(|(node, id)| ((*node).clone(), id.clone()))
            .collect(),
    }
}

fn places_of_blank_nodes(context: &Context) -> HashMap<Term, Site> {
    let mut places: HashMap<Term, Site> = HashMap::new();
    let has_iri = |node: &&Node| matches!(node.subject, Term::Iri(_));
    let mut layer: Vec<(&Node, Site)> = context
        .in_order
        .iter()
        .filter(has_iri)
        .map(|node| (node, Site::of(node)))
        .collect();
    while !layer.is_empty() {
        let mut next: HashMap<&Term, Site> = HashMap::new();
        for (node, place) in &layer {
            for (property, value) in node.objects() {
                if !is_blank(value) || **property == *RDF_TYPE || places.contains_key(value) {
                    continue;
                }
                let found = place.under_iri(property, value);
                let is_better = next.get(value).is_none_or(|old| {
                    by_key(&found.node, &old.node)
                        .then_with(|| found.path.cmp(&old.path))
                        .is_lt()
                });
                if is_better {
                    next.insert(value, found);
                }
            }
        }
        layer = next
            .iter()
            .filter_map(|(blank, place)| Some((context.node(blank)?, place.clone())))
            .collect();
        places.extend(
            next.into_iter()
                .map(|(blank, place)| (blank.clone(), place)),
        );
    }
    places
}

fn relocate(loss: &mut Loss, places: &HashMap<Term, Site>, document: &Term) {
    if !is_blank(&loss.node) {
        return;
    }
    if let Some(place) = places.get(&loss.node) {
        loss.node = place.node.clone();
        loss.detail.insert_str(0, &place.path);
        loss.property = place.first_property.clone().or(loss.property.take());
    } else {
        loss.unplaced = Some(std::mem::replace(&mut loss.node, document.clone()));
    }
}

/// SPDX 2.3 writes `3.27` for `3.27.0` of SPDX 3.
fn license_list_version(text: &str) -> &str {
    text.strip_suffix(".0")
        .filter(|start| start.split('.').count() == 2)
        .unwrap_or(text)
}

fn described_by(relationships: &[Relationship]) -> HashSet<&str> {
    let described = relationships.iter().filter_map(|r| match r.kind.as_str() {
        "DESCRIBES" if r.element == DOCUMENT_ID => Some(r.related.as_str()),
        "DESCRIBED_BY" if r.related == DOCUMENT_ID => Some(r.element.as_str()),
        _ => None,
    });
    described.collect()
}

#[derive(Default)]
struct DocumentFields<'g> {
    name: Option<String>,
    comment: Option<String>,
    creation: Creation<'g>,
    has_data_license: bool,
}

impl<'g> Converter<'_, 'g> {
    fn document(&mut self) -> Document {
        let context = self.context;
        let mut annotations = self.annotations();
        let mut relationships = self.relationships();
        let mut document = Document {
            version: "SPDX-2.3".to_owned(),
            data_license: "CC0-1.0".to_owned(),
            id: DOCUMENT_ID.to_owned(),
            namespace: without_end_hash(&context.namespace).to_owned(),
            reviews: std::mem::take(&mut annotations.reviews),
            annotations: std::mem::take(&mut annotations.of_document),
            ..Document::default()
        };
        let document_annotations = document.annotations.clone();
        self.elements(&mut document, &mut relationships, |node| Around {
            annotations: if *node == context.document_node {
                document_annotations.clone()
            } else {
                annotations.of_element.remove(node).unwrap_or_default()
            },
            license_info: annotations.license_info.remove(node).unwrap_or_default(),
            ..Around::default()
        });
        document.licenses = self.custom_licenses();
        let fields = context
            .document
            .map(|node| self.document_fields(node))
            .unwrap_or_default();
        self.creators(&fields.creation);
        document.name = self.name(fields.name);
        document.comment = fields.comment;
        if let Some(reading) = context.root_sbom.and_then(|sbom| self.read_once(sbom)) {
            self.root_sbom(reading, &document.name);
        }
        document.creation_info = CreationInfo {
            comment: fields.creation.comment.clone(),
            creators: Creators(fields.creation.texts()),
            created: fields.creation.created.or_else(|| self.earliest_created()),
            license_list_version: None,
        };
        self.add_describes(&mut relationships);
        document.external_document_refs = self.external_document_refs();
        document.creation_info.license_list_version = self.license_list_version();
        self.synthesize(
            of_document("spdxVersion"),
            "SPDX-2.3",
            "SPDX 2.3 requires the version.",
        );
        if !fields.has_data_license {
            self.synthesize(
                of_document("dataLicense"),
                "CC0-1.0",
                "SPDX 2.3 requires the data license CC0-1.0.",
            );
        }
        let iri_of_document = Term::Iri(format!("{}{DOCUMENT_ID}", context.namespace).into());
        if context
            .document
            .is_none_or(|node| node.subject != iri_of_document)
        {
            self.synthesize(
                of_document("SPDXID"),
                DOCUMENT_ID,
                "The document has no identifier SPDXRef-DOCUMENT.",
            );
        }
        if !context.is_namespace_given {
            self.synthesize(
                of_document("documentNamespace"),
                &document.namespace,
                "No document gave the namespace.",
            );
        }
        for (iri, id) in context
            .generated_ids
            .iter()
            .chain(&context.generated_license_ids)
        {
            let node = Term::Iri(iri.as_str().into());
            if context.ids.contains_key(&node) || context.license_ids.contains_key(&node) {
                self.lose(LossKind::GeneratedIdentifier, &node, id, None);
            }
        }
        self.lose_unread_nodes();
        let described = described_by(&relationships.without_retreat);
        for node in context.document.into_iter().chain(context.root_sbom) {
            self.lose_roots(node, &described);
        }
        document.relationships = relationships.with_retreat;
        document
    }

    fn elements(
        &mut self,
        document: &mut Document,
        relationships: &mut Relationships<'g>,
        mut around: impl FnMut(&Term) -> Around<'g>,
    ) {
        let context = self.context;
        let file_ids: HashSet<&str> = context
            .written
            .iter()
            .filter(|(_, kind)| **kind == Written::File)
            .filter_map(|(file, _)| context.ids.get(file).map(String::as_str))
            .collect();
        let made = std::mem::take(&mut relationships.without_retreat);
        let containers: HashSet<&str> = made
            .iter()
            .filter(|r| r.kind == "CONTAINS" && file_ids.contains(r.related.as_str()))
            .map(|r| r.element.as_str())
            .collect();
        for node in context.in_order {
            let (Some(kind), Some(id)) = (
                context.written.get(&node.subject),
                context.ids.get(&node.subject),
            ) else {
                if node.is_a(&["software_Snippet"]) && !is_blank(&node.subject) {
                    self.unwritten_snippet(node);
                }
                continue;
            };
            let mut around = around(&node.subject);
            around.licensed = relationships
                .licensed
                .remove(&node.subject)
                .unwrap_or_default();
            match kind {
                Written::Package => document.packages.push(self.package(
                    node,
                    id,
                    around,
                    containers.contains(id.as_str()),
                )),
                Written::File => document.files.push(self.file(node, id, around)),
                Written::Snippet => document.snippets.push(self.snippet(node, id, around)),
            }
        }
        document.packages.sort_by(|a, b| a.id.cmp(&b.id));
        document.files.sort_by(|a, b| a.id.cmp(&b.id));
        document.snippets.sort_by(|a, b| a.id.cmp(&b.id));
        drop(containers);
        relationships.without_retreat = made;
    }

    fn custom_licenses(&mut self) -> Vec<ExtractedLicensingInfo> {
        let context = self.context;
        let nodes = context
            .in_order
            .iter()
            .filter_map(|node| Some((node, context.license_ids.get(&node.subject)?)));
        let mut licenses: Vec<_> = nodes
            .map(|(node, id)| self.custom_license(node, id))
            .collect();
        licenses.sort_by(|a, b| a.id.cmp(&b.id));
        licenses
    }

    fn document_fields(&mut self, node: &'g Node) -> DocumentFields<'g> {
        let context = self.context;
        let mut r = self.read_node(node);
        let name = self.text_if(&mut r, "name", |name| {
            !name.is_empty() && name != NO_ASSERTION
        });
        let comment = self.text(&mut r, "comment");
        let creation = r.values("creationInfo");
        let creation = self.creation(&r.site, creation, true);
        let mut has_data_license = false;
        for value in r.values("dataLicense") {
            let is_expression = context.is_a(value, &["simplelicensing_LicenseExpression"]);
            if is_expression
                && context
                    .license(value)
                    .is_some_and(|license| *license.expression == *"CC0-1.0")
            {
                self.license(value);
                has_data_license = true;
            } else {
                self.lose_value(&r.site, "dataLicense", value);
            }
        }
        r.values("rootElement");
        self.lose_missing_elements(&mut r);
        self.namespace_maps(&mut r);
        self.imports(&mut r);
        self.finish(&r, "SpdxDocument");
        DocumentFields {
            name,
            comment,
            creation,
            has_data_license,
        }
    }

    fn root_sbom(&mut self, mut reading: Reading<'g>, document_name: &str) {
        reading.values("rootElement");
        self.lose_missing_elements(&mut reading);
        let names = reading.values("name");
        self.wanted(&reading.site, "name", names, |name| {
            literal(name) == Some(document_name)
        });
        self.creation_of_document(&mut reading);
        self.finish(&reading, "software_Sbom");
    }

    fn lose_missing_elements(&mut self, reading: &mut Reading<'g>) {
        let elements = reading.values("element");
        let context = self.context;
        self.wanted(&reading.site, "element", elements, |element| {
            context.node(element).is_some()
        });
    }

    fn first_text(&mut self, reading: &mut Reading<'g>, property: &str) {
        let values = reading.values(property);
        let first = reading.node.first_literal(property);
        self.wanted(&reading.site, property, values, |value| {
            Some(value) == first
        });
    }

    fn namespace_maps(&mut self, reading: &mut Reading<'g>) {
        let context = self.context;
        for value in reading.values("namespaceMap") {
            let Some(mut entry) = self.child(&reading.site, "namespaceMap", "NamespaceMap", value)
            else {
                continue;
            };
            self.first_text(&mut entry, "prefix");
            self.first_text(&mut entry, "namespace");
            self.finish(&entry, "NamespaceMap");
            let of_document = entry
                .node
                .text("prefix")
                .zip(entry.node.text("namespace"))
                .filter(|(prefix, namespace)| {
                    prefix.starts_with(DOCUMENT_REF) && is_document(namespace)
                });
            let Some((prefix, namespace)) = of_document else {
                self.lose_value(&reading.site, "namespaceMap", value);
                continue;
            };
            let named = context.external_document(prefix);
            if named.is_none_or(|document| {
                without_end_hash(&document.base) != without_end_hash(namespace)
            }) {
                self.lose_at(
                    &reading.site,
                    &iri("namespaceMap"),
                    format!("namespaceMap {prefix} {namespace}"),
                );
            }
        }
    }

    fn imports(&mut self, reading: &mut Reading<'g>) {
        let context = self.context;
        let checksum_of_map: HashMap<&Term, _> = context
            .external_documents
            .iter()
            .flat_map(|document| document.maps.iter().map(|map| (*map, &document.checksum)))
            .collect();
        for value in reading.values("import") {
            let map = context
                .node(value)
                .filter(|node| node.is_a(&["ExternalMap"]));
            if map.is_some_and(|map| !namespace_of_map(map).is_some_and(is_document)) {
                self.visit(value);
                self.lose_value(&reading.site, "import", value);
                continue;
            }
            let Some(mut map) = self.child(&reading.site, "import", "ExternalMap", value) else {
                continue;
            };
            self.first_text(&mut map, "externalSpdxId");
            let namespace = namespace_of_map(map.node).map(without_end_hash);
            let hints = map.values("locationHint");
            self.wanted(&map.site, "locationHint", hints, |hint| {
                namespace.is_some() && literal(hint).map(without_end_hash) == namespace
            });
            for hash in map.values("verifiedUsing") {
                let Some(mut read) = self.child(&map.site, "verifiedUsing", "Hash", hash) else {
                    continue;
                };
                self.only(&mut read, "algorithm");
                let text = self.text(&mut read, "hashValue");
                self.finish(&read, "Hash");
                let checksum = checksum_of(&context.nodes, hash);
                let is_written = checksum.is_some()
                    && checksum_of_map
                        .get(value)
                        .is_some_and(|written| **written == checksum);
                if !is_written || text.is_some_and(|text| text != text.to_ascii_lowercase()) {
                    self.lose_value(&map.site, "verifiedUsing", hash);
                }
            }
            self.finish(&map, "ExternalMap");
        }
    }

    fn name(&mut self, name: Option<String>) -> String {
        let context = self.context;
        if let Some(name) = name {
            return name;
        }
        let of_root = context
            .roots
            .first()
            .and_then(|root| context.node(root)?.text("name"));
        if let Some(name) = of_root.filter(|name| !name.is_empty() && *name != NO_ASSERTION) {
            let reason = "The document has no name, so it takes the name of its first root.";
            self.synthesize(of_document("name"), name, reason);
            return name.to_owned();
        }
        let last = context
            .namespace
            .trim_end_matches(['#', '/'])
            .rsplit('/')
            .next()
            .unwrap_or_default();
        if last.is_empty() || last == NO_ASSERTION {
            return String::new();
        }
        self.synthesize(
            of_document("name"),
            last,
            "The document and its first root have no name.",
        );
        last.to_owned()
    }

    fn earliest_created(&mut self) -> Option<String> {
        let creations = self
            .context
            .in_order
            .iter()
            .filter(|node| node.is_a(&["CreationInfo"]));
        let created = creations.flat_map(|node| node.texts("created")).min()?;
        let reason = "The document has no creation time, so it takes the earliest of the graph.";
        self.synthesize(of_document("creationInfo/created"), created, reason);
        Some(created.to_owned())
    }

    fn add_describes(&mut self, relationships: &mut Relationships<'g>) {
        let context = self.context;
        let stated = &relationships.without_retreat;
        let roots = sorted(
            context
                .roots
                .iter()
                .filter_map(|root| context.id_for_describes(root)),
        );
        let (members, reason) = if roots.is_empty() {
            let contained: HashSet<&str> = stated
                .iter()
                .filter(|r| r.kind == "CONTAINS")
                .map(|r| r.related.as_str())
                .collect();
            let written = context
                .written
                .iter()
                .filter(|(_, kind)| **kind != Written::Snippet);
            let ids = written
                .filter_map(|(element, _)| context.ids.get(element))
                .map(String::as_str);
            let reason = if context.roots.is_empty() {
                "The document names no root element, so it describes each element no other contains."
            } else {
                "The output holds no root element of the document, so it describes each element no other contains."
            };
            (sorted(ids.filter(|id| !contained.contains(id))), reason)
        } else {
            let described = described_by(stated);
            let is_unnamed = |root: &&str| !described.contains(root);
            (
                roots.into_iter().filter(is_unnamed).collect(),
                "No describes relationship from the document names this root element.",
            )
        };
        let describes = |id: &str| Relationship {
            element: DOCUMENT_ID.to_owned(),
            kind: "DESCRIBES".to_owned(),
            related: id.to_owned(),
            comment: None,
        };
        let added: Vec<Relationship> = members.into_iter().map(describes).collect();
        for r in &added {
            self.synthesize(Place::Relationship(r.clone()), &r.related, reason);
        }
        relationships.add(&added);
    }

    fn external_document_refs(&mut self) -> Vec<ExternalDocumentRef> {
        let context = self.context;
        let mut refs = Vec::new();
        for document in &context.external_documents {
            let place = || of_document("externalDocumentRefs");
            if let Some(checksum) = &document.checksum {
                let maps = document.maps.iter().filter_map(|map| context.node(map));
                let mut hashes = maps.flat_map(|map| map.values("verifiedUsing"));
                let is_given = hashes.any(|hash| {
                    checksum_of(&context.nodes, hash).as_ref() == Some(checksum)
                        && context
                            .node(hash)
                            .and_then(|hash| hash.first("hashValue"))
                            .is_some_and(|value| key(value) == checksum.value)
                });
                if !is_given {
                    self.synthesize(
                        place(),
                        &checksum.value,
                        "SPDX 2.3 writes the value of a checksum in lowercase.",
                    );
                }
            }
            for name in &document.names {
                let namespace = without_end_hash(&document.base);
                refs.push(ExternalDocumentRef {
                    id: name.clone(),
                    document: namespace.to_owned(),
                    checksum: document.checksum.clone(),
                });
                if !document.prefixes.contains(name) {
                    let reason = if document.prefixes.is_empty() {
                        "No namespaceMap prefix of this namespace starts with DocumentRef-, so the name is generated from a hash."
                    } else {
                        "Another namespace keeps each namespaceMap prefix of this namespace, so the name is generated from a hash."
                    };
                    self.synthesize(place(), name, reason);
                }
                if document.checksum.is_none() {
                    let detail = format!("{name} {namespace}");
                    self.lose(
                        LossKind::ExternalDocumentChecksum,
                        &context.document_node,
                        detail,
                        None,
                    );
                }
            }
        }
        refs.sort_by(|a, b| a.id.cmp(&b.id));
        refs
    }

    fn license_list_version(&mut self) -> Option<String> {
        let property = "simplelicensing_licenseListVersion";
        let nodes = self.context.in_order.iter();
        let used = nodes.filter(|n| {
            n.is_a(&["simplelicensing_LicenseExpression"]) && self.state.has_visited(&n.subject)
        });
        let versions: Vec<_> = used
            .flat_map(|node| node.texts(property).into_iter().map(move |v| (node, v)))
            .collect();
        let first = license_list_version(versions.iter().map(|(_, version)| *version).min()?);
        for (node, version) in &versions {
            if license_list_version(version) != first {
                self.lose(
                    LossKind::UnsupportedProperty,
                    &node.subject,
                    format!("{property} {version}"),
                    Some(iri(property)),
                );
            }
        }
        Some(first.to_owned())
    }

    fn lose_unread_nodes(&mut self) {
        let context = self.context;
        let unread: Vec<&Node> = context
            .in_order
            .iter()
            .filter(|node| !self.state.has_visited(&node.subject))
            .collect();
        let mut parts = HashSet::new();
        let with_iri = unread
            .iter()
            .map(|node| &node.subject)
            .filter(|subject| !is_blank(subject));
        reach_parts(context, with_iri, |part| parts.insert(part));
        for node in unread
            .into_iter()
            .filter(|node| !parts.contains(&node.subject))
        {
            let detail = if is_blank(&node.subject) && node.classes().next().is_none() {
                context.describe(&node.subject)
            } else if !is_blank(&node.subject) && node.is_a(&["software_File"]) {
                "no checksum".to_owned()
            } else {
                classes_text(node)
            };
            self.lose_node(&node.subject, detail);
        }
    }

    fn lose_roots(&mut self, node: &'g Node, described: &HashSet<&str>) {
        let context = self.context;
        for root in node.values("rootElement") {
            let is_held = context.is_document(root)
                || context.id_for_describes(root).is_some()
                || context
                    .reference(root)
                    .is_some_and(|(id, _)| described.contains(id))
                || self.state.unwritten.contains(root);
            if !is_held {
                self.lose_value(&Site::of(node), "rootElement", root);
            }
        }
    }

    /// SPDX 2.3 lists the external documents, but not their elements (clause 6.6 of
    /// <https://spdx.github.io/spdx-spec/v2.3/document-creation-information/>).
    fn lose_external_ids(&mut self, output: &Graph, document_node: &Term) {
        let context = self.context;
        let property = iri("externalSpdxId");
        let given: HashSet<&str> = output
            .objects()
            .filter(|(p, _)| **p == property)
            .filter_map(|(_, value)| literal(value))
            .collect();
        let import = iri("import");
        let is_of_import =
            |loss: &&Loss| loss.node == *document_node && loss.property.as_ref() == Some(&import);
        let details = self
            .state
            .losses
            .iter()
            .filter(is_of_import)
            .flat_map(|loss| loss.detail.split(' '));
        let declared: HashSet<String> = details.map(str::to_owned).collect();
        let imported: HashSet<&Term> = context
            .in_order
            .iter()
            .flat_map(|node| node.values("import"))
            .collect();
        for map in context
            .in_order
            .iter()
            .filter(|node| imported.contains(&node.subject))
        {
            for id in map.texts("externalSpdxId") {
                if !given.contains(id) && !declared.contains(id) {
                    let detail = format!("import/externalSpdxId {id}");
                    self.lose(
                        LossKind::UnsupportedProperty,
                        document_node,
                        detail,
                        Some(import.clone()),
                    );
                }
            }
        }
    }

    fn lose_iris(&mut self, output: &Graph) {
        let is_of_node = |loss: &&Loss| {
            let kinds = [
                LossKind::UnsupportedElement,
                LossKind::RelationshipType,
                LossKind::GeneratedIdentifier,
                LossKind::NodeIri,
            ];
            loss.unplaced.is_none() && loss.property.is_none() && kinds.contains(&loss.kind)
        };
        let declared: HashSet<Term> = self
            .state
            .losses
            .iter()
            .filter(is_of_node)
            .map(|loss| loss.node.clone())
            .collect();
        for node in self.context.in_order {
            let is_declared =
                declared.contains(&node.subject) && !self.is_written_relationship(node);
            if !is_blank(&node.subject) && !output.nodes.contains_key(&node.subject) && !is_declared
            {
                self.lose(LossKind::NodeIri, &node.subject, classes_text(node), None);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bomsmith_fmt_spdx3 as spdx3;
    use bomsmith_model::json;

    fn converted(nodes: &str) -> Result<Conversion, String> {
        let context = include_bytes!("../../../../spec-sources/spdx-context.jsonld");
        let document = format!(
            r#"{{"@graph":[
                {{"type":"CreationInfo","@id":"_:c","specVersion":"3.0.1","created":"2024-01-01T00:00:00Z","createdBy":["urn:a#a"]}},
                {{"type":"Person","spdxId":"urn:a#a","creationInfo":"_:c","name":"A"}},{nodes}]}}"#
        );
        let model = spdx3::Model::with_context(&json::parse(context)?)?;
        let graph = spdx3::read(&model.context, document.as_bytes())?;
        Ok(convert(&graph, &model.classes, ScopedDependency::default()))
    }

    #[test]
    fn a_bare_name_is_no_value_of_an_enumeration() -> Result<(), String> {
        let package = |algorithm: &str| {
            format!(
                r#"{{"type":"software_Package","spdxId":"urn:a#p","creationInfo":"_:c","name":"p",
                "verifiedUsing":[{{"type":"Hash","algorithm":{algorithm},"hashValue":"aa"}}]}}"#
            )
        };
        for (algorithm, count) in [(r#""sha1""#, 1), (r#"{"@id":"sha1"}"#, 0)] {
            let conversion = converted(&package(algorithm))?;
            assert_eq!(conversion.document.packages[0].checksums.len(), count);
            let mut losses = conversion.losses.iter();
            let is_lost = losses.any(|loss| loss.detail.starts_with("verifiedUsing"));
            assert_eq!(is_lost, count == 0, "{algorithm}");
        }
        Ok(())
    }

    #[test]
    fn a_range_with_a_number_that_json_input_cannot_have_is_lost() -> Result<(), String> {
        for (length, count) in [(64, 1), (65, 0)] {
            let end = "9".repeat(length);
            let conversion = converted(&format!(
                r#"{{"type":"software_File","spdxId":"urn:a#f","creationInfo":"_:c","name":"f",
                "verifiedUsing":[{{"type":"Hash","algorithm":"sha1","hashValue":"aa"}}]}},
                {{"type":"software_Snippet","spdxId":"urn:a#s","creationInfo":"_:c","name":"s","software_snippetFromFile":"urn:a#f",
                "software_byteRange":{{"type":"PositiveIntegerRange","beginIntegerRange":1,"endIntegerRange":2}},
                "software_lineRange":{{"type":"PositiveIntegerRange","beginIntegerRange":1,"endIntegerRange":"{end}"}}}}"#
            ))?;
            assert_eq!(
                conversion.document.snippets[0].ranges.len(),
                1 + count,
                "{length}"
            );
        }
        Ok(())
    }
}
