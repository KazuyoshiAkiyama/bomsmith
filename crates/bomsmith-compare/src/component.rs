use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{Hash, Hasher};

use bomsmith_convert::spdx3_to_spdx2::{Expressions, license_expressions};
use std::rc::Rc;

use bomsmith_model::graph::{Graph, Iri, Objects, Properties, RDF_TYPE, Term, key};
use bomsmith_model::vocabulary::{iri, member, short};

use crate::document::is_a;
use crate::text::{canonical_expression, canonical_purl, digest, joined, names_in, with_names};

pub(crate) const PACKAGE: &str = "package";
const CLASSES: [(&str, &str); 5] = [
    ("software_Package", PACKAGE),
    ("software_File", "file"),
    ("software_Snippet", "snippet"),
    ("ai_AIPackage", PACKAGE),
    ("dataset_DatasetPackage", PACKAGE),
];
const DOCUMENTS: [&str; 4] = ["SpdxDocument", "software_Sbom", "Bom", "Bundle"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Field {
    Name,
    Version,
    PackageUrl,
    Supplier,
    DeclaredLicense,
    ConcludedLicense,
    FileName,
    Hashes,
    Class,
}

impl Field {
    pub(crate) const ALL: [Field; 9] = [
        Field::Name,
        Field::Version,
        Field::PackageUrl,
        Field::Supplier,
        Field::DeclaredLicense,
        Field::ConcludedLicense,
        Field::FileName,
        Field::Hashes,
        Field::Class,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Field::Name => "name",
            Field::Version => "version",
            Field::PackageUrl => "purl",
            Field::Supplier => "supplier",
            Field::DeclaredLicense => "declaredLicense",
            Field::ConcludedLicense => "concludedLicense",
            Field::FileName => "fileName",
            Field::Hashes => "hashes",
            Field::Class => "class",
        }
    }
}

/// Two values are equal when `compared` is equal. `shown` is what the SBOM says.
#[derive(Debug, Clone)]
pub struct Value {
    pub compared: String,
    pub shown: String,
}

impl Value {
    fn plain(text: String) -> Value {
        Value {
            compared: text.clone(),
            shown: text,
        }
    }
}

impl PartialEq for Value {
    fn eq(&self, other: &Value) -> bool {
        self.compared == other.compared
    }
}

impl Eq for Value {}

impl PartialOrd for Value {
    fn partial_cmp(&self, other: &Value) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Value {
    fn cmp(&self, other: &Value) -> Ordering {
        self.compared.cmp(&other.compared)
    }
}

impl Hash for Value {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.compared.hash(state);
    }
}

pub type Values = BTreeMap<Field, BTreeSet<Value>>;

#[derive(Debug)]
pub struct Component {
    pub node: Term,
    pub kind: &'static str,
    pub values: Values,
    pub(crate) cpes: BTreeSet<String>,
}

impl Component {
    pub(crate) fn all(&self, field: Field) -> impl Iterator<Item = &Value> {
        self.values.get(&field).into_iter().flatten()
    }

    pub fn shown(&self, field: Field) -> Option<&str> {
        self.all(field).next().map(|value| &*value.shown)
    }

    pub(crate) fn compared(&self, field: Field) -> Option<&str> {
        self.all(field).next().map(|value| &*value.compared)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum End {
    Document,
    Component(usize),
    /// Something that is no component, such as a vulnerability.
    Other(String),
    /// Nothing but the identifier tells it apart, and a new SBOM has new identifiers.
    Nameless,
}

pub(crate) struct Relationship {
    pub from: End,
    pub kind: String,
    pub to: End,
}

pub struct Sbom {
    pub components: Vec<Component>,
    pub(crate) relationships: Vec<Relationship>,
}

fn objects<'g>(properties: &'g Properties, property: &str) -> impl Iterator<Item = &'g Term> {
    let objects = properties.get(&iri(property));
    objects.into_iter().flat_map(Objects::iter)
}

pub(crate) fn texts(properties: &Properties, property: &str) -> impl Iterator<Item = String> {
    objects(properties, property).filter_map(|term| match term {
        Term::Literal { text, .. } if !matches!(text.trim(), "" | "NOASSERTION") => {
            Some(text.trim().to_owned())
        }
        _ => None,
    })
}

fn class_of<T: Copy>(properties: &Properties, classes: &[(Iri, T)]) -> Option<T> {
    let types = properties.get(RDF_TYPE)?;
    let class = classes
        .iter()
        .find(|(class, _)| types.contains(&Term::Iri(class.clone())));
    class.map(|(_, value)| *value)
}

impl Sbom {
    pub(crate) fn component_nodes(graph: &Graph) -> impl Iterator<Item = &Term> {
        let classes = CLASSES.map(|(name, _)| (iri(name), ()));
        let nodes = graph.nodes.iter();
        nodes
            .filter(move |(_, properties)| class_of(properties, &classes).is_some())
            .map(|(node, _)| node)
    }

    pub fn new(graph: &Graph, classes: &HashSet<Iri>) -> Sbom {
        Sbom::with_package_files(graph, classes, &HashMap::new())
    }

    /// The `packageFileName` of SPDX 2.3 and its checksums are values of the package here,
    /// unless one of the files says more than the conversion wrote.
    pub fn both_with_file_names(graphs: [&Graph; 2], classes: &HashSet<Iri>) -> [Sbom; 2] {
        let [Some(old), Some(new)] = graphs.map(package_files) else {
            return graphs.map(|graph| Sbom::new(graph, classes));
        };
        let [old_graph, new_graph] = graphs;
        [
            Sbom::with_package_files(old_graph, classes, &old),
            Sbom::with_package_files(new_graph, classes, &new),
        ]
    }

    fn with_package_files(
        graph: &Graph,
        classes: &HashSet<Iri>,
        package_files: &HashMap<&Term, PackageFile>,
    ) -> Sbom {
        let files: HashSet<&Term> = package_files.values().map(|of| of.file).collect();
        let component_classes = CLASSES.map(|(name, kind)| (iri(name), (name, kind)));
        let document_classes = DOCUMENTS.map(|name| (iri(name), ()));
        let mut ends = HashMap::new();
        let mut components = Vec::new();
        for (node, properties) in &graph.nodes {
            if files.contains(node) {
                continue;
            }
            if let Some((class, kind)) = class_of(properties, &component_classes) {
                let mut values = values(graph, properties, class, kind);
                if let Some(of) = package_files.get(node) {
                    let of_file = self::values(graph, &graph.nodes[of.file], "File", "file");
                    for (field, of_package) in [
                        (Field::Name, Field::FileName),
                        (Field::Hashes, Field::Hashes),
                    ] {
                        if let Some(found) = of_file.get(&field) {
                            let values = values.entry(of_package).or_default();
                            values.extend(found.iter().cloned());
                        }
                    }
                }
                ends.insert(node, End::Component(components.len()));
                components.push(Component {
                    node: node.clone(),
                    kind,
                    values,
                    cpes: cpes(graph, properties),
                });
            } else if class_of(properties, &document_classes).is_some() {
                ends.insert(node, End::Document);
            }
        }
        let mut sbom = Sbom {
            components,
            relationships: Vec::new(),
        };
        let licenses = Licenses::new(graph, classes);
        let skipped = package_files.values().map(|of| of.relationship).collect();
        sbom.read_relationships(graph, &ends, &licenses, &skipped);
        sbom
    }

    fn read_relationships(
        &mut self,
        graph: &Graph,
        ends: &HashMap<&Term, End>,
        licenses: &Licenses,
        skipped: &HashSet<&Term>,
    ) {
        let mut values_of_licenses: HashMap<&Term, Value> = HashMap::new();
        for (document, properties) in &graph.nodes {
            if ends.get(document) == Some(&End::Document) {
                for root in objects(properties, "rootElement") {
                    let root = ends.get(root).cloned().or_else(|| other_end(graph, root));
                    if let Some(to) = root.filter(|root| *root != End::Document) {
                        self.relationships.push(Relationship {
                            from: End::Document,
                            kind: "describes".to_owned(),
                            to,
                        });
                    }
                }
            }
            let kind = objects(properties, "relationshipType").find_map(|kind| match kind {
                Term::Iri(kind) => member("RelationshipType", kind),
                _ => None,
            });
            let Some(kind) = kind.filter(|_| !skipped.contains(document)) else {
                continue;
            };
            let field = match kind {
                "hasDeclaredLicense" => Some(Field::DeclaredLicense),
                "hasConcludedLicense" => Some(Field::ConcludedLicense),
                _ => None,
            };
            if let Some(field) = field {
                for from in objects(properties, "from") {
                    let Some(End::Component(place)) = ends.get(from) else {
                        continue;
                    };
                    let values = &mut self.components[*place].values;
                    for to in objects(properties, "to") {
                        let license = values_of_licenses
                            .entry(to)
                            .or_insert_with(|| licenses.value(to))
                            .clone();
                        if !NO_ASSERTIONS.contains(&&*license.shown) {
                            values.entry(field).or_default().insert(license);
                        }
                    }
                }
                continue;
            }
            let scope = objects(properties, "scope").find_map(|scope| match scope {
                Term::Iri(scope) => member("LifecycleScopeType", scope),
                _ => None,
            });
            let kind = scope.map_or(kind.to_owned(), |scope| format!("{kind} ({scope})"));
            for from in objects(properties, "from") {
                for to in objects(properties, "to") {
                    let ends = [from, to].map(|end| match ends.get(end) {
                        Some(end) => Some(end.clone()),
                        None => other_end(graph, end),
                    });
                    if let [Some(from), Some(to)] = ends {
                        self.relationships.push(Relationship {
                            from,
                            kind: kind.clone(),
                            to,
                        });
                    }
                }
            }
        }
    }
}

struct PackageFile<'g> {
    file: &'g Term,
    relationship: &'g Term,
}

/// The files that the conversion of SPDX 2.3 made from `packageFileName`, by their package.
/// `None` when one of them, its relationship, or its package says more than that.
fn package_files(graph: &Graph) -> Option<HashMap<&Term, PackageFile<'_>>> {
    let is_made = |node: &Term| {
        let id = key(node);
        let hash = id.rsplit_once("SPDXRef-File-").map(|(_, hash)| hash);
        hash.is_some_and(|hash| hash.len() == 16 && hash.chars().all(|c| c.is_ascii_hexdigit()))
    };
    let has_only = |properties: &Properties, names: &[&str]| {
        let is_known = |of: &Iri| **of == *RDF_TYPE || names.iter().any(|name| *of == iri(name));
        properties.keys().all(is_known)
    };
    let is_exactly = |properties: &Properties, class| {
        let types = properties.get(RDF_TYPE);
        types.is_some_and(|types| {
            types.iter().count() == 1 && types.contains(&Term::Iri(iri(class)))
        })
    };
    let is_hash = |hash: &Term| {
        let hash = graph.nodes.get(hash);
        hash.is_some_and(|hash| is_exactly(hash, "Hash"))
    };
    let component_classes = CLASSES.map(|(name, kind)| (iri(name), kind));
    let of_file = ["creationInfo", "name", "software_fileKind", "verifiedUsing"];
    let of_relationship = ["creationInfo", "from", "to", "relationshipType"];
    let kind = Term::Iri(iri("RelationshipType/hasDistributionArtifact"));
    let mut made = 0;
    let mut found = HashMap::new();
    for (node, properties) in &graph.nodes {
        if is_made(node) {
            made += 1;
            let is_plain = is_exactly(properties, "software_File")
                && has_only(properties, &of_file)
                && objects(properties, "name").count() == 1
                && objects(properties, "verifiedUsing").all(is_hash);
            if !is_plain {
                return None;
            }
        }
        for (property, values) in properties.iter().filter(|(of, _)| **of != iri("element")) {
            for file in values.iter().filter(|value| is_made(value)) {
                let mut packages = objects(properties, "from");
                let (Some(package), None) = (packages.next(), packages.next()) else {
                    return None;
                };
                let is_of_conversion = *property == iri("to")
                    && values.iter().count() == 1
                    && is_exactly(properties, "Relationship")
                    && has_only(properties, &of_relationship)
                    && objects(properties, "relationshipType").eq([&kind])
                    && graph.nodes.contains_key(file)
                    && class_of(graph.nodes.get(package)?, &component_classes) == Some("package")
                    && !objects(graph.nodes.get(package)?, "verifiedUsing").any(is_hash);
                let of = PackageFile {
                    file,
                    relationship: node,
                };
                if !is_of_conversion || found.insert(package, of).is_some() {
                    return None;
                }
            }
        }
    }
    let files: HashSet<&Term> = found.values().map(|of| of.file).collect();
    (files.len() == made && found.len() == made).then_some(found)
}

pub(crate) const NO_ASSERTIONS: [&str; 4] = [
    "NOASSERTION",
    "expandedlicensing_NoAssertionLicense",
    "NoAssertionElement",
    "IndividualElement/NoAssertionElement",
];

pub(crate) fn is_no_assertion(iri: &str) -> bool {
    let name = short(iri);
    name != iri && (NO_ASSERTIONS.contains(&&*name) || name.ends_with("_noAssertion"))
}

fn other_end(graph: &Graph, end: &Term) -> Option<End> {
    let Some(properties) = graph.nodes.get(end) else {
        let name = short(&key(end));
        return (!NO_ASSERTIONS.contains(&&*name)).then_some(End::Other(name));
    };
    let name = texts(properties, "name").next();
    Some(name.map_or(End::Nameless, End::Other))
}

/// Some tools write a whole license text as the name.
const LONGEST_NAME: usize = 60;

/// The value of each license element. The identifier of a custom license is only for one document, so its content counts.
pub(crate) struct Licenses<'g> {
    graph: &'g Graph,
    expressions: Expressions,
}

impl<'g> Licenses<'g> {
    pub(crate) fn new(graph: &'g Graph, classes: &HashSet<Iri>) -> Licenses<'g> {
        Licenses {
            graph,
            expressions: license_expressions(graph, classes),
        }
    }

    pub(crate) fn value(&self, license: &Term) -> Value {
        let Some(properties) = self.graph.nodes.get(license) else {
            let expression = self.expressions.of_license.get(license);
            return Value::plain(expression.map_or_else(|| short(&key(license)), Clone::clone));
        };
        let expression = self.expressions.of_license.get(license);
        let is_custom =
            expression.is_some_and(|id| self.expressions.custom.get(id) == Some(license));
        let own = texts(properties, "simplelicensing_licenseExpression").next();
        let Some(expression) = own.as_ref().or(expression).filter(|_| !is_custom) else {
            let content = self.text(license);
            let content = content.unwrap_or_else(|| self.structure(license, &mut Vec::new()));
            let content = digest(&content);
            let name = expression.cloned().unwrap_or_else(|| short(&key(license)));
            let name = self.name_in_input(&name, license).unwrap_or(name);
            return Value {
                shown: format!("{name} (text {})", content.get(..8).unwrap_or(&content)),
                compared: format!("text:{content}"),
            };
        };
        let element_of = self.elements_of(properties);
        let content = |id: &str| Some(digest(&self.text(&element_of(id)?)?));
        Value {
            compared: canonical_expression(expression, &|id| {
                let is_custom = id.contains("Ref-");
                let name = || (!is_custom).then(|| id.to_ascii_lowercase());
                content(id)
                    .map(|content| format!("text:{content}"))
                    .or_else(name)
            }),
            shown: with_names(expression, &|id| {
                let name = element_of(id).and_then(|license| self.name_in_input(id, &license));
                match content(id) {
                    Some(content) => {
                        let name = name.as_deref().unwrap_or(id);
                        Some(format!("{name} (text {})", content.get(..8)?))
                    }
                    None => name,
                }
            }),
        }
    }

    /// bomsmith makes an identifier for a license that the input only names, and the user has never seen it.
    fn name_in_input(&self, id: &str, license: &Term) -> Option<String> {
        id.strip_prefix("LicenseRef-bomsmith-")?;
        let mut names = objects(self.graph.nodes.get(license)?, "name");
        let Some(Term::Literal { text: name, .. }) = names.next() else {
            return None;
        };
        let start: String = name.chars().take(LONGEST_NAME).collect();
        if start.len() == name.len() {
            return Some(format!("{name:?}"));
        }
        let whole = digest(name);
        Some(format!(
            "{:?} (name {})",
            format!("{start}..."),
            whole.get(..8)?
        ))
    }

    fn elements_of(&self, license: &Properties) -> impl Fn(&str) -> Option<Term> {
        let entries = objects(license, "simplelicensing_customIdToUri");
        let elements = entries.filter_map(|entry| {
            let entry = self.graph.nodes.get(entry)?;
            let uri = texts(entry, "value").next()?;
            let id = texts(entry, "key").next()?.to_ascii_lowercase();
            Some((id, Term::Iri(uri.into())))
        });
        let elements: HashMap<String, Term> = elements.collect();
        move |id| {
            let custom = || self.expressions.custom.get(id);
            elements
                .get(&id.to_ascii_lowercase())
                .or_else(custom)
                .cloned()
        }
    }

    pub(crate) fn terms(&self, license: &Term, path: &mut Vec<Term>) -> Terms {
        let id = key(license);
        let kind = short(&id);
        if [
            "expandedlicensing_NoneLicense",
            "NoneElement",
            "IndividualElement/NoneElement",
        ]
        .contains(&&*kind)
        {
            return Terms::plain("NONE");
        }
        if NO_ASSERTIONS.contains(&&*kind) {
            return Terms::plain("NOASSERTION");
        }
        let known = self.expressions.of_license.get(license);
        let of_expression = |expression: &str, element_of: &dyn Fn(&str) -> Option<Term>| {
            let texts = match names_in(expression) {
                None => vec![LicenseText::missing(expression)],
                Some(names) => {
                    let names = names.into_iter().filter(|name| !is_keyword(name));
                    names
                        .map(|name| self.license_text(name, element_of))
                        .collect()
                }
            };
            Terms {
                expression: expression.to_owned(),
                texts,
            }
        };
        let Some(properties) = self.graph.nodes.get(license) else {
            let listed = id.strip_prefix("https://spdx.org/licenses/");
            return match known.map(String::as_str).or(listed) {
                Some(expression) => of_expression(expression, &|_| None),
                None => Terms {
                    expression: id.clone().into_owned(),
                    texts: vec![LicenseText::missing(&id)],
                },
            };
        };
        if let Some(expression) = texts(properties, "simplelicensing_licenseExpression").next() {
            return of_expression(&expression, &self.elements_of(properties));
        }
        if path.contains(license) {
            return Terms::plain("NOASSERTION");
        }
        path.push(license.clone());
        let mut parts = |property: &str| -> Vec<Terms> {
            let parts = objects(properties, property);
            parts.map(|part| self.terms(part, path)).collect()
        };
        let members = parts("expandedlicensing_member");
        let mut of_addition = parts("expandedlicensing_subjectExtendableLicense");
        of_addition.extend(parts("expandedlicensing_subjectAddition"));
        let later = parts("expandedlicensing_subjectLicense");
        path.pop();
        if !members.is_empty() {
            let is_choice = is_a(properties, "expandedlicensing_DisjunctiveLicenseSet");
            return Terms::joined(members, if is_choice { "OR" } else { "AND" });
        }
        if !of_addition.is_empty() {
            return Terms::joined(of_addition, "WITH");
        }
        if let Some(mut license) = later.into_iter().next() {
            license.expression.push('+');
            return license;
        }
        let name = known.map_or(&*id, String::as_str);
        Terms {
            expression: name.to_owned(),
            texts: vec![self.license_text(name.to_owned(), &|_| Some(license.clone()))],
        }
    }

    fn license_text(&self, id: String, element_of: &dyn Fn(&str) -> Option<Term>) -> LicenseText {
        let without_plus = id.strip_suffix('+').unwrap_or(&id);
        let element = element_of(&id).or_else(|| element_of(without_plus));
        let properties = element.as_ref().and_then(|node| self.graph.nodes.get(node));
        let own = element.as_ref().and_then(|element| self.text(element));
        let own = own.filter(|text| !text.trim().is_empty() && !is_keyword(text.trim()));
        let is_custom = id.contains("Ref-")
            || properties.is_some_and(|of| {
                !is_a(of, "expandedlicensing_ListedLicense")
                    && !is_a(of, "expandedlicensing_ListedLicenseException")
            });
        LicenseText {
            custom_name: properties
                .and_then(|of| texts(of, "name").next())
                .filter(|name| is_custom && *name != id),
            text: match own {
                Some(text) => Source::Own(text.into()),
                None if is_custom => Source::Missing,
                None => Source::Listed,
            },
            id,
        }
    }

    fn text(&self, license: &Term) -> Option<String> {
        let properties = self.graph.nodes.get(license)?;
        let texts_of = |name: &&str| texts(properties, name).next();
        [
            "simplelicensing_licenseText",
            "expandedlicensing_additionText",
        ]
        .iter()
        .find_map(texts_of)
    }

    /// Everything that an element without a text says, except identifiers.
    fn structure<'n>(&'n self, node: &'n Term, path: &mut Vec<&'n Term>) -> String {
        let Some(properties) = self.graph.nodes.get(node).filter(|_| !path.contains(&node)) else {
            return format!("{node:?}");
        };
        path.push(node);
        let mut lines = Vec::new();
        for (property, objects) in properties {
            if *property != iri("creationInfo") {
                let line = |object| format!("{property} {}", self.structure(object, path));
                lines.extend(objects.iter().map(line));
            }
        }
        path.pop();
        lines.sort_unstable();
        format!("[{}]", lines.join("\n"))
    }
}

fn is_keyword(text: &str) -> bool {
    matches!(text, "NONE" | "NOASSERTION")
}

pub(crate) struct Terms {
    pub(crate) expression: String,
    pub(crate) texts: Vec<LicenseText>,
}

#[derive(Clone)]
pub(crate) struct LicenseText {
    pub(crate) id: String,
    pub(crate) custom_name: Option<String>,
    pub(crate) text: Source,
}

#[derive(Clone)]
pub(crate) enum Source {
    Own(Rc<str>),
    Listed,
    Missing,
}

impl LicenseText {
    fn missing(id: &str) -> LicenseText {
        LicenseText {
            id: id.to_owned(),
            custom_name: None,
            text: Source::Missing,
        }
    }
}

impl Terms {
    fn plain(expression: &str) -> Terms {
        Terms {
            expression: expression.to_owned(),
            texts: Vec::new(),
        }
    }

    fn joined(parts: Vec<Terms>, operator: &str) -> Terms {
        let expressions: Vec<&str> = parts.iter().map(|part| &*part.expression).collect();
        Terms {
            expression: joined(&expressions, operator),
            texts: parts.iter().flat_map(|part| part.texts.clone()).collect(),
        }
    }
}

/// CycloneDX has one text for a publisher, such as `Ann <ann@example.org>`.
fn without_email(name: &str) -> &str {
    let has_email = |(_, email): &(&str, &str)| email.contains('@') && email.ends_with('>');
    let parts = name.rsplit_once(" <").filter(has_email);
    parts.map_or(name, |(name, _)| name.trim_end())
}

fn cpes(graph: &Graph, properties: &Properties) -> BTreeSet<String> {
    let kinds = ["cpe23", "cpe22"].map(|kind| iri(&format!("ExternalIdentifierType/{kind}")));
    let kinds = kinds.map(Term::Iri);
    let identifiers = objects(properties, "externalIdentifier");
    let identifiers = identifiers.filter_map(|node| graph.nodes.get(node));
    let of_cpe = identifiers.filter(|identifier| {
        objects(identifier, "externalIdentifierType").any(|kind| kinds.contains(kind))
    });
    of_cpe.flat_map(|of| texts(of, "identifier")).collect()
}

fn values(
    graph: &Graph,
    properties: &Properties,
    class: &'static str,
    kind: &'static str,
) -> Values {
    let nodes = |property| objects(properties, property).map(|node| (node, graph.nodes.get(node)));
    let supplier = |(node, agent): (&Term, Option<&Properties>)| {
        let Some(agent) = agent else {
            return Value::plain(key(node).into_owned());
        };
        match texts(agent, "name").next() {
            Some(name) => Value::plain(without_email(&name).to_owned()),
            None => Value {
                compared: String::new(),
                shown: "(no name)".to_owned(),
            },
        }
    };
    let hash = |(_, hash): (&Term, Option<&Properties>)| {
        let hash = hash?;
        let algorithm = objects(hash, "algorithm").find_map(|algorithm| match algorithm {
            Term::Iri(algorithm) => member("HashAlgorithm", algorithm),
            _ => None,
        })?;
        let value = texts(hash, "hashValue").next()?;
        let of_files = Term::Iri(iri("PackageVerificationCode"));
        let is_of_files = hash
            .get(RDF_TYPE)
            .is_some_and(|types| types.contains(&of_files));
        Some(Value::plain(if is_of_files {
            format!("packageVerificationCode:{value}")
        } else {
            format!("{algorithm}:{}", value.to_ascii_lowercase())
        }))
    };
    // Tools write the path of one file as `./usr/a`, `/usr/a`, and `usr/a`.
    let name = |shown: String| Value {
        compared: match kind {
            "file" => shown
                .trim_start_matches("./")
                .trim_start_matches('/')
                .to_owned(),
            _ => shown.clone(),
        },
        shown,
    };
    let purl = |shown: String| Value {
        compared: canonical_purl(&shown),
        shown,
    };
    let identifiers = nodes("externalIdentifier").filter_map(|(_, identifier)| {
        let identifier = identifier?;
        let is_purl = Term::Iri(iri("ExternalIdentifierType/packageUrl"));
        let kinds = identifier.get(&iri("externalIdentifierType"))?;
        let value = texts(identifier, "identifier").next()?;
        kinds.contains(&is_purl).then_some(value)
    });
    let purls = texts(properties, "software_packageUrl").chain(identifiers);
    let class = class.rsplit('_').next().unwrap_or(class);
    let values = [
        (Field::Name, texts(properties, "name").map(name).collect()),
        (
            Field::Version,
            texts(properties, "software_packageVersion")
                .map(Value::plain)
                .collect(),
        ),
        (Field::PackageUrl, purls.map(purl).collect()),
        (Field::Supplier, nodes("suppliedBy").map(supplier).collect()),
        (
            Field::Hashes,
            nodes("verifiedUsing").filter_map(hash).collect(),
        ),
        (
            Field::Class,
            BTreeSet::from([Value::plain(class.to_owned())]),
        ),
    ];
    let has_value = |(_, values): &(Field, BTreeSet<Value>)| !values.is_empty();
    values.into_iter().filter(has_value).collect()
}
