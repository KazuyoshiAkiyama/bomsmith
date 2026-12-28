use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use bomsmith_convert::spdx3_to_spdx2::license_expressions;
use bomsmith_model::graph::{Graph, Iri, Objects, Properties, RDF_TYPE, Term, key};
use bomsmith_model::vocabulary::{iri, member, short};

const CLASSES: [&str; 5] = [
    "software_Package",
    "software_File",
    "software_Snippet",
    "ai_AIPackage",
    "dataset_DatasetPackage",
];
const DOCUMENTS: [&str; 4] = ["SpdxDocument", "software_Sbom", "Bom", "Bundle"];

/// The compared fields, in the order of the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Field {
    Name,
    Version,
    PackageUrl,
    Supplier,
    DeclaredLicense,
    ConcludedLicense,
    Hashes,
}

impl Field {
    pub(crate) const ALL: [Field; 7] = [
        Field::Name,
        Field::Version,
        Field::PackageUrl,
        Field::Supplier,
        Field::DeclaredLicense,
        Field::ConcludedLicense,
        Field::Hashes,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Field::Name => "name",
            Field::Version => "version",
            Field::PackageUrl => "purl",
            Field::Supplier => "supplier",
            Field::DeclaredLicense => "declaredLicense",
            Field::ConcludedLicense => "concludedLicense",
            Field::Hashes => "hashes",
        }
    }
}

pub type Values = BTreeMap<Field, BTreeSet<String>>;

#[derive(Debug)]
pub struct Component {
    pub node: Term,
    pub class: String,
    pub values: Values,
}

impl Component {
    pub fn value(&self, field: Field) -> Option<&str> {
        self.values.get(&field)?.first().map(String::as_str)
    }

    pub(crate) fn hashes(&self) -> impl Iterator<Item = &String> {
        self.values.get(&Field::Hashes).into_iter().flatten()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum End {
    Document,
    Component(usize),
}

pub(crate) struct Relationship {
    pub from: End,
    pub kind: String,
    pub to: End,
}

/// The parts of an SBOM that a comparison reads.
pub struct Sbom {
    pub(crate) components: Vec<Component>,
    pub(crate) relationships: Vec<Relationship>,
}

fn objects<'g>(properties: &'g Properties, property: &str) -> impl Iterator<Item = &'g Term> {
    let objects = properties.get(&iri(property));
    objects.into_iter().flat_map(Objects::iter)
}

fn texts(properties: &Properties, property: &str) -> impl Iterator<Item = String> {
    objects(properties, property).filter_map(|term| match term {
        Term::Literal { text, .. } if !text.is_empty() && **text != *"NOASSERTION" => {
            Some(text.to_string())
        }
        _ => None,
    })
}

fn class_of(properties: &Properties, classes: &[(Iri, &'static str)]) -> Option<&'static str> {
    let types = properties.get(RDF_TYPE)?;
    let class = classes
        .iter()
        .find(|(class, _)| types.contains(&Term::Iri(class.clone())));
    class.map(|(_, name)| *name)
}

impl Sbom {
    pub fn new(graph: &Graph, classes: &HashSet<Iri>) -> Sbom {
        let named = |names: &[&'static str]| -> Vec<(Iri, &'static str)> {
            names.iter().map(|name| (iri(name), *name)).collect()
        };
        let (component_classes, document_classes) = (named(&CLASSES), named(&DOCUMENTS));
        let mut ends = HashMap::new();
        let mut components = Vec::new();
        for (node, properties) in &graph.nodes {
            if let Some(class) = class_of(properties, &component_classes) {
                ends.insert(node, End::Component(components.len()));
                components.push(Component {
                    node: node.clone(),
                    class: class.to_owned(),
                    values: values(graph, properties),
                });
            } else if class_of(properties, &document_classes).is_some() {
                ends.insert(node, End::Document);
            }
        }
        let mut sbom = Sbom {
            components,
            relationships: Vec::new(),
        };
        sbom.read_relationships(graph, &ends, &license_expressions(graph, classes));
        sbom
    }

    fn read_relationships(
        &mut self,
        graph: &Graph,
        ends: &HashMap<&Term, End>,
        licenses: &HashMap<Term, String>,
    ) {
        for (document, properties) in &graph.nodes {
            if ends.get(document) == Some(&End::Document) {
                let roots = objects(properties, "rootElement").filter_map(|root| ends.get(root));
                for root in roots.filter(|root| **root != End::Document) {
                    self.relationships.push(Relationship {
                        from: End::Document,
                        kind: "describes".to_owned(),
                        to: root.clone(),
                    });
                }
            }
            let kind = objects(properties, "relationshipType").find_map(|kind| match kind {
                Term::Iri(kind) => member("RelationshipType", kind),
                _ => None,
            });
            let Some(kind) = kind else { continue };
            let field = match kind {
                "hasDeclaredLicense" => Some(Field::DeclaredLicense),
                "hasConcludedLicense" => Some(Field::ConcludedLicense),
                _ => None,
            };
            for from in objects(properties, "from").filter_map(|from| ends.get(from)) {
                for to in objects(properties, "to") {
                    match (field, from, ends.get(to)) {
                        (Some(field), End::Component(place), _) => {
                            let license = licenses.get(to).cloned();
                            let license = license.unwrap_or_else(|| short(&key(to)));
                            if !["NOASSERTION", "expandedlicensing_NoAssertionLicense"]
                                .contains(&&*license)
                            {
                                let values = &mut self.components[*place].values;
                                values.entry(field).or_default().insert(license);
                            }
                        }
                        (None, from, Some(to)) => self.relationships.push(Relationship {
                            from: from.clone(),
                            kind: kind.to_owned(),
                            to: to.clone(),
                        }),
                        _ => {}
                    }
                }
            }
        }
    }
}

/// CycloneDX has one text for a publisher, such as `Ann <ann@example.org>`.
fn without_email(name: &str) -> &str {
    let has_email = |(_, email): &(&str, &str)| email.contains('@') && email.ends_with('>');
    let parts = name.rsplit_once(" <").filter(has_email);
    parts.map_or(name, |(name, _)| name.trim_end())
}

fn values(graph: &Graph, properties: &Properties) -> Values {
    let nodes = |property| objects(properties, property).map(|node| (node, graph.nodes.get(node)));
    let supplier = |(node, agent): (&Term, Option<&Properties>)| {
        agent
            .and_then(|agent| texts(agent, "name").next())
            .map(|name| without_email(&name).to_owned())
            .unwrap_or_else(|| match node {
                Term::Iri(iri) => iri.to_string(),
                _ => String::new(),
            })
    };
    let hash = |(_, hash): (&Term, Option<&Properties>)| {
        let hash = hash?;
        let algorithm = objects(hash, "algorithm").find_map(|algorithm| match algorithm {
            Term::Iri(algorithm) => member("HashAlgorithm", algorithm),
            _ => None,
        })?;
        let value = texts(hash, "hashValue").next()?;
        let of_files = Term::Iri(iri("PackageVerificationCode"));
        if hash
            .get(RDF_TYPE)
            .is_some_and(|types| types.contains(&of_files))
        {
            return Some(format!("packageVerificationCode:{value}"));
        }
        Some(format!("{algorithm}:{}", value.to_ascii_lowercase()))
    };
    let mut values = Values::new();
    let mut add = |field, found: &mut dyn Iterator<Item = String>| {
        let found: BTreeSet<String> = found.filter(|value| !value.is_empty()).collect();
        if !found.is_empty() {
            values.insert(field, found);
        }
    };
    // SPDX 2 starts the name of a file with `./`, and SPDX 3 and CycloneDX do not.
    let is_file = class_of(properties, &[(iri("software_File"), "")]).is_some();
    let name = |name: String| match name.strip_prefix("./") {
        Some(rest) if is_file => rest.to_owned(),
        _ => name,
    };
    add(Field::Name, &mut texts(properties, "name").map(name));
    add(
        Field::Version,
        &mut texts(properties, "software_packageVersion"),
    );
    add(
        Field::PackageUrl,
        &mut texts(properties, "software_packageUrl"),
    );
    add(Field::Supplier, &mut nodes("suppliedBy").map(supplier));
    add(Field::Hashes, &mut nodes("verifiedUsing").filter_map(hash));
    values
}
