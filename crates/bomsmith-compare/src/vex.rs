use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use bomsmith_model::graph::{Graph, Properties, Term, key};
use bomsmith_model::json::{self, Json};
use bomsmith_model::vocabulary::{iri, member, short};

use crate::document::{literal, objects, retain_objects, types};

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct About {
    pub product: Term,
    pub part: Option<Term>,
    vulnerability: String,
}

#[derive(Clone)]
pub struct ProductOfStatement {
    pub statement: Term,
    pub product: Term,
}

#[derive(Default)]
pub(crate) struct Claim {
    pub statuses: BTreeSet<String>,
    pub vulnerability_names: BTreeSet<String>,
    pub statements: Vec<ProductOfStatement>,
}

pub(crate) type Claims = BTreeMap<About, Claim>;

pub fn is_vex_statement(properties: &Properties) -> bool {
    types(properties).any(|class| short(&key(class)).starts_with("security_Vex"))
}

pub fn vulnerability_names(graph: &Graph, vulnerability: &Term) -> Vec<String> {
    let Some(properties) = graph.nodes.get(vulnerability) else {
        return vec![key(vulnerability).into_owned()];
    };
    let identifiers = objects(properties, "externalIdentifier")
        .filter_map(|identifier| graph.nodes.get(identifier))
        .flat_map(|identifier| objects(identifier, "identifier"));
    let names = objects(properties, "name").chain(identifiers);
    let mut names: Vec<String> = names.map(|name| key(name).into_owned()).collect();
    if names.is_empty() {
        names.push(key(vulnerability).into_owned());
    }
    names
}

fn cve(names: &[String]) -> Option<String> {
    let mut names = names.iter().map(|name| name.to_uppercase());
    names.find(|name| name.starts_with("CVE-"))
}

pub struct Identities {
    parent: HashMap<String, String>,
    cves: HashMap<String, BTreeSet<String>>,
}

impl Identities {
    pub fn new(graphs: &[&Graph]) -> Identities {
        let mut identities = Identities {
            parent: HashMap::new(),
            cves: HashMap::new(),
        };
        let mut with_cve = Vec::new();
        for graph in graphs {
            let statements = graph.nodes.values().filter(|of| is_vex_statement(of));
            let class = Term::Iri(iri("security_Vulnerability"));
            let elements = graph.nodes.iter();
            let elements = elements.filter(|(_, of)| types(of).any(|of| *of == class));
            let vulnerabilities = statements
                .flat_map(|of| objects(of, "from"))
                .chain(elements.map(|(node, _)| node));
            for vulnerability in vulnerabilities.collect::<HashSet<_>>() {
                let names = vulnerability_names(graph, vulnerability);
                match cve(&names) {
                    Some(cve) => with_cve.push((cve, names)),
                    None => {
                        for name in &names[1..] {
                            let (a, b) = (identities.root(&names[0]), identities.root(name));
                            identities.parent.insert(a.clone().max(b.clone()), a.min(b));
                        }
                    }
                }
            }
        }
        for (cve, names) in with_cve {
            for name in names {
                let root = identities.root(&name);
                identities.cves.entry(root).or_default().insert(cve.clone());
            }
        }
        identities
    }

    fn root(&self, name: &str) -> String {
        let mut name = name.to_uppercase();
        while let Some(parent) = self.parent.get(&name).filter(|parent| **parent != name) {
            name.clone_from(parent);
        }
        name
    }

    pub fn of(&self, names: &[String]) -> String {
        if let Some(cve) = cve(names) {
            return cve;
        }
        let root = self.root(&names[0]);
        match self.cves.get(&root) {
            Some(cves) if cves.len() == 1 => cves.iter().next().cloned().unwrap_or(root),
            _ => root,
        }
    }
}

pub(crate) fn claims(
    graph: &Graph,
    new_name: &HashMap<Term, Term>,
    identities: &Identities,
) -> Claims {
    let named = |term: &Term| new_name.get(term).unwrap_or(term).clone();
    let mut claims = Claims::new();
    for (node, properties) in &graph.nodes {
        if !is_vex_statement(properties) || properties.contains_key(&iri("security_withdrawnTime"))
        {
            continue;
        }
        let one = |property| objects(properties, property).next();
        let (Some(vulnerability), Some(Term::Iri(kind))) = (one("from"), one("relationshipType"))
        else {
            continue;
        };
        let Some(status) = member("RelationshipType", kind) else {
            continue;
        };
        let names = vulnerability_names(graph, vulnerability);
        for product in objects(properties, "to") {
            let part = one("security_assessedElement").filter(|part| *part != product);
            let about = About {
                product: named(product),
                part: part.map(named),
                vulnerability: identities.of(&names),
            };
            let claim = claims.entry(about).or_default();
            claim.statuses.insert(status.to_owned());
            claim.vulnerability_names.insert(names[0].clone());
            claim.statements.push(ProductOfStatement {
                statement: node.clone(),
                product: product.clone(),
            });
        }
    }
    claims
}

pub fn take_out_products(graph: &mut Graph, lost: &[ProductOfStatement]) -> Vec<Term> {
    let mut statements_without_product = Vec::new();
    let mut silent: HashSet<Term> = HashSet::new();
    let mut products_of: BTreeMap<&Term, HashSet<&Term>> = BTreeMap::new();
    for ProductOfStatement { statement, product } in lost {
        products_of.entry(statement).or_default().insert(product);
    }
    for (statement, products) in products_of {
        retain_objects(graph, statement, "to", |to| !products.contains(to));
        let Some(left) = graph.nodes.get(statement) else {
            continue;
        };
        silent.extend(objects(left, "from").cloned());
        if objects(left, "to").next().is_none() {
            statements_without_product.push(statement.clone());
        }
    }
    for properties in graph.nodes.values().filter(|of| is_vex_statement(of)) {
        if objects(properties, "to").next().is_some() {
            for vulnerability in objects(properties, "from") {
                silent.remove(vulnerability);
            }
        }
    }
    for vulnerability in &silent {
        remove_status_from_kept_cyclonedx(graph, vulnerability);
    }
    statements_without_product
}

fn remove_status_from_kept_cyclonedx(graph: &mut Graph, vulnerability: &Term) {
    let below = |node: &Term, property: &str| -> Vec<Term> {
        let properties = graph.nodes.get(node);
        let below = properties.into_iter().flat_map(|of| objects(of, property));
        below.cloned().collect()
    };
    let extensions = below(vulnerability, "extension");
    let entries = extensions
        .iter()
        .flat_map(|of| below(of, "extension_cdxProperty"));
    let changed: Vec<(Term, String)> = entries
        .filter_map(|entry| {
            let mut fields = cyclonedx_vulnerability(graph.nodes.get(&entry)?)?;
            fields.remove("analysis");
            fields.remove("affects");
            Some((entry, Json::Object(fields).to_string()))
        })
        .collect();
    for (entry, json) in changed {
        retain_objects(graph, &entry, "extension_cdxPropValue", |_| false);
        graph.insert(
            &entry,
            &iri("extension_cdxPropValue"),
            literal(&json, "string"),
        );
    }
}

pub fn cyclonedx_vulnerability(properties: &Properties) -> Option<json::Object> {
    let text = |property| Some(key(objects(properties, property).next()?));
    text("extension_cdxPropName").filter(|name| name == "bomsmith:cdx:vulnerability")?;
    let json = json::parse(text("extension_cdxPropValue")?.as_bytes()).ok()?;
    json.as_object().cloned()
}
