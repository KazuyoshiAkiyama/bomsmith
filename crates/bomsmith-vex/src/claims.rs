use std::collections::{BTreeSet, HashSet};

use bomsmith_compare::document::objects;
use bomsmith_compare::{
    Identities, SharedComponent, is_vex_statement, same_components, vulnerability_names,
};
use bomsmith_model::graph::{Graph, Iri, Properties, Term, key};
use bomsmith_model::vocabulary::member;

use crate::elements::BOMSMITH;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct About {
    pub vulnerability: String,
    pub product: Term,
    pub part: Option<Term>,
}

/// The name of an author, and then the external identifiers.
pub(crate) type Author = Vec<String>;

pub(crate) struct Claim {
    pub input_index: usize,
    pub statement: Term,
    pub product: Term,
    pub about: About,
    pub status: String,
    pub authors: BTreeSet<Author>,
    pub time: String,
    pub vulnerability_names: Vec<String>,
    pub product_name: SharedComponent,
    pub part_name: Option<SharedComponent>,
}

impl Claim {
    pub fn author(&self) -> String {
        let names = self.authors.iter().filter_map(|author| author.first());
        let names: Vec<&str> = names.map(String::as_str).collect();
        match &names[..] {
            [] => "NOASSERTION".to_owned(),
            names => names.join(", "),
        }
    }
}

fn text(properties: &Properties, property: &str) -> Option<String> {
    let first = objects(properties, property).next()?;
    Some(key(first).into_owned())
}

fn author(graph: &Graph, agent: &Term) -> Author {
    let Some(properties) = graph.nodes.get(agent) else {
        return vec![key(agent).into_owned()];
    };
    let identifiers = objects(properties, "externalIdentifier");
    let identifiers = identifiers.filter_map(|node| graph.nodes.get(node));
    let identifiers = identifiers.flat_map(|of| objects(of, "identifier"));
    let names = objects(properties, "name").chain(identifiers);
    names.map(|name| key(name).into_owned()).collect()
}

pub(crate) fn claims(graphs: &[&Graph], classes: &HashSet<Iri>) -> Vec<Claim> {
    let identities = Identities::new(graphs);
    let same = same_components(graphs, classes);
    let mut claims = Vec::new();
    for (input, (graph, same)) in graphs.iter().zip(same).enumerate() {
        let named = |node: &Term| {
            let known = same.get(node).cloned();
            known.unwrap_or_else(|| SharedComponent {
                first_node: node.clone(),
                label: key(node).into_owned(),
                identifiers: vec![key(node).into_owned()],
            })
        };
        for (node, properties) in &graph.nodes {
            if !is_vex_statement(properties) || text(properties, "security_withdrawnTime").is_some()
            {
                continue;
            }
            let vulnerability = objects(properties, "from").next();
            let kind = text(properties, "relationshipType");
            let status = kind
                .as_deref()
                .and_then(|kind| member("RelationshipType", kind));
            let Some((vulnerability, status)) = vulnerability.zip(status) else {
                continue;
            };
            let info = objects(properties, "creationInfo").next();
            let info = info.and_then(|info| graph.nodes.get(info));
            let authors = info.into_iter().flat_map(|info| objects(info, "createdBy"));
            let authors = authors.map(|agent| author(graph, agent));
            let is_bomsmith = |author: &Author| author[..] == [BOMSMITH.to_owned()];
            let authors: BTreeSet<_> = authors.filter(|author| !is_bomsmith(author)).collect();
            let time = text(properties, "security_modifiedTime")
                .or_else(|| text(properties, "security_publishedTime"))
                .or_else(|| text(info?, "created"));
            let names = vulnerability_names(graph, vulnerability);
            for product in objects(properties, "to") {
                let part = objects(properties, "security_assessedElement").next();
                let part = part.filter(|part| *part != product).map(named);
                let product_name = named(product);
                claims.push(Claim {
                    input_index: input,
                    statement: node.clone(),
                    product: product.clone(),
                    about: About {
                        vulnerability: identities.of(&names),
                        product: product_name.first_node.clone(),
                        part: part.as_ref().map(|part| part.first_node.clone()),
                    },
                    status: status.to_owned(),
                    authors: authors.clone(),
                    time: time.clone().unwrap_or_default(),
                    vulnerability_names: names.clone(),
                    product_name,
                    part_name: part,
                });
            }
        }
    }
    claims
}
