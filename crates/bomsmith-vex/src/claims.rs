use std::collections::{BTreeSet, HashMap, HashSet};

use bomsmith_compare::document::objects;
use bomsmith_compare::{
    Identities, SharedComponent, SharedComponents, is_vex_statement, shared_components,
    vulnerability_names,
};
use bomsmith_model::graph::{Graph, Iri, Properties, Term, key};
use bomsmith_model::vocabulary::member;

use crate::elements::BOMSMITH;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct About {
    pub vulnerability: String,
    /// The place of a component that the inputs share.
    pub product: usize,
    pub part: Option<usize>,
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

pub(crate) struct Claims {
    pub claims: Vec<Claim>,
    pub shared: Vec<SharedComponent>,
}

pub(crate) fn claims(graphs: &[&Graph], classes: &HashSet<Iri>) -> Claims {
    let identities = Identities::new(graphs);
    let SharedComponents {
        mut shared,
        place_of_node,
    } = shared_components(graphs, classes);

    let all = place_of_node.iter().flatten();
    let mut place_of_external: HashMap<Term, usize> =
        all.map(|(node, place)| (node.clone(), *place)).collect();
    let mut claims = Vec::new();
    for (input, (graph, place_of_node)) in graphs.iter().zip(&place_of_node).enumerate() {
        let mut place = |node: &Term| {
            if let Some(place) = place_of_node.get(node) {
                return *place;
            }
            *place_of_external.entry(node.clone()).or_insert_with(|| {
                let label = key(node).into_owned();
                let names = [label.clone()].into();
                shared.push(SharedComponent { label, names });
                shared.len() - 1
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
                let part = part.filter(|part| *part != product).map(&mut place);
                let product_place = place(product);
                claims.push(Claim {
                    input_index: input,
                    statement: node.clone(),
                    product: product.clone(),
                    about: About {
                        vulnerability: identities.of(&names),
                        product: product_place,
                        part,
                    },
                    status: status.to_owned(),
                    authors: authors.clone(),
                    time: time.clone().unwrap_or_default(),
                    vulnerability_names: names.clone(),
                });
            }
        }
    }
    Claims { claims, shared }
}
