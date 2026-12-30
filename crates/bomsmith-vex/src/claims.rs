use std::collections::{BTreeMap, BTreeSet, HashMap};

use bomsmith_compare::document::objects;
use bomsmith_compare::{
    Identities, Sbom, SharedComponent, SharedComponents, is_vex_statement, shared_components,
    vulnerability_names,
};
use bomsmith_model::graph::{Graph, Properties, Term, key};
use bomsmith_model::json;
use bomsmith_model::vocabulary::member;

use crate::elements::BOMSMITH;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct About {
    pub vulnerability: String,
    pub product: usize,
    pub part: Option<usize>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Author {
    pub shown: String,
    pub identifiers: Vec<String>,
}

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

impl Author {
    pub fn names(&self) -> impl Iterator<Item = &String> {
        [&self.shown].into_iter().chain(&self.identifiers)
    }
}

impl Claim {
    pub fn author(&self) -> String {
        let names = self.authors.iter().map(|author| author.shown.as_str());
        let names: Vec<&str> = names.collect();
        match &names[..] {
            [] => "NOASSERTION".to_owned(),
            names => names.join(", "),
        }
    }
}

pub(crate) fn text(properties: &Properties, property: &str) -> Option<String> {
    let first = objects(properties, property).next()?;
    Some(key(first).into_owned())
}

fn author(graph: &Graph, agent: &Term) -> Author {
    let Some(properties) = graph.nodes.get(agent) else {
        return Author {
            shown: key(agent).into_owned(),
            identifiers: Vec::new(),
        };
    };
    let identifiers = objects(properties, "externalIdentifier");
    let identifiers = identifiers.filter_map(|node| graph.nodes.get(node));
    let identifiers = identifiers.flat_map(|of| objects(of, "identifier"));
    let identifiers: Vec<String> = identifiers.map(|of| key(of).into_owned()).collect();
    let shown = text(properties, "name").or_else(|| identifiers.first().cloned());
    Author {
        shown: shown.unwrap_or_else(|| key(agent).into_owned()),
        identifiers,
    }
}

/// The IRI that bomsmith gives to the component behind a BOM-Link, https://cyclonedx.org/capabilities/bomlink/.
pub(crate) fn without_bom_link(node: &Term) -> Term {
    let iri = key(node);
    let link = iri.strip_prefix("urn:cdx:");
    let link = link.and_then(|link| link.split_once('#'));
    let target = link.and_then(|(bom, component)| {
        let (serial, _version) = bom.split_once('/')?;
        Some(format!("urn:uuid:{serial}#{component}"))
    });
    target.map_or_else(|| node.clone(), |target| Term::Iri(target.into()))
}

pub(crate) struct Claims {
    pub claims: Vec<Claim>,
    pub shared: Vec<SharedComponent>,
    pub identities: Identities,
    pub place_of_node: Vec<HashMap<Term, usize>>,
    place_of_external: HashMap<Term, usize>,
}

pub(crate) fn claims(graphs: &[&Graph], sboms: &[Sbom]) -> Claims {
    let identities = Identities::new(graphs);
    let SharedComponents {
        mut shared,
        place_of_node,
    } = shared_components(sboms);

    let all = place_of_node.iter().flatten();
    let mut place_of_external: HashMap<Term, usize> =
        all.map(|(node, place)| (node.clone(), *place)).collect();
    let mut claims = Vec::new();
    for (input, (graph, place_of_node)) in graphs.iter().zip(&place_of_node).enumerate() {
        let mut place = |node: &Term| {
            if let Some(place) = place_of_node.get(node) {
                return *place;
            }
            let node = &without_bom_link(node);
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
            let is_bomsmith =
                |author: &Author| author.shown == BOMSMITH && author.identifiers.is_empty();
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
    Claims {
        claims,
        shared,
        identities,
        place_of_node,
        place_of_external,
    }
}

impl Claims {
    pub fn place(&self, input_index: usize, node: &Term) -> Option<usize> {
        let external = || self.place_of_external.get(&without_bom_link(node));
        let place = self.place_of_node[input_index].get(node);
        place.or_else(external).copied()
    }

    pub fn groups(&self, input_index: Option<usize>) -> Vec<Vec<usize>> {
        let mut groups: BTreeMap<&About, Vec<usize>> = BTreeMap::new();
        for (place, claim) in self.claims.iter().enumerate() {
            if input_index.is_none_or(|input| claim.input_index == input) {
                groups.entry(&claim.about).or_default().push(place);
            }
        }
        groups.into_values().collect()
    }

    pub fn subject(&self, claim: &Claim) -> String {
        let label = |place: usize| self.shared[place].label.as_str();
        let part = claim.about.part;
        let part = part.map_or(String::new(), |part| format!(" in {}", label(part)));
        let name = &claim.vulnerability_names[0];
        format!("{}: {name}{part}", label(claim.about.product))
    }

    pub fn conflict(&self, places: &[usize], inputs: &[&str]) -> String {
        let claims = places.iter().map(|place| &self.claims[*place]);
        let said = claims.map(|claim| {
            let input = inputs[claim.input_index];
            let (status, author) = (&claim.status, claim.author());
            format!("{status} ({author}, {}, {input})", claim.time)
        });
        let said = said.collect::<Vec<_>>().join(" | ");
        format!("{}: {said}", self.subject(&self.claims[places[0]]))
    }

    pub fn json(&self, claim: &Claim) -> json::Object {
        let label = |place: usize| self.shared[place].label.as_str().into();
        let fields = [
            (
                "vulnerability",
                claim.vulnerability_names[0].as_str().into(),
            ),
            ("product", label(claim.about.product)),
            ("status", claim.status.as_str().into()),
            ("author", claim.author().as_str().into()),
            ("time", claim.time.as_str().into()),
        ];
        let part = claim.about.part.map(|part| ("part", label(part)));
        let fields = fields.into_iter().chain(part);
        let fields = fields.map(|(name, value)| (name.to_owned(), value));
        fields.collect()
    }
}
