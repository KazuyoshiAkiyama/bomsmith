use bomsmith_model::graph::{Graph, Iri, Objects, Properties, RDF_TYPE, Term, key, rdf_type, xsd};
use bomsmith_model::vocabulary::iri;

use crate::cdx_to_spdx3::input::digest;

pub(crate) const PACKAGE_URL: &str = "software_packageUrl";

fn text_of(term: &Term) -> Option<&str> {
    match term {
        Term::Literal { text, .. } => Some(text),
        _ => None,
    }
}

fn only<'g>(properties: &'g Properties, name: &str) -> Option<&'g Term> {
    let objects = properties.get(&iri(name)).filter(|o| o.is_one())?;
    objects.iter().next()
}

fn package_url_type() -> Term {
    Term::Iri(iri("ExternalIdentifierType/packageUrl"))
}

/// The identifiers of an element that hold the text of `url`, with whether they hold nothing else.
pub(crate) fn identifiers<'g>(
    graph: &'g Graph,
    element: &'g Properties,
    url: &'g Term,
) -> impl Iterator<Item = (&'g Term, bool)> {
    let nodes = element.get(&iri("externalIdentifier"));
    let nodes = nodes.into_iter().flat_map(Objects::iter);
    nodes.filter_map(move |node| {
        let properties = graph.nodes.get(node)?;
        let is_same = only(properties, "externalIdentifierType") == Some(&package_url_type())
            && only(properties, "identifier").and_then(text_of) == text_of(url);
        let has_type = properties.contains_key(RDF_TYPE);
        is_same.then_some((node, properties.iter().count() == 2 + usize::from(has_type)))
    })
}

pub fn repeat_as_identifier(graph: &mut Graph) {
    let mut added = Vec::new();
    for (element, properties) in &graph.nodes {
        let urls = properties.get(&iri(PACKAGE_URL)).into_iter();
        for url in urls.flat_map(Objects::iter) {
            if identifiers(graph, properties, url).next().is_none() {
                added.extend(text_of(url).map(|text| (element.clone(), Iri::from(text))));
            }
        }
    }
    for (element, text) in added {
        let node = Term::Blank(format!("purl-{}", digest(&[&*key(&element), &*text])).into());
        let datatype = xsd("string");
        for (property, object) in [
            (rdf_type(), Term::Iri(iri("ExternalIdentifier"))),
            (iri("externalIdentifierType"), package_url_type()),
            (iri("identifier"), Term::Literal { text, datatype }),
        ] {
            graph.insert(&node, &property, object);
        }
        graph.insert(&element, &iri("externalIdentifier"), node);
    }
}
