//! Converts SPDX 3.0.1 to CycloneDX by section 5 of `docs/mapping/spdx3-cdx16.md`.
//!
//! The conversion converts its output back to SPDX 3. A triple of the input that does not come back is a loss.

mod read;
mod report;
pub(crate) mod returned;
mod rules;

use std::collections::{HashMap, HashSet};

use crate::cdx;
use crate::cdx_to_spdx3::convert_input;
use crate::cdx_to_spdx3::input::Input;
use crate::graph::{Graph, Iri, Term};
use crate::json::{self, Json, Object};
use crate::spdx3::Context;
use crate::spdx3_to_spdx2::nodes::{Node, in_order};
use crate::spdx3_to_spdx2::unread::unread_parts;
use read::{Plan, Source};
use returned::{Losses, base_of_output, names_in_back};

pub struct Conversion {
    /// The text of the CycloneDX document.
    pub output: String,
    pub(crate) losses: Losses,
}

fn convert_with(
    graph: &Graph,
    nodes: &[Node],
    classes: &HashSet<Iri>,
    uses_kept: bool,
) -> Result<Conversion, String> {
    let plan = Plan::new(Source::new(graph, nodes, classes, uses_kept));
    let vulnerabilities = plan.vulnerability_entries();
    let fields = plan.document(&vulnerabilities);
    let losses = returned::losses(&plan, &fields, &vulnerabilities);
    let output = format!("{}\n", Json::Object(fields).pretty(&[]));
    cdx::read(output.as_bytes())
        .map_err(|e| format!("bomsmith does not read the output of this conversion: {e}"))?;
    Ok(Conversion { output, losses })
}

/// `classes` holds the IRI of each class of SPDX 3.
pub fn convert(graph: &Graph, classes: &HashSet<Iri>) -> Result<Conversion, String> {
    let nodes = in_order(graph);
    convert_with(graph, &nodes, classes, true)
        .or_else(|_| convert_with(graph, &nodes, classes, false))
}

/// The document that the conversion writes, also when CycloneDX requires a key that it lacks.
pub(crate) fn document_of(graph: &Graph, classes: &HashSet<Iri>) -> Json {
    let nodes = in_order(graph);
    let plan = Plan::new(Source::new(graph, &nodes, classes, true));
    Json::Object(plan.document(&plan.vulnerability_entries()))
}

/// The IRI of each element of `graph` after the reverse conversion of `output`.
pub(crate) fn names_after_reverse(
    graph: &Graph,
    classes: &HashSet<Iri>,
    output: &Object,
) -> HashMap<Term, Term> {
    let nodes = in_order(graph);
    let plan = Plan::new(Source::new(graph, &nodes, classes, true));
    let back = Input::new(output, base_of_output("", output));
    let back_graph = convert_input(&back);
    names_in_back(&plan, &back, &back_graph, &plan.vulnerability_entries())
}

type Parts = Vec<(String, Json)>;

/// The parts that the reader does not use, and the parts with a lone surrogate.
pub(crate) fn unread_input(
    context: &Context,
    graph: &Graph,
    bytes: &[u8],
) -> Result<(Parts, Parts), String> {
    let json = json::parse_sbom(bytes)?;
    let parts = unread_parts(context, graph, &json).into_iter();
    let parts = parts.map(|(pointer, value)| (pointer, value.clone()));
    let surrogates = json::lone_surrogates(&String::from_utf8_lossy(bytes), &json);
    Ok((parts.collect(), surrogates))
}

impl Conversion {
    /// `report` is the report of this conversion.
    pub fn has_losses(&self, report: &Json) -> bool {
        let losses = report.get("losses").and_then(Json::as_array);
        losses.is_some_and(|losses| !losses.is_empty())
    }

    /// `bytes` is the document that `graph` comes from.
    pub fn report(&self, context: &Context, graph: &Graph, bytes: &[u8]) -> Result<Json, String> {
        let (unread, surrogates) = unread_input(context, graph, bytes)?;
        Ok(report::report(graph, &self.losses, &unread, &surrogates))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spdx3;

    fn converted(nodes: &str) -> Result<Conversion, String> {
        let context = include_bytes!("../../../spec-sources/spdx-context.jsonld");
        let document = format!(
            r#"{{"@graph":[
                {{"type":"CreationInfo","@id":"_:c","specVersion":"3.0.1","created":"2024-01-01T00:00:00Z","createdBy":["urn:a#a"]}},
                {{"type":"Person","spdxId":"urn:a#a","creationInfo":"_:c","name":"A"}},{nodes}]}}"#
        );
        let model = spdx3::Model::with_context(&json::parse(context)?)?;
        let graph = spdx3::read(&model.context, document.as_bytes())?;
        convert(&graph, &model.classes)
    }

    #[test]
    fn an_element_that_the_document_states_twice_counts_once() -> Result<(), String> {
        let package = r#"{"type":"software_Package","spdxId":"urn:a#p","creationInfo":"_:c","name":"p","software_primaryPurpose":"library"}"#;
        let once = converted(package)?;
        let twice = converted(&format!("{package},{package}"))?;
        assert!(once.output.contains(r#""type": "library""#));
        assert_eq!(once.output, twice.output);
        assert_eq!(once.losses.triples, twice.losses.triples);
        Ok(())
    }
}
