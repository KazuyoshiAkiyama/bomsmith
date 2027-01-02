//! Converts SPDX 3.0.1 to CycloneDX by section 5 of `docs/development/mapping/spdx3-cdx16.md`.
//!
//! The conversion converts its output back to SPDX 3. A triple of the input that does not come back is a loss.

mod read;
mod report;
pub(crate) mod returned;
mod rules;

use std::collections::HashSet;

use crate::cdx_to_spdx3::input::Input;
use crate::cdx_to_spdx3::reconvert;
use crate::spdx3_to_spdx2::nodes::{Node, in_order};
use crate::spdx3_to_spdx2::unread::unread_parts;
use bomsmith_fmt_cdx as cdx;
use bomsmith_fmt_spdx3::Context;
use bomsmith_model::graph::{Graph, Iri};
use bomsmith_model::json::{self, Json, Object};
use read::{Plan, Source};
use returned::{Losses, Names, base_of_output, names_in_back};

/// The component type of a package that has a Package URL and no purpose.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum TypeWithoutPurpose {
    #[default]
    Application,
    Library,
}

pub struct Conversion {
    /// The text of the CycloneDX document.
    pub output: String,
    pub(crate) losses: Losses,
    uses_kept: bool,
}

fn convert_with(
    graph: &Graph,
    nodes: &[Node],
    classes: &HashSet<Iri>,
    without_purpose: TypeWithoutPurpose,
    uses_kept: bool,
) -> Result<Conversion, String> {
    let mut plan = Plan::new(Source::new(graph, nodes, classes, uses_kept));
    plan.without_purpose = without_purpose;
    let vulnerabilities = plan.vulnerability_entries();
    let fields = plan.document(&vulnerabilities);
    let losses = returned::losses(&plan, &fields, &vulnerabilities);
    let output = Json::Object(fields).pretty(&[]);
    cdx::read(output.as_bytes())
        .map_err(|e| format!("bomsmith does not read the output of this conversion: {e}"))?;
    Ok(Conversion {
        output,
        losses,
        uses_kept,
    })
}

/// `classes` holds the IRI of each class of SPDX 3.
pub fn convert(
    graph: &Graph,
    classes: &HashSet<Iri>,
    without_purpose: TypeWithoutPurpose,
) -> Result<Conversion, String> {
    let nodes = in_order(graph);
    convert_with(graph, &nodes, classes, without_purpose, true)
        .or_else(|_| convert_with(graph, &nodes, classes, without_purpose, false))
}

pub(crate) fn document_of(graph: &Graph, classes: &HashSet<Iri>) -> Json {
    let nodes = in_order(graph);
    let plan = Plan::new(Source::new(graph, &nodes, classes, true));
    Json::Object(plan.document(&plan.vulnerability_entries()))
}

type Parts = Vec<(String, Json)>;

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
    pub(crate) fn names_after_reverse(
        &self,
        graph: &Graph,
        classes: &HashSet<Iri>,
        output: &Object,
    ) -> Names {
        let base = base_of_output("", output);
        if self.uses_kept && self.losses.base == base {
            return self.losses.names.clone();
        }
        let nodes = in_order(graph);
        let plan = Plan::new(Source::new(graph, &nodes, classes, true));
        let back = Input::new(output, base);
        let back_graph = reconvert(&back, None);
        names_in_back(&plan, &back, &back_graph, &plan.vulnerability_entries())
    }

    /// `bytes` is the document that `graph` comes from.
    pub fn reported_losses(
        &self,
        context: &Context,
        graph: &Graph,
        bytes: &[u8],
    ) -> Result<Vec<Json>, String> {
        let (unread, surrogates) = unread_input(context, graph, bytes)?;
        Ok(report::losses(graph, &self.losses, &unread, &surrogates))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bomsmith_fmt_spdx3 as spdx3;

    fn converted(nodes: &str) -> Result<Conversion, String> {
        let context = include_bytes!("../../../../spec-sources/spdx-context.jsonld");
        let document = format!(
            r#"{{"@graph":[
                {{"type":"CreationInfo","@id":"_:c","specVersion":"3.0.1","created":"2024-01-01T00:00:00Z","createdBy":["urn:a#a"]}},
                {{"type":"Person","spdxId":"urn:a#a","creationInfo":"_:c","name":"A"}},{nodes}]}}"#
        );
        let model = spdx3::Model::with_context(&json::parse(context)?)?;
        let graph = spdx3::read(&model.context, document.as_bytes())?;
        convert(&graph, &model.classes, TypeWithoutPurpose::default())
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
