//! Converts SPDX 3.0.1 to CycloneDX by section 5 of `docs/mapping/spdx3-cdx16.md`.
//!
//! The conversion converts its output back to SPDX 3. A triple of the input that does not come back is a loss.

mod read;
mod report;
mod returned;
mod rules;

use std::collections::HashSet;

use crate::cdx;
use crate::graph::{Graph, Iri};
use crate::json::{self, Json};
use crate::spdx3::Context;
use crate::spdx3_to_spdx2::nodes::{Node, in_order};
use crate::spdx3_to_spdx2::unread::unread_parts;
use read::{Plan, Source};
use returned::Losses;

pub struct Conversion {
    /// The text of the CycloneDX document.
    pub output: String,
    losses: Losses,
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

impl Conversion {
    /// `bytes` is the document that `graph` comes from.
    pub fn report(&self, context: &Context, graph: &Graph, bytes: &[u8]) -> Result<Json, String> {
        let json = json::parse_sbom(bytes)?;
        let surrogates = json::lone_surrogates(&String::from_utf8_lossy(bytes), &json);
        let unread = unread_parts(context, graph, &json);
        Ok(report::report(graph, &self.losses, &unread, &surrogates))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spdx3;

    fn converted(nodes: &str) -> Result<Conversion, String> {
        let context = include_bytes!("../../../spec-sources/spdx-context.jsonld");
        let model = include_bytes!("../../../formal/Bomsmith/Generated/model.json");
        let document = format!(
            r#"{{"@graph":[
                {{"type":"CreationInfo","@id":"_:c","specVersion":"3.0.1","created":"2024-01-01T00:00:00Z","createdBy":["urn:a#a"]}},
                {{"type":"Person","spdxId":"urn:a#a","creationInfo":"_:c","name":"A"}},{nodes}]}}"#
        );
        let context = spdx3::Context::from_json(&json::parse(context)?)?;
        let graph = spdx3::read(&context, document.as_bytes())?;
        let classes = spdx3::classes(&json::parse(model)?);
        convert(&graph, &classes)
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
