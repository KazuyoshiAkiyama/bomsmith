use crate::cdx_to_spdx3::input;
use crate::spdx2_to_spdx3::identifiers::Identifiers;
use crate::spdx2_to_spdx3::loss_kind::LossKind;
use crate::spdx2_to_spdx3::{self, Place};
use crate::spdx3_to_spdx2::nodes::key;
use crate::spdx3_to_spdx2::unread::UnreadPart;
use crate::{spdx3_to_cdx, spdx3_to_spdx2};
use bomsmith_fmt_spdx2::document::Value;
use bomsmith_fmt_spdx2::tag_value;
use bomsmith_fmt_spdx3::Model;
use bomsmith_model::graph::{Graph, RDF_TYPE, Term};
use bomsmith_model::json::{self, Json, Object};
use bomsmith_model::vocabulary::iri;

use super::kinds::{
    Kind, LONE_SURROGATE, LostTriple, NODE_IRI, UNREAD_INPUT, UNSUPPORTED, reasons_of_graph,
    reasons_to_spdx3,
};
use super::written_form::{Names, labels_of};
use super::{Content, Conversion, Direction, Unread};

fn unread(kind: Kind, location: String, original: Json) -> Unread {
    Unread {
        kind: kind.name.to_owned(),
        location,
        original,
        detail: kind.meaning.to_owned(),
    }
}

fn document_id(graph: &Graph) -> String {
    let class = Term::Iri(iri("SpdxDocument"));
    let is_document = |node: &&Term| {
        let classes = graph.nodes.get(node).and_then(|node| node.get(RDF_TYPE));
        classes.is_some_and(|classes| classes.iter().any(|one| *one == class))
    };
    let document = graph.subjects_in_insertion_order.iter().find(is_document);
    document.map_or(String::new(), |node| key(node).into_owned())
}

pub fn from_spdx2<'a>(
    input: &spdx2_to_spdx3::unread::Input,
    is_tag_value: bool,
    bytes: &'a [u8],
    conversion: &spdx2_to_spdx3::Conversion,
    output: &'a str,
) -> Result<Conversion<'a>, String> {
    let document = &input.document;
    let json = if is_tag_value {
        document.to_json()
    } else {
        json::parse_sbom(bytes)?
    };
    let losses: Vec<_> = conversion.losses.iter().chain(&input.losses).collect();
    let text = String::from_utf8_lossy(bytes);
    let lines = tag_value::lines_of(&text);
    let of_loss = |loss: &&spdx2_to_spdx3::Loss| {
        let (location, original) = match &*loss.place {
            Place::InputLine(line) => {
                let text = tag_value::text_from_line(&lines, *line);
                (format!("line {line}"), Json::Text(text))
            }
            Place::InputPath(path) if loss.kind == LossKind::LoneSurrogate => {
                let value = json::parse(loss.detail.as_bytes());
                (path.clone(), value.unwrap_or(Json::Null))
            }
            Place::Input => (String::new(), Json::Text(loss.detail.clone())),
            _ => return None,
        };
        Some(unread(loss.kind.into(), location, original))
    };
    Ok(Conversion {
        direction: Direction::Spdx2ToSpdx3,
        serialization: if is_tag_value { "tag-value" } else { "JSON" },
        input: bytes,
        input_id: document.namespace.clone(),
        output,
        output_id: Identifiers::new(document).document,
        known_names: Names::new(),
        reasons: reasons_to_spdx3(&json, &losses),
        unread: losses.iter().filter_map(of_loss).collect(),
        content: Content::Json(json),
        labels_of_input: Names::new(),
    })
}

fn names_after_spdx2(conversion: &spdx3_to_spdx2::Conversion) -> Names {
    let ids = Identifiers::new(&conversion.document);
    let elements = conversion.ids.iter();
    let elements = elements.map(|(node, id)| (node.clone(), Term::Iri(ids.iri(id).into())));
    let document = Term::Iri(ids.document.as_str().into());
    elements
        .chain([(conversion.document_node.clone(), document)])
        .collect()
}

pub fn to_spdx2<'a>(
    input: Graph,
    bytes: &'a [u8],
    conversion: &spdx3_to_spdx2::Conversion,
    unread_parts: Vec<UnreadPart>,
    output: &'a str,
) -> Conversion<'a> {
    let lost = conversion.losses.iter().map(|loss| {
        let mut detail = loss.kind.meaning().to_owned();
        if !loss.detail.is_empty() {
            detail.push_str(&format!(" Detail: {}.", loss.detail));
        }
        LostTriple {
            node: loss.unplaced.as_ref().unwrap_or(&loss.node).clone(),
            property: loss.property.clone(),
            kind: loss.kind.into(),
            detail,
        }
    });
    let labels = labels_of(&input);
    let reasons = reasons_of_graph(&input, &labels, lost.collect());
    let unread_parts = unread_parts.into_iter();
    Conversion {
        direction: Direction::Spdx3ToSpdx2,
        serialization: "JSON-LD",
        input: bytes,
        input_id: document_id(&input),
        output,
        output_id: conversion.document.namespace.clone(),
        known_names: names_after_spdx2(conversion),
        reasons,
        unread: unread_parts
            .map(|part| unread(part.kind.into(), part.pointer, part.value))
            .collect(),
        content: Content::Graph(input),
        labels_of_input: labels,
    }
}

fn serial_number(fields: &Object) -> String {
    input::text(fields, "serialNumber")
        .unwrap_or_default()
        .to_owned()
}

pub fn from_cyclonedx<'a>(
    input: bomsmith_fmt_cdx::Input,
    bytes: &'a [u8],
    graph: &Graph,
    output: &'a str,
) -> Conversion<'a> {
    let surrogates = input.lone_surrogates.into_iter();
    Conversion {
        direction: Direction::CycloneDxToSpdx3,
        serialization: "JSON",
        input: bytes,
        input_id: serial_number(&input.fields),
        output,
        output_id: document_id(graph),
        known_names: Names::new(),
        reasons: Vec::new(),
        unread: surrogates
            .map(|(pointer, value)| unread(LONE_SURROGATE, pointer, value))
            .collect(),
        content: Content::Json(Json::Object(input.fields)),
        labels_of_input: Names::new(),
    }
}

pub fn to_cyclonedx<'a>(
    model: &Model,
    input: Graph,
    bytes: &'a [u8],
    conversion: &'a spdx3_to_cdx::Conversion,
) -> Result<Conversion<'a>, String> {
    let output = &conversion.output;
    let Json::Object(fields) = json::parse(output.as_bytes())? else {
        return Err("not an object".to_owned());
    };
    let lost = |node: &Term, property: Option<_>, kind: Kind| LostTriple {
        node: node.clone(),
        property,
        kind,
        detail: kind.meaning.to_owned(),
    };
    let triples = conversion.losses.triples.iter();
    let triples = triples.map(|(node, p, _)| lost(node, Some(p.clone()), UNSUPPORTED));
    let iris = conversion.losses.iris.iter();
    let iris = iris.map(|(iri, _)| lost(&Term::Iri(iri.as_str().into()), None, NODE_IRI));
    let labels = labels_of(&input);
    let reasons = reasons_of_graph(&input, &labels, triples.chain(iris).collect());
    let (parts, surrogates) = spdx3_to_cdx::unread_input(&model.context, &input, bytes)?;
    let parts = parts.into_iter();
    let parts = parts.map(|(pointer, value)| unread(UNREAD_INPUT, pointer, value));
    let surrogates = surrogates.into_iter();
    let surrogates = surrogates.map(|(pointer, value)| unread(LONE_SURROGATE, pointer, value));
    Ok(Conversion {
        direction: Direction::Spdx3ToCycloneDx,
        serialization: "JSON-LD",
        input: bytes,
        input_id: document_id(&input),
        output,
        output_id: serial_number(&fields),
        known_names: spdx3_to_cdx::names_after_reverse(&input, &model.classes, &fields),
        reasons,
        unread: parts.chain(surrogates).collect(),
        content: Content::Graph(input),
        labels_of_input: labels,
    })
}
