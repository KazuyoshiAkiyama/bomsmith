use std::collections::HashSet;

use crate::graph::{Graph, Term};
use crate::json::{self, Json, pointer_key};
use crate::spdx3::{CONTEXT_URL, Context};

use super::Conversion;
use super::loss_kind::LossKind;
use super::read::Loss;

struct Unread<'a> {
    context: &'a Context,
    terms: HashSet<&'a Term>,
    parts: Vec<(String, &'a Json)>,
}

impl<'a> Unread<'a> {
    fn value(&mut self, path: &str, value: &'a Json) {
        match value {
            Json::Array(items) => {
                items
                    .iter()
                    .enumerate()
                    .for_each(|(i, item)| self.node(&format!("{path}/{i}"), item, true));
            }
            value => self.node(path, value, true),
        }
    }

    fn node(&mut self, path: &str, node: &'a Json, is_value: bool) {
        let Some(object) = node.as_object() else {
            return;
        };
        let is_id = |key: &str| key == "spdxId" || key == "@id";
        let fields: Vec<_> = object
            .iter()
            .filter(|(_, value)| value.as_array().is_none_or(|items| !items.is_empty()))
            .collect();
        let id = ["spdxId", "@id"]
            .into_iter()
            .find_map(|key| object.get(key).filter(|value| value.as_text().is_some()));
        let has_only_id = !is_value && fields.iter().all(|(key, _)| is_id(key));
        for (key, value) in fields {
            let path = format!("{path}/{}", pointer_key(key));
            if is_id(key) {
                let is_named = value
                    .as_text()
                    .is_some_and(|text| self.terms.contains(&self.context.node(text)));
                if id != Some(value) || (has_only_id && !is_named) {
                    self.parts.push((path, value));
                }
            } else if key == "type" || key == "@type" {
                match value {
                    Json::Text(_) => {}
                    Json::Array(items) => {
                        let others = items
                            .iter()
                            .enumerate()
                            .filter(|(_, item)| item.as_text().is_none());
                        self.parts
                            .extend(others.map(|(i, item)| (format!("{path}/{i}"), item)));
                    }
                    value => self.parts.push((path, value)),
                }
            } else {
                self.value(&path, value);
            }
        }
    }

    fn document(&mut self, json: &'a Json) {
        for (key, value) in json.as_object().into_iter().flatten() {
            let path = format!("/{}", pointer_key(key));
            let items = value.as_array().unwrap_or(std::slice::from_ref(value));
            if key == "@graph" {
                items
                    .iter()
                    .enumerate()
                    .for_each(|(i, node)| self.node(&format!("{path}/{i}"), node, false));
            } else if key == "@context" {
                let others = items
                    .iter()
                    .enumerate()
                    .filter(|(_, item)| item.as_text() != Some(CONTEXT_URL));
                self.parts.extend(others.map(|(i, item)| {
                    (
                        if value.as_array().is_some() {
                            format!("{path}/{i}")
                        } else {
                            path.clone()
                        },
                        item,
                    )
                }));
            } else if !items.is_empty() {
                self.parts.push((path, value));
            }
        }
    }
}

/// The JSON pointer and the value of each part of an SPDX 3 document that the graph lacks.
pub(crate) fn unread_parts<'a>(
    context: &'a Context,
    graph: &'a Graph,
    json: &'a Json,
) -> Vec<(String, &'a Json)> {
    let objects = graph
        .objects()
        .map(|(_, object)| object)
        .filter(|object| !matches!(object, Term::Literal { .. }));
    let mut unread = Unread {
        context,
        terms: graph.nodes.keys().chain(objects).collect(),
        parts: Vec::new(),
    };
    unread.document(json);
    unread.parts
}

pub fn lose_unread(
    conversion: &mut Conversion,
    context: &Context,
    graph: &Graph,
    bytes: &[u8],
) -> Result<(), String> {
    let json = json::parse_sbom(bytes)?;
    let mut lose = |kind, path: &str, value: &Json| {
        conversion.losses.push(Loss {
            kind,
            node: conversion.document_node.clone(),
            detail: format!("{path} {value}"),
            property: None,
            is_moved_to_document: false,
        });
    };
    unread_parts(context, graph, &json)
        .iter()
        .for_each(|(path, value)| lose(LossKind::UnreadInput, path, value));
    let surrogates = json::lone_surrogates(&String::from_utf8_lossy(bytes), &json);
    surrogates
        .iter()
        .for_each(|(path, value)| lose(LossKind::LoneSurrogate, path, value));
    Ok(())
}
