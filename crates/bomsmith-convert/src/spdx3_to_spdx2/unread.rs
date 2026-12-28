use std::cell::LazyCell;
use std::collections::HashSet;
use std::fmt::Write;

use bomsmith_fmt_spdx3::{CONTEXT_URL, Context};
use bomsmith_model::graph::{Graph, Term};
use bomsmith_model::json::{self, Json, pointer_key};

use super::Conversion;
use super::loss_kind::LossKind;
use super::read::Loss;

struct Unread<'a, F> {
    context: &'a Context,
    terms: LazyCell<HashSet<&'a Term>, F>,
    parts: Vec<(String, &'a Json)>,
}

impl<'a, F: FnOnce() -> HashSet<&'a Term>> Unread<'a, F> {
    /// `path` is one buffer for all nodes, because most parts are read and keep no path.
    fn value(&mut self, path: &mut String, value: &'a Json) {
        match value {
            Json::Array(items) => {
                let end = path.len();
                for (i, item) in items.iter().enumerate() {
                    let _ = write!(path, "/{i}");
                    self.node(path, item, true);
                    path.truncate(end);
                }
            }
            value => self.node(path, value, true),
        }
    }

    fn node(&mut self, path: &mut String, node: &'a Json, is_value: bool) {
        let Some(object) = node.as_object() else {
            return;
        };
        let is_id = |key: &str| key == "spdxId" || key == "@id";
        let fields = object
            .iter()
            .filter(|(_, value)| value.as_array().is_none_or(|items| !items.is_empty()));
        let id = ["spdxId", "@id"]
            .into_iter()
            .find_map(|key| object.get(key).filter(|value| value.as_text().is_some()));
        let has_only_id = !is_value && fields.clone().all(|(key, _)| is_id(key));
        for (key, value) in fields {
            let end = path.len();
            let _ = write!(path, "/{}", pointer_key(key));
            if is_id(key) {
                let is_named = || {
                    value
                        .as_text()
                        .is_some_and(|text| self.terms.contains(&self.context.node(text)))
                };
                if id != Some(value) || (has_only_id && !is_named()) {
                    self.parts.push((path.clone(), value));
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
                    value => self.parts.push((path.clone(), value)),
                }
            } else {
                self.value(path, value);
            }
            path.truncate(end);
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
                    .for_each(|(i, node)| self.node(&mut format!("{path}/{i}"), node, false));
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
        terms: LazyCell::new(|| graph.nodes.keys().chain(objects).collect()),
        parts: Vec::new(),
    };
    unread.document(json);
    unread.parts
}

pub struct UnreadPart {
    pub(crate) kind: LossKind,
    pub(crate) pointer: String,
    pub(crate) value: Json,
}

pub fn lose_unread(
    conversion: &mut Conversion,
    context: &Context,
    graph: &Graph,
    bytes: &[u8],
) -> Result<Vec<UnreadPart>, String> {
    let json = json::parse_sbom(bytes)?;
    let part = |kind| {
        move |(pointer, value)| UnreadPart {
            kind,
            pointer,
            value,
        }
    };
    let unread = unread_parts(context, graph, &json).into_iter();
    let unread = unread.map(|(pointer, value)| (pointer, value.clone()));
    let surrogates = json::lone_surrogates(&String::from_utf8_lossy(bytes), &json);
    let parts: Vec<UnreadPart> = unread
        .map(part(LossKind::UnreadInput))
        .chain(surrogates.into_iter().map(part(LossKind::LoneSurrogate)))
        .collect();
    conversion.losses.extend(parts.iter().map(|part| Loss {
        kind: part.kind,
        node: conversion.document_node.clone(),
        detail: format!("{} {}", part.pointer, part.value),
        property: None,
        unplaced: None,
        is_reported_with_creation_info: false,
    }));
    Ok(parts)
}
