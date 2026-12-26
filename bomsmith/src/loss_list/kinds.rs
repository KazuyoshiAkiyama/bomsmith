//! The section "Kinds" of `docs/loss-list.md`: which rule explains an entry.

use std::collections::{HashMap, HashSet};

use super::Direction;
use super::facts::{DOCUMENT, Format, Place, keys_of};
use super::written_form::{content_labels, properties_of};
use crate::graph::{Graph, Iri, Term};
use crate::json::{DEPTH, Json};
use crate::spdx3_to_spdx2::nodes::{is_blank, key};
use crate::vocabulary::{iri, short};
use crate::{spdx2_to_spdx3, spdx3_to_spdx2};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Kind {
    pub name: &'static str,
    pub meaning: &'static str,
}

pub(super) const OTHER_FORM: Kind = Kind {
    name: "other-form",
    meaning: "The reverse conversion writes this value in another place or in another form.",
};
const OTHER_VALUE: Kind = Kind {
    name: "other-value",
    meaning: "The output does not hold this value, and the reverse conversion writes another one.",
};
const NOT_RETURNED: Kind = Kind {
    name: "not-returned",
    meaning: "The reverse conversion writes no text of this value.",
};
const SYNTHESIZED: Kind = Kind {
    name: "synthesized",
    meaning: "The input does not have this value. The conversion or the reverse conversion adds it.",
};
pub(super) const UNSUPPORTED: Kind = Kind {
    name: "unsupported",
    meaning: "CycloneDX 1.6 has no place for this value.",
};
pub(super) const NODE_IRI: Kind = Kind {
    name: "node-iri",
    meaning: "The element has another IRI after the reverse conversion.",
};
pub(super) const UNREAD_INPUT: Kind = Kind {
    name: "unread-input",
    meaning: "The conversion does not read this part of the input.",
};
pub(super) const LONE_SURROGATE: Kind = Kind {
    name: "lone-surrogate",
    meaning: spdx3_to_spdx2::loss_kind::LossKind::LoneSurrogate.meaning(),
};

impl From<spdx2_to_spdx3::loss_kind::LossKind> for Kind {
    fn from(kind: spdx2_to_spdx3::loss_kind::LossKind) -> Kind {
        Kind {
            name: kind.name(),
            meaning: kind.meaning(),
        }
    }
}

impl From<spdx3_to_spdx2::loss_kind::LossKind> for Kind {
    fn from(kind: spdx3_to_spdx2::loss_kind::LossKind) -> Kind {
        Kind {
            name: kind.name(),
            meaning: kind.meaning(),
        }
    }
}

impl Direction {
    #[cfg(test)]
    pub(super) fn kinds(self) -> Vec<Kind> {
        let of_rules: Vec<Kind> = match self {
            Direction::Spdx2ToSpdx3 => {
                let kinds = spdx2_to_spdx3::loss_kind::LossKind::ALL.iter();
                kinds.map(|kind| (*kind).into()).collect()
            }
            Direction::Spdx3ToSpdx2 => spdx3_to_spdx2::loss_kind::LossKind::ALL
                .map(Kind::from)
                .into(),
            Direction::CycloneDxToSpdx3 => vec![LONE_SURROGATE],
            Direction::Spdx3ToCycloneDx => {
                vec![UNSUPPORTED, NODE_IRI, UNREAD_INPUT, LONE_SURROGATE]
            }
        };
        let of_comparison = [OTHER_FORM, OTHER_VALUE, NOT_RETURNED, SYNTHESIZED];
        of_rules.into_iter().chain(of_comparison).collect()
    }
}

/// A loss that a rule of the conversion declares.
pub(super) struct Reason {
    pub element: String,
    /// The last key of the place. It is empty for the whole element.
    pub field: String,
    pub kind: &'static str,
    pub detail: String,
    /// The lost values, when the rule says which ones they are.
    pub values: Vec<String>,
}

pub(super) fn texts(json: &Json) -> Vec<&str> {
    match json {
        Json::Text(text) => vec![text],
        Json::Array(items) => items.iter().flat_map(texts).collect(),
        Json::Object(object) => object.values().flat_map(texts).collect(),
        _ => Vec::new(),
    }
}

#[derive(PartialEq, Eq, Hash)]
struct Subject<'r> {
    element: Option<&'r str>,
    field: Option<&'r str>,
    value: Option<&'r str>,
}

pub(super) struct Reasons<'r>(HashMap<Subject<'r>, &'r Reason>);

impl<'r> Reasons<'r> {
    pub fn new(reasons: &'r [Reason]) -> Reasons<'r> {
        let mut by_subject = HashMap::new();
        for reason in reasons {
            let (element, field) = (reason.element.as_str(), reason.field.as_str());
            let values = reason.values.iter().map(|value| Some(value.as_str()));
            let of_field = values.chain([None]).map(|value| Subject {
                element: Some(element),
                field: Some(field),
                value,
            });
            let others = [(Some(element), None), (None, Some(field))];
            let others = others.map(|(element, field)| Subject {
                element,
                field,
                value: None,
            });
            for subject in of_field.chain(others) {
                by_subject.entry(subject).or_insert(reason);
            }
        }
        Reasons(by_subject)
    }

    fn get(
        &self,
        element: Option<&str>,
        field: Option<&str>,
        value: Option<&str>,
    ) -> Option<&'r Reason> {
        let subject = Subject {
            element,
            field,
            value,
        };
        self.0.get(&subject).copied()
    }

    fn of_element(&self, id: &str) -> Option<&'r Reason> {
        self.get(Some(id), Some(""), None)
            .or_else(|| self.get(Some(id), None, None))
    }

    fn find(&self, format: &Format, place: &Place, original: &Json) -> Option<&'r Reason> {
        let element = Some(&*place.element);
        let keys = place.keys();
        let of_value = || {
            let texts = texts(original);
            keys.iter().find_map(|key| {
                texts
                    .iter()
                    .find_map(|text| self.get(element, Some(key), Some(text)))
            })
        };
        let named = original.as_text().filter(|text| !text.is_empty());
        format
            .identifier(original)
            .and_then(|id| self.of_element(id))
            .or_else(of_value)
            .or_else(|| {
                keys.iter()
                    .find_map(|key| self.get(element, Some(key), None))
            })
            .or_else(|| named.and_then(|id| self.of_element(id)))
            .or_else(|| self.get(element, Some(""), None))
            .or_else(|| {
                keys.iter()
                    .rev()
                    .find_map(|key| self.get(None, Some(key), None))
            })
    }

    /// `returned` has each text of the reconverted document.
    pub fn explain(
        &self,
        format: &Format,
        returned: &HashSet<&str>,
        place: &Place,
        original: Option<&Json>,
        converted: Option<&Json>,
    ) -> (String, String) {
        let of_kind = |kind: Kind| (kind.name.to_owned(), kind.meaning.to_owned());
        let Some(original) = original else {
            return of_kind(SYNTHESIZED);
        };
        if let Some(reason) = self.find(format, place, original) {
            return (reason.kind.to_owned(), reason.detail.clone());
        }
        let is_held_by_output =
            *place.element == *DOCUMENT && matches!(&*place.path, "/dataLicense" | "/specVersion");
        let texts = texts(original);
        let is_gone = |text: &&str| text.is_empty() || !returned.contains(text);
        of_kind(if is_held_by_output && !place.is_member {
            OTHER_FORM
        } else if converted.is_some() {
            OTHER_VALUE
        } else if !texts.is_empty() && texts.iter().all(is_gone) {
            NOT_RETURNED
        } else {
            OTHER_FORM
        })
    }
}

/// The element at a JSON pointer, and the keys from the element to the place.
fn element_at(format: &Format, input: &Json, pointer: &str) -> (String, Vec<String>) {
    let elements = format.elements(input);
    let (mut element, mut keys) = (DOCUMENT.to_owned(), Vec::new());
    let mut json = input;
    for key in keys_of(pointer) {
        if let Some(id) = format.identifier(json).filter(|id| elements.contains(id)) {
            element = id.to_owned();
            keys.clear();
        }
        let next = match json {
            Json::Array(items) => key.parse().ok().and_then(|i: usize| items.get(i)),
            _ => {
                keys.push(key.clone());
                json.get(&key)
            }
        };
        json = next.unwrap_or(&Json::Null);
    }
    (element, keys)
}

pub(super) fn reasons_to_spdx3(input: &Json, losses: &[&spdx2_to_spdx3::Loss]) -> Vec<Reason> {
    use spdx2_to_spdx3::{Owner, Place};
    let format = Direction::Spdx2ToSpdx3.source();
    let mut reasons = Vec::new();
    for loss in losses {
        let kind = Kind::from(loss.kind);
        let reason = |element: &str, field: &str, values: Vec<String>| Reason {
            element: element.to_owned(),
            field: field.to_owned(),
            kind: kind.name,
            detail: kind.meaning.to_owned(),
            values,
        };
        let of_detail = || {
            let parts = loss.detail.split(", ");
            let parts = parts.flat_map(|part| std::iter::once(part).chain(part.split(' ')));
            let values = std::iter::once(loss.detail.as_str()).chain(parts);
            values.map(str::to_owned).collect()
        };
        match &*loss.place {
            Place::Field { owner, id, key } => {
                let element = if *owner == Owner::Document {
                    DOCUMENT
                } else {
                    id
                };
                let field = key.rsplit('/').next().unwrap_or(key);
                reasons.push(reason(element, field, of_detail()));
            }
            Place::Relationship(_) => {
                reasons.push(reason(DOCUMENT, "relationships", of_detail()));
            }
            Place::InputPath(path) => {
                let (element, keys) = element_at(format, input, path);
                let value = crate::json::parse(loss.detail.as_bytes()).unwrap_or(Json::Null);
                let values: Vec<String> = texts(&value).into_iter().map(str::to_owned).collect();
                reasons.extend(keys.iter().map(|key| reason(&element, key, values.clone())));
            }
            _ => {}
        }
    }
    reasons
}

/// A lost value of an SPDX 3 graph: all values of the property, or the whole node when there is no property.
pub(super) struct LostTriple {
    pub node: Term,
    pub property: Option<Iri>,
    pub kind: Kind,
    pub detail: String,
}

/// The reasons for the lost values, and for each blank node that a lost value holds.
pub(super) fn reasons_of_graph(input: &Graph, lost: Vec<LostTriple>) -> Vec<Reason> {
    let properties = properties_of(input, None);
    let labels = content_labels(&properties);
    let creation_info = iri("creationInfo");
    let mut reasons = Vec::new();
    let mut seen: HashSet<&Term> = HashSet::new();
    let mut rows = lost;
    for _ in 0..DEPTH {
        let mut parts = Vec::new();
        for row in &rows {
            let held = properties.get(&row.node).into_iter().flatten();
            let held = held.filter(|(property, object)| {
                is_blank(object)
                    && match &row.property {
                        Some(lost) => lost == *property,
                        None => **property != creation_info,
                    }
            });
            for (_, object) in held {
                if seen.insert(object) {
                    parts.push(LostTriple {
                        node: (*object).clone(),
                        property: None,
                        kind: row.kind,
                        detail: row.detail.clone(),
                    });
                }
            }
        }
        reasons.extend(rows.into_iter().map(|row| {
            Reason {
                element: key(labels.get(&row.node).unwrap_or(&row.node)).into_owned(),
                field: row
                    .property
                    .map_or(String::new(), |property| short(&property)),
                kind: row.kind.name,
                detail: row.detail,
                values: Vec::new(),
            }
        }));
        rows = parts;
        if rows.is_empty() {
            break;
        }
    }
    reasons
}
