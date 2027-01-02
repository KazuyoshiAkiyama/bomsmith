//! The sections "Entries" and "Restoration" of `docs/loss-list.md`.

use std::collections::{HashMap, HashSet};

use super::both;
use super::canonical;
use super::facts::{self, Fact, Format, Place, SPDX2, Value, Written, facts};
use super::kinds::{OTHER_FORM, texts};
use crate::spdx2_to_spdx3::identifiers::{Actor, contributor_text};
use crate::spdx2_to_spdx3::loss_kind::LossKind;
use bomsmith_fmt_spdx2::document::{Relationship, Value as _};
use bomsmith_model::json::Json;

#[derive(Debug, Clone)]
pub(super) struct Entry<'a> {
    pub place: Place,
    pub original: Option<Written<'a>>,
    pub converted: Option<Written<'a>>,
    pub kind: String,
    pub detail: String,
}

impl<'a> Entry<'a> {
    fn action(&self) -> &'static str {
        match (&self.original, &self.converted) {
            (Some(_), Some(_)) => "rewritten",
            (None, Some(_)) => "synthesized",
            _ => "dropped",
        }
    }

    pub(crate) fn to_json(&self) -> Json {
        let location = Json::object([
            ("element", (&*self.place.element).into()),
            ("field", self.place.field().as_str().into()),
        ]);
        let mut entry = vec![
            ("kind", self.kind.as_str().into()),
            ("action", self.action().into()),
            ("location", location),
            ("detail", self.detail.as_str().into()),
        ];
        let values = [
            ("original", "originalElement", &self.original),
            ("converted", "convertedElement", &self.converted),
        ];
        for (key, element_key, written) in values {
            entry.extend(written.as_ref().map(|written| match &written.fact.value {
                Value::Element(id) => (element_key, (&**id).into()),
                Value::CanonicalText(_) => (key, written.json.clone()),
            }));
        }
        let entry = entry
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value));
        Json::Object(entry.collect())
    }

    pub(crate) fn from_json(json: &'a Json) -> Result<Entry<'a>, String> {
        let location = member(json, "location")?;
        let field = text(location, "field")?;
        if !field.starts_with('/') {
            return Err("the field of an entry is no JSON Pointer".to_owned());
        }
        let place = Place::from_field(text(location, "element")?, field);
        let written = |key: &str, element_key: &str| {
            let (value, json) = match (json.get(key), json.get(element_key)) {
                (Some(_), Some(_)) => {
                    return Err(format!("an entry has both {key} and {element_key}"));
                }
                (Some(json), None) => (Value::CanonicalText(canonical::text(json).into()), json),
                (None, Some(json)) => {
                    let id = json
                        .as_text()
                        .ok_or(format!("{element_key} is not a string"))?;
                    (Value::Element(id.into()), json)
                }
                (None, None) => return Ok(None),
            };
            let place = place.clone();
            let fact = Fact { place, value };
            Ok(Some(Written { fact, json }))
        };
        let entry = Entry {
            original: written("original", "originalElement")?,
            converted: written("converted", "convertedElement")?,
            kind: text(json, "kind")?.to_owned(),
            detail: text(json, "detail")?.to_owned(),
            place,
        };
        if entry.original.is_none() && entry.converted.is_none() {
            return Err("an entry has no value".to_owned());
        }
        if text(json, "action")? != entry.action() {
            return Err("the action of an entry does not agree with its values".to_owned());
        }
        Ok(entry)
    }
}

pub(super) fn member<'a>(json: &'a Json, key: &str) -> Result<&'a Json, String> {
    json.get(key).ok_or(format!("{key} is missing"))
}

pub(super) fn text<'a>(json: &'a Json, key: &str) -> Result<&'a str, String> {
    let value = member(json, key)?.as_text();
    value.ok_or(format!("{key} is not a string"))
}

fn fact_set<'f>(facts: impl IntoIterator<Item = &'f Written<'f>>) -> HashSet<&'f Fact> {
    facts.into_iter().map(|written| &written.fact).collect()
}

pub(super) struct Losses<'a> {
    pub converted_only: Vec<String>,
    pub entries: Vec<Entry<'a>>,
}

fn actor_as_spdx2_writes_it(text: &str) -> Option<Json> {
    Actor::from_text(text).map(|actor| actor.text().as_str().into())
}

fn value_as_spdx2_writes_its_actor(path: &str, json: &Json) -> Option<Json> {
    match path {
        "/creationInfo/creators" | "/supplier" | "/originator" => {
            actor_as_spdx2_writes_it(json.as_text()?)
        }
        "/fileContributors" => {
            let person = Actor::from_contributor(json.as_text()?);
            let text = contributor_text(&person.name, person.email.as_deref());
            Some(text.as_str().into())
        }
        "/annotations" => {
            let annotator = actor_as_spdx2_writes_it(json.get("annotator")?.as_text()?)?;
            let mut annotation = json.as_object()?.clone();
            annotation.insert("annotator".to_owned(), annotator);
            Some(Json::Object(annotation))
        }
        _ => None,
    }
}

pub(super) fn losses<'a>(
    format: &Format,
    input: &'a Json,
    back: &'a Json,
    explain: impl Fn(&HashSet<&str>, &Place, Option<&Json>, Option<&Json>) -> (String, String),
) -> Losses<'a> {
    let (of_input, of_back) = both(|| format.elements(input), || format.elements(back));
    let elements = of_input.intersection(&of_back).copied().collect();
    let (input, back) = both(
        || facts(format, &elements, input),
        || facts(format, &elements, back),
    );
    let (in_input, in_back) = both(|| fact_set(&input), || fact_set(&back));
    let lost = input.iter().filter(|w| !in_back.contains(&w.fact));
    let added = back.iter().filter(|w| !in_input.contains(&w.fact));
    let added: Vec<&Written> = added.collect();
    let returned_of_member = back.iter().flat_map(|w| texts(w.json)).collect();
    let returned_of_key = added.iter().flat_map(|w| texts(w.json)).collect();
    let of_key = added.iter().filter(|w| !w.fact.place.is_member);
    let of_key: HashMap<&Place, &Written> = of_key.map(|w| (&w.fact.place, *w)).collect();

    let is_in_other_form = |original: &Written| {
        let place = &original.fact.place;
        let written = value_as_spdx2_writes_its_actor(&place.path, original.json);
        written.filter(|_| *format == SPDX2).is_some_and(|json| {
            in_back.contains(&Fact {
                place: place.clone(),
                value: Value::CanonicalText(canonical::text(&json).into()),
            })
        })
    };
    let entry = |original: Option<&Written<'a>>, converted: Option<&Written<'a>>| {
        let place = &original.or(converted)?.fact.place;
        let returned = if place.is_member {
            &returned_of_member
        } else {
            &returned_of_key
        };
        let (original_json, converted_json) = (original.map(|w| w.json), converted.map(|w| w.json));
        let (kind, detail) = if original.is_some_and(is_in_other_form) {
            OTHER_FORM.name_and_meaning()
        } else {
            explain(returned, place, original_json, converted_json)
        };
        Some(Entry {
            place: place.clone(),
            original: original.cloned(),
            converted: converted.cloned(),
            kind,
            detail,
        })
    };
    let mut paired = HashSet::new();
    let mut entries: Vec<Entry> = lost
        .filter_map(|original| {
            let converted = of_key.get(&original.fact.place).copied();
            paired.extend(converted.map(|w| &w.fact));
            entry(Some(original), converted)
        })
        .collect();
    let unpaired = added.iter().filter(|w| !paired.contains(&w.fact));
    entries.extend(unpaired.filter_map(|converted| entry(None, Some(converted))));
    let mut converted_only: Vec<String> = of_back
        .difference(&elements)
        .map(|id| (*id).to_owned())
        .collect();
    converted_only.sort_unstable();
    Losses {
        converted_only,
        entries,
    }
}

fn without_document_ref(reference: &str) -> &str {
    match reference.split_once(':') {
        Some((document, id)) if document.starts_with("DocumentRef-") => id,
        _ => reference,
    }
}

fn relationships_of(back: &[Written]) -> HashSet<[String; 3]> {
    let relationships = back
        .iter()
        .filter(|w| &*w.fact.place.path == "/relationships");
    let relationships = relationships.filter_map(|w| Relationship::from_json(w.json).ok());
    relationships
        .map(|r| {
            let (from, kind, to) = match r.kind.as_str() {
                "DESCRIBED_BY" => (&r.related, "DESCRIBES", &r.element),
                "CONTAINED_BY" => (&r.related, "CONTAINS", &r.element),
                kind => (&r.element, kind, &r.related),
            };
            [from, kind, without_document_ref(to)].map(str::to_owned)
        })
        .collect()
}

fn relationship_of_field(entry: &Entry, member: &Json) -> Option<[String; 3]> {
    if entry.kind == LossKind::UnresolvedReference.name() {
        return None;
    }
    let (from, kind) = match &*entry.place.path {
        "/documentDescribes" => ("SPDXRef-DOCUMENT", "DESCRIBES"),
        "/hasFiles" => (&*entry.place.element, "CONTAINS"),
        _ => return None,
    };
    Some([from, kind, without_document_ref(member.as_text()?)].map(str::to_owned))
}

fn fitting(
    format: &Format,
    elements: &HashSet<&str>,
    back: &[Written],
    entries: &[Entry],
) -> Vec<bool> {
    type Group<'g> = (&'g Place, String);
    fn group<'g>(place: &'g Place, written: &Written) -> Group<'g> {
        let class = match written.json.get("type") {
            Some(class) if class.as_text() == Some("LifecycleScopedRelationship") => {
                Json::from("Relationship").to_string()
            }
            class => class.map(Json::to_string).unwrap_or_default(),
        };
        (place, class)
    }
    let has = fact_set(back);
    let members = entries.iter().filter(|entry| entry.place.is_member);
    let changed_groups: HashSet<Group> = members
        .filter_map(|entry| Some((entry, entry.converted.as_ref()?)))
        .filter(|(_, written)| !has.contains(&written.fact))
        .map(|(entry, written)| group(&entry.place, written))
        .collect();
    let is_in_changed_group = |entry: &Entry, written: &Written| {
        entry.place.is_member && changed_groups.contains(&group(&entry.place, written))
    };
    let is_shown = |entry: &Entry, written: &Written| {
        has.contains(&written.fact) && !is_in_changed_group(entry, written)
    };
    let shown = entries.iter().filter_map(|entry| {
        let converted = entry.converted.as_ref()?;
        is_shown(entry, converted).then_some(converted)
    });
    let shown = fact_set(shown);
    let mut holds_no_array: HashSet<Place> = HashSet::new();
    let mut is_filled: HashSet<Place> = HashSet::new();
    for place in back
        .iter()
        .filter(|w| !shown.contains(&w.fact))
        .map(|w| &w.fact.place)
    {
        for (end, _) in place.path.match_indices('/') {
            let path = place.path[..end].into();
            holds_no_array.insert(Place {
                path,
                ..place.of_key()
            });
        }
        if !place.is_member {
            holds_no_array.insert(place.clone());
        }
        is_filled.insert(place.of_key());
    }
    let is_added_again = |written: &Written| {
        let id = format.identifier(written.json);
        matches!(written.fact.value, Value::CanonicalText(_))
            && id.is_some_and(|id| elements.contains(id))
    };
    let relationships = (*format == SPDX2).then(|| relationships_of(back));
    let has_no_relationship = |entry: &Entry, written: &Written| {
        relationships.as_ref().is_some_and(|relationships| {
            relationship_of_field(entry, written.json)
                .is_some_and(|relationship| !relationships.contains(&relationship))
        })
    };
    let fits = |entry: &Entry| {
        if let Some(converted) = &entry.converted {
            return is_shown(entry, converted);
        }
        let is_refused = |w: &Written| {
            is_added_again(w) || is_in_changed_group(entry, w) || has_no_relationship(entry, w)
        };
        let place = entry.place.of_key();
        let is_taken =
            holds_no_array.contains(&place) || !entry.place.is_member && is_filled.contains(&place);
        !is_taken && !entry.original.as_ref().is_some_and(is_refused)
    };
    entries.iter().map(fits).collect()
}

pub(super) struct Restored<'l, 'a> {
    pub document: Json,
    pub not_applied: Vec<&'l Entry<'a>>,
}

pub(super) fn restore<'l, 'a>(
    format: &Format,
    losses: &'l Losses<'a>,
    is_output_unchanged: bool,
    back: &'a Json,
) -> Result<Restored<'l, 'a>, String> {
    let mut elements = format.elements(back);
    for id in &losses.converted_only {
        elements.remove(id.as_str());
    }
    let back = facts(format, &elements, back);
    let fits = if is_output_unchanged {
        vec![true; losses.entries.len()]
    } else {
        fitting(format, &elements, &back, &losses.entries)
    };
    let (applied, not_applied): (Vec<_>, Vec<_>) =
        losses.entries.iter().zip(fits).partition(|(_, fits)| *fits);
    let applied: Vec<&Entry> = applied.into_iter().map(|(entry, _)| entry).collect();
    let mut not_applied: Vec<&Entry> = not_applied.into_iter().map(|(entry, _)| entry).collect();

    let removed = fact_set(applied.iter().filter_map(|entry| entry.converted.as_ref()));
    let mut kept: Vec<Written> = back
        .iter()
        .filter(|w| !removed.contains(&w.fact))
        .cloned()
        .collect();
    kept.extend(applied.iter().filter_map(|entry| entry.original.clone()));
    let mut held = HashSet::new();
    let is_in_one_place = kept.iter().all(|written| match &written.fact.value {
        Value::Element(id) => held.insert(id.clone()),
        Value::CanonicalText(_) => true,
    });
    if !is_in_one_place {
        return Err("the loss list puts one element in two places".to_owned());
    }
    let document = facts::document(kept)?;
    let of_document = facts(format, &elements, &document);
    let in_document = fact_set(&of_document);
    not_applied.extend(applied.into_iter().filter(|entry| {
        let original = entry.original.as_ref();
        original.is_some_and(|w| !in_document.contains(&w.fact))
    }));
    Ok(Restored {
        document,
        not_applied,
    })
}
