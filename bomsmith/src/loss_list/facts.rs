//! The section "Facts" of `docs/loss-list.md`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

use super::canonical;
use crate::json::{Json, LOSS_LIST_DEPTH, pointer_key};

pub(super) struct Format {
    pub name: &'static str,
    pub version: &'static str,
    identifier_keys: &'static [&'static str],
    /// In CycloneDX, an empty `dependsOn` is a dependency on nothing.
    is_empty_array_absent: bool,
}

pub(super) const SPDX2: Format = Format {
    name: "SPDX",
    version: "2.3",
    identifier_keys: &["SPDXID", "licenseId"],
    is_empty_array_absent: true,
};
pub(super) const SPDX3: Format = Format {
    name: "SPDX",
    version: "3.0.1",
    identifier_keys: &["spdxId", "@id"],
    is_empty_array_absent: true,
};
pub(super) const CYCLONEDX: Format = Format {
    name: "CycloneDX",
    version: "1.6",
    identifier_keys: &["bom-ref"],
    is_empty_array_absent: false,
};

/// The name of the document itself.
pub(super) const DOCUMENT: &str = "";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct Place {
    pub element: Rc<str>,
    /// A JSON pointer from the element.
    pub path: Rc<str>,
    pub is_member: bool,
}

pub(super) fn keys_of(path: &str) -> Vec<String> {
    let keys = path.split('/').skip(1);
    keys.map(|key| key.replace("~1", "/").replace("~0", "~"))
        .collect()
}

impl Place {
    pub fn keys(&self) -> Vec<String> {
        keys_of(&self.path)
    }

    pub fn of_key(&self) -> Place {
        Place {
            is_member: false,
            ..self.clone()
        }
    }

    /// The `field` of an entry.
    pub fn field(&self) -> String {
        if self.is_member {
            return format!("{}/-", self.path);
        }
        match self.path.strip_suffix("/-") {
            Some(above) => format!("{above}/~2"),
            None => self.path.to_string(),
        }
    }

    pub fn from_field(element: &str, field: &str) -> Place {
        let (above, last) = field.rsplit_once('/').unwrap_or(("", ""));
        let normal =
            |path: &str| -> String { keys_of(path).iter().map(|key| below("", key)).collect() };
        let (path, is_member) = match last {
            "-" => (normal(above), true),
            "~2" => (format!("{}/-", normal(above)), false),
            _ => (normal(field), false),
        };
        Place {
            element: element.into(),
            path: path.into(),
            is_member,
        }
    }
}

fn below(path: &str, key: &str) -> String {
    format!("{path}/{}", pointer_key(key))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum Value {
    CanonicalText(Rc<str>),
    Element(Rc<str>),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct Fact {
    pub place: Place,
    pub value: Value,
}

#[derive(Debug, Clone)]
pub(super) struct Written<'a> {
    pub fact: Fact,
    pub json: &'a Json,
}

fn without_empty_arrays(json: Json) -> Json {
    match json {
        Json::Array(items) => Json::Array(items.into_iter().map(without_empty_arrays).collect()),
        Json::Object(object) => {
            let fields = object.into_iter();
            let fields = fields.map(|(key, value)| (key, without_empty_arrays(value)));
            Json::Object(
                fields
                    .filter(|(_, value)| value.as_array().is_none_or(|items| !items.is_empty()))
                    .collect(),
            )
        }
        other => other,
    }
}

fn collect_identifiers<'a>(format: &Format, json: &'a Json, count: &mut HashMap<&'a str, usize>) {
    match json {
        Json::Array(items) => items
            .iter()
            .for_each(|item| collect_identifiers(format, item, count)),
        Json::Object(object) => {
            if let Some(id) = format.identifier(json) {
                *count.entry(id).or_default() += 1;
            }
            object
                .values()
                .for_each(|value| collect_identifiers(format, value, count));
        }
        _ => {}
    }
}

impl Format {
    pub fn normal(&self, json: Json) -> Json {
        if self.is_empty_array_absent {
            without_empty_arrays(json)
        } else {
            json
        }
    }

    pub fn identifier<'a>(&self, json: &'a Json) -> Option<&'a str> {
        let keys = self.identifier_keys.iter();
        keys.filter_map(|key| json.get(key)?.as_text()).next()
    }

    /// The identifiers that name one object each.
    pub fn elements<'a>(&self, json: &'a Json) -> HashSet<&'a str> {
        let mut count = HashMap::new();
        collect_identifiers(self, json, &mut count);
        count.remove(DOCUMENT);
        let once = count.into_iter().filter(|(_, count)| *count == 1);
        once.map(|(id, _)| id).collect()
    }
}

struct Facts<'a, 'e> {
    format: &'e Format,
    elements: &'e HashSet<&'e str>,
    found: Vec<Written<'a>>,
}

impl<'a> Facts<'a, '_> {
    fn whole(&mut self, place: Place, json: &'a Json) {
        let value = Value::CanonicalText(canonical::text(json).into());
        let fact = Fact { place, value };
        self.found.push(Written { fact, json });
    }

    fn at(&mut self, place: Place, json: &'a Json) {
        let id = self.format.identifier(json);
        if let Some(id) = id.filter(|id| self.elements.contains(id)) {
            let element: Rc<str> = id.into();
            let value = Value::Element(element.clone());
            let fact = Fact { place, value };
            self.found.push(Written { fact, json });
            self.fields(&element, "", json);
            return;
        }
        match json {
            _ if place.is_member => self.whole(place, json),
            Json::Array(items) if !items.is_empty() => {
                let place = Place {
                    is_member: true,
                    ..place
                };
                items.iter().for_each(|item| self.at(place.clone(), item));
            }
            Json::Object(object) if !object.is_empty() => {
                self.fields(&place.element, &place.path, json);
            }
            _ => self.whole(place, json),
        }
    }

    fn fields(&mut self, element: &Rc<str>, path: &str, json: &'a Json) {
        for (key, value) in json.as_object().into_iter().flatten() {
            let place = Place {
                element: element.clone(),
                path: below(path, key).into(),
                is_member: false,
            };
            self.at(place, value);
        }
    }
}

pub(super) fn facts<'a>(
    format: &Format,
    elements: &HashSet<&str>,
    json: &'a Json,
) -> Vec<Written<'a>> {
    let mut facts = Facts {
        format,
        elements,
        found: Vec::new(),
    };
    facts.fields(&DOCUMENT.into(), "", json);
    facts.found
}

type Row<'r, 'a> = (&'r [String], &'r Written<'a>);

struct Builder<'a> {
    of_element: HashMap<Rc<str>, Vec<Written<'a>>>,
}

impl<'a> Builder<'a> {
    fn element(&mut self, id: &str, level: usize) -> Result<Json, String> {
        let written = self.of_element.remove(id).unwrap_or_default();
        let paths: Vec<Vec<String>> = written.iter().map(|w| w.fact.place.keys()).collect();
        let rows = paths.iter().map(Vec::as_slice).zip(&written).collect();
        self.object(rows, level)
    }

    fn value(&mut self, written: &Written<'a>, level: usize) -> Result<Json, String> {
        match &written.fact.value {
            Value::Element(id) => self.element(id, level),
            Value::CanonicalText(_) => Ok(written.json.clone()),
        }
    }

    fn object(&mut self, rows: Vec<Row<'_, 'a>>, level: usize) -> Result<Json, String> {
        if level > LOSS_LIST_DEPTH {
            return Err(format!(
                "the restored document has more than {LOSS_LIST_DEPTH} levels"
            ));
        }
        let mut by_key: BTreeMap<&str, Vec<Row<'_, 'a>>> = BTreeMap::new();
        for (path, written) in rows {
            if let [key, rest @ ..] = path {
                by_key.entry(key).or_default().push((rest, written));
            }
        }
        let mut object = BTreeMap::new();
        for (key, rows) in by_key {
            let (ends, inner): (Vec<_>, Vec<_>) =
                rows.into_iter().partition(|(path, _)| path.is_empty());
            let value = match ends[..] {
                [] => self.object(inner, level + 1)?,
                [(_, first), ..] if first.fact.place.is_member => {
                    let items = ends.iter().map(|(_, w)| self.value(w, level + 2));
                    Json::Array(items.collect::<Result<_, _>>()?)
                }
                [(_, first), ..] => self.value(first, level + 1)?,
            };
            object.insert(key.to_owned(), value);
        }
        Ok(Json::Object(object))
    }
}

/// The document that `facts` came from.
pub(super) fn document(facts: Vec<Written>) -> Result<Json, String> {
    let mut of_element: HashMap<Rc<str>, Vec<Written>> = HashMap::new();
    for written in facts {
        let element = written.fact.place.element.clone();
        of_element.entry(element).or_default().push(written);
    }
    Builder { of_element }.element(DOCUMENT, 1)
}
