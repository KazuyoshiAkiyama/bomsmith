use std::collections::BTreeMap;

use bomsmith_model::json::{self, Json};

use super::{CATEGORY, category};
use crate::elements::is_iri;

pub(super) const NOTE: &str = "--default-note";
pub(super) const SUMMARY: &str = "--revision-summary";
pub(super) const TRACKING_ID: &str = "--tracking-id";
pub(super) const FIELDS: [(&str, &[&str]); 6] = [
    ("--publisher-name", &["publisher", "name"]),
    ("--publisher-namespace", &["publisher", "namespace"]),
    ("--publisher-category", &["publisher", "category"]),
    ("--title", &["title"]),
    (TRACKING_ID, &["tracking", "id"]),
    ("--tracking-status", &["tracking", "status"]),
];
const PUBLISHERS: [&str; 6] = [
    "coordinator",
    "discoverer",
    "other",
    "translator",
    "user",
    "vendor",
];
const STATUSES: [&str; 3] = ["draft", "final", "interim"];

/// What the caller says about the new document, which the SBOM does not have.
#[derive(Default)]
pub struct CsafRequest {
    pub(super) values: BTreeMap<&'static str, String>,
    pub(super) notes: BTreeMap<String, String>,
    pub(super) previous: Option<Json>,
}

/// A value that CSAF requires and that neither the caller nor the input gives.
pub struct Question {
    pub option: &'static str,
    pub about: String,
    pub suggestion: Option<String>,
}

pub(super) fn at_path<'j>(json: &'j Json, path: &[&str]) -> Option<&'j Json> {
    let mut path = path.iter();
    path.try_fold(json, |json, field| json.get(field))
}

pub(super) fn text_at<'j>(json: &'j Json, path: &[&str]) -> Option<&'j str> {
    at_path(json, path)?.as_text()
}

impl CsafRequest {
    /// `Ok(false)` when CSAF has no such option.
    pub fn set(&mut self, option: &str, value: &str) -> Result<bool, String> {
        let options = FIELDS.map(|(option, _)| option);
        let mut options = options.into_iter().chain([NOTE, SUMMARY]);
        if option == "--note" {
            let note = value.split_once('=');
            let (name, note) = note.ok_or("--note needs the form CVE=TEXT")?;
            check_text(option, note)?;
            let known = self.notes.insert(name.to_uppercase(), note.to_owned());
            return match known {
                None => Ok(true),
                Some(_) => Err(format!("--note names {name} twice")),
            };
        }
        let Some(option) = options.find(|known| *known == option) else {
            return Ok(false);
        };
        check_text(option, value)?;
        match self.values.insert(option, value.to_owned()) {
            None => Ok(true),
            Some(_) => Err(format!("{option} occurs twice")),
        }
    }

    pub fn set_previous(&mut self, bytes: &[u8]) -> Result<(), String> {
        let previous = json::parse(bytes)?;
        if category(&previous) != Some(CATEGORY) {
            return Err(format!(
                "this is no CSAF document of the category {CATEGORY}"
            ));
        }
        self.previous = previous.get("document").cloned();
        Ok(())
    }
}

fn check_text(option: &str, value: &str) -> Result<(), String> {
    let one_of = |allowed: &[&str]| {
        let is_allowed = allowed.contains(&value);
        (!is_allowed).then(|| format!("one of {}", allowed.join(", ")))
    };
    let needed = match option {
        "--publisher-category" => one_of(&PUBLISHERS),
        "--tracking-status" => one_of(&STATUSES),
        "--publisher-namespace" => (!is_iri(value)).then(|| "an IRI".to_owned()),
        TRACKING_ID if value.trim() != value || value.contains('\n') => {
            Some("a text without a space at its ends".to_owned())
        }
        _ => value.trim().is_empty().then(|| "a text".to_owned()),
    };
    needed.map_or(Ok(()), |needed| {
        Err(format!("{option} needs {needed}, not {value:?}"))
    })
}
