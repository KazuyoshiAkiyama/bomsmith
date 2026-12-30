//! The interface of this crate can change in any version.

mod claims;
mod csaf;
mod diff;
mod drift;
mod elements;
mod extract;
mod merge;
mod openvex;
mod policy;
mod scores;
mod source;

pub use csaf::{CATEGORY as CSAF_CATEGORY, category as category_of_csaf, read as read_csaf};
pub use csaf::{CsafOutcome, CsafRequest, Question, write as write_csaf};
pub use diff::{Diff, diff};
pub use drift::{DriftInputs, drift};
pub use extract::{CountOfClass, without_security};
pub use merge::{Input, Merged, merge};
pub use openvex::{Identity, read as read_openvex, write as write_openvex};
pub use policy::AuthorPolicy;

pub const REPORT_KEYS: [&str; 3] = ["pattern", "location", "detail"];

use bomsmith_convert::cdx_to_spdx3::to_utc;
use bomsmith_model::graph::Graph;
use bomsmith_model::json::Json;

pub(crate) fn found<'t>(table: &[(&str, &'t str)], name: &str) -> Option<&'t str> {
    let mut rows = table.iter();
    rows.find(|(other, _)| *other == name).map(|row| row.1)
}

pub(crate) fn time(text: &str, field: &str) -> Result<String, String> {
    to_utc(text).ok_or_else(|| format!("{field}: {text:?} is no time of RFC 3339"))
}

pub struct Note {
    pub pattern: &'static str,
    pub location: String,
    pub detail: String,
}

/// `losses` are values that the output does not have, and `warnings` are the others.
#[derive(Default)]
pub struct Report {
    pub statement_count: usize,
    pub losses: Vec<Note>,
    pub warnings: Vec<Note>,
}

pub struct Read {
    pub graph: Graph,
    pub report: Report,
}

pub struct Written {
    pub text: String,
    pub report: Report,
}

impl Report {
    pub fn of_input(&self, input: &str) -> Json {
        let [losses, warnings] = self.fields();
        Json::object([losses, warnings, ("input", input.into())])
    }

    pub fn to_json(&self) -> Json {
        Json::object(self.fields())
    }

    fn fields(&self) -> [(&'static str, Json); 2] {
        let list = |notes: &[Note]| {
            let note = |note: &Note| {
                Json::object([
                    ("pattern", note.pattern.into()),
                    ("location", note.location.as_str().into()),
                    ("detail", note.detail.as_str().into()),
                ])
            };
            Json::Array(notes.iter().map(note).collect())
        };
        [
            ("losses", list(&self.losses)),
            ("warnings", list(&self.warnings)),
        ]
    }
}
