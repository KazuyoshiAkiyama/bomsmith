//! The interface of this crate can change in any version.

mod elements;
mod openvex;
mod purl;

pub use openvex::read as read_openvex;

use bomsmith_model::graph::Graph;
use bomsmith_model::json::Json;

/// Something in the input that the graph does not have, or has in another form.
pub struct Note {
    pub pattern: &'static str,
    pub location: String,
    pub detail: String,
}

pub struct Read {
    pub graph: Graph,
    /// The statements of the VEX document.
    pub statements: usize,
    pub losses: Vec<Note>,
    pub warnings: Vec<Note>,
}

impl Read {
    pub fn report(&self) -> String {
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
        let report = Json::object([
            ("losses", list(&self.losses)),
            ("warnings", list(&self.warnings)),
        ]);
        report.pretty(&["pattern", "location", "detail"])
    }
}
