//! The loss list of a conversion, and the restoration of its input (`docs/loss-list.md`).

mod canonical;
mod conversions;
mod entries;
mod facts;
mod file;
mod kinds;
mod lost_edits;
mod written_form;

use std::panic::resume_unwind;
use std::thread;

use crate::cdx_to_spdx3::input::Input;
use crate::cdx_to_spdx3::reconvert;
use crate::spdx3_to_cdx::{self, returned::base_of_output};
use crate::spdx3_to_spdx2::ScopedDependency;
use crate::{spdx2_to_spdx3, spdx3_to_spdx2};
use bomsmith_fmt_cdx::json_of;
use bomsmith_fmt_spdx2::document::{Document, Value};
use bomsmith_fmt_spdx3::{self as spdx3, Model};
use bomsmith_model::graph::Graph;
use bomsmith_model::json::{self, Json};
pub use conversions::{from_cyclonedx, from_spdx2, to_cyclonedx, to_spdx2};
use entries::{Entry, Restored};
use facts::{CYCLONEDX, Format, SPDX2, SPDX3};
use file::{File, Origin, Unread};
use kinds::{OTHER_FORM, Reason, Reasons};
pub use written_form::with_content_labels;
use written_form::{
    Names, Renamed, align_nodes, has_ring, originals, reads_back, with_labels, written_form,
    written_form_of_labeled,
};

fn both<A: Send, B>(a: impl Fn() -> A + Sync, b: impl FnOnce() -> B) -> (A, B) {
    thread::scope(|scope| {
        let Ok(a) = thread::Builder::new().spawn_scoped(scope, &a) else {
            return (a(), b());
        };
        let b = b();
        (a.join().unwrap_or_else(|panic| resume_unwind(panic)), b)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Spdx2ToSpdx3,
    Spdx3ToSpdx2,
    CycloneDxToSpdx3,
    Spdx3ToCycloneDx,
}

impl Direction {
    pub(crate) const ALL: [Direction; 4] = [
        Direction::Spdx2ToSpdx3,
        Direction::Spdx3ToSpdx2,
        Direction::CycloneDxToSpdx3,
        Direction::Spdx3ToCycloneDx,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Direction::Spdx2ToSpdx3 => "spdx2-to-spdx3",
            Direction::Spdx3ToSpdx2 => "spdx3-to-spdx2",
            Direction::CycloneDxToSpdx3 => "cyclonedx-to-spdx3",
            Direction::Spdx3ToCycloneDx => "spdx3-to-cyclonedx",
        }
    }

    fn source(self) -> &'static Format {
        match self {
            Direction::Spdx2ToSpdx3 => &SPDX2,
            Direction::CycloneDxToSpdx3 => &CYCLONEDX,
            Direction::Spdx3ToSpdx2 | Direction::Spdx3ToCycloneDx => &SPDX3,
        }
    }

    fn target(self) -> &'static Format {
        match self {
            Direction::Spdx2ToSpdx3 | Direction::CycloneDxToSpdx3 => &SPDX3,
            Direction::Spdx3ToSpdx2 => &SPDX2,
            Direction::Spdx3ToCycloneDx => &CYCLONEDX,
        }
    }

    fn written_serialization(self) -> &'static str {
        match self {
            Direction::Spdx2ToSpdx3 | Direction::CycloneDxToSpdx3 => "JSON-LD",
            Direction::Spdx3ToSpdx2 | Direction::Spdx3ToCycloneDx => "JSON",
        }
    }

    fn reconvert(self, model: &Model, output: &[u8]) -> Result<Content, String> {
        Ok(match self {
            Direction::Spdx2ToSpdx3 => {
                let graph = spdx3::read(&model.context, output)?;
                let conversion =
                    spdx3_to_spdx2::convert(&graph, &model.classes, ScopedDependency::OfScope);
                Content::Json(conversion.document.to_json())
            }
            Direction::CycloneDxToSpdx3 => {
                let graph = spdx3::read(&model.context, output)?;
                Content::Json(spdx3_to_cdx::document_of(&graph, &model.classes))
            }
            Direction::Spdx3ToSpdx2 => {
                let document = Document::from_sbom(&json::parse_sbom(output)?)?;
                Content::Graph(spdx2_to_spdx3::convert(&document).graph)
            }
            Direction::Spdx3ToCycloneDx => {
                let Json::Object(fields) = json_of(output)? else {
                    return Err("not an object".to_owned());
                };
                let base = base_of_output("", &fields);
                Content::Graph(reconvert(&Input::new(&fields, base), None))
            }
        })
    }
}

enum Content {
    Json(Json),
    Graph(Graph),
}

impl Content {
    fn json(self, model: &Model, renamed: &Renamed) -> Json {
        match self {
            Content::Json(json) => json,
            Content::Graph(graph) => written_form(model, originals(renamed), &graph),
        }
    }
}

pub struct Conversion<'a> {
    direction: Direction,
    serialization: &'static str,
    input: &'a [u8],
    input_id: String,
    output: &'a str,
    output_id: String,
    content: Content,
    labels_of_input: Names,
    known_names: Names,
    reasons: Vec<Reason>,
    unread: Vec<Unread>,
}

pub struct LossList {
    pub text: String,
    /// The number of losses of each kind, without the kind `other-form`.
    pub counts: Vec<(String, usize)>,
}

impl LossList {
    pub fn total(&self) -> usize {
        self.counts.iter().map(|(_, count)| count).sum()
    }
}

fn is_input(file: &File, document: &Json) -> bool {
    file.content_sha256.as_ref() == Some(&canonical::digest(document))
}

fn gives_input_back(text: &str, direction: Direction, back: &Json) -> bool {
    let restored = || -> Result<bool, String> {
        let json = json::parse_loss_list(text.as_bytes())?;
        let file = File::from_json(&json)?;
        let restored = entries::restore(direction.source(), &file.losses, true, back)?;
        Ok(is_input(&file, &restored.document))
    };
    restored().unwrap_or(false)
}

impl Conversion<'_> {
    pub fn loss_list(self, model: &Model) -> Result<LossList, String> {
        let format = self.direction.source();
        let (labeled, back) = both(
            || match &self.content {
                Content::Json(_) => None,
                Content::Graph(graph) => Some(with_labels(graph, &self.labels_of_input)),
            },
            || self.direction.reconvert(model, self.output.as_bytes()),
        );
        let ((input, is_written_exactly), (back, renamed)) = match (self.content, labeled, back?) {
            (Content::Graph(graph), Some(labeled), Content::Graph(back)) => {
                let of_input = || {
                    let input = written_form_of_labeled(model, &labeled);
                    let is_exact = !has_ring(&graph) && reads_back(model, &input, &graph);
                    (format.normal(input), is_exact)
                };
                let of_back = || {
                    let (renamed, back) = align_nodes(&self.known_names, &graph, &labeled, back);
                    let back = written_form_of_labeled(model, &back);
                    (format.normal(back), renamed)
                };
                both(of_input, of_back)
            }
            (input, _, back) => {
                let of_content =
                    |content: Content| format.normal(content.json(model, &Renamed::new()));
                (
                    (of_content(input), true),
                    (of_content(back), Renamed::new()),
                )
            }
        };
        let is_exact = self.unread.is_empty() && is_written_exactly;
        let (content_sha256, losses) = both(
            || is_exact.then(|| canonical::digest(&input)),
            || {
                let reasons = Reasons::new(&self.reasons);
                entries::losses(
                    format,
                    &input,
                    &back,
                    |returned, place, original, converted| {
                        reasons.explain(format, returned, place, original, converted)
                    },
                )
            },
        );
        drop(self.reasons);
        let file = File {
            direction: self.direction,
            serialization: self.serialization.to_owned(),
            input: Origin {
                document_id: self.input_id,
                sha256: canonical::sha256(self.input),
            },
            gives_input_back: content_sha256.is_some(),
            content_sha256,
            output: Origin {
                document_id: self.output_id,
                sha256: canonical::sha256(self.output.as_bytes()),
            },
            renamed,
            losses,
            unread: self.unread,
        };
        let mut text = file.to_text();
        let counts = file.counts_by_kind().into_iter();
        let counts = counts.filter(|(kind, _)| *kind != OTHER_FORM.name);
        let counts = counts
            .map(|(kind, count)| (kind.to_owned(), count))
            .collect();
        let is_promised = file.gives_input_back;
        drop(file);
        drop(input);
        if is_promised && !gives_input_back(&text, self.direction, &back) {
            text = file::without_promise(&text);
        }
        Ok(LossList { text, counts })
    }
}

pub struct Restoration {
    pub document: String,
    pub report: String,
    pub is_output_unchanged: bool,
    pub gives_input_back: bool,
    pub applied: usize,
    pub not_applied: usize,
    /// In how many values a conversion of the document differs from the changed output, or why there was no comparison.
    pub lost_edits: Result<usize, String>,
}

pub enum Failure {
    Output(String),
    LossList(String),
}

const REPORT_KEY_ORDER: [&str; 5] = [
    "outputMatches",
    "givesInputBack",
    "applied",
    "notApplied",
    "lostEdits",
];

fn with_graph_even_when_empty(document: Json) -> Json {
    match document {
        Json::Object(mut object) if object.get("@graph").is_none() => {
            object.insert("@graph".to_owned(), Json::Array(Vec::new()));
            Json::Object(object)
        }
        document => document,
    }
}

pub fn restore(model: &Model, output: &[u8], loss_list: &[u8]) -> Result<Restoration, Failure> {
    let json = json::parse_loss_list(loss_list).map_err(Failure::LossList)?;
    let file = File::from_json(&json).map_err(Failure::LossList)?;
    let format = file.direction.source();
    let back = file.direction.reconvert(model, output);
    let back = back.map_err(Failure::Output)?.json(model, &file.renamed);
    let back = format.normal(back);
    let is_output_unchanged = canonical::sha256(output) == file.output.sha256;
    let Restored {
        document,
        not_applied,
    } = entries::restore(format, &file.losses, is_output_unchanged, &back)
        .map_err(Failure::LossList)?;
    let gives_input_back = is_input(&file, &document);
    let applied = file.losses.entries.len() - not_applied.len();
    let entries = not_applied.iter().map(|entry| Entry::to_json(entry));
    let entries = Json::Array(entries.collect());
    let not_applied = not_applied.len();
    let document = match file.direction {
        Direction::Spdx3ToSpdx2 | Direction::Spdx3ToCycloneDx => {
            let document = with_graph_even_when_empty(document);
            let graph = spdx3::read(&model.context, document.to_string().as_bytes());
            let graph = graph.map_err(Failure::LossList)?;
            model.write(&with_content_labels(&graph))
        }
        _ => document,
    };
    let document = document.pretty(&spdx3::KEY_ORDER);
    let lost_edits = if is_output_unchanged {
        Ok(Vec::new())
    } else {
        lost_edits::lost_edits(&file, model, output, &document)
    };
    let count_of_lost_edits = lost_edits.as_ref().map(Vec::len).map_err(Clone::clone);
    let report = Json::object([
        ("outputMatches", Json::Bool(is_output_unchanged)),
        ("givesInputBack", Json::Bool(gives_input_back)),
        ("applied", Json::Number(json::Number::from_count(applied))),
        ("notApplied", entries),
        ("lostEdits", lost_edits.map_or(Json::Null, Json::Array)),
    ]);
    let first: Vec<&str> = REPORT_KEY_ORDER
        .into_iter()
        .chain(file::KEY_ORDER)
        .collect();
    Ok(Restoration {
        document,
        report: report.pretty(&first),
        is_output_unchanged,
        gives_input_back,
        applied,
        not_applied,
        lost_edits: count_of_lost_edits,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::Direction;
    use super::kinds::Kind;
    use bomsmith_model::json::{self, Json};

    #[test]
    fn the_schema_has_the_kinds_of_the_code() -> Result<(), String> {
        let schema = json::parse(include_bytes!("../../../../schema/loss-list.schema.json"))?;
        let path = [
            "properties",
            "losses",
            "items",
            "properties",
            "kind",
            "enum",
        ];
        let kinds = path.iter().try_fold(&schema, |json, key| json.get(key));
        let kinds = kinds.and_then(Json::as_array).unwrap_or_default();
        let of_schema: BTreeSet<&str> = kinds.iter().filter_map(Json::as_text).collect();
        let of_code = Direction::ALL.into_iter().flat_map(Direction::kinds);
        let of_code: BTreeSet<&str> = of_code.map(|Kind { name, .. }| name).collect();
        assert_eq!(of_schema, of_code);
        Ok(())
    }
}
