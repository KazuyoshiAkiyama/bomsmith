use std::collections::BTreeSet;
use std::collections::HashSet;
use std::process::ExitCode;

use bomsmith_check::{self as check, PACKS};
use bomsmith_convert::cdx_to_spdx3;
use bomsmith_convert::spdx2_to_spdx3::unread::{self, Input};
use bomsmith_convert::spdx2_to_spdx3::{self, Loss};
use bomsmith_fmt_cdx as cdx;
use bomsmith_fmt_spdx2::document::Value;
use bomsmith_fmt_spdx2::tag_value;
use bomsmith_fmt_spdx3::{self as spdx3, Model};
use bomsmith_model::diagnostic::{self, Diagnostic, Outcome, Position, Severity, Subject};
use bomsmith_model::graph::Graph;
use bomsmith_model::json::{self, Json};
use bomsmith_validate::{Format, add_places, check_cyclonedx, check_schema, check_spdx2};

use super::{USAGE, file_bytes, file_name, print, read_model, read_spdx2, write_file};

pub(super) fn check_packs(
    files: &Files,
    context: &str,
    options: &[&str],
) -> Result<ExitCode, String> {
    let Files { format, input, .. } = *files;
    let ids = || {
        PACKS
            .iter()
            .map(|pack| pack.id)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut packs = Vec::new();
    let mut sarif = None;
    for option in options.chunks(2) {
        let pack = match option {
            ["--sarif", file] if sarif.is_none() => {
                sarif = Some(*file);
                continue;
            }
            ["--pack", id] => PACKS.iter().find(|pack| pack.id == *id),
            _ => None,
        };
        let pack = pack.ok_or_else(|| format!("{USAGE}\npacks: {}", ids()))?;
        if !packs.iter().any(|p: &&check::Pack| p.id == pack.id) {
            packs.push(pack);
        }
    }
    if packs.is_empty() {
        if format != "spdx3" {
            return Err(format!("{USAGE}\n{format} needs --pack: {}", ids()));
        }
        packs = check::default_packs();
    }
    let graph = match format {
        "spdx3" => read_spdx3(input, &read_model(context)?)?,
        _ => read_as_spdx3(format, input, file_name(input), None)?,
    };
    let outcomes = check::check(&graph, &packs).map_err(|e| format!("{input}: {e}"))?;
    files.write(outcomes, sarif)
}

pub(super) fn read_spdx3(input: &str, model: &Model) -> Result<Graph, String> {
    let bytes = file_bytes(input)?;
    let bytes = json::parse_sbom(&bytes)
        .ok()
        .and_then(with_graph)
        .map_or(bytes, |json| json.to_string().into_bytes());
    spdx3::read(&model.context, &bytes).map_err(|e| format!("{input}: {e}"))
}

/// Converts SPDX 2 or CycloneDX. `name` gives the namespace of a CycloneDX file without a serial number.
/// `time` is for a CycloneDX file without a time. A check gives `None`, so that it can report the absent time.
pub(super) fn read_as_spdx3(
    format: &str,
    input: &str,
    name: &str,
    time: Option<&str>,
) -> Result<Graph, String> {
    Ok(match format {
        "cdx" => {
            let read = cdx::read(&file_bytes(input)?).map_err(|e| format!("{input}: {e}"))?;
            cdx_to_spdx3::convert(&read.fields, name, time)
        }
        _ => {
            let read = read_spdx2(format, input)?;
            if read.losses.iter().any(|loss| loss.unread_part().is_some()) {
                eprintln!(
                    "{input}: warning: bomsmith did not read each line; `validate tv` names them"
                );
            }
            let converted = spdx2_to_spdx3::convert(&read.document);
            let mut lost: BTreeSet<String> = converted.losses.iter().map(Loss::pattern).collect();
            for says_nothing in ["no-assertion", "relationship-source"] {
                lost.remove(&format!("spdx2-to-spdx3/{says_nothing}"));
            }
            if time.is_some() && !lost.is_empty() {
                let lost = Vec::from_iter(lost).join(", ");
                eprintln!("{input}: warning: not in SPDX 3: {lost}. `convert` lists each value");
            }
            converted.graph
        }
    })
}

pub(super) fn validate(files: &Files, context: &str, options: &[&str]) -> Result<ExitCode, String> {
    let sarif = match options {
        [] => None,
        ["--sarif", file] => Some(*file),
        _ => return Err(USAGE.to_owned()),
    };
    let Files { format, input, .. } = *files;
    let at_input = |e| format!("{input}: {e}");
    let bytes = file_bytes(input)?;
    let (json, unread) = if format == "tv" {
        let Input {
            document,
            losses,
            warnings,
        } = unread::read_tag_value(&bytes).map_err(at_input)?;
        (
            without_absent_fields(document.to_json()),
            Some(unread_lines(&losses, &warnings)),
        )
    } else {
        (json::parse_sbom(&bytes).map_err(at_input)?, None)
    };
    let bytes = match unread {
        Some(_) => json.to_string().into_bytes(),
        None => bytes,
    };
    let format = match format {
        "json" | "tv" => Format::Spdx2,
        "cdx" => Format::CycloneDx,
        _ => Format::Spdx3,
    };
    let schema = check_schema(format, &bytes).map_err(at_input)?;
    let has_no_violation = schema.count(Severity::Violation) == 0;
    let mut outcomes = Vec::from_iter(unread);
    outcomes.push(schema);
    match format {
        Format::Spdx2 => outcomes.push(check_spdx2(&json)),
        Format::CycloneDx => outcomes.push(check_cyclonedx(&json)),
        Format::Spdx3 => {}
    }
    if format == Format::Spdx3 {
        let bytes = with_graph(json).map_or(bytes, |json| json.to_string().into_bytes());
        match spdx3::read(&read_model(context)?.context, &bytes) {
            Ok(graph) => {
                outcomes.extend(check::check(&graph, &check::default_packs()).map_err(at_input)?);
            }
            Err(e) if has_no_violation => return Err(at_input(e)),
            Err(e) => eprintln!("{input}: the packs spdx-3.0.1 and core did not run: {e}"),
        }
    }
    files.write(outcomes, sarif)
}

/// A line without a reason can follow the specification: `bomsmith` cannot keep an annotation of another document.
fn unread_lines(losses: &[Loss], warnings: &[tag_value::Warning]) -> Outcome {
    let has_reason: HashSet<usize> = warnings.iter().filter_map(|w| w.line).collect();
    let mut unread: Vec<_> = losses.iter().filter_map(Loss::unread_part).collect();
    unread.sort_by_key(|part| part.line);
    let diagnostics = unread.into_iter().map(|part| {
        let of_other_document = part.detail.starts_with("annotation of `DocumentRef-");
        let (severity, message) = match part.line {
            Some(line) if !has_reason.contains(&line) => {
                (Severity::Warning, format!("not read: {}", part.detail))
            }
            None if of_other_document => (Severity::Warning, part.detail.to_owned()),
            _ => (Severity::Violation, part.detail.to_owned()),
        };
        Diagnostic {
            rule: "spdx2/tag-value".to_owned(),
            severity,
            component: "tag-value".to_owned(),
            subject: Subject {
                position: part.line.map(|line| Position { line, column: 1 }),
                ..Subject::default()
            },
            path: Vec::new(),
            value: None,
            message,
        }
    });
    Outcome {
        id: "tag-value",
        diagnostics: diagnostics.collect(),
    }
}

fn without_absent_fields(json: Json) -> Json {
    const MANDATORY: [&str; 9] = [
        "SPDXID",
        "annotationDate",
        "annotationType",
        "annotator",
        "comment",
        "dataLicense",
        "documentNamespace",
        "name",
        "spdxVersion",
    ];
    let is_absent =
        |key: &str, value: &Json| value.as_text() == Some("") && MANDATORY.contains(&key);
    match json {
        Json::Object(object) => Json::Object(
            object
                .into_iter()
                .filter(|(key, value)| !is_absent(key, value))
                .map(|(key, value)| (key, without_absent_fields(value)))
                .collect(),
        ),
        Json::Array(items) => Json::Array(items.into_iter().map(without_absent_fields).collect()),
        json => json,
    }
}

/// SPDX 3 also allows a document that is one element, with no `@graph`.
fn with_graph(document: Json) -> Option<Json> {
    let Json::Object(mut element) = document else {
        return None;
    };
    if element.get("@graph").is_some() {
        return None;
    }
    let context = element.remove("@context")?;
    let graph = Json::Array(vec![Json::Object(element)]);
    Some(Json::object([("@context", context), ("@graph", graph)]))
}

pub(super) struct Files<'a> {
    pub(super) format: &'a str,
    pub(super) input: &'a str,
    pub(super) report: &'a str,
}

impl Files<'_> {
    pub(super) fn write(
        &self,
        mut outcomes: Vec<Outcome>,
        sarif: Option<&str>,
    ) -> Result<ExitCode, String> {
        if self.format != "tv" && outcomes.iter().any(|o| !o.diagnostics.is_empty()) {
            let bytes = file_bytes(self.input)?;
            let at_input = |e| format!("{}: {e}", self.input);
            let text = std::str::from_utf8(&bytes).map_err(|e| at_input(e.to_string()))?;
            let json = json::parse_sbom(&bytes).map_err(at_input)?;
            add_places(&mut outcomes, &json, text, cdx_to_spdx3::percent_encode);
        }
        write_file(self.report, &diagnostic::report(&outcomes))?;
        if let Some(path) = sarif {
            let log = diagnostic::sarif(&outcomes, self.input, env!("CARGO_PKG_VERSION"));
            write_file(path, &log)?;
        }
        for outcome in &outcomes {
            print(&format!(
                "{}\tviolations={}\twarnings={}\n",
                outcome.id,
                outcome.count(Severity::Violation),
                outcome.count(Severity::Warning)
            ))?;
        }
        let has_violation = outcomes.iter().any(|o| o.count(Severity::Violation) > 0);
        Ok(ExitCode::from(u8::from(has_violation)))
    }
}
