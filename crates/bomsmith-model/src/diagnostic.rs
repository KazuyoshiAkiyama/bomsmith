use std::collections::BTreeSet;

use crate::json::{Json, Number};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Severity {
    Violation,
    Warning,
    Info,
}

impl Severity {
    fn name(self) -> &'static str {
        match self {
            Severity::Violation => "violation",
            Severity::Warning => "warning",
            Severity::Info => "info",
        }
    }
}

/// Lines and columns start at 1. A column counts characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub line: usize,
    pub column: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Subject {
    /// An IRI or a blank node of the graph.
    pub focus: Option<String>,
    /// A JSON Pointer.
    pub location: Option<String>,
    pub position: Option<Position>,
}

impl Subject {
    pub fn at(location: String) -> Subject {
        Subject {
            location: Some(location),
            ..Subject::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub rule: String,
    pub severity: Severity,
    pub component: String,
    pub subject: Subject,
    pub path: Vec<String>,
    pub value: Option<String>,
    pub message: String,
}

pub struct Outcome {
    pub id: &'static str,
    pub diagnostics: Vec<Diagnostic>,
}

impl Outcome {
    pub fn count(&self, severity: Severity) -> usize {
        let of_severity = self.diagnostics.iter().filter(|d| d.severity == severity);
        of_severity.count()
    }
}

fn row(diagnostic: &Diagnostic) -> Json {
    let mut row = Json::object([
        ("rule", diagnostic.rule.as_str().into()),
        ("severity", diagnostic.severity.name().into()),
        ("component", diagnostic.component.as_str().into()),
        ("message", diagnostic.message.as_str().into()),
    ]);
    if let Json::Object(row) = &mut row {
        let mut add = |key: &str, value: Json| drop(row.insert(key.to_owned(), value));
        let subject = &diagnostic.subject;
        if let Some(focus) = &subject.focus {
            add("focus", focus.as_str().into());
            let path = diagnostic.path.iter().map(|p| p.as_str().into()).collect();
            add("path", Json::Array(path));
        }
        if let Some(location) = &subject.location {
            add("location", location.as_str().into());
        }
        if let Some(Position { line, column }) = subject.position {
            add("line", count(line));
            add("column", count(column));
        }
        if let Some(value) = &diagnostic.value {
            add("value", value.as_str().into());
        }
    }
    row
}

fn count(count: usize) -> Json {
    Json::Number(Number::from_count(count))
}

pub fn report(outcomes: &[Outcome]) -> String {
    let checks = outcomes.iter().map(|outcome| {
        Json::object([
            ("id", outcome.id.into()),
            ("violations", count(outcome.count(Severity::Violation))),
            ("warnings", count(outcome.count(Severity::Warning))),
            (
                "results",
                Json::Array(outcome.diagnostics.iter().map(row).collect()),
            ),
        ])
    });
    let report = Json::object([("checks", Json::Array(checks.collect()))]);
    let keys = [
        "checks",
        "id",
        "violations",
        "warnings",
        "results",
        "rule",
        "severity",
        "component",
        "focus",
        "location",
        "line",
        "column",
        "path",
        "value",
        "message",
    ];
    report.pretty(&keys)
}

fn uri(path: &str) -> String {
    let mut uri = String::from(if path.starts_with('/') { "file://" } else { "" });
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"/-._~".contains(&byte) {
            uri.push(byte.into());
        } else {
            uri.push_str(&format!("%{byte:02X}"));
        }
    }
    uri
}

fn sarif_result(diagnostic: &Diagnostic, artifact: &str) -> Json {
    let level = match diagnostic.severity {
        Severity::Violation => "error",
        Severity::Warning => "warning",
        Severity::Info => "note",
    };
    let message = if diagnostic.message.is_empty() {
        format!("the constraint {} is not met", diagnostic.component)
    } else {
        diagnostic.message.clone()
    };
    let subject = &diagnostic.subject;
    // GitHub code scanning requires `region.startLine`:
    // https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning
    let first = Position { line: 1, column: 1 };
    let Position { line, column } = subject.position.unwrap_or(first);
    let region = Json::object([("startLine", count(line)), ("startColumn", count(column))]);
    let physical = Json::object([
        ("artifactLocation", Json::object([("uri", artifact.into())])),
        ("region", region),
    ]);
    let logical = subject.focus.iter().chain(&subject.location);
    let logical = logical.map(|name| Json::object([("fullyQualifiedName", name.as_str().into())]));
    let location = Json::object([
        ("physicalLocation", physical),
        ("logicalLocations", Json::Array(logical.collect())),
    ]);
    Json::object([
        ("ruleId", diagnostic.rule.as_str().into()),
        ("level", level.into()),
        ("message", Json::object([("text", message.as_str().into())])),
        ("locations", Json::Array(vec![location])),
    ])
}

/// SARIF 2.1.0: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
pub fn sarif(outcomes: &[Outcome], input: &str, version: &str) -> String {
    let artifact = uri(input);
    let diagnostics = || outcomes.iter().flat_map(|outcome| &outcome.diagnostics);
    let rules: BTreeSet<&str> = diagnostics().map(|d| d.rule.as_str()).collect();
    let rules = rules.into_iter().map(|rule| {
        Json::object([
            ("id", rule.into()),
            ("shortDescription", Json::object([("text", rule.into())])),
        ])
    });
    let driver = Json::object([
        ("name", "bomsmith".into()),
        ("version", version.into()),
        (
            "informationUri",
            "https://github.com/KazuyoshiAkiyama/bomsmith".into(),
        ),
        ("rules", Json::Array(rules.collect())),
    ]);
    let results = diagnostics().map(|d| sarif_result(d, &artifact));
    let run = Json::object([
        ("tool", Json::object([("driver", driver)])),
        ("columnKind", "unicodeCodePoints".into()),
        ("results", Json::Array(results.collect())),
    ]);
    let log = Json::object([
        (
            "$schema",
            "https://json.schemastore.org/sarif-2.1.0.json".into(),
        ),
        ("version", "2.1.0".into()),
        ("runs", Json::Array(vec![run])),
    ]);
    log.pretty(&[
        "$schema",
        "version",
        "tool",
        "columnKind",
        "ruleId",
        "level",
        "message",
    ])
}
