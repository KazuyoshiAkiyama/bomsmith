//! The results of a check, and their report.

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    /// An IRI or a blank node of the graph.
    Node(String),
    /// A JSON Pointer.
    Location(String),
    /// The number of a line. The first line is 1.
    Line(usize),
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
    let subject = match &diagnostic.subject {
        Subject::Node(node) => ("focus", node.as_str().into()),
        Subject::Location(pointer) => ("location", pointer.as_str().into()),
        Subject::Line(line) => ("line", Json::Number(Number::from_count(*line))),
    };
    let mut row = Json::object([
        ("rule", diagnostic.rule.as_str().into()),
        ("severity", diagnostic.severity.name().into()),
        ("component", diagnostic.component.as_str().into()),
        subject,
        ("message", diagnostic.message.as_str().into()),
    ]);
    if let Json::Object(row) = &mut row {
        if let Subject::Node(_) = diagnostic.subject {
            let path = diagnostic.path.iter().map(|p| p.as_str().into()).collect();
            row.insert("path".to_owned(), Json::Array(path));
        }
        if let Some(value) = &diagnostic.value {
            row.insert("value".to_owned(), value.as_str().into());
        }
    }
    row
}

pub fn report(outcomes: &[Outcome]) -> String {
    let count = |n| Json::Number(Number::from_count(n));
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
        "path",
        "value",
        "message",
    ];
    report.pretty(&keys)
}
