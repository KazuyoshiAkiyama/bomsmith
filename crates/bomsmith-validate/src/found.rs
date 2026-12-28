use bomsmith_model::diagnostic::{Diagnostic, Severity, Subject};

pub(super) struct Found {
    format: &'static str,
    pub(super) diagnostics: Vec<Diagnostic>,
}

impl Found {
    pub(super) fn new(format: &'static str) -> Found {
        Found {
            format,
            diagnostics: Vec::new(),
        }
    }

    fn add(&mut self, rule: &str, severity: Severity, at: String, value: &str, message: &str) {
        self.diagnostics.push(Diagnostic {
            rule: format!("{}/{rule}", self.format),
            severity,
            component: rule.to_owned(),
            subject: Subject::Location(at),
            path: Vec::new(),
            value: Some(value.to_owned()),
            message: message.to_owned(),
        });
    }

    pub(super) fn violation(&mut self, rule: &str, at: String, value: &str, message: &str) {
        self.add(rule, Severity::Violation, at, value, message);
    }

    pub(super) fn warning(&mut self, rule: &str, at: String, value: &str, message: &str) {
        self.add(rule, Severity::Warning, at, value, message);
    }
}
