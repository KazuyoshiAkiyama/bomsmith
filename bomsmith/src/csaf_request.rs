use std::collections::HashSet;
use std::io::{BufRead, IsTerminal, stderr, stdin};
use std::path::Path;

use bomsmith_compare::one_line;
use bomsmith_model::diagnostic::Severity;
use bomsmith_model::graph::{Graph, Iri};
use bomsmith_validate::{Format, check_schema};
use bomsmith_vex::{CsafOutcome, CsafRequest, Identity, Note, Question, Written, write_csaf};

use super::{USAGE, file_bytes};

#[derive(Default)]
pub(super) struct CsafOptions {
    request: CsafRequest,
    previous: Option<String>,
    pub is_used: bool,
}

pub(super) struct CsafInput<'g> {
    pub graph: &'g Graph,
    pub classes: &'g HashSet<Iri>,
    pub identity: Identity,
    pub time: &'g str,
}

impl CsafOptions {
    pub fn set(&mut self, option: &str, value: &str) -> Result<(), String> {
        self.is_used = true;
        if option == "--previous" {
            if self.previous.replace(value.to_owned()).is_some() {
                return Err(USAGE.to_owned());
            }
            let read = self.request.set_previous(&file_bytes(value)?);
            return read.map_err(|e| format!("{value}: {e}"));
        }
        match self.request.set(option, value)? {
            true => Ok(()),
            false => Err(USAGE.to_owned()),
        }
    }

    pub fn previous(&self) -> Option<&str> {
        self.previous.as_deref()
    }

    pub fn write(&mut self, input: &CsafInput, output: &str) -> Result<Written, String> {
        let mut answers = Vec::new();
        loop {
            let outcome = write_csaf(
                input.graph,
                input.classes,
                &self.request,
                input.identity,
                input.time,
            )?;
            match outcome {
                CsafOutcome::Written {
                    mut written,
                    file_name,
                } => {
                    check(&written.text)?;
                    if Path::new(output).file_name() != Some(file_name.as_ref()) {
                        written.report.warnings.push(Note {
                            pattern: "spdx3-to-csaf/file-name",
                            location: "/document/tracking/id".to_owned(),
                            detail: format!("CSAF requires the file name {file_name}"),
                        });
                    }
                    if !answers.is_empty() {
                        eprintln!("These options give the same answers:");
                        eprintln!("  {}", answers.join(" "));
                    }
                    return Ok(written);
                }
                CsafOutcome::Absent(questions) => {
                    if !(stdin().is_terminal() && stderr().is_terminal()) {
                        return Err(list(&questions));
                    }
                    for question in &questions {
                        let value = self.ask(question)?;
                        answers.push(format!("{} {}", question.option, quoted(&value)));
                    }
                }
            }
        }
    }

    fn ask(&mut self, question: &Question) -> Result<String, String> {
        loop {
            let suggestion = question.suggestion.as_ref();
            let shown = suggestion.map_or(String::new(), |text| format!(" [{text}]"));
            eprint!(
                "{} ({}){shown}: ",
                one_line(&question.about),
                question.option
            );
            let mut line = String::new();
            let read = stdin().lock().read_line(&mut line);
            if read.map_err(|e| e.to_string())? == 0 {
                return Err(format!("no answer for {}", question.option));
            }
            let line = line.trim();
            let answer = match suggestion {
                Some(suggestion) if line.is_empty() => suggestion.clone(),
                _ => line.to_owned(),
            };
            match self.request.set(question.option, &answer) {
                Ok(_) => return Ok(answer),
                Err(error) => eprintln!("{error}"),
            }
        }
    }
}

fn check(text: &str) -> Result<(), String> {
    let outcome = check_schema(Format::Csaf, text.as_bytes())?;
    let violations = outcome.diagnostics.iter();
    let violations = violations.filter(|of| of.severity == Severity::Violation);
    let found: Vec<&str> = violations.map(|of| of.message.as_str()).take(10).collect();
    if found.is_empty() {
        return Ok(());
    }
    Err(format!(
        "the output would not be valid CSAF 2.0:\n{}",
        found.join("\n")
    ))
}

fn list(questions: &[Question]) -> String {
    let lines = questions.iter().map(|question| {
        let suggestion = question.suggestion.as_ref();
        let suggestion =
            suggestion.map_or(String::new(), |of| format!(", for example {}", quoted(of)));
        format!(
            "  {}  {}{suggestion}",
            question.option,
            one_line(&question.about)
        )
    });
    format!(
        "CSAF requires values that the input does not have. Give these options, or run the command in a terminal to be asked:\n{}",
        lines.collect::<Vec<_>>().join("\n")
    )
}

fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}
