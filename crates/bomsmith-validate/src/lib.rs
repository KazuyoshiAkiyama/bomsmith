//! The check of a document against the official JSON Schema of its format.
//! The interface of this crate can change in any version.

mod cyclonedx;
mod dispatch;
mod found;
mod places;
mod spdx2;

pub use cyclonedx::check as check_cyclonedx;
pub use places::add_places;
pub use spdx2::check as check_spdx2;

use std::borrow::Cow;
use std::collections::HashSet;

use bomsmith_model::diagnostic::{Diagnostic, Outcome, Severity, Subject};
use jsonschema::error::ValidationErrorKind as Kind;
use jsonschema::{Registry, ValidationError};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Spdx2,
    Spdx3,
    CycloneDx,
    OpenVex,
    Csaf,
}

const PARTS: [(&str, &str, &str); 5] = [
    (
        "http://cyclonedx.org/schema/spdx.schema.json",
        "cyclonedx-spdx.schema.json",
        include_str!("../schemas/cyclonedx-spdx.schema.json"),
    ),
    (
        "http://cyclonedx.org/schema/jsf-0.82.schema.json",
        "jsf-0.82.schema.json",
        include_str!("../schemas/jsf-0.82.schema.json"),
    ),
    (
        "https://www.first.org/cvss/cvss-v2.0.json",
        "cvss-2.0.schema.json",
        include_str!("../schemas/cvss-2.0.schema.json"),
    ),
    (
        "https://www.first.org/cvss/cvss-v3.0.json",
        "cvss-3.0.schema.json",
        include_str!("../schemas/cvss-3.0.schema.json"),
    ),
    (
        "https://www.first.org/cvss/cvss-v3.1.json",
        "cvss-3.1.schema.json",
        include_str!("../schemas/cvss-3.1.schema.json"),
    ),
];

impl Format {
    fn schema(self) -> (&'static str, &'static str) {
        match self {
            Format::Spdx2 => (
                "spdx-2.3.1.schema.json",
                include_str!("../schemas/spdx-2.3.1.schema.json"),
            ),
            Format::Spdx3 => (
                "spdx-3.0.1.schema.json",
                include_str!("../schemas/spdx-3.0.1.schema.json"),
            ),
            Format::CycloneDx => (
                "cyclonedx-1.6.schema.json",
                include_str!("../schemas/cyclonedx-1.6.schema.json"),
            ),
            Format::OpenVex => (
                "openvex-0.2.0.schema.json",
                include_str!("../schemas/openvex-0.2.0.schema.json"),
            ),
            Format::Csaf => (
                "csaf-2.0.schema.json",
                include_str!("../schemas/csaf-2.0.schema.json"),
            ),
        }
    }

    fn version(self) -> Option<(&'static str, &'static str)> {
        match self {
            Format::Spdx2 => Some(("spdxVersion", "SPDX-2.3")),
            Format::Spdx3 | Format::Csaf => None,
            Format::CycloneDx => Some(("specVersion", "1.6")),
            Format::OpenVex => Some(("@context", "https://openvex.dev/ns/v0.2.0")),
        }
    }
}

fn other_version(format: Format, document: &Value) -> Option<Diagnostic> {
    let (field, version) = format.version()?;
    let stated = document.get(field)?.as_str().filter(|v| *v != version)?;
    Some(Diagnostic {
        rule: format.schema().0.to_owned(),
        severity: Severity::Warning,
        component: "version".to_owned(),
        subject: Subject::at(format!("/{field}")),
        path: Vec::new(),
        value: Some(stated.to_owned()),
        message: format!("the rules are those of {version}"),
    })
}

fn not_checked(format: Format) -> Option<Diagnostic> {
    (format == Format::Csaf).then(|| Diagnostic {
        rule: format.schema().0.to_owned(),
        severity: Severity::Info,
        component: "not-checked".to_owned(),
        subject: Subject::at(String::new()),
        path: Vec::new(),
        value: None,
        message: "only the JSON Schema was checked, not the other tests of section 6 of CSAF 2.0"
            .to_owned(),
    })
}

/// The crate `jsonschema` checks this format only with tables of Unicode names, so this test is a loose one.
fn is_international_email(text: &str) -> bool {
    text.rsplit_once('@').is_some_and(|(name, domain)| {
        !name.is_empty() && !domain.is_empty() && !text.contains(char::is_whitespace)
    })
}

fn parsed(schema: &str) -> Result<Value, String> {
    serde_json::from_str(schema).map_err(|e| e.to_string())
}

pub fn check_schema(format: Format, document: &[u8]) -> Result<Outcome, String> {
    let (name, schema) = format.schema();
    let diagnostics = match serde_json::from_slice(document) {
        Ok(document) => {
            let mut schema = parsed(schema)?;
            dispatch::on_type(&mut schema);
            let mut registry = Registry::new();
            for (uri, _, part) in PARTS {
                registry = registry
                    .add(uri, parsed(part)?)
                    .map_err(|e| e.to_string())?;
            }
            let registry = registry.prepare().map_err(|e| e.to_string())?;
            let validator = jsonschema::options()
                .with_registry(&registry)
                .with_format("idn-email", is_international_email)
                .build(&schema)
                .map_err(|e| e.to_string())?;
            let errors: Vec<_> = validator.iter_errors(&document).collect();
            let mut found = Vec::new();
            for error in causes(errors.iter()) {
                explain(error, &mut found);
            }
            let mut diagnostics: Vec<_> =
                found.iter().map(|error| diagnostic(name, error)).collect();
            // The schema of SPDX 3.0.1 states the form of a time twice, with two patterns.
            diagnostics.dedup_by(|a, b| {
                a.subject == b.subject && a.component == "pattern" && b.component == "pattern"
            });
            diagnostics.extend(other_version(format, &document));
            diagnostics.extend(not_checked(format));
            diagnostics
        }
        Err(e) => vec![Diagnostic {
            rule: name.to_owned(),
            severity: Severity::Violation,
            component: "json".to_owned(),
            subject: Subject::at(String::new()),
            path: Vec::new(),
            value: None,
            message: e.to_string(),
        }],
    };
    Ok(Outcome {
        id: "json-schema",
        diagnostics,
    })
}

fn is_unevaluated(error: &ValidationError) -> bool {
    matches!(error.kind(), Kind::UnevaluatedProperties { .. })
}

/// A property counts as unevaluated when the part of the schema that allows it fails for another reason.
fn causes<'e, 'i: 'e>(
    errors: impl Iterator<Item = &'e ValidationError<'i>> + Clone,
) -> Vec<&'e ValidationError<'i>> {
    let is_type = |error: &&ValidationError| matches!(error.kind(), Kind::Type { .. });
    let of_other_type: HashSet<&str> = errors
        .clone()
        .filter(is_type)
        .map(|error| error.instance_path().as_str())
        .collect();
    let mut failed: HashSet<&str> = HashSet::new();
    for error in errors.clone() {
        let mut place = error.instance_path().as_str();
        if is_unevaluated(error) {
            place = place.rsplit_once('/').map_or("", |(above, _)| above);
            if error.instance_path().as_str().is_empty() {
                continue;
            }
        }
        while failed.insert(place) {
            let Some((above, _)) = place.rsplit_once('/') else {
                break;
            };
            place = above;
        }
    }
    errors
        .filter(|error| {
            let place = error.instance_path().as_str();
            if is_unevaluated(error) {
                return !failed.contains(place);
            }
            branches(error).is_none() || !of_other_type.contains(place)
        })
        .collect()
}

fn branches<'e>(error: &'e ValidationError) -> Option<&'e [Vec<ValidationError<'static>>]> {
    match error.kind() {
        Kind::AnyOf { context } | Kind::OneOfNotValid { context } => Some(context),
        _ => None,
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Fit {
    has_right_type: bool,
    depth_of_first_error: usize,
}

fn fit(branch: &[ValidationError], place: &str) -> Fit {
    let fits = causes(branch.iter()).into_iter().map(|cause| {
        let inner = branches(cause).unwrap_or_default();
        let is_other_type = cause.instance_path().as_str() == place
            && matches!(cause.kind(), Kind::Type { .. } | Kind::Constant { .. });
        let depth = cause.instance_path().as_str().matches('/').count();
        let of_branches = inner.iter().map(|branch| fit(branch, place)).max();
        of_branches.unwrap_or(Fit {
            has_right_type: !is_other_type,
            depth_of_first_error: depth,
        })
    });
    fits.min().unwrap_or_default()
}

fn explain<'e, 'i>(error: &'e ValidationError<'i>, found: &mut Vec<&'e ValidationError<'i>>) {
    let place = error.instance_path().as_str();
    if dispatch::unknown_type(error).is_some() {
        found.push(error);
        return;
    }
    let fits = branches(error).unwrap_or_default().iter();
    let mut fits: Vec<_> = fits.map(|branch| (fit(branch, place), branch)).collect();
    fits.sort_by_key(|(fit, _)| std::cmp::Reverse(*fit));
    match fits.as_slice() {
        [(best_fit, best), rest @ ..]
            if rest
                .first()
                .is_none_or(|(next, _)| best_fit.has_right_type && next < best_fit) =>
        {
            for cause in causes(best.iter()) {
                explain(cause, found);
            }
        }
        _ => found.push(error),
    }
}

fn allowed_forms(error: &ValidationError) -> String {
    let place = error.instance_path().as_str();
    let mut forms = Vec::new();
    for branch in branches(error).unwrap_or_default() {
        let Some(cause) = causes(branch.iter()).into_iter().next() else {
            continue;
        };
        let inner = cause.instance_path().as_str().strip_prefix(place);
        let at = inner.filter(|inner| !inner.is_empty());
        let at = at.map_or(String::new(), |inner| format!("{inner}: "));
        let form = at + &message(cause);
        if !forms.contains(&form) {
            forms.push(form);
        }
    }
    format!(
        "the value fits none of the allowed forms ({})",
        forms.join("; ")
    )
}

fn message(error: &ValidationError) -> String {
    match error.kind() {
        Kind::AnyOf { .. } | Kind::OneOfNotValid { .. } => {
            dispatch::unknown_type(error).unwrap_or_else(|| allowed_forms(error))
        }
        Kind::AdditionalProperties { unexpected } | Kind::UnevaluatedProperties { unexpected } => {
            format!("not allowed here: {}", unexpected.join(", "))
        }
        _ => error.masked_with("the value").to_string(),
    }
}

fn rule(schema: &str, error: &ValidationError) -> String {
    let location = error.absolute_keyword_location().map(ToString::to_string);
    let part = PARTS.iter().find_map(|(uri, file, _)| {
        let pointer = location.as_ref()?.strip_prefix(uri)?;
        Some(format!("{file}{pointer}"))
    });
    part.unwrap_or_else(|| format!("{schema}#{}", error.schema_path()))
}

fn diagnostic(schema: &str, error: &ValidationError) -> Diagnostic {
    let instance: &Value = error.instance();
    let value = match instance {
        Value::Object(_) | Value::Array(_) => None,
        Value::String(text) => Some(Cow::Borrowed(text.as_str())),
        value => Some(Cow::Owned(value.to_string())),
    };
    Diagnostic {
        rule: rule(schema, error),
        severity: Severity::Violation,
        component: error.kind().keyword().to_owned(),
        subject: Subject::at(error.instance_path().to_string()),
        path: Vec::new(),
        value: value.map(Cow::into_owned),
        message: message(error),
    }
}
