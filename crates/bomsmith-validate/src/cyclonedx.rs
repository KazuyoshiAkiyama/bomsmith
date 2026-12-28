//! The rules of CycloneDX 1.6 that its JSON Schema does not state.

use std::collections::HashSet;

use bomsmith_check::syntax::{hash_digits, is_cpe_22, is_cpe_23, is_package_url, license_problem};
use bomsmith_model::diagnostic::Outcome;
use bomsmith_model::json::{Json, pointer_key};

use super::found::Found;

/// In the schema, a text with one of these keys, or in a list with one of them, is always a reference.
const REFERENCES: [&str; 27] = [
    "algorithmRef",
    "algorithms",
    "assemblies",
    "assessor",
    "auth",
    "claims",
    "counterClaims",
    "counterEvidence",
    "cryptoRefArray",
    "dependencies",
    "dependsOn",
    "encr",
    "evidence",
    "integ",
    "ke",
    "mitigationStrategies",
    "parent",
    "prf",
    "provides",
    "ref",
    "requirement",
    "requirements",
    "signatureAlgorithmRef",
    "subjectPublicKeyRef",
    "subjects",
    "target",
    "tools",
];

#[derive(Clone, Copy)]
enum Step<'a> {
    Key(&'a str),
    Index(usize),
}

#[derive(Clone, Copy)]
struct Path<'a> {
    parent: Option<&'a Path<'a>>,
    step: Step<'a>,
}

impl<'a> Path<'a> {
    /// The key of the value, or of the list that holds it.
    fn key(&self) -> &'a str {
        match (self.step, self.parent) {
            (Step::Key(key), _) => key,
            (Step::Index(_), Some(parent)) => parent.key(),
            (Step::Index(_), None) => "",
        }
    }

    fn pointer(&self) -> String {
        let parent = self.parent.map(Path::pointer).unwrap_or_default();
        match self.step {
            Step::Key(key) => format!("{parent}/{}", pointer_key(key)),
            Step::Index(index) => format!("{parent}/{index}"),
        }
    }
}

fn visit<'a>(value: &'a Json, path: Option<&Path>, seen: &mut impl FnMut(&'a Json, &Path)) {
    if let Some(path) = path {
        seen(value, path);
    }
    match value {
        Json::Object(object) => {
            for (key, value) in object {
                visit(
                    value,
                    Some(&Path {
                        parent: path,
                        step: Step::Key(key),
                    }),
                    seen,
                );
            }
        }
        Json::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                visit(
                    item,
                    Some(&Path {
                        parent: path,
                        step: Step::Index(index),
                    }),
                    seen,
                );
            }
        }
        _ => {}
    }
}

fn check_text(text: &str, path: &Path, ids: &HashSet<&str>, found: &mut Found) {
    let (rule, message) = match path.key() {
        "purl" if !is_package_url(text) => ("package-url", "not a valid Package URL".to_owned()),
        "cpe" if !is_cpe_22(text) && !is_cpe_23(text) => ("cpe", "not a valid CPE name".to_owned()),
        "expression" if path.parent.is_some_and(|owner| owner.key() == "licenses") => {
            let Some(problem) = license_problem(text) else {
                return;
            };
            (
                "license-expression",
                format!("not a valid license expression: {problem}"),
            )
        }
        key if REFERENCES.contains(&key)
            && !text.starts_with("urn:cdx:")
            && !ids.contains(text) =>
        {
            let message = "no part of the document has this bom-ref";
            return found.warning("undefined-reference", path.pointer(), text, message);
        }
        _ => return,
    };
    found.violation(rule, path.pointer(), text, &message);
}

fn check_hash(hash: &Json, path: &Path, found: &mut Found) {
    let text = |key| hash.get(key).and_then(Json::as_text);
    let Some((algorithm, value)) = text("alg").zip(text("content")) else {
        return;
    };
    if let Some(digits) = hash_digits(algorithm).filter(|digits| *digits != value.len()) {
        let message = format!("a value of {algorithm} has {digits} hexadecimal digits");
        found.warning(
            "checksum-length",
            path.pointer() + "/content",
            value,
            &message,
        );
    }
}

pub fn check(document: &Json) -> Outcome {
    let mut found = Found::new("cyclonedx");
    let mut ids = HashSet::new();
    visit(document, None, &mut |value, path| {
        if let (Json::Text(id), Step::Key("bom-ref")) = (value, path.step)
            && !ids.insert(id.as_str())
        {
            found.violation(
                "duplicate-id",
                path.pointer(),
                id,
                "the bom-ref is not unique",
            );
        }
    });
    visit(document, None, &mut |value, path| match value {
        Json::Text(text) => check_text(text, path, &ids, &mut found),
        Json::Object(_) if path.key() == "hashes" => check_hash(value, path, &mut found),
        _ => {}
    });
    Outcome {
        id: "core",
        diagnostics: found.diagnostics,
    }
}
