//! The rules of SPDX 2.3 that its JSON Schema does not state.

use std::collections::{BTreeSet, HashMap, HashSet};

use bomsmith_check::syntax::{hash_digits, is_cpe_22, is_cpe_23, is_package_url, license_problem};
use bomsmith_model::diagnostic::Outcome;

use bomsmith_model::json::Json;

use super::found::Found;

#[derive(Default)]
struct Defined<'a> {
    elements: HashSet<&'a str>,
    licenses: HashSet<&'a str>,
    documents: HashSet<&'a str>,
}

struct Checker<'a> {
    defined: Defined<'a>,
    problems: HashMap<&'a str, Vec<(&'static str, String)>>,
    found: Found,
}

fn items<'a>(owner: &'a Json, key: &str) -> impl Iterator<Item = (usize, &'a Json)> {
    let items = owner.get(key).and_then(Json::as_array).unwrap_or_default();
    items.iter().enumerate()
}

fn text<'a>(owner: &'a Json, key: &str) -> Option<&'a str> {
    owner.get(key)?.as_text()
}

fn of_other_document(reference: &str) -> Option<&str> {
    let (document, _) = reference.split_once(':')?;
    document.starts_with("DocumentRef-").then_some(document)
}

fn states_nothing(text: &str) -> bool {
    matches!(text, "" | "NONE" | "NOASSERTION")
}

impl<'a> Checker<'a> {
    fn define(
        &mut self,
        id: Option<&'a str>,
        at: String,
        to: impl for<'d> Fn(&'d mut Defined<'a>) -> &'d mut HashSet<&'a str>,
    ) {
        if let Some(id) = id
            && !to(&mut self.defined).insert(id)
        {
            self.found
                .violation("duplicate-id", at, id, "the identifier is not unique");
        }
    }

    fn define_all(&mut self, document: &'a Json) {
        self.define(text(document, "SPDXID"), "/SPDXID".to_owned(), |d| {
            &mut d.elements
        });
        for list in ["packages", "files", "snippets"] {
            for (i, element) in items(document, list) {
                self.define(
                    text(element, "SPDXID"),
                    format!("/{list}/{i}/SPDXID"),
                    |d| &mut d.elements,
                );
            }
        }
        for (i, license) in items(document, "hasExtractedLicensingInfos") {
            let at = format!("/hasExtractedLicensingInfos/{i}/licenseId");
            self.define(text(license, "licenseId"), at, |d| &mut d.licenses);
        }
        for (i, reference) in items(document, "externalDocumentRefs") {
            let at = format!("/externalDocumentRefs/{i}/externalDocumentId");
            self.define(text(reference, "externalDocumentId"), at, |d| {
                &mut d.documents
            });
        }
    }

    fn reference(&mut self, reference: &str, at: impl Fn() -> String) {
        let problem = match of_other_document(reference) {
            Some(document) if self.defined.documents.contains(document) => {
                if !reference.ends_with(':') {
                    return;
                }
                "the reference has no identifier after the colon"
            }
            Some(_) => "externalDocumentRefs does not declare the document",
            None if self.defined.elements.contains(reference) => return,
            None => "no element of the document has this identifier",
        };
        self.found
            .violation("undefined-reference", at(), reference, problem);
    }

    /// In tag-value, these fields can also have the name of a file.
    fn reference_or_name(&mut self, reference: Option<&str>, at: impl Fn() -> String) {
        let is_reference = |text: &&str| text.starts_with("SPDXRef-") || text.contains(":SPDXRef-");
        if let Some(reference) = reference.filter(is_reference) {
            self.reference(reference, at);
        }
    }

    fn license(&mut self, expression: &'a str, at: impl Fn() -> String) {
        if states_nothing(expression) {
            return;
        }
        let defined = &self.defined;
        let problems = self
            .problems
            .entry(expression)
            .or_insert_with(|| license_problems(defined, expression));
        for (rule, message) in problems.clone() {
            self.found.violation(rule, at(), expression, &message);
        }
    }

    fn licenses(&mut self, element: &'a Json, at: &str) {
        for key in ["licenseConcluded", "licenseDeclared"] {
            if let Some(expression) = text(element, key) {
                self.license(expression, || format!("{at}/{key}"));
            }
        }
        for key in [
            "licenseInfoFromFiles",
            "licenseInfoInFiles",
            "licenseInfoInSnippets",
        ] {
            for (i, license) in items(element, key) {
                if let Some(expression) = license.as_text() {
                    self.license(expression, || format!("{at}/{key}/{i}"));
                }
            }
        }
    }

    fn checksum(&mut self, checksum: &Json, at: &str) {
        let algorithm = text(checksum, "algorithm").unwrap_or_default();
        let Some((digits, value)) = hash_digits(algorithm).zip(text(checksum, "checksumValue"))
        else {
            return;
        };
        if value.len() != digits {
            let message = format!("a value of {algorithm} has {digits} hexadecimal digits");
            let at = format!("{at}/checksumValue");
            self.found.warning("checksum-length", at, value, &message);
        }
    }

    fn checksums(&mut self, element: &Json, at: &str) {
        for (i, checksum) in items(element, "checksums") {
            self.checksum(checksum, &format!("{at}/checksums/{i}"));
        }
    }

    fn external_ref(&mut self, reference: &Json, at: &str) {
        let Some(locator) = text(reference, "referenceLocator") else {
            return;
        };
        let (rule, is_valid, message) = match text(reference, "referenceType") {
            Some("purl") => (
                "package-url",
                is_package_url(locator),
                "not a valid Package URL",
            ),
            Some("cpe22Type") => ("cpe", is_cpe_22(locator), "not a valid CPE 2.2 name"),
            Some("cpe23Type") => ("cpe", is_cpe_23(locator), "not a valid CPE 2.3 name"),
            _ => return,
        };
        if !is_valid {
            self.found
                .violation(rule, format!("{at}/referenceLocator"), locator, message);
        }
    }

    fn check(&mut self, document: &'a Json) {
        for (i, reference) in items(document, "externalDocumentRefs") {
            if let Some(checksum) = reference.get("checksum") {
                self.checksum(checksum, &format!("/externalDocumentRefs/{i}/checksum"));
            }
        }
        for (i, id) in items(document, "documentDescribes") {
            if let Some(id) = id.as_text() {
                self.reference(id, || format!("/documentDescribes/{i}"));
            }
        }
        for (i, package) in items(document, "packages") {
            let at = format!("/packages/{i}");
            self.licenses(package, &at);
            self.checksums(package, &at);
            for (n, id) in items(package, "hasFiles") {
                if let Some(id) = id.as_text() {
                    self.reference(id, || format!("{at}/hasFiles/{n}"));
                }
            }
            for (n, reference) in items(package, "externalRefs") {
                self.external_ref(reference, &format!("{at}/externalRefs/{n}"));
            }
        }
        for (i, file) in items(document, "files") {
            let at = format!("/files/{i}");
            self.licenses(file, &at);
            self.checksums(file, &at);
            for (n, dependency) in items(file, "fileDependencies") {
                let at = || format!("{at}/fileDependencies/{n}");
                self.reference_or_name(dependency.as_text(), at);
            }
            if !items(file, "checksums").any(|(_, c)| text(c, "algorithm") == Some("SHA1")) {
                let message = "a file needs a SHA1 checksum";
                let name = text(file, "fileName").unwrap_or_default();
                self.found.warning("file-checksum", at, name, message);
            }
        }
        for (i, snippet) in items(document, "snippets") {
            let at = format!("/snippets/{i}");
            self.licenses(snippet, &at);
            if let Some(file) = text(snippet, "snippetFromFile") {
                self.reference(file, || format!("{at}/snippetFromFile"));
            }
            for (n, range) in items(snippet, "ranges") {
                for end in ["startPointer", "endPointer"] {
                    let reference = range.get(end).and_then(|end| text(end, "reference"));
                    let at = || format!("{at}/ranges/{n}/{end}/reference");
                    self.reference_or_name(reference, at);
                }
            }
        }
        for (i, relationship) in items(document, "relationships") {
            for key in ["spdxElementId", "relatedSpdxElement"] {
                if let Some(id) = text(relationship, key)
                    && !(key == "relatedSpdxElement" && matches!(id, "NONE" | "NOASSERTION"))
                {
                    self.reference(id, || format!("/relationships/{i}/{key}"));
                }
            }
        }
    }
}

fn license_problems(defined: &Defined, expression: &str) -> Vec<(&'static str, String)> {
    if let Some(problem) = license_problem(expression) {
        return vec![(
            "license-expression",
            format!("not a valid license expression: {problem}"),
        )];
    }
    if expression.contains("AdditionRef-") {
        let message = "not a valid license expression: SPDX 2.3 has no AdditionRef";
        return vec![("license-expression", message.to_owned())];
    }
    let words = expression.split([' ', '\t', '\r', '\n', '(', ')']);
    let references: BTreeSet<&str> = words
        .filter(|word| word.contains("LicenseRef-"))
        .map(|word| word.trim_end_matches('+'))
        .collect();
    let undefined = references.into_iter().filter_map(|word| {
        let message = match of_other_document(word) {
            Some(document) if defined.documents.contains(document) => return None,
            Some(document) => format!("externalDocumentRefs does not declare {document}"),
            None if defined.licenses.contains(word) => return None,
            None => format!("hasExtractedLicensingInfos does not define {word}"),
        };
        Some(("undefined-license", message))
    });
    undefined.collect()
}

pub fn check(document: &Json) -> Outcome {
    let mut checker = Checker {
        defined: Defined::default(),
        problems: HashMap::new(),
        found: Found::new("spdx2"),
    };
    checker.define_all(document);
    checker.check(document);
    Outcome {
        id: "core",
        diagnostics: checker.found.diagnostics,
    }
}
