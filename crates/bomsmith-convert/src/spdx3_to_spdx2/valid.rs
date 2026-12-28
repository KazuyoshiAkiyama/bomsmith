use std::collections::HashSet;

use super::context::DocumentNames;
use super::identifiers::{DOCUMENT_ID, DOCUMENT_REF};
use super::loss_kind::LossKind;
use super::read::{Loss, State, Synthesized};
use super::{NO_ASSERTION, field, of_document};
use crate::mapping;
use crate::spdx2_to_spdx3::{Owner, Place, operands};
use bomsmith_fmt_spdx2::document::{Document, ExtractedLicensingInfo, File, Package, Snippet};
use bomsmith_model::graph::Term;

const EPOCH: &str = "1970-01-01T00:00:00Z";
const CREATOR: &str = "Tool: bomsmith";
const NAME: &str = "document";
const NAMESPACE: &str = "https://spdx.org/spdxdocs/bomsmith-document";

struct Validity<'a> {
    document_node: &'a Term,
    state: &'a mut State,
}

impl Validity<'_> {
    fn filled(&mut self, place: Place, value: &str) -> String {
        let reason = "SPDX 2.3 requires this field, and the node has no value for it.";
        self.state.synthesized.push(Synthesized {
            place,
            value: value.to_owned(),
            reason: reason.to_owned(),
        });
        value.to_owned()
    }

    fn removed(&mut self, place: &Place, detail: &str) {
        self.state.losses.push(Loss {
            kind: LossKind::InvalidOutput,
            node: self.document_node.clone(),
            detail: format!("{}: {detail}", place.to_json()),
            property: None,
            unplaced: None,
            is_reported_with_creation_info: false,
        });
    }

    fn retain<T>(
        &mut self,
        items: &mut Vec<T>,
        place: impl Fn(&T) -> Place,
        mut is_valid: impl FnMut(&T) -> bool,
    ) {
        items.retain(|item| {
            let is_kept = is_valid(item);
            if !is_kept {
                self.removed(&place(item), "element removed");
            }
            is_kept
        });
    }
}

fn package_expressions(p: &Package) -> impl Iterator<Item = &String> {
    p.license_concluded
        .iter()
        .chain(&p.license_declared)
        .chain(&p.license_info_from_files)
}

fn file_expressions(f: &File) -> impl Iterator<Item = &String> {
    f.license_concluded.iter().chain(&f.license_info_in_files)
}

fn snippet_expressions(s: &Snippet) -> impl Iterator<Item = &String> {
    s.license_concluded
        .iter()
        .chain(&s.license_info_in_snippets)
}

/// Fills each field that SPDX 2.3 requires. Then it removes each part that breaks a rule of section 10.2 of
/// `docs/development/mapping/spdx2-spdx3.md`. The conversion makes no such part, so a removal shows a defect.
pub(super) fn make_valid(document: &mut Document, document_node: &Term, state: &mut State) {
    let mut validity = Validity {
        document_node,
        state,
    };
    fill(document, &mut validity);
    validity.retain(
        &mut document.external_document_refs,
        |_| of_document("externalDocumentRefs"),
        |r| !r.document.is_empty(),
    );
    let names = DocumentNames::new(document.external_document_refs.iter().map(|r| &r.id));
    let is_external =
        |reference: &str| reference.starts_with(DOCUMENT_REF) && names.has_document_of(reference);
    let are_known = |expressions: Vec<&String>| {
        expressions.into_iter().all(|e| {
            operands(e)
                .into_iter()
                .all(|o| !o.starts_with(DOCUMENT_REF) || is_external(o))
        })
    };
    let mut ids: HashSet<String> = HashSet::new();
    let whole = |owner, id: &String| field(owner, id, "");
    validity.retain(
        &mut document.packages,
        |p| whole(Owner::Package, &p.id),
        |p| {
            !p.id.is_empty()
                && are_known(package_expressions(p).collect())
                && ids.insert(p.id.clone())
        },
    );
    validity.retain(
        &mut document.files,
        |f| whole(Owner::File, &f.id),
        |f| {
            !f.id.is_empty()
                && !f.checksums.is_empty()
                && are_known(file_expressions(f).collect())
                && ids.insert(f.id.clone())
        },
    );
    validity.retain(
        &mut document.snippets,
        |s| whole(Owner::Snippet, &s.id),
        |s| {
            let has_parts = !s.id.is_empty() && !s.from_file.is_empty() && !s.ranges.is_empty();
            has_parts && are_known(snippet_expressions(s).collect()) && ids.insert(s.id.clone())
        },
    );
    let is_element = |reference: &str| ids.contains(reference) || is_external(reference);
    validity.retain(
        &mut document.describes,
        |_| of_document("documentDescribes"),
        |id| is_element(id),
    );
    validity.retain(
        &mut document.relationships,
        |r| Place::Relationship(r.clone()),
        |r| {
            (r.element == DOCUMENT_ID || is_element(&r.element))
                && (r.related == DOCUMENT_ID
                    || is_element(&r.related)
                    || mapping::is_keyword(&r.related))
        },
    );
    let mut defined = HashSet::new();
    validity.retain(
        &mut document.licenses,
        |l| whole(Owner::License, &l.id),
        |l| defined.insert(l.id.clone()),
    );
    let expressions = document.packages.iter().flat_map(package_expressions);
    let expressions = expressions.chain(document.files.iter().flat_map(file_expressions));
    let expressions = expressions.chain(document.snippets.iter().flat_map(snippet_expressions));
    let used = expressions
        .flat_map(|expression| operands(expression))
        .filter(|operand| operand.starts_with("LicenseRef-"));
    let undefined: Vec<String> = used
        .filter(|id| defined.insert((*id).to_owned()))
        .map(str::to_owned)
        .collect();
    for id in undefined {
        validity.filled(field(Owner::License, &id, "licenseId"), &id);
        let extracted_text =
            Some(validity.filled(field(Owner::License, &id, "extractedText"), NO_ASSERTION));
        document.licenses.push(ExtractedLicensingInfo {
            id,
            extracted_text,
            ..ExtractedLicensingInfo::default()
        });
    }
}

fn fill(document: &mut Document, validity: &mut Validity) {
    if document.name.is_empty() {
        document.name = validity.filled(of_document("name"), NAME);
    }
    if document.namespace.is_empty() {
        document.namespace = validity.filled(of_document("documentNamespace"), NAMESPACE);
    }
    let creation = &mut document.creation_info;
    creation
        .created
        .get_or_insert_with(|| validity.filled(of_document("creationInfo/created"), EPOCH));
    if creation.creators.0.is_empty() {
        validity.filled(
            of_document("creationInfo/creators"),
            &format!("[\"{CREATOR}\"]"),
        );
        creation.creators.0.push(CREATOR.to_owned());
    }
    for p in &mut document.packages {
        if p.name.is_empty() {
            p.name = validity.filled(field(Owner::Package, &p.id, "name"), NO_ASSERTION);
        }
        let place = || field(Owner::Package, &p.id, "downloadLocation");
        p.download_location
            .get_or_insert_with(|| validity.filled(place(), NO_ASSERTION));
    }
    for f in document.files.iter_mut().filter(|f| f.name.is_empty()) {
        f.name = validity.filled(field(Owner::File, &f.id, "fileName"), NO_ASSERTION);
    }
    for l in &mut document.licenses {
        let place = || field(Owner::License, &l.id, "extractedText");
        l.extracted_text
            .get_or_insert_with(|| validity.filled(place(), NO_ASSERTION));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bomsmith_fmt_spdx2::document::Relationship;

    #[test]
    fn a_part_that_is_not_valid_becomes_a_loss() {
        let package = |id: &str, license: Option<&str>| Package {
            id: id.to_owned(),
            license_concluded: license.map(str::to_owned),
            ..Package::default()
        };
        let relationship = |element: &str, related: &str| Relationship {
            element: element.to_owned(),
            kind: "DEPENDS_ON".to_owned(),
            related: related.to_owned(),
            ..Relationship::default()
        };
        let mut document = Document {
            packages: vec![
                package("SPDXRef-a", None),
                package("SPDXRef-a", None),
                package("SPDXRef-b", Some("DocumentRef-x:LicenseRef-y")),
            ],
            describes: vec!["SPDXRef-a".to_owned(), "SPDXRef-gone".to_owned()],
            relationships: vec![
                relationship("SPDXRef-a", "SPDXRef-DOCUMENT"),
                relationship("SPDXRef-a", "SPDXRef-gone"),
                relationship("SPDXRef-gone", "SPDXRef-a"),
            ],
            ..Document::default()
        };
        let mut state = State::default();
        make_valid(&mut document, &Term::Iri("urn:d".into()), &mut state);
        assert_eq!(document.packages.len(), 1);
        assert_eq!(document.describes, ["SPDXRef-a"]);
        assert_eq!(document.relationships.len(), 1);
        assert_eq!(document.relationships[0].related, "SPDXRef-DOCUMENT");
        assert_eq!(state.losses.len(), 5);
        assert!((state.losses.iter()).all(|loss| matches!(loss.kind, LossKind::InvalidOutput)));
    }
}
