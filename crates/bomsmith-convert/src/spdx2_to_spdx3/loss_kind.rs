macro_rules! loss_kinds {
    ($($kind:ident $name:literal $meaning:literal)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(crate) enum LossKind {
            $($kind,)*
        }

        impl LossKind {
            pub(crate) const ALL: &[LossKind] = &[$(LossKind::$kind,)*];

            pub(crate) fn name(self) -> &'static str {
                match self {
                    $(LossKind::$kind => $name,)*
                }
            }

            pub(crate) fn meaning(self) -> &'static str {
                match self {
                    $(LossKind::$kind => $meaning,)*
                }
            }
        }
    };
}

loss_kinds! {
    NoAssertion "no-assertion"
    "A NONE or NOASSERTION keyword has no SPDX 3 property to hold it, so it is dropped."
    EmptyValue "empty-value"
    "The value is empty or only white space, so it states nothing. SPDX 3 gets NoAssertionLicense for a license and NOASSERTION for a copyright text, and no property for the other fields, so the empty text does not come back."
    FilesAnalyzed "files-analyzed"
    "SPDX 3 has no property for filesAnalyzed, so the value false is dropped."
    LicenseInfoFromFiles "license-info-from-files"
    "A member of licenseInfoFromFiles is empty, holds the separator of the list, or names a DocumentRef- that the document does not list with a namespace, so the list would not come back from its annotation and is dropped."
    LicenseComments "license-comments"
    "SPDX 3 has no property for licenseComments, so the text is dropped."
    ExternalRefType "external-ref-type"
    "The external reference type is outside the mapping table, so it is written as a plain external reference of type other, or it is in the table under another category, so it is written by its type and only the category is dropped."
    FileContentType "file-content-type"
    "A file has more than one content type and SPDX 3 keeps only the first."
    NoticeText "notice-text"
    "SPDX 3 has no property for noticeText, so the text is dropped."
    DeprecatedField "deprecated-field"
    "A deprecated SPDX 2.3 field has no SPDX 3 counterpart, so it is dropped."
    RelationshipType "relationship-type"
    "The relationship type is outside the mapping table, or SPDX 3 cannot tell it from another type (PATCH_APPLIED and PATCH_FOR)."
    RelationshipSource "relationship-source"
    "The conversion gives one relationship for a documentDescribes or hasFiles member and for a relationship entry, so the conversion to SPDX 2.3 adds a DESCRIBES relationship or a documentDescribes member that the input did not have, or drops hasFiles."
    Spelling "spelling"
    "The conversion to SPDX 2.3 writes the value in the spelling that SPDX 2.3 gives it, so the original spelling, which is the detail, does not come back."
    UnresolvedReference "unresolved-reference"
    "A reference names no element of the document or of a listed external document, so what would point at it is dropped."
    UnknownValue "unknown-value"
    "An enumerated value is outside the mapping table, so it is replaced by other or dropped."
    Actor "actor"
    "An actor string is not Person, Organization or Tool followed by a name, or is not allowed in this field, so it is dropped."
    LicenseInfoJoined "license-info-joined"
    "Several license expressions of one file or snippet are joined into one expression with AND."
    SnippetRange "snippet-range"
    "A snippet range has no SPDX 3 form, is a second range of its kind, names another file, or has a form that the conversion to SPDX 2.3 writes in another way, or a snippet is of a file of an external document, so the range or the snippet is dropped or rewritten."
    UnmappedField "unmapped-field"
    "No rule maps this field or its value has an unexpected type, so it is dropped."
    UnreadInput "unread-input"
    "The reader did not read this part of the input, so it is not converted."
    LoneSurrogate "lone-surrogate"
    "The input has a Unicode escape from \\ud800 to \\udfff that is not part of a pair, which is no character, so U+FFFD takes its place. The original value shows the escape as text."
    RepeatedIdentifier "repeated-identifier"
    "The input gives one identifier to more than one element, or one namespace to more than one external document reference, so the output has one node for them and does not say which value came from which one."
}

impl LossKind {
    pub(crate) fn pattern(self) -> String {
        format!("spdx2-to-spdx3/{}", self.name())
    }
}
