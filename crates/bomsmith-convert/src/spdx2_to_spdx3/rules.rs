//! The table of the fields, for `docs/conversion-rules.md`.

use super::loss_kind::LossKind::{self, *};

struct FieldRule {
    owner: &'static str,
    key: &'static str,
    target: &'static str,
    losses: &'static [LossKind],
}

const fn field(
    owner: &'static str,
    key: &'static str,
    target: &'static str,
    losses: &'static [LossKind],
) -> FieldRule {
    FieldRule {
        owner,
        key,
        target,
        losses,
    }
}

const FIELDS: &[FieldRule] = &[
    field("document", "spdxVersion", "(none)", &[UnknownValue]),
    field("document", "SPDXID", "(none)", &[]),
    field("document", "documentNamespace", "(none)", &[Spelling]),
    field(
        "document",
        "dataLicense",
        "dataLicense (a LicenseExpression)",
        &[EmptyValue],
    ),
    field("document", "name", "name", &[]),
    field(
        "document",
        "externalDocumentRefs",
        "import (ExternalMap), namespaceMap (NamespaceMap)",
        &[Spelling, UnknownValue],
    ),
    field("document", "comment", "comment", &[]),
    field(
        "document",
        "documentDescribes",
        "describes relationship, Sbom rootElement",
        &[UnresolvedReference, RelationshipSource, Spelling],
    ),
    field(
        "document",
        "annotations",
        "Annotation",
        &[Spelling, UnknownValue, Actor],
    ),
    field("document", "revieweds", "Annotation (review)", &[Actor]),
    field("document", "creationInfo/created", "created", &[]),
    field(
        "document",
        "creationInfo/creators",
        "createdBy, createdUsing",
        &[Spelling, Actor],
    ),
    field("document", "creationInfo/comment", "comment", &[]),
    field(
        "document",
        "creationInfo/licenseListVersion",
        "licenseListVersion of every LicenseExpression",
        &[Spelling, UnmappedField],
    ),
    field("license", "licenseId", "(none)", &[]),
    field(
        "license",
        "extractedText",
        "simplelicensing_licenseText",
        &[],
    ),
    field("license", "name", "name", &[]),
    field("license", "comment", "comment", &[]),
    field("license", "seeAlsos", "expandedlicensing_seeAlso", &[]),
    field("package", "SPDXID", "(none)", &[]),
    field("package", "name", "name", &[]),
    field("package", "versionInfo", "software_packageVersion", &[]),
    field(
        "package",
        "packageFileName",
        "software_File, hasDistributionArtifact relationship",
        &[],
    ),
    field(
        "package",
        "supplier",
        "suppliedBy",
        &[Spelling, NoAssertion, EmptyValue, Actor],
    ),
    field(
        "package",
        "originator",
        "originatedBy",
        &[Spelling, NoAssertion, EmptyValue, Actor],
    ),
    field(
        "package",
        "downloadLocation",
        "software_downloadLocation",
        &[NoAssertion, EmptyValue],
    ),
    field("package", "filesAnalyzed", "(none)", &[FilesAnalyzed]),
    field(
        "package",
        "packageVerificationCode",
        "verifiedUsing (PackageVerificationCode)",
        &[],
    ),
    field(
        "package",
        "checksums",
        "verifiedUsing (Hash)",
        &[Spelling, UnknownValue],
    ),
    field(
        "package",
        "homepage",
        "software_homePage",
        &[NoAssertion, EmptyValue],
    ),
    field("package", "sourceInfo", "software_sourceInfo", &[]),
    field(
        "package",
        "licenseConcluded",
        "relationship hasConcludedLicense to a LicenseExpression",
        &[EmptyValue],
    ),
    field(
        "package",
        "licenseInfoFromFiles",
        "Annotation (other)",
        &[LicenseInfoFromFiles],
    ),
    field(
        "package",
        "licenseDeclared",
        "relationship hasDeclaredLicense to a LicenseExpression",
        &[EmptyValue],
    ),
    field("package", "licenseComments", "(none)", &[LicenseComments]),
    field(
        "package",
        "copyrightText",
        "software_copyrightText",
        &[EmptyValue],
    ),
    field("package", "summary", "summary", &[]),
    field("package", "description", "description", &[]),
    field("package", "comment", "comment", &[]),
    field(
        "package",
        "externalRefs",
        "packageUrl, externalIdentifier, contentIdentifier, externalRef",
        &[Spelling, ExternalRefType],
    ),
    field(
        "package",
        "attributionTexts",
        "software_attributionText",
        &[],
    ),
    field(
        "package",
        "primaryPackagePurpose",
        "software_primaryPurpose",
        &[Spelling, UnknownValue],
    ),
    field("package", "releaseDate", "releaseTime", &[]),
    field("package", "builtDate", "builtTime", &[]),
    field("package", "validUntilDate", "validUntilTime", &[]),
    field(
        "package",
        "annotations",
        "Annotation",
        &[Spelling, UnknownValue, Actor],
    ),
    field(
        "package",
        "hasFiles",
        "contains relationship",
        &[UnresolvedReference, RelationshipSource, Spelling],
    ),
    field("file", "SPDXID", "(none)", &[]),
    field("file", "fileName", "name, software_fileKind", &[]),
    field(
        "file",
        "fileTypes",
        "software_primaryPurpose, software_additionalPurpose, contentType",
        &[Spelling, FileContentType, UnknownValue],
    ),
    field(
        "file",
        "checksums",
        "verifiedUsing (Hash)",
        &[Spelling, UnknownValue],
    ),
    field(
        "file",
        "licenseConcluded",
        "relationship hasConcludedLicense to a LicenseExpression",
        &[EmptyValue],
    ),
    field(
        "file",
        "licenseInfoInFiles",
        "relationship hasDeclaredLicense to a LicenseExpression",
        &[NoAssertion, EmptyValue, LicenseInfoJoined],
    ),
    field("file", "licenseComments", "(none)", &[LicenseComments]),
    field(
        "file",
        "copyrightText",
        "software_copyrightText",
        &[EmptyValue],
    ),
    field("file", "comment", "comment", &[]),
    field("file", "noticeText", "(none)", &[NoticeText]),
    field(
        "file",
        "fileContributors",
        "originatedBy (Person)",
        &[Spelling],
    ),
    field("file", "attributionTexts", "software_attributionText", &[]),
    field(
        "file",
        "annotations",
        "Annotation",
        &[Spelling, UnknownValue, Actor],
    ),
    field("file", "fileDependencies", "(none)", &[DeprecatedField]),
    field("snippet", "SPDXID", "(none)", &[]),
    field(
        "snippet",
        "snippetFromFile",
        "software_snippetFromFile, contains relationship",
        &[UnresolvedReference, SnippetRange],
    ),
    field(
        "snippet",
        "ranges",
        "software_byteRange, software_lineRange",
        &[SnippetRange],
    ),
    field(
        "snippet",
        "licenseConcluded",
        "relationship hasConcludedLicense to a LicenseExpression",
        &[EmptyValue],
    ),
    field(
        "snippet",
        "licenseInfoInSnippets",
        "relationship hasDeclaredLicense to a LicenseExpression",
        &[NoAssertion, EmptyValue, LicenseInfoJoined],
    ),
    field("snippet", "licenseComments", "(none)", &[LicenseComments]),
    field(
        "snippet",
        "copyrightText",
        "software_copyrightText",
        &[EmptyValue],
    ),
    field("snippet", "comment", "comment", &[]),
    field("snippet", "name", "name", &[]),
    field(
        "snippet",
        "attributionTexts",
        "software_attributionText",
        &[],
    ),
    field(
        "snippet",
        "annotations",
        "Annotation",
        &[Spelling, UnknownValue, Actor],
    ),
    field(
        "relationship",
        "*",
        "Relationship or LifecycleScopedRelationship, by the relationship table",
        &[RelationshipType, UnresolvedReference, RelationshipSource],
    ),
];

const FIELDS_WITHOUT_INFORMATION: &[[&str; 4]] = &[
    [
        "document",
        "SPDXID",
        "always",
        "It is the local part of the document IRI.",
    ],
    [
        "document",
        "spdxVersion",
        "the value is SPDX-2.3 or empty",
        "The output is SPDX 3.0.1 and says so in specVersion. An empty value names no version.",
    ],
    [
        "document",
        "documentNamespace",
        "always",
        "It is the prefix of every IRI of the document.",
    ],
    [
        "document",
        "creationInfo/creators",
        "the value is the empty array",
        "An empty list names no creator.",
    ],
    [
        "package",
        "SPDXID",
        "always",
        "It is the local part of the element IRI.",
    ],
    [
        "file",
        "SPDXID",
        "always",
        "It is the local part of the element IRI.",
    ],
    [
        "snippet",
        "SPDXID",
        "always",
        "It is the local part of the element IRI.",
    ],
    [
        "license",
        "licenseId",
        "always",
        "It is the local part of the license IRI.",
    ],
    [
        "package",
        "filesAnalyzed",
        "the value is true",
        "true is the default (SPDX 2.3 clause 7.8).",
    ],
];

pub fn rules() -> String {
    let fields = FIELDS.iter().map(
        |FieldRule {
             owner,
             key,
             target,
             losses,
         }| {
            let losses: Vec<_> = losses.iter().map(|kind| kind.name()).collect();
            let losses = if losses.is_empty() {
                "-".to_owned()
            } else {
                losses.join(",")
            };
            format!("field\t{owner}\t{key}\t{target}\t{losses}\n")
        },
    );
    let without_information = FIELDS_WITHOUT_INFORMATION
        .iter()
        .map(|row| format!("noinfo\t{}\n", row.join("\t")));
    let patterns = LossKind::ALL
        .iter()
        .map(|kind| format!("pattern\t{}\t{}\n", kind.pattern(), kind.meaning()));
    fields.chain(without_information).chain(patterns).collect()
}
