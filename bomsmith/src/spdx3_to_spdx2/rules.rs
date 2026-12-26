//! The rules of the conversion to SPDX 2.3, for section 11 of `docs/conversion-rules.md`.

use super::loss_kind::LossKind;
use crate::mapping::{self, RELATIONSHIPS};

/// The properties that the conversion reads: the kind of node, the property, the field of SPDX 2.3, and the losses.
const PROPERTIES: &[(&str, &str, &str, &[LossKind])] = &[
    (
        "SpdxDocument",
        "name",
        "name",
        &[LossKind::UnsupportedProperty],
    ),
    ("SpdxDocument", "comment", "comment", &[]),
    (
        "SpdxDocument",
        "creationInfo",
        "creationInfo",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "SpdxDocument",
        "dataLicense",
        "dataLicense",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "SpdxDocument",
        "rootElement",
        "documentDescribes",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "SpdxDocument",
        "element",
        "(none: the elements are written by their own rules)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "SpdxDocument",
        "namespaceMap",
        "externalDocumentRefs/externalDocumentId",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "SpdxDocument",
        "import",
        "externalDocumentRefs",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_Sbom (root)",
        "rootElement",
        "documentDescribes",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_Sbom (root)",
        "element",
        "(none)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_Sbom (root)",
        "name",
        "(none: the name of the document)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_Sbom (root)",
        "creationInfo",
        "(none: the creation information of the document)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "CreationInfo (document)",
        "created",
        "creationInfo/created",
        &[],
    ),
    (
        "CreationInfo (document)",
        "createdBy",
        "creationInfo/creators",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "CreationInfo (document)",
        "createdUsing",
        "creationInfo/creators",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "CreationInfo (document)",
        "specVersion",
        "(none: 3.0.1)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "CreationInfo (document)",
        "comment",
        "creationInfo/comment",
        &[],
    ),
    (
        "CreationInfo (annotation)",
        "created",
        "annotationDate",
        &[],
    ),
    (
        "CreationInfo (annotation)",
        "createdBy",
        "annotator",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "CreationInfo (annotation)",
        "createdUsing",
        "annotator",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "CreationInfo (annotation)",
        "specVersion",
        "(none: 3.0.1)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "NamespaceMap",
        "prefix",
        "externalDocumentRefs/externalDocumentId",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "NamespaceMap",
        "namespace",
        "externalDocumentRefs/spdxDocument",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "ExternalMap",
        "externalSpdxId",
        "externalDocumentRefs/spdxDocument",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "ExternalMap",
        "locationHint",
        "externalDocumentRefs/spdxDocument",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "ExternalMap",
        "verifiedUsing",
        "externalDocumentRefs/checksum",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_Package",
        "name",
        "name",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_Package",
        "software_packageVersion",
        "versionInfo",
        &[],
    ),
    (
        "software_Package",
        "suppliedBy",
        "supplier",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_Package",
        "originatedBy",
        "originator",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_Package",
        "software_downloadLocation",
        "downloadLocation",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_Package",
        "software_homePage",
        "homepage",
        &[LossKind::UnsupportedProperty],
    ),
    ("software_Package", "software_sourceInfo", "sourceInfo", &[]),
    (
        "software_Package",
        "software_copyrightText",
        "copyrightText",
        &[],
    ),
    ("software_Package", "summary", "summary", &[]),
    ("software_Package", "description", "description", &[]),
    ("software_Package", "comment", "comment", &[]),
    (
        "software_Package",
        "software_attributionText",
        "attributionTexts",
        &[],
    ),
    (
        "software_Package",
        "software_primaryPurpose",
        "primaryPackagePurpose",
        &[LossKind::UnsupportedProperty],
    ),
    ("software_Package", "releaseTime", "releaseDate", &[]),
    ("software_Package", "builtTime", "builtDate", &[]),
    ("software_Package", "validUntilTime", "validUntilDate", &[]),
    (
        "software_Package",
        "verifiedUsing",
        "checksums",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_Package",
        "verifiedUsing",
        "packageVerificationCode",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_Package",
        "software_packageUrl",
        "externalRefs (PACKAGE-MANAGER, purl)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_Package",
        "externalIdentifier",
        "externalRefs",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_Package",
        "software_contentIdentifier",
        "externalRefs",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_Package",
        "externalRef",
        "externalRefs",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_Package",
        "creationInfo",
        "(none: the creation information of the document)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_File (distribution file of a package)",
        "name",
        "packageFileName",
        &[],
    ),
    (
        "software_File (distribution file of a package)",
        "software_fileKind",
        "(none: file)",
        &[],
    ),
    (
        "software_File (distribution file of a package)",
        "verifiedUsing",
        "checksums",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_File (distribution file of a package)",
        "creationInfo",
        "(none: the creation information of the document)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_File",
        "name",
        "fileName",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_File",
        "software_primaryPurpose",
        "fileTypes",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_File",
        "software_additionalPurpose",
        "fileTypes",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_File",
        "contentType",
        "fileTypes",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_File",
        "verifiedUsing",
        "checksums",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_File",
        "software_copyrightText",
        "copyrightText",
        &[],
    ),
    ("software_File", "comment", "comment", &[]),
    (
        "software_File",
        "software_attributionText",
        "attributionTexts",
        &[],
    ),
    (
        "software_File",
        "originatedBy",
        "fileContributors",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_File",
        "software_fileKind",
        "(none: file)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_File",
        "creationInfo",
        "(none: the creation information of the document)",
        &[LossKind::UnsupportedProperty],
    ),
    ("software_Snippet", "name", "name", &[]),
    (
        "software_Snippet",
        "software_snippetFromFile",
        "snippetFromFile",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_Snippet",
        "software_byteRange",
        "ranges",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_Snippet",
        "software_lineRange",
        "ranges",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "software_Snippet",
        "software_copyrightText",
        "copyrightText",
        &[],
    ),
    ("software_Snippet", "comment", "comment", &[]),
    (
        "software_Snippet",
        "software_attributionText",
        "attributionTexts",
        &[],
    ),
    (
        "software_Snippet",
        "creationInfo",
        "(none: the creation information of the document)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "PositiveIntegerRange",
        "beginIntegerRange",
        "ranges/startPointer",
        &[],
    ),
    (
        "PositiveIntegerRange",
        "endIntegerRange",
        "ranges/endPointer",
        &[],
    ),
    (
        "Hash",
        "algorithm",
        "checksums/algorithm",
        &[LossKind::UnsupportedProperty],
    ),
    ("Hash", "hashValue", "checksums/checksumValue", &[]),
    (
        "PackageVerificationCode",
        "algorithm",
        "checksums/algorithm",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "PackageVerificationCode",
        "hashValue",
        "checksums/checksumValue",
        &[],
    ),
    (
        "PackageVerificationCode",
        "packageVerificationCodeExcludedFile",
        "packageVerificationCode/packageVerificationCodeExcludedFiles",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "ExternalIdentifier",
        "externalIdentifierType",
        "externalRefs/referenceType",
        &[],
    ),
    (
        "ExternalIdentifier",
        "identifier",
        "externalRefs/referenceLocator",
        &[],
    ),
    ("ExternalIdentifier", "comment", "externalRefs/comment", &[]),
    (
        "ExternalRef",
        "externalRefType",
        "externalRefs/referenceType",
        &[],
    ),
    (
        "ExternalRef",
        "locator",
        "externalRefs/referenceLocator",
        &[],
    ),
    ("ExternalRef", "comment", "externalRefs/comment", &[]),
    (
        "software_ContentIdentifier",
        "software_contentIdentifierType",
        "externalRefs/referenceType",
        &[],
    ),
    (
        "software_ContentIdentifier",
        "software_contentIdentifierValue",
        "externalRefs/referenceLocator",
        &[],
    ),
    (
        "software_ContentIdentifier",
        "comment",
        "externalRefs/comment",
        &[],
    ),
    (
        "Relationship",
        "from",
        "spdxElementId, relatedSpdxElement",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "Relationship",
        "to",
        "relatedSpdxElement, spdxElementId",
        &[],
    ),
    (
        "Relationship",
        "relationshipType",
        "relationshipType",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "Relationship",
        "scope",
        "relationshipType",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "Relationship",
        "comment",
        "comment",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "Relationship",
        "completeness",
        "(none: NONE or NOASSERTION)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "Relationship",
        "extension",
        "(the retreated entry)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "Relationship",
        "creationInfo",
        "(none: the creation information of the document)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "CdxPropertiesExtension (of a relationship or an annotation)",
        "extension_cdxProperty",
        "(the retreated entries)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "CdxPropertyEntry",
        "extension_cdxPropName",
        "(the kind of the entry)",
        &[],
    ),
    (
        "CdxPropertyEntry",
        "extension_cdxPropValue",
        "(the retreated entry)",
        &[],
    ),
    (
        "Relationship (field of its owner)",
        "from",
        "(the owner of the field)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "Relationship (field of its owner)",
        "to",
        "(the value of the field)",
        &[],
    ),
    (
        "Relationship (field of its owner)",
        "relationshipType",
        "(the field)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "Relationship (field of its owner)",
        "creationInfo",
        "(none: the creation information of the document)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "Annotation",
        "subject",
        "(the owner of the annotation)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "Annotation",
        "annotationType",
        "annotationType",
        &[LossKind::UnsupportedProperty],
    ),
    ("Annotation", "statement", "comment", &[]),
    (
        "Annotation",
        "creationInfo",
        "annotationDate, annotator",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "Annotation",
        "extension",
        "(the retreated entry)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "Annotation (license information of a package)",
        "subject",
        "(the package)",
        &[],
    ),
    (
        "Annotation (license information of a package)",
        "annotationType",
        "(none: other)",
        &[],
    ),
    (
        "Annotation (license information of a package)",
        "statement",
        "licenseInfoFromFiles",
        &[],
    ),
    (
        "Annotation (license information of a package)",
        "creationInfo",
        "(none: the creation information of the document)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "Person, Organization, Tool, SoftwareAgent",
        "name",
        "(the name in the string)",
        &[],
    ),
    (
        "Person, Organization, Tool, SoftwareAgent",
        "externalIdentifier",
        "(the address in the string)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "Person, Organization, Tool, SoftwareAgent",
        "creationInfo",
        "(none: the creation information of the document)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "ExternalIdentifier (of an actor)",
        "externalIdentifierType",
        "(the type of the address)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "ExternalIdentifier (of an actor)",
        "identifier",
        "(the address in the string)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "simplelicensing_LicenseExpression",
        "simplelicensing_licenseExpression",
        "the license expression",
        &[],
    ),
    (
        "simplelicensing_LicenseExpression",
        "simplelicensing_licenseListVersion",
        "creationInfo/licenseListVersion",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "simplelicensing_LicenseExpression",
        "simplelicensing_customIdToUri",
        "(none: the definition of the license)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "simplelicensing_LicenseExpression",
        "creationInfo",
        "(none: the creation information of the document)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "DictionaryEntry",
        "key",
        "(none: the definition of the license)",
        &[],
    ),
    (
        "DictionaryEntry",
        "value",
        "(none: the definition of the license)",
        &[],
    ),
    (
        "expandedlicensing_ConjunctiveLicenseSet, expandedlicensing_DisjunctiveLicenseSet",
        "expandedlicensing_member",
        "the members of the expression",
        &[],
    ),
    (
        "expandedlicensing_ConjunctiveLicenseSet, expandedlicensing_DisjunctiveLicenseSet",
        "creationInfo",
        "(none: the creation information of the document)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "expandedlicensing_OrLaterOperator",
        "expandedlicensing_subjectLicense",
        "the license of the expression",
        &[],
    ),
    (
        "expandedlicensing_OrLaterOperator",
        "creationInfo",
        "(none: the creation information of the document)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "expandedlicensing_WithAdditionOperator",
        "expandedlicensing_subjectExtendableLicense",
        "the license of the expression",
        &[],
    ),
    (
        "expandedlicensing_WithAdditionOperator",
        "expandedlicensing_subjectAddition",
        "the exception of the expression",
        &[],
    ),
    (
        "expandedlicensing_WithAdditionOperator",
        "creationInfo",
        "(none: the creation information of the document)",
        &[LossKind::UnsupportedProperty],
    ),
    (
        "expandedlicensing_CustomLicense",
        "simplelicensing_licenseText",
        "extractedText",
        &[],
    ),
    ("expandedlicensing_CustomLicense", "name", "name", &[]),
    ("expandedlicensing_CustomLicense", "comment", "comment", &[]),
    (
        "expandedlicensing_CustomLicense",
        "expandedlicensing_seeAlso",
        "seeAlsos",
        &[],
    ),
    (
        "expandedlicensing_CustomLicense",
        "creationInfo",
        "(none: the creation information of the document)",
        &[LossKind::UnsupportedProperty],
    ),
];

pub fn rules() -> String {
    let properties = PROPERTIES.iter().map(|(kind, property, field, losses)| {
        let losses: Vec<_> = losses.iter().map(|loss| loss.name()).collect();
        let losses = if losses.is_empty() {
            "-".to_owned()
        } else {
            losses.join(",")
        };
        format!("prop\t{kind}\t{property}\t{field}\t{losses}\n")
    });
    let mut types = Vec::new();
    for row in RELATIONSHIPS {
        if !types.contains(&(row.spdx3, row.scope)) {
            types.push((row.spdx3, row.scope));
        }
    }
    let relationships = types.into_iter().filter_map(|(kind, scope)| {
        let (rows, _) = mapping::relationship_rows(kind, scope);
        let (row, _, _) = mapping::relationship_from_spdx3(&rows, "A", "B")?;
        Some(format!(
            "rel\t{kind}\t{}\t{}\t{}\n",
            scope.unwrap_or("-"),
            row.spdx2,
            row.is_swapped
        ))
    });
    let losses =
        LossKind::ALL.map(|loss| format!("pattern\t{}\t{}\n", loss.pattern(), loss.meaning()));
    properties.chain(relationships).chain(losses).collect()
}
