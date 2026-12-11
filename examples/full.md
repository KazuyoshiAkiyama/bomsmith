---
title: "Example: full"
---

# Example: full

SPDX 2.3 in, SPDX 3.0.1 out. 7 losses. The
[conversion rules](../conversion-rules.html) explain each row.
[Standalone viewer](full-viewer.html).

<iframe src="full-viewer.html" title="spdx3tohtml: full"
  style="width:100%;height:640px;border:1px solid #ccc"></iframe>

## Where each SPDX 2.3 element went

| SPDX 2.3 element | Became (SPDX 3.0.1) | Also produced | Dropped |
| --- | --- | --- | --- |
| document SPDXRef-DOCUMENT "MARK-doc-name" | SpdxDocument "MARK-doc-name" | creationInfo/comment -> CreationInfo; creationInfo/created -> CreationInfo; creationInfo/creators -> CreationInfo, ExternalIdentifier, Organization "MARK-creator-org", Person "MARK-creator-nested (x (y@z.example))", Person "MARK-creator-person", Tool "MARK-creator-tool-1.0"; annotations -> CreationInfo, ExternalIdentifier, Person "MARK-doc-annotator", Annotation; revieweds -> CreationInfo, Pers... |  |
| package SPDXRef-Pkg "MARK-pkg-name" | software_Package "MARK-pkg-name" | externalRefs -> software_ContentIdentifier, ExternalIdentifier, ExternalRef; annotations -> CreationInfo, SoftwareAgent "MARK-pkg-annotator-tool", Tool "MARK-pkg-annotator-tool", Annotation; licenseConcluded -> DictionaryEntry, simplelicensing_LicenseExpression, Relationship; originator -> ExternalIdentifier, Person "MARK-pkg-originator"; supplier -> ExternalIdentifier, Organization "MARK-pkg-s... | licenseInfoFromFiles (license-info-from-files); licenseComments (license-comments) |
| file SPDXRef-File "./MARK-file-name.c" | software_File "./MARK-file-name.c" | annotations -> CreationInfo, Organization "MARK-file-annotator", Annotation; checksums -> Hash; fileContributors -> Person "MARK-file-contributor"; licenseInfoInFiles -> simplelicensing_LicenseExpression, Relationship; licenseConcluded -> simplelicensing_LicenseExpression, Relationship | licenseComments (license-comments); noticeText (notice-text); fileDependencies (deprecated-field) |
| snippet SPDXRef-Snip "MARK-snip-name" | software_Snippet "MARK-snip-name" | annotations -> CreationInfo, Person "MARK-snip-annotator", Annotation; ranges -> PositiveIntegerRange; licenseInfoInSnippets -> simplelicensing_LicenseExpression, Relationship; licenseConcluded -> simplelicensing_LicenseExpression, Relationship; snippetFromFile -> Relationship | licenseInfoInSnippets (license-info-joined); licenseComments (license-comments) |
| extracted license LicenseRef-Mark "MARK-lic-name" | expandedlicensing_CustomLicense "MARK-lic-name" |  |  |
| relationship SPDXRef-DOCUMENT DESCRIBES SPDXRef-Pkg | Relationship describes from SPDXRef-DOCUMENT to SPDXRef-Pkg | software_Sbom |  |
| relationship SPDXRef-File BUILD_DEPENDENCY_OF SPDXRef-Pkg | LifecycleScopedRelationship dependsOn from SPDXRef-Pkg to SPDXRef-File |  |  |
| relationship SPDXRef-Pkg DEPENDS_ON NONE | Relationship dependsOn from SPDXRef-Pkg to NoneElement |  |  |
| relationship SPDXRef-Pkg GENERATED_FROM DocumentRef-other:SPDXRef-Recipe |  | Hash, Relationship |  |
| relationship SPDXRef-File GENERATED_FROM DocumentRef-other:SPDXRef-Recipe |  | Hash, Relationship |  |

## Losses

What the conversion dropped, and why. No field is dropped silently:
every loss is listed here.

| Pattern | Location | Detail |
| --- | --- | --- |
| license-info-from-files | package SPDXRef-Pkg licenseInfoFromFiles | MIT |
| license-comments | package SPDXRef-Pkg licenseComments | MARK-pkg-licenseComments |
| license-comments | file SPDXRef-File licenseComments | MARK-file-licenseComments |
| notice-text | file SPDXRef-File noticeText | MARK-file-notice |
| deprecated-field | file SPDXRef-File fileDependencies | SPDXRef-Other |
| license-info-joined | snippet SPDXRef-Snip licenseInfoInSnippets | LGPL-2.1-only, MPL-2.0 |
| license-comments | snippet SPDXRef-Snip licenseComments | MARK-snip-licenseComments |
