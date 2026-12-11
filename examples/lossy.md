---
title: "Example: lossy"
---

# Example: lossy

SPDX 2.3 in, SPDX 3.0.1 out. 35 losses. The
[conversion rules](../conversion-rules.html) explain each row.
[Standalone viewer](lossy-viewer.html).

<iframe src="lossy-viewer.html" title="spdx3tohtml: lossy"
  style="width:100%;height:640px;border:1px solid #ccc"></iframe>

## Where each SPDX 2.3 element went

| SPDX 2.3 element | Became (SPDX 3.0.1) | Also produced | Dropped |
| --- | --- | --- | --- |
| document SPDXRef-DOCUMENT "lossy" | SpdxDocument "lossy" | creationInfo/created -> CreationInfo; creationInfo/creators -> CreationInfo, SoftwareAgent "lossy-maker-1.0", Tool "lossy-maker-1.0"; externalDocumentRefs -> ExternalMap, Hash, NamespaceMap; creationInfo/licenseListVersion -> simplelicensing_LicenseExpression; documentDescribes -> Relationship, software_Sbom | externalDocumentRefs (unknown-value); documentDescribes (unresolved-reference); creationInfo/creators (actor) |
| package SPDXRef-P1 "p1" | software_Package "p1" | annotations -> CreationInfo, Annotation; externalRefs -> ExternalRef; checksums -> Hash | supplier (no-assertion); originator (actor); downloadLocation (no-assertion); filesAnalyzed (files-analyzed); checksums (unknown-value); homepage (no-assertion); licenseInfoFromFiles (license-info-from-files); licenseComments (license-comments); externalRefs (external-ref-type); primaryPackagePurpose (unknown-value); annotations (actor); annotations (unknown-value); hasFiles (unresolved-reference) |
| package SPDXRef-P2 "p2" | software_Package "p2" |  | externalRefs (external-ref-type) |
| file SPDXRef-F1 "./f1.txt" | software_File "./f1.txt" | checksums -> Hash; licenseInfoInFiles -> simplelicensing_LicenseExpression, Relationship | fileTypes (unknown-value); fileTypes (file-content-type); licenseInfoInFiles (no-assertion); licenseInfoInFiles (license-info-joined); licenseComments (license-comments); noticeText (notice-text); fileDependencies (deprecated-field) |
| snippet SPDXRef-S1 "" | software_Snippet | ranges -> PositiveIntegerRange; licenseInfoInSnippets -> Relationship; snippetFromFile -> Relationship | ranges (snippet-range); licenseComments (license-comments) |
| snippet SPDXRef-S2 "" | software_Snippet |  | snippetFromFile (unresolved-reference) |
| snippet SPDXRef-S3 "" | software_Snippet | snippetFromFile -> Relationship | ranges (snippet-range) |
| snippet SPDXRef-S4 "" | software_Snippet | ranges -> PositiveIntegerRange; snippetFromFile -> Relationship | ranges (snippet-range) |
| relationship SPDXRef-P1 PATCH_APPLIED SPDXRef-P2 | Relationship patchedBy from SPDXRef-P2 to SPDXRef-P1 |  | relationship-type |
| relationship SPDXRef-P1 FROBNICATES SPDXRef-P2 |  |  | relationship-type |
| relationship SPDXRef-P1 DEPENDS_ON DocumentRef-missing:SPDXRef-Y |  |  | unresolved-reference |
| relationship SPDXRef-P2 DEPENDS_ON DocumentRef-ext:SPDXRef-Z |  | Hash, Relationship |  |

## Losses

What the conversion dropped, and why. No field is dropped silently:
every loss is listed here.

| Pattern | Location | Detail |
| --- | --- | --- |
| unknown-value | document externalDocumentRefs | WHIRLPOOL |
| unresolved-reference | document documentDescribes | DocumentRef-missing:SPDXRef-X |
| actor | document creationInfo/creators | Robot: x |
| no-assertion | package SPDXRef-P1 supplier | NOASSERTION |
| actor | package SPDXRef-P1 originator | Tool: maker |
| no-assertion | package SPDXRef-P1 downloadLocation | NOASSERTION |
| files-analyzed | package SPDXRef-P1 filesAnalyzed | false |
| unknown-value | package SPDXRef-P1 checksums | CRC32 |
| no-assertion | package SPDXRef-P1 homepage | NONE |
| license-info-from-files | package SPDXRef-P1 licenseInfoFromFiles | MIT |
| license-comments | package SPDXRef-P1 licenseComments | package license comment |
| external-ref-type | package SPDXRef-P1 externalRefs | OTHER custom-type |
| unknown-value | package SPDXRef-P1 primaryPackagePurpose | GADGET |
| actor | package SPDXRef-P1 annotations | Nobody |
| unknown-value | package SPDXRef-P1 annotations | AUDIT |
| unresolved-reference | package SPDXRef-P1 hasFiles | DocumentRef-missing:SPDXRef-F |
| external-ref-type | package SPDXRef-P2 externalRefs | SECURITY purl |
| unknown-value | file SPDXRef-F1 fileTypes | GIZMO |
| file-content-type | file SPDXRef-F1 fileTypes | BINARY |
| no-assertion | file SPDXRef-F1 licenseInfoInFiles | NOASSERTION |
| license-info-joined | file SPDXRef-F1 licenseInfoInFiles | MIT, GPL-2.0-only |
| license-comments | file SPDXRef-F1 licenseComments | file license comment |
| notice-text | file SPDXRef-F1 noticeText | a notice |
| deprecated-field | file SPDXRef-F1 fileDependencies | SPDXRef-F2 |
| snippet-range | snippet SPDXRef-S1 ranges | byte 20-30 |
| license-comments | snippet SPDXRef-S1 licenseComments | snippet license comment |
| unresolved-reference | snippet SPDXRef-S2 snippetFromFile | DocumentRef-missing:SPDXRef-F |
| snippet-range | snippet SPDXRef-S3 ranges | byte 0-5 |
| snippet-range | snippet SPDXRef-S4 ranges | line 4-6 |
| relationship-type | relationship | PATCH_APPLIED |
| relationship-type | relationship | FROBNICATES |
| unresolved-reference | relationship | DocumentRef-missing:SPDXRef-Y |
| unread-input | input-path | 1 |
| deprecated-field | input-path | [{"name":"proj"}] |
| unread-input | input-path | "x" |
