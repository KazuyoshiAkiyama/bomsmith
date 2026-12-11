---
title: "Example: document-ref-names"
---

# Example: document-ref-names

SPDX 2.3 in, SPDX 3.0.1 out. 2 losses. The
[conversion rules](../conversion-rules.html) explain each row.
[Standalone viewer](document-ref-names-viewer.html).

<iframe src="document-ref-names-viewer.html" title="spdx3tohtml: document-ref-names"
  style="width:100%;height:640px;border:1px solid #ccc"></iframe>

## Where each SPDX 2.3 element went

| SPDX 2.3 element | Became (SPDX 3.0.1) | Also produced | Dropped |
| --- | --- | --- | --- |
| document SPDXRef-DOCUMENT "d" | SpdxDocument "d" | creationInfo/created -> CreationInfo; creationInfo/creators -> CreationInfo, SoftwareAgent "t", Tool "t"; externalDocumentRefs -> ExternalMap, Hash, NamespaceMap; dataLicense -> simplelicensing_LicenseExpression; documentDescribes -> Relationship, software_Sbom |  |
| package SPDXRef-p "p" | software_Package "p" | licenseDeclared -> DictionaryEntry, simplelicensing_LicenseExpression, Relationship | downloadLocation (no-assertion); filesAnalyzed (files-analyzed) |

## Losses

What the conversion dropped, and why. No field is dropped silently:
every loss is listed here.

| Pattern | Location | Detail |
| --- | --- | --- |
| no-assertion | package SPDXRef-p downloadLocation | NOASSERTION |
| files-analyzed | package SPDXRef-p filesAnalyzed | false |
