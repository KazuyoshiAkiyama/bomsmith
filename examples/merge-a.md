---
title: "Example: merge-a"
---

# Example: merge-a

SPDX 2.3 in, SPDX 3.0.1 out. 3 losses. The
[conversion rules](../conversion-rules.html) explain each row.
[Standalone viewer](merge-a-viewer.html).

<iframe src="merge-a-viewer.html" title="spdx3tohtml: merge-a"
  style="width:100%;height:640px;border:1px solid #ccc"></iframe>

## Where each SPDX 2.3 element went

| SPDX 2.3 element | Became (SPDX 3.0.1) | Also produced | Dropped |
| --- | --- | --- | --- |
| document SPDXRef-DOCUMENT "app-a" | SpdxDocument "app-a" | creationInfo/created -> CreationInfo; creationInfo/creators -> CreationInfo, Organization "Acme", Tool "build-a-1.0"; dataLicense -> simplelicensing_LicenseExpression; documentDescribes -> Relationship, software_Sbom |  |
| package SPDXRef-app "app" | software_Package "app" | supplier -> Organization "Acme"; licenseConcluded -> simplelicensing_LicenseExpression, Relationship; licenseDeclared -> simplelicensing_LicenseExpression, Relationship | downloadLocation (no-assertion); filesAnalyzed (files-analyzed) |
| package SPDXRef-zlib "zlib" | software_Package "zlib" | checksums -> Hash; supplier -> Organization "zlib"; licenseConcluded -> simplelicensing_LicenseExpression, Relationship; licenseDeclared -> simplelicensing_LicenseExpression, Relationship | filesAnalyzed (files-analyzed) |
| relationship SPDXRef-DOCUMENT DESCRIBES SPDXRef-app | Relationship describes from SPDXRef-DOCUMENT to SPDXRef-app | software_Sbom |  |
| relationship SPDXRef-app DEPENDS_ON SPDXRef-zlib | Relationship dependsOn from SPDXRef-app to SPDXRef-zlib |  |  |

## Losses

What the conversion dropped, and why. No field is dropped silently:
every loss is listed here.

| Pattern | Location | Detail |
| --- | --- | --- |
| no-assertion | package SPDXRef-app downloadLocation | NOASSERTION |
| files-analyzed | package SPDXRef-app filesAnalyzed | false |
| files-analyzed | package SPDXRef-zlib filesAnalyzed | false |
