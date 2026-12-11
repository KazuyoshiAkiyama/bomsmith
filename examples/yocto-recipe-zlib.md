---
title: "Example: yocto-recipe-zlib"
---

# Example: yocto-recipe-zlib

SPDX 2.3 in, SPDX 3.0.1 out. 1 losses. The
[conversion rules](../conversion-rules.html) explain each row.
[Standalone viewer](yocto-recipe-zlib-viewer.html).

<iframe src="yocto-recipe-zlib-viewer.html" title="spdx3tohtml: yocto-recipe-zlib"
  style="width:100%;height:640px;border:1px solid #ccc"></iframe>

## Where each SPDX 2.3 element went

| SPDX 2.3 element | Became (SPDX 3.0.1) | Also produced | Dropped |
| --- | --- | --- | --- |
| document SPDXRef-DOCUMENT "recipe-zlib" | SpdxDocument "recipe-zlib" | creationInfo/created -> CreationInfo; creationInfo/creators -> CreationInfo, SoftwareAgent "OpenEmbedded Core create-spdx.bbclass", Tool "OpenEmbedded Core create-spdx.bbclass"; dataLicense -> simplelicensing_LicenseExpression |  |
| package SPDXRef-Recipe-zlib "zlib" | software_Package "zlib" | supplier -> Organization "OpenEmbedded"; licenseDeclared -> simplelicensing_LicenseExpression, Relationship; licenseConcluded -> Relationship | downloadLocation (no-assertion) |
| relationship SPDXRef-DOCUMENT DESCRIBES SPDXRef-Recipe-zlib | Relationship describes from SPDXRef-DOCUMENT to SPDXRef-Recipe-zlib | software_Sbom |  |

## Losses

What the conversion dropped, and why. No field is dropped silently:
every loss is listed here.

| Pattern | Location | Detail |
| --- | --- | --- |
| no-assertion | package SPDXRef-Recipe-zlib downloadLocation | NOASSERTION |
