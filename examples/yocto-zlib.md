---
title: "Example: yocto-zlib"
---

# Example: yocto-zlib

SPDX 2.3 in, SPDX 3.0.1 out. 1 losses. The
[conversion rules](../conversion-rules.html) explain each row.
[Standalone viewer](yocto-zlib-viewer.html).

<iframe src="yocto-zlib-viewer.html" title="spdx3tohtml: yocto-zlib"
  style="width:100%;height:640px;border:1px solid #ccc"></iframe>

## Where each SPDX 2.3 element went

| SPDX 2.3 element | Became (SPDX 3.0.1) | Also produced | Dropped |
| --- | --- | --- | --- |
| document SPDXRef-DOCUMENT "zlib" | SpdxDocument "zlib" | creationInfo/created -> CreationInfo; creationInfo/creators -> CreationInfo, SoftwareAgent "OpenEmbedded Core create-spdx.bbclass", Tool "OpenEmbedded Core create-spdx.bbclass"; externalDocumentRefs -> ExternalMap, Hash, NamespaceMap; dataLicense -> simplelicensing_LicenseExpression |  |
| package SPDXRef-Package-zlib "zlib" | software_Package "zlib" | supplier -> Organization "OpenEmbedded"; licenseDeclared -> simplelicensing_LicenseExpression, Relationship; licenseConcluded -> Relationship; hasFiles -> Relationship | downloadLocation (no-assertion) |
| file SPDXRef-PackagedFile-zlib-1 "usr/lib/libz.so.1" | software_File "usr/lib/libz.so.1" | checksums -> Hash; licenseConcluded -> Relationship |  |
| relationship SPDXRef-DOCUMENT DESCRIBES SPDXRef-Package-zlib | Relationship describes from SPDXRef-DOCUMENT to SPDXRef-Package-zlib | software_Sbom |  |
| relationship SPDXRef-Package-zlib GENERATED_FROM DocumentRef-recipe-zlib:SPDXRef-Recipe-zlib |  | Hash, Relationship |  |
| relationship SPDXRef-Package-zlib CONTAINS SPDXRef-PackagedFile-zlib-1 | Relationship contains from SPDXRef-Package-zlib to SPDXRef-PackagedFile-zlib-1 |  |  |
| relationship SPDXRef-PackagedFile-zlib-1 GENERATED_FROM NOASSERTION | Relationship generates from NoAssertionElement to SPDXRef-PackagedFile-zlib-1 |  |  |

## Losses

What the conversion dropped, and why. No field is dropped silently:
every loss is listed here.

| Pattern | Location | Detail |
| --- | --- | --- |
| no-assertion | package SPDXRef-Package-zlib downloadLocation | NOASSERTION |
