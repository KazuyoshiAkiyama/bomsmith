---
title: "Example: demo"
---

# Example: demo

SPDX 2.3 in, SPDX 3.0.1 out. 2 losses. The
[conversion rules](../conversion-rules.html) explain each row.
[Standalone viewer](demo-viewer.html).

<iframe src="demo-viewer.html" title="spdx3tohtml: demo"
  style="width:100%;height:640px;border:1px solid #ccc"></iframe>

## Where each SPDX 2.3 element went

| SPDX 2.3 element | Became (SPDX 3.0.1) | Also produced | Dropped |
| --- | --- | --- | --- |
| document SPDXRef-DOCUMENT "demo" | SpdxDocument "demo" | creationInfo/created -> CreationInfo; creationInfo/creators -> CreationInfo, ExternalIdentifier, Person "Jane Doe", Tool "builder-1.0"; dataLicense -> simplelicensing_LicenseExpression; documentDescribes -> Relationship, software_Sbom |  |
| package SPDXRef-app "app" | software_Package "app" | externalRefs -> ExternalIdentifier; checksums -> Hash; supplier -> Organization "Acme"; licenseConcluded -> simplelicensing_LicenseExpression, Relationship; licenseDeclared -> simplelicensing_LicenseExpression, Relationship | downloadLocation (no-assertion); filesAnalyzed (files-analyzed) |
| package SPDXRef-lib "lib" | software_Package "lib" | licenseConcluded -> DictionaryEntry, simplelicensing_LicenseExpression, Relationship; checksums -> Hash, software_File "lib.tgz"; packageFileName -> software_File "lib.tgz", Relationship |  |
| file SPDXRef-f1 "./main.c" | software_File "./main.c" | checksums -> Hash; licenseConcluded -> simplelicensing_LicenseExpression, Relationship; licenseInfoInFiles -> simplelicensing_LicenseExpression, Relationship |  |
| extracted license LicenseRef-acme "Acme" | expandedlicensing_CustomLicense "Acme" |  |  |
| relationship SPDXRef-DOCUMENT DESCRIBES SPDXRef-app | Relationship describes from SPDXRef-DOCUMENT to SPDXRef-app | software_Sbom |  |
| relationship SPDXRef-lib DEPENDENCY_OF SPDXRef-app | Relationship dependsOn from SPDXRef-app to SPDXRef-lib |  |  |
| relationship SPDXRef-lib CONTAINS SPDXRef-f1 | Relationship contains from SPDXRef-lib to SPDXRef-f1 |  |  |
| relationship SPDXRef-app BUILD_DEPENDENCY_OF SPDXRef-lib | LifecycleScopedRelationship dependsOn from SPDXRef-lib to SPDXRef-app |  |  |
| relationship SPDXRef-f1 DEPENDS_ON NONE | Relationship dependsOn from SPDXRef-f1 to NoneElement |  |  |

## Losses

What the conversion dropped, and why. No field is dropped silently:
every loss is listed here.

| Pattern | Location | Detail |
| --- | --- | --- |
| no-assertion | package SPDXRef-app downloadLocation | NOASSERTION |
| files-analyzed | package SPDXRef-app filesAnalyzed | false |
