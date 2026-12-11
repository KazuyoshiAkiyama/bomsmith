---
title: "Example: cli-convert"
---

# Example: cli-convert

SPDX 2.3 in, SPDX 3.0.1 out. 1 losses. The
[conversion rules](../conversion-rules.html) explain each row.
[Standalone viewer](cli-convert-viewer.html).

<iframe src="cli-convert-viewer.html" title="spdx3tohtml: cli-convert"
  style="width:100%;height:640px;border:1px solid #ccc"></iframe>

## Where each SPDX 2.3 element went

| SPDX 2.3 element | Became (SPDX 3.0.1) | Also produced | Dropped |
| --- | --- | --- | --- |
| document SPDXRef-DOCUMENT "d" | SpdxDocument "d" | creationInfo/created -> CreationInfo; creationInfo/creators -> CreationInfo, SoftwareAgent "t", Tool "t"; dataLicense -> simplelicensing_LicenseExpression |  |
| package SPDXRef-p "p" | software_Package "p" | licenseConcluded -> simplelicensing_LicenseExpression, Relationship | downloadLocation (no-assertion) |

## Losses

What the conversion dropped, and why. No field is dropped silently:
every loss is listed here.

| Pattern | Location | Detail |
| --- | --- | --- |
| no-assertion | package SPDXRef-p downloadLocation | NOASSERTION |
