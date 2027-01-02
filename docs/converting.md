# How convert and restore keep values

[Japanese](ja/converting.md)

`bomsmith convert` writes an SBOM in another format, and `bomsmith restore` gives the input back from the output and a loss list. This document specifies where a value of the input goes, which values count as losses, and what `restore` does with an output that someone edited. [Convert an SBOM](usage.md#convert-an-sbom) and [Restore the input](usage.md#restore-the-input) describe the command lines.

## Where a value goes

A value of the input goes to a place in the output with the same meaning, to a note in the output, or to the loss list. A few values, such as some `NOASSERTION`, are in none of them, because the reverse conversion writes them on its own. The [conversion rules](conversion-rules.md) give the place for each field of SPDX 2.3.

### One package in the output

The examples in this document use this SPDX 2.3 input. `shop` depends on `log`, and `vendorNote` is a field that SPDX 2.3 does not define.

```json
{
  "spdxVersion": "SPDX-2.3",
  "dataLicense": "CC0-1.0",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "shop",
  "documentNamespace": "https://example.org/shop",
  "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: scanner-1.0"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-shop",
      "name": "shop",
      "versionInfo": "1.0",
      "downloadLocation": "NOASSERTION",
      "filesAnalyzed": false
    },
    {
      "SPDXID": "SPDXRef-log",
      "name": "log",
      "versionInfo": "2.0",
      "downloadLocation": "https://example.org/log-2.0.tgz",
      "filesAnalyzed": false,
      "licenseDeclared": "MIT",
      "packageFileName": "log-2.0.tgz",
      "primaryPackagePurpose": "library",
      "vendorNote": "approved"
    }
  ],
  "relationships": [
    {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-shop"},
    {"spdxElementId": "SPDXRef-log", "relationshipType": "DEPENDENCY_OF", "relatedSpdxElement": "SPDXRef-shop"}
  ]
}
```

SPDX 3.0.1 writes some fields of a package as elements of their own. A dashed box is no element in the document that the button names, and the box with the thick line is the root element.

**Input**

![Input](assets/figures/convert-package-input.svg)

The input has two packages. The file name, the license, and `vendorNote` are fields of `log`. The figure shows the dependency in the direction that SPDX 3.0.1 gives it.

**Output**

![Output](assets/figures/convert-package-output.svg)

The output has a file and a license expression, each with a relationship from `log`. It has no place for `vendorNote`.

**Loss list**

![Loss list](assets/figures/convert-package-losses.svg)

The loss list has `vendorNote` and the package that it belongs to. It also has the spelling of `primaryPackagePurpose`, which the figure leaves out.

### Places in SPDX 3.0.1

| Value of the input | Place in the output |
| --- | --- |
| `versionInfo` | `software_packageVersion` of the package |
| `packageFileName` | A `software_File`, with the relationship `hasDistributionArtifact` from the package |
| `licenseDeclared` | A `simplelicensing_LicenseExpression`, with the relationship `hasDeclaredLicense` from the package |
| `DEPENDENCY_OF` from `log` to `shop` | `dependsOn` from `shop` to `log`. An extension of the relationship notes the original type and direction. |
| `NOASSERTION` in `downloadLocation` | No place. The reverse conversion writes `NOASSERTION` for a package without a download location. |
| `primaryPackagePurpose` with the value `library` | `software_primaryPurpose`. The loss list has the spelling, because SPDX 2.3 defines `LIBRARY`. |
| `vendorNote` | Only the loss list |

## Which values are losses

`REPORT` and the loss list count different things, so their numbers differ.

| File | What it counts | Losses in the example |
| --- | --- | --- |
| `REPORT` | Values that the output does not have exactly as the input states them | 5 |
| Loss list, `summary.total` | Values that the reverse conversion does not give | 2 |

In the example, `REPORT` also lists the `NOASSERTION` in `downloadLocation` and the `filesAnalyzed` of both packages. The reverse conversion writes the same values again, so the loss list does not count them. Another input can differ. For example, `filesAnalyzed` with the value `true` for `log` is in the loss list.

`--fail-on-loss` uses the number of the loss list. The command exits with 3 for the example, and with 0 when you correct the spelling and remove `vendorNote`.

## How restore works

`restore` reads only the output and the loss list. It does not need the input.

### Steps of a restoration

**`convert`**

![convert](assets/figures/convert-files-convert.svg)

`convert` with `--loss-list` writes `OUTPUT` and `LOSSES`. Keep both files together.

**`restore`**

![restore](assets/figures/convert-files-restore.svg)

`restore` converts `OUTPUT` back, and then puts each value of `LOSSES` at its place. `RESTORED` has the content of `INPUT`.

**`restore` after an edit**

![restore after an edit](assets/figures/convert-files-edited.svg)

`RESTORED` has the edit, when the format of `INPUT` has a place for it, and the values of `LOSSES` that still fit.

`restore` compares a digest of the restored content with the digest in the loss list. `givesInputBack` in the report is `true` when they are equal. The order of the members of an array can still differ from the input. [Loss list and restoration](loss-list.md#the-guarantee) lists each difference that is possible.

### An edited output

When `OUTPUT` is not the file that the loss list names, `restore` prints a warning. An edit takes precedence over the loss list, and `notApplied` lists each value of the loss list that no longer fits. An edit that the input format cannot hold is not in `RESTORED`. `restore` then prints a second warning, and `lostEdits` lists the values that did not come back. It also lists a value that you removed and `restore` brought back. `givesInputBack` states whether `RESTORED` has the content of the input, and not whether it has your edit.

| Edit in the output | In `RESTORED` | `notApplied` | Values in `lostEdits` | `givesInputBack` |
| --- | --- | --- | --- | --- |
| `software_packageVersion` of `log` is `2.1` | `versionInfo` is `2.1`, and `vendorNote` is back | None | 0 | `false` |
| `software_primaryPurpose` of `log` is `application` | `primaryPackagePurpose` is `APPLICATION`, and `vendorNote` is back | `/primaryPackagePurpose` | 0 | `false` |
| `name` of `log-2.0.tgz` is `x.tgz` | `log` has no `packageFileName`, and `vendorNote` is back | None | 2 | `false` |
| `supportLevel` of `log` is `support` | No change, because SPDX 2.3 has no place for it | None | 1 | `true` |
| The package `log` is not there | `log` is not there | `/primaryPackagePurpose`, `/vendorNote` | 5 | `false` |

The third row follows from the [conversion rules](conversion-rules.md). The reverse conversion recognizes the file of `packageFileName` by an identifier that it derived from the name. To change the file name, edit `RESTORED`. `lostEdits` has the new file and the relationship from `log` to this file.

In the last row, `lostEdits` has the file of `log`, its license, and its relationships. These elements are still in the output, but SPDX 2.3 cannot hold them without the package.

### A conversion in two steps

A conversion between SPDX 2.3 and CycloneDX goes through SPDX 3.0.1, so it has two loss lists. Restore the last step first.

```sh
bomsmith convert json spec-sources/spdx-context.jsonld in.spdx.json mid.json report1.json --loss-list losses1.json
bomsmith convert spdx3-to-cdx spec-sources/spdx-context.jsonld mid.json out.cdx.json report2.json --loss-list losses2.json
bomsmith restore spec-sources/spdx-context.jsonld out.cdx.json losses2.json mid-restored.json report3.json
bomsmith restore spec-sources/spdx-context.jsonld mid-restored.json losses1.json restored.json report4.json
```

The last command can warn that `mid-restored.json` is not the file that `losses1.json` names, because its bytes differ from `mid.json`. The result has the content of the input when the line has `givesInputBack=true`.
