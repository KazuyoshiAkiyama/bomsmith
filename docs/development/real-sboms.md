# Check with real SBOMs

This report says which real SBOMs bomsmith was tested with on 2026-12-29, what the checks found, and which problems come from the source data. [A Japanese version](real-sboms.ja.md) exists.

## Result

- 524 files from 14 sources were read. No command crashed, and none ran longer than 250 seconds.
- bomsmith converted 518 of them. It refused 6, and each refusal has a cause in the file.
- Every valid SPDX 2 or CycloneDX file gave valid SPDX 3.0.1. Converted further, every one gave valid SPDX 2.3 and valid CycloneDX 1.6.
- The check found six defects in bomsmith. Five are corrected, and one remains (see "Defects of bomsmith").
- Most files do not meet the NTIA, CISA, and BSI rules, because the generators do not write the fields.

Before this check, the Rust version had been tested only with the official examples of SPDX and CycloneDX and with generated documents. The older surveys in `inherited/notes/` are about version 0.1.

## Data

| Source | Files | Format | Origin |
| --- | --- | --- | --- |
| Android | 2 | SPDX 2.3 | `sbom.spdx.json` of two Cuttlefish targets, build 17174557 of the branch `aosp-android-latest-release` on `ci.android.com` |
| Zephyr | 20 | SPDX 2.1, 2.3, 3.0.1 | 2 files of the releases `v3.7.0` and `v4.3.0`, 10 files of own builds of `hello_world` from `v4.5.1` with `west spdx`, and 8 files of `west spdx` from the test data of `smhasan94/rollcall` on GitHub |
| Xen | 6 | SPDX 3.0.1 | `harunobukurokawa/sbom-generate-workspace` on GitHub, commit `eb88427`, a third party and not the Xen Project |
| Xen of AMD | 3 | SPDX 2.2 | Yocto recipes of Xen, releases 2024.2, 2025.2, and 2026.1 |
| Eclipse S-CORE | 6 | SPDX 2.3, CycloneDX | `reference_integration` 1.0.0, `persistency` 1.1.0, `kyron` 1.0.1 |
| Yocto 5.3.4 | 2 | SPDX 3.0.1 | Two images for `qemux86-64` |
| Yocto 5.0.14 | 249 | SPDX 2.2 | The archive of `core-image-minimal-dev` |
| syft 1.58.0 | 24 | SPDX 2.3, CycloneDX 1.6 | Own scans of 8 container images |
| Trivy 0.77.0 | 24 | SPDX 2.3, CycloneDX | Own scans of the same 8 images |
| Releases | 4 | SPDX 2.2, 2.3 | Kubernetes 1.34.0, CPython 3.13.1, the manifest of Microsoft sbom-tool 4.1.5, and the file `.sbom` of syft 1.58.0 |
| GitHub | 10 | SPDX 2.3 | The dependency graph of 10 public repositories, such as `kubernetes/kubernetes` and `torvalds/linux` |
| bom-shelter | 52 | SPDX 2.1, 2.2, 2.3, CycloneDX | The directory `in-the-wild` of `chainguard-dev/bom-shelter`, commit `89ed494` |
| spdx-examples | 56 | SPDX 2, SPDX 3 | `spdx/spdx-examples`, commit `08a3552` |
| bom-examples | 66 | CycloneDX | `CycloneDX/bom-examples`, commit `7d9172d` |

The largest of these files is an SBOM of Android with 36 MB. The SBOMs themselves are not in this repository.

## Method

Each file went through these steps, with a time limit of 250 seconds for each step.

1. `validate` on the file.
2. `check` with the packs `core`, `ntia`, `cisa`, and `bsi-tr-03183-2`. For SPDX 2 and CycloneDX, `check` converts the file to SPDX 3.0.1 first.
3. For SPDX 2 and CycloneDX, `convert` to SPDX 3.0.1, and `validate` on the output.
4. `convert` of the SPDX 3.0.1 document to SPDX 2.3 and to CycloneDX 1.6, and `validate` on both outputs.

A file "passes" when the step finds no violation. The problems in the source data were then confirmed in the files themselves.

## Results for each source

The columns "SPDX 3", "SPDX 2.3", and "CycloneDX" give the outputs that pass `validate`, out of the outputs that exist.

| Source | Input passes | SPDX 3 | SPDX 2.3 | CycloneDX | NTIA | CISA | BSI |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Android | 0 of 2 | 0 of 2 | 2 of 2 | 2 of 2 | 0 | 0 | 0 |
| Zephyr | 18 of 20 | 13 of 15 | 16 of 20 | 18 of 20 | 4 | 0 | 0 |
| Xen | 0 of 6 | input | 6 of 6 | 6 of 6 | 0 | 0 | 0 |
| Xen of AMD | 3 of 3 | 3 of 3 | 3 of 3 | 3 of 3 | 0 | 0 | 0 |
| Eclipse S-CORE | 6 of 6 | 6 of 6 | 6 of 6 | 6 of 6 | 0 | 0 | 0 |
| Yocto 5.3.4 | 2 of 2 | input | 2 of 2 | 2 of 2 | 0 | 0 | 0 |
| Yocto 5.0.14 | 246 of 249 | 248 of 248 | 248 of 248 | 248 of 248 | 72 | 0 | 0 |
| syft | 24 of 24 | 24 of 24 | 24 of 24 | 24 of 24 | 0 | 0 | 0 |
| Trivy | 24 of 24 | 24 of 24 | 24 of 24 | 24 of 24 | 0 | 0 | 0 |
| Releases | 2 of 4 | 2 of 3 | 2 of 3 | 2 of 3 | 2 | 0 | 0 |
| GitHub | 3 of 10 | 10 of 10 | 10 of 10 | 10 of 10 | 0 | 0 | 0 |
| bom-shelter | 12 of 52 | 17 of 48 | 21 of 48 | 18 of 48 | 2 | 0 | 1 |
| spdx-examples | 40 of 56 | 30 of 30 | 56 of 56 | 56 of 56 | 5 | 0 | 1 |
| bom-examples | 59 of 66 | 66 of 66 | 66 of 66 | 59 of 66 | 0 | 0 | 0 |

Two valid SPDX 3 inputs of Zephyr give SPDX 2.3 that does not pass. They import other documents without a hash, and SPDX 2.3 needs a checksum in each entry of `externalDocumentRefs`.

The rules that fail most often are these:

- NTIA: another unique identifier (347 files), the supplier (326), and the version (227).
- CISA: the context of the generation (507 files), the producer (425), and the hash (417).
- BSI: the creator of the SBOM with an email or a URL (477 files), and the properties for executable, archive, and structured files and the completeness of the dependencies (432 each).

## AGL

Automotive Grade Linux publishes the SBOMs of its images on `download.automotivelinux.org`. They were added on the same day, after the 524 files above, and the tables above do not count them.

| Source | Files | Format | Origin |
| --- | --- | --- | --- |
| Vimba 22.0.1 | 2 | SPDX 3.0.1 | `agl-ivi-demo-qt` for `qemux86-64` with 83 MB, and `agl-ivi-demo-flutter` for `raspberrypi5` with 91 MB |
| Unagi 21.0.4 | 407 of 6,182 | SPDX 2.2 | The archive of `agl-ivi-demo-qt` for `qemux86-64`: the 7 files of more than 4 MB, and 400 others from a random choice |

- Every command of the method ended normally, and every file was converted.
- 406 of the 407 files of Unagi are valid, and so are all their outputs. 177 meet the rules of NTIA. No file meets those of CISA or BSI.
- Three files are not valid, and `validate` says why: both files of Vimba and `linux-firmware` of Unagi have license names with `_`, such as `LicenseRef-Firmware-adsp_sst`. SPDX allows letters, digits, `.`, and `-`.
- The file with 91 MB is the largest of all. The section "Large real SBOMs" of `docs/development/rust-implementation.md` has the time and the memory of every command on the two files of Vimba.
- The files of Vimba come from the directory `AGL/release/vimba/22.0.1/` of that site. They have no `dataLicense`, so they are not in this repository.

## The other commands

`restore`, `diff`, `drift`, `merge`, `slice`, `notice`, `sign`, and `verify` ran on 484 files of the same sources, AGL included. For Yocto 5.0.14 and Unagi, every fifth and every fortieth file was taken, and the 7 large files of Unagi. Each command has a result that is known before the run. `slice` reads only SPDX 3.0.1, so it ran on the output of `convert` for the files in another format.

| Command | What must hold | Result |
| --- | --- | --- |
| `restore` | It gives the input back when the loss list says so | 510 of 510 conversions. For 15 others the loss list says that it cannot, and that is right |
| `diff` | A file has no difference from itself, and none from its own conversion to SPDX 3 | All |
| `drift` | A file has no drift from itself | All |
| `merge` | A file merged with itself has each component once. The output is valid when the input is | All but one, see below |
| `slice` | One component gives an output that is valid when the input is | All files with a package |
| `notice` | The CSV file counts each component, and each license text that it names has a row | All |
| `sign`, `verify` | The signature of a file is accepted | All |

`merge` stops for `xen-safety-case-relationships.example.spdx.json`. The file gives its own SBOM as the declared license of the hypervisor, so `merge` sees two licenses.

## Problems in the source data

### Android

- Two pairs of files share one `SPDXID` in each SBOM. The generator replaces `_` with `-` in a path, so `kotlinx_coroutines_android` and `kotlinx-coroutines-android` become one identifier. SPDX 2.3 needs a unique identifier.
- 2,876 of the 8,588 files in the x86-64 SBOM have the SHA1 of an empty file.
- 55 of the 853 packages have no `versionInfo`, and 804 have no external reference such as a Package URL.

### Zephyr

- `zephyr-v3.7.0.spdx` writes the relationship type as `describes` in 35,873 lines. The enumeration of SPDX 2.3 has only `DESCRIBES`.
- `zephyr-v3.7.0.spdx` uses the license `UNLICENSED`, and `zephyr-v4.3.0.spdx` has `LicenseInfoInFile: tag.`. Neither is a license identifier. The second one seems to be a word of a sentence in a source file.
- The creators are `Person: Anonymous ()` and `Organization: Anonymous ()`, the default values of the tool `reuse`.

### Xen (third party)

- The five generated files give a bare SHA1 as the value of the type `gitoid`, 2,433 times. A gitoid has the form `gitoid:blob:sha1:…`.
- Their `@context` is a list with extra prefixes. The JSON Schema of SPDX 3.0.1 allows only the official context there.
- `xen-safety-case-relationships.example.spdx.json` uses the class `Artifact`, which is abstract.

### Eclipse S-CORE

The files are valid. In the SBOM of `reference_integration`, 187 of 422 packages have no version, and 188 have no Package URL.

### Yocto

- In 5.0.14, two of the 248 documents have an `SPDXID` with `_`, such as `SPDXRef-Recipe-gcc-cross-x86_64`. SPDX 2 allows letters, digits, `.`, and `-`.
- The archive also has `index.json`, which is an index and no SPDX document. bomsmith refuses it.
- In 5.3.4, both SPDX 3 files are valid.

### Releases and GitHub

- The manifest of sbom-tool uses `OTHER` as a license in 21 places and does not define two `LicenseRef-` names. One Package URL is `https://github.com/actions/virtual-environments`, which has no `pkg:` scheme.
- The file `.sbom` in the release of syft has the JSON format of syft itself. bomsmith refuses it.
- In 7 of the 10 SBOMs of GitHub, packages use `LicenseRef-scancode-…` names that `hasExtractedLicensingInfos` does not define.

### Public collections

- bom-shelter collects SBOMs as they were found, so many are invalid. 18 files have 767 CPE names with a wrong form, such as an unescaped `/` in `cpe:2.3:a:golang:x/oauth2:…`. 21 files have a creation time with a wrong form, such as fractions of a second, and 15 files have a wrong `SPDXID`.
- bomsmith refuses 4 files of bom-shelter. `maubot-spdx.json` is a list of license texts, and `bashrc2-sbom-cdx.json` is the output of a scanner, so neither is an SBOM. In `powershell.spdx.json`, `hasFiles` is no array. `powershell-2.2.6.spdx.json` has the text of a web page after the document.
- 16 SPDX 3 files of spdx-examples use `NOASSERTION` as a license expression. SPDX 3.0.1 has `NoAssertionLicense` for this.
- 7 files of bom-examples do not follow the schema of 1.6. For example, four have a URL that is no IRI reference.

## Defects of bomsmith

| Defect | Found in | State |
| --- | --- | --- |
| Relationships that differ only in the comment became one element with several comments, which is invalid SPDX 3 | 28 files of Yocto 5.0.14 | Corrected (B66) |
| The file type `IMAGE` became the media type `image/*`, which CycloneDX 1.6 refuses | Android, Zephyr | Corrected |
| `validate` refused license names that are newer than SPDX License List 3.24.0, such as `DocBook-XML` | syft, Trivy | Corrected (B68) |
| A violation of a rule of the SPDX 3.0.1 model had an empty message | Several | Corrected |
| A lone carriage return did not end a tag-value line, so several fields became one file name | `cbor-sbom.spdx` and `xml2json-sbom.spdx` of bom-shelter, where `validate` reported 60 and 26 violations | Corrected. `validate` reports none |
| Two elements with one `SPDXID` become one SPDX 3 element with two names | Android | Open. The input is invalid, and `validate` reports it |

## Limits

- The Xen files with SPDX 3 come from a third party. No SBOM that the Xen Project publishes was found.
- The CISA and BSI packs are drafts, and a person who knows the standards has not reviewed them.
- The Android SBOMs come from a build server, not from a device in a shop.
- `slice` was tested with one component of each file, and `merge` only with one file twice.
