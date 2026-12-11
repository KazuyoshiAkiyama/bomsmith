# Features and problems of the Zephyr SBOM

The SBOM that Zephyr's `west spdx` emits has the most complete identifiers of the embedded SBOMs examined in this survey. Zephyr itself has a purl, a CPE, a version, and a supplier, and each file has three hashes and a license. The weak points are the identity of a forked module, and the package for a build target (no version and no supplier).

This document records the problems so they stay visible. bomsmith does not fix them. The survey date is 2026-10-24. How the files were obtained is in `docs/notes/public-sboms.md`.

## 1. Data surveyed

- Zephyr main (4.5.0-rc3, commit `2a9e8ac`) was fetched. Two samples were built for `native_sim/native/64` (the host gcc), and `west spdx --analyze-includes` produced SPDX 2.3 (tag-value) and 3.0 (JSON-LD).
  - `samples/hello_world`, the kernel only.
  - `samples/subsys/fs/littlefs`, which uses the littlefs module. Figures are for this sample unless noted.
- No published SBOM file was found. Zephyr's policy is to build the SBOM as a build artifact, and FOSDEM 2026 also presented it as generation built into the CMake build.
- 3.1 could not be produced. The `spdx-python-model` that Zephyr uses (0.0.6, the newest release on PyPI at the survey date) has no 3.1 model.
- There are four documents, linked by `externalDocumentRefs` (2.3) and `import` (3.0).

| Document | Contents |
| --- | --- |
| `app` | the application's sources |
| `zephyr` | files from Zephyr and from each module that the build used (314) |
| `build` | one package per CMake target (16), and the builds (in 3.0, 15 `build_Build` elements) |
| `modules-deps` | a reference package for each module in the west manifest |

## 2. Features that are easy to use

- **Identifiers for Zephyr itself:**
  - purl `pkg:github/zephyrproject-rtos/zephyr@<commit>`
  - CPE `cpe:2.3:o:zephyrproject:zephyr:4.5.0:rc3:…` (the same vendor and product as NVD's CPE for Zephyr)
  - version `4.5.0-rc3`, supplier "The Zephyr Project"
- **An upstream identifier is sometimes present.** The mbedTLS reference package has an upstream purl (`pkg:github/Mbed-TLS/mbedtls@v4.1.1`) and a CPE (`trustedfirmware:mbed_tls:4.1.1`).
- **Files.** Only files the build used are listed. Each has SHA1, SHA256, and SHA512, and a license read from `SPDX-License-Identifier` (in the littlefs example, 307 `Apache-2.0`, 7 `BSD-3-Clause`, and 35 `NOASSERTION`).
- **The link to the build.** The `build` document links CMake targets and files with `GENERATED_FROM`, `STATIC_LINK`, and `HAS_PREREQUISITE`.

## 3. Problems in the data

### 3.1 Identity of a forked module

- Zephyr often keeps a module as its own fork. The littlefs source package has only the fork's purl (`pkg:github/zephyrproject-rtos/littlefs@<commit>`). The version is a commit hash, and there is no CPE.
- mbedTLS is recorded as two packages. The source package has the fork's purl (`pkg:github/zephyrproject-rtos/mbedtls@<commit>`), and the reference package has the upstream purl and CPE. A change on the Zephyr side (a commit marked `[zep noup]`) appears in neither identifier.
- **Effect.** A fork purl, or a version that is a commit hash, cannot be matched to upstream vulnerability data. Even for a module that has an upstream identifier, a fix or a divergence on the fork is not visible.

### 3.2 Packages for build targets

- A package in the `build` document (a CMake target, 16 of them, such as `kernel`, `drivers__flash`, and `modules__littlefs`) has no version, no supplier, no identifier, and no concluded license.
- **Effect.** The NTIA and CISA findings from check (in the littlefs example, 17 each for version, identifier, and supplier) come from these packages almost entirely. Counted as a component list, the number of components that cannot be identified goes up.

### 3.3 Reference packages that follow the manifest

- A reference package in `modules-deps` is created for every module in the west manifest, whether or not the build used it. This survey narrowed the manifest, so there are 3, but a normal workspace lists as many as it has modules (several dozen). The count for a normal workspace is inferred, because a comment in the generator says "one per module in the manifest".
- mbedTLS, which this build did not use, also appears in the `zephyr` document as a source package (0 files).
- **Effect.** Vulnerabilities are reported for unused modules as well (false positives). Whether a module was used can be told only from whether it has files.

### 3.4 SPDX 3.0 output

- The purl is only on `externalIdentifier`. `software_packageUrl` is not used.
- There is no `software_Sbom`, only `SpdxDocument`. There is also no `software_sbomType`. That does not meet CISA's "SBOM generation context".
- Each of the four documents writes the creator, the tool, and the license elements under the same IRIs.
- `CreationInfo` is given an IRI (`"@id": "https://…/creationinfo"`). SPDX 3.0.1 allows that, but many examples use a blank node.
- **Effect.** A tool that looks only at `software_packageUrl` misses the purl (Syft looks at both). An IRI on `CreationInfo`, and the same element shared across documents, can be an error depending on the tool (also fixed in bomsmith, section 5).

### 3.5 Other

- The toolchain (the host gcc in this survey) is left out unless `--include-sdk` is passed.
- SPDX 2.3 `build.spdx` has no `DESCRIBES` (13 packages). SPDX 2.3 section 11.1 requires `DESCRIBES` when there are two or more packages, so spdx-tools treats this document as an error.
- Which file belongs to which package is expressed only by tag-value order. A file listed after a package belongs to that package (SPDX 2.3 section 5.2.3). No `CONTAINS` relationship is written (for example the 283 files in `zephyr.spdx`). A tool that does not interpret that order loses the link between package and file.
- If the document namespace is not specified, it is a new UUID on every run (`http://spdx.org/spdxdocs/zephyr-<UUID>`). The IRI changes on every run, even for the same build.
- bom-shelter has an older Zephyr SBOM (v3.0.0-rc3). That file contained one invalid license expression, `Apache-2.0 AND tag.` (likely a misread of a license line). The 4.5.0-rc3 output surveyed here does not produce it.

## 4. Likely problems in a scanner or an SCA

| Item | Expected effect |
| --- | --- |
| Format | SPDX 2.3 is tag-value (`.spdx`). A tool that reads only JSON needs a conversion. Few tools can read SPDX 3.0 |
| Zephyr itself | A purl (`pkg:github`) and a CPE are present, so it can be matched. A tool that matches on CPE reports Zephyr's CVEs |
| Forked modules | A fork purl and a commit-hash version cannot be matched. The upstream identifier is only on the reference package |
| Unused modules | Reference packages list the whole manifest, so false positives show up |
| Component count | A build-target package is counted as a component with no identifier |
| Split across documents | The four documents have to be read together |

## 5. Results in bomsmith

- validate, check, and convert (spdx3, cdx, spdx2-json, and spdx2-tv) each finish within 0.5 seconds, and every conversion output passes validate (after the fixes).
- bomsmith defects that this input found (fixed):
  - Reading the four SPDX 3.0 documents together produced 16 `spdx3/duplicate-id` warnings, because shared elements were repeated. Only a repeat inside the same file is now reported.
  - An IRI `CreationInfo` was written out with `spdxId`, which failed JSON Schema. A class that is not an element is now written with `@id` even when it has an IRI.
  - File membership expressed by tag-value order was not read, so the link between package and file was dropped. It is now read, and the writer follows the same rule (found in the comparison with existing tools, `docs/testing.md`).
  - A missing `DESCRIBES` on `build.spdx` was not reported. The warning `spdx2/no-describes` is now emitted. When the four SPDX 3.0 documents were combined into SPDX 2.3, a root that SPDX 2.3 cannot write (a build) stayed in `documentDescribes`.
- Not fixed: attaching an upstream identifier to a forked module, removing unused modules, and attaching a version to a build target.

## Sources

- [zephyrproject-rtos/zephyr](https://github.com/zephyrproject-rtos/zephyr) (`scripts/west_commands/spdx.py`, `scripts/pylib/zspdx`, main commit `2a9e8ac`)
- [FOSDEM 2026, "SBOMs for Embedded Firmware: The Zephyr RTOS Case Study"](https://fosdem.org/schedule/event/ZXJD8E-sboms_for_embedded_firmware_the_zephyr_rtos_case_study)
- [chainguard-dev/bom-shelter](https://github.com/chainguard-dev/bom-shelter) (`in-the-wild/spdx/zephyr-v3.0.0-rc3.spdx`)
