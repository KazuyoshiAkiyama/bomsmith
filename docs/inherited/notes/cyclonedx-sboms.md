# Features and problems of CycloneDX SBOMs (generator output)

The output of the main CycloneDX generators (cdxgen, cyclonedx-py, and cargo-cyclonedx) has purl, version, and hash together for application dependencies. The problem is that each generator leaves out something different. None of them emit a supplier. Some leave out the dependency tree, and some carry a license that is only a name. For every tool, the contents change a great deal with whether a toolchain and a lock file are present.

This document records the problems so they stay visible. bomsmith does not fix them. The survey date is 2026-10-24. It also records the result of trying bomsmith on the test files in the CycloneDX specification repository.

## 1. Data surveyed

| Generator | Subject | Version | Components | Dependencies (count of `dependsOn`) |
| --- | --- | --- | ---: | ---: |
| cdxgen 12.9.0 | an npm project (jest, webpack, next, and others, 426 packages) | 1.6 and 1.7 | 500 | 960 |
| cdxgen 12.9.0 | Go (grype's source, no Go toolchain) | 1.6 and 1.7 | 358 | 77 |
| cdxgen 12.9.0 | Rust (the bomsmith workspace) | 1.6 and 1.7 | 232 | 506 |
| cdxgen 12.9.0 | Python (Zephyr's `scripts`, requirements) | 1.6 and 1.7 | 182 | 0 |
| cyclonedx-py (cyclonedx-bom) | this environment's Python environment | 1.6 and 1.7 | 219 | 440 |
| cargo-cyclonedx 0.5.9 | Rust (each bomsmith crate) | 1.5 | 144 (bomsmith) | 344 |

- Generated in this environment. Only the npm, pip, and cargo registries were used. The generated files are not stored in the repository.
- Syft could not produce an SBOM with this environment's Go version, and cdxgen's Go analysis also failed on syft's source (parsing `go.mod` by hand produced an invalid purl).

## 2. Features and problems by generator

### 2.1 cdxgen

- **Strengths:**
  - Every component has a purl and a version.
  - For npm, hashes, license IDs, and external references are present as well. `evidence` (which file it was found in) and `properties` (`SrcFile`, `ResolvedUrl`, and others) are attached.
  - `metadata.lifecycles` is present (`build` and `pre-build`).
- **Problems:**
  - **Incomplete without a toolchain.** With no Go toolchain, cdxgen parses `go.mod` by hand, and the dependency tree is almost absent (4 `dependencies` entries for 358 components). cdxgen itself warns that the result is incomplete. On syft's source it failed on an invalid purl (`pkg:golang/../../../`).
  - **Python (requirements).** A requirement that is not pinned has no version (34 of 182 components). There is no dependency tree either.
  - **License.** Go, Rust, and Python have no license. Licenses were fetched only for npm. Turning `FETCH_LICENSE` on fetches them over the network, which this environment cannot do.
  - **The same bom-ref.** In the Rust workspace, a workspace crate appears with the same `bom-ref` in both `metadata.component.components` and `components` (16 pairs). In CycloneDX a `bom-ref` must be unique in the document.
  - **Duplicate external references.** Some components write an `externalReferences` entry of the same type and the same URL twice (2 npm components).
  - **No supplier.** No component has `supplier`.
- **1.6 and 1.7.** Changing `--spec-version` did not change the contents in this survey. Only the version string differs.

### 2.2 cyclonedx-py (a Python environment)

- **Strengths.** purl, version, description, and external references are present, and so is the dependency tree (219 components, 440 `dependsOn`).
- **Problems:**
  - **Key order.** Keys are written in dictionary order, so `components` comes first and `bomFormat` and `specVersion` come last. A tool that decides the format from the first few kilobytes, or a tool that checks components after reading the version, either cannot tell the format or checks them against the wrong version (also fixed in bomsmith, section 4).
  - **The license is a classifier name.** The license of 62 components is a PyPI classifier such as `License :: OSI Approved :: BSD License` (`license.name`). It is not an SPDX ID, so an SCA that decides by ID treats it as a custom license.
  - **No `metadata.component`.** The BOM covers the whole environment, so there is no root component.
  - **No supplier.**

### 2.3 cargo-cyclonedx

- **Strengths.** purl, version, description, external references, and licenses are present. 131 of 144 components have a hash, and 100 components have `author`. The dependency tree is present too.
- **Problems:**
  - **The default version is old.** The default is 1.3, and the maximum is 1.5. It cannot emit 1.6 or 1.7 fields, such as `acknowledgement`.
  - **Every license is an expression.** Even a plain ID such as `MIT` is written as an `expression`.
  - **One file per crate.** A workspace produces one BOM per crate (15 files in this survey). The files have to be merged to make a BOM of the whole product.
  - **No supplier** (`author` is present).

### 2.4 Shared

- **No tool emits a supplier (`supplier`).** That does not meet the NTIA and CISA "supplier name", and most of the check findings are this one.
- **Vulnerabilities and VEX are not included.** This survey cannot use the network. cdxgen matches vulnerabilities in a separate step.
- **The contents depend on the toolchain and the lock file.** Even for the same project, whether a toolchain or a lock file is present changes the component count, the dependency tree, and the licenses by a great deal.

## 3. Existing CycloneDX (bom-shelter, in-the-wild)

- 16 documents were collected as "CycloneDX" (around 2023). The contents were 8 CycloneDX JSON documents (1.2 to 1.4), 5 CycloneDX XML documents, 1 SPDX 2.2 document, and 2 custom JSON documents that are not CycloneDX (SCANOSS output). A name or a location that says CycloneDX does not mean the contents are CycloneDX.
- bomsmith 0.1 cannot read XML (a candidate for 0.2 and later). Custom JSON and XML are reported as an unrecognized format.
- In the JSON, that version's schema had these input errors (2 of the 8 documents, the same verdict as cyclonedx-python-lib). A license under `licenses` that has only `url` (1.2). An `externalReferences` `url` of `git@github.com:…` (not a URI, 1.4). One 1.4 document also places two `expression` values side by side, and that is correct in 1.4. From 1.6 only one expression is allowed. An earlier bomsmith checked against the 1.6 schema and treated the pair as an error (section 4.3).

## 4. Results in bomsmith

### 4.1 Test files from the CycloneDX specification

The per-version test files in `tools/src/test/resources` of CycloneDX/specification (commit `ad83dae`) were tried. They cover 1.2 to 1.7, with 218 valid and 135 invalid. `cargo xtask fetch-testdata` fetches them, and the test `specification_test_files` checks them on every run.

- **Verdict.** Every valid file has no schema error, and every invalid file is detected as an error. For 1.2 to 1.4, `invalid-component-ref` (an exact repeat of the same component) is a `uniqueItems` error on the array. It could not be checked before, and only the warning `cdx/duplicate-bom-ref` was emitted. The verdict matches cyclonedx-python-lib on every file (`docs/testing.md`).
- **Round trip.** For every valid file, CycloneDX to CycloneDX, and CycloneDX to SPDX 3 to CycloneDX, match the original. The only differences are the version (a version below 1.6 is written as 1.6) and the time spelling (`+00:00` is written as `Z`).

### 4.2 Generator output

- Every command succeeded, and every conversion output (SPDX 3, SPDX 2.3, and CycloneDX) passes validate.
- A round trip (CycloneDX to CycloneDX, and CycloneDX to SPDX 3 to CycloneDX) matches the original except in two cases.
  - Components with the same `bom-ref` (cdxgen's Rust output) collapse into one.
  - Passing through SPDX 3 collapses a duplicate of an identical external reference into one.
- Reading a synthetic CycloneDX document of 100,000 components (79 MB) took 6.1 seconds to validate and 5.4 to 5.7 seconds to convert.

### 4.3 bomsmith defects found here (fixed)

- **Schema checks for 1.7 were not running.** The 1.7 schema refers to `cryptography-defs.schema.json`, and that file was not bundled. The checker could not be built, so documents passed with nothing checked. 25 of the 29 invalid 1.7 specification files were missed. The file is now bundled, and a schema that cannot be loaded is reported as an error.
- **Anything other than the large arrays was not checked.** Only fields such as `components` were checked. `bomFormat`, `serialNumber`, `metadata`, `compositions`, and the rest were not. The whole document is now checked.
- **A document with its keys reordered** (cyclonedx-py). The format could not be recognized, and components were checked as 1.6. The format is now recognized from `bom-ref` and from the leading keys. Fields that appear before `specVersion` are checked against both 1.6 and 1.7, and only the result for the document's own version is kept.
- **Information a round trip dropped without reporting it.** An annotation's annotator contact, version, and service. `properties` on an external reference (1.7), and external-reference types that become the same SPDX 3 type. More than one `metadata.licenses`. A 1.7 `licenses` value that mixes licenses and expressions. A property with no value. A license that is only a name (a cyclonedx-py classifier had become a `LicenseRef-…` expression). Each of these is now restored.
- **Found in the comparison with existing tools** (`docs/testing.md`):
  - `uniqueItems` on an array (the ban on repeating an identical item) was not applied by the per-item check.
  - Documents of 1.2 to 1.5 were checked against the 1.6 schema, so two expressions that are correct in 1.4 were treated as an error. They are now checked against that version's schema (1.2 and 1.3 use the strict schema). When the two 1.4 expressions are written as 1.6, the original JSON is not restored. They become one expression joined with AND.
  - `version` and `purl` of a component with `type: file` were attached to an SPDX 3 file, which is an SPDX 3 schema error. SPDX 3 puts them only on a package. They are now moved onto an extension.
- **diff.** Even for two BOMs of the same project, a different `serialNumber` was reported as a change to the document's `describes`. A document is now compared as the same document on both sides.

## Sources

- [CycloneDX/specification](https://github.com/CycloneDX/specification) (`schema/`, `tools/src/test/resources`, commit `ad83dae`)
- [cdxgen (@cyclonedx/cdxgen, npm)](https://www.npmjs.com/package/@cyclonedx/cdxgen)
- [cyclonedx-bom (cyclonedx-py, PyPI)](https://pypi.org/project/cyclonedx-bom/)
- [cargo-cyclonedx (crates.io)](https://crates.io/crates/cargo-cyclonedx)
- [chainguard-dev/bom-shelter](https://github.com/chainguard-dev/bom-shelter)
