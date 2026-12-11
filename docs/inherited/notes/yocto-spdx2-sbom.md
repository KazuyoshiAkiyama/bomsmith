# Features and problems of the Yocto SPDX 2.2 SBOM

Through Scarthgap, the SPDX 2.2 that Yocto's create-spdx emits is split into thousands of documents, one per recipe and one per package, and the documents refer to each other with `externalDocumentRefs`. The packages that go into the image are visible through `CONTAINS`, which is easier to handle than the SPDX 3 edition. There is no purl, and the concluded license, the supplier, and the download location are almost blank, so the documents need work before they are given to a scanner.

This document records the problems so they stay visible. bomsmith does not fix them, because a fix would change the meaning of the data. The survey dates are 2026-10-23 to 2026-10-24. The SPDX 3 edition is written up in `docs/notes/yocto-spdx3-sbom.md`.

## 1. Data that was examined

- The regression tests also use the Unagi 21.0.4 qemux86-64 image (agl-ivi-demo-qt, 6,181 documents). It can be fetched at a pinned version from the AGL distribution server (`cargo xtask fetch-agl`, section 8 of `docs/testing.md`).
- The AGL Super Salmon (Yocto Scarthgap) raspberrypi5 image `agl-ivi-demo-flutter-raspberrypi5.spdx.tar.zst`. A user attached it. It is not stored in the repository.
- Unpacked, it is 8,756 documents plus `index.json`, 239 MB in total. There are about 900,000 elements.
- The creators are the same three on every document: `Tool: OpenEmbedded Core create-spdx.bbclass`, `Organization: OpenEmbedded ()`, and `Person: N/A ()`.

| Document kind | Count | Contents |
| --- | ---: | --- |
| Package (`<package name>.spdx.json`) | 4,051 | One binary package and the files inside it (98,939 in total) |
| Recipe (`recipe-*.spdx.json`) | 672 | One recipe and the downloaded sources (2,579 in total) |
| Runtime dependency (`runtime-*.spdx.json`) | 4,032 | The runtime dependencies of a package |
| Image (`agl-ivi-demo-…-<date-time>.spdx.json`) | 1 | One package for the image. 8,064 `externalDocumentRefs` |

## 2. Features that are easy to handle

- **The shipped scope is visible.** The image document points, with `CONTAINS`, at the 4,032 packages it contains. An ordinary tool can read that more easily than the SPDX 3 edition, where the set is visible only as Build `hasInput`.
- **File hashes.** All 98,939 package files have SHA1 and SHA256.
- **Dependencies.** Runtime (`RUNTIME_DEPENDENCY_OF`, 8,162) and build-time (`BUILD_DEPENDENCY_OF`, 7,948) are separate.
- **Many tools can read it, because it is SPDX 2.** The split covered in section 5 is still a problem.

## 3. Problems in the data

### 3.1 The image is split into thousands of documents

- One image is 8,756 documents, and the `externalDocumentRefs` total 29,678. The image document alone does not show the contents, so every document has to be read together.
- `index.json`, the list of documents, is a private format. It is not an SPDX document.
- **Effect.** A tool that reads one file at a time cannot resolve a target such as `DocumentRef-…:SPDXRef-…`. Components come out empty, or the broken reference is reported as an error. An upload-based SCA needs a way to gather thousands of files into one product.

### 3.2 There is no Package URL

- No package has a purl. Scarthgap's create-spdx does not emit one. `pkg:yocto` appears from Wrynose, the SPDX 3 edition.
- The only identifiers are CPEs on 647 of the 672 recipe packages (701 CPEs in total). Binary packages have no CPE either.
- The CPE reference type is `http://spdx.org/rdf/references/cpe23Type` (URL form), not the short name `cpe23Type` from the SPDX 2.2 list. The URL form is how RDF writes the type. From 2026-10-25, bomsmith emits warning `spdx2/external-ref` and reads the reference as `cpe23Type`. Before that, it treated the reference as type other and recorded a loss.
- In all 701 CPEs, `part` is `*`. In 523 of them, `vendor` is `*` as well (`cpe:2.3:*:*:taglib:2.0.1:…`).
- On AGL Unagi 21.0.4 qemux86-64, checked on 2026-11-03 and used as input by the regression test `crates/bomsmith/tests/agl.rs`, two CPE versions contain `+` without quoting it as `\+` (`cpe:2.3:*:*:cargo-c:0.10.14+cargo-0.89.0:…` and `xmlto:0.0.28+0.0.29`). In a CPE 2.3 formatted string, any character other than an alphanumeric, `-`, `.`, or `_` has to be quoted, so bomsmith reports an error (`ExternalIdentifierCpeSyntax`).
- **Effect.** A tool that matches by purl can match 0 components. A tool that looks for a CPE under the name `cpe23Type` misses a reference written in URL form. This is a guess, because many implementations compare the reference type as a string. To reach a CPE from a binary package, follow `GENERATED_FROM` to the recipe.

### 3.3 Version

- Of the 4,051 binary packages, 2,003 have a version that contains `+git`, with no commit hash.
- The 2,579 downloaded sources have no version. The version is only in the `downloadLocation` URL, and 1,949 of those URLs are `crate://`.

### 3.4 License, supplier, and download location

- `licenseConcluded` is `NOASSERTION` on every element. `licenseInfoInFiles` on files is also all `NOASSERTION`.
- Binary packages do have `licenseDeclared` (1,965 are `GPL-2.0-only`, and there are others). All 2,579 source packages are `NOASSERTION`.
- The supplier is `Organization: OpenEmbedded ()`, with parentheses around an empty email address, or `NOASSERTION`. It is not the upstream author or the distributor.
- `downloadLocation` on binary packages and on recipes is `NOASSERTION`.
- Three LicenseRef values are invalid because they contain `_` (`LicenseRef-Firmware-atheros_firmware` and similar).
- **Effect.** A policy check that requires a concluded license or a supplier fails every item. Components cannot be classified by supplier.

### 3.5 A large number of relationships carry nothing

- Binary-package documents contain 659,805 relationships of the form `file GENERATED_FROM NOASSERTION` (about 80% of all relationships). They appear when source information is left out, which is when `SPDX_INCLUDE_SOURCES` is disabled.
- **Effect.** The relationships carry no information, but reading and checking get heavier. In bomsmith as well, most of the elements are these relationships. A tool that counts relationships inflates the count.

### 3.6 Vulnerability information

- SPDX 2.2 has no VEX mechanism. A fixed CVE is written into the recipe `sourceInfo` as free text, such as `CVEs fixed: CVE-2025-27363 CVE-2026-23865` (786 in total, across 142 recipes).
- **Effect.** A scanner cannot read that text, so it also reports a CVE that a patch already fixed. That is a false positive. Bootlin's sbom-cve-check documentation recommends SPDX 3 on the same ground. SPDX 2.2 can hardly carry CVE status.

### 3.7 Other

- Recipes used for the build (native) are distinguished by an `isNative` annotation. There are 218 of them.
- Package names also include `-ptest` (102), `-locale` (102), and `-dev` (75), among others. Of the 4,051 packages, 4,032 go into the image.

## 4. What is likely to go wrong in a scanner or an SCA

| Item | Expected effect |
| --- | --- |
| Split documents | A tool that reads one file at a time breaks the references. A way to pass thousands of files together is required |
| No purl | A tool that matches by purl, such as Snyk, OSV-Scanner, Trivy, or FOSSA, can match almost 0 components |
| CPE | Present only on recipes, and `part` and `vendor` are `*`. The reference type is URL form, so a tool may miss it |
| Vulnerabilities | A fixed CVE is free text, so a patched CVE is also reported |
| License and supplier | A policy on the concluded license or the supplier fails every item |
| Counts | 660,000 `GENERATED_FROM NOASSERTION` relationships that carry nothing. The relationship count is inflated, and the load gets heavier |

Black Duck's tool for Yocto (bd-scan-yocto-via-sbom) does not use Yocto's SPDX. It reads `license.manifest` and builds an SPDX document itself. The reason it gives is that Yocto's SPDX has many fields set to `NOASSERTION`.

## 5. Results in bomsmith

- Given one directory, bomsmith reads every document together and resolves references between documents. It treats `index.json` as the list of documents. Each command takes 21 to 44 seconds, and memory is 0.6 to 2.4 GB (`docs/benchmarks.md`).
- bomsmith problems found on this input, since fixed:
  - Quadratic slowness from realigning each input. validate fell from 238 seconds to 35 seconds.
  - Slow matching of `ExternalMap`.
  - It stopped because it treated `index.json` as an unknown format.
  - An SPDXID written with a `DocumentRef-` prefix by the SPDX 2.3 writer.
  - merge combined packages that have the same name and the same version as a recipe.
- What bomsmith does not fix: filling in a purl, a version, or a supplier, deleting `GENERATED_FROM NOASSERTION`, and turning the CVEs in `sourceInfo` into VEX.

## Sources

- [bd-scan-yocto-via-sbom (PyPI)](https://pypi.org/project/bd-scan-yocto-via-sbom/)
- [sbom-cve-check documentation (v1.2.0, SBOM)](https://sbom-cve-check.readthedocs.io/en/v1.2.0/sbom.html)
