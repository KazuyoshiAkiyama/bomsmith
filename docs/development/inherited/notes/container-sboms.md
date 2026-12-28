# Features and problems of container-image SBOMs (syft, trivy, bom, and tern)

The four tools that build an SBOM from a container image produce completely different contents, even for the same image. syft and trivy list packages in detail, and syft goes as far as files and CPEs. bom (Kubernetes `sigs.k8s.io/bom`) writes only the image and its layers. tern writes only OS packages, and those have no purl. They also write "unknown" as `NONE` (no license), and they put a tool's estimate in the concluded license.

This document records the problems so they stay visible. bomsmith does not fix them. The data is from bom-shelter (Chainguard, updated 2023-06-01), and it is each tool's output from around 2022 to 2023. Some of these points may have been fixed in a tool release after that output. The survey date is 2026-10-24.

## 1. Data surveyed

- bom-shelter's `in-the-lab/spdx-popular-containers` holds 3,397 SPDX documents (4.3 GB), built by the four tools from about 1,000 popular containers. bomsmith's abnormal-exit test was run on every document (`docs/notes/public-sboms.md`).
- For the content comparison, 8 documents per tool were picked for the same images (airbyte, Amazon's lambda, SAM, and Bitnami's nginx, redis, and postgresql, among others) and totaled.

| Tool | Count (whole set) | SPDX | Total for the 8 documents (packages, files, relationships) |
| --- | ---: | --- | --- |
| syft | 1,033 | 2.3 | 4,107, 139,938, 143,064 |
| trivy | 1,061 | 2.2 | 4,028, 2,527, 4,058 |
| bom | 1,070 | 2.3 | 72, 0, 68 |
| tern | 233 | 2.2 | 1,293, 0, 1,517 |

## 2. Features and problems by tool

### 2.1 syft (Anchore)

- **Strengths:**
  - Almost every package has a purl (npm, rpm, maven, pypi, golang, and others) and a version.
  - An rpm purl has a `distro` qualifier.
  - The image's files (about 140,000 across the 8 documents) are held with `CONTAINS`.
  - Where a package was found is written in `sourceInfo` (`acquired package info from installed java archive: …`).
- **Problems:**
  - **Too many CPEs.** A package has 9.3 CPEs on average. They are candidates built mechanically from the name (such as `cpe:2.3:a:aggs-matrix-stats-client:aggs-matrix-stats-client:…`), and they are a source of false positives.
  - **Concluded license.** A license that was found is written as the same value in both `licenseConcluded` and `licenseDeclared` (1,941). A person is the one who concludes a license, so the tool's estimate is treated as that conclusion.
  - **Unknown written as `NONE`.** For 699 packages the license is `NONE` (no license). Unknown should be `NOASSERTION`.
  - **Few hashes.** 462 (11%) have `checksums`.
  - **No supplier.** There is no `supplier`, and `originator` is written on 3,112.
  - A purl that still contains a template (`pkg:npm/<%=%20sanitizedAppName%20%>@1.0.0`) occurred twice in the whole set.
  - **Values that do not follow the SPDX 2.3 rules** (spdx-tools treats them as errors). A file name is an absolute path such as `/etc/DIR_COLORS` (section 8.1 requires a path relative to the package root). An npm package's `downloadLocation` is a GitHub short form such as `chalk/ansi-regex`, not a URL (section 7.7).

### 2.2 trivy (Aqua Security)

- **Strengths.** Almost every package has a purl and a version. Layer information is written in `attributionTexts`.
- **Problems:**
  - **Wrong relationship type.** The document relationship is `DESCRIBE` (the correct type is `DESCRIBES`). SPDX 2.2 has no such type, so a tool that validates strictly cannot read the document. bomsmith refuses the conversion as an input error, for all 1,061 documents.
  - **No hashes.** Packages have no `checksums`.
  - **Concluded license and `NONE`.** As with syft, the estimate is stored as the concluded license (3,295), and unknown is written as `NONE` (697).
  - **No CPE.** Matching can use only the purl.
  - **No supplier.**

### 2.3 bom (`sigs.k8s.io/bom`)

- **Strengths.** The image and layer purls (`pkg:oci/…@sha256:…`) and the digests are present, so the identity of the image is clear.
- **Problems:**
  - **No packages inside.** The 8 documents contain only 72 packages, the image and its layers. OS packages and application packages are not written.
  - **Empty image version.** `versionInfo` is an empty string.
  - **A verification code despite `filesAnalyzed: false`.** It writes a `packageVerificationCode` whose value is empty. SPDX 2.3 section 7.9 says this should be omitted when `filesAnalyzed` is `false`, and spdx-tools treats the document as an error (all 8 bom outputs that were surveyed).
  - **No license and no supplier.**
- **Effect.** Passed to a vulnerability scanner, there is almost no component to match. It is better read as an SBOM whose job is to point at the image.

### 2.4 tern (VMware)

- **Strengths.** OS packages (Debian dpkg, and others) have versions. The copyright notice (the contents of the `copyright` file) is put in `copyrightText`.
- **Problems:**
  - **No purl and no CPE.** There is no identifier that can be matched.
  - **License.** A declared license is present on 308 (24%), and 946 are `NONE`. Some expressions use a lowercase operator, such as `Vim and MIT` (in SPDX 2.3 the operator should be uppercase).
  - **No application packages.** OS packages only.
  - **No hashes.** Only 31 have one.

## 3. Likely problems in a scanner or an SCA

| Item | syft | trivy | bom | tern |
| --- | --- | --- | --- | --- |
| Component identity | purl, plus many CPEs (a source of false positives) | purl | the image only | no identifier |
| Reading | no problem | fails a strict check on `DESCRIBE` | no problem | no problem |
| License | the estimate is the concluded license, and unknown is `NONE` | same as syft | none | 24%, and `NONE` is common |
| Hash | 11% | none | the image digest | almost none |
| Supplier | none (`originator` is present) | none | none | none |

- **The result depends on the tool.** Even for the same image, the component count is thousands for syft and trivy, hundreds for tern, and a few for bom. A comparison that does not check which tool produced the SBOM reaches the wrong conclusion.
- **`NONE` and `NOASSERTION`.** An SCA that reads `NONE` as "no license" can judge an unknown package to be unlicensed, and therefore not permitted for use.

## 4. Results in bomsmith

- None of the 3,397 documents had an abnormal exit. The longest validate was 8.4 seconds, and the longest convert was 15 seconds.
- The 1,061 trivy documents are refused conversion because of `DESCRIBE` (an input error).
- A lowercase operator from tern used to be treated as a license-expression error. That was fixed to follow the SPDX 3 rule. It is now the SPDX 2.3 warning `spdx2/license-expression` (the same fix as section 5 of `docs/notes/linux-kernel-sbom.md`).
- After the comparison with existing tools (`docs/testing.md`), rules that the SPDX 2.3 JSON Schema cannot express were made into warnings. Those are syft's absolute-path file names (`spdx2/file-name`), a `downloadLocation` that is not a URL (`spdx2/download-location`), and bom's `filesAnalyzed: false` together with a verification code (`spdx2/files-analyzed`).
- Not fixed: cleaning up the CPE candidates, reading `NONE` as `NOASSERTION`, and reading `DESCRIBE` as `DESCRIBES`.

## Sources

- [chainguard-dev/bom-shelter](https://github.com/chainguard-dev/bom-shelter) (`in-the-lab/spdx-popular-containers`)
