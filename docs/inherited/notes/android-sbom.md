# Problems in the AOSP SBOM, and what to watch for in a scanner or an SCA

The SBOM that AOSP CI produces (SPDX 2.3) is almost correct as a format, but it has almost none of the information that links a component to the outside world (a purl, an upstream version, and an SPDX license id). A scanner or an SCA can read it and still match almost nothing. That is the opposite tendency of Yocto SPDX 3 (`docs/notes/yocto-spdx3-sbom.md`). Yocto carries so much information that false positives rise. AOSP carries so little that components are missed.

This document records those problems so they stay visible. bomsmith does not fix them. Enrichment is not bomsmith's job. The survey date is 2026-10-24. Statements about tool support assume section 3.1 of the Yocto document (2026-10-23).

Each section gives the fact about the data, then why it is a problem, then the effect on a scanner or an SCA.

## 1. Data that was examined

- AOSP CI, branch `aosp-android-latest-release`, build 16644040. Android 17 (`CP2A.260605.016`), built on 2026-10-18. A user fetched it from ci.android.com and attached it. It is not stored in the repository.
- `aosp_cf_arm64_auto-userdebug` (automotive Cuttlefish, 27.6 MB) and `aosp_cf_arm64_only_phone-userdebug` (phone Cuttlefish, 26.3 MB). Each file is one SPDX 2.3 JSON document. Figures are for auto unless noted.
- The only creator is `Organization: Google`. There is no tool name.
- AOSP generates the file with `build/make/tools/sbom/gen_sbom.py` (confirmed on the GitHub mirror). The mirror stopped on 2025-03-26, so the file may differ from AOSP after that date.

| Element | Count | Contents |
| --- | ---: | --- |
| Packages | 727 | PRODUCT 1, PLATFORM 1, SOURCE 339, PREBUILT 24, UPSTREAM 362 (distinguished by the SPDXID prefix) |
| Files | 9,236 | 4,084 files in the image (PRODUCT `hasFiles`, paths that start with `/`) and 5,152 files from the middle of the build, such as static libraries and jars |
| Relationships | 41,494 | STATIC_LINK (file to file) 32,945, GENERATED_FROM (file to package) 8,186, VARIANT_OF (SOURCE and PREBUILT to UPSTREAM) 363 |
| Extracted licenses (`hasExtractedLicensingInfos`) | 757 | |

Package kinds:

- **PRODUCT.** The whole image. The version is the build fingerprint. The package holds the image files in `hasFiles`.
- **PLATFORM.** AOSP itself (code Google wrote).
- **SOURCE** and **PREBUILT.** External projects built from source, or imported already built (`external/*` and similar paths). The version is the build fingerprint.
- **UPSTREAM.** The upstream of a SOURCE or PREBUILT package. It holds the version from the METADATA file (a commit or a tag). SOURCE and PREBUILT link to it with `VARIANT_OF`.

## 2. Problems in the data

### 2.1 There is no Package URL (purl)

- No package has a purl. The only external references are CPEs, and only 50 SOURCE packages have one (48 in CPE 2.2 form, 2 in CPE 2.3 form). UPSTREAM has no CPE either.
- **Effect.** A tool that matches by purl can match 0 components.

### 2.2 The version is not the upstream version

- Every SOURCE, PREBUILT, and PLATFORM version is the build fingerprint (`generic/aosp_cf_arm64_auto/…:userdebug/test-keys`), not the component's version.
- The upstream version exists only on UPSTREAM, and it is reached only by following `VARIANT_OF`. Of the 362 UPSTREAM versions, 193 are numeric versions, 97 are 40-digit commit hashes, 61 are absent, and 11 are other values (`bzip2-1.0.8`, `release/14.2.0`, `mksh-R59c`, `2006/12/28`, and similar).
- The CPE version and the UPSTREAM version agree for only 9 of the 50. For 36, the UPSTREAM version is a commit hash, so they cannot be compared, and some do not agree. For example, iproute2 has CPE `3.4.0` and UPSTREAM `v4.14.1`. The SQLite CPE has no version (`cpe:/a:sqlite:sqlite`).
- The kernel appears only as `kernel-prebuilts-6.12-arm64` (PREBUILT and UPSTREAM), with neither a version nor a CPE. Apart from the `6.12` in the name, the kernel version is not known.
- **Effect.** A match that uses a version range cannot be done. Not one kernel CVE is reported. That is the opposite of Yocto, and it is a miss.

### 2.3 The license is not an SPDX id

- Every license is a private `LicenseRef-*`, and there are 757 texts. The name is built from the project path (`LicenseRef-external-zxing-license` and similar). Apache-2.0 is also written as `LicenseRef-Android-Apache-2.0`.
- Packages have only `licenseDeclared`. They have no `licenseConcluded`. Files have `licenseConcluded`, but 1,614 of them are `NOASSERTION`.
- **Effect.** An SCA that decides a license by id treats every license as an unknown private license. A license policy has no effect unless the tool can match the license text.

### 2.4 Supplier

- The 365 SOURCE, PREBUILT, PLATFORM, and PRODUCT packages are `Organization: Google`. An external project that was imported is also recorded as Google.
- Of the 362 UPSTREAM packages, 120 are `NOASSERTION`. The rest use the homepage URL as the organization name (157 are `Organization: https://crates.io/crates/…`, 33 are `https://github.com/…`, and similar). This follows gen_sbom.py. If a homepage is present, the supplier is `Organization: <homepage>`.
- **Effect.** The NTIA and CISA supplier-name field is filled, but the value is a URL used as an organization name. An SCA cannot classify or total suppliers from it.

### 2.5 There are no dependencies

- The only relationship between packages is `VARIANT_OF`. There is no `DEPENDS_ON` and no `CONTAINS`. The document has `STATIC_LINK` between files, and `GENERATED_FROM` from a file to the package that file came from.
- Of the 4,084 image files, 2,908 have a `GENERATED_FROM` target that is only PLATFORM.
- **Effect.** A tool that builds a dependency tree per package lays every package out flat. To learn which file came from which component, follow `GENERATED_FROM`.

### 2.6 Files and hashes

- 5,152 files are not in the image. They come from the middle of the build (static libraries and jars). They are present as the other end of `STATIC_LINK`.
- The SHA1 of 3,250 files is `da39a3ee…` (the SHA1 of data of length 0). 2,182 are jars, 1,015 are static libraries, and 53 are image files (`/odm/etc/passwd` and similar). The file may have been missing or empty when the hash was computed. This is a guess, because a jar or a `.a` is not normally empty.
- **Effect.** A tool that distinguishes components by hash sees those 3,250 files as the same file. The hash also cannot be used to check for tampering.
- About half of the file names are absolute paths such as `/debug_ramdisk/adb_debug.prop` (4,084 of 9,236 in the automotive document, and 3,920 of 8,736 in the phone document). Section 8.1 of SPDX 2.3 says the path is relative to the package root, and it usually starts with `./`. A strict check such as spdx-tools reports those names as errors.
- `downloadLocation` on two packages points at an internal Google host, such as `http://google3/photos/editing/formats/image_io`. The URL is well formed, but it cannot be fetched from outside. spdx-tools reports a host that is not a domain name as an error (the automotive document).

### 2.7 Files that share an SPDXID

- auto has 3 groups, and phone has 4. The kotlinx-coroutines jars collide because `-` and `_` in the path become the same character in the SPDXID (`kotlinx-coroutines-android` and `kotlinx_coroutines_android`). On phone, `/dtb.img` appears 3 times with the same path and the same hash.
- SPDX 2.3 requires an SPDXID to be unique within the document.
- **Effect.** A strict check may reject the document. Mend does not process an SBOM that fails validation. A tool that looks up an element by SPDXID drops one of the two.

### 2.8 Other

- No package has `primaryPackagePurpose`.
- `downloadLocation` is `NONE` on 365 packages and `NOASSERTION` on 294. Only 68 have a real location, and those are UPSTREAM.
- There is no vulnerability information. SPDX 2.3 has no VEX. Android publishes security information in a separate disclosure.
- The document creator has no tool name, so the CISA tool-name element is not met.

## 3. What is likely to go wrong in a scanner or an SCA

The file is SPDX 2.3 JSON, so many tools can read it. Only Dependency-Track needs a conversion to CycloneDX. The problems come after the read.

| Tool | Expected result | Ground |
| --- | --- | --- |
| Snyk (`snyk sbom test`) | Almost nothing is checked | A component has to be identified by a purl (Snyk's documentation) |
| OSV-Scanner | Almost nothing is checked (a guess) | It matches by purl, and it cannot match on name and version alone (an explanatory article) |
| Trivy | Almost nothing is checked (a guess) | It takes a purl from the SPDX external reference and decides the ecosystem from that purl (the code) |
| Grype | Only the 50 packages that have a CPE are matched | With no purl, it matches by CPE. `--add-cpes-if-none` can build a CPE from the name, but the version is a fingerprint or a commit hash, so a match is unlikely |
| FOSSA | Matching is weak | It matches by purl (FOSSA's documentation). What it does when there is no purl was not checked |
| Mend | Likely not processed | It processes only packages whose `primaryPackagePurpose` is `LIBRARY`, and it does not process an SBOM that fails validation (Mend's documentation). It can handle `STATIC_LINK` |
| Black Duck SCA | Depends on name matching | The match method at import could not be confirmed from public documentation. Whether it can match the name (the `external/*` project name) and the UPSTREAM version was not checked |
| Dependency-Track | Matching is weak | After conversion to CycloneDX it can read the file, but there is no purl, and there are only 50 CPEs |

### 3.1 What is likely to happen across tools

1. **Nothing can be matched.** There is no purl, there are 50 CPEs, and the version is a fingerprint or a commit hash. Vulnerability matching comes out almost empty. A result of "0 vulnerabilities" does not mean the image is safe.
2. **The kernel is missed.** The kernel has no version and no CPE.
3. **Upstream information sits on another element.** The upstream version and location are on UPSTREAM, and they stay unknown unless `VARIANT_OF` is followed. Few tools read that relationship. This is a guess. Among the tools that were checked, none said they use `VARIANT_OF` for matching.
4. **The license cannot be decided.** Every license is `LicenseRef-*`. A tool that cannot match the license text treats every license as private.
5. **There is no dependency tree.** There is no relationship between packages, so direct dependencies and transitive dependencies cannot be told apart.
6. **Shipped files and files from the middle of the build are not separated.** Image files (PRODUCT `hasFiles`) and files from the middle of the build are in the same document. A tool that counts per file over-counts.
7. **Import fails.** A duplicate SPDXID, and the SHA1 of empty data.

## 4. Comparison with Yocto SPDX 3

| | AOSP (SPDX 2.3) | Yocto Wrynose (SPDX 3) |
| --- | --- | --- |
| Identifier | No purl. 50 CPEs, on SOURCE only | A purl is present, but no tool uses `pkg:yocto` for matching. CPE `part` and `vendor` are `*` |
| Version | Build fingerprint. The upstream version is on UPSTREAM | PV, including `+git` |
| License | All `LicenseRef-*`, with the text | An SPDX expression. Some are LicenseRef |
| Supplier | Google, or the homepage URL | None |
| Dependencies | None between packages (`STATIC_LINK` on files) | Runtime `dependsOn` is present |
| Shipped scope | PRODUCT `hasFiles`, per file | Build `hasInput`, per package |
| Vulnerabilities and VEX | None | Attached to the recipe |
| Tendency in a scanner | Misses, because nothing can be matched | False positives and over-counting |

## 5. Relation to bomsmith

- bomsmith can read, check, and convert the file. Every command takes 1 to 3 seconds (`docs/benchmarks.md`). A duplicate SPDXID is reported as warning `spdx2/duplicate-id`. A file name that is an absolute path is reported as warning `spdx2/file-name`.
- A check pack can detect a missing dependency, a missing purl, a missing supplier, and similar gaps.
- What bomsmith does not fix: assigning a purl, moving the UPSTREAM version onto the component, reading a `LicenseRef-*` as an SPDX id, and filling in the kernel version. Those belong on the AOSP side (the METADATA file) or in the user's own post-processing.

## Sources

- [Create a software bill of materials (SBOM) | AOSP](https://source.android.com/docs/setup/create/create-sbom)
- [aosp-mirror/platform_build](https://github.com/aosp-mirror/platform_build) (`tools/sbom/gen_sbom.py`, commit `045a3d6` of 2025-03-26)
- [Snyk CLI `sbom test`](https://docs.snyk.io/developer-tools/snyk-cli/commands/sbom-test)
- [How to Scan SPDX and CycloneDX SBOMs with OSV-Scanner (OneUptime)](https://oneuptime.com/blog/post/2026-07-23-scan-spdx-cyclonedx-osv/view)
- [aquasecurity/trivy](https://github.com/aquasecurity/trivy) (`pkg/sbom/spdx/unmarshal.go`, main as of 2026-10-23)
- [anchore/grype](https://github.com/anchore/grype) (`cmd/grype/cli/options`, main as of 2026-10-23)
- [FOSSA, "Importing SBOMs"](https://docs.fossa.com/docs/sbom/importing-sboms)
- [Mend, "SBOM schema import: SPDX"](https://docs.mend.io/platform/latest/sbom-schema-import-spdx)
