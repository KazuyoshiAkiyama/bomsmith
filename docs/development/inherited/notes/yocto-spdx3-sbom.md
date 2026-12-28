# Problems in the Yocto SPDX 3 SBOM, and cautions for a scanner or an SCA

The SPDX 3 SBOM that Yocto (Wrynose) emits can be read correctly as a format, but it has strong quirks when used as a list of shipped items. If it is loaded unchanged into an open-source scanner or a commercial SCA, one of three results is likely. The tool cannot read it, the tool over-counts, or VEX has no effect.

This document records those problems so they stay visible. They concern the meaning of the data, so bomsmith does not fix them. bomsmith converts the format and checks it, but it does not decide which items were shipped or which identifier is correct. The survey date is 2026-10-23. Tool support changes quickly, so verify each tool on a current version before use.

Each section below follows the same order. It states the facts of the data, then why that is a problem, then the effect on a scanner or an SCA.

## 1. Data examined

- AGL Vibrant Vimba 22.0 (Yocto Wrynose), the raspberrypi5 file `agl-ivi-demo-flutter-raspberrypi5.spdx.json`. The user attached it. It is not stored in the repository.
- One JSON-LD file, 90 MB, `specVersion` 3.0.1. The creation tool is `oe-spdx-creator 1.0`. The only creator is the Organization "OpenEmbedded". The creation time is 2026-09-15.
- The totals were counted with a small Python script (`ana/` on the scratchpad). bomsmith validate and check showed the same pattern.

| Element | Count | Contents |
| --- | ---: | --- |
| `software_File` | 80,614 | 78,586 rootfs files, and build inputs such as patches |
| `software_Package` | 7,704 | 684 recipes, 4,166 packages, 2,853 sources, and 1 rootfs (distinguished by the path in the spdxId) |
| `build_Build` | 687 | one build per task (`do_create_rootfs` and others) |
| Relationship and LifecycleScopedRelationship | 12,826 and 13,064 | |
| `security_Vulnerability` | 174 | CVE identifiers only |
| VEX relationships | 174 | Fixed 107, NotAffected 66, Affected 1 |
| `simplelicensing_LicenseExpression` and `SimpleLicensingText` | 301 and 178 | |

Four kinds of package are mixed together.

- **recipe** (`software_primaryPurpose` = `specification`). A recipe. Vulnerabilities and VEX are attached here.
- **package** (`install`). A binary package that the recipe builds, such as an ipk.
- **source** (`source`). A downloaded source, a tarball or git.
- **rootfs**. The rootfs of the image. It has a name and no version.

## 2. Problems in the data

### 2.1 Packages in the image are not expressed with `contains`

- There is no `contains` from the rootfs to a package. What is included can be seen only in this shape. A Build (`do_create_rootfs`) takes 4,147 packages as `hasInput` and takes the rootfs as `hasOutput`.
- Of the 4,166 packages, 19 are not inputs of the rootfs (17 of `glibc-binary-localedata-*`, and 2 configuration examples).
- The roots of the Sbom are the rootfs and 4 image files. `element` is empty on both `SpdxDocument` and `software_Sbom`. The elements are only listed in `@graph`.
- **Effect.** A tool that collects components by following `contains` from the Sbom root gets 0 components. A tool that treats every package in the document as a component over-counts, as section 2.2 describes.

### 2.2 Unshipped build-time elements are in the same document

- Of the 684 recipes, 414 produce a package that goes into the image. The other 270 are for the build, and 227 of those are `-native` (tools for the host). The only marker of native is an OE-specific extension, `is-native` at `https://rdf.openembedded.org/spdx/3.0/recipe-extension`. That marker is not in the SPDX vocabulary.
- There are 2,853 sources, and 611 groups share a source name (for example, `abseil-cpp-20260107.1.tar.gz` appears twice). This is mainly because a recipe for the target and a recipe for native each hold the same tarball as a separate element.
- `sbomType` is `build`. This is a record of the build, not an SBOM of shipped items.
- **Effect.** If every package is counted, one component appears in up to 3 ways, as recipe, package, and source, or in up to 6 ways if native is included. Vulnerabilities are also reported for native tools that are not shipped.

### 2.3 Package URL (purl)

- A package does not have a purl of its own. It has the purl of the recipe that built it. For 4,166 packages there are only 411 purls. For example, 1,888 packages (the kernel-module packages) share `pkg:yocto/raspberrypi/linux-raspberrypi@6.18.33%2Bgit`, and 810 packages share `pkg:yocto/core/perl@5.42.0`.
- The purl types are `yocto` for 4,713 (recipes and packages), `pypi` for 121, `github` for 112 (sources), `cargo` for 15, and `cpan` for 1.
- The `yocto` type is an official type registered in purl-spec (`types/yocto-definition.json`). The namespace is the layer name, the name is the BPN, and the version is the PV. The registration was in July 2026, according to the description of a Black Duck tool. Many vulnerability databases and scanners do not handle this type (section 3).
- All 112 `pkg:github` values double the version, as `@<sha>@<sha>` (for example, `pkg:github/asciidoc/asciidoc-py@21e3…@21e3…`). They are broken as purls. This may be related to an OE-core patch that adds a version and a purl to a source (v9 of March 2026, status "Changes Requested"), but that was not confirmed.
- A `pkg:cargo` version is a PV such as `1.0+git`, not a crates.io version.
- **Effect.** In a tool that tells components apart by purl, the packages either collapse into one component, or hundreds of components with the same purl are listed side by side. A tool that does not know the `yocto` type cannot match by purl.

### 2.4 Versions

- 2,002 versions contain `+git` (for example, `0.0.24+git`). The commit hash is not in the version. The value stays the PV.
- Of the 2,853 sources, 2,656 have no version. For a git source, the commit is only in `software_downloadLocation` (`git+https://…@<sha>`).
- **Effect.** A `+git` version does not correspond to an upstream release, so a match by version range either misses or matches the wrong item.

### 2.5 CPE

- In all 6,883 CPEs, part is `*` (any of `a`, `o`, or `h`). Of those, 4,402 also have vendor `*` (for example, `cpe:2.3:*:*:acl:2.3.2:…`). The kernel has two CPEs, `cpe:2.3:*:*:linux_kernel:6.18.33:…` and `cpe:2.3:*:linux:linux:6.18.33:…`, and the second names a different product.
- One package has at most 6 CPEs (curl is combinations of haxx, curl, libcurl, and daniel_stenberg). 106 packages have no CPE.
- This is a guess. The CPE shape matches the way Yocto writes `CVE_PRODUCT`, which may omit the vendor, so the CPEs are taken to come from that variable.
- **Effect.** When vendor is `*`, a CVE for other software with the same product name also becomes a candidate (a false positive). When the CPE is absent or different, the match is missed.
- Measured on 2026-11-02 with Grype 0.121.0 and its real database. All 1,884 kernel-module packages carry the kernel CPE, and about 1,000 kernel CVEs match each of them, so on the whole image Grype stops at 8 GB of memory. If the CPE part is set to `a`, kernel CVEs (part `o`) do not match. sbom-cve-check matches per recipe, so this problem does not appear there (`docs/notes/scanners.md` section 8.3).

### 2.6 Supplier and copyright

- No package has `suppliedBy` or `originatedBy`. No package has a copyright notice (`software_copyrightText`) either.
- **Effect.** The document does not meet the NTIA or CISA minimum elements (the supplier name). An SCA policy check fails every item.

### 2.7 Licenses

- The document has `hasDeclaredLicense` only. It has no `hasConcludedLicense`. Of the 80,614 files, only 1,679 have a declared license.
- 146 expressions contain a LicenseRef. The text of a custom license is linked to `SimpleLicensingText` by `simplelicensing_customIdToUri`.
- 27 LicenseRef names contain `_` (for example, `LicenseRef-Firmware-amd_pmf`). An idstring in an SPDX license expression allows only alphanumeric characters, `-`, and `.`, so some verifiers treat this name as invalid.
- **Effect.** An SCA that requires a concluded license treats the license as "undetermined". An import that checks license expressions strictly may reject the document. Mend does not process an SBOM that fails validation.

### 2.8 Vulnerabilities and VEX

- There are 174 vulnerabilities, and every one comes from a recipe's `CVE_STATUS`. There is no severity, no description, and no CVSS.
- The VEX subject is the **recipe**, not the binary package. Of the 174, 64 apply to a recipe that is not in the image (native, and others).
- Of the 66 NotAffected entries, 42 have no `justificationType`. They have only free text in `impactStatement`.
- `statusNotes` uses values that are specific to Yocto. For NotAffected the values are `cpe-incorrect` 20, `not-applicable-config` 16, `disputed` 15, `not-applicable-platform` 8, `upstream-wontfix` 5, and others. Every Fixed value is `fix-file-included` (a `patchedBy` to a patch file).
- The kernel (linux-raspberrypi) has no VEX entry.
- **Effect.** If the VEX is passed on while it is still attached to the recipe, a tool that takes packages as its components matches that VEX to no component. Treating `cpe-incorrect` and `disputed` as NotAffected is an operational choice on the Yocto side, and it can disagree with an SCA policy (for example, the SCA keeps a disputed item). Kernel CVEs are reported in large numbers with no assessment. Yocto fixes them by patch, so a match on version alone also reports items that were already fixed.

### 2.9 Identifiers, size, and other points

- An spdxId is a long IRI, `http://spdx.org/spdxdocs/<name>-<UUID>/<hash>/…`, and it cannot be resolved.
- `software_sourceInfo` holds a JSON string (`{"FILENAME":…,"FILE_LAYERNAME":…}`).
- No relationship has `completeness`. It is not known whether a `dependsOn` is the whole set or only part of it.
- The document is 90 MB and has about 110,000 elements. That is heavy for a tool that reads the whole document into memory.

## 3. Likely problems when loading a scanner or an SCA

### 3.1 Support in each tool (2026-10-23)

| Tool | SPDX 3 input | What was found |
| --- | --- | --- |
| Trivy | cannot read it (guess) | Trivy decides that input is SPDX by whether `SPDXID` is `SPDXRef-DOCUMENT` (`pkg/sbom/sbom.go`). The SPDX library is tools-golang v0.5.7 (SPDX 2). The documentation does not mention SPDX 3 either |
| Syft and Grype | can read it | Syft v1.55.0 (2026-10-19) reads SPDX 3.0, and Grype v0.121.0 uses that Syft. The behavior is in section 3.2 |
| OSV-Scanner (osv-scalibr) | cannot read it (guess) | tools-golang v0.5.7 (SPDX 2). The osv-scalibr code has no handling of the `yocto` type |
| Dependency-Track | cannot read it | Import is CycloneDX (CycloneDX 1.7 in 5.1). Published material does not mention an SPDX import |
| Snyk (`snyk sbom test`) | cannot read it | SPDX 2.3 JSON and CycloneDX 1.4 to 1.6. purl types are only those on its list, and `yocto` and `github` are not on the list |
| FOSSA | cannot read it | SPDX 2.2 and 2.3 (JSON), and CycloneDX 1.2 to 1.6. It matches by purl |
| Mend | cannot read it | SPDX 2.2 and 2.3. It processes only a package whose `primaryPackagePurpose` is `LIBRARY`. It does not process an SBOM that fails validation |
| Black Duck SCA | can read it (from 2025.7.0) | It supports import and export of SPDX 3.0. The fields used on import could not be checked from public documents. For more than 10 years, Black Duck has used an origin named `openembedded` on Yocto recipes, which is different from `pkg:yocto` |
| bd-scan-yocto-via-sbom (Black Duck's tool for Yocto) | does not use it | 1.4.10 (2026-10-19) reads `license.manifest`, not Yocto's SPDX, and builds an SPDX document itself. The tool explains that it does this because Yocto's SPDX leaves many fields blank. From Yocto 6 on, `cve_check` is gone, and the tool reads the output of the `core/yocto/sbom-cve-check` fragment |
| sbom-cve-check (Bootlin) | can read it | It reads Yocto SPDX 2.2 and 3.0, and it also uses VEX that comes from `CVE_STATUS`. It is only for Yocto SBOMs. The v1.2.0 documentation supports releases through Walnascar. Whinlatter is not verified |

### 3.2 What Syft and Grype do on a read (from the code)

This is what reading Syft's `to_syft_model_v3.go` (v1.55.0) showed. The code was not actually run. The Go toolchain could not be obtained in this environment.

- Syft removes the from-end of `generates` from the components. In Yocto, the relationship from recipe to package is `generates`, so **every recipe is removed**. Vulnerabilities and VEX are attached to the recipe, so the link to them goes away as well.
- package (4,166), source (2,853), and rootfs become components. Because source becomes a component, the same item is over-counted, as section 2.2 describes.
- Relationships keep only `contains`, `dependsOn`, and `other`. Build `hasInput` and `hasOutput` are not used, so the fact of whether a component is in the image is lost.
- Vulnerabilities and VEX are not read. The only VEX Grype accepts is OpenVEX and CSAF. When bomsmith converts the VEX to OpenVEX and passes it with `--vex`, 4,254 of 8,488 findings were suppressed on Vimba 22.0.1 (`scanners.md` section 9, 2026-11-03).
- `pkg:yocto` is not a Syft type, so it becomes an "unknown type". Grype matches an unknown type as "stock", by CPE, and that match is enabled by default. It compares a CPE `*` as "anything", so a CPE whose vendor is `*` matches on the product name alone.
- A `pkg:pypi` component is matched as Python (GHSA, and CPE is not used by default).

### 3.3 What is likely to happen across tools

1. **The tool cannot read the document.** Few major tools read SPDX 3. In the table above, the ones that do are Syft, Grype, Black Duck, and sbom-cve-check. The other tools need a conversion to SPDX 2.3 or to CycloneDX. Conversion drops information (`docs/development/mapping/`). To SPDX 2.3, vulnerabilities, VEX, and Build are dropped. To CycloneDX, Build, the lifecycle scope, CPEs after the first, and others are dropped (for curl, 5 of the 6 CPEs).
2. **Tools do not agree on the component count.** recipe, package, source, and native are all "packages", so each tool chooses a different set to treat as components. The resulting counts differ widely between tools.
3. **The shipped set is not visible.** Included items can be expressed only as Build `hasInput`. A tool that does not read that relationship cannot tell a shipped component from an unshipped one.
4. **An identifier match does not work.** In the range that was checked, no vulnerability database uses `pkg:yocto` for matching. Relying on CPE increases false positives, because part and vendor are `*`. `pkg:yocto` also does not match Black Duck's `openembedded` origin.
5. **Many components share one purl.** A tool that removes duplicates by purl collapses hundreds of packages into one. A tool that does not remove duplicates reports the same finding hundreds of times.
6. **VEX has no effect.** The VEX is attached to the recipe, so a tool whose components are packages does not match it. Many tools also do not read SPDX VEX. Yocto's own `statusNotes` values are not interpreted automatically.
7. **A version match misses.** Because of `+git` versions, fixes applied as patches (the version does not change), and sources with no version, a match by version range produces both false positives and misses. The kernel has no VEX, so many CVEs that were already fixed are reported as well.
8. **A policy check fails every item.** Supplier, copyright, and concluded license are absent.
9. **Import fails, or the document is heavy.** An invalid LicenseRef, a broken `pkg:github` purl, or one document of 90 MB with 110,000 elements.

## 4. Differences from SPDX 2.2 (Super Salmon)

| | SPDX 2.2 (create-spdx, Scarthgap) | SPDX 3 (Wrynose) |
| --- | --- | --- |
| Document | One document per recipe and per package (8,756 on Salmon), plus `index.json`. The documents refer to each other with `externalDocumentRefs` | One document (90 MB) |
| Tools that can read it | Many tools read SPDX 2, but the document is split into thousands of files. A tool that reads one document at a time breaks the references | Few (section 3.1) |
| VEX | Almost none can be carried (according to the sbom-cve-check documentation) | Attached to the recipe |

Wrynose no longer emits SPDX 2, so a tool that reads SPDX 2 needs a conversion before it can take this SBOM.

## 5. Relation to bomsmith

- bomsmith can read SPDX 3 and convert it to SPDX 2.3 and to CycloneDX. What is dropped is reported as a loss. That conversion is usable when the document is loaded into a tool that cannot read it, as in section 3.1.
- The check packs (NTIA, CISA, and others) can **detect** a missing supplier, an invalid LicenseRef, a malformed purl, and similar problems.
- bomsmith does not fix which package was shipped (it does not drop native or source), does not give a package the correct purl, does not move VEX from the recipe to the package, and does not correct a CPE. Those are handled on the Yocto side (`SPDX_PACKAGE_URLS`, `CVE_PRODUCT`, and others) or in post-processing by the user.

## Sources

- [purl-spec `types/yocto-definition.json`](https://github.com/package-url/purl-spec) (main, confirmed at commit `c59d7a9` on 2026-10-22)
- [OE-core patch "spdx: Add yocto PURLs" (2026-01-08, Accepted)](https://patchwork.yoctoproject.org/comment/34406/)
- [OE-core patch "spdx30: Include recipe base PURL in package external identifiers" (2026-02-21)](https://patchwork.yoctoproject.org/project/oe-core/patch/20260221042418.317535-9-stondo@gmail.com/)
- [OE-core patch "spdx30: Enrich source downloads with version and PURL" (v9, 2026-03-12, Changes Requested)](https://patchwork.yoctoproject.org/project/oe-core/patch/20260312153845.164369-5-stondo@gmail.com/)
- [Trivy documentation "SBOM"](https://trivy.dev/docs/latest/guide/target/sbom/) and the code of [aquasecurity/trivy](https://github.com/aquasecurity/trivy) (main on 2026-10-23)
- [anchore/syft](https://github.com/anchore/syft) v1.55.0 and the code of [anchore/grype](https://github.com/anchore/grype) v0.121.0. [Grype issue #2752 on SPDX 3.0 support](https://github.com/anchore/grype/issues/2752)
- Code of [google/osv-scalibr](https://github.com/google/osv-scalibr) (main on 2026-10-22)
- [Dependency-Track 5.1 announcement (2026-08-31)](https://dependencytrack.org/news/dependency-track-5-1), [Dependency-Track documentation (Executive Order 14028)](https://docs.dependencytrack.org/usage/executive-order-14028/)
- [Snyk CLI `sbom test`](https://docs.snyk.io/developer-tools/snyk-cli/commands/sbom-test)
- [FOSSA "Importing SBOMs"](https://docs.fossa.com/docs/sbom/importing-sboms)
- [Mend "SBOM schema import: SPDX"](https://docs.mend.io/platform/latest/sbom-schema-import-spdx)
- [New features in Black Duck SCA 2025.7.0](https://abb.app.blackduck.com/2026_1_1/doc/static/en-us/help/ReleaseNotes/2025.7.x/newAndChangedFeatures_2025_7_0.html), [Black Duck's SBOM report](https://abb.app.blackduck.com/2026_1_1/doc/static/en-us/help/Reporting/software_bill_of_materials_report.html)
- [bd-scan-yocto-via-sbom (PyPI, 1.4.10)](https://pypi.org/project/bd-scan-yocto-via-sbom/)
- [sbom-cve-check documentation (v1.2.0, SBOM)](https://sbom-cve-check.readthedocs.io/en/v1.2.0/sbom.html)
