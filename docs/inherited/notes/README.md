# Features and problems of real SBOMs

bomsmith was tried on seven families of real SBOMs, and each family's features and problems were written up. Every SBOM is almost correct as a format. The information a scanner or an SCA uses to match a component (purl, CPE, upstream version, and supplier) is missing in a different way for each producer. The results split into misses (AOSP and Linux) and false positives or over-counting (Yocto and syft).

These notes record the problems so they stay visible. bomsmith does not fix anything that changes the meaning of the data. Enrichment is not bomsmith's job. Defects in bomsmith itself were fixed, and each document records them under "Results in bomsmith". The survey dates are 2026-10-23 to 2026-10-24.

## Documents

| Subject | Document | Format | Data |
| --- | --- | --- | --- |
| Yocto (Scarthgap) | `yocto-spdx2-sbom.md` | SPDX 2.2, 8,756 documents | AGL Super Salmon raspberrypi5 image (239 MB) |
| Yocto (Wrynose) | `yocto-spdx3-sbom.md` | SPDX 3.0.1, 1 document | AGL Vibrant Vimba raspberrypi5 image (90 MB) |
| AOSP | `android-sbom.md` | SPDX 2.3 | Android 17 CI builds (automotive and phone Cuttlefish, 27 MB each) |
| Zephyr | `zephyr-sbom.md` | SPDX 2.3 (tag-value) and 3.0, 4 documents each | 4.5.0-rc3, two native_sim samples |
| Linux kernel | `linux-kernel-sbom.md` | SPDX 3.0.1, 3 documents | 7.3.0, tinyconfig and x86_64_defconfig (33 MB) |
| CycloneDX generators | `cyclonedx-sboms.md` | CycloneDX 1.5 to 1.7 | Output of cdxgen, cyclonedx-py, and cargo-cyclonedx, plus 353 specification test files |
| Container images | `container-sboms.md` | SPDX 2.2 and 2.3 | Output of syft, trivy, bom, and tern (2022 to 2023, 3,397 documents) |

Where the SBOMs were obtained, including Xen and CPython, and the results of the test on the bom-shelter corpus, are in `public-sboms.md`.

The results of running these SBOMs, and bomsmith's conversions of them, through open-source scanners (Syft and Grype, Trivy, OSV-Scanner, Dependency-Track, and others) are in `scanners.md` (2026-10-25).

## Comparison

Component identity and attached information.

| Subject | purl | CPE | Version | License | Supplier | Hash |
| --- | --- | --- | --- | --- | --- | --- |
| Yocto SPDX 2.2 | none | recipes only. `part` and `vendor` are `*` | `+git` with no hash, for half of them | declaration only (binaries). Every concluded license is `NOASSERTION` | `OpenEmbedded ()` | SHA1 and SHA256 on files |
| Yocto SPDX 3 | `pkg:yocto` (no tool uses it for matching). Packages share the recipe purl | every `part` is `*`. `vendor` is often `*` | `+git` with no hash | declaration only | none | SHA256 on files |
| AOSP | none | only 50, some of them for old versions | build fingerprint. The upstream version is on another element | all `LicenseRef-*` | Google, or a URL | 3,250 are the SHA1 of empty data |
| Zephyr | `pkg:github` (the project and the modules) | the project and some modules | present (a module uses a commit) | present on each file | The Zephyr Project | SHA1, SHA256, and SHA512 |
| Linux kernel | none | none | present (7.3.0) | per source file | none | SHA256 and gitoid |
| CycloneDX generators | present | none | present (an unpinned requirement has none) | depends on the tool (absent, a category name, or an expression only) | none | depends on the tool |
| Containers (syft and trivy) | present | syft has about 9 per component | present | an estimate is stored as the concluded license, and unknown becomes `NONE` | none | few, or none |

Structure and vulnerabilities.

| Subject | Dependencies | Shipped scope | Vulnerabilities and VEX | Tendency in a scanner |
| --- | --- | --- | --- | --- |
| Yocto SPDX 2.2 | runtime and build-time | the image `CONTAINS` relationship | fixed CVEs in free text | cannot match (no purl), plus false positives on patched items |
| Yocto SPDX 3 | runtime | visible only as Build `hasInput` | VEX on the recipe | false positives and over-counting. VEX has no effect |
| AOSP | none between packages | PRODUCT `hasFiles` (per file) | none | misses. Almost nothing can be matched |
| Zephyr | build relationships are present | files used by the build | none | the project matches easily. Unused modules cause false positives |
| Linux kernel | build provenance is present | the output document | none | misses. The kernel cannot be matched |
| CycloneDX generators | depends on the tool and the toolchain | the root component | none | easy to match, but the dependency tree or the license is sometimes missing |
| Containers | syft is per file | the image | none | syft has CPE false positives. bom and tern cannot match |

## Problems seen across the set

- **No supplier.** Except for Zephyr, there is no upstream supplier. The field is absent, the producer's name, or a URL. A check against the NTIA, CISA, and BSI minimum elements fails almost every document on this point.
- **No identifier that a scanner can match.** There is no purl (Yocto SPDX 2.2, AOSP, and Linux), the type is one no tool matches (`pkg:yocto`), the purl points at a fork (Zephyr modules), the CPE is full of `*` (Yocto), or the CPE is only a list of candidates (syft).
- **The version is not the upstream version.** The value is `+git`, a build fingerprint, or a commit hash. A version-range match cannot use it.
- **The license field means something else.** Every concluded license is `NOASSERTION` (Yocto). An estimate is stored as the concluded license (syft and trivy). Unknown becomes `NONE` (syft, trivy, and tern). The value is not an SPDX license id (AOSP `LicenseRef-*`, and cyclonedx-py category names).
- **Shipped items and unshipped items are mixed.** Native recipes and sources used only for the build (Yocto), files from the middle of the build (AOSP), and unused modules (Zephyr).
- **Few tools read SPDX 3.** Yocto (Wrynose), Linux, and Zephyr have started to emit SPDX 3. As of 2026-10, the readers are a few tools, including Syft, Grype, and Black Duck. See section 3.1 of `yocto-spdx3-sbom.md`.
- **The generator changes the contents.** For the same subject, the component count, the dependencies, and the licenses differ widely with the tool, the toolchain, and whether a lock file is present. See `cyclonedx-sboms.md` and `container-sboms.md`.

## Scope of the bomsmith tests

- **Formats.** SPDX 2.2 and 2.3 (JSON and tag-value), SPDX 3.0.1 (including a private `@context`), and CycloneDX 1.2 to 1.7 (JSON). 0.1 cannot read CycloneDX XML.
- **Commands.** validate, check, convert (each format), merge, and diff were run on each data set. Every conversion output was passed to validate.
- **Scale.** The largest input is the Yocto SPDX 2.2 set, 8,756 documents (239 MB). Synthetic data goes up to 1 GB (`docs/benchmarks.md`).
- **Corpus.** About 3,500 documents in bom-shelter, with 0 abnormal exits. The 353 CycloneDX specification test files are checked on every run, for the verdict and the round trip (`specification_test_files`).
- **Comparison with existing tools, determinism, and broken input.** See `docs/testing.md`. Verdicts were compared with spdx-tools, spdx3-validate, and cyclonedx-python-lib, and the defects that turned up were fixed.
- **Not tried.** A large published CycloneDX document (real data with tens of thousands of components), a real CycloneDX document that contains VEX, CycloneDX for Java (Maven) and for containers, and the SBOMs of Kubernetes, NuttX, and ESP-IDF. The distribution sites are not reachable from this environment.
