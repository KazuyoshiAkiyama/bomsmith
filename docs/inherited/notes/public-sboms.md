# Survey of published SBOMs, and the bomsmith tests

Published SBOMs were looked up. bomsmith's commands were run on the ones that could be obtained, and on the ones that could be built from a published procedure. The survey date is 2026-10-24.

The conclusions come first.

- Xen does not publish an SBOM, and the source tree has no mechanism that builds one.
- Zephyr and the Linux kernel each have a mechanism in the project that builds an SBOM from a build. No published SBOM file was found, so the files used here were built in this environment.
- On a corpus of existing SBOMs (bom-shelter, about 3,500 documents), bomsmith had no abnormal exit.

The features and problems of each SBOM are written up per subject. The index and the comparison are in `docs/notes/README.md`. This document records where an SBOM can be obtained, where it cannot, and the corpus test results.

## 1. Index

| Subject | What is published | Format | How this survey obtained it | bomsmith |
| --- | --- | --- | --- | --- |
| Zephyr | No published SBOM was found. `west spdx` builds one from a build | SPDX 2.2 and 2.3 (tag-value), 3.0 (JSON-LD), and 3.1 (experimental) | Built 4.5.0-rc3 with native_sim | Every command succeeded. Some defects were fixed |
| Linux kernel | No published SBOM was found. `make sbom` builds one from a build | SPDX 3.0.1 (JSON-LD, with a private `@context`) | Built 7.3.0 with tinyconfig and x86_64_defconfig | Every command succeeded. Some defects were fixed |
| CycloneDX generators | Little is published. cdxgen, cyclonedx-py, and cargo-cyclonedx build one | CycloneDX 1.5 to 1.7 | Built from real projects. The specification test files were also used | Every command succeeded. Some defects were fixed |
| Xen | none | none | none | none |
| CPython | A per-release SBOM is published on python.org. `Misc/sbom.spdx.json` in the repository is the partial document it is built from | SPDX 2.3 JSON | The repository copy only. python.org cannot be fetched from this environment | The partial document is reported as an error (section 4) |
| bom-shelter (Chainguard) | 59 SBOMs from real projects, and 3,397 built from containers by four tools | SPDX 2.2 and 2.3, and CycloneDX | Fetched from GitHub | 0 abnormal exits (section 5) |

## 2. Zephyr and the Linux kernel

How each was obtained, the bomsmith results, and the features and problems of the data are in the per-subject documents.

- Zephyr is in `docs/notes/zephyr-sbom.md` (4.5.0-rc3, `west spdx`, SPDX 2.3 and 3.0).
- The Linux kernel is in `docs/notes/linux-kernel-sbom.md` (7.3.0, `make sbom`, SPDX 3.0.1).

## 3. CycloneDX generators

Few published CycloneDX SBOMs could be obtained, so the main generators (cdxgen, cyclonedx-py, and cargo-cyclonedx) were used to build SBOMs from real projects. The specification repository's test files were also tried (218 valid, 135 invalid). The write-up is `docs/notes/cyclonedx-sboms.md`.

## 4. Xen and CPython

- Xen. The source tree (the GitHub mirror xen-project/xen, commit `dbf9a09` on 2026-10-22) has no SBOM generation and does not contain the word SBOM. It does have functional-safety documents (`docs/fusa`). No published SBOM was found. An SBOM for Xen would have to come from one of the following.
  - Build it with Yocto's meta-virtualization. That emits Yocto's SPDX.
  - Ask the distributor, a distribution or a product vendor, for one.
- CPython. `Misc/sbom.spdx.json` in the repository (main, 2026-10-23) is a partial document that lists only the bundled external libraries, such as expat and mpdecimal. A complete SBOM is built at release time and published on python.org. This partial document has no `documentNamespace`, `creationInfo`, or `name`, so bomsmith reports an error and does not convert it. It also uses `PACKAGE_MANAGER` (with `_`) in `referenceCategory`. The official SPDX 2.3 JSON Schema allows only `PACKAGE-MANAGER`, so this is a schema error. Other SBOMs in bom-shelter use the same spelling.

## 5. The bom-shelter corpus

- Source. GitHub chainguard-dev/bom-shelter, last updated 2023-06-01.
  - `in-the-wild` holds 59 SBOMs from real projects (43 SPDX, 16 CycloneDX).
  - `in-the-lab/spdx-popular-containers` holds 3,397 SPDX documents (4.3 GB) built by syft, trivy, bom, and tern from about 1,000 popular containers.
- What was run.
  - validate and convert (to spdx3, cdx, and spdx2-json) were run on every document. The exit code and the time were recorded.
  - For `in-the-wild`, the conversion output was also passed to validate.

Results.

- **Zero abnormal exits.** There was no panic, no signal, and no timeout (300 seconds). Every exit code was 0 or 1.
- **Time.** The longest validate was 8.4 seconds, and the longest convert was 15 seconds. The total over every document was 11 minutes for validate. Convert took 9 to 11 minutes per target format, run with 2-way parallelism.
- **trivy.** All 1,061 documents built by trivy around 2022 were refused (exit code 1). The relationship type is `DESCRIBE`, and the correct value is `DESCRIBES`, so the input is an error.
- **syft and tern.** A purl that still contains a template such as `<%= sanitizedAppName %>` (syft, 2 documents) is a validate error. 69 tern documents failed on a lowercase operator such as `Vim and MIT`. That failure was a bomsmith defect. It was found on the Linux kernel SBOM and fixed. It is now the SPDX 2.3 warning `spdx2/license-expression`. Conversion succeeds.
- Differences in contents among syft, trivy, bom, and tern are written up in `docs/notes/container-sboms.md`.
- **Errors in the output.** Every `in-the-wild` case where the conversion output failed validate was an input error that passed through unchanged. Examples are an invalid purl, an invalid license expression, a fractional second in the creation time, and a missing required field. Conversion introduced no new error.
  - convert reads without checking JSON Schema, so a schema error stays in the output with no warning.

## 6. Other candidates, not fetched in this survey

- Kubernetes publishes an SPDX SBOM for each release. bom-shelter has an old one.
- Apache NuttX. An SBOM effort was presented at FOSDEM 2025.
- ESP-IDF. `esp-idf-sbom` (PyPI) can build SPDX from a build.

For each of these, the distribution site is not on this environment's allow list, or the build needs a toolchain download. If one is needed, attach it, or add the domain to the allow list.

## Sources

- [Linux kernel document "KernelSbom"](https://docs.kernel.org/_sources/tools/sbom/sbom.rst.txt), and [torvalds/linux](https://github.com/torvalds/linux) (`scripts/sbom`, main commit `734bef5`)
- [Phoronix, "SPDX SBOM Generation Tool Proposed For The Linux Kernel" (2026-01-19)](https://www.phoronix.com/news/SPDX-SBOM-Gen-Tool-Linux)
- [zephyrproject-rtos/zephyr](https://github.com/zephyrproject-rtos/zephyr) (`scripts/west_commands/spdx.py`, `scripts/pylib/zspdx`, main commit `2a9e8ac`)
- [FOSDEM 2026, "SBOMs for Embedded Firmware: The Zephyr RTOS Case Study"](https://fosdem.org/schedule/event/ZXJD8E-sboms_for_embedded_firmware_the_zephyr_rtos_case_study)
- [xen-project/xen](https://github.com/xen-project/xen)
- [python/cpython](https://github.com/python/cpython) (`Misc/sbom.spdx.json`)
- [chainguard-dev/bom-shelter](https://github.com/chainguard-dev/bom-shelter)
