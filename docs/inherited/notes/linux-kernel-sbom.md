# Features and problems of the Linux kernel SBOM

The SPDX 3.0.1 that Linux `make sbom` (KernelSbom) emits is detailed per file. It connects the source files that took part in the build, their hashes and licenses, and the command that produced each output. The package for the kernel itself has no purl, no CPE, and no supplier, so a vulnerability scanner that receives the SBOM unchanged can match almost nothing. A private `@context` means some tools may be unable to read it.

This document records the problems so they stay visible. bomsmith does not fix them. The survey date is 2026-10-24. How the files were obtained is in `docs/notes/public-sboms.md`.

## 1. Data surveyed

- `scripts/sbom/sbom.py` in the Linux tree (KernelSbom, TNG Technology Consulting). `make sbom` runs it after the build. It uses only Python 3.10 or later.
- main (commit `734bef5` on 2026-10-22, 7.3.0) was fetched from the GitHub mirror and built in another directory with `O=`.
  - `tinyconfig` (i386, 2 minutes)
  - `x86_64_defconfig` (modules included, 23 minutes)
- No published SBOM file was found. One is produced for each kernel build.
- The output is three SPDX 3.0.1 JSON-LD documents. The total size is 5.6 MB for tinyconfig and 33 MB for x86_64_defconfig.

| Document | Contents (tinyconfig, then x86_64_defconfig) |
| --- | --- |
| `sbom-source.spdx.json` | source files the build used (2,334, then 7,162), and the declared license of each |
| `sbom-build.spdx.json` | intermediate outputs (990, then 3,998), the commands that produced them (`build_Build`, 956, then 3,942), and the input and output relationships |
| `sbom-output.spdx.json` | the final outputs (bzImage and `.ko`), a package for each (1, then 13), the build environment (environment variables), and the hash of `.config` |

## 2. Features that are easy to use

- **Hashes.** Every file has SHA256 and a gitoid (`software_contentIdentifier`).
- **Licenses.** A source file has a declared license taken from `SPDX-License-Identifier` (6,632 of 7,162 for x86_64_defconfig).
- **Build provenance.** Each output has the command that produced it (`build_Build`) and its inputs and outputs (`hasInput` and `hasOutput`). Which source file went into which output can be followed.
- **A record of the configuration.** The hash of `.config` is present, and so are the environment variables at build time (`ARCH`, `CC`, `KERNELRELEASE`, and others).
- **Version.** The kernel package and the module packages have a version (`7.3.0`).
- **SBOM type.** `software_sbomType` is `build`.

## 3. Problems in the data

### 3.1 No identifier for the kernel itself

- The package "Linux Kernel (bzImage)" and each module (such as `efivarfs.ko`) have no purl, no CPE, and no supplier.
- The only creator is a `SoftwareAgent` named "KernelSbom". There is no organization and no person.
- **Effect.** A vulnerability scanner matches on a CPE (`linux:linux_kernel`) or a purl, so kernel CVEs cannot be matched as the SBOM stands. The NTIA and CISA findings from check are almost all about these packages (13 for x86_64_defconfig) and about the document's creator and the tool name.

### 3.2 A private `@context`

- `@context` is an array that adds prefix mappings (`{"s": "urn:spdx.dev:<UUID>/source/", "b": …, "o": …, "p": …}`) onto the official context. An spdxId is written in a short form such as `s:8`.
- **Effect.** A tool that accepts only the official context (a single string) sometimes cannot read the document. The generator's document also says that the context may have to be expanded before use.

### 3.3 Elements shared across the documents

- Each of the three documents writes the shared creator (`p:0`) together with its own blank-node creation info (`_:creationinfo`).
- **Effect.** Reading the documents together attaches three creation infos to one element. SPDX 3 allows one creation info on an element, so some ways of combining the documents are an error (also fixed in bomsmith, section 5).

### 3.4 Files with no hash

- Directories in the source tree and in the object tree are written as `software_File` values with no hash (`software_fileKind` = directory).
- **Effect.** SPDX 2.3 requires a checksum on a file, so moving these into SPDX 2.3 unchanged is an error.

### 3.5 How the licenses are written

- Source licenses contain IDs that the SPDX license list deprecates (`GPL-2.0`, `GPL-2.0+`, `LGPL-2.1+`, and others), and lowercase operators such as `GPL-2.0 or MIT`, written the way the kernel sources write them.
- Under SPDX 3.0.1 an operator is all uppercase or all lowercase (`or` is allowed), so a lowercase operator is correct. Under SPDX 2.3 the operator should be uppercase, and a deprecated ID is also a warning.
- **Effect.** A tool that checks a license expression against the SPDX 2.3 rules, or an SCA that does not accept a deprecated ID, produces a warning or an error.

### 3.6 How the gitoid is written

- The value of a file's `software_contentIdentifier` (type `gitoid`) is hex digits only (`2f019b14…`). In SPDX 3.0.1, ContentIdentifierType's `gitoid` refers to the IANA gitoid URI scheme (`gitoid:blob:sha1:<hex>`), so the value should be written in that form (confirmed on 2026-10-25).
- **Effect.** A tool that checks the gitoid form reports an error. bomsmith reports an error with the core pack's `ContentIdentifierFormat` (about 10,000 for x86_64_defconfig, about 2,800 for tinyconfig). A tool that uses the value as a hash is not affected.

### 3.7 Uneven size

- `sbom-build.spdx.json` is most of the total (28 MB of the 33 MB for x86_64_defconfig). Each build command has one `build_Build`, and the inputs total about 2,000,000 (at most 1,076 in one build).
- **Effect.** For a tool that does not use the build provenance, the size has no other effect. SPDX 2.3 has no Build, so conversion drops it. In bomsmith, a loss of this size made the output 505 MB (section 5).

## 4. Likely problems in a scanner or an SCA

| Item | Expected effect |
| --- | --- |
| Format | SPDX 3.0.1, with a private `@context`. Few tools can read it, and a tool that can may still have to expand the context |
| Matching the kernel | There is no purl and no CPE, so a kernel CVE does not come out as the SBOM stands. A version is present, so matching works if a CPE is supplied |
| Basis for VEX | The files that took part in the build are listed, so the list can support an analysis that calls a CVE in an unused source "not affected" (inferred, because the generator's document says it describes the source files that took part in the build) |
| License | A declared license on each file can be used for license analysis. A deprecated ID has to be rewritten |
| Conversion | SPDX 2.3 and CycloneDX have no build provenance, so conversion drops most of the document |

## 5. Results in bomsmith

- The private `@context` could be read as it stood.
- Every command succeeded, and every conversion output passes validate (after the fixes). However, since the gitoid format check was added on 2026-10-25, the input and the output are errors under `ContentIdentifierFormat` (section 3.6, a problem in the data). For x86_64_defconfig, validate was 2.0 seconds and 122 MB, check was 3.0 seconds and 365 MB, and convert was 1.3 to 1.7 seconds and 100 to 160 MB.
- bomsmith defects that this input found (fixed):
  - A shared element carried three creation infos, and that failed `shacl/MaxCount`. An element already written in another file now keeps the first creation info.
  - The core pack treated a lowercase operator (`GPL-2.0 or MIT`) as a license-expression error. The graph is now checked under the SPDX 3.0.1 rule that an operator is all uppercase or all lowercase. `--license-case` switches that check (`docs/formats.md` section 4.2). SPDX 2 input gets the warning `spdx2/license-expression`, and an export to SPDX 2.3 or CycloneDX writes the operator in uppercase.
  - On conversion to SPDX 2.3, a loss annotation was created for each `to` end of a build's `hasInput`, and the output became 505 MB (the input was 33 MB). A relationship whose `from` end cannot be written is now one loss for that relationship (12 MB).
  - Writing a file with no hash into SPDX 2.3 was an error. Such a file is now written as a package with purpose `FILE` (a directory uses `OTHER`).
- Not fixed: attaching a purl, a CPE, or a supplier to the kernel, and rewriting a deprecated license ID.

## Sources

- [Linux kernel document "KernelSbom"](https://docs.kernel.org/_sources/tools/sbom/sbom.rst.txt)
- [torvalds/linux](https://github.com/torvalds/linux) (`scripts/sbom`, main commit `734bef5`)
- [Phoronix, "SPDX SBOM Generation Tool Proposed For The Linux Kernel" (2026-01-19)](https://www.phoronix.com/news/SPDX-SBOM-Gen-Tool-Linux)
