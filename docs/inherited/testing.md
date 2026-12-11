# Scope and results of the tests

bomsmith was tested in six layers: automated tests, official test data, real SBOMs, comparison with existing tools, determinism, and broken input. Every layer except the automated tests uses external data and external tools that this repository does not contain, so the procedure and the results are recorded here. The last update is 2026-10-25.

## 1. Summary by layer

| Layer | Contents | Run |
| --- | --- | --- |
| Automated tests | 178 tests (unit and integration tests per crate) | `cargo test --workspace` (CI) |
| Regression tests on real Yocto data (AGL) | 2 public AGL SBOMs (SPDX 2.2 for Unagi 21.0.4, 6,181 documents, and SPDX 3.0.1 for Vimba 22.0.1), every command (section 8) | After `cargo xtask fetch-agl`, run `cargo test --release -p bomsmith --test agl -- --ignored` (CI weekly and manual, `.github/workflows/agl.yml`) |
| Official test data | The W3C SHACL test suite (core and sparql), SPDX examples (2.2, 2.3, and 3.0), 52 official CycloneDX samples and 353 specification test files, and 19 CSAF 2.0 examples | After `cargo xtask fetch-testdata`, run `cargo test` (skipped when the data is absent) |
| Real SBOMs | Yocto (SPDX 2.2 and 3.0.1), AOSP, Zephyr, the Linux kernel, CycloneDX generators, and containers (bom-shelter, about 3,500 documents) | By hand (`docs/notes/`, `docs/benchmarks.md`) |
| Comparison with existing tools | Compare verdicts with spdx-tools, spdx3-validate, and cyclonedx-python-lib (section 3) | By hand |
| Determinism | Compare output while varying the thread count and the number of runs (section 4) | By hand |
| Broken input | On mutated input, check for an abnormal exit, a hang, and memory growth (section 5) | By hand |

## 2. What the automated tests check on every run

- **SHACL.** The W3C test suite passes 120 of 121 cases (`w3c_test_suite`). The reason for the one failure is recorded in the test. Results on the official SPDX 3.0.1 model match pyshacl, except for the one point in open-questions B18.
- **Round trip.** SPDX examples and the official CycloneDX samples return to the original, apart from declared losses (`official_examples_round_trip` and others).
- **CycloneDX specification test files** (`specification_test_files`). The 218 valid files have no schema error. They round-trip for CycloneDX to CycloneDX, and for CycloneDX to SPDX 3 to CycloneDX. The SPDX 3 shape also passes the SPDX 3 JSON Schema. All 135 invalid files become errors.
- **Integration tests for merge and check** (`crates/bomsmith/tests/cli.rs`, `tests/data/merge`, and `tests/data/vex`). SPDX 2.3 and CycloneDX are merged on the same purl. A single-value conflict is resolved with `first`, `last`, `all`, or `fail`, and an unresolved conflict exits with code 3. The same input produces the same bytes. Reordering the inputs does not change the contents, and diff shows no difference. The merged document passes validate. A check result points at a line in the SPDX 2.3 or CycloneDX input file, in JSON and in SARIF. OpenVEX and CycloneDX VEX (BOM-Link) are merged with an SBOM.
- **Small tests per rule.** These cover the diagnostic code, position, and severity, the policy and the exit code, and special output destinations such as `/dev/null`.

## 3. Comparison with existing tools (2026-10-25)

### 3.1 Method

| Format | Existing tool | bomsmith |
| --- | --- | --- |
| SPDX 2.2 and 2.3 (JSON and tag-value) | spdx-tools 0.8.5 (`pyspdxtools -i`) | `bomsmith validate` |
| SPDX 3.0.1 | spdx3-validate 0.0.7 (JSON Schema and pyshacl. The bundled context, model, and schema were passed instead of spdx.org) | `bomsmith validate` |
| CycloneDX 1.2 to 1.7 | cyclonedx-python-lib 11.12.0 (`JsonStrictValidator`, the document version) | `bomsmith validate --no-model --no-semantic` (the schema layer only) |

- Inputs. SPDX examples, bom-shelter (in-the-wild, and a sample of 32 container SBOMs), AOSP, Zephyr, the Linux kernel (tinyconfig), the 353 CycloneDX specification test files, and generator output.
- Outputs. Every input above, converted and merged by bomsmith into each format (about 500 documents per format).
- The exit codes were compared. Where they differed, both diagnostics were read and the causes were separated. Files over 2.5 MB were only partly included, because the existing tools are slow (the AOSP SPDX 2.3 file was run on its own).

### 3.2 Results

Agreement of the pass or fail verdict (the exit code). "Error only in the existing tool" means the existing tool alone called it an error (the reasons are in section 3.4). Files over 2.5 MB, on which the existing tool was not run, are not counted.

| Subject | Count | Agree | Error only in the existing tool | Error only in bomsmith |
| --- | ---: | ---: | ---: | ---: |
| CycloneDX inputs (specification test files, bom-shelter, and generators) | 379 | 379 | 0 | 0 |
| CycloneDX outputs (from correct inputs) | 270 | 270 (all correct) | 0 | 0 |
| SPDX 2 inputs | 99 | 80 | 19 (bomsmith also warns on 18 of them) | 0 |
| SPDX 2.3 JSON outputs (from correct inputs) | 294 | 232 (all correct) | 62 | 0 |
| SPDX 2.3 tag-value outputs (from correct inputs) | 294 | 231 (all correct) | 63 | 0 |
| SPDX 3 inputs | 28 | 25 | 3 (Linux's private `@context`) | 0 |
| SPDX 3 outputs (from correct inputs) | 179 | 179 (all correct) | 0 | 0 |

- bomsmith output built from a correct input, including output the existing tools called an error, contained nothing that is an error against the specification. Every error verdict from an existing tool has a reason in section 3.4. The exception is SPDX 2.3 output from an SPDX 3 document that has a file with no SHA1 (Linux `make sbom`). That output does not meet SPDX 2.3 section 8.4 (open-questions B19). Output built from an incorrect input carries the input's errors forward unchanged. It does not repair them.
- "Error only in bomsmith" is 0 on correct inputs. On 9 SPDX 3 outputs from incorrect inputs (the invalid CycloneDX specification test files, and bom-shelter), only bomsmith's core pack reported purl and license-id errors (section 3.4).
- The 270 CycloneDX outputs that were checked include output that wrote two expressions from 1.4 into 1.6. Before the fix, the existing tool called that output an error.

### 3.3 Defects found in bomsmith (fixed)

| Format | Defect | Tool that found it |
| --- | --- | --- |
| CycloneDX | A per-item check did not see `uniqueItems` on an array (an exact repeat of an item) | cyclonedx-python-lib |
| CycloneDX | Documents of 1.2 to 1.5 were checked against the 1.6 schema, so a document that is correct in 1.4 (two expressions) was marked as an error | cyclonedx-python-lib |
| CycloneDX to SPDX 3 | The version and purl of a component with `type: file` were attached to the SPDX 3 file, and the output violated the SPDX 3 schema | spdx3-validate (bomsmith's own validate also reports it) |
| CycloneDX 1.4 to 1.6 | Two expressions were written unchanged into 1.6, and the output violated the 1.6 schema | cyclonedx-python-lib |
| SPDX 2 tag-value | Files listed after a package were not included in that package (SPDX 2.3 section 5.2.3). The writer did not follow this rule either | spdx-tools (found while investigating a `filesAnalyzed` error) |
| SPDX 2.3 writer | A file or a verification code is present even though `filesAnalyzed: false`. A root that cannot be written is placed in `documentDescribes`. When there is no root, `DESCRIBES` is absent. `dataLicense` is not CC0-1.0. A `LicenseRef-` has no definition. `homepage` or `downloadLocation` is not a URL. A checksum is uppercase. tag-value has `DocumentName: NOASSERTION` | spdx-tools |
| SPDX 3 to SPDX 2.3 | An agent with no name was written as `Organization: `. A custom license outside the namespace was given an `SPDXRef-` id. A reference to an element in another document (`ExternalMap`) did not become `DocumentRef-`, and became an id with no target. The document had no checksum (official SPDX 3 examples 3 to 7, and the AI examples) | spdx-tools |
| SPDX 3 writer | An `xsd:decimal` was written as a JSON number, which in JSON-LD becomes an invalid decimal such as `4.8269E-3` (the AI examples) | spdx3-validate (pyshacl) |
| SPDX 2 reader | Rules of SPDX 2.3 that JSON Schema cannot express were not checked. They were made warnings: `spdx2/files-analyzed`, `file-name`, `download-location`, `value-case`, `no-describes`, `undefined-license-ref`, `checksum-value`, and `file-checksum` | spdx-tools |

### 3.4 Verdict differences that remain

| Subject | Existing tool | bomsmith | Reason |
| --- | --- | --- | --- |
| SPDX 2 rules from SPDX 2.3 (the last row of section 3.3) | error | warning | So that reading and conversion are not stopped (the same treatment as `spdx2/duplicate-id`) |
| `MPL-2.0-no-copyleft-exception` and `GPL-2.0-with-classpath-exception` | error, as a misuse of an exception id | correct | Both are **license** ids on the SPDX License List (3.29.0). spdx-tools treats a word ending in `-exception` as an exception (guess, from checking the license list and from the text of the error) |
| A BLAKE3 checksum (64 digits) | error, because it requires 256 digits or more | correct | The default BLAKE3 output is 256 bits (64 digits). spdx-tools confuses bits with digits (guess) |
| An SPDX 2.3 document with no package (from an empty CycloneDX BOM) | error, because `DESCRIBES` is absent | correct | SPDX 2.3 section 11.1 requires `DESCRIBES` when there are two or more packages |
| One package, and files listed after it (tag-value) | error, because `DESCRIBES` is absent | correct | Under section 5.2.3 the files are included in the package, and there is one package |
| The SHA256 checksum of a tag-value `ExternalDocumentRef` (from SPDX 3 example 7) | cannot read it | correct | A checksum in section 6.6 uses the form in section 8.4, and that form is not limited to SHA1. The tag-value grammar of spdx-tools accepts only SHA1 (guess, because JSON accepts the same value) |
| `http://google3/...` (AOSP) | error, because it is not a domain name | correct | The URL is valid (an internal host. `docs/notes/android-sbom.md`) |
| A missing `LicenseInfoInFile` in SPDX 2.2 | error, because 2.2 requires it | not reported | bomsmith reads 2.2 as 2.3 (the field is optional in 2.3) |
| A private `@context` (Linux `make sbom`) | cannot read it | can read it | spdx3-validate accepts only a context that is a single string |
| An invalid SPDX 3 license id (`Apache-2`) | correct | error | bomsmith's core pack also checks the inside of a license expression (outside the official SPDX 3 model) |
| A file with no SHA1 (SPDX 3 to SPDX 2.3) | error | warning | open-questions B19 (needs review) |

### 3.5 Comparison with tools-java (2026-11-03)

The same comparison was also run with tools-java, which section 13 of the specification names (spdx/tools-java 2.0.7, `Verify`). The inputs were the SPDX examples (56 documents of 2.2, 2.3, and 3.0) and real SBOMs (bom-shelter, Syft, Yocto 2.2, Zephyr, and the Linux kernel. AGL and AOSP were left out because they are large). The outputs were each of those converted by bomsmith to SPDX 2.3 JSON, to tag-value, and to SPDX 3. The total is 256 documents.

| | Count | Both pass | Both fail | Fail only in tools-java | Fail only in bomsmith |
| --- | ---: | ---: | ---: | ---: | ---: |
| Inputs | 64 | 57 | 4 | 3 | 0 |
| bomsmith output | 192 | 159 | 4 | 26 | 3 |

- **Both fail.** Every case is a problem in the original SBOM (a Syft relationship with no target, a duplicate SPDXID or a schema violation in bom-shelter, and the kernel gitoid) or that problem carried forward.
- **Fail only in tools-java.** Every reason is either how tools-java reads the document, or the same difference of interpretation as section 3.4.
  - It treats a reference to an element in another document (`DocumentRef-x:SPDXRef-y`) as "the element does not exist" (15 documents. The original Yocto 2.2 SBOM does this as well). tools-java cannot verify the document unless it can read the referenced document.
  - It reports an error when a package whose `filesAnalyzed` is true, or omitted, has no verification code (10 documents). The table in SPDX 2.3 section 7.9 says "Required: Yes", but the cardinality is "0..1", and bomsmith allows the omission by following the cardinality.
  - A file with no SHA1 (2 documents, B19), and a SHA256 checksum on an external-document reference (1 document, section 3.4).
  - It cannot read an SPDX 3 example that has two elements with the same spdxId (AI example 1). bomsmith emits the warning `spdx3/duplicate-id` and still accepts the document.
- **Fail only in bomsmith.** A `+` in a CPE version is not quoted (2 documents, a Syft CPE from bom-shelter carried into the SPDX 2.3 output), and the Linux kernel gitoid (1 document). Both are problems in the original data. bomsmith's core pack checks them, and tools-java does not.
- A gap in bomsmith, found and fixed. Definitions of `LicenseRef-` that differ only in case were not reported (Syft's `LicenseRef-BSD-3-Clause-Google` and `LicenseRef-BSD-3-clause-Google`). Appendix D.2 matches license identifiers without regard to case, so tools-java cannot read them, because it treats them as a duplicate of the same element. The warning `spdx2/license-ref-case` was added.

### 3.6 Comparison on large files (2026-11-04)

The existing tools, which section 3.1 kept to files of at most 2.5 MB, were run on large inputs. The machine had 2 cores and 8 GB, and some runs overlapped a bomsmith build. The inputs were synthetic data (10,000 and 100,000 packages from `cargo xtask gen-synthetic`. Most elements violate pack rules, but the format is correct), real AGL data (Vimba SPDX 3, 84 MB, and Unagi's largest document, qtbase-ptest, SPDX 2.2, 39 MB), and each of those converted by bomsmith into each format. A time limit was set per tool (30 to 60 minutes for the Python tools). The script is `bigcmp/` on the scratchpad (it may be deleted).

| Input | Size | bomsmith | spdx-tools | tools-java | cyclonedx-python | spdx3-validate |
| --- | --- | --- | --- | --- | --- | --- |
| Synthetic SPDX 3, 10,000 packages | 11 MB | pass, 0.8 s, 44 MB | n/a | n/a | n/a | pass, 964 s, 615 MB |
| Synthetic SPDX 2.3 JSON, 10,000 packages | 11 MB | pass, 0.7 s | pass, 76 s | pass, 4.7 s | n/a | n/a |
| Synthetic SPDX 2.3 tag-value, 10,000 packages | 7 MB | pass, 0.6 s | pass, 78 s | pass, 11 s | n/a | n/a |
| Synthetic CycloneDX, 10,000 packages | 8 MB | pass, 0.7 s | n/a | n/a | pass, 253 s | n/a |
| Synthetic SPDX 3, 100,000 packages | 115 MB | pass, 5.6 s, 228 MB | n/a | n/a | n/a | not run (16 minutes at 10,000 packages) |
| Synthetic SPDX 2.3 JSON, 100,000 packages | 108 MB | pass, 7.8 s, 350 MB | not run | pass, 15 s, 2.8 GB | n/a | n/a |
| Synthetic SPDX 2.3 tag-value, 100,000 packages | 70 MB | pass, 6.6 s, 372 MB | did not finish in 30 minutes | pass, 96 s, 3.3 GB | n/a | n/a |
| Synthetic CycloneDX, 100,000 packages | 79 MB | pass, 8.1 s, 306 MB | n/a | n/a | did not finish in 60 minutes | n/a |
| qtbase-ptest (original SPDX 2.2 JSON) | 39 MB | pass, 2.3 s | pass, 215 s | pass, 9.3 s | n/a | n/a |
| qtbase-ptest as tag-value | no size given | pass, 2.0 s | pass, 297 s | pass, 6.9 s | n/a | n/a |
| qtbase-ptest as CycloneDX | no size given | pass, 2.3 s | n/a | n/a | pass, 125 s | n/a |
| Vimba as SPDX 2.3 JSON and tag-value | no size given | error (data) | did not finish in 30 minutes | error (data) | n/a | n/a |
| Vimba as CycloneDX | 52 MB | error (data) | n/a | n/a | did not finish in 30 minutes | n/a |

- After the fixes, the results do not disagree. The errors on Vimba are, for both tools, problems in the original data (license-expression grammar, and an id that contains `_`, such as `LicenseRef-Firmware-via_vt6656`. tools-java stops checking on the latter. `docs/notes/yocto-spdx3-sbom.md`).
- **Defects in bomsmith that were found and fixed.** (1) Writing an SPDX 3 document that has no SpdxDocument (only an Sbom and elements, which is the shape of the synthetic data) as SPDX 2.3 omitted `created` (required), and the document name was `NOASSERTION` (spdx-tools cannot read that in tag-value). The fix uses the Sbom in place of the document. (2) Writing SPDX 2 back out as SPDX 2 replaced the names in `externalDocumentRefs` with hashes, so the license expression `DocumentRef-recipe-qtbase:LicenseRef-…` no longer resolved. The fix keeps the names in `namespaceMap`.
- The existing Python tools are slow for the input size (spdx3-validate takes 16 minutes on 11 MB, and cyclonedx-python takes 4 minutes on 8 MB). At about 100,000 packages they did not finish within this machine's time limit. tools-java is fast, but it uses about 3 GB at 100,000 packages (bomsmith uses 0.2 to 0.4 GB).

## 4. Determinism (2026-10-25)

- Method. Five real data sets were used: AOSP SPDX 2.3 at 27 MB, Linux x86_64_defconfig SPDX 3.0.1 in 3 documents, Zephyr SPDX 2.3 in 4 documents, Yocto (AGL Vimba) SPDX 3.0.1 at 90 MB, and cdxgen CycloneDX 1.7. Each was run through eight operations: validate, the four check packs, merge (to spdx3, spdx2-json, spdx2-tv, and cdx), diff, and normalize. `BOMSMITH_THREADS` was set to 1, 2, 4, and the default (the CPU count), and each setting was run twice, 320 runs in total. `SOURCE_DATE_EPOCH` was fixed.
- Result. In every one of the 40 combinations, the SHA-256 of the eight outputs agreed. There was also no empty output. The run was repeated on the revision that contains every fix from this section (commit `c38cbc6`), and again every case agreed.
- The machine had 2 CPUs. Thread counts of 8 or more, on a machine with more CPUs, were not tried.

## 5. Broken input (2026-10-25)

### 5.1 Tests by mutation

- Method. 23 small correct SBOMs were the seeds (SPDX 2.2 and 2.3, in JSON and in tag-value, SPDX 3.0.1, and CycloneDX 1.4 and 1.7). Each run added 1 to 3 mutations, then ran one of validate, convert (spdx3, spdx2-tv, or cdx), and check. The mutations changed JSON structure (replace a value with another type, with a huge string, or with a value from elsewhere, delete a value, add array items, or rename a key) and changed the bytes (cut the input in the middle, overwrite bytes, use invalid UTF-8, nest 1,000,000 levels, use a huge number or string, duplicate a key, or duplicate or delete a tag-value line). Each run had a limit of 60 seconds and 2 GB of address space.
- Treated as abnormal. An exit code other than 0 to 3 (a panic is 101), exit by a signal, a timeout, a failure to allocate memory, and replacement of `/dev/null`.
- Result. 60,000 runs produced 0 abnormal cases. The runs were six rounds of 10,000, with the random seed changed, and the last 10,000 used the build that includes every fix in this section. About 38% of exit codes were 0, and about 62% were 1 (an input error). No run took more than 10 seconds.
- During this test, `convert -o /dev/null` was found to replace `/dev/null` with a regular file by renaming the output. The run was as root, so the machine's `/dev/null` was destroyed. The fix writes directly when the output destination is not a regular file (`docs/formats.md` section 13).

### 5.2 Inputs of extreme size

| Input | Result |
| --- | --- |
| AOSP SPDX 2.3 (27 MB), cut off in the middle | 1.0 second, 59 MB, a `json/syntax` error |
| Nesting 10,000,000 levels deep | 0.1 seconds, a `json/syntax` error once past 256 levels (the nesting limit) |
| One string of 200 MB | 2 to 3 seconds, 780 to 960 MB (the string is kept) |
| An SPDX 2 document with 2,000,000 top-level keys (25 MB) | Before the fix, 100,000 keys took 58 seconds (the duplicate-key check scaled with the square of the key count). After the fix, 2,000,000 keys take 18 seconds and 2.4 GB (see the note below) |
| A CycloneDX document with 2,000,000 empty components `{}` (6 MB) | validate takes 52 seconds and 4.1 GB, and convert takes 64 seconds and 2.4 GB (see the note below) |
| 100,000 elements with the same spdxId, 100,000 relationships to one element, one relationship with 100,000 endpoints, 100,000 components with the same bom-ref, and 100,000 `DESCRIBES` | Each finishes in a few seconds and within a few hundred MB. Between 50,000 and 100,000, time and memory are nearly proportional |

Note. Memory depends on the **number of diagnostics**, more than on the size of the input, and on the size of **values that sit outside a large array**. 2,000,000 empty components produce 3 diagnostics each (missing `type`, missing `name`, and a repeated identical item), 6,000,000 diagnostics in total, and each diagnostic uses about 600 bytes. The 2,000,000 top-level keys are not processed one by one the way array items are. They are held together as the rest of the document. Neither case is likely in a real SBOM. In a large document where most elements have the same error, memory grows in proportion to the number of diagnostics. check caps the number of outputs per rule, but validate and the input diagnostics do not.

## 6. Additional tests against the specifications (2026-10-25)

The specifications of SPDX 2.3 (and of 2.2.2), SPDX 3.0.1, and CycloneDX 1.6 were read again. About 70 rules that had no check and no test were listed, and checks and tests were added from high impact to low (high, medium, and low). Each rule is tested both ways: a correct example passes, and an incorrect example is reported (`spdx2_reader_codes`, `cdx_reader_codes`, `security_range_and_collection_rules`, `identifier_and_hash_formats`, `lite_profile_and_custom_ids`, `expanded_licensing_becomes_expressions`, and others). The code and the rules are in section 4 and section 4.1 of `docs/formats.md`.

| Priority | Checks and fixes added |
| --- | --- |
| High | SPDX 2 document fields (version, data license, document id, namespace, and the shape of an identifier), a document that DESCRIBES itself, the SPDX 3 one-file-one-document rule, the targets of CycloneDX `compositions` and BOM-Link, VEX rules (the from-end, the relationship type, and the reason for not affected), assessment relationship types, the EPSS range, the order of a range, collection rules, the correspondence of VEX reasons with CycloneDX, and a root for a document that has none |
| Medium | SPDX 2 external references (Appendix F), `homepage`, SPDX 2.3 `AdditionRef-`, tag-value enumeration values, the form of external identifiers and content identifiers (including CycloneDX `omniborId` and `swhid`), the number of digits in a hash, `customIdToUri`, the Lite profile, CycloneDX `dependencies` that share a `ref`, and writing an ExpandedLicensing structure out to SPDX 2.3 and to CycloneDX (previously a loss) |
| Low | The value of `FilesAnalyzed`, the position of a multi-line expression and of `ExternalRefComment` in tag-value, cross-reference URLs, fields required only in SPDX 2.2, a CycloneDX `bom-ref` that starts with `urn:cdx:`, and `data` on a type other than `data` |

These were left unchecked.

- Limiting SPDX 3 `dataLicense` to CC0-1.0. SPDX 3.0.1 has no such rule (only SPDX 2.3 section 6.2 does).
- The form of a `swid` external identifier. SPDX 3.0.1 only points at the tag-id in RFC 9393, and it does not fix the shape of the string.
- A CycloneDX component of type `data` that has no `data` property (should).

On real data, for the documents that hit a new rule, the count is 0 for the official examples, the CycloneDX specification test files, bom-shelter (in-the-wild), Zephyr, AOSP, and the output of CycloneDX generators. The Linux kernel SPDX 3 has a gitoid value that is not a URI, so it becomes a `ContentIdentifierFormat` error (a problem in the data. section 3.6 of `docs/notes/linux-kernel-sbom.md`). In Yocto SPDX 3, `customIdToUri` points at `SimpleLicensingText`. That target is a custom license of the SimpleLicensing profile, so it is now treated as correct. When cdxgen's author string (the npm form `name <email> (url)`) was written to SPDX 2 and read back, the URL was read as an email. That was fixed. If `(...)` is not an email, it is part of the name.

## 7. How scanners read the output (2026-10-25)

The question was whether open-source scanners that read an SBOM (Syft and Grype, Trivy, OSV-Scanner, and Dependency-Track) and checking tools (sbomqs, sbom-scorecard, the NTIA checker, sbom-utility, and cyclonedx-cli) read bomsmith's output the same way they read the original SBOM. The check used 16 real documents and 64 conversions of them. A vulnerability database was built from the GitHub Advisory Database, because the distribution site could not be reached, so that three scanners match against the same information. On every input that could be matched, the conversion reported the same vulnerabilities as the original, after the fixes. Seven problems in bomsmith were found and fixed, including nesting under CycloneDX `metadata.component`, an empty external reference in tag-value, JSON `null`, and a URL that Dependency-Track does not accept. The results are in `docs/notes/scanners.md`.

On 2026-11-02 the check was repeated with each scanner's own database (the distribution databases of Grype and Trivy, and the OSV API), with sbom-cve-check for Yocto (NVD), and with the official SPDX 3 verifier spdx3-validate. For a conversion that stays in the same format, the detections match the original, except for AOSP, where Syft reads the document differently. The Yocto SPDX 3 document that bomsmith wrote out again matched sbom-cve-check's result on the original exactly. Four problems in bomsmith were found and fixed: how a CycloneDX CPE is chosen, CPEs after the first, the fractional seconds of an SPDX 3 timestamp, and the value type of an extension property. The bundled SPDX License List, the SPDX 3 model and context, and the CycloneDX schemas matched the published artifacts (the SPDX 3 JSON Schema is a rebuilt form of the spdx.org version). The results are in section 8 of `docs/notes/scanners.md`.

## 8. Regression tests on real Yocto data (AGL) (2026-11-03)

This is the implementation of "use real Yocto data as a regression test" in section 13 of the specification. The data is not stored in the repository. `cargo xtask fetch-agl` fetches a pinned version from the AGL distribution server (download.automotivelinux.org), checks the SHA-256, and places the data in `target/testdata/agl`. Two versions of the same image (agl-ivi-demo-qt, qemux86-64) are used.

| Version | Format | Scale |
| --- | --- | --- |
| Unagi 21.0.4 (2026-09-22) | Yocto SPDX 2.2 (6,181 documents, one per recipe and per package, in `.spdx.tar.zst`) | 5,821 packages, 109,659 files, about 1,050,000 relationships |
| Vimba 22.0.1 (2026-10-28) | SPDX 3.0.1 (one JSON-LD document, 84 MB) | 6,229 packages, 79,914 files, 20,299 relationships |

The tests are in `crates/bomsmith/tests/agl.rs` (3 tests, about 5 minutes on a release build).

- validate. No run ends because a rule could not be evaluated (`shacl/failure`). The only errors are problems in the data itself, and the counts are fixed (a LicenseRef that contains `_`, a CPE version whose `+` is not quoted, and a `customIdToUri` key).
- Conversion to 4 formats. Every conversion succeeds. The package count and the file count match the original. Errors after conversion are only data problems carried forward.
- SPDX 3 to SPDX 3. The canonical form is identical byte for byte, and diff reports no difference.
- merge of the SPDX 3 document and its CycloneDX conversion. Every file is merged, and almost every package is merged.
- The reference packs (the NTIA, CISA, and BSI drafts) evaluate to completion.

Problems in bomsmith found while building this, and fixed:

1. **On AGL SPDX 2.2, the hash-length rule could not be evaluated within the 60-second limit.** The focus held blank-node external maps, 22,158 of them, taken from `externalDocumentRefs`, and each map was evaluated on its own. The focus was changed to the element, and the external map was split into a rule that checks it from the document. SHACL evaluation went from 64 seconds to 7.6 seconds (`docs/benchmarks.md`).
2. **On SPDX 2 to SPDX 3, the Sbom was also given the same element list as the document** (this came in with the B21 change). The list was duplicated, and AGL's SPDX 3 output fell from 987 MB to 841 MB.
3. **merge could not identify a Yocto recipe with its `-native` variant.** Both have the same purl and are linked by a relationship, so purl cannot decide identity, and they were identified by IRI. The IRI differs from the document after conversion to CycloneDX, so merging the original document with the CycloneDX document duplicated 3,412 packages. When purl cannot be used, name and version are now tried, and the duplicates fell to 581. What remains is a recipe and its binary package (the same name, version, and purl, linked by a relationship). Those stay apart because, in CycloneDX, the distinction between the SPDX 3 purposes `specification` and `install` remains only in an extension property.

## 9. Fuzzing (2026-11-03)

Coverage-guided fuzzing was run with cargo-fuzz 0.13.2 (libFuzzer, on nightly). There are 7 targets. The targets and the procedure are in `fuzz/README.md`. Weekly CI is `.github/workflows/fuzz.yml` (5 minutes per target, and the run is not stopped). A read target writes the input back out in every format and reads that output back, so the run covers both reading and writing. The property under test is that no input causes a panic.

The seeds are the examples from `cargo xtask fetch-testdata` (SPDX examples, the official CycloneDX samples, OpenVEX examples, and part of an OpenVEX document built from AGL). The options are `-max_len=65536 -rss_limit_mb=3072 -timeout=20`.

| Target | Time | Runs | Coverage (cov, ft) | Peak RSS | Result |
| --- | --- | --- | --- | --- | --- |
| `spdx3` | 20 minutes | 71,563 | 22,421, 77,127 | 705 MB | no abnormal case |
| `spdx2_json` | 30 minutes | 61,915 | 24,877, 86,211 | 679 MB | no abnormal case |
| `spdx2_tv` | 20 minutes | 61,195 | 18,940, 70,682 | 623 MB | no abnormal case |
| `cdx` | 30 minutes | 29,067 | 29,930, 108,174 | 653 MB | no abnormal case |
| `openvex` | 20 minutes | 78,720 | 17,446, 46,911 | 586 MB | no abnormal case |
| `csaf` (added 2026-11-04) | 15 minutes | 51,637 | 17,696, 62,244 | 598 MB | no abnormal case |
| `identifiers` (license expressions, purl, CPE, semver, and datetimes) | 20 minutes | 21,604,167 | 2,086, 7,871 | 517 MB | no abnormal case |

There was no panic, no input that ran longer than 20 seconds, and no run that passed the memory limit. A format target checks JSON Schema and writes and reads back 5 formats on every execution, so it is slow, at tens of executions per second (two targets at a time on a 2-core machine). The execution counts are low, so a longer run can still find new paths.

## 10. What was not tried

- CycloneDX XML (0.1 cannot read it), and SPDX 2 RDF and YAML.
- Checking inputs of about 100,000 packages with the existing Python tools (spdx3-validate, spdx-tools, and cyclonedx-python). They did not finish within the time limit (section 3.6).
- A large published CycloneDX document ("Not tried" in `docs/notes/README.md`). Real data that contains VEX was tried on the AGL Vimba SPDX 3 document (391 Yocto VEX statements) (`docs/notes/scanners.md` section 9).
- Commercial scanners (Snyk, Black Duck, FOSSA, Mend, and others. A trial also requires an account).
- Vulnerability matching in Dependency-Track, and cve-bin-tool (fetching the NVD takes several GB. `docs/notes/scanners.md` section 8.6).
