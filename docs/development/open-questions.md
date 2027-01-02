# Open items and provisional answers

The Lean files, the commands of `oracle`, and the scripts for them that an entry names are on the branch `lean-model`. `main` has the Rust implementation ([rust-implementation.md](rust-implementation.md)).

Each item has a provisional answer. Implementation may follow the provisional answer. Code that depends on a provisional answer carries a `// PROVISIONAL(Bn)` comment and stays local, so it can be replaced later.

Status legend.

| Status | Meaning |
| --- | --- |
| Provisional | Implementation may follow the provisional answer. |
| Needs review | Claude writes a draft. It becomes final after a person approves it. |
| Needs a decision | Do not start the matching task until a person decides. |
| Decided | Final. spec.md already reflects it. |

| ID | Item | Status |
| --- | --- | --- |
| B1 | Mapping table between SPDX 3.0.1 and CycloneDX 1.6, and the catalog of loss patterns | Decided (2026-12-26) |
| B2 | Where CycloneDX-only concepts are parked (an extension area) | Decided (2026-12-26) |
| B3 | Formats of the policy file, the project configuration, and the bomsmith JSON report | Provisional |
| B4 | CLI subcommands and the argument scheme | Provisional |
| B5 | Where the graph is stored | Decided (ADR 0002: an in-memory store of dictionary-coded terms plus a sorted quad array, and spareval) |
| B6 | The stream interface between `store` and `fmt-*` | Provisional (fixed by the M1 ADR) |
| B7 | Whether a synthetic-data benchmark goes in CI | Provisional (a reference job `bench.yml` was added on 2026-11-03) |
| B8 | Choice of streaming JSON parser | Provisional (fixed by the M0 ADR) |
| B9 | ~~How to depend on VRON~~ | Withdrawn (ADR 0001) |
| B10 | Contents of the reference packs (CISA, BSI, and NTIA) | Needs review (by the maintainer's decision, 0.1 drafts the rule conditions and marks them as needs review) |
| B11 | How to obtain test data | Provisional (real Yocto data was checked against AGL's published SBOM) |
| B12 | Mapping table between SPDX 2.3 and SPDX 3.0.1 | Needs review |
| B13 | Choice of SHACL engine, and the execution-time limit | Decided (ADR 0002: a custom engine, SPARQL through spareval. The limit stays provisional) |
| B14 | The `pack.toml` format for pack configuration | Provisional (implemented in M7. `docs/formats.md` section 10) |
| B15 | Namespace and list of host functions | Decided (`docs/formats.md` section 6) |
| B16 | Vocabulary of derived edges, and how they are expanded | Decided (`urn:bomsmith:rel:<kind>`, named graph `urn:bomsmith:graph:derived`. `docs/formats.md` section 8) |
| B17 | Cache of an ingested graph (spec section 11) | Provisional (a cache that is off by default was implemented on 2026-11-03) |
| B18 | References to elements in an external document, and `sh:class` in the official model | Provisional |
| B19 | Writing a file that has no SHA1 out as SPDX 2.3 | Needs review |
| B20 | SPDX 2.3 `OPERATING_SYSTEM` and `OPERATING-SYSTEM` | Decided (write `OPERATING-SYSTEM`) |
| B21 | Whether a conversion to SPDX 3 makes the document root a `software_Sbom` | Decided (the root is an Sbom) |
| B22 | Distribution as a musl static binary | Decided (drop it from the requirements) |
| B23 | Whether to add OpenVEX to the formats in spec section 2 | Decided (add it) |
| B24 | Whether to add CSAF 2.0 to the formats in spec section 2, and its mapping table | The format is decided (add it). The mapping table, and not shipping the schema, still need review |
| B25 | How to write, into SPDX 2.3, a relationship whose end is an untyped element outside the document | Decided (do not write it. Record a loss) |
| B26 | Gaps in the SPDX 2.3 to SPDX 3.0.1 mapping that E3 found, and the interpretations it chose | Needs review |
| B27 | Gaps in the SPDX 3.0.1 to SPDX 2.3 mapping that E4 found, and the interpretations it chose | Needs review |
| B28 | A round trip from SPDX 2.3 changes fields for which the conversion to SPDX 3 declares no loss | Needs review |
| B29 | Round trips from SPDX 2.3 that `docs/development/p1/e4-contract.md` does not cover | Needs review |
| B30 | Limits of the conversion to SPDX 2.3 that the review of the implementation found | Needs review |
| B33 | The statement of the theorem that retreated relationship entries come back | Proposed, waiting for the maintainer's decision |
| B34 | Check C11 does not know the predicates of the retreated entries | Decided (answer (b), after answer (a) on 2026-12-25) |
| B35 | How to choose a conversion rule, and a route through another format | Decided (2026-12-25) |

## B1. Mapping between SPDX 3.0.1 and CycloneDX 1.6

Provisional answer. In the first task of M5, Claude reads the sources of both specifications and writes the mapping table in `docs/development/mapping/spdx3-cdx16.md`. An item with no mapping is entered in the catalog as a loss pattern, as it stands. Until a person approves the table, the conversion implements only the parts of the mapping that are already fixed.

Decision of 2026-12-26. The maintainer chose the recommended answer for each point that the comparison below left open.

1. The phases follow protobom. `post-build` is `analyzed`, `operations` is `deployed`, and `discovery` has no SPDX 3 type.
2. The reference type `vulnerability-assertion` is `vulnerabilityDisclosureReport`.
3. The reference types `attestation`, `quality-metrics`, and `security-contact` are `other`, and the original type is kept.
4. A package with no fitting component type is an `application`, and the purpose that this drops is a loss.
5. The rest of the mapping is approved with these changes, including the `bomsmith:cdx:*` entries of B2.

Comparison on 2026-12-26, before the decision. The enumeration tables of the mapping are in `formal/Bomsmith/Mapping/Cdx.lean`. They were compared with two tools, except the values of `aggregate`, which protobom does not read and cdx2spdx only copies into a comment.

protobom (https://github.com/protobom/protobom commit `38ec1bf`) reads CycloneDX and writes SPDX 3. cdx2spdx (https://github.com/spdx/cdx2spdx commit `7901b4e`) writes SPDX 2, and it does not read lifecycles. The hash algorithms agree in all three. The component types that a tool maps agree too. protobom maps 12 of the 13, and cdx2spdx maps 8.

The rows below differed from protobom.

| CycloneDX | Mapping at that time | protobom | Official definitions |
| --- | --- | --- | --- |
| component `cryptographic-asset` | `other`, and an extension | not written | No SPDX 3 purpose is about it. |
| phase `post-build` | `deployed` | `analyzed` | `post-build` and `analyzed` are both about artifacts after the build. The components of `post-build` can also be installed on a system, as those of `deployed` are. |
| phase `operations` | `runtime` | `deployed` | `operations` is an inventory that is running. `runtime` needs instrumentation of the running system, and `deployed` is an inventory of what is present on a system. |
| phase `discovery` | `analyzed` | not written | `discovery` is observation of a network. No SPDX 3 type is about it. |
| reference `attestation` | `secureSoftwareAttestation` | `other` | The SPDX 3 type is for attestations of secure development only. |
| reference `vulnerability-assertion` | `vulnerabilityExploitabilityAssessment` | `other` | CycloneDX defines it as a Vulnerability Disclosure Report, and SPDX 3 has `vulnerabilityDisclosureReport` for that. |
| reference `quality-metrics` | `qualityAssessmentReport` | `other` | CycloneDX means a report or a system with metrics. SPDX 3 has both `qualityAssessmentReport` and `metrics`. |
| reference `security-contact` | `securityPolicy` | `other` | CycloneDX means a way to contact somebody, for example a link to a disclosure procedure. SPDX 3 means instructions for reporting a vulnerability. |

The mapping also did not say which component type a package becomes when it has no purpose, the purpose `other` with no extension, or a purpose such as `archive`. The schema of CycloneDX 1.6 says to use `application` when no more specific type is available or can be determined. protobom uses `data` for `other` and `file` for `archive`.

The mapping lists `partial` as a value of `aggregate`. The schema of 1.6 does not have it, so the table leaves it out.

## B2. Where CycloneDX-only concepts are parked

Provisional answer. Use the SPDX 3.0.1 Extension profile (the `extension` property and extension classes). Park CycloneDX `properties` on the class that corresponds to the Extension profile. Park services, formulation, compositions, and similar concepts on extension classes in a private namespace. In M1, check the 3.0.1 source and fix this in an ADR.

Note. The official model does contain `Extension/CdxPropertiesExtension` (`cdxPropName` and `cdxPropValue`). That has been confirmed.

The maintainer approved the implementation below on 2026-12-26, with the mapping of B1.

Implementation in M6. No private extension class was created. Every value became an entry of `CdxPropertiesExtension`. CycloneDX `properties` keep their original names. Everything else uses `bomsmith:cdx:<field>`, and the value is a JSON string. A service is the only exception. It can be the target of a relationship, so it is an element (`software_Package`). See `docs/development/mapping/spdx3-cdx16.md` section 2. BSI TR-03183-2 `bsi:component:*` properties can travel the same way, and a SHACL rule can then check them.

## B3. Formats of configuration, policy, and the report

Provisional answer.

- Project configuration is `bomsmith.toml`. It names the packs, the exclusions, the cache, and the default policy file.
- The policy file is `bomsmith-policy.toml`. The key is a loss or conflict pattern id. The value is a choice id.
- The bomsmith JSON report is defined as a JSON Schema in `docs/formats.md`.
- For all three, write the specification in `docs/formats.md` before implementing it, in M3 for configuration and the report, and in M4 for the policy.

## B4. CLI subcommands

Provisional answer.

```
bomsmith convert   <input> --to <spdx2-json|spdx2-tv|spdx3|cdx> [-o out] [--policy file]
bomsmith validate  <input> [--format sarif|json|text]
bomsmith check     <input> --pack <dir> [--pack <dir> ...] [--format ...]
bomsmith merge     <input>... [-o out] [--policy file]
bomsmith diff      <old> <new> [--format ...]
bomsmith query     <input> <sparql | --file query.rq> [-o out]
bomsmith normalize <input> [-o out]
bomsmith cache     <list|clear>
```

An input may be one file, a directory, a manifest, or `-` for stdin.

## B5. Where the graph is stored

Decided on 2026-10-18, ADR 0002. Use a custom in-memory store (dictionary-coded terms and a sorted quad array). Oxigraph's `Store` used about three times the memory in measurement, so it was not adopted. The text below is the original provisional answer.

Provisional answer. Choose a store that the SHACL engine can read. The candidates were Oxigraph (in memory, or on disk through RocksDB) and the in-memory graph the engine already has. The B13 comparison measures time and peak memory on an input of about 1 GB, and an ADR fixes the choice. The old plan, a private index on heed (LMDB), was withdrawn because the SHACL engine cannot read it.

## B6. The stream interface

Provisional answer. `fmt-*` returns `Iterator<Item = Result<IngestEvent, Diagnostic>>`. An `IngestEvent` carries a hub-typed element and the position of that element and of its nested nodes (a JSON Pointer, and a line and column). `store` converts the hub type to RDF, stores it, and builds an index from a node (an IRI or a blank node) back to the position. The M1 ADR fixes this.

## B7. Benchmark

Provisional answer. Adopt it. Put a generator of synthetic data at GB scale in `xtask`, and add a CI job that measures peak memory and processing time. At first the job is a reference job. A failure does not fail the build.

Implementation on 2026-11-03. `cargo xtask bench-cli <package count>` and `.github/workflows/bench.yml` (push to main, and manual dispatch). The default is 100,000 packages, about 115 MB, with `continue-on-error`. Results are the job summary (a table) and the artifact `bench-results` (JSON). GitHub runners vary in speed, so the job does not fail on a threshold. Look for a regression by comparing summaries. GB-scale runs take too long for the default, so they are selected as the input of a manual run.

The Rust version has `scripts/measure_large.py` in place of this command and has no such CI job. The script reads real SBOMs, which are not in the repository, and makes an input of GB scale from copies.

## B8. Streaming JSON parser

Provisional answer. Choose a parser that can track position (line and column) and a JSON Pointer, and that can yield a value per element. The candidates are `struson`, and `serde_json`'s `StreamDeserializer` combined with private position tracking. The M0 ADR fixes the choice.

## B9. How to depend on VRON

Withdrawn. The rule language changed to SHACL, so VRON is no longer needed (ADR 0001).

## B10. Contents of the reference packs

Needs a decision. The text of a standard has to be interpreted, so a person reviews it. Claude may build only the skeleton of a rule, an id and a `ref`, with a clause number and a summary. The rule conditions become final only after a person approves it.

Implementation in M7, by the maintainer's decision. The rule conditions were drafted and are marked needs review. `packs/ntia` covers the seven data fields of NTIA 2021. `packs/cisa` covers the CISA 2026 data fields that can be judged from the document. `packs/bsi` covers the required fields in sections 5.2.1 and 5.2.2 of BSI TR-03183-2 2.1.0. On 2026-11-03, `packs/cisa-vex` was added on the same terms. It covers the CISA Minimum Requirements for VEX (2023): whether the document has an author, a creation time, and a statement; the order of a statement's version and times; a product's identifier and supplier (a SHOULD is a warning); a vulnerability's identifier and description; the reason for not_affected; and the action for affected. A document version or a last-updated time that has no corresponding SPDX 3 property is not checked. Every pack has `status = "draft"`, and the report says "draft pack". The text of a standard is not copied in. A rule's `rdfs:comment` is a summary in bomsmith's own words, and `rdfs:seeAlso` holds the source URL.

Points for the review to decide.

1. CISA 2026 was checked against the published document on 2026-10-19 (version 2.1, 2026-07-29). The CISA URL could not be fetched. The check used the IC3 copy, `https://www.ic3.gov/CSA/2026/260729.pdf`. That check changed the interpretation of "Component Producer" so that it is judged only from the party that created the SBOM (`originatedBy`). The supplier is a different role. The document allows Producer, Hash, Version, and License to state "unknown" explicitly. How SPDX 3 represents unknown is still open. Today a missing value is a violation. SBOM Author Signature, SBOM Version, and SBOM Tool Version are not judged. SPDX 3 has no dedicated property for them.
2. BSI's "distribution license" is read as a declared license or as a concluded license relationship. Executable, archive, structured, and file name are judged from BSI's CycloneDX property classification (`bsi:component:*`, which remains an extension property when read from CycloneDX) or from an SPDX 3 purpose (`executable` or `archive`). The official way to express this in SPDX 3 still needs confirmation.
3. All three packs apply only to `software_Package`. Files and snippets are out of scope. A CycloneDX service is read as a `software_Package`, so it is in scope.
4. An NTIA or CISA "dependency" is satisfied when the element participates in a `contains` relationship or a `dependsOn` relationship.

## B11. Test data

Provisional answer.

- Official SPDX and CycloneDX samples are fetched by `xtask fetch-testdata` from URLs pinned to a commit, and checked by SHA-256. The samples themselves are not committed. Only samples whose license has been checked are stored.
- Real Yocto data. The maintainer supplied AGL's published SBOM (Super Salmon, `agl-ivi-demo-flutter-raspberrypi5.spdx.tar.zst`, SPDX 2.2, 8,756 documents, 239 MB, 2026-10-23). Every command was tried on it (`docs/benchmarks.md`). The same image from AGL Vibrant Vimba, which uses Yocto 6.0 (Wrynose), was also tried (SPDX 3.0.1, one JSON-LD document, 90 MB, about 116,000 elements). The data itself is not in the repository. Small synthetic data with the same shape (`tests/data/yocto` and `tests/data/yocto-spdx3`) is used for regression tests. This environment cannot connect to AGL's distribution server (download.automotivelinux.org), so the files are not fetched automatically.
- External data that is fetched (`TESTDATA` in `xtask/src/main.rs`, pinned to a commit. A git commit is the pin, in place of a SHA-256). W3C data-shapes (the SHACL test suite), spdx/spdx-examples (GPL-3.0, not shipped in the tree), and CycloneDX/bom-examples (CC0-1.0).

## B12. Mapping between SPDX 2.3 and SPDX 3.0.1

Provisional answer. In the first task of M4, Claude writes the mapping table in `docs/development/mapping/spdx2-spdx3.md`, using the migration appendix of the SPDX 3.0.1 specification as the source. Until a person approves it, implement only the parts that are already fixed.

## B13. Choice of SHACL engine, and the execution-time limit

Provisional answer. Compare Rust candidates (`shacl` from rudof, `oxirs-shacl`, `purrdf-shapes`, and a custom engine on Oxigraph) and fix the choice in an ADR. Compare them on these points. Correctness of results on the official SPDX model and on a trial pack (a differential check against pyshacl). Whether an extension function (a host function) can be registered for SPARQL. Time and peak memory on a large input. Ease of building. State of maintenance.

A SPARQL constraint cannot bound its cost at read time. Set a time limit per rule. When a rule exceeds the limit, report that rule as an error and continue the evaluation.

Note from M7. Pre-bound values are now substituted, and the optimizer is used (ADR 0002). The limit is checked each time data is read, so on an in-memory cross product it takes effect late.

## B14. Pack configuration, `pack.toml`

Provisional answer.

```toml
[pack]
id = "bsi-acme"
version = "1.2.0"
extends = "bsi-tr-03183-2@2.1.0"   # Single inheritance. Optional.
shapes = ["shapes/*.ttl"]          # Files that hold the SHACL shapes.

[sets]                             # A set. Replaces the parent's set of the same name.
approved-licenses = { file = "sets/approved-licenses.txt" }

[override]                         # Overrides of rules in the parent pack (shape IRIs).
"bsi:hash-sha512" = { severity = "warning" }
"bsi:effective-licence" = { disabled = true }

[pass]
max = { error = 0, warning = 50 }
rules = ["acme:safety-tags"]

[host]
functions = ["purl.valid", "license.valid"]   # Host functions this pack uses. If one is missing, refuse to load.
```

Implementation in M7. `[pack] title`, `status` (`draft`), and `[prefixes]` were added to the proposal above. A set is given by `file` or by `values`, and SPARQL uses it through the host functions `set.contains` and `set.items`. The sets `spdx-licenses` and `spdx-exceptions` replace the SPDX License List shipped in the tree. Details are in `docs/formats.md` section 10.

## B15. Host functions

Provisional answer. Register them as SPARQL extension functions in a bomsmith namespace (provisionally `urn:bomsmith:fn:`). The initial list is `purl.valid`, `cpe.valid`, `license.valid` (syntax and identifiers of an SPDX license expression), `license.within` (whether every identifier the expression uses is inside a set), and `semver.valid`. For packs, ship SHACL constraint components that wrap these functions in the bundled pack `packs/core/`.

## B16. Derived edges

Provisional answer. After ingest and before evaluation, expand a `Relationship` node into a direct edge from `from` to `to`. Put the predicate in a bomsmith namespace, one per relationship kind. For example, `dependsOn` becomes, provisionally, `urn:bomsmith:rel:dependsOn`. The position reported for a validation result is the position of the original `Relationship` node. Do not write this as an SHACL Advanced Features rule (`sh:rule`). Engines differ on whether they support that feature.

## B17. Cache of an ingested graph

Problem. Spec section 11 says an ingested graph may be stored under `$XDG_CACHE_HOME` and reused. The custom store (ADR 0002) does not yet have a serialization format.

Choices. (a) In 0.1, define a private format that writes the dictionary and the quad array as they are. (b) Do not implement it in 0.1. Judge from user feedback whether the read speed (about 45 seconds for 1 GB) is enough.

Provisional answer. (b). Read the requirement as "may", not "must". Keep the design that includes the store-format version in the key, and consider (a) from 0.2 onward.

Implementation on 2026-11-03, following the maintainer's request to do all of it. (a) was added as a feature that is off by default (`--cache`, or `[cache] enabled = true`. formats.md section 14). This matches the confirmation on 2026-10-20 that a work directory is not created. Unless the cache is enabled, no directory is created. The key is the three values from spec section 11 (a hash of the contents, the tool version, and the store-format version), plus the read settings, the input name, and the size and modification time of the executable. That last part avoids reusing an old entry from a build that is still changing.

Confirmed with the maintainer on 2026-10-20. Do not create a work directory. Intermediate data is usable only inside one run, so a temporary file is enough (`docs/formats.md` section 13). If repeated reads become a problem, consider running several operations in one process before adding a cache.

## B18. References to elements in an external document, and `sh:class` in the official model

Problem. A shape in the official model requires `sh:class core:Element` on values such as `to`. An element in an external document (SPDX 2 `DocumentRef-`, or a CycloneDX BOM-Link) has no type description in this input, so a correct document still violates `shacl/Class`. SPDX 3 allows a reference to an element declared in an `ExternalMap`.

Provisional answer. Remove an `sh:class` violation from the validate result only when the value is declared as an `externalSpdxId` of an `ExternalMap` (`crates/bomsmith-validate`). A reference with no declaration is reported by `urn:bomsmith:pack:core:ReferencedElementDefined`. Results differ from pyshacl only on this point.

## B19. Writing a file that has no SHA1 out as SPDX 2.3 (needs review)

Problem. SPDX 2.3 section 8.4 requires SHA1 in a file's `checksums` (cardinality 1..1). Files in SPDX 3 and in CycloneDX often have only SHA256 (Yocto's SPDX 3, and Linux `make sbom`). SHA1 cannot be computed from the original data, because the original bytes are not in the SBOM. spdx-tools treats this as an error (the comparison with existing tools, `docs/testing.md`).

Choices. (a) Write it as a file, and accept that it does not meet the SPDX 2.3 rule. bomsmith validate emits the warning `spdx2/file-checksum`. (b) Write it as a package with purpose `FILE`, the same treatment as a file that has no checksum at all. That meets the rule, but on Yocto and on the kernel thousands of files become packages, and a tool that reads the package list over-counts.

Provisional answer. (a). Keeping the structure does less practical harm. This is a guess, because an SCA does not count a file as a component. Waiting for the maintainer's decision.

## B20. SPDX 2.3 `OPERATING_SYSTEM` and `OPERATING-SYSTEM`

Problem. The SPDX 2.3 prose (7.24 Primary Package Purpose) writes `OPERATING-SYSTEM`. The JSON Schema of the same version (tag `v2.3`) writes `OPERATING_SYSTEM`. Errata version 2.3.1 (tag `v2.3.1`) corrected the schema to `OPERATING-SYSTEM`. That was checked against the spdx-spec tags on 2026-11-02. The schema bomsmith ships is the 2.3 schema.

Decided on 2026-11-02. The maintainer's decision was to follow the prose and the spelling that is actually in circulation. Write `OPERATING-SYSTEM`. Besides the prose and the 2.3.1 schema, the read and write path of tools-golang (used by Syft and Trivy) and the tag-value path of spdx-tools (Python) use this spelling. The JSON path of spdx-tools uses `OPERATING_SYSTEM`. On read, accept both. Do not distinguish case, or `-` from `_`. The check against the shipped 2.3 schema also accepts both, by adding `OPERATING-SYSTEM` to the enumeration of the schema that was read. The file is not rewritten (`crates/bomsmith-fmt-spdx2/src/schema.rs`). Trivy does not judge an OS by purpose. It judges by the SPDXID prefix `SPDXRef-OperatingSystem`, so neither spelling is treated as an OS (`docs/notes/scanners.md` section 8).

## B21. Whether a conversion to SPDX 3 makes the document root a `software_Sbom`

Problem. sbom-cve-check, the CVE matching tool for Yocto, refuses to read a document unless `rootElement` of `SpdxDocument` is exactly one `software_Sbom` (the shape of Yocto's SPDX 3). When bomsmith converts from SPDX 2.3, it makes the document root the elements of `documentDescribes`. When it converts from CycloneDX, it creates a `software_Sbom` beside the document, but it leaves the document root as the component. The SPDX 3.0 specification (the annex "Differences from previous editions") does not require an SPDX 2 document to become a `software_Sbom`.

Decided on 2026-11-02. The maintainer's decision was to match sbom-cve-check. When SPDX 2.3 or CycloneDX is converted to SPDX 3, set the document `rootElement` to one `software_Sbom`, and set that Sbom's `rootElement` to the previous root (`documentDescribes`, or `metadata.component`). That is the same shape as Yocto. The Sbom IRI is `<namespace>sbom` when the source is SPDX 2, which does not collide with an SPDX 2 identifier, and `<namespace>SPDXRef-Sbom` when the source is CycloneDX. When writing back to SPDX 2.3 or to CycloneDX, use the Sbom's root. Do not record the Sbom that is the document root as an element loss. merge combines the input Sboms into one, so the output has the same shape.

Check on 2026-11-02. sbom-cve-check can now read bomsmith's SPDX 3, converted from SPDX 2.2, from SPDX 2.3 tag-value, and from CycloneDX. It matches only packages whose purpose is `install` or `specification` (the Yocto shape), so on an SBOM that is not from Yocto the result is zero rows.

## B22. Distribution as a musl static binary

Decided on 2026-11-03. The maintainer's decision was to drop musl from the requirements for now. The musl static binary was removed from the distribution requirements in spec section 12, and the matching line in spec.md was edited on the maintainer's instruction. A release is a glibc binary built on GitHub Actions `ubuntu-22.04` (`x86_64-unknown-linux-gnu`). The container image is built from `rust:1-bookworm` and placed on `gcr.io/distroless/cc-debian12`. The musl build was removed from CI.

## B23. Whether to add OpenVEX to the formats in spec section 2

Problem. Following the maintainer's instruction on 2026-11-03 to make the VEX features substantial, read and write of OpenVEX 0.2.0 was added (ADR 0007). Spec section 2 limits the formats of the initial release to SPDX 2.3, SPDX 3.0.1, and CycloneDX 1.6 or later. OpenVEX is not in the list of excluded formats either.

Provisional answer. Add the implementation, and do not rewrite spec.md. Once approved, add a row to the format table in section 2: "OpenVEX 0.2.0, JSON, VEX statements only (not an SBOM)".

Decided on 2026-11-04. The maintainer's instruction was that OpenVEX and CSAF may be added to the supported-format table in spec section 2. They were added to the format table in spec section 2 and to the crate diagram in section 3. spec.md was changed once on 11-04, but that commit was lost when the work environment was replaced, so it was rebuilt on 2026-12-02 with the maintainer's approval.

## B24. Whether to add CSAF 2.0 to the formats in spec section 2, and its mapping table (the table needs review)

Problem. Following the maintainer's instruction on 2026-11-03 to make the VEX features substantial, CSAF 2.0 read (any category's product status becomes VEX) and write of the VEX profile were added (ADR 0008). CSAF is not in the format table of spec section 2. The mapping table (`docs/development/mapping/spdx3-csaf.md`) includes judgments such as using `mitigation` when the action statement does not identify a remediation category, and rebuilding the product-tree branches into the three levels supplier, product name, and version.

Provisional answer. Add the implementation, and do not rewrite spec.md. Once approved, add a row to the table in section 2: "CSAF 2.0, JSON, product status (write emits the VEX profile. Not an SBOM)". Do not ship the OASIS JSON Schema (ADR 0008).

Decided on 2026-11-04, on the same instruction of the maintainer as B23. Added to the format table in spec section 2 and to the crate diagram in section 3 (rebuilt on 2026-12-02, for the same reason as B23). The mapping table (`docs/development/mapping/spdx3-csaf.md`), and the decision not to ship the JSON Schema, still need review.

## B25. How to write, into SPDX 2.3, a relationship to an untyped element outside the document

Problem. On SPDX 3 input, when an end of a relationship is an untyped element (it is outside the document, and there is no `ExternalMap` in `import`), the SPDX 2.3 writer uses `SPDXRef-<hash of the IRI>` as the target and writes the relationship. The element for that identifier is not written, so the relationship has no target. That contradicts I3 in `docs/development/mapping/spdx2-spdx3.md` section 10.2. The loss `spdx3-to-spdx2/generated-identifier` is declared. This was found on 2026-12-02 while drafting W1. A reproducing input (it is not in `tests/data`):

```json
{"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
 {"type": "CreationInfo", "@id": "_:ci", "specVersion": "3.0.1", "created": "2026-12-02T00:00:00Z", "createdBy": ["https://e.org/o"]},
 {"type": "Organization", "spdxId": "https://e.org/o", "creationInfo": "_:ci", "name": "O"},
 {"type": "SpdxDocument", "spdxId": "https://e.org/d#SPDXRef-DOCUMENT", "creationInfo": "_:ci", "name": "d", "rootElement": ["https://e.org/d#SPDXRef-p"], "element": ["https://e.org/d#SPDXRef-p", "https://e.org/d#SPDXRef-r"]},
 {"type": "software_Package", "spdxId": "https://e.org/d#SPDXRef-p", "creationInfo": "_:ci", "name": "p", "software_packageVersion": "1"},
 {"type": "Relationship", "spdxId": "https://e.org/d#SPDXRef-r", "creationInfo": "_:ci", "from": "https://e.org/d#SPDXRef-p", "relationshipType": "dependsOn", "to": ["https://other.example/x#pkg-x"]}
]}
```

The relationship in the output is `SPDXRef-p DEPENDS_ON SPDXRef-166e3fdbd610daf5`, and there is no element `SPDXRef-166e3fdbd610daf5`.

Choices. (a) Treat it like a relationship whose end cannot be written (D10 in section 10.1). Do not write the relationship, and record the loss `unsupported-element`. (b) Set the end to `NOASSERTION`, keep the relationship, and record the original IRI in the loss. This works only on the `relatedSpdxElement` side. On the source side, use (a). (c) Synthesize an external document and refer to it with `DocumentRef-`. Section 6.6 requires a checksum, and the original data does not have one, so it cannot be built.

Decided on 2026-12-02. The maintainer's decision was to fix B25 now, as a 0.1 defect, using the provisional answer. Choice (a). An untyped end is written only when it is `NONE`, `NOASSERTION`, or an external element (an `ExternalMap` in `import`, or an `SPDXRef-` under that namespace). Otherwise, as in D10, do not write the relationship, and record the loss `spdx3-to-spdx2/unsupported-element`. The relationship's information remains in an annotation. The implementation is `Builder::resolvable` in `from_hub.rs`. The test is `untyped_end_of_no_document_is_a_loss` in `crates/bomsmith-fmt-spdx2/tests/spdx2.rs`.

## B26. Gaps in the SPDX 2.3 to SPDX 3.0.1 mapping that E3 found

Problem. `docs/development/mapping/spdx2-spdx3.md` sections 1 to 7 give no rule for 21 cases that the conversion meets. Without a rule the field is dropped silently, and the approved statement `toSpdx3_complete` is false.

Provisional answer. E3 chose one interpretation per case and declares a loss wherever information does not reach the output. The cases, the interpretations, and the new loss patterns are rows G1 to G21 of `docs/development/ambiguities.md`. The mapping document itself is unchanged. Waiting for the maintainer's decision on each row, and on whether the chosen interpretations move into the mapping.

## B27. Gaps in the SPDX 3.0.1 to SPDX 2.3 mapping that E4 found

Problem. `docs/development/mapping/spdx2-spdx3.md` sections 6 to 8 and 10 give no rule for 27 cases that the conversion to SPDX 2.3 meets, or give a rule that loses a value without a loss.

Provisional answer. E4 chose one interpretation per case. Each interpretation declares a loss or a synthesized value. The cases and the interpretations are rows G22 to G48 of `docs/development/ambiguities.md`. Row G28 adds the loss pattern `spdx3-to-spdx2/external-document-checksum`, which the loss-pattern catalog of 0.1 does not have. The mapping document itself is unchanged. Waiting for the maintainer's decision on each row.

## B28. A round trip changes fields without a declared loss

Problem. The approved statement `norm23_losses` requires a loss of the conversion to SPDX 3 at every field that a round trip from SPDX 2.3 changes. The conversion to SPDX 3 (E3) gives one output for two inputs in ten places and declares no loss there. The conversion to SPDX 2.3 cannot return both inputs, so `norm23_losses` is false as it stands. E4 did not change E3, the statement, or the definitions under review.

The ten places are the rows of the table in `docs/development/p1/e4-contract.md` section 4. Examples: `A DEPENDENCY_OF B` and `B DEPENDS_ON A` give one relationship; an entry of `revieweds` and an annotation of type `REVIEW` give one annotation; `OPERATING_SYSTEM` and `OPERATING-SYSTEM` give one purpose (B20).

The design review of E4 found three more cases in E3, each reproduced with `oracle convert json`.

- The IRI of an actor holds 8 hexadecimal digits of the hash. `Person: Contributor 109534` and `Person: Contributor 384830` get one IRI, so the node holds two names. No loss is declared. Resolved on 2026-12-19. The two actors get the suffixes `-1` and `-2` (G2), and the round trip gives both names back.
- A `licenseInfoInFiles` list that holds both `NOASSERTION` and `NONE` gives two relationships, and neither says which members the list had. No loss is declared. Resolved on 2026-12-22. The conversion to SPDX 3 declares `no-assertion`.
- Two relationships that differ only in the comment share one node (G17). Resolved on 2026-12-22. The node keeps both entries (G49), and the round trip gives both back.

The generator of check R8 found one more case after it wrote more spellings.

- A `PATCH_APPLIED` relationship with a comment and a `PATCH_FOR` relationship with no comment, at the same two ends, give one `patchedBy` relationship with the comment. The conversion to SPDX 3 declares `relationship-type` at the `PATCH_APPLIED` relationship. Nothing says that the `PATCH_FOR` relationship had no comment. Section 15 of the contract makes the comparison accept the case. Resolved on 2026-12-22. The node keeps both entries (G49), and the round trip gives both back.

Possible answers.

- (a) E3 declares a loss at each of these fields. The round trip then needs no rewrite, and `norm23_losses` can hold. The reports of ordinary documents get longer: every `documentDescribes` member and every inverse relationship type gives an entry.
- (b) `norm23` rewrites both documents by the equivalences, and `norm23_losses` is stated on the rewritten documents. The statement changes, which needs the maintainer's approval.
- (c) E3 keeps the spelling of the input in an extension property, so that the conversion to SPDX 2.3 returns it.

Decision of 2026-12-22. The maintainer chose (c), with a `CdxPropertiesExtension` as the place. It is in use for the relationships of row G49 of `docs/development/ambiguities.md`: a node whose end has an ambiguous name, and a node whose entries the conversion to SPDX 2.3 does not write from the node alone, such as `A DEPENDENCY_OF B`. On 2026-12-22 the maintainer chose a declared loss, not a retreated entry, for `documentDescribes` and `hasFiles` (rows 1 and 2 of the contract table): the report declares `relationship-source`. On 2026-12-22 the maintainer chose a retreated entry for `revieweds` (row 4 of the contract table): the annotation keeps the entry, and the annotation of the document that gives the same node, and the conversion to SPDX 2.3 writes them when nobody edited the annotation. The other places of this item still wait for a decision. On 2026-12-22 the maintainer chose a declared loss for the rest, and no kept value. A value that the conversion to SPDX 2.3 writes in another spelling gives the loss `spelling` of E3, with the original spelling as the detail. It covers letter case and `_` in an enumerated value, a final `#` of a namespace, a final `.0` of `licenseListVersion`, the letter case of a checksum, and an actor that the conversion to SPDX 2.3 writes in another way. A snippet range that the conversion to SPDX 2.3 writes in another form, rows 6 and 10 of the contract table, gives `snippet-range`.

Decision of 2026-12-22 on row 9 of the contract table. The maintainer chose two nodes for two external references that differ only in the comment. The label of the node holds the comment, so the round trip gives both references back. The comparison of checks R7 and R8 and section 4 of `docs/development/p1/e4-contract.md` dropped the row on 2026-12-25, by the policy of B35.

State before the decision. The checks R7 and R8 of `docs/development/p1/e4-contract.md` compare after the rewrite of (b), and say so. The theorems `roundtrip_2_3_2` and `norm23_losses`, and the definitions `norm23` and `KnownValues`, were unproved and unfilled. J35 of B43 withdrew them on 2026-12-26. Waiting for the maintainer's decision.

## B29. Round trips that `docs/development/p1/e4-contract.md` does not cover

Problem. The review of the E4 implementation wrote SPDX 2.3 documents by hand that satisfy `Valid2` and that the generator of check R8 does not write. On each document below, `oracle roundtrip` exits 1. Checks R7 and R8 stay green, because their inputs hold none of these shapes. Each case was reproduced at commit `3c8243d`. The last two rows are from the final review and were reproduced at commit `3e3541f`.

| Input | What the round trip gives | Where the difference starts |
| --- | --- | --- |
| A package with `homepage` `""` | The field does not come back. The conversion to SPDX 2.3 declares `unsupported-property`, because the value has no URI scheme. The conversion to SPDX 3 declares nothing. | Both conversions follow their rule, and this is the decided state. On 2026-12-22 the maintainer chose that the conversion to SPDX 3 drops the value and declares a new loss `invalid-value`. On 2026-12-25 the maintainer replaced that decision by the policy of B35: the official converters write the value, so the conversion to SPDX 3 writes it, and the kind `invalid-value` is gone. On 2026-12-28 the maintainer replaced this by B55: the property is left out, with the loss `empty-value`. |
| A package with a `homepage` that has no URI scheme, such as `www.example.org` or one space; a `downloadLocation` that is empty or has no URI scheme; an external reference whose locator is empty or holds white space | The value does not come back. The conversion to SPDX 2.3 declares `unsupported-property`. The conversion to SPDX 3 writes the value and declares nothing, so `oracle roundtrip` reports an undeclared loss. | The same cause as the empty `homepage`. Decided on 2026-12-25 by the policy of B35. The Java library and the Python tools of SPDX write a `homepage` with no check, so the conversion to SPDX 3 keeps the value, and the loss is declared by the conversion to SPDX 2.3, which cannot write it. |
| A supplier `Person: ()`, or a creator `Organization: (info@x.example)` | `Person: ` with a final space, and `Organization:  (info@x.example)` with two spaces. No loss in either report. | An actor with an empty name. SPDX 2.3 requires a name. Resolved on 2026-12-22. The conversion to SPDX 3 declares `spelling`. Since 2026-12-28 another form of a person or an organization is no loss (B56). |
| A supplier `Organization: Acme(info@acme.example)` | `Organization: Acme (info@acme.example)`. No loss in either report. | The conversion to SPDX 3 reads both spellings as one actor. Resolved on 2026-12-22. The conversion to SPDX 3 declares `spelling`. Since 2026-12-28 another form of a person or an organization is no loss (B56). |
| Two entries of `externalDocumentRefs` with one `spdxDocument`, and one relationship to an element of each | When both ends have the same local part, the relationship through the second entry does not come back. When the local parts differ, both relationships come back with the name of the first entry. No loss in either report. | The conversion to SPDX 3 builds an IRI from `spdxDocument` and the local part. The IRI is correct, and nothing in the output says which `DocumentRef-` name the end had. Resolved on 2026-12-22. The relationship keeps the retreated entry (G49), and both entries come back. |
| A snippet whose `snippetFromFile` is `DocumentRef-x:SPDXRef-far` | The snippet is not written. The conversion to SPDX 2.3 declares `unsupported-element` twice (row G33 of `docs/development/ambiguities.md`). | The conversion to SPDX 2.3 writes a snippet only when its file is written in the same document. Resolved on 2026-12-22. The conversion to SPDX 3 declares `snippet-range` at `snippetFromFile`. |
| An entry of `revieweds` with no `reviewer` | The annotation does not come back. The conversion to SPDX 2.3 declares `unsupported-element`, detail `no createdBy`. The conversion to SPDX 3 declares nothing. | `docs/conversion-rules.md` section 10 names the missing creator as a limit. Resolved on 2026-12-22. The annotation keeps the entry, and the round trip gives it back. |
| A range whose start pointer holds `offset` and `lineNumber` and whose end pointer holds `offset` only | The `lineNumber` is gone. No loss in either report. | The conversion to SPDX 3 drops the line number. Resolved on 2026-12-22. The conversion to SPDX 3 declares `snippet-range`. |
| A member of `hasFiles` that names no element | The conversion to SPDX 2.3 declares `unsupported-element` at the relationship. The conversion to SPDX 3 declares nothing. | `docs/conversion-rules.md` section 10 names the unchecked reference as a limit. |
| A package whose `SPDXID` is `SPDXRef-Actor-Tool-<8 hex>`, the identifier that the conversion to SPDX 3 makes for the creator `Tool: t` | The package and the actor share one IRI. The creators come back as two tools, and the conversion to SPDX 2.3 declares `unsupported-property` for the second value of `name`. The conversion to SPDX 3 declares nothing. | The conversion to SPDX 3 makes an IRI that an element of the input already has. Resolved on 2026-12-19. The actor gets the suffix `-1` (G2), and the round trip gives the package and the creator back. |
| An entry of `externalDocumentRefs` whose `spdxDocument` is the namespace of the document itself, and a relationship to `DocumentRef-self:SPDXRef-p` | The relationship comes back with the end `SPDXRef-p`. No loss in either report. | The conversion to SPDX 3 gives the element of the document and the element behind the reference one IRI. The IRI is correct, because both names mean one element. Resolved on 2026-12-22. The relationship keeps the retreated entry (G49), and the entry comes back. |
| Two entries of `externalDocumentRefs` with the same `spdxDocument`, one of them with no `checksum` | With one `externalDocumentId`, the entry with no `checksum` does not come back. With two, it comes back with the `checksum` of the other entry. No loss in either report. Found on 2026-12-25, when the comparison became stricter. | SPDX 2.3 requires the `checksum`, so the input is not valid. Resolved on 2026-12-26. The conversion to SPDX 3 declares `repeated-identifier` at the entry with no `checksum`. The comparison of the round trip does not read losses about the input itself, so it still reports the difference. |
| A relationship `F CONTAINS S`, where the snippet `S` has `snippetFromFile` `F` | The relationship does not come back. No loss in either report. Found by the review of 2026-12-22, and reproduced at commit `5bbc707` and after the change of 2026-12-22. | The conversion to SPDX 2.3 reads the node as the relationship that `snippetFromFile` gives, and the conversion to SPDX 3 does not keep the entry. Resolved on 2026-12-22. The node keeps the entry (G49), and the round trip gives it back. |

The fourth and the last row have one cause, found on 2026-12-22. The conversion to SPDX 3 drops the `DocumentRef-` name of a reference. Three inputs that differ only in the names `DocumentRef-a` and `DocumentRef-b` of the ends give the same SPDX 3 file, byte for byte. A document that holds both the relationship to `DocumentRef-self:SPDXRef-p` and the relationship to `SPDXRef-p` gives the same file as a document that holds only the first. So no change to the conversion to SPDX 2.3 alone can return the input. The suffix of G2 does not apply, because no two elements share an IRI here. The paragraph describes the conversion before G49. A `DocumentRef-` name in `documentDescribes` or in `snippetFromFile` is not kept. The conversion to SPDX 3 declares the loss when the name does not come back: `snippet-range` for `snippetFromFile` since 2026-12-22, `snippet-range` for the `reference` of a range since 2026-12-26, and `spelling` for `documentDescribes` since 2026-12-26.

One case was a gap of the comparison. The input has two `DocumentRef-` names for one namespace. A member of `documentDescribes` or of `hasFiles` uses the second name in code point order, and no entry of `relationships` repeats the member. The result then holds a relationship with the first name.

The conversion to SPDX 3 declared the loss of the second name at a member of `documentDescribes`, and not at a member of `hasFiles`. The comparison accepted only a loss at a relationship with the same two ends (section 4 of `docs/development/p1/e4-contract.md`), so `oracle roundtrip` reported `undeclared=1`. Found on 2026-12-26. Resolved on the same day: the maintainer approved that the comparison accepts the relationship when it names the same element as the member with the declared loss (section 23 of the contract). The conversion now declares `spelling` at `hasFiles` too.

One case stays open. The namespace of an entry of `externalDocumentRefs` is the one of the document itself, and a member of `documentDescribes` or of `hasFiles` names an element of the document through that entry. The conversion to SPDX 2.3 declares `import/externalSpdxId <IRI>` at the document, and the comparison reports that loss. The output is correct, because both names mean one element.

One more case is a gap of the comparison and not of a conversion. An entry of `hasExtractedLicensingInfos` with only a `licenseId` can be missing from the result, because the list of fields that carry no information holds it.

Possible answers.

- (a) The conversion to SPDX 3 declares a loss in each row where it gives one output for two inputs or drops a value. E3 changes.
- (b) The comparison gets one more equivalence for each such row, as in B28.
- (c) The cases stay limits, written in `docs/conversion-rules.md`.

Provisional answer. None. E4 changed neither E3 nor the comparison for these rows. The dropped line number of the seventh row is a value that the conversion to SPDX 3 loses with no loss at a field that is otherwise converted. It needs a decision before the others. Waiting for the maintainer's decision.

## B30. Limits of the conversion to SPDX 2.3 that the review found

Problem. The review of the E4 implementation showed behavior that E4 kept, because the cause is outside E4 or because both interpretations are defensible.

- The conversion copies a malformed value as it is: a license expression with a newline, a hash value that is not hexadecimal, a `created` that is not a date. `Valid2` and the SPDX 2.3 JSON Schema accept the output. The conversion to SPDX 3 has the same limit (`docs/conversion-rules.md` section 10).
- The JSON-LD reader of `formal/Bomsmith/Spdx3/JsonLd.lean` reads a value object (`{"@value": …}`, with or without `@language`) as a blank node. The conversion then sees no literal.
- `Spdx2.context` of the document-level conversion (`Spdx2.project`) hashes the labels of blank nodes into the namespace that it generates for a graph with none. E4 no longer uses that value. `Spdx2.project` still does.
- A snippet with several byte ranges is written with all of them. SPDX 2.3 clause 9.3 gives the byte range the cardinality 1..1. The conversion to SPDX 3 writes each SPDX 2.3 range as one value, so one range in the output would break the round trip.
- A document whose IRI is `#SPDXRef-DOCUMENT` has the namespace `#`. The conversion writes the namespace `https://spdx.org/spdxdocs/bomsmith-document` and lists it as synthesized. The rule for the namespace is D2 of the document-level conversion (`Spdx2.project`), which E4 does not change (`docs/development/p1/e4-contract.md` section 14).
- The conversion orders blank nodes by a label that it makes from their content and their owners (row G41 of `docs/development/ambiguities.md`). Two blank nodes with equal content and equal owners get labels that differ by a counter in input order. Check R14 and the tests of the checks found no output that depends on the counter. The review of the fixes found one by hand: four equal blank `Annotation` nodes, each with two `creationInfo` values out of four equal blank `CreationInfo` nodes in a ring, and two equal blank `Person` nodes. With two labels swapped the report holds one more loss (`unsupported-element` for a `Person`), and the document and the tag-value text stay equal. Each annotation reads the `creationInfo` whose label sorts first, so the counter decides which `Person` is read. Such an input breaks the SHACL shape of `creationInfo`, which takes one value. The choices are a label that a search over the orders of equal nodes makes unique, a loss for every value of a field that holds one value when two of its values have the same label before the counter, or this limit as it is.
- An element whose `CreationInfo` node equals the `CreationInfo` of the document in every property gets no loss of its own for a property of that node that SPDX 2.3 cannot hold, such as `specVersion` `3.0.0`. The report holds the loss once, at the document node. The final review found the same shape at the name of the root Sbom, and there the rule changed (`docs/development/p1/e4-contract.md` section 16). Here the output holds one creation information for the whole document, and the rule stays.
- A root that is an external element and whose local part is generated from a hash has no `generated-identifier` loss. The report lists the member of `documentDescribes` as synthesized when no `describes` relationship names it. A relationship end with a generated local part has the loss `generated-identifier`. The generated identifier is declared in both places, by two different entries.
- The JSON-LD reader reads the JSON number `5.0` as the literal `5`. A range number `5.0` is then written as 5 with no loss. The JSON number `5.5` is declared as a value that is not a number.
- An `ExternalMap` whose `externalSpdxId` names an element other than the document of its namespace, and that no other value names, is written only as the entry of that document in `externalDocumentRefs`. The local part of the identifier was in neither the output nor the report. Resolved on 2026-12-25: the identifier is `unsupported-property` at the document, with the detail `import/externalSpdxId <IRI>`.
- An `ExternalMap` with no namespace is one loss for the whole map, and the report names each `externalSpdxId` of it. A `locationHint` that gives no namespace, a `definingArtifact`, and a `comment` of that map are in no loss of their own. A map with a namespace declares each of them. Rules fix round 7 found the difference and did not change it, because the loss of the map already says that the map is not written.
- A snippet that is not written declares each value of a range that gives no range, since the fix of section 19 of `docs/development/p1/e4-contract.md`. A range with two numbers has no loss there. Before that fix, the conversion declared a value of such a range that is not a number, such as a second `beginIntegerRange` `+6`. It no longer does, because the loss of the snippet covers a complete range. Any other property of such a range, such as a `comment`, was in no loss before the fix and is in none after it. A written snippet declares each of these values.

- The text of a license set takes time that doubles with each level when two sets at each level hold the same two sets below. 18 levels take 2.4 seconds, and 20 levels take 14.7 seconds. The two conversions from SPDX 3 share this code. No SBOM is known to have such sets, so the principle of B39 applies.

Provisional answer. None. Each item is written as a limit in `docs/conversion-rules.md` section 11. Waiting for the maintainer's decision.

## B31. Wrong results that the round-trip comparison still accepts

Problem. The comparison of checks R7 and R8 (`docs/development/p1/e4-contract.md` section 4) accepts a difference at a location when report `A` holds a loss at that location. A loss of `A` names a field or the two ends of a relationship. It does not name one member of the field. The final review narrowed three such rules (section 16 of the contract), and the review of the fixes narrowed five more (sections 17 and 19). Two pairs written by hand still give `undeclared=0`. A third, a review whose comment the result replaces, is reported since section 20 of the contract. Each was reproduced with `oracle compare-docs` in the mode `r8` after the fix of section 16, and again after the fixes of section 19.

| Pair | Why the comparison accepts it |
| --- | --- |
| The input holds one entry of `revieweds`, one annotation of type `REVIEW`, and one annotation of type `OTHER` whose annotator is not an actor. `A` holds a loss at `annotations`. The result holds one more annotation of type `REVIEW` that no part of the input gives. | The conversion to SPDX 2.3 writes every review as an annotation. A member of `annotations` of the result with no equal in the input is covered by the loss of `A` at `annotations`. Without that loss the comparison prints `undeclared=3`. |
| The input holds `p PATCH_APPLIED q`, at which `A` holds a loss. The result holds `p PATCH_FOR q` and a relationship `q DEPENDS_ON p` with a comment that no part of the input gives. | Section 4 accepts a relationship of the result with no equal in the input when `A` holds a loss at a relationship of the input with the same two ends, in either order. |

One more case is left out by the rule itself. A file with no checksum that SPDX 2.3 can write does not come back, and `B` holds `unsupported-element` at the file. The comparison leaves out the file. Until 2026-12-25 the file came back as a package.

No check found a result of the conversion that has one of these shapes. Checks R7 and R8 would not report one.

Possible answers.

- (a) A loss of `A` names the member it is about, and the comparison covers only that member. The type `Loss23` and E3 change.
- (b) The comparison computes, for each lossy member of the input, the members that the two conversions give for it, and accepts only those. The comparison then repeats the rules of both conversions.
- (c) The cases stay limits of checks R7 and R8.

Provisional answer. None. E4 did not change the comparison for these pairs. Waiting for the maintainer's decision.

## B32. Rules of E4 that no check enforces

Problem. An audit of the prose that E4 wrote for agents and reviewers asked of each rule whether a check fails when the rule is broken. Section 18 of `docs/development/p1/e4-contract.md` records the five rules of the contract that got a check. Four kinds of rule still have none.

- The paths that E4 must not change: `docs/development/mapping/`, `spec-sources/`, `docs/development/spec.md`, `LICENSE`, `NOTICE`, `THIRD-PARTY.md`, `scripts/build_pages.py`, and the Lean files of P0, E1, and E3. At the end of E4, `git diff 22c1fb1..HEAD` over these paths shows only the two new proof files of E4, and that comparison was run by hand.
- The seeded failures of R4 and R15 (section 3 of the contract) were run once and are not kept as tests.
- The list of the 5 regression inputs in section 2 of the contract is a copy of the list in `scripts/check_to_spdx2.sh`. The check counts 15 inputs and does not compare the names.
- The section "Commands" of `CLAUDE.md` names neither `scripts/check_approved_statements.py` nor `scripts/check_to_spdx2.sh`, and CI runs both.

Possible answers.

- (a) A check in CI for the fenced paths of a work item, and tests for the two seeded failures.
- (b) The rules stay prose, and a reviewer reads the diff.

Provisional answer. None. E4 added no check for these and did not edit `CLAUDE.md`. Waiting for the maintainer's decision.

## B33. The statement of the theorem that retreated relationship entries come back

Problem. Since G49 of `docs/development/ambiguities.md`, the conversion to SPDX 3 keeps some entries of `relationships` in the relationship node, and the conversion to SPDX 2.3 writes them when nobody edited the node. Tests and the round-trip cases of the verification run check this. No theorem states it, and `docs/development/worklog.md` names that gap.

Proposed statement, for `formal/Bomsmith/Proofs/`, namespace `Bomsmith.Stage1`.

```lean
/-- The conversion to SPDX 3 keeps the entry `r` in its relationship node. -/
def Kept (d : Doc) (r : Relationship) : Prop :=
  ∃ t ∈ (Spdx2To3.relationshipRule (Spdx2To3.Ctx.ofDoc d) (.relationship r) r).triples,
    t.predicate = Spdx2To3.Terms.P.cdxPropValue

/-- G49: a retreated entry of a valid document comes back unchanged when the graph is not edited. -/
theorem kept_relationships_restored (d : Doc) (h : Valid2 d) :
    ∃ o, toSpdx2 (toSpdx3 d).graph = some o ∧
      ∀ r ∈ d.relationships, Kept d r → r ∈ o.doc.relationships
```

What it says.

- For a document that satisfies `Valid2`, the conversion to SPDX 2.3 of the graph that `toSpdx3` makes gives a result.
- Each entry that the conversion to SPDX 3 keeps is a member of the relationships of that result, with the same ends, type, and comment.

What it does not say.

- It is about the graph. The JSON-LD text, its reader, and the command line are not in it.
- It says nothing about an entry that is not kept, such as an inverse type before the next unit of the restoration round. Rewrite 3 of section 11 of `docs/conversion-rules.md` still applies to those.
- It does not say that the result holds no other relationship at the same node. A second part can state that each relationship of the result that the kept node gives is an entry of `d`. That part needs a way to name the node of a relationship of the result, which the statement above avoids.
- It says nothing about an edited graph. The rule that an edit gives the ordinary entry and a loss stays a tested rule.
- It does not say that the report of the conversion to SPDX 2.3 is empty.

Size. The proof goes through `relabelBlanks`, `Ctx.ofNodes`, the reading of every relationship node, and `makeValid`. It needs the fact that a valid document names each end that the retreated entry uses, and that `makeValid` keeps the entry. The proofs of T4 and T6 do not unfold the reading of nodes, so no lemma of them is reused. The estimate is several units of work.

Provisional answer. None. The maintainer decides on the statement before any proof starts.

## B34. Check C11 does not know the predicates of the retreated entries

Problem. `oracle convert-fuzz 20000 1`, which is check C11 of `scripts/check_convert.sh`, exits 1 at commit `1b1e616` and after it. The fuzz counts a triple whose predicate is outside `Terms.P.all`, `seeAlso`, and `rdf:type` as an unknown predicate. The retreated entries (G49, and the entries of `revieweds`) write `Core/extension`, `Extension/cdxProperty`, `Extension/cdxPropName`, and `Extension/cdxPropValue`, and `P.all` does not list them. So `check_convert.sh` stops at C11, and `scripts/check_to_spdx2.sh` and `scripts/check.sh` stop with it. Checks C12 and C13 pass when they are run by hand.

Possible answers.

- (a) The fuzz of `formal/Main.lean` accepts the four predicates beside `seeAlso`.
- (b) `P.all` lists the four predicates, so that the theorem `all_known` covers them. The generated model holds `Core/extension` and does not hold the three properties of the `Extension` profile, so the generator must read that profile first.

Decision. Answer (a), on 2026-12-25, by the policy of B35: the retreated entries are a lossless conversion, so their predicates are part of the output. Answer (b) followed on 2026-12-26. `gen-lean` reads the Extension profile, `P.all` lists the four predicates, and `all_known` covers them. The fuzz no longer names them.

## B35. How to choose a conversion rule, and a route through another format

Decision. The maintainer decided on 2026-12-25 how to choose a rule. The first line that applies decides.

1. An SPDX document defines the conversion. Follow it.
2. A CycloneDX document defines the conversion. Follow it.
3. A very well-known tool defines the conversion. Follow it.
4. A lossless conversion is possible without strain. Implement it.
5. In every other case, declare the loss in the loss list file. This covers a conversion that would be lossless only with constraints on the parsing or on the documents.

- Do not reread the meaning of a value to make a conversion look lossless. Different data models lose some information, and the loss list file says so.
- Lossless means that bomsmith converts the result back. A conversion that also reads the loss list file may restore more, and nothing guarantees it.
- A route through another format, such as SPDX 3 to SPDX 2.3 to CycloneDX, is used when it loses less than the direct route. The choice needs the loss lists of both routes, with the number and the kinds of the losses, and `docs/conversion-rules.md` records the comparison. No conversion to CycloneDX exists in `formal/`, so no route has been compared yet. The loss list file has no member for a route, and a change of its format needs the maintainer's decision.
- Applied on 2026-12-25, with the maintainer's approval. An empty `homepage` is written (B29) until B55. `licenseInfoFromFiles` is the annotation of the SPDX guide. Three conversions that only the Java library makes are not followed, because they reread a meaning: `noticeText` as attribution text, `licenseComments` joined to `comment`, and an unlisted reference type as `buildSystem` or `securityOther` by its category. These values keep the losses `notice-text`, `license-comments`, and `external-ref-type`.
- When an earlier decision about one case contradicts this policy, report it and keep the earlier decision until the maintainer changes it.

Sources read on 2026-12-25 for lines 1 and 3.

- The SPDX guide from 2.3 to 3.0: <https://github.com/spdx/using/blob/main/docs/diff/v2.3-v3.0.md> (last changed in commit `80eba34`). It covers the direction to SPDX 3 only.
- The converter of the SPDX Java library: <https://github.com/spdx/Spdx-Java-Library/blob/master/src/main/java/org/spdx/library/conversion/Spdx2to3Converter.java> (commit `78615de`, latest release v2.0.5). It converts to SPDX 3 only. It copies `homepage` and `downloadLocation` with no check (lines 1364 and 1369).
- The converter of the SPDX Python tools: <https://github.com/spdx/tools-python/tree/main/src/spdx_tools/spdx3/bump_from_spdx2> (commit `cef432a`). It converts to SPDX 3 only.

## B36. What counts as a declared loss

Decision. The maintainer decided on 2026-12-25 what the search for undeclared losses had left open.

1. The report may name the place of a loss without the whole value. The loss list file holds the value, for each kind that has an `original`.
2. Inputs that differ only in form say one thing, and the difference is no loss. The section "Limits" of `docs/conversion-rules.md` lists the forms. A form that the list does not have needs a new decision.
3. Check R8 accepts the loss of an `externalSpdxId` that only a lost relationship names (section 21 of `docs/development/p1/e4-contract.md`).
4. A string such as `"_:c"` is read as JSON-LD 1.1 defines it (row G50 of `docs/development/ambiguities.md`). It names a blank node under a term of the type `@id` or `@vocab`, such as `verifiedUsing`. It is a literal under `software_contentIdentifier`, `software_byteRange`, and `software_lineRange`, whose type in the SPDX context is a class.

Tests: `test_a_value_that_the_report_does_not_say_is_in_the_loss_list_file` for point 1, the class `EqualForms` for point 2, `scripts/test_roundtrip_compare.py` for point 3, and the class `BlankNodeStrings` for point 4.

## B37. Equal losses, and the email of a file contributor

Decision. The maintainer decided on 2026-12-25 how the loss list file holds equal losses, and how the conversion reads the email of a file contributor.

1. Losses that are equal in every member are one entry of the loss list file, with the number of them in `count`. Losses that differ in any member stay separate entries, because each one holds what a restore needs. The change raised `version` to 3, and section 8 of `docs/conversion-rules.md` describes it.
2. A `fileContributors` string of the form `<name> (<email>)` is a name and an email, and every other string is a name. The joined string is no loss, because the conversion to SPDX 3 splits it again. The `name` is a loss when the string gives back another one. This happens for a name with no email that has this form, and for an empty name with an email. Sections 4 and 11 of `docs/conversion-rules.md` hold the rule.

SPDX 2.3 gives a form for a name and an email to `creators`, `supplier`, `originator`, and `annotator`, and not to `fileContributors`. Parentheses in a name often hold an affiliation or another name, and mail headers put the address in `<` and `>`. The rule therefore splits only text in parentheses that has the form of an address. The conversion to SPDX 2.3 writes the same form.

B56 replaced point 2 on 2026-12-28.

## B38. Lone surrogates, and the data shared with the SPDX 3 core

Decision. The maintainer decided two points on 2026-12-25.

1. The conversion accepts a JSON text with a Unicode escape from `\ud800` to `\udfff` that is not part of a pair, and declares the loss `lone-surrogate`. RFC 8259 (<https://www.rfc-editor.org/rfc/rfc8259>, section 8.2) allows the text and calls the behavior of a reader unpredictable. `Lean.Json.parse` reads U+FFFD, and a Lean string cannot hold the escape. The conversion still refuses two keys of one object that become equal in this way, as it refuses every repeated key. `loneSurrogateParts_eq_nil` proves that the list of these losses is empty exactly when `loneSurrogateOffsets` finds no such escape. A text that holds each of the 6,400 characters from U+E000 to U+F8FF gives one loss with an empty pointer, because the search for the places needs one that the text does not hold. Tests, and no proof, cover the scan itself, the place of each loss, and the way from the list to the report.
2. The conversion stays in Lean. bomsmith shares test data and the tables of the model with the SPDX 3 core that is written in Rust, and uses the core only as the other side of a comparison in tests.
   - `tests/spdx3-reader/cases.json` holds inputs for a reader of SPDX 3 JSON-LD, with what a reader must do. `scripts/test_spdx3_reader.py` runs them on bomsmith.
   - `formal/Bomsmith/Generated/model.json` holds the tables of `Model.lean` as JSON, for the profiles Core, Software, SimpleLicensing, Extension, and Security. `gen-lean` writes `Model.lean` and `model.json` from `spec-sources/spdx-model.ttl`.
   - No comparison with the core runs yet, because the core has no API as of 2026-12-25.

## B39. Input that no SBOM holds

Decision. The maintainer decided on 2026-12-26 which input bomsmith refuses.

1. The limit of 64 characters holds for a number as the input writes it, and also for the number without its exponent. This rule replaced a limit of 100,000 decimal places on 2026-12-26 (J1 of B43).
2. bomsmith refuses input beyond a generous estimate of what an SBOM can hold. Proofs cover the properties that matter inside that range. Work on speed or proofs for input outside the range has no value.
3. Section 13 of `docs/conversion-rules.md` holds the limits. The Rust SPDX 3 core gets the same ones. The maintainer wrote "about 8 million" elements, and both sides read it as 8,388,608.
4. The list under `type` or `@type` of an object has at most 100 items. The limit counts the two names separately. The maintainer approved it on 2026-12-26 for bomsmith and for the Rust SPDX 3 core.

No theorem covers the check of the limits, because of point 2. `formal/Test.lean` tests the number of elements with a small limit, and `scripts/test_limits.py` tests each other limit at its edge.

## B40. Cases that the CycloneDX mapping does not settle

Status: decided on 2026-12-26. The maintainer chose the recommended answer for each case, and `docs/development/mapping/spdx3-cdx16.md` holds the rules.

- A missing author is `bomsmith`, and an extension property records it. A missing time is the time of the run since B57.
- The lifecycle `runtime`, `securityPolicy`, and a reference type with no row follow protobom. A type that becomes `other` is a loss.
- When several CycloneDX values map to one SPDX 3 value, the conversion writes the most general one.
- The conversion fills in `security_actionStatement` and `annotationType` (see B58), and adds no `compositions` entry for an empty `dependsOn`. The first value is the first in code point order, except for a CPE.

The review of the decisions of B1 found these cases on 2026-12-26. The conversion meets each of them. The counts are of the 66 official CycloneDX samples of `docs/development/p1/stage1.md` section 7.

| Case | Direction | What is missing |
| --- | --- | --- |
| No `metadata.timestamp` (17 samples), or no author, manufacturer, and tool (47 samples) | to SPDX 3 | SPDX 3.0.1 requires `created` and `createdBy`. G18 of `docs/development/ambiguities.md` leaves them out for SPDX 2.3 input, which also requires both. protobom writes the time of the run and names itself. |
| `exploitable` with neither `detail` nor `response` (1 sample) | to SPDX 3 | SPDX 3.0.1 requires `security_actionStatement`. |
| `annotations[]` | to SPDX 3 | SPDX 3.0.1 requires `annotationType`, and CycloneDX has no such field. |
| A lifecycle named `runtime` with no phase | both | No phase maps to the SPDX 3 type `runtime`. protobom uses this name in both directions. |
| The reference type `securityPolicy` | to CycloneDX | Only `rfc-9116` maps to it, and that type means a `security.txt` file. protobom writes `rfc-9116` only for a URL whose path ends in `/security.txt`, and `other` for any other URL. |
| A reference type that no CycloneDX type maps to, such as `metrics` | to CycloneDX | The table has no row. protobom writes `other`. |
| `incomplete`, `noAssertion`, and the VEX classes for `not_affected` and `resolved` | to CycloneDX | More than one CycloneDX value maps to each. |
| An empty `dependsOn`, which becomes `complete` | to CycloneDX | The rule for `completeness` would add an entry of `compositions` that the input did not have. |
| "The first" of several organizations, web pages, root elements, or CPEs | to CycloneDX | The values of an SPDX 3 property have no order. |

## B41. From the Lean model to a Rust implementation

Decision. The maintainer decided on 2026-12-26 how the Lean model and the Rust implementation follow each other.

1. The work in Lean goes on until the model is complete. The model is complete when all of P1 is done. P1 has four parts, in this order: the element-level correspondence, the semantics of SHACL, the verified JSON-LD reader, and the speed of `decode`. The end of E5 alone does not complete the model. The specification of the loss list, and of the restoration that uses it, must also be settled (B42).
2. The complete model is then implemented in Rust. The implementation uses `spdx3-rs`.
3. At that point the Lean model is archived. A pinned branch keeps it, and it is no longer developed.
4. In the end, `main` holds no Lean.
5. The Lean model and the Rust implementation are never developed at the same time, because the cost of maintaining both is too high.
6. After the model is complete, the work is mainly on utilities and on speed, in Rust.

This changes the part of B38 in which the conversion stays in Lean and the Rust core serves only for comparison in tests. That part holds until the model is complete.

The next table gives the state of each part. No work of P1 is open.

| Part | Open work | Source |
| --- | --- | --- |
| 1. Element-level correspondence | Nothing in E5. The conversions work in both directions, and the comparison of the routes is done. | `docs/development/p1/e5-contract.md`, J32 of B43 |
| 1. Element-level correspondence | Nothing in E4. Its two open theorems are withdrawn. | J35 of B43 |
| 1. Element-level correspondence | Nothing in E8. The comparison with 0.1 is left out. | The decision of 2026-12-26 below |
| 2. Semantics of SHACL | Nothing. `report_iff` is the proof. | `docs/development/p1/shacl-contract.md` |
| 3. Verified JSON-LD reader | Nothing. `readValue_correct` proves which triples come from which node object. The contract lists the definitions that it relies on. | `docs/development/p1/jsonld-contract.md` |
| 4. Speed of `decode` | Nothing. The measurements call for no change. | J43 of B43 |
| Loss list and restoration | Nothing. `docs/loss-list.md` is the specification, and `apply_entries` is the proof. | J2 to J7, J23 to J35, and J48 to J53 of B43 |

The maintainer decided on 2026-12-26 to leave out E8, the comparison with bomsmith 0.1. The completion of P1 does not depend on it. No test therefore shows where the results of the model differ from those of 0.1. The proofs, the official examples, and the generated documents are the evidence for the model.

All of P1 was done on 2026-12-26, so the model is complete. The branch `lean-model` keeps it. The branch starts at the commit that adds this paragraph, and it gets no more commits. The Rust implementation replaced the Lean files on `main` on the same day. The maintainer has not reviewed the parts that `docs/development/worklog.md` lists. An order that comes from this review, or from the pages of the judgments, changes the Rust implementation.

The four parts of P1 do not name OpenVEX, CSAF, `merge`, `diff`, `query`, or `normalize` of `docs/development/spec.md`. Those functions have no Lean model.

## B42. The specification of the loss list and of the restoration

Decision. The maintainer decided on 2026-12-26 that the loss list and the restoration are a main feature of bomsmith, and that the model is complete only when their specification is settled. J2 to J7 of B43 settle the points that version 3 of the file left open.

## B43. Judgments that follow the recommendation

Decision. The maintainer decided on 2026-12-26 at 15:56 JST that the work on the model does not stop at a judgment. bomsmith adopts the recommended option, and this section records the problem, the adopted option, its reason, and the other options with their advantage. The maintainer reviews the results in converted examples and orders changes from them.

### J1. The limit for a number with an exponent

- Problem. `1e100000` has 8 characters and passes the limit of 64 characters, but the conversion writes it as 100,001 digits.
- Adopted. A number has at most 64 characters also without its exponent. `1e63` is read, and `1e64` is refused.
- Reason. No SBOM holds such a number, and B39 refuses what no SBOM holds.
- Other options. Keep the limit of 100,000 decimal places. It accepts every number that a person could write. Write the exponent in the output. It needs no limit.

### J2. What an entry of the loss list holds

- Problem. Each entry repeats the whole field. An SPDX 3 document of 89 kB with 1,000 values of `externalIdentifier` that SPDX 2.3 does not hold gives a loss list of 157 MB. Only the text of `detail` says which value an entry is about.
- Adopted. An entry holds the lost value and its place. A value in a list is its own place (J24). The restoration adds the value to the field. `version` becomes 4.
- Reason. The size of the file grows with the size of the losses, and a program can read which value was lost.
- Other options. Write each field once and refer to it. The restoration stays as it is. Keep version 3. It needs no work.

### J3. CycloneDX in the loss list

- Problem. `from` and `to` accept SPDX only.
- Adopted. Every direction uses one file format.
- Reason. The place, the first value, and the converted value have the same structure in every direction.
- Other options. A second format for CycloneDX. Each format could fit its data model. No loss list for CycloneDX. It needs no work.

### J4. A route through another format

- Problem. The file has no member for a route.
- Adopted. Each step has its own file, and `input.sha256` and `output.sha256` connect two steps. The restoration goes through the steps in reverse.
- Reason. The members exist, so the format does not change.
- Other options. One file for all steps. A person passes on one file. Wait until a route is in use. It puts the work off.

### J5. What the restoration guarantees

- Problem. The specification says only that no result is guaranteed to equal the input.
- Adopted. A guarantee with a proof. When nobody changed the output and `givesInputBack` is `true`, the restored document has the content of the input. J25 says what "the content" means, and `apply_entries` is the proof for the values. In every other case, nothing is guaranteed.
- Reason. A user can rely on the promise, and it agrees with B35.
- Other options. No guarantee, and random tests only. It needs no proof. Keep the text. It needs no work.

### J6. The place of the specification

- Problem. The specification is a part of section 8 of a long document.
- Adopted. A document of its own.
- Reason. The Rust implementation follows this document.
- Other options. Keep section 8 and put it in order. There is no new document. Keep the text. It needs no work.

### J7. Limits for a loss list file

- Problem. `oracle restore` reads a loss list file with no limit.
- Adopted. The limits of section 13 of `docs/conversion-rules.md` hold for the file, with 192 levels, strings of 8 MiB, and 8,192 property names, because an entry holds a value of the input with more structure around it. J75 later drops the limit for strings and for identifiers.
- Reason. B39 refuses input beyond a generous estimate, and the file is input.
- Other options. Limits of their own. They could fit large loss lists. No limit. Every file that exists stays readable.

### J8. The theorem statements about `affects`

- Problem. The rule for versions that are not affected gave `affects_written` a new premise, and `affects_silent` is a new theorem.
- Adopted. Both statements hold as `docs/development/p1/e5-contract.md` gives them.
- Reason. The two theorems cover both sides of the rule. A conversion that looks at only some of the versions fails the proof.
- Other options. Accept `affects_written` only. There is less to review. Leave both open. It needs no work.

### J9. The license of `formal/Bomsmith/Mapping/Enums.lean`

- Problem. The file holds the table of file types of "Using SPDX" as data, but its declaration was Apache-2.0 only.
- Adopted. `Apache-2.0 AND Community-Spec-1.0`, as for the other files with such a table.
- Reason. The other files with such a table have this declaration.
- Other options. Keep Apache-2.0 and record that a table of facts needs no license. A user has fewer conditions to meet. Change nothing. It needs no work.

### J10. The comment of `bcore:CollectionWithoutDocuments`

- Problem. The comment was close to the wording of the SPDX 3.0.1 model, and `core.ttl` is declared as original work.
- Adopted. The comment says the same in other words.
- Reason. `CLAUDE.md` does not allow a copy of the text of a standard.
- Other options. Declare the license of the model for the file. The text stays. Change nothing. It needs no work.

### J11. AI models and datasets in CycloneDX

- Problem. The table of the mapping gives no CycloneDX type for `ai_AIPackage` and `dataset_DatasetPackage` without a purpose.
- Adopted. The purpose decides the type, as for any package. With no purpose the type is `application`. The class and the properties of the AI and Dataset profiles are losses.
- Reason. The CycloneDX 1.6 schema names `application` for a component without a more specific type, and the maintainer chose this rule for packages in general.
- Other options. `machine-learning-model` and `data` from the class. A reader of the CycloneDX file sees what the package is. Refuse such a document. No file loses these properties.

### J12. A component with no name

- Problem. CycloneDX requires `name`, and an SPDX 3 element can have none.
- Adopted. The IRI of the element is the name.
- Reason. The IRI is in the input, so the conversion makes nothing up.
- Other options. An empty name. A reader sees that the name is missing. Leave the component out. No name is filled in.

### J13. A license identifier that is not in the SPDX License List

- Problem. The CycloneDX 1.6 schema allows only identifiers of the list in `license.id`, and bomsmith does not hold the list.
- Adopted. A single identifier becomes `license.id`, except one that starts with `LicenseRef-` or ends in `+`. Those two become an `expression`.
- Reason. An SPDX license expression allows only identifiers of the list, `LicenseRef-` names, and a `+` after an identifier. Only an input that is already wrong gives an unknown id.
- Other options. Keep a copy of the list. The output always follows the schema. Write every license as an `expression`. No list is needed.

### J14. A relationship to an element that the document does not hold

- Problem. SPDX 3 can name an element by its IRI without holding it. CycloneDX has a reference only for a `bom-ref` and a BOM-Link.
- Adopted. The relationship to such an element is a loss, except when the IRI is a BOM-Link.
- Reason. A `dependsOn` value that names nothing does not follow the CycloneDX specification.
- Other options. Write a component with only the IRI. The dependency stays visible. Write the IRI as the reference. The output is smaller.

### J15. The version in the name of a tool

- Problem. SPDX 3 holds a tool as one name, such as `syft-1.0`, and CycloneDX has `name` and `version`.
- Adopted. The part after the last hyphen is the version when it starts with a digit, or with `v` and a digit.
- Reason. The conversion from CycloneDX joins the two with a hyphen, and the reverse conversion checks the result. A name that does not come back is a declared loss.
- Other options. Write the whole text as the name. No name is ever split at the wrong place.

### J16. The theorem statements about the losses

- Problem. `losses_complete` and `losses_sound` are new theorems for the conversion to CycloneDX.
- Adopted. Both statements hold as `docs/development/p1/e5-contract.md` gives them.
- Reason. The first says that no loss is silent, and the second says that no declared loss is false.
- Other options. Accept them with the theorem about the restoration. There is one review. Leave both open. It needs no work.

### J17. Two components that contain one component

- Problem. CycloneDX can nest a component in one place only.
- Adopted. Such a component stays at the top level, and each `contains` is a loss.
- Reason. The mapping nests a child only when it has one parent, and a choice between two parents would say something that the input does not say.
- Other options. Nest it in the first parent. One `contains` stays. Write the component twice. Both places stay visible.

### J18. Several licenses that CycloneDX 1.6 cannot hold together

- Problem. `licenses` is either a list of single licenses or one expression.
- Adopted. The declared license decides. When it is a single license, all single licenses are written, and each expression is a loss. When it is an expression, only this expression is written.
- Reason. The mapping has this rule, and the declared license is the statement of the author of the package.
- Other options. Join all licenses with `AND`. Every identifier stays visible. Always write a list. More than one license stays in most files.

### J19. Several VEX statements about one vulnerability

- Problem. SPDX 3 can say that a vulnerability affects one package and is fixed in another. An entry of CycloneDX `vulnerabilities` has one `analysis`.
- Adopted. Each different statement is one entry. The first has the `bom-ref`.
- Reason. The mapping says that CycloneDX lists entries with the same `id` once for each analysis, and every statement stays readable.
- Other options. Write the first statement only. One vulnerability stays one entry. Refuse the document. No reader sees two entries with one `id`.

### J20. The severity of a vulnerability

- Problem. SPDX 3 has relationships with CVSS, EPSS, and SSVC scores, and CycloneDX has `ratings`. The mapping has no row for them.
- Adopted. They are losses when the vulnerability did not come from CycloneDX. The `ratings` of a CycloneDX input come back from the kept JSON.
- Reason. The mapping calls every relationship without a row a loss, and a rule needs a table of methods and severities that nobody has checked.
- Other options. Map the CVSS classes to `ratings`. The score stays in the CycloneDX file.

### J21. The names of a vulnerability

- Problem. An SPDX 3 vulnerability can have a `name` such as `Log4Shell` and a CVE in `externalIdentifier`. CycloneDX has one `id`.
- Adopted. The `name` is the `id`, and the identifier is used only when there is no name. An identifier that is not the `id` is a loss.
- Reason. The mapping has this rule.
- Other options. Prefer the CVE. A scanner finds the vulnerability by its id. Write the identifier into `references`. Both names stay.

### J22. `affects` when the JSON of CycloneDX and the relationships disagree

- Problem. A person can merge two SPDX 3 documents or change a relationship after the conversion. The kept JSON of the vulnerability then names a component that no VEX relationship names.
- Adopted. The relationships decide. An entry of `affects` that names a component without a statement is left out.
- Reason. The JSON would call a component exploitable although SPDX 3 does not say it.
- Other options. Write the JSON as it is. The vulnerability of the first CycloneDX file comes back. Refuse the document. A person sees the disagreement.

### J23. Where the entries of the loss list come from

- Problem. In version 3 each rule wrote its own entry. A rule that forgot one gave a loss that no file named, and only a test could find it. CycloneDX would have needed a third set of such code.
- Adopted. The conversion converts its output back and compares the result with the input. Each difference is an entry, and the declared losses of the rules only give its kind.
- Reason. No difference can be missing, one piece of code serves every direction, and the restoration has a proof.
- Other options. Entries from the rules, with smaller values. The conversion does not run the reverse conversion, so it takes less time. Entries from the rules, checked against the comparison. Two sources agree or the conversion fails.

### J24. The place of a value in an array

- Problem. J2 gave the number of the member as the place in SPDX 2.3 JSON and in CycloneDX. A number is wrong as soon as someone adds or removes a member.
- Adopted. A member of an array has no number in any format. The value is its own place, and the pointer ends with `/-`. J2 first said the number.
- Reason. The order of values says nothing in the three formats (B36), and the elements of a list have identifiers.
- Other options. The number of the member. The restored list has the order of the input. Both the number and the value. A person finds the member faster.

### J25. When the restored document is the same as the input

- Problem. A guarantee needs a definition of "the same".
- Adopted. The order and the repetition of members, the form of a number, the order of keys, and the labels of blank nodes make no difference. An empty array makes none in SPDX. In CycloneDX it does, because an empty `dependsOn` says that a component depends on nothing.
- Reason. B36 decided the first point, and the others follow from JSON and JSON-LD.
- Other options. The same bytes. A signature over the input stays valid, but the loss list would then hold the layout of the whole file. The comparison of section 11 of the conversion rules, as J5 said. It allows more differences, so the promise is weaker.

### J26. An output that someone changed

- Problem. A person can edit the output before the restoration. An entry can then undo the change.
- Adopted. The change wins. An entry is applied only where it fits the changed document, and `notApplied` lists the others. A lost annotation does not come back when the person removed or edited the form of it that the output showed.
- Reason. The person changed the document on purpose, and the report shows what did not come back.
- Other options. Refuse a changed output. The result is always the input. Apply every entry. Each lost value comes back.

### J27. A value that only changes its form

- Problem. The comparison also finds a value that no rule calls a loss. The reverse conversion writes it in another place or spelling, as section 11 of the conversion rules lists.
- Adopted. The loss list holds the value with the kind `other-form`, and `total`, the message, and `--fail-on-loss` do not count it. A field that comes back with another value is `other-value`, and it counts. A value of which nothing comes back is `not-returned`, and it counts too.
- Reason. The restoration needs the value, but B36 decided that such a difference is not a loss. Another value is no difference in form.
- Other options. Count it. A loss that a rule forgets to declare then also stops a script that uses `--fail-on-loss`. Leave it out of the file. The file is smaller, and the input does not come back.

### J28. The code and the theorems of version 3

- Problem. `LossFile`, `LossSchema`, `Restore`, `RestoreCli`, and `RestoreSpdx3` wrote and read version 3, and two files of theorems described them.
- Adopted. They are removed. `formal/Test.lean` checks `apply_patch`, `mem_added`, and `apply_entries` in place of their theorems.
- Reason. `oracle restore` reads one version, as it did before, and a theorem about removed code says nothing.
- Other options. Keep version 3 for reading. An old file can still be used, but no release of bomsmith has written one.

### J29. Blank nodes that several places share

- Problem. An SPDX 3 document can write one checksum for 8,000 elements as one shared blank node, or as 8,000 equal ones. The reverse conversion writes the other form, and the loss list then held 24,000 entries for no difference in content.
- Adopted. The comparison copies a blank node with at most 16 nodes in it to each place. Each full 1,024 bytes of texts and IRIs in it count as one more node. A larger one, a ring, and a `CreationInfo` stay shared.
- Reason. The list for that document went from 21 MB to 697 bytes. A checksum and an external reference have fewer than 5 nodes, and a limit is necessary because nested shared nodes and long texts can multiply.
- Other options. Copy nothing. A restored document keeps the sharing. Copy with no limit. No shared node ever gives an entry.

### J30. The part of the input that the conversion does not read

- Problem. The reader skips some parts, such as a repeated tag of tag-value. The comparison cannot see them.
- Adopted. `unread` lists them with their place and value, and `givesInputBack` is then `false`.
- Reason. The file does not promise more than it can do, and a person still has the value.
- Other options. Read these parts into the comparison. The guarantee would cover them, but SPDX 2.3 has no place for a repeated tag. Refuse such an input. Every loss list would give the input back.

### J31. A conversion with no loss list

- Problem. The comparison takes longer than the conversion. For an SPDX 3 document of 3.8 MB, the conversion to SPDX 2.3 went from 7.5 to 26 seconds, in one run each. A person who asks for no loss list paid for it as well.
- Adopted. Without `--loss-list` and `--fail-on-loss`, the conversion makes no comparison. One line says that there are losses, and it gives no number. The report still lists what the rules declare.
- Reason. The speed stays as it was, and no loss goes without a message.
- Other options. Always compare. The line has the exact number. Print the number of losses of the report. It costs nothing, but the number differs from the one of the loss list.

### J32. The route from SPDX 3 to CycloneDX

- Problem. B35 asks for a route through another format when that route loses less.
- Adopted. The direct conversion. Section 14 of `docs/conversion-rules.md` has the counts.
- Reason. In 38 documents, the route through SPDX 2.3 never lost less, and it lost more in 32 of them.
- Other options. The route through SPDX 2.3. There are fewer rules to maintain. The better route for each document. It would help if a document existed that gains from SPDX 2.3.

### J33. How `oracle restore` knows that the input came back

- Problem. The restoration repeated the promise of the loss list. A person could empty the list, and the command still said that the input came back.
- Adopted. The loss list holds the SHA-256 of the content of the input, and `oracle restore` compares the restored document with it.
- Reason. The statement is then a check of the result, and it costs one digest.
- Other options. A signature over the loss list. It also protects the entries. Repeat the promise. The file has one member less.

### J34. Rings and long chains of blank nodes

- Problem. The labels of blank nodes come from their content, up to 64 levels. Two different rings, or two chains that differ only after 64 levels, get one label and become one node.
- Adopted. The conversion works, and `givesInputBack` is `false` for a ring. Since B50, the labels tell the nodes of a chain of any length apart, and `givesInputBack` is `true` for a chain.
- Reason. No SBOM has such nodes, and B39 spends no work on them. The answer is still honest.
- Other options. A canonical labeling, as RDF Dataset Canonicalization defines it. The guarantee covers every graph. Refuse the input. The rule is the same as for the other limits.

### J35. The two theorems about the round trip from SPDX 2.3

- Problem. `roundtrip_2_3_2` and `norm23_losses` were approved on 2026-12-05 and never proved. As they stand, no proof exists. A package with the `homepage` `www.example.org` is a valid document, and the reverse conversion declares a loss for it, which `roundtrip_2_3_2` excludes. B28 found the same for `norm23_losses`.
- Adopted. Both statements are withdrawn, with `norm23`, `Kept`, `KnownValues`, and `WellFormed2`. The loss list takes over their purpose, which is that a value that does not come back is written down. `lost_iff_listed` and `apply_entries` prove this for the comparison of any two lists of facts, and every direction uses that comparison.
- Reason. The comparison finds a loss also when a rule forgets to declare it. Three things have no proof, and tests check them. The first is that the facts hold the whole input (`docs/loss-list.md`, "Restoration"). The second is that the report of the conversion, without a loss list, names each change. The third is the exact SPDX 2.3 document that a round trip gives. Checks R7 and R8 of `docs/development/p1/e4-contract.md` report an undeclared difference on the examples and on 2,000 random documents.
- Other options. Change the two statements and prove them for the documents where they hold. The exact result of a round trip is then proved for SPDX 2.3. Keep the statements open. Nothing is withdrawn.

### J36. A result that has several causes

- Problem. SPARQL gives a list of solutions, which can hold one solution twice. SHACL then has two equal results.
- Adopted. Solutions and results are sets. The report has each result once.
- Reason. A second equal result tells a reader nothing. The rule packs use no operator that counts solutions, so the violations are the same.
- Other options. Keep the number of equal solutions. The report has as many results as another SHACL engine could give.

### J37. A variable of the outer query inside `EXISTS`

- Problem. SPARQL 1.1 defines the evaluation of `EXISTS` through a substitution that is not defined for every query (`docs/development/p1/sparql-inventory.md`, section 4).
- Adopted. The outer solution gives the inner pattern its values from the start. An inner variable with an outer value has that value everywhere in the inner pattern.
- Reason. Every query of the rule packs has the same meaning under each published repair of the definition, and this rule has a short proof.
- Other options. Join the inner solutions with the outer solution at the end. A pattern then has one meaning, alone and inside `EXISTS`. Refuse a query in which the two rules give different results. No query depends on the choice.

### J38. Which data a rule pack sees, and which elements it checks

- Problem. A document can refer to `NoneElement` and to the other individuals of the SPDX 3 model. The document does not describe them, so each reference would violate `sh:class`. With the model in the data, a rule pack would check the individuals of the model too.
- Adopted. The data has the document, the types of the individuals of the model, and the derived edges of B16. The rule packs check only elements that the document describes.
- Reason. A person who reads the report can change only the document.
- Other options. Check everything in the data, as SHACL does with one data graph. The result equals that of another engine with no filter. Check the document alone. It needs no data from the model.

### J39. What a valid Package URL is

- Problem. ECMA-427 defines the canonical form. Many SBOMs hold a Package URL that is not canonical, for example with an `@` that is not encoded.
- Adopted. `purl.valid` accepts the lenient grammar of the Package URL project, at commit `7c32581`. It does not apply the rules of each package type.
- Reason. The project recommends that a reader accepts this grammar. The rules of the package types change without a new version of the standard.
- Other options. Accept only the canonical form. A program can compare two accepted texts directly. Add the rules of the package types. The check finds more mistakes.

### J40. The names in a license expression

- Problem. A license expression is valid only if the SPDX License List has its names. The list has several versions, and it marks some names as deprecated. `NONE` and `NOASSERTION` are not in the list.
- Adopted. `spec-sources/spdx-license-ids.json` holds the names of version 3.29.0. A deprecated name is valid. Case does not matter in a name of the list. `NONE` and `NOASSERTION` are not valid.
- Reason. SPDX 3.0.1 states the grammar and the rule about case, and it has individuals of its own for `NONE` and `NOASSERTION`. A deprecated name stays on the list.
- Other options. Report a deprecated name. A person sees that a newer name exists. Accept `NONE` and `NOASSERTION`. An expression copied from SPDX 2.3 passes.

### J41. Which rule packs `oracle check` runs

- Problem. The packs `ntia`, `cisa`, `cisa-vex`, and `bsi-tr-03183-2` state the requirements of one authority each. A document that is valid SPDX 3 can violate them. The Lean model also has to have the rules as data.
- Adopted. `oracle check` runs `spdx-3.0.1` and `core`, and `--pack ID` selects other packs. The exit code is 1 when a result has the severity violation. A generator writes the shapes of `spec-sources` as Lean data, and the command reads no other rule file.
- Reason. The two packs are about SPDX 3 itself. The proof is about the data that the command uses.
- Other options. Run every pack. One command shows every result. Read rule files at run time. A user can check rules of their own, which is work for the Rust implementation.

### J42. The comparison of two times

- Problem. XML Schema allows a time with any offset. A comparison of all forms needs a calendar.
- Adopted. The comparison is defined for two times in the form of SPDX 3, such as `2026-01-01T00:00:00Z`, with an hour below 24. Any other pair is not comparable, and `sh:lessThanOrEquals` reports it.
- Reason. SPDX 3.0.1 allows only this form, and the rule pack `spdx-3.0.1` reports every other form.
- Other options. Compare every form of XML Schema. A document with an offset in a time gets one result for that time, not two.

### J43. The speed of `decode`

- Problem. P1 ends with the speed of `decode`, which groups the triples of a document into nodes.
- Adopted. `decode` stays as it is. On an AGL image with 83 MB and 935,783 triples it takes 0.53 s, and on two SBOMs of 2 MB it takes 3 ms and 6 ms. Each number is one run on 2026-12-26.
- Reason. Reading the AGL image and converting it to SPDX 2.3 takes 34 s, so `decode` is less than 2% of it. The rules of the conversion take 27 s.
- Other options. Make `decode` faster. The conversion could save at most 0.53 s. Make the rules of the conversion faster now. It saves the most time, and the Rust implementation replaces this code.

### J44. A class of the model that is no `sh:NodeShape`

- Problem. In the SPDX 3.0.1 model, 15 classes have SHACL constraints and no type `sh:NodeShape`. By the text of SHACL section 2.1.3.3, these constraints select no element. Three of them say that a class is abstract, for example `AnyLicenseInfo`.
- Adopted. The constraints of each class of the model apply to the instances of the class.
- Reason. The model marks other abstract classes in the same way with the type, so the missing type looks like a mistake of the model. The prose of SPDX 3.0.1 says that the three classes are abstract.
- Other options. Follow the text of SHACL. Each SHACL processor that follows it to the letter gives the same result.

### J45. A relationship with many values in both `from` and `to`

- Problem. The derived edges of B16 are all pairs of `from` and `to`. The reader accepts a list in `from`, which SPDX 3 does not allow, and 16,000 values on each side used all the memory.
- Adopted. `oracle check` refuses a document whose relationships have more than 8,388,608 pairs, with exit code 2. This is the limit for the number of elements (B36).
- Reason. A valid relationship has one `from`, so a valid document stays far below the limit.
- Other options. Make no edges for a relationship with several values in `from`. The other rules still run on such a document. Refuse each list in `from`. The message names the mistake directly.

### J46. An `ExternalMap` for an element that the document describes

- Problem. B18 drops a result of `sh:class` when an `ExternalMap` declares the value. The document can also describe that value, and with a wrong class.
- Adopted. The result is dropped only when the document gives the value no type.
- Reason. B18 is about elements whose type the input does not have.
- Other options. Drop the result for each declared value. The rule follows the text of B18 word for word.

### J47. Where the reader differs from JSON-LD 1.1

- Problem. The reader covers the form that SPDX 3.0.1 describes. For other JSON-LD, such as a `null` value or a key that is not in the context, it gives another result than a JSON-LD processor.
- Adopted. The reader stays as it is, and `docs/development/p1/jsonld-contract.md` lists the differences.
- Reason. The serialization that SPDX 3.0.1 describes does not use these forms. A key that is not in the context becomes a loss, and JSON-LD would drop it in silence.
- Other options. Drop a `null` as JSON-LD does. A file from a careless tool is then read. Implement all of JSON-LD 1.1. Every JSON-LD document is read.

### J48. The label of a blank node

- Problem. The label was a hash of 64 bits that the Lean library defines, so no other program could compute it. It also left out the type of a value. Two blank nodes that differed only in `"1"` and `1` became one node, and `givesInputBack` was still `true`.
- Adopted. The label is the start of a SHA-256 digest, with 32 hexadecimal digits. It is over a JSON text that has the type of each value. `version` becomes 5.
- Reason. Every language has SHA-256, and two different nodes keep two labels. A loss list with entries takes about a fifth longer for a document with 4,000 packages.
- Other options. The labels of RDF Dataset Canonicalization. A library exists for many languages, and rings of blank nodes get labels as well. Keep the hash and add the type. The file stays at version 4 in its form, but only Lean can read it.

### J49. The text under `input.contentSha256`

- Problem. The specification did not say which text the digest is over, so only bomsmith could check it.
- Adopted. The section "Canonical text" of `docs/loss-list.md` defines the text. An array is in the order of its texts and holds each text once. A number has no exponent.
- Reason. The order and the repetition of members say nothing (B36), and a number can have up to 64 digits.
- Other options. The JSON Canonicalization Scheme of RFC 8785. Libraries exist, but it keeps the order of an array and cuts a number to the precision of a `double`. No definition, and a digest that only bomsmith checks. It needs no work.

### J50. How the specification of the loss list is checked

- Problem. The Rust implementation will follow `docs/loss-list.md`. A gap in the text shows only when someone writes a program from it.
- Adopted. `scripts/test_loss_list_spec.py` restores documents by the rules of the text. It shares no code with Lean, and it calls `oracle` only for the reverse conversion. For the input and for the restored document, its digest has to equal the one in the loss list. For a changed output, its list of entries that do not apply has to equal the one of `oracle restore`.
- Reason. Such a program finds gaps now. Its first version and a review of it found six rules that the text did not state or stated wrongly. The Rust implementation can use it as a comparison.
- Other options. Wait for the Rust implementation. One program less to maintain. A list of input files with their expected results. Any language can use it with no Python.

### J51. A number with no fraction, written with one

- Problem. The JSON-LD reader made `5.0` a decimal and `5` an integer. The reverse conversion then gave the text `"5"` for `5.0`.
- Adopted. A number whose value is whole is an integer, so `5.0` and `5` are the same value.
- Reason. JSON-LD 1.1 has the same rule for whole numbers below 10^21, and a number stays a number.
- Other options. Keep the decimal and write `5.0` again. The spelling of the input survives.

### J52. A blank node as a type

- Problem. `type` can name a blank node of the same document. The writer put that node into no object, so its content was lost, and `givesInputBack` was still `true`.
- Adopted. Such a node stays in `@graph` with its label, and `type` holds the label.
- Reason. No content is lost. SPDX 3 has no such document, so a rule for a nested form would serve nobody.
- Other options. Refuse the input. The rules for the written form need one case less. Nest the node under `type`. The document has no label.

### J53. A person changes one member of an array in the output

- Problem. The loss list does not say which lost member belongs to which member of the output. After a change of one member, the restoration removed the other members and gave nothing back for them.
- Adopted. No entry of that place and that `type` is applied. The members stay as the output shows them, and `notApplied` lists the entries.
- Reason. No member that the person left alone disappears.
- Other options. Record in the file which members belong together. The members that nobody changed come back in full.

### J54. The inner form of the Rust implementation

- Problem. The Rust code can convert between documents directly, or go through triples as the model does.
- Adopted. It goes through triples, grouped by node.
- Reason. Each rule and each theorem of the model then has one counterpart, and the two programs can be compared at each step.
- Other options. Convert between documents directly. The conversion needs less memory and less time.

### J55. One Rust package

- Problem. Section 3 of `docs/development/spec.md` asks for one crate for each function. The package has no users yet, and each boundary between crates needs a public interface.
- Adopted. One package has one module for each function. A module uses only modules below it. The split into crates follows before the first publication. J76 is this split.
- Reason. The interfaces can change without cost until all commands work.
- Other options. Make the crates now. The compiler then checks that no module uses a higher one.

### J56. Evidence for the Rust code

- Problem. The proofs hold for the Lean code and not for the Rust code.
- Adopted. The Rust binary takes the commands of `oracle`, and the test suites and a comparison run on both. `docs/development/rust-implementation.md` names a check for each theorem.
- Reason. The proved program gives the expected result for any input that a generator makes.
- Other options. Verify the Rust code with a tool such as Verus or Aeneas. The result holds for all inputs.

### J57. How bomsmith uses `spdx3-rs`

- Problem. `spdx3-rs` is not on crates.io, and its API can change.
- Adopted. `Cargo.toml` named the repository and one commit until 2026-12-28. Since then it names version 0.1.0 of crates.io, and `Cargo.lock` holds the exact version and its checksum. One module of bomsmith uses it. The module `json` of bomsmith parses the same input first, for the limits and the lone surrogates.
- Reason. Each build uses the same code, and a new version changes one module. The cost is a second parse of each SPDX 3 input.
- Other options. Wait for a publication on crates.io. `cargo install` from crates.io then works. Copy the code. The build needs no second repository.

### J58. A document that would have more than 64 levels

- Problem. The written form puts a blank node inside the one node that holds it. A long chain of blank nodes then gives a document that bomsmith does not read. When the Rust program wrote a chain of 100,000 nodes, it used up the memory of the computer.
- Adopted. The maintainer replaced the first decision with B50. The Rust program writes a blank node with 30 levels in `@graph`, so no document has more than 64 levels. The first decision was to refuse such a document, with exit code 2.
- Reason. A graph has no levels, and each chain can be written.
- Other options. Refuse the document. It needs no rule for deep nodes. Follow the model. No difference to the model needs a record.

### J59. An integer of more than 64 characters in SPDX 3

- Problem. An SPDX 3 file can state an integer as text, and this text can be longer than a JSON number that bomsmith reads. The model writes the integer as a JSON number, and then does not read its own output.
- Adopted. The Rust program writes such an integer as text. The value and its datatype stay the same.
- Reason. bomsmith has to read what it writes, and no SBOM has an integer of this length.
- Other options. Refuse the input. The output then never has such an integer. Follow the model. No difference to the model needs a record.

### J60. A document that describes itself through an external name

- Problem. `externalDocumentRefs` can hold the namespace of the document itself, and `documentDescribes` can then name the document as `DocumentRef-x:SPDXRef-DOCUMENT`. The model takes this as a root other than the document, drops it later, and so writes an Sbom with no root.
- Adopted. The Rust program knows by the IRI that the root is the document itself. Every package then becomes a root.
- Reason. Section 2 of `docs/conversion-rules.md` says that the document is never a root, and that every package is a root when no other is left.
- Other options. Follow the model. No difference to the model needs a record. Report the reference as a loss. The author of the document sees the mistake.

### J61. An element that a document states twice, in the conversion to CycloneDX

- Problem. An SPDX 3 document can state the same triple twice, for example when `@graph` has an element twice. The model counts two values. It then writes a library as `application`, and it reports values as lost that the output has.
- Adopted. The Rust program counts a triple once.
- Reason. An SPDX 3 document is an RDF graph, and a graph is a set of triples.
- Other options. Follow the model. No difference to the model needs a record. Report each repetition. The author of the document sees the mistake.

### J62. A snippet range with a number of more than 64 digits

- Problem. An SPDX 3 file can state the end of a range as a text of more than 64 digits. The model writes it as a JSON number, and bomsmith then refuses its own output.
- Adopted. The Rust program reports the range as a loss. Zeros at the start of the number do not count.
- Reason. bomsmith has to read what it writes, and no file has a line or a byte of this number.
- Other options. Refuse the input. The author of the document sees the mistake at once. Follow the model. No difference to the model needs a record.

### J63. The loss list of a document with more than 64 levels

- Problem. The loss list holds the written form of an SPDX 3 input. A chain of blank nodes can stand side by side in the input and still give a written form of more than 64 levels. The model writes the loss list, and its restored document is one that bomsmith does not read.
- Adopted. The maintainer replaced the first decision with B50. The written form has each blank node with 30 levels in `@graph`, and each chain comes back. The first decision was to refuse `--loss-list` and `--fail-on-loss` for such an input.
- Reason. It is the rule of J58. The input is valid SPDX 3, and its loss list now gives it back.
- Other options. Refuse the input. It needs no rule for deep nodes. Say `givesInputBack: false`. The list still names the losses.

### J64. Two nodes that become one node

- Problem. Two elements with the same content can become one element of the output. `renamed` then has two pairs with one `converted`, and `docs/loss-list.md` did not say which one applies. The model takes one of them for the comparison and another one for the entries. The loss list then names values that are not lost.
- Adopted. The last pair of the list applies everywhere.
- Reason. The list is sorted, so each program finds the same pair. The model already uses the last pair when it restores a document.
- Other options. Use the first pair. A reader finds it sooner. Leave out both pairs. The rule is shorter.

### J65. The rule packs in the Rust program

- Problem. The rules are SHACL and SPARQL in Turtle files. The Rust program needs them in a form that it can run.
- Adopted. `cargo run -p xtask -- gen-rust` writes the rules as Rust data in `crates/bomsmith-check/src/generated.rs`. The crate `regex` runs the regular expressions.
- Reason. The compiler checks the types of the rules, and the program reads no rule file when it starts. The generator reads the patterns of the rule packs with the parser of `regex`, so both give such a pattern the same meaning.
- Other options. Write the rules as JSON. The generated file is smaller. Read the Turtle files when the program starts. A user can add a rule without a new build.

### J66. New names that form a chain

- Problem. `renamed` can say that A is now B and that B is now A. An example is a CycloneDX document whose two components come back in another order. The model applies the pairs twice, so the exchange undoes itself. The loss list then names values that are not lost, and the change of a person goes to the other package.
- Adopted. The pairs of IRIs apply once, before the blank nodes get their labels. The pairs of labels apply once, after that.
- Reason. `docs/loss-list.md` already said so. Only the programs differed from it.
- Other options. Give the components their old order in the reverse conversion. The names then change less often. Refuse a chain. The rule is shorter.

### J67. A promise that restoration cannot keep

- Problem. `givesInputBack` was `true` for two kinds of SPDX 3 input whose restored document is not the input. In the first kind, two objects of `@graph` describe one element, and the element as one object is over a limit. `bomsmith restore` then refuses its own result. In the second kind, a key with the full IRI of a property such as `suppliedBy` holds a text. The restored document holds a link there.
- Adopted. The conversion reads the written form of the input again. `givesInputBack` is `false` when the reader refuses it, or when a link and a text differ. The loss list still names every loss.
- Reason. The promise is the reason to keep the file, so it must hold.
- Other options. Refuse the input. The user learns of the problem at once. Write a text at such a place in another form. The promise then holds for more inputs.

### J68. The same text at two places

- Problem. A lost value was `other-form`, which is no loss, when its text occurred anywhere in the reconverted document. A lost `homepage` with the text `www.example.org` did not count when another package had this text as its name.
- Adopted. For the value of a key, the text must occur in a value that only the reconverted document has. For a member of an array, the old rule stays.
- Reason. A value that both documents have was there before, so it is not the lost value in another form. For a member of an array, the stricter rule would count a relationship that the input states twice, once in each direction.
- Other options. Use the stricter rule for members too. The rule is shorter. Keep the old rule. No count changes.

### J69. The rule for a new feature without proofs

- Problem. `CLAUDE.md` asked for a Lean proof with each feature. `main` has no Lean now, and B41 rules out work on both.
- Adopted. Each feature has tests that fail when its behavior breaks. `docs/development/rust-implementation.md` keeps the property that each theorem of the model states, with its test. `givesInputBack` of the loss list also checks each conversion while it runs.
- Reason. A reviewer can still compare the code with the property of each theorem. No proof covers a new property.
- Other options. Prove new rules in the archived model first. The proof covers all inputs. Verify the Rust code with a tool. The proof is about the code that runs.

### J70. The recorded results

- Problem. The model gave the expected result for each input. Without it, the tests need another source.
- Adopted. `tests/expected-results.tsv` has one line for each input, with an exit code and a hash for each command. The inputs are the tracked samples and documents from seeded generators.
- Reason. The file covers about 16,000 runs and takes less than 1 MB. A difference names the command and the input, and two builds of the program then show the change in full.
- Other options. Store each output as a file. A reviewer sees the change in the diff. Keep a binary of the model for the tests. New inputs then get an expected result as well.

### J71. The name of bomsmith in the output, and a class that is no IRI

- Problem. The model wrote the name `bomsmith-0.0.1` as the author when the input names none. The report of the conversion to SPDX 2.3 also left out a class of a written element when that class was a blank node or a text. The loss list had it.
- Adopted. The conversions write the name `bomsmith`, with no version. The report names every class that is not written.
- Reason. `bomsmith restore` runs the reverse conversion again. With a version in the name, a new version of bomsmith would restore an older loss list to a document that is not the input. Section 11 of `docs/conversion-rules.md` already asks for a loss for every other class.
- Other options. Write the version of the program. The output says which version wrote it. Keep `bomsmith-0.0.1`. No output changes.

### J72. The map of a JSON object and of a graph node

- Problem. `convert json` needed 84 bytes of memory for each byte of a document of 48 MB. A `BTreeMap` allocates space for eleven entries, and most objects have fewer.
- Adopted. `SmallMap` keeps the entries in a sorted `Vec`. `Json`, `Graph`, and the nodes that a conversion reads use it. `document(20000)` of `scripts/test_large_sbom.py` has 9.5 MB. On it, the peak of `convert json` falls from 767 MB to 557 MB. The peak of `convert spdx3` and of `convert spdx3-to-cdx` falls by 24 percent. The time and the 16,215 recorded results stay the same.
- Reason. One small type replaces the map in each place, and the callers stay as they are. An insertion moves the later entries, and section 13 of `docs/conversion-rules.md` limits an object to 256 properties.
- Other options. Write the SPDX 3 text one node at a time. No tree of the whole document is needed, but the peak of `convert json` falls by 3 MB only, because the report sets it. Share the text of the keys between objects. Each object gets smaller, but every caller that makes a key changes.

### J73. How a report is written

- Problem. A conversion built a JSON tree of its whole report and then the whole text. When 2,000 annotations of SPDX 3 share 2,000 creators, the report has 756 MB, and `convert spdx3` needed 5.4 GB of memory.
- Adopted. `write_lists` makes and writes one entry at a time. `convert spdx3` sorts references to the losses, not their JSON. The same input now needs 1.5 GB. On the 9.5 MB document of J72, the peak of `convert json` falls from 557 MB to 461 MB. No report changes.
- Reason. No later step reads the tree of a report. The report of `convert json` set the peak of its memory.
- Other options. State the losses of many creators in one entry. The report gets smaller, but each loss no longer has an entry of its own. Keep the tree and make its nodes smaller. The code that writes a report stays as it is, but the memory still grows with a tree of the whole report.

### J74. A license expression of more than 4 MiB

- Problem. License sets of SPDX 3 can share members, and SPDX 2.3 and CycloneDX state each member in full. The expression then doubles with each level of sets. At 18 levels it had 8.8 MB, and bomsmith did not read its own output, because a string of an input has at most 4 MiB. At 24 levels, the conversion needed more than 25 s.
- Adopted. The conversions from SPDX 3 do not write an expression of more than 4,194,304 bytes. The report and the loss list name the lost licenses, and `bomsmith restore` gives them back. The conversions also remember each expression that they made, so they do not make it again for each set that holds it. 60 levels now need less than 0.1 s.
- Reason. The conversions already do the same with license sets of more than 64 levels. The other parts of the SBOM are still converted.
- Other options. Refuse the input, as J58 first did for a document of more than 64 levels. The user sees at once that no SBOM should have such a license. Write each expression in full. The converted document names every license, but bomsmith does not read that document.

### J75. Long strings and identifiers in a loss list

- Problem. `bomsmith restore` refused some loss lists that a conversion had written. A `LicenseRef-` identifier of 33,000 bytes in SPDX 3 gives an IRI of more than 32,768 bytes, and three licenses of 3 MiB each give a string of 9 MB on the way to CycloneDX. `givesInputBack` was `false`, but the file was of no use.
- Adopted. A loss list has no limit for the length of a string or of an identifier. The limits for its levels and its property names stay, and so do all limits for an SBOM. `docs/loss-list.md` lists the known inputs at a limit that still have no usable loss list.
- Reason. A conversion writes a loss list only for an input within the limits. It joins several of the strings of that input, so no fixed limit holds for each result.
- Other options. Refuse `--loss-list` for such an input, as J63 does. No unusable file is written. Keep the limits and document them. A loss list from another program is then under stricter limits.

### J76. The crates of bomsmith

- Problem. J55 leaves the split into crates for later. Section 3 of `docs/development/spec.md` asks for one crate for each function, but it does not name the place of the loss list or of the mapping tables.
- Adopted. There are seven crates: `bomsmith-model`, `bomsmith-fmt-spdx2`, `bomsmith-fmt-spdx3`, `bomsmith-fmt-cdx`, `bomsmith-convert`, `bomsmith-check`, and `bomsmith`. `bomsmith-convert` has the four conversions, the mapping tables, and the loss list. All crates have one version, and an item or a field is `pub` only when another crate needs it.
- Reason. The loss list compares graphs with the blank node names, the identifiers, and the input records of the conversions. In one crate, these stay private. A trial with a separate crate made 25 more declarations public.
- Other options. Give the loss list its own crate. A change of the loss list then compiles without the conversions. Give each conversion its own crate. A user of one conversion then compiles less code.

## B44. Publication of the crates

Decided on 2026-12-27. The maintainer decided to publish all seven crates on crates.io. Before the decision, section 12 of `docs/development/spec.md` named only `bomsmith-model`, `bomsmith-fmt-*`, and the CLI. That plan was not possible, because crates.io accepts a crate only when it also has each dependency of that crate, and the CLI needs `bomsmith-convert` and `bomsmith-check`. [Specifying Dependencies](https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html) of the Cargo Book gives this rule.

- The descriptions and the documentation of `bomsmith-convert`, `bomsmith-check`, `bomsmith-validate`, and `bomsmith-compare` say that their interface can change in any version.
- A package has only the files of its own folder. For each license text, table, and schema in another folder, the crate has a symbolic link. Cargo packages the file that the link names.
- A crate with data from the SPDX Project has the license `Apache-2.0 AND Community-Spec-1.0`, as in `REUSE.toml`.
- `scripts/check_packages.sh` builds each package from its own files and uploads nothing. `scripts/check.sh` runs it.
- Each crate names the exact version of the other crates, such as `=0.1.0`. Their interface can change in any version, so an older `bomsmith` must not get a newer `bomsmith-check`. A release therefore publishes all crates again. The other option is `^0.1.0`, which lets one crate have a release of its own but needs a stable interface in each 0.1 version.
- The links of `README.md` start with `/`. crates.io resolves a relative link from the folder of the crate, and a link that starts with `/` from the root of the repository, as GitHub does.
- On 2026-12-29, the maintainer ordered the publication of version 0.1.0. There are nine crates since B59 and B70 added `bomsmith-validate` and `bomsmith-compare`. Only `xtask` keeps `publish = false`.
- On 2026-12-30, the maintainer ordered version 0.2.0. It has ten crates, because B79 added `bomsmith-vex`.

The publication has these steps:

1. Run `cargo publish --workspace --exclude xtask`. Cargo uploads each crate after its dependencies.
2. If crates.io refuses the last crates, publish each one with `cargo publish -p` after the wait that the message gives. crates.io [limits the number of new crates](https://github.com/rust-lang/crates.io/blob/main/src/rate_limiter.rs) from one account: five at once, and then one every ten minutes.

## B45. The license in the specification

Decided on 2026-12-27. The maintainer decided to correct section 12 of `docs/development/spec.md` from MIT to Apache-2.0. `LICENSE` and `REUSE.toml` already gave Apache-2.0, and the repository is public under it. Of the seven crates for crates.io, four gave Apache-2.0. The other three gave `Apache-2.0 AND Community-Spec-1.0`, because they hold data from the SPDX Project. The section also names the files that are under Community-Spec-1.0 or CC0-1.0.

A comparison of every license statement in the repository found two more gaps. `THIRD-PARTY.md` named `bomsmith/` as the user of `regex`, `sha2`, and `spdx3-rs`, which three crates under `crates/` now use. `xtask/Cargo.toml` gave no license.

## B46. The `artifactOfs` field of SPDX 2.3

Decided on 2026-12-27. The maintainer decided to keep `artifactOfs` out of the SPDX 2.3 document type. SPDX 2.3 deprecates the field, and SPDX 3.0.1 has no counterpart. The reader declares each value that it finds as the loss `deprecated-field`.

- JSON. The report names the place, such as `/files/0/artifactOfs`, and gives the value. The loss list has an entry for the value, and `bomsmith restore` puts it back.
- Tag-value. Each line with a tag that starts with `ArtifactOf` is a loss at its line number. The loss list keeps the line in `unread`, for a person to read. `givesInputBack` is `false`, and `bomsmith restore` does not put the line back.
- Other option. Add the field to the document type. `bomsmith restore` could then put the field back for tag-value input too, but the type, both readers, and both writers would hold a deprecated field that no conversion uses.

The example [`examples/lossy`](../../examples/lossy/) has the field in its input and the loss in its report.

## B47. License sets that each add a different member to one long expression

Decided on 2026-12-27. The maintainer decided to change nothing. The conversions from SPDX 3 keep the expression of each license, so each set has its own copy of the long expression. 1,000 sets that share an expression of 1 MiB need 1.0 GB and 2.4 s in `convert spdx3`. No tool is known to write such a document.

- Other option. Set a limit on the total size of all expressions. The memory would have a bound for a hostile input too, but an expression above the limit would become a loss.
- Other option. Make only the expressions that the output states. The output would stay the same, but the license reader needs a new design.

## B48. The speed of a conversion with `--loss-list`

Decided on 2026-12-27. The maintainer decided to work on the input and on the converted-back output at the same time. The output, the report, and the loss list stay the same, and the peak memory grows. For 5,000 packages and 5,000 files, each value is the median of five runs on a computer that other work also used.

| Command | Time before | Time now | Memory before | Memory now |
| --- | --- | --- | --- | --- |
| `convert spdx3` | 5.0 s | 3.9 s | 249 MB | 333 MB |
| `convert spdx3-to-cdx` | 9.4 s | 7.4 s | 395 MB | 459 MB |

- Other option. Leave out the check behind `givesInputBack`. It takes about a tenth of the time, but the loss list would no longer say that it gives the input back.
- Other option. Change nothing.

## B49. The creators that annotations lose, in the report

Decided on 2026-12-27. The maintainer decided that the report of a conversion to SPDX 2.3 has one entry for each `CreationInfo` whose creators the annotations lose. An annotation of SPDX 2.3 holds one annotator. The report had one entry for each annotation and each other creator, so 1,000 annotations that share 1,000 creators gave a report of 208 MB. It is now 0.4 MB.

This changes the format of the report. The entry has `location.ids` and `details` in place of `location.id` and `detail`, as section 11 of `docs/conversion-rules.md` says. `losses=` on standard output counts it as one. No loss is left out, because each node of `ids` loses each value of `details`. The document, the tag-value file, and the loss list are the same as before, so `bomsmith restore` gives the same result. `single_losses` in `scripts/check_to_spdx2.py` gives the losses one by one.

- Other option. Change nothing. No known tool writes such an input, but the report would keep its size.
- Other option. Limit the number of entries and sum up the rest. The report would then leave losses out.

## B50. A long chain of blank nodes in the written form

Decided on 2026-12-28. The maintainer decided that bomsmith writes a deep blank node in `@graph`, and not inside the node that holds it. A chain of blank nodes had more than 64 levels when each node stood inside the one before. bomsmith refused to write such a document (J58) and to make its loss list (J63), after up to 12 s for 8,000 nodes. SPDX 3 is a graph and has no such limit.

- A blank node with 30 levels stays in `@graph`. A document then has at most 63 levels.
- Each blank node gets its label once, after the blank nodes among its values. The rule before computed the labels at most 65 times, so it did not tell the nodes of a longer chain apart. `givesInputBack` was then `false`. Only a ring now needs the 65 times.
- A document whose chains are shorter is written as before. `docs/loss-list.md` has the exact rules.

- Other option. Refuse the input earlier. The written form stays the same, and only the wait goes away.
- Other option. Change nothing. No known tool writes such a chain.

## B51. The hash function of the maps

Decided on 2026-12-28. The maintainer decided to change nothing. About a fifth of the time of `convert spdx3-to-cdx --loss-list` for 8,000 VEX statements computes hashes of names. The maps use the hash function of the Rust standard library, which has a random key. An input can then not choose names that all collide. The conversion ends in 6.0 s.

- Other option. Use a faster hash function. Every command may get faster, but the change adds a dependency or loses a part of the protection.
- Other option. Replace each name by a number. The protection stays and the maps get faster, but `Graph` needs a new design.

## B52. The path to a deep blank node in the report of `convert spdx3`

Decided on 2026-12-28. The maintainer decided to change nothing. The report names a blank node by the nearest element with an IRI and every property on the way to the node. For a long chain, the report grows with the square of the length. 8,000 nodes give a report of 610 MB, and 100,000 nodes need more than 12 GB of memory. No known tool writes such a chain. Each path in the report stays complete.

- Other option. Write the first four and the last four steps of a path, and the number of the steps between them. A prototype converted 100,000 nodes in 2.9 s with 256 MB. The report then loses the names of the properties in the middle.
- Other option. Name a deep blank node by a label in place of a path. The report is the smallest, but a reader cannot find the node from the report alone.

## B53. Other options of earlier decisions about conversions

The decisions B1, B2, B25, B35 to B40, and the rule for `affects` had other options than the adopted one. This table keeps them with their advantages. The number is the one of the page in the conversion examples.

| Number | Question | Decision | Other options |
| --- | --- | --- | --- |
| D2 | The licenses that the files of a package have | B35 | Declare a loss. The output has no annotation that a program must read. Write one license relationship for each file. The value would say more than the input does. |
| D3 | Three values that only one tool converts | B35 | Follow the Java library. The values stay in the SPDX 3 file, as attribution text, as a comment, and as `securityOther` or `buildSystem`. |
| D5 | Entries whose form SPDX 3 changes | B35 | Declare a loss. The SPDX 3 file is smaller. Accept the other form as equal. No extension and no loss is needed. |
| D6 | Members that become relationships | B36 | Keep the member in an extension. It would come back without the loss list. Declare nothing, because the meaning is the same. The report is shorter. |
| D7 | NOASSERTION and NONE | B35 | Treat `NOASSERTION` as absent and declare nothing. Most reports would be empty. |
| D8 | Half of a surrogate pair | B38 | Refuse the input. No value is ever replaced. |
| D9 | An IRI outside the namespace of the document | B25 | Make it an element of an external document. The IRI would stay, but the content of the file would be lost. |
| D10 | The text `_:c` in place of a node | B36 | Read it as the name of a node. The identifier of the example would be kept. |
| D21 | The lifecycle phases | B1 | `post-build` as `deployed`, `operations` as `runtime`, and `discovery` as `analyzed`. All three would have a type. |
| D22 | Reference types with no exact match | B1 | The close names, such as `secureSoftwareAttestation`. A search in SPDX 3 by type finds the references. `other` for all four, as protobom writes. The rule is the same for every type. |
| D23 | An exploitable vulnerability with no text | B40 | Leave it out. No value is invented, but the file is not valid SPDX 3. |
| D25 | Services and empty dependencies | B2 | Keep the service only as JSON. No package appears that is no package. |
| D26 | A component of which no version is affected | The rule for `affects` in section 3 of `docs/development/p1/e5-contract.md` | Make one element for each version. SPDX 3 then shows the difference between the versions. Write the relationship from the state alone. There is one rule less. |
| D30 | A purpose with no component type | B1 | Follow protobom, with `file` for `archive` and `data` for `other`. A part of the difference stays visible. |
| D31 | Reference types and a lifecycle that CycloneDX does not have | B40 | Use only the table backwards. There are fewer rules, but each security policy becomes `rfc-9116`. |
| D32 | One value for several CycloneDX values | B40 | Write nothing and declare a loss. No choice is made. |
| D40 | Limits for input that no SBOM holds | B39 | No limit. Every file is accepted, and some of them never finish. |

## B54. Where the documents and the examples are

The documents mixed texts for users with records of the development, and the site called its examples "judgments".

Decided on 2026-12-28, on the maintainer's order to write the documents for users.

- **`docs/` for users and `docs/development/` for the records (adopted).** A user sees at once which documents to read. No name of a record changes, so a search still finds it.
- A second repository or a branch for the records. The user sees even less of them, but a change of the code and its record are then two commits in two places.
- The records in `docs/`, with an index that marks the documents for users. No path changes, but the user still finds 9 records beside 2 documents.

The examples are at `/conversion-examples/`, with the Japanese pages at `/conversion-examples/ja/`.

- **`/judgments/` leads to the new index (adopted).** A saved link to the index still works, for one small file.
- A redirect for each old page. Each saved link works, but the site keeps 97 files for addresses that were public for two days.
- No redirect. Nothing is left of the old name, but a saved link gives an error.

## B55. Empty texts in the input

A tool can write a field with no value as an empty text. The conversion to SPDX 3 copied the text, so the output had an empty license expression, which is not valid, or an empty URL.

Decided on 2026-12-28. The maintainer asked for the exact SPDX 3 form where there is one, and accepts that a round trip gives the exact form and not the empty text. A text of only white space counts as empty, as SPDX 3.0.1 states for `copyrightText`.

- **`NoAssertionLicense` for a license, `NOASSERTION` for a copyright text, and no property for a homepage, a download location, a supplier, or an originator (adopted).** The output says exactly what the input says. The new loss `empty-value` names each field, and the loss list restores the text. From CycloneDX, the extension keeps the original JSON, so nothing is lost.
- Copy the empty text. A round trip gives the same text, but the output can be invalid.
- Write `NOASSERTION` as the homepage. A reader sees the word, but the range of `homePage` is `xsd:anyURI`, and the word reads as a relative URL there.
- Write `NONE`. The word is short to check for, but it says that there is no homepage or no license, and the input does not say so.
- Do nothing. No work, but the output stays invalid for an empty license.

The conversion to SPDX 2.3 writes no `homepage` when SPDX 3 has none.

- **Leave the field out (adopted).** SPDX 2.3 makes the field optional, and no document gets a value that nobody wrote.
- Write `homepage: NOASSERTION` for each package with no homepage. The field is always there, but each SPDX 3 document gets a new value for each such package.

The rule replaces the line about an empty `homepage` in B29 and B35. A `homepage` with no URI scheme, such as `www.example.org`, is still copied.

## B56. An email in any text of a person or an organization

B37 read an email only from `name (email)`. A text such as `Carl <carl@example.org>` kept the address in the name, although SPDX 3 has a place for it. The test for an email was an `@` with no space or bracket, so `Bob (@bob)` gave the email `@bob`.

Decided on 2026-12-28. The maintainer asked to read `<email>` too, and to use the fact that an email has an `@` and no space or bracket. Some corner cases are accepted.

- **Find the only email of the text in brackets or as a word, with the form of HTML (adopted).** It reads mail headers, Japanese brackets, and the example of SPDX 2.3 itself, `Modified by Paul Mundt lethal@linux-sh.org`. The text comes back as `name (email)`.
- Read `<email>` at the end only. The rule is shorter, but it misses the example of SPDX 2.3.
- Split a text with several emails into several persons. Each person gets an email, but a comma in a name can cut it at the wrong place.
- Do nothing. The text comes back with no loss, but SPDX 3 has no email.

The maintainer decided on the same day that the form of these texts need not come back, and that another form is no loss. The kind of the original text in the loss list has these options.

- **`other-form`, which does not count (adopted).** `bomsmith restore` still gives the original text back.
- No entry. The list is shorter, but the restored document differs from the input, and `givesInputBack` would be `false`.
- The loss `spelling`, as before. `--fail-on-loss` then stops at a text that lost no information.

The rule applies to `Person:` and `Organization:` texts and to `fileContributors`. `is_email` also decides which `externalIdentifier` of SPDX 3 is written to SPDX 2.3. An identifier of type `email` that is no email, such as `@bob`, is now the loss `unsupported-property`.

A respelled `annotator` gives the annotation another generated IRI after the round trip, so the conversion to SPDX 2.3 has the loss `node-iri` for it.

Known corner cases. `Contact git@example.org` gives a person with the email `git@example.org`. A Japanese name directly before an address with no space or bracket is not split.

## B57. The time of a CycloneDX document with no time

SPDX 3 requires `created`, and CycloneDX does not require `metadata.timestamp`. The conversion wrote `1970-01-01T00:00:00Z`, which is a false time.

Decided on 2026-12-28. The maintainer chose the time of the run. These options concern the conversion to CycloneDX and the repetition of a run.

- **Write `created` as `metadata.timestamp`, and read `SOURCE_DATE_EPOCH` (adopted).** No value of the SPDX 3 document is lost, and a build can fix the time. `bomsmith restore` removes the time again, because the loss list has it as `synthesized`.
- Record the missing time in an extension property and leave the time out in the conversion to CycloneDX. The CycloneDX output is the same as the input, but the time in SPDX 3 is a loss, and a changed time looks like an unchanged one.
- Add an option such as `--created`. It says the same as `SOURCE_DATE_EPOCH`, which other tools read too.
- Do nothing. Every run gives the same output, but the time is false.

A timestamp that is no RFC 3339 time, such as `yesterday`, also gives the time of the run. The text stays in the extension, and the conversion to CycloneDX writes the text, so `created` is a loss there.

## B58. A review in a CycloneDX annotation

The conversion wrote `annotationType` `other` for the annotation `Reviewed.` of a person. The person, the time, and the text were in the output, but SPDX 3 defines `other` as information that is not part of a review.

Decided on 2026-12-28. The maintainer asked for the review to appear when that is possible.

- **`review` when the first word of the text is `reviewed` and a person or an organization with a name wrote it (adopted).** The text states the review itself. An annotator with no name gives the creator `bomsmith`, and a program does not review, so the type stays `other`. The reverse conversion keeps the text, so the type comes back.
- `review` for every annotation. A search for reviews finds them all, but a note such as `Built from a fork` is then a false review.
- Look for more words, such as `approved`, or for words of other languages. It finds more reviews, but `Not approved` and similar texts need a rule each.
- Do nothing. No text is interpreted, but a search for reviews does not find this one.

An SPDX 3 annotation whose type does not fit its text, such as a `review` with the text `Fine.`, still has the loss `unsupported` in the conversion to CycloneDX.

## B59. The command `validate`

Decided on 2026-12-28. The maintainer asked for validation and conformance checks. Section 7 of `docs/development/spec.md` requires the official JSON Schema, the SHACL model, and the semantic checks. Before this decision, `check` had the last two for SPDX 3.0.1 only.

`bomsmith validate FORMAT CONTEXT INPUT REPORT` has the arguments of `convert`. For SPDX 3.0.1 it applies the JSON Schema and the packs `spdx-3.0.1` and `core`. The report of `check` has the same form, so `packs` and `shape` are now `checks` and `rule`.

### The evaluation of a JSON Schema

- **The crate `jsonschema` (adopted).** It supports the three drafts that the schemas use, and its verdict is the one of a program that many projects test. It adds 57 crates to the build, and none of them uses the network or compiles C code. The program grows from 9 MB to 18 MB.
- An evaluator of our own. It needs no new crate and could use the type `Json`. It must implement `unevaluatedProperties`, `$ref`, and formats, and each mistake is a wrong verdict.
- Generate Rust code from the schemas, as for the packs. It is the fastest, and it needs the most work.
- Do nothing. A user needs another program for each format.

### The edition of the SPDX 2.3 schema

- **2.3.1 (adopted).** It corrects 2.3: `OPERATING-SYSTEM` (B20), an optional `name` of a snippet, and a required `documentNamespace`. It also has patterns for identifiers and times.
- 2.3. It is the edition in the name of the format, and it needs exceptions for its known errors.

### The classes of SPDX 3.0.1

The official schema tries each of 78 classes for each element. A document with 15,000 invalid elements needed 8.2 s and 4.4 GB, and each error named all classes. `dispatch.rs` rewrites the schema in memory so that `type` selects the class. The same document needs 1.7 s and 0.14 GB, and each error names a property. About 8,500 changed documents had the same verdict with both schemas.

A review found that the format `idn-email` of CycloneDX was not checked. `jsonschema` checks it only with a feature that adds tables of Unicode names. `validate` requires an `@` with a text on both sides and no space, so it can accept an address that RFC 6531 refuses.

## B60. The semantic rules of SPDX 2.3

Decided on 2026-12-28. Section 7 of `docs/development/spec.md` asks for semantic checks as SHACL shapes in the pack `core`. The pack applies to an SPDX 3.0.1 graph.

- **Rules in Rust on the JSON of the document (adopted).** Two packages with one `SPDXID` stay visible, and each result has a JSON Pointer. The syntax of licenses, Package URLs, and CPE names comes from the functions of the pack.
- Convert the document to SPDX 3.0.1 and apply `core`. It needs no new rule. The conversion merges elements with one identifier and leaves out a reference without a target, so these mistakes disappear.
- Do nothing. The JSON Schema accepts a reference without a target.

A missing SHA1 of a file is a warning, as B19 says. A tag-value line that breaks the format is a violation. Another line that the reader does not keep is a warning, because it can be correct: clause 12.4 of SPDX 2.3 allows an annotation of an element in another document, and bomsmith has no place for it. The license check uses the grammar of SPDX 3.0.1 without `AdditionRef-`, so it accepts `and` and `or` in lower case. The official example of SPDX 2.3.1 has no result in both formats.

## B61. A CycloneDX reference without a target

Decided on 2026-12-28. `validate` applies the rules of B60 to CycloneDX 1.6 as well. The schema describes a reference as the `bom-ref` of an element in the same document, but it cannot check this.

- **A warning (adopted).** Four of the 45 valid examples in the tests of CycloneDX 1.6.2 have such a reference, for example `valid-evidence-1.6.json`. The project therefore accepts these documents.
- A violation, as for SPDX 2.3. It finds a mistake in a dependency graph with the exit code, and it refuses official examples.
- Do nothing. A user does not see that a dependency has no component.

The verdict of the JSON Schema agrees with the names of all 70 examples, valid and invalid.

## B62. `check` for SPDX 2.3 and CycloneDX

Decided on 2026-12-28. Section 8 of `docs/development/spec.md` asks for conformance checks, and the packs exist only for SPDX 3.0.1.

- **`check FORMAT` converts in memory and applies the same packs (adopted).** One set of rules covers each format, and SPDX 3 stays the axis. A result names an element of the converted document. A field that the conversion does not carry looks absent, so a pack can report a violation although the input has the field in a place that the mapping does not read.
- A pack for each format. The results name a place in the input. Each standard needs three sets of rules that must stay equal.
- Do nothing. The user runs `convert` and then `check`. For CycloneDX without a timestamp, the conversion writes the time of the run (B57), and the NTIA rule for the timestamp finds no mistake.

`check` therefore converts CycloneDX without the time of the run. The packs `spdx-3.0.1` and `core` would test the converter and not the input, so `--pack` is mandatory for the other formats. `validate` has the rules for the format itself.

## B63. Lines, columns, and SARIF

Decided on 2026-12-28. Section 10 of `docs/development/spec.md` asks for a JSON Pointer, a line, and a column, and for SARIF.

- **Find the places after the check (adopted).** `places.rs` reads the text once more and keeps the positions of the results only. A document without a result costs nothing. For a focus node, it looks for the object whose `spdxId`, `@id`, `SPDXID`, or `bom-ref` gives the IRI.
- Keep the position of each value while reading. Section 5 of the specification describes this. It covers blank nodes without a name, and each reader and each conversion must carry the positions.
- Do nothing. A user searches a large file for an identifier.

A blank node without a name, a part of CycloneDX without a `bom-ref`, and an identifier that the conversion changes have no place in the report. `--sarif FILE` writes SARIF next to the report of bomsmith.

## B64. What the packs accept as present

A review of `check` on 2026-12-28 found that an empty version and a license `NOASSERTION` satisfied the rules of the packs, and that the rules did not see some fields. The maintainer decided on 2026-12-28 to correct both. B65 has the fields of CycloneDX.

What states nothing:

- **A blank text and `NOASSERTION` in every rule of `ntia`, `cisa`, `cisa-vex`, and `bsi-tr-03183-2` (adopted).** It also applies to the name of an agent and to the value of a hash. The same holds for a relationship to `NoAssertionElement`, the completeness `noAssertion`, and the text `CycloneDX analysis state: ...`, which the conversion writes for an analysis without a detail. An agent counts when it has a name or an identifier, or when another document describes it. SPDX 3.0.1 describes `NoAssertionLicense` as a value with no meaning for the reader.
- `NONE` too. SPDX 3.0.1 describes `NoneLicense` as the finding that there is no license, so it is data, and it counts.
- Only the version and the license, which the decision names. The rules for a name or a supplier would then accept a value that these two refuse.
- Do nothing. An SBOM can pass a pack without the data that the standard asks for.

What the rules read:

- **Static and dynamic links, and optional, provided, and prerequisite dependencies, are dependency relationships in `ntia` and `cisa` (adopted).** SPDX 3.0.1 defines each as a form of dependency or link.
- **An external reference of the type `npm`, `nuget`, `mavenCentral`, or `bower` is an identifier (adopted).** Its locator names a package and its version.
- The rule of `bsi-tr-03183-2` for the completeness of the dependencies stays with `dependsOn`, because a statement of completeness is about that relationship.

These values still count, because the rules do not look for them: a license set whose members are all `NoAssertionLicense`, a custom license with a blank text, a tool with the name `NOASSERTION-1.0`, and `noassertion` in lower case.

The pack `core` does not change. Its rules repeat SPDX 3.0.1, which accepts these values.

The conversion moves the checksums of an SPDX 2.3 package with a `packageFileName` to its distribution file. The hash rules of `cisa` and `bsi-tr-03183-2` accept the hash of that file, because BSI TR-03183-2 asks for the hash of the deployable form.

## B65. The publisher, the author, and the SWID tag of a CycloneDX component

The conversion kept these fields only as extension properties, so the rule packs and every other reader of SPDX 3 missed them. The maintainer decided on 2026-12-28 that bomsmith reads them.

- **Map them in the conversion (adopted).** `publisher` is `suppliedBy`, `author` is `originatedBy`, and the `tagId` of `swid` is an `externalIdentifier`. The class of a publisher or an author is `Agent`, because CycloneDX 1.6 allows persons and organizations in both. The reverse conversion writes an `Agent` back to the same field. Every reader of the output benefits.
- Read the extension properties in the rule packs. The output stays the same, but only bomsmith sees the fields, and each pack needs more rules.
- Class `Organization`. SPDX 2.3 could then hold the publisher as a supplier, but the class is a guess.
- Do nothing. The packs report a missing supplier for a component with a publisher.

`supplier` wins over `publisher`, because SPDX 3.0.1 allows one `suppliedBy`. An author with only an email becomes a `Person` without a name, because `name` is optional in SPDX 3.0.1. SPDX 2.3 needs the kind and the name of an actor, so a conversion on to SPDX 2.3 reports these agents as losses.

## B66. Relationships that differ only in the comment

The conversion to SPDX 3 gave them one element with several comments, and SPDX 3.0.1 allows one comment. A check with real SBOMs on 2026-12-29 found that 28 of the 248 documents of the Yocto 5.0.14 image `core-image-minimal-dev` became invalid SPDX 3 this way. Yocto writes one `GENERATED_FROM` relationship with `NOASSERTION` for each source file that it cannot find, and puts the path in the comment.

- **One element for each comment (adopted).** The comment is part of the hash of the relationship IRI. The output is valid, and each path stays apart. A relationship without a comment keeps its IRI. The maintainer decided this on 2026-12-29.
- Join the comments in one text. The IRIs stay, but the conversion to SPDX 2.3 cannot tell where one comment ends.
- Keep the first comment and report the others as losses. The output is valid, but it says less than the input.
- Do nothing. The conversion of these Yocto documents stays invalid.

A relationship with a comment gets another IRI than before. bomsmith has no release yet, so no document outside of the repository depends on the old one. The conversion to SPDX 2.3 no longer reads the entries that the former version kept for a relationship with several comments, and it reports them as losses.

## B67. Where the rules of an organization enter bomsmith

Organizations write their own rules for `bomsmith check`. Section 7 of `docs/development/spec.md` describes packs that bomsmith loads at run time, and bomsmith compiles its packs into the program.

- **Compile a pack at build time (adopted for now).** `cargo run -p xtask -- gen-rust` finds each directory of `spec-sources/packs/` with a `pack.toml`. `xtask/src/pack_lint.rs` refuses a mistake that would give a rule that never applies, such as an unknown name, a missing path, or a file in the wrong directory. The user needs a Rust toolchain.
- Load a pack at run time, such as with `--pack-dir`. The user needs no toolchain. The program would then need the Turtle and SPARQL readers of `xtask`, and the same checks at each start. This is the recommended next step, because the specification asks for it.
- Do nothing. A new pack needs changes in the Rust code of two crates.

## B68. The license names that validate accepts in CycloneDX 1.6

The schema of CycloneDX 1.6 refers to `spdx.schema.json`, a separate file with the names of the SPDX License List. The file of tag `1.6.2` has version 3.24.0 with 729 names. A check with real SBOMs on 2026-12-29 found that syft 1.58.0 and Trivy 0.77.0 write newer names, such as `DocBook-XML`, and that `convert spdx3-to-cdx` writes them too, because bomsmith knows version 3.29.0.

- **Take `spdx.schema.json` of the CycloneDX tag `1.7.2` (adopted).** It has version 3.29.0 with 826 names, the same list as `spec-sources/spdx-license-ids.json`, and it removes no name. A test compares the two lists. Another validator with the older file can still refuse a newer name.
- Keep the file of tag `1.6.2`, and write a newer name as `license.name`. Every validator accepts the output, but `validate` still refuses the output of the common tools.
- Do nothing. `validate` reports a valid license name as a violation.

## B69. The functions after `check`, and signing

The maintainer named six missing functions on 2026-12-29: merge, diff, drift detection, signing, license notices, and slicing. Looking up vulnerabilities and scanning for licenses stay out. [The roadmap](../roadmap.md) is for users.

- **Start with diff, and put signing in scope (adopted by the maintainer).** `diff` needs the rule for "the same component" and changes no document, so a mistake in the rule is cheap to correct before `merge` uses it. Section 2 of `spec.md` listed signing as out of scope and now has it as a function.
- Start with merge, in the order of the list. The first function is then the one that most users of several tools need, but a wrong match loses data in the output.
- Do nothing. Users combine and compare SBOMs with other tools, which do not read all three formats.

## B70. Which components of two SBOMs are the same

`diff` needs one rule for "the same component", and `drift` and `merge` will use it too. Section 4 of `spec.md` prefers a Package URL and then a name with a version.

- **Several passes from strong to weak evidence, and no guess (adopted).** The passes are equal values, the Package URL, the IRI with name and version, a hash, the name with version and supplier, the IRI with the name, the Package URL without its version, and the name. A pass pairs two components only when they are the only candidates, or when nothing tells the candidates apart. The rest of the last two passes is reported as ambiguous. The same rule finds a new version of a component. A real SBOM of npm packages can have one package several times, so some groups stay ambiguous.
- One composite key of name, version, supplier, type, and architecture. It is simple, but a new version is then a removed and an added component, and a supplier that only one tool writes breaks the match.
- Do nothing. Users compare the texts of the files, where each new identifier is a difference.

The passes 6 to 8 find versions of one component. `merge` must not use them, because it would make one component of two versions.

The IRI alone is no evidence. Files that count their components, such as `SPDXRef-1` or a `bom-ref` of `1`, give one IRI to different components in two versions of an SBOM. A component that keeps its IRI and gets another name is therefore a removed and an added component.

Components whose compared values are all equal count as one group in the relationships, unless one of them changes. Without this, a copy with new identifiers shows differences that no reader can use.

A hash that several files share pairs only files that nothing else tells apart, and it gives no ambiguous group. The hash of an empty file is no evidence.

`diff` exits with 0 when the SBOMs differ, because `drift` is the command that fails.

## B71. The policy of `drift`

`drift` needs a file that says which changes are allowed. B3 names TOML for a policy.

- **A TOML file with one `[[allow]]` entry for each allowed change, a required reason, and an optional expiry date (adopted).** Everything else is a violation, so a new kind of change fails by default. An unknown key is an error. The crate `toml` is a new dependency.
- A list of the fields and components to ignore, without reasons. The file is shorter, but nobody can tell later why an entry exists, and it does not end by itself.
- Do nothing. Users read the output of `diff` and decide by hand, so a build cannot stop.

`update = "patch"` compares numbers and does not follow the version rules of each package system, which differ. A version that starts with an epoch, such as `1:2.3`, does not fit.

An entry judges both sides of a change, so `pkg:deb/debian/*` does not allow that a Debian package becomes an npm package. `SOURCE_DATE_EPOCH` decides the day of the expiry. A build that sets it to the time of an old commit does not see that an entry expired later.

## B72. What `merge` does when two inputs disagree

Two SBOMs of one component often differ in a field that SPDX 3 allows only once. In the SBOMs that syft and Trivy write for one Debian image, 58 components are the same, and they disagree 134 times, on the Package URL, the source information, and the license.

- **Fail, list every disagreement, and let a TOML policy decide by the order of the inputs (adopted).** Nobody loses a value without seeing it, and the report keeps the value that is not in the output. The first run on SBOMs of two tools usually fails.
- Take the value of the first input and report the rest. It always gives an output, but a build that nobody reads can publish the wrong supplier or license.
- Keep two components when a value differs. No value is lost, but the output has the component twice, which is what the merge should prevent.
- Do nothing. Users merge with other tools, which do not read all three formats.

`merge` pairs components with fewer rules than `diff`. It leaves out the rules that find another version, and a hash also needs the same name, because two files with one content are two files. Section 9 of `spec.md` wants the identity key for this.

The new document has one `software_Sbom` in place of those of the inputs, as decided for the conversion on 2026-11-02. It conforms only to the profiles that every input conforms to, because `profileConformance` speaks for every element of the document. An input without the property conforms to `core` ([ElementCollection, 3.0.1](https://spdx.github.io/spdx-spec/v3.0.1/model/Core/Classes/ElementCollection/)).

An adversarial review on 2026-12-29 changed these points:

- A Package URL without a version pairs only two components of one version. Two components with one SHA-1 value stay apart, also with one name, because SHA-1 has known collisions.
- A package and an AI package or a dataset pair, and the more exact class stays. Two of the exact classes do not pair.
- A statement, which is an `Annotation` or a VEX relationship, keeps its author. Two authors who say the same make two statements. Two people with one name stay two when their identifiers, such as email addresses, differ.
- The relationship of a losing license goes away with the annotations on it, and `leftOut` names them.
- One IRI for two different elements without a name, such as two vulnerabilities, is an error. Two licenses are one when they say the same, because Yocto writes many copies of one license under different IRIs.
- Different values that bomsmith keeps from CycloneDX, such as `scope`, are a disagreement with the name `cyclonedx.scope`.

One limit stays. The JSON that bomsmith keeps of a CycloneDX service or vulnerability has the `bom-ref` of its input, so a merge that goes back to CycloneDX can write one `bom-ref` twice. The merged SPDX 3 SBOM is right, and a fix has to rewrite the references inside that JSON.

## B73. Where `slice` cuts

`slice` reads only SPDX 3.0.1, as the maintainer decided on 2026-12-29. Another format is an error with exit code 2, and the message names the `convert` command for that format. `compare::slice` takes a graph of SPDX 3, so the refusal is in the command.

A slice needs a rule for what belongs to a component, and a way to say that something is missing.

- **Follow the relationships from the named components to their parts, and keep the identifier of a part that an option cuts (adopted).** It fits the case of one product for one customer. The table `PARTS` of `slice.rs` has the relationship types that name a part, and `PRODUCTS` the types that name it from the other side, such as `hasOutput` of a build. Other types, such as `hasVariant`, stay only when both ends stay.
- Keep the elements that a filter selects, such as every package with a certain supplier. It is easy to explain, but the output has components without the ones that they need.
- Do nothing. Users delete elements by hand, which leaves references without a target and can leave the name of a hidden component in a VEX statement.

What uses a component is never named in the output, because a customer of one product must not learn about the others. An `ExternalMap` for it would give away its identifier.

The completeness becomes `incomplete` only when a relationship lost an element. A relationship that keeps the identifier of a cut part has lost nothing. The comment of the new document says that the SBOM is a part.

`convert cdx` keeps CycloneDX data that SPDX 3 does not have as JSON in an extension, so an SPDX 3 input of `slice` can have it. Such JSON can name other components in many places, such as the pedigree, the nested services, and the `affects` of a vulnerability. When something is cut, `slice` keeps only single values, such as the scope, and the JSON of a vulnerability without its `affects`, which the relationships give back, and without its `tools`, which can name a component. `leftOut` names the rest. Taking the names out of each kind of JSON would keep more, but one forgotten field gives a name away.

An adversarial review on 2026-12-29 also found names in the document of the input, in its namespace maps, and in relationships with a component of another file. The output has none of them now. The identifiers of the elements that stay are not changed, because `merge` and VEX statements of others need them.

SPDX 3 defines `security_assessedElement` as an element [contained in a piece of software where a vulnerability was found](https://github.com/spdx/spdx-3-model/blob/3.0.1/model/Security/Properties/assessedElement.md). A statement that loses it is about the whole product, which can turn "the library in the product is not affected" into "the product is not affected".

- **Treat the element like any other part that is cut (adopted on 2026-12-30).** The identifier stays with an `ExternalMap`, and `--drop-references` leaves the statement out. Nothing is lost by default, and an identifier of a part can name a hidden component only when the input calls it a part of the product.
- Leave the statement out in every case. No new identifier gets into the output, but a customer does not learn that a product is affected.
- Take the element into the output. The statement is complete, but options such as `--depth` no longer say what is in the output.
- Do nothing. The output has VEX statements that no author made.

## B74. The license texts of `notice`

A notice needs the text of each license, and most SBOMs have only the identifiers of the SPDX License List.

- **Read the texts from a directory that the user downloads (adopted).** The 826 texts of `license-list-data` v3.29.0 have 5.1 MB, and its readme does not state a license for the texts. The user decides which version to use. A run without the directory reports every text as missing.
- Put the texts into bomsmith. The command then works without a download, but the binary grows, each new version of the list needs a release, and somebody must first settle whether bomsmith may distribute the texts.
- Do nothing, and write only the identifiers. The file is then no notice for a license that asks for its text.

The concluded license goes before the declared one, because the author of the SBOM decided on it. A missing value is only reported, and `--fail-on-missing` makes it an error, because most scanners write no copyright text.

An adversarial review on 2026-12-29 led to these rules. The text in the SBOM goes before the text of the directory, because it can name the holder of the copyright. A text that is not written as an expression, such as `Not MIT licensed`, gets no license text, because a word in it can mean something else. Components with the same label stay apart when their package URLs, licenses, or copyright texts differ, and equal ones are counted.

## B75. The form of a signature

- **A Sigstore bundle v0.3 with a DSSE envelope, whose payload is an in-toto statement with the SHA-256 of the file (adopted).** One form fits every SBOM format, the SBOM does not change, and cosign 3.1.7 accepts the file, which a run on 2026-12-29 showed, also without a network. The predicate type `urn:bomsmith:signature:v1` keeps a signature apart from other statements that the same key signs.
- The signature inside a CycloneDX file (JSF). It travels with the SBOM, but it works for CycloneDX only, and each tool that writes the file again breaks it.
- A bare signature, as `openssl dgst -sign` writes. It is the smallest form, but it does not say which file it belongs to, and `--signature` of cosign, which reads it, is deprecated.
- Do nothing. Users sign with cosign themselves, which works for every file. bomsmith then needs no code for keys.

`p256` 0.14 of RustCrypto does the cryptography. P-256 is the only algorithm, because cosign makes P-256 keys and one algorithm leaves no choice to a wrong file. bomsmith reads no key with a password, because OpenSSL can open it and pass it on standard input. A signature without a key needs an online service and is out of scope.

## B76. The files of `notice`

The maintainer asked for text, CSV, and HTML, for every format by default, and for an option that writes fewer formats.

- **Name the files after `OUTPUT` and the format, and repeat `--format` to choose (adopted).** `NOTICE` gives `NOTICE.txt`, `NOTICE.csv`, `NOTICE.html`, and `NOTICE.md`. An `OUTPUT` that ends with a format is an error, because `NOTICE.html.html` helps nobody.
- Take a directory as `OUTPUT`. The names are then fixed, and two notices in one directory replace each other.
- Do nothing. A user runs the command once for each format, and has no CSV.

The CSV file has a row for each license text. A column with the texts would repeat a long text for each component, and a file with only the identifiers would be no notice. OWASP describes [formulas in CSV files](https://community.owasp.org/attacks/CSV_Injection), and the values of an SBOM come from strangers, so such a cell starts with `'`. The cost is that a name such as `@angular/core` changes. The Package URL keeps the exact name.

An adversarial review on 2026-12-29 led to these rules. A generated name that is the input or the report is an error, because the user never named that file as an output. The full-width forms count as the start of a formula, because OWASP names Japanese environments.

Section 2 of `spec.md` still says that `notice` writes "one file". This decision replaces that word.

## B77. What `merge` does with VEX statements that disagree

Two SBOMs can say `affects` and `doesNotAffect` about one vulnerability in one package. `merge` wrote both statements and reported no conflict, so each reader of the output had to guess.

- **Stop, and let the policy of B72 decide with the field `vexStatus` (adopted on 2026-12-30).** One mechanism covers every disagreement, and the report keeps the status that is not in the output.
- Take the newer statement. The merge does not stop, but the time does not say which of two authors is right.
- Do nothing. The output contradicts itself.

These rules say when two statements disagree:

- They have the same product, the same `security_assessedElement`, and different statuses. All four statuses exclude each other, as in test 6.1.6 of [CSAF 2.0](https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html). A statement about a product and a statement about a part of it are not compared.
- A vulnerability is the same when its CVE identifier is the same. A vulnerability without one is the same as another when they share a name or an external identifier. An identifier that two CVEs share, such as one GHSA identifier for both, names neither of them.
- A statement with `security_withdrawnTime` does not count. A vulnerability without a VEX statement, such as a finding of a scanner, does not count either.
- An input can contradict itself. `merge` compares everything that each input says, so two inputs with the same contradiction do not disagree.

A statement that loses keeps its other products. When it has none, it goes away with its annotations and with the relationships from it or only to it. The vulnerability stays, because its description and annotations are facts and not a status. The CycloneDX data in it loses `analysis` and `affects`, because the conversion to CycloneDX would write the lost status again.

The limit of B72 is also here. A CycloneDX vulnerability whose statement loses only some of its products can still list the `bom-ref` that such a product had in its input.

## B78. The `vex` commands

A team that decides about vulnerabilities in its repository needs to check, convert, merge, and compare VEX statements, and to find the ones that are stale. The maintainer decided the points J1 to J25 of the plan on 2026-12-30. [vex.md](vex.md) has the resulting rules.

These answers follow the recommendation of the plan:

| Point | Decision |
| --- | --- |
| J2 | `--previous` takes the earlier CSAF document. |
| J3 | The newest claim of one author counts. Authors who disagree need a policy. |
| J4 | The policy has an order of authors and exceptions with a required reason. |
| J5 | The output has only the claim that counts, and the report has the others. |
| J6, J7 | `--sbom` writes the SBOM without its VEX statements. |
| J9 | A product without a Package URL keeps its IRI, with the CPE when there is one. The report lists these products. |
| J10, J11 | `vex drift` needs the VEX statements and the SBOM. The approved SBOM and the findings are optional, in standard formats only. |
| J12 | `product-gone` and `undecided` are warnings, and the other findings are violations. |
| J14 | The `vex` commands are separate from `merge`, `diff`, and `drift`, and use the same rules for products. |
| J15 | `vex diff` compares the status, the reason, the texts, and the action. |
| J17 | The CSAF schema is shipped if its terms allow it. |
| J18 | Only CSAF 2.0 is read. |
| J19 | A property of SPDX 3 comes first, and an extension keeps the rest. |
| J20 | The comment of the document is in English. |
| J21 | The source of a document is in an external reference and in the comment of each `CreationInfo`. |
| J22 | The author is in `createdBy` and bomsmith in `createdUsing`. The document has both in `createdBy`. |
| J23 | The document conforms to `security` only, and `merge` leaves its profiles out of the count. |

These answers differ from the recommendation:

| Point | Recommendation | Decision |
| --- | --- | --- |
| J1. The values that only CSAF needs | A TOML file | A prompt, or options |
| J8. What `vex extract` takes out of the SBOM | The VEX statements only | Every security element |
| J13. What `basis-changed` looks at | The product and the named part | Every dependency |
| J16. What `vex validate` checks | The schema, the minimum of CISA, and contradictions | The schema only |
| J24. A product that the SBOM does not have, in `merge` | Leave it out | Keep it, with a warning |
| J25. The order of the review | OpenVEX first, CSAF later | Everything before the implementation |

The maintainer reviewed the documents on the same day and answered the points that they left open:

| Point | Decision |
| --- | --- |
| R1. A CSAF vulnerability without a description | `--note` for one, `--default-note` for the rest, and one question at the terminal |
| R2. An action statement that names no CSAF category | `mitigation` |
| R3. The dependencies of `basis-changed` | The eight types of relationship in `vex.md` |
| R4. The identifier of the SPDX 3 document that comes from a VEX document | `<@id>#document`, with the `@id` of the VEX document in the external reference |
| R5. CSAF documents of another category | Ignored with a warning. The recommendation was to refuse them. |
| R6. The CSAF and CVSS schemas | Shipped unchanged, with their notices |

## B79. The crate of the VEX commands

Decided on 2026-12-30.

- Problem. The commands of [vex.md](vex.md) read and write OpenVEX and CSAF, and work on the claims in them. Section 9.1 of `docs/development/spec.md` does not name a crate.
- Adopted. One crate, `bomsmith-vex`, has the two formats, their mappings, and the functions of the commands. It uses `bomsmith-compare` for the rules that find the same product. It is published with the other crates.
- Reason. The record types of the formats stay private, and one crate knows how a document that is no SBOM looks in SPDX 3.
- Other options. Add `bomsmith-fmt-openvex` and `bomsmith-fmt-csaf`, with their mappings in `bomsmith-convert`. This follows the crates of the SBOM formats, but it makes the record types public for one user and adds two crates to each release. Extend `bomsmith-compare`. This adds no crate, but a user of `diff` then compiles the VEX formats too.

## B80. Points that the implementation of the `vex` commands left open

The maintainer decided the points S1 to S11 on 2026-12-30. [vex.md](vex.md) and [mapping/spdx3-csaf.md](mapping/spdx3-csaf.md) have the resulting rules.

| Point | Decision | Other option |
| --- | --- | --- |
| S1. No statement is left after the CSAF documents of another category are ignored | Nothing is written, and the exit code is 2. | Write an output without statements and exit with 0 |
| S2. Several authors agree on the status | The newest claim counts. | The claim of the author that the policy prefers |
| S3. One author has two claims with the same time and different statuses | The command fails and lists the claims. | A policy key that chooses an input |
| S4. One author has two claims with the same time and status, but different reasons | The claim of the last input counts. | The command fails |
| S5. Only one input withdraws a statement | The withdrawal counts in every input. This changed the code. | The statement without the withdrawal counts |
| S6. Two times of OpenVEX differ only in the fraction of a second | The times are equal. | An extension property keeps the fraction |
| S7. A document made from CSAF is written as CSAF without `--previous` | It is the next version of that document. | A new document |
| S8. The CSAF status `recommended` | It is read as `fixed`. | It is no status, and the report lists it |
| S9. Two tracking identifiers give one file name | The IRI has a hash of the identifier. The recommendation was to fail, because the case is rare. | The command fails |
| S10. The CVSS scores of the inputs of `vex merge --to csaf` | The output keeps them. This changed the code. | The report lists them as losses |
| S11. Inputs have different scores of one CVSS version for one vulnerability and product. Test 6.1.7 of CSAF 2.0 allows only one. | The score from the input of the claim that counts is in the output, so the status and the score have one source. If that input has no score, the output has the one from the last input. | The highest score, or the command fails |

## B81. The size of a loss list for a large SBOM

The maintainer chose option A on 2026-12-31. The code stays as it is.

For an SPDX 3.0.1 document of 91 MB with 117,098 elements, `convert spdx3 --loss-list` writes a loss list of 538 MB with 631,847 entries and needs 4.3 GB of memory. The section "Large real SBOMs" of [rust-implementation.md](rust-implementation.md) has the measurement and the cause.

| Option | Advantage | Disadvantage |
| --- | --- | --- |
| A. Change nothing (chosen) | The format and the check stay. The largest real SBOM at hand works, and `gzip -1` makes 26 MB of its loss list. | An input of 1 GB needs more memory than most computers have. |
| B. Write equal losses as one entry with many places | An estimate gives 19,434 entries and half the size. | The format of the loss list becomes version 6. |
| C. Do not read the written loss list again | The highest memory falls. | Nothing shows that the written file itself gives the input back. |

## B82. An automatic patch release for a vulnerable dependency

On 2026-12-31, the maintainer ordered a workflow that releases a fix of a vulnerable dependency without a person. The release may change only the dependencies, the version, and the changelog. It needs passed tests and a clean scan, and it must be a patch version. In every other case it stops and asks.

Four trial runs on GitHub showed that the gate works, and on the same day the maintainer turned the workflow on without an approval of each release (rec-366 in the ledger). Every other release follows B44. [patch-release.md](patch-release.md) describes the workflow.

| Point | Choice | Other option |
| --- | --- | --- |
| The start of a release | The tag of the last release. A function that is only on `main` never gets into a release without a decision. | The last commit of `main`. The tag is on `main`, but one other commit since the last release stops every automatic release. |
| The versions of the crates | The versions of `main`, which passed the checks and the model there | The newest fixed version, chosen again. It is ready earlier, but nothing tested it on `main`. |
| A fix that needs a minor update of a crate | It stops. | It goes on, as in `dependency-update`. A publication cannot be taken back, so the rule is stricter here. |
| The right to publish | Trusted Publishing of crates.io | A stored token. It works for new crates too, but it can leak and stays valid. |

## B83. Components that `merge` leaves twice

A trial on 2027-01-01 with SBOMs of seven tools found packages that `merge` wrote several times without a message. Syft lists a GitHub Action once for each workflow, and B70 pairs no component when both sides have several candidates. cyclonedx-gomod adds `type=module` to a Package URL, and cargo-cyclonedx adds a local path. The maintainer answered that `merge` may reduce them, and that a line at the level of information is enough (rec-429 in the ledger). `diff` stays a plain comparison (rec-427).

| Point | Choice | Other option |
| --- | --- | --- |
| Several candidates with one Package URL | They pair one to one, first with a component that has the same hashes and licenses. Different values are a disagreement, because the usage guide promises that one Package URL and version is one component (rec-430). | Join all of them, also inside one input. The output is smaller, but it loses what the input says about each place. |
| Components whose Package URLs differ in qualifiers, and that no other rule pairs | They stay apart, and the `info:` line counts them. | Pair them when one only has more qualifiers, or when a local path differs. In the trial this wrote 372 fewer components of 51,030, but the review found merges that it stopped, packages with other checksums that it joined, and a run time that grew with the square of the count. |
| The Package URL of components that another rule pairs | The one with more qualifiers. This is no disagreement. An entry for `purl` in the policy decides first. | Report a disagreement, as before. |

## B84. The file of an SPDX 2.3 package in `diff`

The conversion makes a `software_File` of `packageFileName`, and the checksums go to this file. In the trial of B83, `diff` of two npm SBOMs therefore reported 371 changes for 186 updates. The maintainer ordered a fix (rec-431 in the ledger), and `diff` stays a plain comparison (rec-427).

- **`diff` and `drift` read the file name and its checksums as values of the package (adopted).** This is what the input says, so nothing is hidden. The report has the new field `fileName`. When one such file in either input says more than the conversion wrote, or when something else names it, both inputs keep all of these files as components. Otherwise a difference could disappear, or a difference that is not in the inputs could appear.
- Leave out the change of the file when its package changes too. The report would then not say that a hash changed.
- Change the conversion, so that the checksums stay on the package. The approved mapping says otherwise.
- Do nothing. Each update of an npm package counts twice.

`merge`, `slice`, and `notice` still see the file, because they write or read the SPDX 3 graph itself.

## B85. One value in two notations in `merge`

In the trial of B83, 2,120 of the 5,759 disagreements that `merge` reported were one value in two notations. They hid the real ones. The maintainer chose option A on 2027-01-01 (rec-444 in the ledger). When one input only adds details, the output has the value with more details. When both inputs have a value of their own, `merge` stops as before.

| Kind | Example | Count |
| --- | --- | --- |
| CycloneDX `licenses`: details | `{"id": "MIT"}`, and cdxgen with `url` and `properties` | 1,643 |
| CycloneDX `licenses`: order | `GPL-2.0-only` and `GPL-2.0-or-later` in Syft and in Trivy | 23 |
| Package URL | `a@1:2.5` and `a@2.5?epoch=1`, or `distro=alpine-3.23.8` and `distro=3.23.8` | 94 |
| Supplier | `Ann <ann@example.org>` in CycloneDX, and a name with a separate email in SPDX 2.3 | 360 |

- **A. Fix all kinds, and take the email of a supplier apart in the conversion of CycloneDX (adopted).** The SPDX 3 output then has the email as an identifier, as for SPDX 2.3. `publisher` and `supplier.name` both change, because the suppliers of Syft and Trivy, which agree today, would differ otherwise. An extension property of the supplier keeps the original text, so `spdx3-to-cdx` writes the same text.
- B. Fix the licenses and the Package URLs only. The conversion stays.
- C. Fix the supplier only in the comparison of `merge`. The conversion stays, and the output keeps the email inside the name.
- D. Do nothing. A policy can choose a side, but it also hides the real disagreements.

With option A, 3,706 disagreements and 33 of 36 stopped merges stay. Of the suppliers, 67 still disagree: Syft writes a person, and Trivy writes an organization with the same name and email. `diff` compared the names without the email before this change too. `author` still keeps an email inside the name, because the decision does not name it.

## B86. What `slice --scope runtime` takes

`slice` read only the scope of a relationship (B73). For an image of Yocto, `--scope runtime` gave the image alone, because its packages are connected through builds with the scope `build`. For CycloneDX, development dependencies stayed, because CycloneDX has no scope on a dependency. In both cases nothing said so. The maintainer chose option A on 2027-01-02 (rec-466 in the ledger).

- **A. Read builds and marks, and report the rest (adopted).** With `--scope runtime`, `slice` goes through a build to inputs with the purpose `install` or `archive`. With any `--scope`, it reads `scope: excluded` and `cdx:npm:package:development`. It reports a named component without a statement about its parts. The conversion and the output without `--scope` stay as they are.
- B. Only report these cases. The output stays, and the reader has to find the components in another way.
- C. Option A, and the conversion adds `contains` from the root to every component that no root reaches. Then every SBOM has contents, but the output states relationships that the input does not have.
- D. Do nothing.

`core-image-minimal` of Yocto 5.3.4 now gives 39 installed packages and one archive, and the CycloneDX SBOM of npm for axios 1.23.0 gives 26 packages, as its lock file does. cdxgen marks packages as development dependencies that runtime packages need, such as `mime-types` 2.1.35 for `form-data`. `slice` follows the mark and names them, because the mark is the statement of the input about the component itself.

## B87. Contradicting and repeated dependencies in `merge`

Two tools can state different dependencies for one component, and `merge` wrote both statements without a word (found in the design review, rec-446 in the ledger). In 30 of 130 pairs of real SBOMs, 460 components had "no dependencies" from one input and dependencies from the other. No single input had such a contradiction. The same dependency was in several relationships 17,580 times. The maintainer chose option A on 2027-01-02 (rec-459 in the ledger).

- **A. Keep every dependency and correct the statement that contradicts it (adopted).** `merge` removes `NoneElement`, and changes `completeness` from `complete` to `noAssertion` when another relationship has a dependency that the list lacks. It reports both. It states each dependency once for each scope. An extra dependency is safer than a missing one, which can hide a vulnerability.
- B. Stop, as for a disagreement of B72. A person decides each case, but 16 of the 30 pairs that pass today would stop.
- C. Only report the contradiction. The output keeps the statements of both inputs and contradicts itself.
- D. Do nothing.

After the change, the 130 pairs in both orders have no contradiction, 216 dependencies in several relationships instead of 35,160, and the same number of merges that pass without a policy, 136 of 260. The 184 remaining repetitions that were read have one relationship with a scope and one without, which say different things. The rule reads all `dependsOn` relationships of the output, so it also corrects an input that contradicts itself. The comment of a removed statement is removed with it, and so are annotations and relationships about it. A repeated dependency stays in a relationship that a collection or another element refers to. Relationships with a start or end time stay as they are. When two inputs state one dependency, the output no longer shows that both did.

## B88. Which builds `merge` takes as one

`merge` joined two `build_Build` elements when all their properties were equal. The 12 builds of Zephyr 4.5.1 have only `build_buildType` and `build_parameter`, so builds of two products can become one, which then says that each product came from the sources of both (found in the design review, rec-446 in the ledger). The maintainer chose option B on 2027-01-02 (rec-471 in the ledger).

- A. Join builds only with one IRI. The rule is simple, but an SBOM that was written again with another namespace doubles its builds.
- **B. Join builds with one IRI, or with equal properties, inputs, and outputs (adopted).**
- C. Keep the rule and report it. The output keeps the wrong statement.
- D. Do nothing.

`build_buildId` alone is no evidence, because all 875 builds of two Xen SBOMs have the value `o:3`. Two builds without a known input or output stay apart, because nothing shows that they are one. This case was not part of the question to the maintainer.

Two Yocto images share 114 builds by IRI and still give 257 builds from 371. The five SPDX 3 files of Zephyr 4.5.1, merged with a copy in another namespace, give 13 builds from 24 when the file with the sources comes first. The thirteenth has an empty file as an input, which `merge` does not join. With the build file first, all 24 stay, because the sources of the copy are not known yet. The build file alone, merged with its copy, also gives 24, because its inputs are in other files.

When two inputs give one IRI to relationships of builds that stay apart, `merge` exits with 2, as for every IRI with two contents. Before, it joined the builds and passed.

## B89. Who states a license that only the later input has

When the first input had `NoAssertion` and a later one had a license, `merge` put the license into the relationship of the first input. Its `creationInfo` stayed, so the license became a statement of the first author. This happened for 2,341 licenses in 30 of 260 merges of real SBOMs (found in the design review, rec-446 in the ledger). The maintainer chose option A on 2027-01-02 (rec-473 in the ledger).

- **A. Take the relationship of the later input as it is, and remove the earlier one (adopted).** The output no longer has the fact that the first input did not know the license. Annotations and relationships about the earlier one go with it, and `leftOut` names them. An annotation in a later file about it keeps its `import`, so its subject is outside the output.
- B. Keep both relationships. The output then has an unknown and a known license for one component.
- C. Report it with an `info:` line. The output keeps the wrong author.
- D. Do nothing.

## B90. What `slice` does with each relationship type

The table of B73 followed 32 of the 59 types of SPDX 3.0.1 in one way. In the design review (rec-446 in the ledger), `NoneElement` joined components that have nothing in common, `testedOn` brought the parts of another product into the output, and the 583 child builds of Xen were followed in the wrong direction. The maintainer chose option A on 2027-01-02 (rec-460 in the ledger).

- **A. Give every type its own treatment (adopted).** `TYPES` in `slice.rs` has the table, and `docs/slicing.md` has it for users. A test compares both for each type.
- B. Correct only the two errors with `NoneElement` and with builds. The default output stays almost the same.
- C. Only describe the behavior in the documents.
- D. Do nothing.

These details were not in the question to the maintainer:

- `packagedBy` leads from the packaged form to its content, but not back. An output for one package must not name a bundle that has other products too.
- `hasInput`, `hasOutput`, and `generates` without a scope count as `build`, because their definitions describe how an element was made. `usesTool` counts as every scope except `runtime`, because a tool can belong to any other phase.
- Tests are software with dependencies of their own, so `slice` continues from `hasTest`.
- With `--scope runtime`, `slice` does not go from a parent build to child builds when the relationship has the scope `build`.

The maintainer also decided that a slice of a merged SBOM may have parts that only another input states (rec-461 in the ledger). `docs/slicing.md` describes it, and no `info:` line reports it.

## B91. What `slice` reports as left out

B73 promises that `slice` does not name a hidden component and that the report says what is missing. The design review (rec-446 in the ledger) found places where neither was true. The maintainer chose option A on 2027-01-02 (rec-462 in the ledger).

- **A. Correct all of them (adopted).** The report counts by type the relationships that name a selected component and are not in the output.
- B. Correct only the leaks and the output that is not valid. The report keeps its form.
- C. Only describe it in the documents.
- D. Do nothing.

These details were not in the question to the maintainer:

- The count includes the relationships of components that use the selected ones. The report is for the person who runs `slice`, and not for the customer.
- A relationship or an annotation stays only with what it is about. A reference from another element does not bring it into the output.
- `compositions` of CycloneDX names components by the `bom-ref` of the input, which changes with the new document. `slice` leaves it out also when every component stays.
- `slice` follows a relationship whose `endTime` is over, as before, and the document says so.

## B92. The direction of `DYNAMIC_LINK` and `FILE_MODIFIED`

The SPDX migration table at commit `10e4b14` of https://github.com/spdx/using swapped the ends of `DYNAMIC_LINK` and not those of `FILE_MODIFIED`. bomsmith followed it. The definitions in SPDX 2.3.1 and SPDX 3.0.1 give the opposite for both types. SPDX corrected the two rows in commit `80eba34d` (2026-11-17) after https://github.com/spdx/using/issues/37. The maintainer chose option A on 2027-01-02 (rec-464 in the ledger).

- **A. Follow the corrected table in both rows (adopted).** No other relationship row differs between the two commits.
- B. Correct only `DYNAMIC_LINK`.
- C. Do nothing.

An SPDX 3 file that an earlier version converted keeps the wrong direction. bomsmith cannot tell it from a correct file, so the changelog asks users to convert the SPDX 2.3 file again. Spdx-Java-Library still swapped `DYNAMIC_LINK` on 2027-01-02, so its output differs from that of bomsmith.

## B93. Other checksums for one distribution file in `merge`

`merge` stopped when the checksums of a package differed, but not when SPDX 2.3 also had `packageFileName`. The conversion then gives the checksums to a file of the package, and the output had two files with one name. The options were a disagreement, an `info:` line, or nothing. The maintainer decided on 2027-01-02 that the newer information replaces the older one with a warning, if there is a way to tell which is newer (rec-486 in the ledger).

There is a way: `created` in the creation information of the file. SPDX 2.3 requires it for a document, and each of 6,251 real SPDX 2.3 files had it. It is the date of the SBOM and not of the file.

These details were not in the question to the maintainer:

- With equal or unreadable dates, `merge` reports a disagreement. To take the later input would be a guess.
- `merge` compares the files of each package after it has read all inputs, so the order of the inputs has no effect. A first version compared each input with the output so far. There, an older file could win among three inputs, and a file that two packages share changed for both.
- The link from the package to the older file goes, and the file element too when nothing else refers to it. To change only the checksum would leave licenses and weak hashes of other content on the newer file.
- A `resolve` entry for `hashes` decides before the date does.
- Checksums of the package itself still give a disagreement. The decision was about the distribution file.
- Two inputs with one namespace can give one IRI to both files. `merge` then joins them as one element, and the checksums are a disagreement as before.
- When one input has the checksum on the package and the other one on the file, `merge` does not compare them.

## B94. Contradicting values in properties with several values

SPDX 3 allows several values of `supportLevel`, `ai_metric`, and `ai_hyperparameter`, so `merge` kept all of them. The output could state `support` and `endOfSupport` for one component. The maintainer chose option A on 2027-01-02 (rec-488 in the ledger).

- **A. The newer SBOM decides, with a warning, as in B93 (adopted).** Equal dates give a disagreement. `noAssertion` gives way to another value.
- B. Always a disagreement.
- C. Do nothing.

These details were not in the question to the maintainer:

- The newest input decides about all values of the field, so it can also withdraw a value. Values that one input states together do not contradict each other. SPDX 3.0.1 defines `deployed` as an addition to `support`.
- With equal dates, more values of the same kind are more detail and not a disagreement, as `support` beside `support` and `deployed`.
- For the AI fields, only values of one key are compared.
- `software_contentIdentifier` still keeps both values. It identifies content, as a hash does, and was not in the question.
- None of ten real SPDX 3 files had one of these fields, so only made examples tested the rule.

## B95. The newer input when the dates do not decide

B93 and B94 gave a disagreement when two inputs had equal dates. The usage of `merge` then became `OLD NEW...`, so the order also says which input is newer. The maintainer chose option A on 2027-01-02 (rec-491 in the ledger).

- **A. With equal or absent dates, the later input counts as the newer one, with a warning that the order decided (adopted).** Different dates decide as before.
- B. Ignore the dates and always take the later input.
- C. Do nothing. Equal dates stay a disagreement.

When one of more than two inputs has no date, the order alone decides about that value. A mix of dates and order could otherwise have no newest input: the first is newer than the second by date, the second newer than the third by order, and the third newer than the first by order.

## B96. What an input says about itself after a merge

B72 gives the merged document one `software_Sbom`. The output had the `software_sbomType`, the annotations, and the external identifiers of every input document on it, so a review of one input became a review of the whole output. In a merge of the SBOMs of cdxgen and Syft for axios 1.23.0, 1,072 packages were in an SBOM of the type `source`, and only cdxgen had stated this.

The question to the maintainer (rec-494 in the ledger) had three options: one `software_Sbom` for each input, leaving the statements out with a warning, or nothing. The maintainer decided on 2027-01-02 that the output has one `software_Sbom`, made by bomsmith, and that the design for the statements of the inputs follows from this.

- A statement that every input SBOM makes stays on the new document or `software_Sbom`.
- bomsmith quotes every other one in an annotation on the new `software_Sbom`, one for each input. The author of the annotation is bomsmith, because the author of the quoted statement did not speak about the merged SBOM. The quote has every property of the statement as JSON, so nothing is lost and a text with several lines cannot look like another statement.
- What refers to a quoted statement is quoted too. A `software_Sbom` that is not a root of its document stays, because it describes only a part of the input.
- The annotation names the input by its name, identifier, and date, and not by its file, because a path can be private and makes the output depend on the computer.
- Relationships of the types `describes` and `contains` stay. The output still describes and contains their targets.
- A merge of only VEX documents keeps its rules. Its document needs `externalRef` for the origin of each input.

`software_sbomType` can have several values in SPDX 3.0.1, so all types of all inputs on the output would also conform. This was not chosen, because an input without a type would then get one.

## B97. Rule packs for commercial SCA products

A commercial product skips a component that does not meet its conditions, often without a message. The SBOM is valid, so `validate` finds nothing. The maintainer chose option A on 2027-01-02 (rec-498 in the ledger), with Black Duck, Mend, GitLab, Checkmarx, and Snyk first.

- **A. A rule pack for each product (adopted).** The conversion does not change. A pack cannot examine the format or the size of the file.
- B. An external file with the conditions, which `validate` applies to the original file.
- C. A conversion that rewrites values for the product. This contradicts B35.
- D. Do nothing.

Two shapes of A were compared.

- **Each pack has its own rules and its own set of Package URL types (adopted).** The conditions of the products differ in what they read without a Package URL, and one product can change alone.
- One shared shape with the set as a parameter. `set.contains` takes only a literal name, and the messages would not name the product.

Without the new host function `purl.type`, each rule needs a pattern with every type, which repeats the grammar of `purl.valid`.

- A violation means that the documentation says that the product skips or does not identify the component. A warning means that the result depends on a setting or a format, or is not documented.
- The documentation of Black Duck names only `externalIdentifier` as the place of a Package URL in SPDX 3. Which place bomsmith writes is a question of its own (rec-501).
- The only root of an SBOM is the product itself, so the rules about components do not apply to it. With several roots, they apply to each one. A CycloneDX document without `metadata.component` and with one component therefore gives no result, because the conversion makes this component the root.
- After the conversion, the type name of a Black Duck identifier is lost, and its UUID stays. A component with such a UUID and no usable Package URL gives a warning.
- The documentation of Black Duck does not say how it treats a withdrawn or amended VEX statement, so these do not count in `VexConflict`. Two `security_Vulnerability` elements with one identifier count as one vulnerability.
- A pattern of a query starts with a value that is known, or with a class. The engine reads every element for a pattern without one, which made the rules quadratic.
- The conversion does not keep that a component was inside another one. A component of the type `file` becomes a `software_File`, which the packs do not read.
- No product was available for a test.

## B98. A Package URL in two places of SPDX 3

The documentation of Black Duck names `externalIdentifier` as the place of a Package URL in SPDX 3, and the conversion writes a single one only to `software_packageUrl`. The maintainer chose option B on 2027-01-02 (rec-501 in the ledger).

- A. Always write both.
- **B. Write both with an option of `convert`, and keep the default (adopted).** The option is `--repeat-purl`.
- C. Do nothing.

The option adds to the converted graph, so it is one step for SPDX 2.3 and CycloneDX. The conversions back to SPDX 2.3 and CycloneDX read two equal values as one. They count an `externalIdentifier` that only repeats `software_packageUrl` as `other-form`, which is no loss. The order of an array can differ, because it is not kept (`docs/loss-list.md`). A package with several Package URLs already has them in `externalIdentifier` and does not change. Nobody tested Black Duck with either form.

## B99. Unknown values of SPDX 3, and a version in only one input

`merge` promised that an absent value does not disagree, and stopped on the SPDX 3 forms of an unknown value and on one IRI with a version in only one input. The maintainer chose option A on 2027-01-02 (rec-503 in the ledger).

- **A. Correct both (adopted).**
- B. Correct only the unknown values. One IRI with a version in only one input still exits with 2.
- C. Do nothing.

`is_unknown` in `merge.rs` decides for a field with one value, for a field with several values, and for the comparison of two elements with one IRI. An unknown value stays when no input has a known one. An unknown `to` still disagrees with a known one in two relationships with one IRI, because `completeness` can say that the unknown list is complete.

Two components with different IRIs, one name, and one version were also one when both suppliers were unknown. `merge` now leaves them apart, and `diff` and `drift` do not change.

A supplier agent with the name `NOASSERTION` is still a known value when another input names the supplier. No SBOM at hand has one.

The version of a Package URL counts as a version, with the epoch in either notation. A component can state its version in two notations, such as `v1.0` and `pkg:github/o/app@1.0`. One equal notation is enough.

`pkg:npm/app` and `pkg:npm/app@1` still disagree. A rule that took the one with the version let a contradicting version of a third input pass, so it was removed.

A license relationship with one IRI still stops when the later input has `NoAssertionLicense` and the earlier one a license. The other order gives the license.

One IRI with the version 1 in one input and `pkg:npm/app@2` in the other still exits with 2, unless a later rule pairs the two components, such as an equal hash. That rule did not compare the two versions before either. An SBOM that uses one IRI for two versions and leaves one of them out gives one component, which is the risk of option A.

## B100. Order of licenses, and a relationship whose ends become one

`merge` paired the license relationships of a component by position, and wrote a relationship from a component to itself when it joined both ends. The maintainer chose option A on 2027-01-02 (rec-504 in the ledger).

- **A. Correct both (adopted).**
- B. Correct only the licenses.
- C. Do nothing.

`pair_by_content` pairs by IRI, content, and license, in this order, with the license values that `diff` compares. The position still decides when the two inputs group the licenses differently, such as one relationship with two licenses and two relationships with one. A component with one relationship in each input needs no such search.

Three limits stay. A component with one relationship in each input joins them, so a comment on `NOASSERTION` can disagree with a comment on `MIT`. When two relationships have one license and say different things, such as a comment in one and the completeness in the other, the first match can disagree although another match would not. When two inputs use one identifier for two relationships, and the targets of one of them leave, `merge` no longer stops.

When a relationship leaves the output, nothing in a later input can refer to it either. `Merger` therefore keeps the identifiers in `removed`. This also covers a license relationship that loses against another one.

`remove_joined_targets` compares the two ends before it renames them. A relationship of an input to itself therefore stays without a record of such relationships. The alternative, a pass over the output, would need this record. The real SBOMs of axios and ripgrep have such relationships.

## B101. Files that `merge` joins, and files that it reports

`merge` joined files by name and SHA-256 alone. `./LICENSE` of two packages became one file, with the copyright text of one of them, or the merge stopped when both had a text. A file or a vulnerability that stayed twice had no message. Decided by the maintainer on 2027-01-02.

- **A. Correct both (adopted).**
- B. Add only the message.
- C. Do nothing.

`pair_in_same_container` runs after every rule for packages. Its key has the container, the name, and the hash, and it runs again until it finds no new pair, because a file contains snippets and can contain files. The alternative, a check of the container after the pairing, fails when one input has the file in two packages. The order then decides which file pairs, and the check can only reject that pair.

Syft states the container of a file in SPDX 2.3 and not in CycloneDX. An absent container contradicts nothing, so such a file joins when each input has one candidate. Without this rule, 22 files of `cli` in two SBOMs of one scan stayed twice. With several candidates, the report has all of them.

The root of a Syft scan has no Package URL and no version, so the roots of two scans do not join. Their files stay apart too: 18 files of `cli` in two versions.

SHA-1 still joins no files, because two contents can have one SHA-1. Two Android images from `ci.android.com` have 3,865 names with one SHA-1 in both. Of these, 1,949 are in no component, and the report has them. The others are in `PRODUCT` packages with different versions, and the report does not have them.

The document and its `software_Sbom` are not containers, because each input has its own, and `merge` replaces both with one. An IRI that a later input defines for another package means that package.

An input can have one package several times. The rules for packages then pair the copies by their order. When the order differs, equal files of the copies stay apart. To pair the copies by their files is a change of the rules for packages and not part of this decision.

Two files that contain each other join no files of another input, because each of them waits for the other. The pairing also repeats for each level of files in files: a chain of 5,000 files takes 34 s. No real SBOM has either of them.

## B102. The CycloneDX type of a package without a purpose

The conversion writes `application` for a package without a purpose, as the description of `type` in the [schema of CycloneDX 1.6.1](https://raw.githubusercontent.com/CycloneDX/specification/1.6.1/schema/bom-1.6.schema.json) says. Mend reads only `library` and `framework`, and GitLab skips `application` too, according to their documentation. The maintainer chose option A on 2027-01-02 (rec-506 in the ledger).

- **A. Write `library` with an option of `convert`, and keep the default (adopted).** The option is `--assume-library`.
- B. Always write `library`.
- C. Do nothing.

The option applies to a `software_Package` that has a `software_packageUrl`, no `software_primaryPurpose`, and no `software_additionalPurpose`. It does not apply to the package in `metadata.component`. Syft wrote six real projects both as SPDX 2.3, which has no purpose for these packages, and as CycloneDX. Of the 1,260 packages that meet the conditions, its CycloneDX files have `library` for 1,259. The other one is the interpreter `python` of a container image, an `application`. Without the condition of the Package URL, the option would also write `library` for six launchers that Syft calls `application`. Nobody tested Mend or GitLab.

## B103. `documentDescribes` or a `DESCRIBES` relationship

SPDX 2.3 JSON has two forms for what a document describes. The conversion to SPDX 2.3 wrote only `documentDescribes`, and FOSSA documents only the relationship. The maintainer first chose to write both, asked why the relationship alone is not enough, and then chose option D on 2027-01-02 (rec-508 in the ledger).

- A. Write both.
- B. Write both with an option.
- C. Do nothing.
- **D. Write only the `DESCRIBES` relationship (adopted).**

The [schema of SPDX 2.3.1](https://github.com/spdx/spdx-spec/blob/v2.3.1/schemas/spdx-schema.json) marks `documentDescribes` as deprecated, because it repeats the relationship. The [schema of SPDX 2.3](https://github.com/spdx/spdx-spec/blob/v2.3/schemas/spdx-schema.json) does not. The Python library of SPDX reads the field and does not write it. Of 3,024 real SPDX 2.3 files, 3,023 have the relationship and 2 have the field.

Mend documents that it reads `documentDescribes` and treats every package as a direct dependency when the field is absent. Nobody tested the products. An option that writes the field can follow when a user needs the hierarchy in Mend.

Two shapes were compared. The converter adds the relationships to the document, so JSON and tag-value get the same content. The other shape, a rule in the JSON writer, would also rewrite documents that no conversion made. The conversion from SPDX 2.3 treats the field like `hasFiles`: each member is `relationship-source`.

## B104. The identifiers of Black Duck in SPDX 3

Black Duck uses its own identifiers before the Package URL to find a component, according to its [field mapping](https://docs.blackduck.com/r/blackduck/2026.11/black-duck-documentation/sbom-import-field-mapping.html). SPDX 2.3 has their names in `referenceType`, and `ExternalRefType` of SPDX 3.0.1 has no such value. The conversion wrote `other` and lost the name. The maintainer chose option A on 2027-01-02 (rec-510 in the ledger).

- **A. Write the name to the `comment` of the `ExternalRef`, read it in the conversion to SPDX 2.3, and write the properties of Black Duck in CycloneDX (adopted).**
- B. Only the round trip of SPDX 2.3.
- C. Do nothing.

The rule applies to every type that the mapping table does not have. The type is the first line of the comment, because a type has no white space and most comments have several words. A separator on one line would read `Note: see x` as the type `Note`. The cost is a comment of one word: of 12,225 real files, the CycloneDX files have 15 such comments on a reference of the type `other`, all `support` or `privacyPolicy`, and these become the type in SPDX 2.3.

CycloneDX has no type `npm`, so such a reference becomes `other` there. When its comment is one word, that word is the type after the conversion from this CycloneDX file to SPDX 2.3.

The entry in `externalReferences` stays beside the property, so that a file that goes through CycloneDX gives the types back in SPDX 2.3. The properties of a CycloneDX input stay in the extension of SPDX 3, and the conversion to SPDX 2.3 does not read them.

The field mapping names `ExternalRef` for SPDX 3 and links to `ExternalIdentifier`. No exported SPDX 3 file is public, and nobody tested the product (rec-514). The public SPDX Java library writes an unknown type as `other` too and drops the name.

## B105. An edit of the output that `restore` cannot give back

A person can edit the output of a conversion before `restore`. An edit that the input format has no place for, such as `supportLevel` toward SPDX 2.3, disappeared, and the report had `givesInputBack: true`. The maintainer chose option A on 2027-01-02 (rec-507 in the ledger).

- **A. Print a `warning:` line and list the values in the report (adopted).**
- B. Only document it.
- C. Do nothing.

`restore` converts the restored document again and compares the result with the edited output, as the loss list does for a conversion. This needs no second list of what each format can hold.

- The loss list does not record the options of the conversion, so `restore` tries each one that changes an output. Two options exist for an SPDX 3 output and two for a CycloneDX output.
- A derived identifier ends with 8 or 16 hexadecimal digits. It changes with the values that it comes from, so its change is not reported. An element that a person named in this form, and renamed, is not reported either.
- The name of a component with no `bom-ref` comes from its position, and the restoration changes the order. Pairing by identifier then compared two different components, so `restore` also pairs these elements by content and takes the result with the fewest differences.
- The list has both sides of each difference. A list of only the values of the edited output did not show a value that the person removed and the loss list brought back.
- Of 1,169 restorations of real and test files whose bytes changed and whose content did not, 6 report values, all for test files with several `fileTypes` or CPE names. Of 239 CycloneDX documents of the tests, random ones do too, because several of their components have the same name and no `bom-ref`. None of 76 real CycloneDX files has a component with no `bom-ref`.
- Of 1,078 random edits, 5 left the restored document unchanged and were not reported. All 5 changed `element` of a document, which the list leaves out.
- The second conversion costs time only for an edited output: 20,000 packages took 9.9 s instead of 2.7 s in the worst case of one run.

## B106. The SPDX 2.3 type of a dependency with a scope

SPDX 2.3 has a type for a dependency with a scope only from the dependency to its user, such as `RUNTIME_DEPENDENCY_OF`. The documentation of Checkmarx names `DESCRIBES` and `DEPENDS_ON`, and the one of Mend says that only top-down types are supported. The code of GitHub's SPDX submission action reads `DEPENDS_ON` and ignores `DEPENDENCY_OF`. FOSSA lists both directions. The maintainer decided on 2027-01-02 (rec-530 in the ledger).

- **Write `DEPENDS_ON`, and keep the type of the scope with an option (adopted).** The option is `--keep-dependency-scope`.
- Write `DEPENDS_ON` with an option.
- Write both relationships with an option. A reader can count the dependency twice.
- Do nothing.

[SPDX 2.3.1](https://spdx.github.io/spdx-spec/v2.3/relationships-between-SPDX-elements/) defines `DEPENDS_ON` for a package that needs the other one to build and run, so the output stays true for the scopes `build` and `runtime`. For `development` and `test`, a reader cannot tell the dependency from one that ships. The report therefore has the scope as a loss.

- The rule covers only `dependsOn`. `usesTool` with a scope has no type without one.
- A retreated entry with a scope follows the rule too. A retreated `DEPENDENCY_OF` stays as it is, because it loses nothing.
- `restore` treats a `LifecycleScopedRelationship` and a `Relationship` as one type when somebody changed the output. Otherwise a removed dependency comes back. After such a change, the scopes of the other dependencies stay lost.
- The round trips in `examples/` use the option, because they show a conversion that loses nothing.
- The conversion from SPDX 2.3 does not change. Its loss list compares with the form that keeps the scope, so the scope is no loss there.
- Of 6,231 real SPDX 2.3 files, 1,556 have `RUNTIME_DEPENDENCY_OF`, 637 `BUILD_DEPENDENCY_OF`, and 2 `DEV_DEPENDENCY_OF`. In a sample of 63 files with `RUNTIME_DEPENDENCY_OF`, the conversion to SPDX 3 and back lost nothing in 62 before this decision. It now loses the scope in all 63, so `--fail-on-loss` exits with 3. `restore` gives the SPDX 3 file back in all 63.
- Nobody tested the products.
