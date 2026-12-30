# bomsmith specification

- Version: 0.2 (before implementation).
- Status: the requirements are fixed. Open items, with provisional answers, are in [open-questions.md](open-questions.md).
- Change in 0.2: the rule language for conformance checks changed from the private language VRON to W3C SHACL. The memory requirement was relaxed from "constant memory" to "read by streaming" ([ADR 0001](adr/0001-shacl.md)).
- Addendum of 2026-11-04: OpenVEX 0.2.0 and CSAF 2.0 were added to the formats in section 2 (user approval, open-questions B23 and B24, [ADR 0007](adr/0007-openvex.md) and [ADR 0008](adr/0008-csaf-vex.md)).
- Addendum of 2026-12-30: `vex` was added to the functions in section 2, with section 9.1 (B78).

## 1. Overview and purpose

bomsmith puts conversion among SPDX 2.3, SPDX 3.0.1, and CycloneDX, validation, and conformance checking into one Rust CLI and library. The existing spdx/tools-java has missing implementation and missing features, and it is hard to use on an SBOM at GB scale. For example, a conversion from SPDX 2 to SPDX 3 has been reported to fail SHACL validation ([tools-java #290](https://github.com/spdx/tools-java/issues/290)).

Conformance criteria are not built into the tool. A criterion is supplied from outside as a rule pack written in W3C SHACL (Shapes Constraint Language). The official SPDX 3.0.1 model (`spdx-model.ttl`) is itself written as SHACL shapes, so structural validation and the conformance check use the same mechanism. bomsmith ships the CISA, BSI, and NTIA reference packs. Each organization extends them and maintains its own additions.

## 2. Scope

The initial release covers the formats in the table below and the functions in the second table. Input and output are limited to JSON-family serializations and to SPDX 2.3 tag-value.

| Format | Version | Serialization |
| --- | --- | --- |
| SPDX | 2.3 | JSON, tag-value |
| SPDX | 3.0.1 | JSON-LD |
| CycloneDX | 1.6 or later | JSON |
| OpenVEX | 0.2.0 | JSON (VEX statements only. Not an SBOM.) |
| CSAF | 2.0 | JSON (the VEX profile only, with `document.category` `csaf_vex`. Not an SBOM.) |

| Function | What it does |
| --- | --- |
| convert | Convert among the formats above |
| validate | Check schema conformance and semantic consistency |
| check | Check conformance with a SHACL rule pack |
| merge | Combine several SBOMs |
| diff | A semantic diff across versions or across formats |
| query | Extract and filter a subgraph. `slice` is its first part. |
| normalize | Canonicalize with a deterministic order and a hash |
| drift | Compare an SBOM with an approved one, and fail on a change that a policy does not allow |
| vex | Check, convert, extract, merge, and compare VEX statements, and find the stale ones (section 9.1) |
| notice | Write the licenses and copyright texts of the components into one file |
| sign, verify | Sign a file in a separate file, and check such a signature |

Out of scope: serializations other than JSON, such as XML and protobuf. Input and output of RDF serializations other than JSON-LD, such as Turtle and RDF/XML (writing a rule pack is the exception). Comparing an artifact with the real object. Online lookup, such as checking that a PURL exists. Looking up vulnerabilities. Scanning source code for licenses. Signing without a key, which needs an online service.

## 3. Architecture

Split the Cargo workspace into one crate per function. The CLI is a thin layer that combines them. Libraries do not prompt. Only the CLI holds a prompt. An upper layer depends only on a lower layer.

```
cli (bomsmith)            interactive prompt (a Resolver implementation) and configuration TOML
  ├─ convert / validate / check / ops / report
  ├─ shacl                embed the SHACL engine, host functions, derived edges, and pack loading
  ├─ resolve              loss and conflict patterns, and policy
  ├─ fmt-spdx2 / fmt-spdx3 / fmt-cdx / fmt-openvex / fmt-csaf
  ├─ store                RDF graph storage, an index of original positions, and a cache
  └─ model                SPDX 3.0.1 hub types, ids, and Diagnostic
```

Processing has two phases. The input is parsed once. Each function runs on the same abstraction, an RDF graph.

1. Ingest. `fmt-*` reads the input as a stream and turns it into a sequence of per-element events. Each element is converted to a hub type and written into `store` as SPDX 3.0.1 RDF. At the same time, the index records the position in the original file (a JSON Pointer, and a line and column) for each element and for its nested nodes, including blank nodes. Loss patterns and diagnostics are collected here.
2. Process and write. The output of validate, check, query, and convert is read from the graph in `store`. Output uses a deterministic order.

## 4. Internal model

The internal model uses SPDX 3.0.1 as the hub. The hub is an RDF graph written in the SPDX 3.0.1 vocabulary ([ADR 0003](adr/0003-rdf-hub.md)). The version is fixed at 3.0.1. The official JSON-LD context and the official model are shipped in the tree.

- Profiles covered: Core, Software, Security, Licensing, Build, AI, and Dataset.
- CycloneDX-only concepts: design an extension area from the start as the place to park services, formulation, compositions, and similar concepts (open-questions B2).
- Ids: keep the original SPDXRef, the SPDX 3 IRI, and the bom-ref, and record them as external identifiers. Generate an id from the namespace and a hash of the contents only when it cannot be kept.
- Identity key: prefer a PURL. Otherwise use name plus version. When that still collides (a Yocto `-dev` or `-dbg` subpackage, or a different architecture), tell the components apart with a composite key that adds package type, architecture, and supplier.

## 5. Input

Read input that violates the specification as far as possible, and return the violations as diagnostics. SBOMs that real tools emit are often broken, and a strict rejection is not usable.

- Several files. Resolve SPDX 3 `externalMap` and SPDX 2 `externalDocumentRefs` together by passing a directory or a manifest. The intended use is to pass the whole of a Yocto deploy directory.
- SPDX 2.3 tag-value. Read it as a sequence of per-element events, the same way as JSON.
- Input source. The input is read once, as a stream, so stdin is accepted.

## 6. Conversion

Conversion always goes through SPDX 3.0.1. There is no direct path between SPDX 2.3 and CycloneDX. Each format needs only two mappings, one in each direction, against the hub. Loss is judged in one place.

A place where conversion drops information is catalogued as a loss pattern. The resolution is chosen per pattern, not per element.

1. During ingest, collect the loss patterns that occurred.
2. A pattern defined in the policy file follows that definition.
3. If an undefined pattern remains and a TTY is present, ask with a prompt, one pattern at a time, and save the answer in the policy file.
4. If there is no TTY (CI), fail, and write the list of unresolved patterns and a policy template.
5. When every pattern is resolved, generate the output from the stored graph.

An attribute conflict during merge uses the same mechanism (a pattern catalog, a policy, a dialogue, and a failure when there is no dialogue). The library does not prompt. It depends only on the `Resolver` trait. The CLI injects the implementation that prompts.

## 7. Validation

Validation has two stages, schema conformance and semantic consistency.

- Schema conformance. Check conformance to the official JSON Schema. The SPDX 3.0.1 conformance conditions are two stages: structural validation by JSON Schema, and semantic validation by an OWL ontology that includes SHACL constraints ([SPDX 3.0.1 Model and serializations](https://spdx.github.io/spdx-spec/v3.0.1/serializations/)).
- SHACL constraints. Evaluate the SHACL shapes in the official model `spdx-model.ttl` with the embedded SHACL engine, as they are. Do not port them. Ship the model file at the version used by the build. Tests compare the results with pyshacl.
- Semantic consistency. Check that a reference target exists, that a license expression and a PURL or CPE are syntactically valid, and that ids are not duplicated. Write these checks as SHACL shapes that use host functions, in the shipped pack `packs/core/`.

## 8. Conformance check

A conformance check evaluates a rule pack written in SHACL against the graph in `store`, using the embedded SHACL engine. The scope is SHACL Core and SHACL-SPARQL (constraints and constraint components written in SPARQL).

- Pack layout. A pack is one directory. It holds Turtle files that contain the SHACL shapes, and the pack configuration `pack.toml`. `pack.toml` records the pack id and version, the parent pack, overrides, sets, the pass condition, and the host functions used. The format is `docs/formats.md`.
- Rule id. The IRI of a SHACL shape (`sh:NodeShape`) is the rule id. A reference to a clause is written as an annotation such as `rdfs:seeAlso`.
- Host functions. A check that cannot be written in SPARQL, such as purl validity or parsing a license expression, is provided by bomsmith as a SPARQL extension function. A pack wraps it in a SHACL constraint component (`sh:ConstraintComponent`) and uses it as a named check. Host functions are declared as either a pure computation or an external access. The initial release provides only pure computation. Online lookup is out of scope in section 2. When an external-access function is added, it is off by default, and the pack shows the external-access functions it uses in a list.
- Derived edges. An SPDX 3 relationship is an independent node (`Relationship`), so a SPARQL path expression cannot restrict the relationship kind. Before evaluation, bomsmith expands each relationship into a direct edge per kind (for example, a predicate that means `dependsOn`).
- Reference packs. Ship the CISA, BSI, and NTIA packs. A pack's version follows the revision of the standard it corresponds to, and it is managed separately from the tool. A message does not copy the text of the standard. It keeps a clause number and a summary.
- An organization's extension. Extend a reference pack and declare overrides. Composition is a chain of single inheritance. A rule can be disabled with `sh:deactivated`. Changing a severity, or replacing a set, is not an override that can be done by adding SHACL triples, so write it in `pack.toml` and replace it at load time.
- Using packs together. Apply independent packs side by side at run time (for example `--pack bsi-acme --pack cisa-acme`). Results and the pass or fail verdict are reported independently per pack.
- Severity and the pass condition. Treat the SHACL severities `sh:Violation`, `sh:Warning`, and `sh:Info` as error, warning, and info. Do not use SHACL `sh:conforms`, because it does not distinguish severity. Write the pass condition in `pack.toml`, and reflect it in the exit code.
- Exclusions. Allow the project configuration to list simple exclusions, each a pair of a rule id and an element.
- Standard sets. Ship a build-time version of sets such as the SPDX license list, and allow a file path to replace it with a newer version.
- Checking a pack. At load time, check that every class IRI and property IRI the pack refers to exists in the official model, that the SPARQL is syntactically valid, and that a severity is attached to a property shape. A severity attached to a node shape does not apply to the property shapes under it.

## 9. merge, diff, query, and normalization

All four functions run on a graph that has already been ingested. For now they share one crate. Split them when a split is needed.

- merge. Judge that two components are the same by the identity key. Resolve an attribute conflict with the same mechanism as a conversion loss. The intended replacement is spdx3merge.
- diff. Match elements by the identity key, and report a semantic difference across versions or across formats.
- query. Cut out a subgraph with SPARQL, and filter it. Host functions and derived edges are available.
- normalize. Write output with a deterministic order and a hash, so the same input always produces the same bytes.

### 9.1. vex

The commands under `bomsmith vex` work on VEX statements. The input is OpenVEX, CSAF, CycloneDX, or SPDX 3, and bomsmith finds the format from the content. Every input becomes an SPDX 3 graph with the mappings of `mapping/`, and every command works on that graph. [vex.md](vex.md) has the arguments and the rules.

- vex validate. Check a file against the official JSON Schema of its format, and nothing else.
- vex to-spdx3. Make an SPDX 3 document from a VEX document. It has no `software_Sbom`, and it says that it is no SBOM.
- vex extract. Write the VEX statements of an SBOM as OpenVEX or CSAF, and write the SBOM without its security elements.
- vex merge. Combine VEX documents. When two authors disagree, a policy decides, and without one the command fails.
- vex diff. Compare the status, the reason, the texts, and the action of each statement.
- vex drift. Compare VEX statements with the SBOM that they are about, and fail when a statement is stale, which means that a change of the SBOM or a finding of a scanner puts it in doubt.

CSAF needs values that no SBOM has, such as the category of the publisher. They come from options of the command. When one is absent and there is a terminal, the CLI asks for it. Without a terminal, the command fails and lists every absent option. The libraries do not prompt, as in section 3.

Reachability analysis, notifications, and the search for vulnerabilities stay out of scope. A scanner gives its findings to `vex drift` as CycloneDX, SPDX 3, or OpenVEX.

## 10. Output and reports

Inspection results are written in two forms, SARIF and a JSON format of bomsmith's own. Every crate emits the shared `Diagnostic` type. Only the `report` crate converts that type into a report format.

- SARIF. Used for integration with systems such as GitHub Code Scanning.
- bomsmith JSON. Includes the rule id, the position of the subject, and the severity.
- Position. Carry a line and column in addition to a JSON Pointer. The pair can be placed directly in a SARIF region. A SHACL validation result returns the IRI or the blank node of the focus node, so the position index kept at ingest maps it back to the position in the original file.

## 11. Performance and resources

Read input as a stream. Do not put the whole file in a buffer or a DOM. An implementation that reads the whole file at once tends to exit abnormally from lack of memory on a GB-scale input. The ingested graph may use memory. Making memory use independent of the input size is not a requirement. The target is to process a 1 GB SBOM within a few minutes.

- Graph storage. Choose the graph store together with the choice of SHACL engine (open-questions B5 and B13).
- Temporary files. When data is placed on disk, a temporary file must not remain after an abnormal exit.
- Cache. An ingested graph may be stored under `$XDG_CACHE_HOME` and reused. The key is the triple of a hash of the input contents (for several files, a hash of the whole manifest), the tool version, and the store-format version. Use a cache only on the machine that created it.

## 12. Operation and distribution

The supported environment is Linux x86_64 only. Treat WSL2 as Linux.

| Item | Decision |
| --- | --- |
| What is shipped | A CLI and a library. The CLI is a thin wrapper over the library. |
| Configuration | TOML project configuration kept in the repository. A CLI argument can override it. |
| Distribution | A Linux x86_64 (glibc) binary (GitHub Releases), cargo install, and a container image. A musl static binary was dropped from the requirements by the maintainer's decision (open-questions B22). |
| Publication on crates.io | All crates (open-questions B44): `bomsmith-model`, `bomsmith-fmt-*`, `bomsmith-convert`, `bomsmith-check`, `bomsmith-validate`, `bomsmith-compare`, `bomsmith-vex`, and the CLI. The interface of `bomsmith-convert`, `bomsmith-check`, `bomsmith-validate`, `bomsmith-compare`, and `bomsmith-vex` can change in any version, and their descriptions say so. |
| License | Apache-2.0 (open-questions B45). The SPDX 3.0.1 model and its context are under Community-Spec-1.0. The files generated from the model and the files with tables of "Using SPDX" are under Apache-2.0 and Community-Spec-1.0. Three test inputs with values from the OpenVEX specification are under Apache-2.0 and CC0-1.0. `REUSE.toml` gives the license of each file. |
| Dependencies | A dependency on a C library is allowed. An optional function is split off by a feature. |

## 13. Quality assurance

Correctness is assured by the following three criteria.

- Round trip on official samples. The pass condition is that there is no difference other than a declared loss. Use the loss-pattern catalog as the test expectation, so the conversion specification and the tests are managed in one place.
- Difference from existing tools. Compare results with tools-java, cyclonedx-cli, spdx3-validate, and pyshacl.
- Real Yocto data. Use a real image SBOM as a regression test.

Putting a benchmark on GB-scale synthetic data, and a measurement of processing time and peak memory, into CI is recommended (open-questions B7). Peak memory is a record used to find a regression. It is not a maximum-memory requirement.
