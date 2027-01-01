# The Rust implementation

bomsmith is a set of Rust crates with one program. This document gives their structure, the tests behind each property of the code, and the speed. The first definition of these properties was an early model in Lean 4, which is archived on the branch `lean-model`. B41 of [open-questions.md](open-questions.md) is the decision to use Rust, and J54 to J57, J65, and J69 to J71 are the judgments behind this document.

## How the results stay the same

The Rust code was written from the early model, and the model gets no more commits.

- Until the end of R6, a comparison ran `oracle`, the binary of the model, and `bomsmith` on the test inputs and on generated documents. The last run had 24,939 pairs of results. 18 runs of the model did not finish in the time limit. 237 pairs differed. J60, J61, J64, J66, J67, and J68 of `docs/development/open-questions.md` explain them, except for two pairs from a loss list and an output that was changed at random. In one, the text of a detail differs. In the other, two packages with the same content exchange their Package URLs.
- `tests/expected-results.tsv` holds the results of `bomsmith` after that comparison. `scripts/expected_results.py` runs every command on the test inputs and on generated documents, and compares the exit code and a hash of the written bytes with that file (J70). `scripts/damage.py` changes some of the generated documents at random, so that they also hold values that no program writes on purpose.
- A change of the output on purpose needs `scripts/expected_results.py --write`. The commit says which results change and why.

The environment variable `BOMSMITH` names the binary that a test suite in `scripts/` runs. Without it, a suite runs `target/release/bomsmith`.

## Data

The data has one form for each stage, and each form has one owner.

| Type | Holds | Owner |
| --- | --- | --- |
| `Json` | A JSON value. Numbers are exact, and the keys of an object are in the order of their code points. | `bomsmith-model` |
| `Graph` | The nodes of an SPDX 3 document. Each node has its set of properties, each with an IRI and a `Term`. | `bomsmith-model` |
| `Term` | An IRI, a blank node, or a literal with its datatype | `bomsmith-model` |
| `document::Document` | An SPDX 2.3 document, from JSON or from tag-value | `bomsmith-fmt-spdx2` |
| `Document` | A CycloneDX 1.6 document | `bomsmith-fmt-cdx` |
| `Conversion` | The graph, the losses with their places, and the places that gave each other node | `bomsmith-convert`, module `spdx2_to_spdx3` |
| `LossList` | The content of a loss list file | `bomsmith-convert`, module `loss_list` |

`spdx3_rs::Document` occurs only in the crate `bomsmith-fmt-spdx3`, which turns it into a `Graph`. The module `json` reads each SPDX 3 input first. It applies the limits, finds the lone surrogates and the parts that the reader does not use, and keeps the input for the loss list. `spdx3-rs` accepts some input that the model refuses, such as `1e64` or 101 items under `@type`, and it does not tell where a lone surrogate was. An SPDX 3 input is therefore parsed twice, and `convert spdx3` and `convert spdx3-to-cdx` read it once more for the report.

## Crates and modules

Each function has one crate (J76). The binary `bomsmith` is in `bomsmith/`, and the other crates are in `crates/`. A crate uses only crates in the rows above it, and a module uses only modules in the rows above it. An item or a field is `pub` only when another crate needs it.

| Crate | Module | Task |
| --- | --- | --- |
| `bomsmith-model` | `small_map` | A map for a few entries, which `json` and `graph` use |
| | `json` | Reads JSON within the limits, and writes it. Computes the canonical text. |
| | `graph` | Holds triples |
| | `record` | Reads and writes a JSON object as a record with a fixed list of keys |
| | `vocabulary` | The IRIs of SPDX 3, by the short names of the context |
| | `n_triples` | Writes a graph as N-Triples |
| `bomsmith-fmt-spdx3` | | Reads SPDX 3 with `spdx3-rs`, applies the context, and writes JSON-LD |
| `bomsmith-fmt-spdx2` | `document`, `tag_value` | Read and write SPDX 2.3 |
| `bomsmith-fmt-cdx` | | Reads and writes CycloneDX. Its module `tables` has the tables of `docs/development/mapping/spdx3-cdx16.md`. |
| `bomsmith-convert` | `mapping` | The tables of `docs/development/mapping/spdx2-spdx3.md` |
| | `spdx2_to_spdx3` | The conversion from SPDX 2.3, the places that the reader leaves out, and the report |
| | `spdx3_to_spdx2` | The conversion to SPDX 2.3, its validity check, and the report |
| | `cdx_to_spdx3` | The conversion from CycloneDX |
| | `spdx3_to_cdx` | The conversion to CycloneDX, and the report. It uses `cdx_to_spdx3` to convert the output back, and the node index of `spdx3_to_spdx2`. |
| | `loss_list` | Compares two documents, writes the loss list, and restores |
| `bomsmith-validate` | | The official JSON Schemas, with the crate `jsonschema` (B59). |
| `bomsmith-check` | | The rule packs. `cargo run -p xtask -- gen-rust` writes `generated.rs` from `spec-sources`. |
| `bomsmith-compare` | `component`, `identity`, `inventory`, `diff`, `drift`, `merge`, `dependencies`, `vex`, `slice`, `notice` | Reads the components of an SBOM, finds the same component in two SBOMs, compares them (B70), applies a policy to the changes (B71), makes one SBOM of several (B72), finds VEX statements that disagree (B77), takes a part of an SBOM (B73), and writes the third-party notices (B74) |
| `bomsmith-vex` | `openvex`, `csaf`, `elements`, `source`, `extract`, `claims`, `policy`, `merge`, `diff`, `drift` | Reads OpenVEX and CSAF into an SPDX 3 graph that is no SBOM, writes the VEX statements of a graph as OpenVEX or CSAF, takes the security elements out of an SBOM, makes one VEX document of several, and compares claims with other documents and with SBOMs (B78, B79) |
| `bomsmith` | | The commands |

## Units of work

| Unit | Content | Checks at the end | State |
| --- | --- | --- | --- |
| R0 | An environment variable names the binary for every suite. The program that compares two binaries. A seeded generator of SPDX 2.3 documents. | The model equals itself, and a changed binary does not. | done |
| R1 | `json`, `graph`, `spdx3`. `read-jsonld`, and `jsonld-roundtrip --write` for each file. | `tests/spdx3-reader/cases.json` without the reported places, and the comparison of the written graphs | done |
| R2 | `spdx2-convert`, `convert json`, `convert tv`, `rules`, `tables` | The comparison, and random documents with odd values and random tag-value texts | done |
| R3 | `convert spdx3`, `rules-to-spdx2`, and the validity check of the SPDX 2.3 output | `test_convert_to_spdx2.py` without the loss lists, and the comparison with shuffled and damaged inputs | done |
| R4 | `cdx-json`, `cdx-tables`, `convert cdx`, `convert spdx3-to-cdx` | `test_cdx_json.py`, `test_cdx_tables.py`, `test_convert_cdx.py`, `test_convert_to_cdx.py`, and the comparison | done |
| R5 | `--loss-list`, `--fail-on-loss`, `--verify`, `--nt`, `restore`, `loss-list-schema` | `check_convert.sh`, `test_loss_list.py`, `test_loss_list_spec.py`, `test_limits.py`, `test_spdx3_reader.py`, and the comparison | done |
| R6 | `gen-rust` for the rule packs, and `check` | `test_check.py`, the comparison, and `compare_pyshacl.py` | done |
| R7 | The results become a file. CI, the pages, `CLAUDE.md`, `REUSE.toml`, and all scripts use `bomsmith`. `main` loses the Lean files. | `scripts/check.sh` on a checkout with no Lean | done |

The model has more commands, which test the model itself. The table says what takes their place.

| Command or script of the model | Now |
| --- | --- |
| `spdx2-tv-fuzz`, `convert-fuzz`, `to-spdx2-fuzz` | `expected_results.py` with generated documents |
| `to-spdx2-orders` | R14 of `check_to_spdx2.sh`, which converts copies of 15 inputs with other blank node labels and with reversed arrays. The model tried random graphs. |
| `roundtrip-fuzz`, `restore-fuzz` | `test_loss_list_spec.py`, which restores generated documents by the rules of the specification. `expected_results.py` records the undeclared losses of a generated document as a hash, so it reports a new one and does not refuse the present ones. |
| `roundtrip`, `compare-docs` | `--loss-list`, which compares the input and the reconverted document (J35). `test_round_trip.py` keeps the inputs that once lost a value with no declaration. |
| `spdx2-json`, `spdx2-tv` | `spdx2-convert` in the four combinations of the two forms |
| `project`, `decode`, `xtask diff-test` | Removed with the model of P0 |
| `check_approved_statements.py`, `gen_json_lemmas.py` | Removed, because they check and write Lean |

## Theorems and their evidence in Rust

Rust has no proofs. Each theorem of the model instead gives a property that a test of the Rust binary checks on the inputs at hand. The table names this property.

| Theorem | Property | Check in Rust | Unit |
| --- | --- | --- | --- |
| `readValue_correct` | The triples are exactly those that the node objects of the document state. | The recorded written graphs, with datatypes and blank nodes, for the reader cases and generated graphs. A unit test for the labels of blank nodes. | R1 |
| `decimalText_exact`, `loneSurrogateParts_eq_nil` | A number keeps its value. A lone surrogate is always reported. | `test_spdx3_reader.py` | R1, R5 |
| `Class.mem_all`, `Class.ofIri?_iri`, `Terms.P.all_known`, `registry_keys_nodup` | The tables have each class, each property, and each field once. | The recorded output of `tables` and `rules`. The compiler refuses a pattern that leaves out a field of `Document`, `CreationInfo`, `ExtractedLicensingInfo`, `Package`, `File`, or `Snippet`. | R2 |
| `Spdx2.Json.Doc.read_write`, `readLines_writeLines`, `lexLines_renderLines` | An SPDX 2.3 document that is written and read again is the same. | Round trip of the samples and of generated documents | R2 |
| `toSpdx3_sound`, `toSpdx3_complete` | Each triple comes from a rule, and each field gives a triple, a declared loss, or no information. | The recorded output and report. A new field of one of the records in the row of `Class.mem_all` does not compile without a rule. The smaller records, such as `Checksum` and `Relationship`, have only the comparison. | R2 |
| `actorIri_unique`, `actorTables_id`, `actor_iri` | Two different actors have two IRIs. | The recorded output on inputs with collisions | R2 |
| `licenseInfo_exact` | A license list comes back exactly from the output. | Round trip of generated license lists | R2 |
| `contributorText_splitContributor`, `splitContributor_*`, `contributorMisread_iff`, `emailOf_isEmail` | A contributor text comes back, or the loss is declared. | Unit tests on texts with parentheses and addresses, and the recorded reports | R2, R3 |
| `toSpdx2_valid` | Each reference of the output has a target, each license has a definition, and each identifier occurs once. | `convert spdx3` checks its own output. It removes each part that is not valid, with the loss `invalid-output`. No sample and no generated document gives this loss. `check_to_spdx2.sh`, which refuses a report with it, runs it on 15 outputs. A unit test of the validity step gives it parts that are not valid. No input reaches the messages of `--verify`, so no test covers them. | R3 |
| `toSpdx2_respects_equiv` | The order of the triples does not matter. | Shuffled inputs | R3 |
| `convert_declares_iris`, `RefNames.hold_of` | Each changed IRI is declared, and each name of a reference has one element. | The recorded output and report on inputs with collisions | R3 |
| `Cdx.Json.Doc.read_write` | A CycloneDX document that is written and read again is the same. | `test_cdx_json.py` | R4 |
| `items_cover`, `components_cover`, `services_cover`, `vulnerabilities_cover`, `heldElsewhere_cases`, `*_kept`, `*_written` | No part of a CycloneDX document is dropped in silence. | Official samples and generated documents come back from the output alone. | R4 |
| `affects_silent` | When each listed version is `unaffected` or `unknown`, the output has no relationship that says "affected". | The inputs of `test_convert_cdx.py`, and the recorded output on generated documents | R4 |
| `losses_complete`, `losses_sound` | The report names the values that the CycloneDX output lacks. It leaves out the members of `element` and `rootElement` that follow from the structure. | The recorded report | R4 |
| `apply_entries`, `lost_iff_listed` | The loss list with the output gives the input back, and it lists exactly the lost values. | `test_loss_list_spec.py`, a second implementation of `docs/loss-list.md`. For the names in `renamed`, the document counts and not the model (J66). | R5 |
| `report_iff`, `check_iff`, `mem_relationEdges`, `eval_iff`, `accepts_iff`, `valid_iff`, `problem_iff` | `check` reports exactly the violations that SHACL defines. | The recorded results on the documents of `random_checked.py`. They have nodes of each class, with values that fit the rules and values that do not. `compare_pyshacl.py` compares such documents with pyshacl. It first changes the values that rdflib reads in another way. It has its own code for the functions of the packs, such as the check of a license expression. | R6 |
| No theorem | `validate` finds the violations of the official JSON Schemas. The schema that `dispatch.rs` rewrites accepts the same documents as the official one. | A unit test compares both schemas of SPDX 3.0.1 on changed documents and on each class. `test_validate.py` covers the places of the results. | |
| The theorems of the mapping tables | A value comes back, or the table marks it as a loss. | The recorded output of `tables` and `cdx-tables` | R2, R4 |
| `canon_equiv`, `decode_encode`, `ref_resolves`, `project_*` | They are about the model of P0. | None. The Rust code has no such part. | |
| The theorems with a name that ends in `Fast` | Two versions of one function agree. | None. The Rust code has one version. | |

A test covers the inputs that it runs, and a proof covers all inputs. The loss list makes up for a part of this difference. The Rust code computes `givesInputBack` for each input, from the loss list and the reconverted document. When a conversion rule drops a value, the loss list therefore still shows it. A value that the reader of the input drops is missing on both sides, and the loss list does not show it. The checks of R1 are the evidence for the reader.

## What the theorems do not cover

### The conversion to SPDX 3

The conversion is a function `toSpdx3` from a parsed document to a list of RDF triples and a list of losses. Two theorems hold for every input, with no assumption about the document.

- `toSpdx3_sound`: every output triple comes from the fixed structure of section 2 of the conversion rules, or from the rule of one input field.
- `toSpdx3_complete`: every input field gives at least one triple, or a declared loss, or is in the list of section 9 of the conversion rules. No field is dropped silently.

The theorems cover the parsed document. Three steps are outside them, and tests check those steps instead: the readers that parse JSON and tag-value text, the writer that turns triples into JSON-LD text, and the part of the report in section 8 of the conversion rules that lists input the readers did not read.

### The conversion to SPDX 2.3

The conversion is the function `toSpdx2` from an RDF graph to a document and a list of losses. It gives no result only when a subject of the graph is a literal. Two theorems hold for every input.

- `toSpdx2_valid`: the document satisfies `Valid2` of `formal/Bomsmith/Spdx3To2/Types.lean`. The document and each element have the fields that SPDX 2.3 requires. Every reference in the document names an element of the document or of a listed external document. Every `LicenseRef-` and `DocumentRef-` that a license expression uses is defined. No identifier repeats.
- `toSpdx2_respects_equiv`: two graphs that hold the same triples give the same document, up to the order of array members. The order of the triples does not matter.

No theorem says that the report is complete, and no theorem covers a round trip. `scripts/check_to_spdx2.sh` runs the checks R5 to R12, R14, and R15 of `docs/development/p1/e4-contract.md` instead. R12 checks on a fixture that each literal of the input is in the output, or in a loss at its node that names its property. R14 checks that the bytes of the document, the report, and the tag-value text do not depend on the order of the triples or on the labels of blank nodes. R7 and R8 check round trips from SPDX 2.3.

The proof of `toSpdx2_valid` rests on a last step, the validity step `makeValid` of `formal/Bomsmith/Spdx3To2/MakeValid.lean`. The validity step fills each required field that is absent or empty, and it removes each part that would break `Valid2`. The conversion compares the document before and after the validity step. It lists each filled field in `synthesized`, with the reason `SPDX 2.3 requires this field, and the node has no value for it.` It declares each value that the validity step removed or replaced as the loss `invalid-output` at the document node. The detail is the location of the field as JSON text, `: `, and the change. Check R13 of the model converted 20,000 random graphs to look for `invalid-output`, and section 14 of `docs/development/p1/e4-contract.md` lists the inputs that it missed.

## Speed and memory

The table shows one run each on 2026-12-28, on a computer that also did other work, on an SPDX 2.3 document of 48 MB, the result of `document(100000)` of `scripts/test_large_sbom.py`. It has 100,000 packages, 100,000 files, and 100,000 relationships. For documents like this one, the time and the memory grow in proportion to the size of the input. The list below gives inputs that need more. No tool is known to write them.

On an SPDX 3.0.1 document of 44 MB with 20,000 packages and 1,000 VEX statements, one run each on 2026-12-30 gave these values: `vex extract` with every output 4.3 s and 0.4 GB, `vex drift` with `--approved` 4.3 s and 0.6 GB, `vex merge` 2.0 s, and `vex diff` 2.3 s. A CSAF document of 17 MB with 11,353 statements needs 1.4 s to become SPDX 3 and 2.5 s to become CSAF again.

- Many packages with one `SPDXID`, and many tag-value annotations for that identifier. Each package gets each annotation, as in the model. One thousand of both make one million annotations, which need 1.8 s and 0.3 GB, or 7.9 s and 2.9 GB with `--loss-list`. The report has 125 MB, because it holds the whole text of each repeated package.
- A long chain of blank nodes in SPDX 3 below an element that SPDX 2.3 keeps. The report names each node of the chain by the whole path to it. 4,000 nodes give a report of 153 MB in 0.6 s, with 0.3 GB of memory. B52 of `docs/development/open-questions.md` records why this stays.
- Annotations of SPDX 3 that share one creation information with many creators. The conversion reads the creators again for each annotation. The report has one entry for the creation information (B49 of `docs/development/open-questions.md`). 2,000 of both take 1.4 s, with 16 MB of memory.
- A ring of blank nodes in SPDX 3, with `--loss-list`. The label of each node of a ring, and of each node that leads to one, is computed 65 times for each graph that the comparison labels. A ring of 8,000 nodes needs 3.3 s. A chain without a ring needs one label for each node.
- License sets of SPDX 3 that each add a different member to one long expression. The conversions keep the expression of each license, so each set has its own copy. 1,000 sets that share an expression of 1 MiB need 1.0 GB, with 2.4 s for `convert spdx3` and 0.7 s for `convert spdx3-to-cdx`. Licenses that an operator makes from the same parts share one expression, so they add no copy. B47 of `docs/development/open-questions.md` records why this stays.
- Packages that share one license expression with many `LicenseRef-` identifiers. SPDX 2.3 states the whole expression in each package, and the report on the conversion to SPDX 3 names each package for each identifier. 1,000 packages with a set of 1,000 members need 0.5 s in each direction. The document of SPDX 2.3 has 32 MB, and the report of `convert json` has 133 MB.
- An element of SPDX 3 with thousands of properties that several objects of `@graph` give in descending order. A file of 12 MB with 400 elements of 4,090 properties each needs 4.4 s, and 2.0 s in ascending order. A `VecDeque` in `SmallMap` removes the difference, but `convert json` then needs 4 % more time for an ordinary SBOM.

| Command | Time | Memory |
| --- | --- | --- |
| `convert json` | 14 s | 1.6 GB |
| `convert spdx3` on the result | 26 s | 2.2 GB |
| `convert spdx3-to-cdx` on the result | 46 s | 3.2 GB |

The version before the changes of 2026-12-28 needed 21 s, 36 s, and 57 s on the same computer at the same time.

The commands for more than one SBOM and for a release were measured on 2026-12-29 with the same document, one run each, on the same computer, which was less busy. The second input of `diff` and `merge` is the same document with another namespace. `slice` read the result of `convert json`.

| Command | Time | Memory |
| --- | --- | --- |
| `diff` | 24 s | 2.8 GB |
| `slice` for one package | 19 s | 1.9 GB |
| `notice` | 19 s | 1.4 GB |
| `merge` | 120 s | 3.2 GB |
| `sign`, `verify` | 0.05 s each | 52 MB |

`merge` joins nothing here, because the packages have no version, package URL, or checksum, and it writes 400,000 components.

These medians of 5 runs each are of an image of Yocto 5.3.4, an SPDX 3.0.1 document of 9 MB, before and after the changes of 2026-12-29 to the made namespace and to the license expressions. The two versions ran in turn.

| Command | Before | After |
| --- | --- | --- |
| `notice` | 1.72 s | 0.39 s |
| `diff` with itself | 1.19 s | 0.45 s |
| `merge` with itself | 3.32 s | 1.75 s |
| `convert spdx3` | 1.66 s | 1.10 s |

Yocto writes IRIs without `#`, so the conversion makes a namespace from a hash of every triple. The commands other than `convert` need no such namespace unless the document has a `CustomLicense`.

The option `--loss-list` adds the largest part of the time of a conversion from SPDX 3, because it converts the output back and compares it with the input. Two threads do this work, one for the input and one for the converted output (B48 of `docs/development/open-questions.md`). When the system refuses a thread, one thread does all of it. For a document with 5,000 packages, 5,000 files, and 5,000 relationships, `convert spdx3` needs 3.8 s and 319 MB with the option. `convert spdx3-to-cdx` needs 6.0 s and 385 MB.

The objects of `Json`, the properties of `Graph`, and the properties of the nodes that a conversion reads are in a `SmallMap`, a sorted `Vec`. J72 of `docs/development/open-questions.md` gives the reason and the numbers before and after. A conversion writes its report one entry at a time (J73). The text of an SPDX 3 document is made one node at a time, without a JSON tree of the whole document.

The reader of SPDX 3 applies the limits of section 13 of `docs/conversion-rules.md` with `skim_sbom`, which builds no tree. When it refuses an input, `parse_sbom` reads the input again and gives the message. A test compares the two functions at each limit, so a change of a limit must change both.

These changes were tried on 2026-12-28 and left out, because the number of instructions did not fall by 2 % or grew:

- A comparison of the pointers before the texts in the order of `Term`. The commands needed 5 % to 13 % more instructions.
- Borrowed keys, or a sorted `Vec` of keys, in the JSON parser.
- A linear search in the properties of a node.
- For the labels of blank nodes, a table with only the blank nodes and the nodes that name them. This was tried on 2026-12-29 with two images of Yocto 5.3.4. The search for the new name of each node costs more than the table.
- `write_pretty` without a sort of the keys.

## Large real SBOMs

These numbers are of two SBOMs of Automotive Grade Linux Vimba 22.0.1, both SPDX 3.0.1. `docs/development/real-sboms.md` gives their origin. The old one has 83 MB and 108,390 elements. The new one has 91 MB and 117,098 elements, of which 81,139 are files and 7,704 are packages. The commands with one input read the new one, and `convert json`, `convert tv`, and `convert cdx` read the output of the conversion from it.

`scripts/measure_large.py` ran every command in turn three times on 2026-12-31, on a computer with 16 cores that also did other work, so some runs needed up to twice the time of others. Memory is the highest value of the three runs.

| Command | Median | Range | Memory |
| --- | --- | --- | --- |
| `convert spdx3` | 13.6 s | 12.5 s to 14.1 s | 1.04 GB |
| `convert spdx3 --loss-list` | 60.8 s | 60.2 s to 63.6 s | 4.34 GB |
| `convert spdx3-to-cdx` | 14.9 s | 11.1 s to 16.0 s | 1.10 GB |
| `convert spdx3-to-cdx --loss-list` | 42.4 s | 37.5 s to 50.6 s | 3.54 GB |
| `convert json` | 6.9 s | 6.4 s to 7.2 s | 0.83 GB |
| `convert json --loss-list` | 22.4 s | 20.7 s to 27.2 s | 2.17 GB |
| `convert tv` | 7.6 s | 7.1 s to 11.3 s | 0.82 GB |
| `convert cdx` | 3.8 s | 3.7 s to 5.7 s | 0.53 GB |
| `convert cdx --loss-list` | 9.9 s | 9.3 s to 14.4 s | 1.28 GB |
| `restore from SPDX 2.3` | 27.5 s | 25.5 s to 48.5 s | 3.77 GB |
| `restore from CycloneDX` | 29.0 s | 16.7 s to 37.8 s | 2.55 GB |
| `validate spdx3` | 23.9 s | 13.7 s to 25.5 s | 0.62 GB |
| `validate json` | 3.4 s | 1.7 s to 3.4 s | 0.52 GB |
| `validate cdx` | 2.1 s | 1.0 s to 2.3 s | 0.37 GB |
| `check spdx3` | 8.6 s | 4.3 s to 9.6 s | 0.49 GB |
| `check spdx3, 4 packs` | 7.9 s | 4.8 s to 10.9 s | 0.56 GB |
| `diff` | 8.5 s | 5.4 s to 13.2 s | 1.12 GB |
| `drift` | 8.1 s | 5.6 s to 13.7 s | 1.08 GB |
| `merge` | 24.7 s | 15.9 s to 31.2 s | 0.92 GB |
| `merge, with a policy` | 23.7 s | 17.7 s to 26.2 s | 1.07 GB |
| `merge with itself` | 20.1 s | 16.8 s to 24.7 s | 0.93 GB |
| `slice` | 4.8 s | 4.1 s to 5.4 s | 0.62 GB |
| `notice` | 4.0 s | 3.6 s to 4.9 s | 0.51 GB |
| `vex extract` | 8.3 s | 7.0 s to 9.3 s | 0.51 GB |
| `vex extract, old` | 2.4 s | 2.1 s to 2.6 s | 0.28 GB |
| `vex drift` | 7.9 s | 6.8 s to 8.9 s | 1.00 GB |
| `vex merge of the SBOMs` | 5.7 s | 5.4 s to 6.8 s | 0.64 GB |

`sign`, `vex validate`, `vex to-spdx3`, `vex diff`, and `vex merge` need 0.1 s or less, because the VEX documents of these SBOMs are small.

No command crashed or reached the limits of 900 s and 20 GB. `merge` stops with exit code 1, because the inputs give three tools another name and one package another summary. With a policy for these fields it writes the output. The other exit codes 1 state violations or drift in the input.

The larger inputs below join the new SBOM with copies of itself that have other IRIs, because no real SBOM of this size was at hand. The one of 377 MB has 4 copies. The one of 1.04 GB has 11 copies and about 1.29 million elements. Each value is one run on 2026-12-30. `diff` compares the input with itself.

| Command | Time, 377 MB | Memory, 377 MB | Time, 1.04 GB | Memory, 1.04 GB |
| --- | --- | --- | --- | --- |
| `notice` | 31 s | 2.0 GB | 46 s | 5.6 GB |
| `check` | 25 s | 2.0 GB | 54 s | 5.4 GB |
| `slice` | 26 s | 2.5 GB | 71 s | 6.9 GB |
| `validate` | 68 s | 2.4 GB | 164 s | 6.6 GB |
| `vex extract` | 10 s | 1.2 GB | 28 s | 3.3 GB |
| `convert spdx3` | 70 s | 4.0 GB | 206 s | 10.9 GB |
| `convert spdx3-to-cdx` | 58 s | 4.3 GB | 146 s | 11.3 GB |
| `diff` | 19 s | 4.0 GB | 52 s | 11.0 GB |

Section 11 of `docs/development/spec.md` asks for 1 GB in a few minutes, and these commands meet it. `merge`, `drift`, and `--loss-list` were not measured at this size. The time and the memory grow about in proportion to the input. The memory is 3 to 13 times the size of the file, because the commands hold the whole document in memory.

The report of `convert spdx3-to-cdx` on the larger input has 2.2 GB, twice the size of the input.

No single function limits these commands. In `convert spdx3`, the conversion itself needs 68 % of the time and the made namespace 12 %. In `validate spdx3`, the library for JSON Schema needs most of it. Each command uses one core, except the comparison of `diff`, `drift`, and `--loss-list`, which uses two.

`--loss-list` needs the most. For the input of 91 MB, `convert spdx3` needs 61 s and 4.3 GB with it.

The loss list has 538 MB and 631,847 entries, because each equal loss is an entry of its own. The memory is highest at the end, when the conversion reads the written text again to check that it gives the input back. By proportion, an input of 1 GB would need about 46 GB. This was not measured. B81 of `docs/development/open-questions.md` records why this stays.

To measure again, give the script two SPDX 3.0.1 files, a directory for the outputs, and the IRI of a package for `slice`. The option `--copies 11` makes the input of 1.04 GB.

```sh
python3 scripts/measure_large.py OLD.json NEW.json WORK --root IRI --runs 3
```
