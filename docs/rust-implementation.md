# The Rust implementation

The Rust implementation of bomsmith does what the Lean model on the branch `lean-model` does. This document gives its structure, the order of the work, and the evidence that connects each theorem of the model to the Rust code. B41 of [open-questions.md](open-questions.md) is the decision to write it, and J54 to J57 and J65 are the judgments behind this document.

## How the model stays the reference

The Lean files do not change. The `oracle` binary of the model gives the expected result, and the Rust binary has to give the same one.

- The Rust binary `bomsmith` takes the commands of the table below with the arguments of `oracle`. `jsonld-roundtrip` and `spdx2-convert` take one file for each call. The environment variable `ORACLE` names the binary that a test suite in `scripts/` runs, so each suite checks both.
- A comparison runs both binaries on the test inputs and on generated documents. `scripts/damage.py` changes some of the generated documents at random, so that they also hold values that no program writes on purpose. The outputs, the reports, and the loss lists have to be equal, and both have to accept or refuse the input. Error messages and the order of the results of `check` can differ. The commands `convert` and `restore` give the exit code 2 for a refused input, although `oracle` gives 1 in a few cases, such as a file that is not UTF-8. `cdx-json` gives 1 in both programs. J60, J61, and J64 of `docs/open-questions.md` are the known differences, and the script counts them apart.
- When all commands pass, the outputs of the model become files under `tests/`. They cover the samples and a set of generated documents, with the seed and the commit of `lean-model`. Then `main` loses the Lean files, and the tests need no Lean.

When the two binaries differ, the Rust code is wrong, unless the specification says otherwise. In that case, a new entry in [open-questions.md](open-questions.md) records the difference, and the model keeps its behavior.

## Data

The data has one form for each stage, and each form has one owner.

| Type | Holds | Owner |
| --- | --- | --- |
| `Json` | A JSON value. Numbers are exact, and the keys of an object are in the order of their code points. | `json` |
| `Graph` | The nodes of an SPDX 3 document. Each node has its set of properties, each with an IRI and a `Term`. | `graph` |
| `Term` | An IRI, a blank node, or a literal with its datatype | `graph` |
| `spdx2::document::Document` | An SPDX 2.3 document, from JSON or from tag-value | `spdx2` |
| `cdx::Document` | A CycloneDX 1.6 document | `cdx` |
| `Conversion` | The graph, the losses with their places, and the places that gave each other node | `spdx2_to_spdx3` |
| `LossList` | The content of a loss list file | `loss_list` |

`spdx3_rs::Document` occurs only in the module `spdx3`, which turns it into a `Graph`. The module `json` reads each SPDX 3 input first. It applies the limits, finds the lone surrogates and the parts that the reader does not use, and keeps the input for the loss list. `spdx3-rs` accepts some input that the model refuses, such as `1e64` or 101 items under `@type`, and it does not tell where a lone surrogate was. An SPDX 3 input is therefore parsed twice, and `convert spdx3` and `convert spdx3-to-cdx` read it once more for the report.

## Modules

A module uses only modules in the rows above it.

| Module | Task |
| --- | --- |
| `json` | Reads JSON within the limits, and writes it. Computes the canonical text. |
| `graph` | Holds triples |
| `spdx3` | Reads SPDX 3 with `spdx3-rs`, applies the context, and writes JSON-LD |
| `record` | Reads and writes a JSON object as a record with a fixed list of keys |
| `mapping` | The tables of `docs/mapping/spdx2-spdx3.md` |
| `spdx2`, `cdx` | Read and write the other formats. `cdx` also has the tables of `docs/mapping/spdx3-cdx16.md`. |
| `vocabulary` | The IRIs of SPDX 3, by the short names of the context |
| `spdx2_to_spdx3` | The conversion from SPDX 2.3, the places that the reader leaves out, and the report |
| `spdx3_to_spdx2` | The conversion to SPDX 2.3, its validity check, and the report |
| `cdx_to_spdx3` | The conversion from CycloneDX |
| `spdx3_to_cdx` | The conversion to CycloneDX, and the report. It uses `cdx_to_spdx3` to convert the output back, and the node index of `spdx3_to_spdx2`. |
| `n_triples` | Writes a graph as N-Triples |
| `loss_list` | Compares two documents, writes the loss list, and restores |
| `check` | The rule packs. `cargo run -p xtask -- gen-rust` writes `check/generated.rs` from `spec-sources`. |
| `main` | The commands |

## Units of work

| Unit | Content | Checks at the end | State |
| --- | --- | --- | --- |
| R0 | Every suite takes `ORACLE`. The program that compares two binaries. A seeded generator of SPDX 2.3 documents. | The model equals itself, and a changed binary does not. | done |
| R1 | `json`, `graph`, `spdx3`. `read-jsonld`, and `jsonld-roundtrip --write` for each file. | `tests/spdx3-reader/cases.json` without the reported places, and the comparison of the written graphs | done |
| R2 | `spdx2-convert`, `convert json`, `convert tv`, `rules`, `tables` | The comparison, and random documents with odd values and random tag-value texts | done |
| R3 | `convert spdx3`, `rules-to-spdx2`, and the validity check of the SPDX 2.3 output | `test_convert_to_spdx2.py` without the loss lists, and the comparison with shuffled and damaged inputs | done |
| R4 | `cdx-json`, `cdx-tables`, `convert cdx`, `convert spdx3-to-cdx` | `test_cdx_json.py`, `test_cdx_tables.py`, `test_convert_cdx.py`, `test_convert_to_cdx.py`, and the comparison | done |
| R5 | `--loss-list`, `--fail-on-loss`, `--verify`, `--nt`, `restore`, `loss-list-schema` | `check_convert.sh`, `test_loss_list.py`, `test_loss_list_spec.py`, `test_limits.py`, `test_spdx3_reader.py`, and the comparison | done |
| R6 | `gen-rust` for the rule packs, and `check` | `test_check.py`, the comparison, and `compare_pyshacl.py` | done |
| R7 | The expected results become files. CI, the pages, `CLAUDE.md`, `REUSE.toml`, and all scripts use `bomsmith`. `main` loses the Lean files. | All suites on a checkout with no Lean | open |

The Rust binary does not get `decode`, `project`, `compare-docs`, `roundtrip`, `to-spdx2-orders`, `spdx2-json`, `spdx2-tv`, and the `-fuzz` commands. They test the model itself. Each check that uses them is either replaced or removed.

| Check with a command of the model | In Rust |
| --- | --- |
| `spdx2-tv-fuzz`, `convert-fuzz`, `to-spdx2-fuzz`, `roundtrip-fuzz` | The generator of R0 with the comparison, and a round trip of its documents through the binary |
| `to-spdx2-orders` | The same generator with shuffled nodes |
| `restore-fuzz` | The same generator with `test_loss_list_spec.py` |
| `roundtrip`, `compare-docs` | `--loss-list`, which compares the input and the reconverted document (J35) |
| `spdx2-json`, `spdx2-tv` | `spdx2-convert` in the four combinations of the two forms |
| `project`, `decode`, `xtask diff-test` | Removed with the model of P0 |
| `check_approved_statements.py`, `gen_json_lemmas.py` | Removed, because they check and write Lean |

## Theorems and their evidence in Rust

Rust has no proofs. Each theorem of the model instead gives a property that a test of the Rust binary checks on the inputs at hand. The table names this property.

| Theorem | Property | Check in Rust | Unit |
| --- | --- | --- | --- |
| `readValue_correct` | The triples are exactly those that the node objects of the document state. | Equal written graphs, with datatypes and blank nodes, for the reader cases and generated graphs. A unit test for the labels of blank nodes. | R1 |
| `decimalText_exact`, `loneSurrogateParts_eq_nil` | A number keeps its value. A lone surrogate is always reported. | `test_spdx3_reader.py` | R1, R5 |
| `Class.mem_all`, `Class.ofIri?_iri`, `Terms.P.all_known`, `registry_keys_nodup` | The tables have each class, each property, and each field once. | Equal output of `tables` and `rules`. The compiler refuses a pattern that leaves out a field of `Document`, `CreationInfo`, `ExtractedLicensingInfo`, `Package`, `File`, or `Snippet`. | R2 |
| `Spdx2.Json.Doc.read_write`, `readLines_writeLines`, `lexLines_renderLines` | An SPDX 2.3 document that is written and read again is the same. | Round trip of the samples and of generated documents | R2 |
| `toSpdx3_sound`, `toSpdx3_complete` | Each triple comes from a rule, and each field gives a triple, a declared loss, or no information. | Equal output and report. A new field of one of the records in the row of `Class.mem_all` does not compile without a rule. The smaller records, such as `Checksum` and `Relationship`, have only the comparison. | R2 |
| `actorIri_unique`, `actorTables_id`, `actor_iri` | Two different actors have two IRIs. | Equal output on inputs with collisions | R2 |
| `licenseInfo_exact` | A license list comes back exactly from the output. | Round trip of generated license lists | R2 |
| `contributorText_splitContributor`, `splitContributor_*`, `contributorMisread_iff`, `emailOf_isEmail` | A contributor text comes back, or the loss is declared. | Unit tests on texts with parentheses and addresses, and equal reports | R2, R3 |
| `toSpdx2_valid` | Each reference of the output has a target, each license has a definition, and each identifier occurs once. | `convert spdx3` checks its own output. It removes each part that is not valid, with the loss `invalid-output`. No sample and no generated document gives this loss. `check_to_spdx2.sh`, which refuses a report with it, runs with the Rust binary from R5 on. | R3 |
| `toSpdx2_respects_equiv` | The order of the triples does not matter. | Shuffled inputs | R3 |
| `convert_declares_iris`, `RefNames.hold_of` | Each changed IRI is declared, and each name of a reference has one element. | Equal output and report on inputs with collisions | R3 |
| `Cdx.Json.Doc.read_write` | A CycloneDX document that is written and read again is the same. | `test_cdx_json.py` | R4 |
| `items_cover`, `components_cover`, `services_cover`, `vulnerabilities_cover`, `heldElsewhere_cases`, `*_kept`, `*_written` | No part of a CycloneDX document is dropped in silence. | Official samples and generated documents come back from the output alone. | R4 |
| `affects_silent` | When each listed version is `unaffected` or `unknown`, the output has no relationship that says "affected". | The inputs of `test_convert_cdx.py`, and equal output on generated documents | R4 |
| `losses_complete`, `losses_sound` | The report names the values that the CycloneDX output lacks. It leaves out the members of `element` and `rootElement` that follow from the structure. | Equal report | R4 |
| `apply_entries`, `lost_iff_listed` | The loss list with the output gives the input back, and it lists exactly the lost values. | `test_loss_list_spec.py`, a second implementation of `docs/loss-list.md`. For the names in `renamed`, the document counts and not the model (J66). | R5 |
| `report_iff`, `check_iff`, `mem_relationEdges`, `eval_iff`, `accepts_iff`, `valid_iff`, `problem_iff` | `check` reports exactly the violations that SHACL defines. | Equal results on the documents of `random_checked.py`. They have nodes of each class, with values that fit the rules and values that do not. `compare_pyshacl.py` compares such documents with pyshacl. It first changes the values that rdflib reads in another way. It has its own code for the functions of the packs, such as the check of a license expression. | R6 |
| The theorems of the mapping tables | A value comes back, or the table marks it as a loss. | Equal output of `tables` and `cdx-tables` | R2, R4 |
| `canon_equiv`, `decode_encode`, `ref_resolves`, `project_*` | They are about the model of P0. | None. The Rust code has no such part. | |
| The theorems with a name that ends in `Fast` | Two versions of one function agree. | None. The Rust code has one version. | |

A test covers the inputs that it runs, and a proof covers all inputs. The loss list makes up for a part of this difference. The Rust code computes `givesInputBack` for each input, from the loss list and the reconverted document. When a conversion rule drops a value, the loss list therefore still shows it. A value that the reader of the input drops is missing on both sides, and the loss list does not show it. The checks of R1 are the evidence for the reader.

## Speed and memory

The table shows one run each on an SPDX 2.3 document of 91 MB with 100,000 packages, 100,000 files, and 200,000 relationships. For documents like this one, the time and the memory grow in proportion to the size of the input. The list below gives inputs that need more. No tool is known to write them.

- Many packages with one `SPDXID`, and many tag-value annotations for that identifier. Each package gets each annotation, as in the model. One thousand of both need 7 s and 2.3 GB.
- Many files whose identifiers are the ones that bomsmith makes for one actor. 16,000 files need 32 s.
- License sets of SPDX 3 that share members over many levels. The time doubles with each level, as in the model. 18 levels need 1.2 s, and 24 levels do not finish in 25 s.
- A long chain of blank nodes in SPDX 3. The time grows with the square of its length, as in the model. 1,000 nodes need 0.5 s.
- CycloneDX services with no `bom-ref` inside one service. The time grows with the square of their number. 8,000 services need 8.5 s, and the model needs 31 s.
- Annotations of SPDX 3 that share one creation information with many creators. 2,000 of both need 2.3 s, and 4,000 need 41 s.
- Packages of SPDX 3 that share one license set. 1,000 packages with a set of 1,000 members need 3.2 s, and the model needs 20 s.
- A JSON text with a lone surrogate and thousands of characters of the private use areas. 16 MB need 10 s.

| Command | Time | Memory |
| --- | --- | --- |
| `convert json` | 23 s | 4.6 GB |
| `jsonld-roundtrip --write` on the result, 303 MB | 9 s | 3.0 GB |

Most of the memory is in the objects of `Json` and `Graph`, because a `BTreeMap` with one entry takes the space of eleven entries. After R7, improve `Json` and `Graph` first.
