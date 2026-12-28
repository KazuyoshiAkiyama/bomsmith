# Material copied from 0.1

bomsmith 0.1 is frozen. When it is published on GitHub later, archive it as `bomsmith-0.1`. This tree copies the tests and the functional specification from commit `49ddfcd710b56c5804c5d77314ff4168816d1f75`. It does not copy the code or the interface. The interface covers the CLI, configuration, the pack format, and the file formats of policies and reports.

| Here | Place in 0.1 | Contents |
| --- | --- | --- |
| `docs/development/spec.md` | `docs/spec.md` | Requirements, version 0.2, including the 2026-11-04 addendum. Sections that fix the interface are rewritten in the new design. |
| `docs/development/mapping/` | `docs/mapping/` | Correspondence tables between formats. `spdx2-spdx3.md` section 10 is the document-level correspondence (D1 to D11) and the invariants (I1 to I7). |
| `docs/development/open-questions.md` | `docs/open-questions.md` | Open items B1 to B25, and the decisions. |
| `docs/development/inherited/notes/` | `docs/notes/` | Records of data problems found in real data (Yocto, AGL, Zephyr, Linux, AOSP, and others) and of how tools behave. |
| `docs/development/inherited/testing.md` | `docs/testing.md` | How 0.1 was tested, and the results. |
| `spec-sources/spdx-model.ttl` and `spdx-context.jsonld` | `crates/bomsmith-model/data/` | The official SPDX 3.0.1 model and JSON-LD context that 0.1 shipped. |
| `spec-sources/packs/` | `packs/` | Conformance rule packs (SHACL). The rules themselves carry over as the functional specification. The `pack.toml` format does not. Rewrites after the copy are recorded in `docs/development/p1/sparql-inventory.md` section 7. |
| `tests/regression/files/` | `tests/data/` and `crates/*/tests/data/` | Regression input files. |
| `tests/regression/inline/` | Inputs embedded in test code | Inputs extracted from string literals in 0.1 tests. `INDEX.tsv` records the original place. Inputs built with `format!` are not included. |
| `tests/regression/TESTS.tsv` | Tests in each crate | Index of the 0.1 tests (182 entries, with description comments). Use it as the index when extracting the functional specification. |
| `tests/regression/sources.toml` | `xtask` | External inputs that tests fetch and use: official examples, W3C tests, real AGL data, and synthetic inputs. |

The 0.1 ADRs were not copied. Decisions at the level of the specification (write the rules in SHACL, make the hub an RDF graph) are in the decision list of the design document.
