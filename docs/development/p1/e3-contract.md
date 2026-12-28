# P1 E3: verification contract for the SPDX 2.3 to SPDX 3.0.1 conversion

The Lean files, the commands of `oracle`, and the scripts for them that this document names are on the branch `lean-model`. `main` has the Rust implementation ([rust-implementation.md](../rust-implementation.md)).

- Status: written on 2026-12-11, before any conversion code. The baseline is commit `aa2fb3b`.
- Scope: work item E3 of `docs/development/p1/stage1.md`. The conversion reads SPDX 2.3 JSON or tag-value with the E1 readers, and writes SPDX 3.0.1 JSON-LD and a report.
- Mapping source: `docs/development/mapping/spdx2-spdx3.md` sections 1 to 7.
- Approved statements: T1 `toSpdx3_sound` and T2 `toSpdx3_complete` in `formal/Drafts/Stage1.approved.txt` (approved 2026-12-05).

## 1. Done predicate

E3 is done when every check in section 2 exits 0 at one commit, and every check in section 3 has failed on its seeded defect.

A check that did not run is not a pass. A check whose input count differs from the expected count in section 2 is a failure.

## 2. Checks

`scripts/check_convert.sh` runs C5 to C13. `scripts/check.sh` runs all of them.

| ID | What it proves | Command | Pass condition |
| --- | --- | --- | --- |
| C1 | The model and the proofs build. | `cd formal && lake build --wfail` | Exit 0. No `sorry` and no warning. |
| C2 | T1 and T2 depend only on the standard axioms. | `cd formal && lake test` | Exit 0. `formal/Test.lean` names `toSpdx3_sound` and `toSpdx3_complete`. |
| C3 | The kernel accepts every declaration again. | `cd formal && lake env leanchecker --fresh Bomsmith` | Exit 0. |
| C4 | The approved definitions and statements did not change. | `python3 scripts/check_approved_statements.py` | The text of `Loc`, `Loss23`, `Out3`, `Item`, `objItems`, `items`, `Emit`, `toSpdx3`, `toSpdx3_sound`, and `toSpdx3_complete` equals the text at `aa2fb3b`. The statements of T4 and T6, and the definitions they use, also equal that text. |
| C5 | The existing oracle commands still work. | `oracle tables`, `oracle spdx2-json`, `oracle spdx2-tv json`, `oracle spdx2-tv-fuzz 20000 1` | `tables` prints the same 98 rows as the baseline. The other three exit 0 on the 7 sample inputs. |
| C6 | Every sample converts. | `oracle convert` on each input | 14 conversions exit 0: the 7 SPDX 2.3 JSON samples below, and the same 7 documents as tag-value written by the E1 writer. |
| C7 | The output is valid SPDX 3.0.1. | `cargo run -p xtask -- validate-spdx3` on each output | 0 violations of the SHACL property shapes in `spec-sources/spdx-model.ttl`. One waiver exists (section 4). The check prints the count of waived results. |
| C8 | The JSON-LD writer writes the graph that the conversion produced. | `oracle convert --verify` | For each of the 14 outputs, the triples that `Spdx3.JsonLd.read` reads from the written text equal the triples of `toSpdx3`, after blank nodes are renamed by content. |
| C9 | The report declares every loss the mapping names. | `scripts/check_convert.sh` | For `tests/convert/lossy.spdx.json`, the set of (pattern, location) pairs in the report equals `tests/convert/lossy.losses.tsv`. That file is written by hand from the mapping document. |
| C10 | No field is dropped without a declaration. | `scripts/check_convert.sh` | `tests/convert/full.spdx.json` gives every field of the SPDX 2.3 model a distinct marker value. Each marker appears in the JSON-LD output, or the report holds a loss at the location of that field. |
| C11 | No rule forgets a field. | `oracle convert-fuzz 20000 1` | On 20,000 random documents, the report holds no loss with the pattern `spdx2-to-spdx3/unmapped-field`. |
| C12 | The conversion is deterministic, and both input forms agree. | `scripts/check_convert.sh` | Two runs give the same bytes. For each sample, the JSON input and the tag-value input give the same triples. |
| C13 | `docs/conversion-rules.md` and `examples/` match the code. | `python3 scripts/check_conversion_rules.py`, and a regeneration of `examples/` | Each table in the document equals the table that `oracle rules` and `oracle tables` print. Regenerating `examples/` leaves `git diff --exit-code examples` at exit 0. |
| C14 | The text checks pass. | `python3 scripts/check_english.py && python3 scripts/check_sources.py` | Exit 0. |

The 7 sample inputs are the SPDX 2 JSON documents under `tests/regression/`.

- `files/tests-data/yocto/recipe-zlib.spdx.json`
- `files/tests-data/yocto/zlib.spdx.json`
- `files/tests-data/merge/a.spdx.json`
- `inline/crates_bomsmith-fmt-spdx2_tests_spdx2__document_ref_names_survive__L1259.spdx2.json`
- `inline/crates_bomsmith-fmt-spdx2_tests_spdx2__top__L11.spdx2.json`
- `inline/crates_bomsmith_tests_cli__convert_cyclonedx__L258.spdx2.json`
- `inline/crates_bomsmith_tests_cli__convert_with_policy__L156.spdx2.json`

## 3. Seeded defects

A check counts only after it has failed on a seeded defect. The failure text must name the defect.

| Check | Seeded defect | Expected failure |
| --- | --- | --- |
| C2 | A `sorry` in the proof of `toSpdx3_complete`. | `lake build --wfail` fails, and `#assert_standard_axioms` names `sorryAx`. |
| C4 | One changed word in the statement of `toSpdx3_complete`. | The script prints the changed declaration. |
| C7 | Three outputs edited by hand: a relationship with no `from`, a relationship type outside the vocabulary, and a property IRI that the model does not define. | One violation per edit, each with the node and the property. |
| C8 | A writer that drops one property. | The check prints the missing triple. |
| C9 | One row removed from `lossy.losses.tsv`. | The check prints the extra (pattern, location) pair. |
| C10 | One rule removed from the rule table. | The check prints the marker of that field. With the `unmapped-field` rule of C11 in place, the report shows `unmapped-field` at that location instead. |
| C11 | The same removed rule. | The count of `unmapped-field` losses is not 0. |
| C13 | One changed cell in `docs/conversion-rules.md`. | The script prints the row. |

## 4. The waiver in C7

A shape of the official model requires `sh:class core:Element` on a value such as `to`. An external element has no type in this document, so a correct output still fails that constraint (`docs/development/open-questions.md` B18). C7 waives an `sh:class` result only when the value is the `externalSpdxId` of an `ExternalMap` in the same output. C7 prints each waived result.

## 5. Loss patterns the mapping names

C9 covers each of these at least once.

| Pattern | Section of the mapping | Trigger |
| --- | --- | --- |
| `spdx2-to-spdx3/no-assertion` | 3 | `downloadLocation` or `homepage` is `NONE` or `NOASSERTION`. |
| `spdx2-to-spdx3/files-analyzed` | 3 | `filesAnalyzed` is `false`. |
| `spdx2-to-spdx3/license-info-from-files` | 3 | A member of `licenseInfoFromFiles` is empty, holds `, `, or has a `DocumentRef-` name that `externalDocumentRefs` does not give a namespace. |
| `spdx2-to-spdx3/license-comments` | 3 | `licenseComments` is present. |
| `spdx2-to-spdx3/external-ref-type` | 4 | An external reference has a type outside the table. |
| `spdx2-to-spdx3/file-content-type` | 5 | A file has more than one content type. |
| `spdx2-to-spdx3/notice-text` | 5 | `noticeText` is present. |
| `spdx2-to-spdx3/deprecated-field` | 5 | `artifactOfs` or `fileDependencies` is present. |
| `spdx2-to-spdx3/relationship-type` | 6 | The relationship type is `PATCH_APPLIED`. |

Where the mapping gives no rule for a field or a value, the conversion declares a loss and `docs/development/ambiguities.md` records the choice. C9 covers those patterns too.

## 6. What this contract does not cover

- T3, T4, and T6 need `toSpdx2`, which is work item E4. E4 filled `toSpdx2`, and J35 of B43 in `docs/development/open-questions.md` withdrew T3 together with `norm23` and `KnownValues`.
- There is no element-level comparison with bomsmith 0.1. The maintainer left out work item E8 (B41).
- The SPDX 3.0.1 JSON Schema is not in `spec-sources/`, so no check uses it.
- `structural`, `rule`, and `NoInformation` get a body in E3. The decision of 2026-12-05 sends those bodies back to review. Passing this contract does not approve them.
