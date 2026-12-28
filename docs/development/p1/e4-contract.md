# P1 E4: verification contract for the SPDX 3.0.1 to SPDX 2.3 conversion

The Lean files, the commands of `oracle`, and the scripts for them that this document names are on the branch `lean-model`. `main` has the Rust implementation ([rust-implementation.md](../rust-implementation.md)).

- Status: written on 2026-12-11, before any conversion code. The baseline is commit `22c1fb1`. Amended once on the same day, still before any conversion code: three equivalences and the rule for a changed relationship in section 4, and the third waiver in section 5. Amended again on 2026-12-12, after the review of the design and before any conversion rule existed. At that commit the tree held only the canonical order of a graph and the validity step of T4. Section 8 lists what the review showed and what changed. Amended a third time after the first run of R7 and R8 on the conversion rules (section 9). Amended a fourth time after the review of the implementation (section 10). Amended a fifth time after the seeded defects of section 3 were run on the conversion (section 11). Amended a sixth time after the prose of the rules was checked against runs (section 12). Amended a seventh time after the review of the tests and of the comments (section 13). Amended six more times: after the validity step was probed (section 14), after the generator wrote more spellings (section 15), after the final review (section 16), after the review of the fixes (section 17), after an audit of this contract (section 18), and after the last check of the prose of the rules against runs (section 19).
- Scope: work item E4 of `docs/development/p1/stage1.md`. The conversion reads SPDX 3.0.1 JSON-LD with the reader of `formal/Bomsmith/Spdx3/JsonLd.lean`. It writes SPDX 2.3 JSON with the E1 writer, tag-value with the E1 tag-value writer, and a report.
- Mapping source: `docs/development/mapping/spdx2-spdx3.md` sections 8 and 10, and `docs/conversion-rules.md` for the rules that E4 inverts.
- Approved statements: T4 `toSpdx2_valid` and T6 `toSpdx2_respects_equiv` in `formal/Drafts/Stage1.approved.txt` (approved 2026-12-05), with the approved definitions `Out2`, `DocEquiv`, and `Valid2`.

## 1. Done predicate

E4 is done when every check in section 2 exits 0 at one commit, and every check in section 3 has failed on its seeded defect.

A check that did not run is not a pass. A check whose input count differs from the expected count in section 2 is a failure.

## 2. Checks

`scripts/check_to_spdx2.sh` runs R5 to R15. `scripts/check.sh` runs all of them.

| ID | What it proves | Command | Pass condition |
| --- | --- | --- | --- |
| R1 | The model and the proofs build. | `cd formal && lake build --wfail` | Exit 0. No `sorry` and no warning. |
| R2 | T4 and T6 depend only on the standard axioms. | `cd formal && lake test` | Exit 0. `formal/Test.lean` names `toSpdx2_valid` and `toSpdx2_respects_equiv`. |
| R3 | The kernel accepts every declaration again. | `cd formal && lake env leanchecker --fresh Bomsmith` | Exit 0. |
| R4 | The approved definitions and statements did not change. | `python3 scripts/check_approved_statements.py` | The text of every approved declaration equals the text at `aa2fb3b`. `toSpdx2` is listed as filled and awaiting review. |
| R5 | The E3 contract still holds. | `scripts/check_convert.sh` | Exit 0. Checks C5 to C13 of `docs/development/p1/e3-contract.md` pass. |
| R6 | Every input converts. | `oracle convert spdx3` on each input | 15 conversions exit 0: the 9 files `examples/*/output.spdx3.json`, the fixture `tests/convert/rich.spdx3.json`, and the 5 regression inputs below. |
| R7 | A round trip changes only what a report declares. | `oracle roundtrip` on each input | For each of the 9 inputs `examples/*/input.spdx.json`, the check converts the document to SPDX 3 and back, and compares the result with the input by the rule of section 4. No difference is undeclared. For the 8 inputs other than `lossy`, the conversion to SPDX 2.3 declares no loss. |
| R8 | The same holds on random well-formed documents. | `oracle roundtrip-fuzz 2000 1` | On 2,000 random documents that satisfy `Valid2`, no difference is undeclared, and the conversion to SPDX 2.3 declares a loss only where section 4 allows one. The generator writes each spelling that the eighth equivalence names, and range pointers with no `reference`. For each pair of spellings, the check counts the documents that hold the spelling that the round trip changes, and a run of 500 documents or more fails when a count is 0. The check prints the count of documents on which the conversion to SPDX 2.3 declared a loss, and that count is less than 1,000. |
| R9 | The output is valid SPDX 2.3. | `python3 scripts/check_spdx2_schema.py` on each output | Each of the 15 outputs of R6 has 0 violations of the SPDX 2.3 JSON Schema. Each output also satisfies `Valid2`, which `oracle convert spdx3` evaluates and prints. Three waivers exist (section 5). The check prints the count of waived results. |
| R10 | The writers write the document that the conversion produced. | `oracle convert spdx3 --verify` | For each of the 15 outputs, `Doc.read` of the written JSON text equals the document of `toSpdx2`. For each output that satisfies `tvOk`, reading the written tag-value text gives `tvNorm` of that document. The 7 round-trip outputs of the samples in `tests/convert/samples.tsv` satisfy `tvOk`. |
| R11 | The report declares every loss the mapping names. | `scripts/check_to_spdx2.sh` | For `tests/convert/rich.spdx3.json`, the set of (pattern, node, detail) rows in the report equals `tests/convert/rich.losses.tsv`, and the set of synthesized (location, value) pairs equals `tests/convert/rich.synthesized.tsv`. The written document equals `tests/convert/rich.expect.spdx.json`: the order of the members of an array is ignored, and a member that is written twice is a difference. The three files are written by hand from the mapping document. The same comparison holds for the round trip of `lossy` against `tests/convert/lossy.roundtrip.losses.tsv`. Each loss pattern that `oracle rules-to-spdx2` lists, other than `spdx3-to-spdx2/invalid-output`, is in one of the two tables of expected losses, and the check fails when one is in neither. |
| R12 | No property is dropped without a declaration. | `scripts/check_to_spdx2.sh` | `tests/convert/rich.spdx3.json` gives every literal property a distinct marker value, except the values that the list `ALLOWED_REPEATED` of `scripts/check_to_spdx2.py` names, each with its reason. The check prints `unmarked=N`, the count of the values that are no marker, and fails on one that the list does not name. No marker is a part of another marker, and the check fails when one is. Each marker appears in the SPDX 2.3 output, or the report holds a loss at the node of that property that declares the property. A loss declares the property when its detail holds the marker, when its detail starts with the name of the property, or when its pattern is `unsupported-element` or `relationship-type`, which say that the node is not written. |
| R13 | The validity step of T4 never changes a document. | `oracle to-spdx2-fuzz 20000 1` | On 20,000 random graphs, the report holds no loss with the pattern `spdx3-to-spdx2/invalid-output`. A random graph is the conversion of a random SPDX 2.3 document with a random part of its triples removed or repeated. In a part of the graphs, one blank node also has a copy beside it, under another label and with one literal changed, that the owner names by the same property. A run of 500 graphs or more fails when no graph has such a copy. |
| R14 | The conversion is deterministic, and it does not depend on triple order or on blank node labels. | `scripts/check_to_spdx2.sh` | Two runs give the same bytes. For each of the 9 examples, the triples of `toSpdx3` in memory, the same triples in reverse order, and the triples read from `output.spdx3.json` give the same SPDX 2.3 bytes. `oracle to-spdx2-fuzz 20000 1` prints `order-document=0`, `order-report=0`, `label-document=0`, and `label-report=0`: for each random graph of R13, the triples in another order, and a copy with the blank node labels in reverse order, give the same bytes of the document and of the report. The conversion sorts the triples before it reads them, and the proof of T6 rests on that step, so the two `order-` counts repeat on the command what the proof shows. The two `label-` counts are evidence of their own. For each of the 15 inputs of R6, a copy with every blank node label replaced and the members of every array in reverse order gives the same bytes of the document, the report, and the tag-value text. `@graph` is one of those arrays. One file of `tests/convert/rich.spdx3.json` holds two checksums that SPDX 2.3 can write: the check fails when no file of the written document holds checksums of two algorithms. |
| R15 | `docs/conversion-rules.md` and `examples/` match the code. | `python3 scripts/check_conversion_rules.py`, and a regeneration of `examples/` | Each generated table of the reverse rules equals the table that `oracle rules-to-spdx2` prints. Regenerating `examples/` leaves `git status --porcelain examples` empty. |
| R16 | The text checks pass. | `python3 scripts/check_english.py && python3 scripts/check_sources.py` | Exit 0. |

The 5 regression inputs are SPDX 3.0.1 JSON-LD documents under `tests/regression/files/`.

- `b25-untyped-end.spdx3.json`
- `tests-data/expanded-licensing.spdx3.json`
- `bomsmith-fmt-spdx3/small.spdx3.json`
- `tests-data/yocto-spdx3/image.spdx.json`
- `bomsmith-check/complete.spdx3.json`

`tests-data/model-violations.spdx3.json` is not in the list. It repeats an object key, and the JSON parser rejects it before the reader runs.

## 3. Seeded defects

A check counts only after it has failed on a seeded defect. The failure text must name the defect.

| Check | Seeded defect | Expected failure |
| --- | --- | --- |
| R2 | A `sorry` in the proof of `toSpdx2_valid`. | `lake build --wfail` fails, and `#assert_standard_axioms` names `sorryAx`. |
| R4 | One changed word in the statement of `toSpdx2_valid`. | The script prints the changed declaration. |
| R7 | A conversion that does not write `versionInfo`. | The check prints the location of each `versionInfo` field that did not come back. |
| R7 | A conversion that writes a `comment` the input does not have. | The check prints the location of that field in the result. |
| R7, R8 | A pair of documents for `compare-docs` with a real difference that no report declares, one pair for each row of section 10 that changes the comparison. | The check prints the location, and `undeclared` is not 0. |
| R9 | Two outputs edited by hand: a package with no `name`, and a relationship type outside the enumeration. | One violation per edit, each with the JSON path. |
| R10 | A JSON text with one changed value. | The check prints that the text does not read back as the document. |
| R11 | One row removed from `rich.losses.tsv`. | The check prints the extra (pattern, node, detail) row. |
| R12 | A property rule that reads a value and writes nothing. | The check prints the marker of that property. |
| R13 | A conversion that writes a relationship without resolving its ends. | The count of `invalid-output` losses is not 0. |
| R14 | A conversion that keeps the input order of `checksums`. | The check prints the input whose bytes differ after the arrays were reversed. |
| R14 | A conversion that hashes the labels of blank nodes into the namespace it generates (the conversion at commit `3c8243d`). | The check prints the input whose bytes differ after the labels changed. |
| R14 | A conversion that orders two ranges of a snippet by the labels of their blank nodes (the conversion at commit `37b78b6`). | `oracle to-spdx2-fuzz` prints `label-document` above 0. |
| R15 | One changed cell in a reverse-rule table of `docs/conversion-rules.md`. | The script prints the row. |

## 4. The comparison of R7 and R8

The input is the document `d`. The result is the document `e` that the conversion to SPDX 2.3 returns. `A` is the report of the conversion to SPDX 3, and `B` is the report of the conversion to SPDX 2.3.

A field is one entry of `items`, the function that `toSpdx3_complete` uses: a field of the document, a field of one element, or one relationship. Two fields are equal when they have the same location and their values are equal by `Stage1.Equiv`, which ignores the order and the repetition of array members.

- Each field of `d` must have an equal field in `e`. Otherwise `A` must hold a loss at the location of the field, or the field must be in the list of fields that carry no information (`docs/conversion-rules.md` section 9), or `B` must declare that it replaced the value: `B` holds a loss at the node of the element of the field, `e` holds a field at the location, and that field differs from the field of `d` only in synthesized values.
- Each field of `e` must have an equal field in `d`. Otherwise `A` must hold a loss at the location of the field, or the field of `e` must differ from the field of `d` only in synthesized values.
- A synthesized value of a location is the `value` of an entry of `synthesized` in `B` at that location. A field of `e` differs from the field of `d` only in synthesized values when its value is a synthesized value of its location, or when each part of it that the field of `d` does not hold is one: a member of an array that is a synthesized value, or a member that differs from one member of the field of `d` only in leaves that are synthesized values. In the case of a replaced value, each member of the field of `d` that `e` does not hold must have such a member in `e`. An entry of `synthesized` whose value is not in the field covers nothing.
- The first, second, third, and seventh equivalences below can make one relationship from two fields of `d`, such as a member of `documentDescribes` beside the written `DESCRIBES` relationship. A loss of `A` covers that relationship only when `A` holds a loss at each of those fields (section 19).
- A relationship is its own location, so a changed relationship has no location in `d`. For a relationship of `e` with no equal in `d`, `A` must hold a loss at a relationship of `d` with the same two ends, in either order. For a relationship of `d` that has no comment and no equal in `e`, it is enough that `e` holds a relationship with the same two ends, in the same order, the same type, and a comment, and that the comment is the comment of a relationship of `d` with the same two ends, in either order, at which `A` holds a loss (sections 15 and 16).
- Section 23 adds one case to the rule for a relationship of `e` with no equal in `d`: the relationship that names the same element as a member of `documentDescribes` or of `hasFiles` with the loss `spelling`.
- In R7, `B` must hold no loss, except for the input `lossy`.
- Section 21 adds one case to the next rule: the loss of an `externalSpdxId` that a lost relationship names.
- In R8, `B` may hold a loss at the node of an element only when `A` holds a loss at that element of `d`. `B` may hold a loss at a node that the conversion to SPDX 3 made from a field of an element (a license relationship, a license expression, an annotation, an actor) only when `A` holds a loss at that field, or under the rule for an element that `B` could not write below. `B` may hold a loss at a relationship node only when `A` holds a loss at a relationship of `d` with the same two ends, or when `B` holds the loss `unsupported-element` at one end. The relationship node of a member of `documentDescribes` or of `hasFiles` follows this rule for a relationship node, with the owner of the field and the member as its two ends (section 17). A node that the conversion to SPDX 3 made from several fields, such as an actor that is both a creator and a supplier, is allowed by a loss of `A` at any one of those fields. The creation information node that every element shares is made from no field. A loss of `B` may also follow from an element that `B` could not write: `B` may hold a loss at a node that the conversion to SPDX 3 made from a field of an element (a license relationship, a license expression, an annotation, an actor) when `B` holds `unsupported-element` at that element, and at a snippet when `B` holds `unsupported-element` at the file that the `snippetFromFile` of the snippet names.
- When `B` holds the loss `unsupported-element` at an element and `e` does not hold the element, the comparison leaves out the fields of that element, and the relationships and the members of `documentDescribes` and `hasFiles` that name it. This rule does not apply to the document, which is always written. `e` holds the element when it holds an element of the same kind with the same identifier.
- The comparison does not use the list of fields that carry no information for `documentNamespace`. The namespace must come back.

The comparison first rewrites both documents by nine equivalences of SPDX 2.3. Each one is a place where the conversion to SPDX 3 gives one output for two inputs and declares no loss, so the conversion to SPDX 2.3 cannot return both.

| Equivalence | Source |
| --- | --- |
| A member `x` of `documentDescribes` equals the relationship from the document to `x` of type `DESCRIBES`. When the document holds that relationship, with or without a comment, the member adds nothing. | SPDX 2.3 clause 11.1, and `tvNorm` of E1 |
| A member `x` of the `hasFiles` of package `p` equals the relationship from `p` to `x` of type `CONTAINS`. | `tvNorm` of E1 |
| A relationship of type `CONTAINED_BY`, `DEPENDENCY_OF`, `DESCRIBED_BY`, `GENERATED_FROM`, or `PREREQUISITE_FOR` equals the relationship of type `CONTAINS`, `DEPENDS_ON`, `DESCRIBES`, `GENERATES`, or `HAS_PREREQUISITE` with the two ends swapped. | SPDX 2.3 clause 11.1, and the Swap column of `docs/development/mapping/spdx2-spdx3.md` section 6 |
| An entry of `revieweds` equals an annotation of the document with the type `REVIEW`, the reviewer as annotator, the review date as date, and the same comment. The comparison keeps the annotations of type `REVIEW` apart from the other annotations of the document, so a loss at `revieweds` covers no annotation of another type. A loss covers a review only at the field that holds it, and a review that a document holds once in `revieweds` and once as an equal annotation needs a loss at both fields (section 17). | SPDX 2.3 clause 13, which replaces review information by annotations |
| A relationship of type `CONTAINS` with no comment, from the file that the `snippetFromFile` of a snippet names to that snippet, equals no relationship. | SPDX 2.3 clause 9.2, and the `snippetFromFile` rule of `docs/conversion-rules.md` section 3 |
| A range whose pointers hold both an `offset` and a `lineNumber` equals two ranges, one with the offsets and one with the line numbers. | SPDX 2.3 clauses 9.3 and 9.4 |
| A relationship with no comment equals no relationship when the document holds a relationship with the same two ends, the same type, and a comment. | The relationship rule of `docs/conversion-rules.md` section 4: the IRI of a relationship does not depend on its comment |
| Two spellings of one value are equal: `fileTypes`, `primaryPackagePurpose`, and `referenceCategory` in either letter case, `primaryPackagePurpose` and `referenceCategory` with `_` or `-`, `licenseListVersion` with or without a final `.0`, a `Person` or an `Organization` with or without a final empty `()` when the text before it does not end in `)`, `documentNamespace` and `spdxDocument` with or without a final `#`, and a `checksumValue` in either letter case. | `docs/conversion-rules.md` sections 1 to 3: the conversion to SPDX 3 reads both spellings and declares no loss. For `checksumValue`, `docs/development/mapping/spdx2-spdx3.md` section 8: the conversion to SPDX 2.3 writes the value in lowercase |
| A range pointer with no `reference` equals the pointer whose `reference` is the `snippetFromFile` of the snippet. | The snippet rule of `docs/conversion-rules.md` section 3: the conversion to SPDX 3 does not read `reference` |

Until 2026-12-25 the table had a tenth row, the ninth in its order: an external reference with no comment equals no reference beside the same reference with a comment. The conversion to SPDX 3 now writes one node for each of the two, so the row hid a loss and is gone.

A rewrite moves no declaration to another value. When `B` lists a member of `documentDescribes` as synthesized, the entry covers the member and the relationship with no comment. It does not cover a relationship with a comment.

The statement `norm23_losses` had no such rewrite. J35 of B43 in `docs/development/open-questions.md` withdrew it.

## 5. The waivers in R9

The SPDX 2.3 JSON Schema is `schemas/spdx-schema.json` of https://github.com/spdx/spdx-spec at commit `aadf3b0b8dbbabdb4d880b0fc714255fea436ff7` (tag `v2.3`). The check downloads the file into `target/` and compares its SHA-256 with `239208b7ac287b3cf5d9a9af23f9d69863971102a5e1587a27a398b43490b89b`. The repository does not hold a copy. When the download fails and `target/` holds no copy, R9 fails.

| Waived result | Reason |
| --- | --- |
| `primaryPackagePurpose` is `OPERATING-SYSTEM`, and the schema lists `OPERATING_SYSTEM`. | Clause 7.24 of the specification writes `OPERATING-SYSTEM`. The decision is `docs/development/open-questions.md` B20. |
| A snippet has no `name`, and the schema requires one. | Clause 9.9 of the specification gives `name` the cardinality 0..1. The conversion does not invent a name. |
| An entry of `externalDocumentRefs` has no `checksum`, and the report declares a loss for that entry. | The input gives no checksum that SPDX 2.3 can write. The decision of 2026-12-05 (Q4 of `docs/development/p1/stage1.md` section 6) is to write the reference and declare the loss. |

R9 prints each waived result.

## 6. Loss patterns the mapping names

R11 covers each of these at least once.

| Pattern | Section of the mapping | Trigger |
| --- | --- | --- |
| `spdx3-to-spdx2/unsupported-element` | 8, 10.1 D10 and D11 | An element that SPDX 2.3 cannot hold: a vulnerability, a VEX relationship, a build. A relationship with such an element at one end. A file with no checksum that SPDX 2.3 can write. |
| `spdx3-to-spdx2/unsupported-property` | 8, 10.1 D5 | A property with no SPDX 2.3 field: a property of the AI profile on a package, a `dataLicense` other than `CC0-1.0`, a checksum algorithm that SPDX 2.3 does not have, an external reference with an empty locator, a license structure that holds a `CustomLicenseAddition`. |
| `spdx3-to-spdx2/relationship-type` | 8 | A relationship type that SPDX 2.3 does not have. |
| `spdx3-to-spdx2/generated-identifier` | 8, 10.1 D8 | An element whose IRI is outside the document namespace, or whose local part is not an SPDX 2.3 identifier. |

Where the mapping gives no rule for a case, the conversion declares a loss and `docs/development/ambiguities.md` records the choice. R11 covers those patterns too. The pattern `spdx3-to-spdx2/invalid-output` is the validity step of T4: the conversion declares it when it removes a part of its own output that would break `Valid2`. R13 requires that the validity step never fires.

## 7. What this contract does not cover

- T3, the statements `roundtrip_2_3_2` and `norm23_losses`, was withdrawn on 2026-12-26 (J35 of B43 in `docs/development/open-questions.md`). R7 and R8 test that a round trip has no undeclared difference, up to the rewrites of section 4. They do not prove it.
- There is no element-level comparison with bomsmith 0.1. The maintainer left out work item E8 (B41).
- The annotate, drop, and fail policies of the mapping are a later layer. The conversion returns losses and does not act on them.
- The definition `toSpdx2` gets a body in E4. The decision of 2026-12-05 sends that body back to review. Passing this contract does not approve it.
- The equivalences of section 4 are places where the conversion to SPDX 3 merges two inputs and declares no loss. Whether each one needs a loss in E3 is a point for the maintainer's review. E4 does not change E3.
- The open points of the E3 review stay open: the definitions `structural`, `rule`, and `NoInformation`, rows G1 to G21 of `docs/development/ambiguities.md`, and the deletion of `rule_losses_known` and `relationship_losses_known`. E4 does not change them and does not use the deleted theorems.

## 8. The amendment of 2026-12-12

Four reviewers tried to break the design before the conversion rules were written. Each finding below was rerun in this tree before it was accepted.

| Finding | Evidence | Change |
| --- | --- | --- |
| Two documents that differ only by a comment-less copy of a relationship give the same SPDX 3 triples, and neither report holds a loss. | `oracle convert json` on both documents, and `cmp` of the sorted N-Triples | The seventh equivalence of section 4. |
| The same holds for two spellings of a file type, a purpose, a reference category, a license list version, an actor with an empty `()`, and a namespace with a final `#`. | The same commands | The eighth equivalence of section 4. The namespace is now compared. |
| A snippet whose byte range starts at 0 loses its range in SPDX 3, with a declared loss. A file whose one checksum has an unknown algorithm keeps no checksum that SPDX 2.3 can write, with a declared loss. Both documents satisfy `Valid2`, and the conversion to SPDX 2.3 cannot write either element as it was. | `oracle convert json` on a document with both elements | R8 allows a loss of the conversion to SPDX 2.3 where the conversion to SPDX 3 declared one for the same element. R7 did not change. |
| A marker that is a part of another marker passes R12 after the conversion dropped it. | A substring test on two markers | R12 fails when one marker is a part of another. |

## 9. The amendment after the first run of R7 and R8

The first run of R7 and R8 on the conversion rules failed. Most failures were defects of the rules, and the rules changed. Two failures were differences that report `B` declares and that the comparison of section 4 did not accept. The comparison changed for those two, and for nothing else. Both changes are points for the maintainer's review.

| Finding | Evidence | Change |
| --- | --- | --- |
| The input `lossy` has the `dataLicense` `NOASSERTION`. The conversion to SPDX 3 writes it and declares no loss. The conversion to SPDX 2.3 writes `CC0-1.0` (decision D5 of the mapping), declares `unsupported-property` at the document, and lists `dataLicense` as synthesized. The comparison reported the field of the input as undeclared. | `oracle roundtrip examples/lossy/input.spdx.json --allow-loss-to-spdx2` printed one line, `input-only` at `dataLicense` | The first bullet of section 4 accepts a field that `B` declares as replaced. |
| A file whose one checksum has an unknown algorithm is written as a package, with the loss `unsupported-element`, and `A` holds a loss at that file. A snippet of that file can then not be written, and neither can its license relationship, its annotations, and the actors that only those annotations name. `A` holds no loss at the snippet. The comparison reported each of those losses of `B`. | `oracle roundtrip-fuzz 12 SEED` for the seeds 100 to 160: 23 of 151 failing documents | The R8 bullet of section 4 accepts a loss of `B` that follows from an `unsupported-element` loss of `B` at the element the node was made for, or at the file of a snippet. |
| A package holds one external reference twice, once with a comment and once without. The conversion to SPDX 3 writes one blank node with the comment and declares no loss, so the conversion to SPDX 2.3 cannot return the reference without a comment. | `oracle convert json` on a package with the two references: the output holds one `ExternalRef` with the comment `c1`, and the report holds no loss at `externalRefs` | An equivalence of section 4, removed on 2026-12-25. |

## 10. The amendment after the review of the implementation

Four reviewers tried to break the conversion at commit `3c8243d`. Each finding below was rerun in this tree before it was accepted.

| Finding | Evidence | Change |
| --- | --- | --- |
| An input with no document namespace of its own gets a namespace that the conversion generates. The value changed when one blank node got another label. R14 did not see it: it reorders the triples of the nine examples, and each example has a namespace. | `sed 's/_:ci/_:zz/g'` on `tests/regression/files/tests-data/expanded-licensing.spdx3.json`, then `oracle convert spdx3` on both files: two values of `documentNamespace` | R14 also converts a relabelled copy of each of the 15 inputs of R6. The conversion computes the generated namespace from a key that holds no blank node label. |
| The conversion with `--tv` wrote a tag-value text that does not read back, and exited 0, when the document did not satisfy `tvOk`. | A copy of `tests/convert/rich.spdx3.json` with a newline and `</text>` in one license expression, then `oracle convert spdx3 … --tv FILE --verify` | The command writes no tag-value file for such a document and exits 1. `scripts/test_convert_to_spdx2.py` holds the case. |
| The comparison accepted a field of the result as synthesized whatever value the entry of `B` held, and accepted a field of `d` as replaced when `e` had no such field. | Two hand-written pairs for `oracle compare-docs`: an invented `comment` with a synthesized entry of another value, and a package without its `comment` and `versionInfo` with two synthesized entries `""`. Both printed `undeclared=0`. | Section 4 defines when a field differs only in synthesized values, and both bullets use that definition. |
| On the real output of both conversions, a review with no reviewer was lost and the comparison of R8 printed `undeclared=0`. Three entries about other values covered it: a synthesized `""` of another review, a loss of `B` about an external reference, and a loss of `A` about a creator. | `oracle convert json`, `oracle convert spdx3`, and `oracle compare-docs … r8` on a document with two creators, an external reference with no checksum, and two reviews | The same definition, and the R8 bullet: a loss of `B` at a node made from a field needs a loss of `A` at that field. |
| In R8, a loss of `A` at any field of an element allowed a loss of `B` at every node made from another field of it. | `oracle compare-docs … r8` with `A` holding only `no-assertion` at `downloadLocation` and `B` holding one loss at the supplier actor, the annotation, or the license node: `undeclared=0` | The R8 bullet. |
| A loss of `A` at `revieweds` covered any change of the `annotations` of the document. | A pair in which an annotation is replaced by an invented one, with the real report `A` of a document whose one reviewer is malformed: `undeclared=0` | The fourth equivalence keeps the two kinds of annotation apart. |
| A synthesized `documentDescribes` covered an invented comment on the `DESCRIBES` relationship. | A pair in which `e` holds the member and the relationship with a comment, and `d` holds neither: `undeclared=0` | The sentence after the table of equivalences. |
| The rewrite of an empty `()` hid differences that the conversion to SPDX 3 keeps: `Tool: x()` beside `Tool: x`, and `Person: J (j@x.example) ()` beside `Person: J (j@x.example)`. | `oracle convert json --nt` on both documents of each pair: no loss, and the sorted N-Triples differ | The eighth equivalence names a `Person` or an `Organization` only, and not a text that ends in `)` before the `()`. |
| With the loss `unsupported-element` of `B` at the document node, the comparison left out every relationship of the document. | A pair with that loss in `B`, in which `e` drops three relationships of the document and holds an invented one: `undeclared=0` | The rule for an element that `B` could not write does not apply to the document. |
| A round trip changed four spellings with no loss in either report: `primaryPackagePurpose` `OPERATING_SYSTEM`, a `checksumValue` in upper case, a `spdxDocument` with a final `#`, and a range pointer with no `reference`. The generator of R8 wrote none of them. | `oracle roundtrip` on one hand-written document for each: `undeclared` 1 or 2 | The eighth equivalence names the three spellings, the equivalence for a pointer with no `reference` is new, and the generator of R8 writes all four. |

The review also showed round trips that this contract still does not cover. Each one is a document that satisfies `Valid2` and that the generator of R8 does not write. `docs/development/open-questions.md` B29 lists them with the output of `oracle roundtrip`.

## 11. The amendment after the seeded defects on the conversion

Each seeded defect of section 3 was built into the conversion at commit `76e5c06`, one at a time, and the check of its row was run. Two checks passed.

| Finding | Evidence | Change |
| --- | --- | --- |
| A rule that reads `software_packageVersion` and writes nothing passed R12. The package of the fixture holds losses about other properties, and R12 accepted any loss at the node. | `scripts/check_to_spdx2.py markers` on the output of the seeded conversion: `missing=0`, and the marker `mk011-version` is in neither the output nor the report | R12 accepts a loss only when the loss declares the property. |
| A conversion that does not sort `checksums` passed R14, and `oracle to-spdx2-fuzz 20000 1` printed `order-document=0`. No input of R6 holds an element with two checksums that SPDX 2.3 can write. The conversion sorts the triples before it reads them, so a new triple order alone cannot change the order of two checksums. | `oracle to-spdx2-orders` on the 9 examples and the relabelled copies of the 15 inputs, on the seeded conversion: the same bytes everywhere | The fixture holds a file with two such checksums, and the relabelled copy of R14 reverses every array. The reader names the blank nodes of an array in the order of the array, so the reversed array gives the two checksums the other order of labels. |

## 12. The amendment after the prose of the rules was checked against runs

The author of section 11 of `docs/conversion-rules.md` checked each sentence against a run, and the author of the third change of the comparison reported one place where the code was wider than section 4. Each finding below was rerun in this tree before it was accepted.

| Finding | Evidence | Change |
| --- | --- | --- |
| A snippet with two byte ranges got them in the order of the labels of the two range nodes. A document with two `creationInfo` nodes took `created` from the node whose label sorts first. R14 did not see either: no input of R6 holds two blank nodes under one property that the conversion orders or chooses from. | `oracle convert spdx3` on two inputs that differ only in two swapped labels, for each case: two documents | `oracle to-spdx2-fuzz` also converts a copy of each graph with the labels in reverse order, and a part of its graphs hold a second blank node under one property. R14 requires `label-document=0` and `label-report=0`. |
| The comparison rewrote a review with no comment as a review with the comment `""`. The conversion to SPDX 3 tells the two apart, and the conversion to SPDX 2.3 writes `""` and lists it as synthesized. With the rewrite, the comparison would accept that `""` with no synthesized entry. | `oracle convert json` on the two documents: the outputs differ in `statement`. `oracle roundtrip` prints `synthesized-to-spdx2=4` for the review with no comment and `3` for the other | The comparison has no such rewrite. The first bullet of section 4 accepts a field of `e` that keeps every part of the field of `d` and adds only synthesized values. Section 20 removes that acceptance. |

## 13. The amendment after the review of the tests and of the comments

One reviewer judged every test and check of E4 against two edits: break the behavior, and change only the internals. It built a wrong output or a wrong checker for each finding and showed that the check still passed. Another reviewer read the comments of the comparison against section 4.

| Finding | Evidence | Change |
| --- | --- | --- |
| R11 compared where the rich fixture has a synthesized value and not the value. | The report of the fixture with every `value` set to `WRONG`: `synthesized: 0 difference(s)` | R11 compares (location, value) pairs. |
| The document check of R11 ignored a member that is written twice. | The output of the fixture with every relationship and every checksum of a package written twice: `document: 0 difference(s)` | R11 counts a repeated member as a difference. This contract did not name the document check before. R11 names it now. |
| R8 requires a generator that writes each spelling of the eighth equivalence. The generator wrote no `fileTypes` and no `primaryPackagePurpose` in lower case and no `referenceCategory` with `_`, and the check did not fail when a case was in no document. | The generator code, and `grep` of the nine example inputs | The generator writes them, and R8 fails when a count is 0. |
| The two `order-` counts of `oracle to-spdx2-fuzz` and the reverse-order run of `oracle to-spdx2-orders` cannot fail while the conversion sorts the triples first. | `convertGraph` in `formal/Bomsmith/Spdx3To2/Convert.lean` and `canon_eq_of_equiv` | R14 says so. The counts stay. |
| The comment on the R8 rule in the code held two readings that section 4 did not: a node made from several fields, and the shared creation information node. | `nodeAllowed` in `formal/Bomsmith/Spdx3To2/Roundtrip.lean` at commit `a45b60e` | The R8 bullet of section 4 states both. |

## 14. The amendment after the validity step was probed

The author of the third change of the rules took each repair of the validity step `makeValid` and looked for an input that reaches it. R13 did not see these inputs. A random graph of `oracle to-spdx2-fuzz` is the conversion of a random SPDX 2.3 document with triples removed or repeated, and no such graph holds one of the values below. Each finding was rerun in this tree before it was accepted. The first was rerun on the conversion at commit `c4ce3a3`, which is before its fix, and the others at commit `0d0a66e`.

| Finding | Evidence | Change |
| --- | --- | --- |
| A document with the name `NOASSERTION` got the name `document` and the loss `invalid-output`. A document, a package, or a file with the name `""` got the value of the validity step with no loss. | `oracle convert spdx3` at commit `c4ce3a3` on a document node with `"name": "NOASSERTION"`, and on one with `"name": ""` | Fixed in `0d0a66e`. The rule for a name declares the value as `unsupported-property` and reads the node as one with no name. |
| Two elements can get one identifier. The identifier that the conversion makes from a hash for one element can equal the identifier that another element has under the namespace. The validity step then removes one package and declares five `invalid-output` losses. | `oracle convert spdx3` on a package `<ns>SPDXRef-<16 hex>` beside a package outside the namespace whose IRI has that hash | The rule for identifiers gives each element an identifier of its own. An element keeps the identifier it has under the namespace. |
| A snippet whose range holds an IRI in place of a number counts as written. The rule for the range takes a literal only, so the snippet has no range, and the validity step removes the snippet with `invalid-output`. | `oracle convert spdx3` on a snippet whose `beginIntegerRange` is an IRI | One reader decides whether a snippet has a range and what the range is. A snippet with no range that the rule can write is not written, with the losses of a snippet with no range. |
| A document whose IRI is `#SPDXRef-DOCUMENT` has the namespace `#`. The conversion writes the namespace `https://spdx.org/spdxdocs/bomsmith-document` and lists it as synthesized. The report holds no `invalid-output`. | `oracle convert spdx3` on such a document | None. The namespace of a document is a rule of the document-level conversion (`Spdx2.project`) (D2). B30 of `docs/development/open-questions.md` records the case. |

`scripts/test_convert_to_spdx2.py` holds one test for each of the first three rows. The test builds the input and requires a report with no `invalid-output`. `scripts/check_to_spdx2.sh` runs the file. The seeded defect of each test is the conversion at the commit before its fix.

## 15. The amendment after the generator wrote more spellings

The generator of `oracle roundtrip-fuzz` writes more spellings since section 13, so each seed gives different documents than before. Seed 2 then gave one document with an undeclared difference. The finding was rerun in this tree at commit `2d36c0e`.

| Finding | Evidence | Change |
| --- | --- | --- |
| The input holds a relationship of type `PATCH_FOR` with no comment and a relationship of type `PATCH_APPLIED` with a comment, both with the same two ends. The conversion to SPDX 3 writes both as one `patchedBy` relationship with the comment, and `A` holds `relationship-type` at the `PATCH_APPLIED` relationship. The conversion to SPDX 2.3 writes one `PATCH_FOR` relationship with the comment. The comparison reported the `PATCH_FOR` relationship of the input as not in the result. | `oracle roundtrip-fuzz 2000 2` prints `undeclared=1` and the kind `input-only`, `relationship`, `PATCH_FOR`. `oracle roundtrip` on the two relationships alone prints `undeclared=1` | Section 4 accepts the case, as stated below. The result keeps the two ends and the type of the relationship, and the loss of `A` says where the comment comes from. |

The fourth bullet of section 4 gains one sentence, which is written there. For a relationship of `d` that has no comment and no equal in `e`, it is enough that `e` holds a relationship with the same two ends, in the same order, the same type, and a comment, and that `A` holds a loss at a relationship of `d` with the same two ends, in either order. Section 16 narrows this sentence: the comment must be the comment of that relationship of `d`. A relationship of `d` with a comment gets no such rule. Its comment must come back, or `A` must hold a loss at its location.

`scripts/test_roundtrip_compare.py` holds the case and three controls that the comparison must still report: the same documents when `A` holds no loss at those ends, a result whose relationship has another type, and an input relationship with a comment that the result does not hold.

## 16. The amendment after the final review

Two reviewers attacked the conversion at commit `3e3541f`, after the last round of fixes to the rules. One looked for a value that is lost with no declared loss or appears with no declaration in the code that the last three rounds changed. The other looked for an output that depends on labels or on order, and for a wrong result that the comparison accepts. Each finding below was rerun in this tree on the converter of that commit before it was accepted.

| Finding | Evidence | Change |
| --- | --- | --- |
| A range number `"1_0"` is read as 10. The reader of a number accepts `_` between digits, which no lexical form of an XSD integer allows. The report holds no loss and no synthesized entry. | `oracle convert spdx3` on a snippet whose range holds `"beginIntegerRange": "1_0"`: `losses=0`, and the snippet holds `"offset": 10` | A number is a literal of one or more ASCII digits. Any other literal is declared as a number that is not a literal is. |
| A member of `rootElement` that the conversion does not write is lost with no declared loss: an IRI that is the subject of no triple, a `Person`, a `Relationship`. `documentDescribes` then holds a synthesized member, and nothing names the root. | `oracle convert spdx3` on a document whose only root is an IRI with no node: `losses=0` | Each member of `rootElement` of the document node that the output does not hold is `unsupported-property` at the document node, with the detail `rootElement <IRI>`. The same holds for a member of `element` that is the subject of no triple. |
| The `name` of the root Sbom has no loss when it equals the `name` of the document node, also when that name is `""` or `NOASSERTION`, which section 14 no longer writes. | `oracle convert spdx3` on a document and a root Sbom that are both named `NOASSERTION`: one loss, at the document node | The name of the root Sbom has no loss only when the output holds it as the name of the document. |
| Two entries of `externalDocumentRefs` get one `externalDocumentId`: two `NamespaceMap` nodes with one prefix, or a prefix that equals the name that the conversion makes from a hash for another namespace. `Valid2` and the SPDX 2.3 JSON Schema accept the document. A relationship end then names an element of the wrong document. | `oracle convert spdx3` on two `NamespaceMap` nodes with the prefix `DocumentRef-x`: two entries with that identifier, `losses=0` | No two entries share an identifier. The first namespace in code point order keeps a prefix that two namespaces hold. The other namespace gets a generated name, and the prefix it does not get is `unsupported-property` at the document node. A generated name that is taken is made again with a counter, as an element identifier is (row G42 of `docs/development/ambiguities.md`). |
| The identifier that the conversion makes for an external element can equal the identifier of another element of that document. Two relationships then become one. | `oracle convert spdx3` on two relationships to `<other namespace>SPDXRef-a!b` and to `<other namespace>SPDXRef-<hash of the first IRI>`: one relationship | The elements of one external document get identifiers by the rule for the elements of this document. No two share one. |
| The label that the conversion makes for a blank node comes from a text that joins the fields of the node with the characters U+001F and line feed. A literal that holds those characters makes two different nodes give one text. Their order then follows the labels of the input, and so do the bytes of the document, the report, and the tag-value text. R14 did not see it: no generated graph holds such a literal. | `oracle convert spdx3` on two `CreationInfo` nodes, one with a forged `comment`, under two labellings: three different files | The text encodes each field so that no value of a field can stand for a separator. |

| The JSON-LD reader names a node object with no `@id` `_:g0`, `_:g1`, and so on, and does not look at the labels that the input holds. An input that names a blank node `_:g0` then gets two nodes merged into one. The report changes when one label of the input is renamed to `_:g0`, and the output of another input changes when `@graph` is reversed. The relabelling of the conversion runs after the reader and cannot undo the merge. R14 did not see it: its relabelled copies use labels of another form. | `sed 's/"_:ci"/"_:g0"/g'` on `tests/convert/rich.spdx3.json`, then `oracle convert spdx3` on both files: `losses=39` and `losses=47` | The reader gives a node object with no `@id` a label that the input does not hold. The triples of an input that holds no label of the form `_:g<number>` do not change. The reader is `formal/Bomsmith/Spdx3/JsonLd.lean` of P0, and every command that reads SPDX 3 uses it. |

`scripts/test_convert_to_spdx2.py` holds one test for each row. The test builds the input and fails on the converter of commit `3e3541f`.

The fix of the second row met check R8 twice. The row reads as follows now.

- A member of `rootElement` is held, and is no loss, when a written `describes` relationship of the document names it. `DESCRIBES NONE` of SPDX 2.3 gives the root `NoneElement`, and the conversion to SPDX 2.3 writes that relationship. Without this sentence `oracle roundtrip-fuzz 2000 1` printed `undeclared=50`.
- A root that is not written and that has a loss `unsupported-element` of its own gets no second loss, as a blank node gets none. An example is a snippet with no range. Section 4 already leaves out the members of `documentDescribes` that name such an element. Without this sentence the same command printed `undeclared=3`.
- A root that is not written and that has no loss of its own keeps the loss of the row. An example is an actor that the creation information names.

The same fix found three more members that vanished: a blank node that is the subject of no triple in `rootElement` or in `element`, and a member of `import` that is the subject of no triple. Each is `unsupported-property` at the node that holds the property.

A number of a range has no sign. `+5` is declared as `1_0` is.

The second reviewer attacked the comparison of section 4 with documents and reports written by hand. Each pair below made `oracle compare-docs` print `undeclared=0` at commit `3e3541f`.

| Finding | Evidence | Change |
| --- | --- | --- |
| A loss of `A` at `annotations` covered an entry of `revieweds` that the result does not hold, or holds with another reviewer and comment, whenever the input also holds an annotation of type `REVIEW`. The fourth equivalence gives `revieweds` both locations. Section 10 closed the same gap in the other direction. | An input with one review, one `REVIEW` annotation, and one annotation with a loss of `A`, beside the result without the review: `undeclared=0`. Without the `REVIEW` annotation: `undeclared=1` | A loss covers a member of the rewritten `revieweds` only at the field that the member comes from: `revieweds` for an entry of `revieweds`, `annotations` for an annotation of type `REVIEW`. |
| The sentence of section 15 accepted a comment that no relationship of the input holds. It asked for a loss of `A` at the two ends, and not for the comment. | An input with `p DEPENDS_ON q` with no comment and `p PATCH_APPLIED q` with no comment, beside a result with an invented comment at `p DEPENDS_ON q`: `undeclared=0` | The comment of the relationship of `e` must be the comment of a relationship of `d` with the same two ends, in either order, at which `A` holds a loss. Section 4 and section 15 say so now. |
| A loss `unsupported-element` of `B` at an element made the comparison leave out every field of the element and every relationship that names it, also when the result holds the element. The conversion to SPDX 2.3 locates a loss about a blank node at the element that owns it, so `B` can hold that pattern at an element that is written in full. | A package with a blank node under `summary`, beside a result with another name, version, license, and supplier of that package: `undeclared=0` | The comparison leaves out the fields of an element only when `B` holds `unsupported-element` at it and `e` does not hold the element. |

`scripts/test_roundtrip_compare.py` holds each pair, and a control beside it that the comparison accepted before and still accepts.

The third row needed one reading. `e` holds the element when it holds an element of the same kind with the same identifier. With the identifier alone, `oracle roundtrip-fuzz 2000 1` printed `undeclared=2830`: each difference was at a file with no checksum that SPDX 2.3 can write, which comes back as a package with the identifier of the file (section 9). Section 4 says so now, and a control holds that case. Section 20 removes the rule for the package.

The fix of these rows left three pairs that the comparison still accepts with `undeclared=0`. Each follows from a sentence of section 4 that this amendment does not change. B31 of `docs/development/open-questions.md` lists them. Section 20 closes one of the three.

The second reviewer also found two round trips from SPDX 2.3 that R8 reports and that its generator does not write. B29 of `docs/development/open-questions.md` lists them.

The prose review of the same commit found one more difference that stays. A `licenseListVersion` `a.b.0` is written `a.b` with no entry in `synthesized`. Row G22 of `docs/development/ambiguities.md` chose that spelling, and the limits of `docs/conversion-rules.md` section 11 state it.

## 17. The amendment after the review of the fixes

Two reviewers attacked the code that the fixes of section 16 changed, at commit `96afe3e`. Each finding below was rerun in this tree on the converter of that commit before it was accepted.

| Finding | Evidence | Change |
| --- | --- | --- |
| A root that is a `Relationship` with two `to` values, one of which is the subject of no triple, has the loss `unsupported-element` for that value. The second bullet of section 16 then gave the root no `rootElement` loss, although the loss is about one value and the relationship is written. | `oracle convert spdx3` on that document: one loss, `to https://nowhere.example/x`, and no loss that names the root | A root gets no `rootElement` loss for a loss of its own only when that loss says that the whole node is not written: a node that no rule reads, or an element that is not written. Any other root that the output does not hold keeps the loss of the row. |
| A root that is a blank node that another rule reads has no loss: a `Person` that the creation information names, or the `CreationInfo` node itself. Section 16 gave a blank node no second loss, and such a node has no first one. | `oracle convert spdx3` on a document whose root is the blank node of a creator: `losses=0`. With an IRI in place of the label: one loss | The rule for a root does not ask whether the root is a blank node. A blank node keeps the loss of the row unless it has a loss that says that the whole node is not written. |
| A member of `element` that is an external element has no loss, also when the output names that element nowhere. The row of section 16 has no such exception. | `oracle convert spdx3` on a document whose `element` holds one IRI under the namespace of an external document: `losses=0` | A member of `element` that is the subject of no triple is `unsupported-property`, with no exception. |
| The identifier that the conversion makes for a custom license can equal a `LicenseRef-` operand that a license expression of the input uses with no definition. The expression then names the custom license, and the entry with the text `NOASSERTION` that the operand gets otherwise is gone. | `oracle convert spdx3` on a custom license with a generated identifier, beside a package whose expression is that identifier: one entry of `hasExtractedLicensingInfos`, with the text of the custom license | No generated identifier equals an operand of an expression of the input. The counter of row G42 skips those operands too. |
| The name that the conversion makes for an external document can equal a `DocumentRef-` name that a license expression of the input uses. The expression then resolves to that document with no loss. | `oracle convert spdx3` on an import with no prefix, beside an expression `DocumentRef-<generated name>:LicenseRef-y`: `losses=0`. With another name in the expression: two losses | No generated name equals a `DocumentRef-` name that an expression of the input uses. The counter of row G46 skips those names too. |
| An `ExternalMap` with two `externalSpdxId` values is read by its first value. The second is lost with no declared loss. | `oracle convert spdx3` on a map with the identifiers of two documents: `losses=0`, and one entry of `externalDocumentRefs` | Each `externalSpdxId` after the first in code point order is `unsupported-property` at the document node. |
| A node with an IRI that another node names as `creationInfo` or `verifiedUsing` is marked as read, although it is not a node of the class that the property takes. Its own values then get no loss. Since the fixes of section 16 the root `Sbom` is read after the creators, so an actor that names the `Sbom` as its `creationInfo` hides the name, the comment, and the type of the `Sbom`. The converter of commit `3e3541f` declared those three. | `oracle convert spdx3` on that document: one loss, at the actor. On the converter of commit `3e3541f`: four losses, three at the `Sbom` | A value of a property that takes a child node is read as that child only when it is a node of that class. Any other value is `unsupported-property` at the property, and the node it names keeps its own rule and its own losses. |

`scripts/test_convert_to_spdx2.py` holds one test for each row. The test builds the input and fails on the converter of commit `96afe3e`.

The same review found four faults of the comparison of section 4. Each pair was rerun with `oracle compare-docs` in the mode `allowed-losses`.

| Finding | Evidence | Change |
| --- | --- | --- |
| A result that drops an entry of `revieweds` is accepted when the input also holds an equal annotation of type `REVIEW` and `A` holds a loss at `annotations`. The member has two origins, and a loss at either was enough. | `undeclared=0`. With no equal annotation in the input: `undeclared=1` | A loss of `A` covers a member that the result lacks only when it stands at the field from which the result lacks it. An entry of `revieweds` that the input holds once in `revieweds` and once as an equal annotation is counted twice. |
| A right result is rejected. The input names a snippet in `documentDescribes` or in `hasFiles`, and `B` holds `unsupported-element` at the snippet and at the relationship that stands for the member. The loss at the relationship is reported. | `undeclared=1`. With the same relationship written out in the input: `undeclared=0` | The rule of section 4 for a loss of `B` at a relationship node holds for a relationship that stands for a member of `documentDescribes` or of `hasFiles` as it holds for a written relationship. |
| An invented package is accepted when it has the identifier of a snippet at which `B` holds `unsupported-element`. Section 4 leaves out only the package that stands for a file. | `undeclared=0`. With another identifier: `undeclared=6` | An element of the result is left out of the comparison only when it is a package, the input holds a file with the same identifier, and `B` holds `unsupported-element` at that file. Section 20 removes this rule. |
| Invented relationships are accepted when one end is the local name of a relationship node at which `B` holds `unsupported-element`. | `undeclared=0`. With an end that no node has: `undeclared=1` | A loss of `B` covers a relationship of the result only when it stands at an element that is an end of the relationship. A loss at a relationship node covers no other relationship. |

`scripts/test_roundtrip_compare.py` holds one test for each row, and one control for each that a real round trip still gives `undeclared=0`.

The review also found an input whose report changes with the labels of its blank nodes. Four equal blank `Annotation` nodes hold two `creationInfo` values each, out of four equal blank `CreationInfo` nodes in a ring. With two labels swapped the report holds one more loss. The document and the tag-value text do not change. The labels of row G41 separate two nodes by their content and their owners, and the ring gives all four the same label, so the counter decides. Check R14 holds on every input of the checks and does not cover this input. The conversion is not changed: a label that separates such nodes needs a search over the orders of equal nodes. B30 of `docs/development/open-questions.md` records the input and the choices.

One more finding of the same review is not changed. A root that is an external element and whose local part is generated from a hash has no `generated-identifier` loss, and the report lists the member of `documentDescribes` as synthesized. B30 of `docs/development/open-questions.md` records it.

## 18. The amendment after the audit of this contract

An audit read sections 1 to 7 and asked of each sentence whether a check fails when the sentence is false. Five sentences of section 2 had no such check, and two of them were false.

| Finding | Evidence | Change |
| --- | --- | --- |
| R8 said the check counts every spelling of the eighth equivalence. It counted none of three: a `licenseListVersion` with a final `.0`, a `documentNamespace` with a final `#`, and a `Person` or `Organization` with an empty `()`. | The list `hardCaseNames` at commit `faeff1d` | Three counts. A generator that writes none of the three makes `oracle roundtrip-fuzz 2000 1` exit 1 with one line for each case. |
| R12 said every literal of the fixture is a marker. The check skipped a literal that is given twice, and one hash value is given twice. | `scripts/check_to_spdx2.py` at commit `faeff1d`; two `ExternalMap` nodes of the fixture hold the same `hashValue` | The check fails on a value that is no marker and that the list `ALLOWED_REPEATED` does not name. With the name in the list changed, the check exits 1 and prints the value. |
| R13 and R14 said a part of the random graphs holds a copied blank node. `oracle to-spdx2-fuzz` printed the count and passed when it was 0. | `toSpdx2Fuzz` at commit `faeff1d` | A run of 500 graphs or more fails when the count is 0. A generator that never copies makes `oracle to-spdx2-fuzz 1000 1` exit 1. |
| R14 said one file of the fixture holds two checksums that SPDX 2.3 can write. No check read the fixture for it, and section 11 shows that R14 does not see the order of checksums without such a file. | No check named the file | The mode `checksums` of `scripts/check_to_spdx2.py`. On the output of the fixture with one checksum of that file removed, it exits 1. |
| Section 6 said R11 covers every loss pattern. No check compared the patterns of the code with the expected files. | No check listed the patterns | The mode `patterns` of `scripts/check_to_spdx2.py`. With one of the two tables of expected losses left out, it exits 1 and names two patterns. |

`scripts/test_check_to_spdx2.py` holds the seeded cases of the three changes to `scripts/check_to_spdx2.py` as tests.

## 19. The amendment after the last check of the prose of the rules

Section 11 of `docs/conversion-rules.md` was checked against runs of the converter of commit `0eedc7d`, after the fixes of section 17. Two runs contradict a row of the first table of section 17. Each was rerun in this tree before it was accepted.

| Finding | Evidence | Change |
| --- | --- | --- |
| An `ExternalMap` with no namespace is one loss at the document node, and the detail names its first `externalSpdxId`. A second `externalSpdxId` of that map is in no loss. The row of section 17 has no exception for such a map, and a `NamespaceMap` that is a loss as a whole declares each `prefix` and each `namespace` after the first. | `oracle convert spdx3` on a map with the identifiers `https://a.example/x` and `https://b.example/docB#SPDXRef-DOCUMENT` and with no `locationHint`: two losses, and neither holds `docB` | Each `externalSpdxId` after the first in code point order is `unsupported-property` at the document node, also when the whole map is a loss. |
| A snippet that is not written declares a number of a range that is not a number, and declares nothing else for a range. A range value that is a node with no type or of another class, and a range with one number, are in no loss. A written snippet declares each of them. | `oracle convert spdx3` on a snippet whose only range has no type: one loss, `no software_byteRange`, and neither number is in the report. On a snippet whose only range holds `+5` and `4722`: `+5` is in a loss and `4722` is in none. With a second, complete range the snippet is written, and the report holds both numbers | A snippet that is not written declares, for each value of `software_byteRange` and of `software_lineRange` that gives no range, the losses that a written snippet declares for that value. A range that is complete gets no loss, as the loss of the snippet says that no part of the snippet is written. |

`scripts/test_convert_to_spdx2.py` holds one test for each row. The test builds the input and fails on the converter of commit `0eedc7d`.

The fix of the first row of the second table of section 17 showed the same fault at a relationship. The pairs were rerun with `oracle compare-docs` in the mode `allowed-losses` on the comparison of commit `82034db`.

| Finding | Evidence | Change |
| --- | --- | --- |
| A relationship that the rewrite of section 4 makes from two fields of the input is covered by a loss of `A` at either field. A result that drops it is accepted, although the field with no loss gives the relationship by itself. The three places are a member of `documentDescribes` beside the written `DESCRIBES` relationship, a member of `hasFiles` beside the written `CONTAINS` relationship, and `p DEPENDS_ON q` beside `q DEPENDENCY_OF p`. | `undeclared=0` for each of the three pairs | A loss of `A` covers a relationship that the rewrite makes from several fields of the input only when `A` holds a loss at each of them. |

`scripts/test_roundtrip_compare.py` holds one test for the row, and one control that a real round trip of each input still gives `undeclared=0`.

## 20. The amendment after the conversion to SPDX 2.3 stopped making up values

The maintainer decided on 2026-12-25 to remove two rules of section 4. Each one accepted an output that the conversion to SPDX 2.3 gave before the commits `9cfc72c` and `5649c62` and does not give since. The first amended section 17, and the second came from section 12.

| Rule that is gone | Evidence that it hid a fault | Change |
| --- | --- | --- |
| The comparison left out a package of the result with the identifier of a file that `B` did not write. | The output of the converter of commit `2d1557d` for a file whose only checksum has an unknown algorithm: `undeclared=0` before the change and `undeclared=3` after it | A package of the result needs an equal package in the input, or a declaration at its fields. |
| A field of `e` could keep every part of the field of `d` and add synthesized values, and an entry of `synthesized` at `annotations` covered a review. | The output of the same converter, changed to write no retreated entry of a review, for a review with no comment: the comment `""` comes back, `undeclared=0` before the change and `undeclared=2` after it | A field of `d` with no equal field in `e` needs a loss of `A`, a place in the list of fields that carry no information, or a value that `B` replaced and declares at the element. |

`scripts/test_roundtrip_compare.py` holds one test for each row.

## 21. The amendment that declares each lost IRI

The maintainer decided on 2026-12-25 that no loss stays undeclared, and approved a new loss kind for the IRIs that SPDX 2.3 does not keep.

| Finding | Evidence | Change |
| --- | --- | --- |
| The IRI of an actor, an annotation, a relationship, or a license expression was in neither the output nor the report. | `oracle convert spdx3` on `tests/convert/rich.spdx3.json`: 29 such IRIs | The pattern `spdx3-to-spdx2/node-iri`. `convert_declares_iris` proves that each IRI of a node comes back or has a loss. |
| An `externalSpdxId` that no field uses was in neither the output nor the report (B30). | `test_an_external_identifier_that_no_field_uses_is_a_loss` | `unsupported-property` at the document, with the detail `import/externalSpdxId <IRI>`. In R8, `B` may hold this loss only when `B` holds `unsupported-element` at one end of a relationship of `d` that names the IRI, and no field of `e` names the IRI. A field names it when a string of the field holds its `DocumentRef-` form, alone or as one word between spaces and parentheses, as in a license expression. |
| The loss of a blank node that no node names held the document in the loss list file (G50). | `test_every_document_comes_back` | `original` holds the blank node. |

The maintainer approved the exception of R8 in the second row on 2026-12-25 (B36 of `docs/development/open-questions.md`). It covers only the loss of an `externalSpdxId` that no written part names. `test_roundtrip_compare.py` tests that the comparison fails with another IRI, with no lost relationship, and with a written part that names the same IRI: a relationship, a member of `documentDescribes` or `hasFiles`, a snippet, or a license.

The names of the commands, the files, and the loss kind `element-id` changed on the same day. Section 12 of `docs/conversion-rules.md` lists them. The earlier sections use the new names.

## 22. The amendment that declares the parts of a node and of the input

The decision of section 21 covers every loss. A search for undeclared losses found the parts below in neither the output nor the report. The class `LostParts` of `scripts/test_convert_to_spdx2.py` tests the conversion to SPDX 2.3, and `scripts/test_loss_list.py` tests the conversion to SPDX 3.

| Finding | Change |
| --- | --- |
| A class that the output does not say, such as `ai_AIPackage`, a second class of a node, or the `software_Sbom` that is the substitute document | `unsupported-property`, with the detail `type <class>` |
| A second address or a second type of the `ExternalIdentifier` that gives the email of an actor | `unsupported-property` |
| An entry of `simplelicensing_customIdToUri` that the expression does not use, or whose IRI does not end in the name of the license | `unsupported-property` |
| The spelling of a hash value that is not in lowercase | `unsupported-property`, beside the entry in `synthesized` |
| A part of the JSON-LD file that the reader skips | The pattern `spdx3-to-spdx2/unread-input` |
| Text after `</text>` in a tag-value file | `unread-input` at the line |
| A `spdxVersion` other than `SPDX-2.3` | `unknown-value` at `spdxVersion`. The value `SPDX-2.3` and the empty value stay without information. |
| The lines after the first line of a lost `<text>` value in a tag-value file | The detail and `original` hold each line. |

Two inputs that differ only in form are not a finding. The maintainer accepted the forms that the section "Limits" of `docs/conversion-rules.md` lists, on 2026-12-25 (B36 of `docs/development/open-questions.md`). The class `EqualForms` of `scripts/test_convert_to_spdx2.py` has a test for each form, with a control that differs.

## 23. The amendment for a member that comes back with another name

The conversion to SPDX 3 does not keep the `DocumentRef-` name of a member of `documentDescribes` or of `hasFiles`. When two entries of `externalDocumentRefs` have one namespace, the result can name the element with the other `DocumentRef-` name. `A` declares the loss `spelling` at the member, and the result holds a relationship. Section 4 accepted only a loss at a relationship with the same two ends, so the comparison reported the relationship as undeclared.

For a relationship of `e` that has no comment and no equal in `d`, it is enough that `d` holds a member of `documentDescribes` or of `hasFiles`, that `A` holds the loss `spelling` of that member, and that the relationship is the only one of `e` that has the owner of the field at its first end, the type of the member, and the same element as the member at its second end. A loss of the member is a loss at the field whose detail is the member. Two names are the same element when they resolve to one IRI, each in its own document. The count of the relationships of `e` compares both ends in this way.

The maintainer approved on 2026-12-26 that the comparison accepts a relationship that names the same element as a member with a declared loss. A review then found that the loss `relationship-source` stands at almost every member and does not say that the name changes. The rule therefore asks for `spelling`, and the conversion to SPDX 3 now declares `spelling` at `hasFiles` too. The class `MemberThatComesBackWithAnotherName` of `scripts/test_roundtrip_compare.py` tests each condition.
