# P1 stage 1: element-level mapping

The Lean files, the commands of `oracle`, and the scripts for them that this document names are on the branch `lean-model`. `main` has the Rust implementation ([rust-implementation.md](../rust-implementation.md)).

- The plan and the draft theorem statements are in the Claude Doc "bomsmith redesign draft, Lean formal model", in "P1 stage 1: element-level correspondence (plan)" and "P1 stage 1: draft theorem statements (awaiting review)".
- Work items. E0, the mapping tables as Lean data. E1, the SPDX 2.3 element model and JSON. E2, the CycloneDX 1.6 model. E3, 2.3 to 3. E4, making 3 to 2.3 element-level. E5, SPDX 3 and CycloneDX in both directions. E6, review of the theorem statements. E7, proofs. E8, an element-level differential test. E9, the ambiguity ledger.

## 1. Decisions (2026-12-03)

| # | Decision |
| --- | --- |
| 1 | I5 (SPDX identifiers do not collide). Add a suffix by a fixed rule only when a generated identifier collides. When there is no collision, the output matches 0.1. Prove that identifiers do not collide from the construction. |
| 2 | Equality for T3 (the round trip 2.3 to 3 to 2.3). Equality that ignores array order and duplicates. |
| 3 | PATCH_APPLIED. Treat it as a declared loss on 2.3 to 3 (`spdx2-to-spdx3/relationship-type`). Recorded in mapping table section 6. |
| 4 | The checksum algorithm table. Add 0.1 `HASHES` from `maps.rs` to mapping table section 5 as it stands (17 rows. The note in section 3). |

## 2. Progress of E0

| Table | Section of the mapping table | Lean | Fact that was proved | Check against 0.1 |
| --- | --- | --- | --- | --- |
| Relationship types (45 rows) | section 6 | `Mapping/Relationship.lean` | `Rel2.toSpdx3_inj` (the only pair that cannot be distinguished is PATCH_FOR and PATCH_APPLIED), `Rel2.ofSpdx3_toSpdx3` (reading back returns the original type, except that PATCH_APPLIED becomes PATCH_FOR), `Rel2.ofSpdx3_toSpdx3_of_not_loss` (every type that has no declared loss returns to the original) | 45 rows agree |
| `primaryPackagePurpose` (12 rows) | section 3 | `Mapping/Enums.lean` | `Purpose2.ofSpdx3_toSpdx3` (every value returns to the original) | 12 rows agree |
| External reference types (13 rows) | section 4 | same file | `RefTarget.toType2_ofType2` (every known type returns to the original, together with its category) | 13 rows agree |
| File types (11 rows) | section 5 | same file | `FileType2.ofSpdx3_toSpdx3` (every value returns to the original) | 11 rows agree |
| Checksum algorithms (17 rows) | section 5 | same file | `Hash2.ofSpdx3_toSpdx3` (every value returns to the original), `Hash2.ofSpdx3_eq_none` (the only algorithms absent from 2.3 are the five `sha3_224`, `crystalsDilithium`, `crystalsKyber`, `falcon`, and `other`) | 17 rows agree |

- The SPDX 3 side can hold only a value of a generated vocabulary type (`Model.V`, which `gen-lean` builds from the official model). Writing a value that is not in the official vocabulary is a type error. `all_iri` (`rfl`) checks that the list of IRIs of the generated type's values agrees with the official vocabulary.
- Check against 0.1. `(cd formal && lake exe oracle tables) > lean.tsv` and `python3 -I scripts/compare_tables.py lean.tsv <0.1>/crates/bomsmith-fmt-spdx2/src/maps.rs`. All 98 rows agree. As a check of the comparison, changing one cell of one row produces a disagreement. The matching 0.1 test is `relationships_round_trip` (line 62 of `tests/regression/TESTS.tsv`).

## 3. What E0 found (both decided on 2026-12-03. Items 3 and 4 of section 1)

1. PATCH_APPLIED does not round-trip. The mapping table, and the migration table in SPDX "Using SPDX", map both PATCH_FOR and PATCH_APPLIED to `patchedBy` (with `from` and `to` swapped). They cannot be distinguished on the SPDX 3 side, so reading back yields PATCH_FOR. 0.1 does the same. As it stands, T3 does not hold for a document that contains PATCH_APPLIED. Options. (a) On 2.3 to 3, declare a loss for PATCH_APPLIED (`spdx2-to-spdx3/relationship-type`. Under annotate, keep the original type in an annotation), and make T3 equality after removing losses. (b) Remove PATCH_APPLIED from the T3 premise `WellFormed2`. The recommendation is (a). The user can see that information was dropped, and the theorem does not have to be weakened. Decision: (a).
2. The hash-algorithm table was not in the mapping table. The mapping between `algorithm` of `checksums` (SPDX 2.3 `SHA1` and the others) and SPDX 3 `HashAlgorithm` (`sha1` and the others) existed only in `HASHES` of 0.1 `maps.rs`. It was not in `docs/development/mapping/spdx2-spdx3.md`. Following the E0 rule that a rule which is not in a table cannot be written, a proposal was made to add the table to the mapping table. Decision: add the 0.1 table as it stands. The report said "19 rows", but 0.1 `HASHES` is 17 rows (all 17 algorithms of SPDX 2.3 section 7.10), and 17 rows were added. The count was wrong.

## 4. E1: the SPDX 2.3 element model and JSON

- Model. `formal/Bomsmith/Spdx2/Json.lean`. It holds the SPDX 2.3 JSON serialization as it is (document, package, file, snippet, relationship, annotation, external reference, extracted license, and the rest. The fields match 0.1 `model.rs`). Enumerations and license expressions are kept as the written strings. Interpretation is done by the mapping (`Mapping/`). A field the model does not know is ignored on read, as in 0.1.
- JSON values. `formal/Bomsmith/Json/Value.lean`. A private value (`JV`) that holds an object as an association list. Conversion to and from text goes through `Lean.Json` and is an unverified boundary (the same treatment as the P0 N-Triples reader).
- Theorem. `Doc.read_write` (`Doc.read d.write = .ok d`. Reading a written value returns the same document. There is no premise). The maintainer approved the statement on 2026-12-03, and it is proved. Standard axioms only. `leanchecker --fresh` also passes.
- Shape of the proof. `formal/Bomsmith/Proofs/Spdx2Json.lean` is generated by `scripts/gen_json_lemmas.py` from `fields` and `readObj` in `Spdx2/Json.lean` (CI regenerates it and checks the diff). For each key it builds two lemmas, "looking up the key in the written object is the same as projecting that key's part" and "reading that key returns the original value". The theorem for each structure only rewrites with those lemmas. One `simp` over a whole structure exhausted the kernel's time and memory on `Package` (28 fields) and on `Doc` (the build died at 7 GB). The cause was asking the kernel to compare the whole read function with its unfolded form (`show`, and rewriting with `bind_ok`), which also evaluated the key search. The current shape of this file alone is 16 seconds and 640 MB.
- Check on real data. `lake exe oracle spdx2-json FILE…`. On 21 inputs, the 18 official examples (SPDX 2.2 and 2.3 from spdx-examples) plus 3 inputs from the 0.1 tests, reading, writing, and reading again returned the same document (as values, and also when the text was in the path). No field was ignored. An empty `externalDocumentRefs` is only omitted on write.

## 5. E1: tag-value read and write

- Implementation. `formal/Bomsmith/Spdx2/TagValue.lean`. It reads into the same document model as JSON (`Spdx2.Json.Doc`) and writes from there. The behavior copies 0.1 `read_tv.rs` and `write.rs`.
- Two layers.
  - The lexical layer. A file is a sequence of `Tag: value` lines (`Line`). A value that contains a newline or surrounding whitespace is written as `<text>…</text>` (`renderLines` and `lexLines`).
  - The document layer. An element starts at its first tag (`PackageName`, `FileName`, `SnippetSPDXID`, `LicenseID`, `Annotator`, `Reviewer`, or `Relationship`) and ends at the start of the next element (`toLines` and `ofLines`).
- Splitting text into lines (`readText` and `writeText`, a split on LF) is an unverified boundary. The same treatment as `Lean.Json` for JSON.
- tag-value cannot hold everything the JSON model can hold. Two predicates were defined for that.
  - `tvNorm d`. What tag-value holds when `d` is written and read. `documentDescribes` and `hasFiles` become relationships, because tag-value has no field for them. Files are in the order they were written (files contained in no package, then the files of each package). A `CONTAINS` relationship is added for each file written after a package (SPDX 2.3 section 5.2.3).
  - `tvOk d`. The conditions that make the round trip exact. They are decidable. Fields written on one line (both ends and the type of a relationship, a checksum, an external reference, a reference to an external document, and similar) are words that contain no whitespace. Element SPDX identifiers do not collide (an annotation points at its element with SPDXREF). A value written as `<text>` does not contain `</text>`. A snippet range refers, in bytes or in lines, to the snippet's file. A `Reviewer` is present. And the other conditions in the definition.
- Theorem. The maintainer approved the statement on 2026-12-05, including the definitions of `tvNorm` and `tvOk`. Proved on 2026-12-05. `readLines_writeLines` (`tvOk d = true → readLines (writeLines d) = (tvNorm d, [])`. No warning is emitted either). `formal/Bomsmith/Proofs/TagValue/RoundTrip.lean`. The approved statement and the definitions (`Spdx2/TagValue.lean`) were not changed. The axioms are only `propext`, `Classical.choice`, and `Quot.sound` (`lake test`, `leanchecker --fresh`).
- Structure of the proof (`formal/Bomsmith/Proofs/TagValue/`, about 2,700 lines).
  - `Chars.lean` and `Lex.lean`. The lexical layer. `lexLines_renderLines` (reading the written lines returns the original sequence of `Line`, with no warning).
  - `Fields.lean`. Values written on one line (checksum, relationship, external reference, range, verification code, and similar) can be read back.
  - `Reads.lean` and `Blocks.lean`. A "read" relation that does not depend on line numbers, and the state after reading the lines of one element (package, file, snippet, license, annotation, review, relationship, header).
  - `Doc.lean`. `toLines d` is "a header plus a sequence of elements", and the state after reading that sequence (each list, and the pair of a package with the files that follow it).
  - `Finish.lean`. `finish` distributes annotations to the annotated element. If SPDX identifiers do not collide, each element gets only its own annotations back.
  - `RoundTrip.lean`. Every tag that is written can be read by the lexical layer, each condition is taken from `tvOk`, and the whole is assembled.
- What the proof showed. Every `tvOk` condition is used somewhere in the proof. There is no extra condition. Nothing in the statement or the definitions had to be changed.
- Checks before the proof.
  - Real data. On 12 official tag-value examples and 21 JSON documents (33 in total), `tvOk` holds and the round trip agrees with `tvNorm` (`oracle spdx2-tv`).
  - A random test. `oracle spdx2-tv-fuzz`. Of 1,000,000 documents that mix characters that affect the syntax (space, newline, `:`, `<text>`, `</text>`, `#`, `(`, `,`, and others), 181,046 satisfied `tvOk`, and there were 0 counterexamples. Relaxing one condition (allowing a space in an SPDX identifier) does produce counterexamples (1,552 in 200,000 documents). CI runs 20,000 documents.
  - Differential test against 0.1. `BOMSMITH_01=<0.1> python3 -I scripts/tv_difftest.py <oracle> <work directory> FILE…`. It has 0.1 convert two files to SPDX 2.3 JSON and compares the resulting text. Reads agree on all 12 documents (the tag-value, and the JSON that Lean read from it and wrote). Reads of tag-value that 0.1 wrote agree on all 21 documents. Writes (the JSON, and the tag-value Lean wrote from it) agree on 20 of 21 documents. The remaining one is caused only by difference 3 below (CR).

### Differences from 0.1 (intended)

| # | Difference | Reason |
| --- | --- | --- |
| 1 | Write `Reviewer`, `ReviewDate`, `ReviewComment`, and `FileDependency`. 0.1 reads them and does not write them. | So that writing and reading returns the original. |
| 2 | Write `hasFiles` (a field of SPDX 2.2 JSON) as a `CONTAINS` relationship. | tag-value has no field for it. Turn it into a relationship instead of dropping it. |
| 3 | Keep a CR at the end of a line inside `<text>` as part of the value. 0.1 drops a CR at the end of a line. | So that a value that contains CRLF (the `extractedText` of the official example `appbomination.spdx.json`) does not change on a round trip. A CR outside `<text>` is removed as whitespace. |
| 4 | Keep trailing whitespace on the first line of a multi-line `<text>`. 0.1 drops it. This was checked in 0.1. | A 0.1 defect. It trims the first line, including the `<text>` marker, at both ends. |
| 5 | Whitespace is ASCII space, tab, CR, and LF. 0.1 uses Unicode whitespace. | The 2.3 specification does not define it. An ideographic space and similar characters stay part of the value. |
| 6 | Wrap a value in `<text>` even when the value starts with `<text>`. 0.1 does not wrap it, and reading it back changes it. | For the round trip. |
| 7 | For the excluded-file list of `PackageVerificationCode`, remove only one trailing `)`. 0.1 removes every one. | So that a file name that ends with `)` can be read. |
| 8 | Warn on a `PackageChecksum` or `FileChecksum` that is not in checksum form. 0.1 ignores it silently. | Do not drop it silently. |
| 9 | An annotation whose `SPDXREF` points at no element of this document is not read, and a warning is emitted. | The model has nowhere to put it. 0.1's treatment was not checked (awaiting decision Q3). |

### What remains

- Tags such as `ArtifactOfProjectName`, and the JSON field `artifactOfs`. 0.1 reads them and records a loss (`spdx2-to-spdx3/deprecated-field`). The document type does not have the field. The readers declare each value as that loss instead (B46 of `docs/development/open-questions.md`).
- Speed. The definition is written as a specification over lists. `ownerOf` (which package a file comes after) compares file, package, and relationship counts against each other. It is slow on a large document. A faster version, and a proof that it returns the same result, belong to stage 4.

## 6. The type of the 2.3 to 3 conversion, and the draft theorem statements (approved 2026-12-05)

The approved text is `formal/Drafts/Stage1.approved.txt`. T1, T2, T4, and T6 are proved under `formal/Bomsmith/`, and T3 was withdrawn (J35 of B43 in `docs/development/open-questions.md`).

### The types that were fixed

- `toSpdx3 : Doc → Out3`. `Out3` is a graph of triples and a list of declared losses. A loss is only returned. The annotate, drop, and fail policies are applied by a later layer.
- Loss location `Loc`. A field of the document, a field of an element (pointed at by an SPDX identifier), or a relationship (a relationship has no identifier, so the relationship itself).
- Shape of the conversion. `toSpdx3 d` is the sum, over each document field (`items d`), of the result of applying the mapping-table rule (`rule d i`), plus the structural triples that belong to no field (`structural d`: the element type and IRI, `CreationInfo`, the Sbom, and the default root). `items` is built from the JSON writer, so `Doc.read_write` says it covers the whole document.

### Theorem statements

| # | Name | Statement | Note |
| --- | --- | --- | --- |
| T1 | `toSpdx3_sound` | Every triple in the output is a structural triple, or the result of applying a rule to some field. | Follows from the shape of `toSpdx3` (proved in the draft). The use is that a triple can be traced back to a field. |
| T2 | `toSpdx3_complete` | The result of a rule is in the output. No field is dropped silently. It emits a triple, or it declares a loss, or it hits a "field that carries no information" (`NoInformation`, enumerated one by one with a reason). | The content is the last part. |
| T3 (withdrawn, J35 of B43) | `roundtrip_2_3_2` | If `WellFormed2 d`, the result of 2.3 to 3 to 2.3 equals `norm23 d` (array order and duplicates ignored), and the conversion to SPDX 2.3 declares no loss. | Changed from the original proposal (below). |
| T3 (withdrawn, J35 of B43) | `norm23_losses` | A field that `norm23` does not preserve has a loss declared at that location (or it is a field that carries no information). | Together with T3, "what does not come back is declared". |
| T4 | `toSpdx2_valid` | For any SPDX 3 input, the SPDX 2.3 document that was written satisfies I1 to I5 and I7. | The I4 checksum is Q4. |
| T6 | `toSpdx2_respects_equiv` | The result does not depend on triple order. | The suffix used when a generated identifier collides must also be a rule that does not depend on order. |

- Why T3 changed. The original statement was "equal to the original document with the declared losses removed". A loss is not only "a field disappears". `downloadLocation: NONE` comes back as `NOASSERTION`, `PATCH_APPLIED` becomes `PATCH_FOR`, and `filesAnalyzed` is recomputed in the conversion to SPDX 2.3 (mapping table section 8). A function `norm23`, written only on the SPDX 2.3 side, now says what the document becomes on a round trip. The statement splits into "the result equals `norm23 d`" and "`norm23`'s changes have a loss". The same shape as tag-value `tvNorm`. It is not a weakening. The other side of the equality is now explicit.
- Definitions that still have no body (`structural`, `rule`, `NoInformation`, and `toSpdx2`) go back to review when E3 and E4 fill them in.

### Points that needed a decision (decided 2026-12-05: Q1 to Q5 all follow the recommendation)

The statements of T1 to T4 and T6 were approved the same day. Definitions that still have no body (`structural`, `rule`, `NoInformation`, and `toSpdx2`) go back to review when E3 and E4 fill them in.

| # | Point | Options | Recommendation, which is the decision |
| --- | --- | --- | --- |
| Q1 | The shape of T1 and T2 | (a) Define the conversion as "the sum of the per-field rules". T1 follows from the definition, and the content of T2 is "do not drop silently". (b) Write the mapping table again as a relation, and prove that the function satisfies it. That writes the same mapping twice. | (a) |
| Q2 | The shape of T3 | Whether the shape above, which uses `norm23`, is acceptable. | Yes. The reason is above. |
| Q3 | A tag-value annotation with no annotated element | (a) Emit a warning and do not read it. (b) Read it as a document annotation. (c) Make it a read error. | (a) |
| Q4 | When the input has no checksum for an external document. SPDX 2.3 section 6.6 requires one. 0.1 writes the reference with no checksum. | (a) Write the reference, and declare a loss (or a warning). Make the I4 checksum of T4 conditional on "if the input has one". (b) Do not write that `externalDocumentRefs` entry, and record relationships to it as a loss. T4 becomes unconditional, and more is lost. | (a). In the corpus at hand, all 18 entries of the 6 documents that have an `ExternalMap` have a checksum, so this case has not occurred. The AGL and Yocto examples do not have an `ExternalMap` at all. The frequency is unknown, so the only ground for the recommendation is this thought. Dropping the reference changes the meaning of a relationship, while a missing checksum can be declared. |
| Q5 | The part of tag-value that splits text into lines | (a) Leave it an unverified boundary. (b) Bring it into the scope of the proof. | (a). The same treatment as `Lean.Json`. The lexical layer and the document layer after the split are proved. |

## 7. E2: the CycloneDX 1.6 element model and JSON

- Model. `formal/Bomsmith/Cdx/Json.lean`. It holds each object that `docs/development/mapping/spdx3-cdx16.md` reads, field by field. A field that the mapping keeps only as the original JSON, such as `modelCard` or `pedigree`, is one JSON value. The alternative was a type for each of the 91 definitions of the schema. It was not chosen, because the conversion writes those fields as JSON text and reads nothing in them.
- Schema. The keys and the required keys of each type equal those of `schema/bom-1.6.schema.json` (https://github.com/CycloneDX/specification, commit `ad83dae`), and also those of the file at tag `1.6`. A script compared them on 2026-12-26. The script is not in the repository, because the schema is not.
- Differences from the SPDX 2.3 model. An empty array and an absent field are two values, because section 2 of the mapping records an empty array. Numbers can have decimal places, and `10.0` is read as `10`. A component holds components and a service holds services, about 30 deep, because each one takes 2 of the 64 levels of the input limits (`Json/Tree.lean`).
- JSON values. The type of a number is now a parameter of the JSON value `JV`, with `Int` as its default. The approved definitions of the SPDX 2.3 side keep their text and their meaning.
- Theorem. `Cdx.Json.Doc.read_write` (`Doc.read d.write = .ok d`, with no premise). The maintainer approved the statement on 2026-12-26. It is proved with the standard axioms only. `scripts/gen_json_lemmas.py` generates the proof, as it does for SPDX 2.3, and `Tree.read_write` in `Proofs/JsonTree.lean` covers the nested objects.
- Limits of the theorem. It says nothing about a key that the model does not hold. The reader ignores such a key, as the SPDX 2.3 reader does. Examples are `isExternal` and `versionRange` of CycloneDX 1.7. The conversion of E5 also gets the JSON value of the input, so it can keep the key as the mapping says, or declare it as a loss. It must not miss a key whose value is `[]`, which `unreadKeys` leaves out.
- Check on real data. `oracle cdx-json FILE...` compares the written document with the input. All 66 official samples (https://github.com/CycloneDX/bom-examples commit `7d9172d`, versions 1.2 to 1.7) come back as the same JSON, and no key is ignored. `scripts/test_cdx_json.py` checks every field of the model.

## 8. E5: the tables between CycloneDX and SPDX 3

- Tables. `formal/Bomsmith/Mapping/Cdx.lean` holds the enumeration tables of `docs/development/mapping/spdx3-cdx16.md` as data, in the shape of E0. Each CycloneDX enumeration is one type, and the SPDX 3 side is a generated vocabulary type. `docs/development/p1/e5-contract.md` describes the conversion that uses them.

| Table | CycloneDX values | Fact that was proved |
| --- | --- | --- |
| Component types | 13 | `ComponentType.toSpdx3_inj` (no two types become the same class and purpose) |
| Hash algorithms | 12 | `HashAlg.ofSpdx3_toSpdx3` (every algorithm returns to the original), `HashAlg.ofSpdx3_eq_none` (the ten SPDX 3 algorithms that CycloneDX 1.6 does not have) |
| External reference types | 43 | `RefType.sources_toSpdx3` (the SPDX 3 type alone gives the original type, except for `other`) |
| Lifecycle phases | 7 | `Phase.ofSpdx3_toSpdx3` (every phase except `discovery` and `decommission` returns to the original), `Phase.ofSpdx3_eq_none` (`runtime` is the only SPDX 3 type of an SBOM with no phase) |
| Values of `aggregate` | 10 | None. Seven values become `incomplete`, and two become `noAssertion`. |
| Values of `analysis.state` | 6 | None. Two values become the class for "not affected", and two become the class for "fixed". |
| Values of `analysis.justification` | 9 | `Justification.ofSpdx3_toSpdx3` (each of the three values with an SPDX 3 value returns to the original) |

- Checks. `scripts/test_cdx_tables.py` compares `oracle cdx-tables` with the text of the mapping. A script outside the repository compared the values and their order with the schema of section 7 on 2026-12-26, and found no difference.
- Not in the tables. The table has no reverse function for the component types. The conversion to CycloneDX needs the extension of the element too, as section 5 of the mapping says.
