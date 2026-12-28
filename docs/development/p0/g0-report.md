# P0 G0 report (W8)

The Lean files, the commands of `oracle`, and the scripts for them that this document names are on the branch `lean-model`. `main` has the Rust implementation ([rust-implementation.md](../rust-implementation.md)).

- Date: 2026-12-03.
- Scope: P0 work items W0 to W9 (the "P0 spike work items" in the Claude Doc "bomsmith redesign draft, Lean formal model").
- Status: the G0 verdict is in (2026-12-03). The verification method for the implementation is A. The theorem statements are approved. The stand-in Sbom follows Lean. How to treat SHACL-SPARQL, and the order in which P1 widens the scope, are still open.

## 1. Result of each item

The actual time is Claude's working time read from commit timestamps. It is a rough figure. The estimates assume a person's working days, so the two columns cannot be compared as they stand. The user's review time is not included.

| # | Work | Result | Estimate | Actual (rough) | Commit |
| --- | --- | --- | --- | --- | --- |
| W0 | Scaffold | Done. Lean 4.36.0, and only Batteries v4.36.0. Axiom check (`#assert_standard_axioms`, `lake test`), CI, and a copy of the tests and the specification from 0.1. | 1 day | 30 minutes | 5ba9c15 |
| W1 | Document-level correspondence table | Done. Written on 12-02 as section 10 of 0.1 `docs/development/mapping/spdx2-spdx3.md`, then copied. | 2 days | not recorded | none |
| W2 | Generator | Done. 34 classes, 14 vocabularies, 77 properties. It fails on a construct it does not handle. Meets G0 condition 1. | 5 days | 30 minutes | d560cd3 |
| W3 | Graph layer | Done. All 25 SPDX 3 examples from spdx-examples decode. Meets G0 condition 2. | 3 days | 15 minutes | 8a6fe26 |
| W4 | Round-trip theorem | Done (`decode_encode`, 34 lines). | 3 days | 10 minutes | 8a6fe26 |
| W5 | Minimal 2.3 model and the projection | Done (`Spdx2/Document.lean`, `Spdx2/Project.lean`). | 2 days | 20 minutes | 24c04e4 |
| W5b | Theorem statements | The statements were committed first, with `sorry`. Awaiting the user's review. | 0.5 day | 5 minutes | 24c04e4 |
| W6 | Mapping theorems | Done (I2, I3, and I6, `project_sound`). | 5 days | 15 minutes | 956d81c |
| W7 | Differential test | Done. Of 32 inputs, 20 agree, 12 differ, and 0 fail (section 3). | 2 days | 30 minutes | 5940ca5 |
| W8 | G0 report | This document. | 0.5 day | not recorded | none |
| W9 | Lean speed | Done (section 4). | 2 days | 30 minutes | none |

## 2. Theorems and axioms

| Theorem | What it says | Axioms |
| --- | --- | --- |
| `Class.mem_all`, `Class.ofIri?_iri` | The enumeration of generated classes misses none, and an IRI maps back to the original class. | Standard only |
| `decode_encode` (W4) | `decode g = some m → encode m ≈ g` (the same triples). | Standard only |
| `ref_resolves` | A reference the projection creates resolves inside the document, or it is NONE or NOASSERTION. | Standard only |
| `project_describes_closed` (I2) | `documentDescribes` points only at an element that was written, or at an element of another document that was enumerated. | Standard only |
| `project_refs_closed` (I3) | Both ends of a relationship resolve. The other end may be NONE or NOASSERTION. | Standard only |
| `project_loss_complete` (I6) | Every end of an SPDX 3 relationship was written, or that relationship has a loss. Every node whose type cannot be written in SPDX 2.3 has a loss. | Standard only |
| `project_sound` | I2, I3, and I6 together. | Standard only |

- "Standard only" means only `propext`, `Classical.choice`, and `Quot.sound`. `lake test` checks this. It was also checked that inserting `sorry` or `decide +native` makes the check fail.
- `lake build --wfail` and `leanchecker --fresh` also pass. `leanchecker` crashes in the default mode in this environment (exit code 139), so CI uses `--fresh`.
- Line counts. The proof is 223 lines, including the 34 lines of W4. The model is 429 lines (RDF, nodes, the SPDX 2.3 document, and the projection). The proof-to-model ratio is about 0.5 to 1. Cedar is about 3.4 to 1.

## 3. Differential test (W7)

`BOMSMITH_01=<path to the 0.1 bomsmith> cargo run -p xtask -- diff-test`. The full result is `tests/difftest/last-report.txt`.

- 20 agree, 12 differ, and 0 fail. Violations of I1, I4, I5, and I7 in the 0.1 output: 0.
- Lean errors the differential test found, both fixed.
  - D2. When the document IRI has neither `#` nor `/SPDXRef-`, 0.1 uses the most frequent prefix of the element IRIs as the namespace. Lean had omitted this.
  - D6. The `namespaceMap` namespace was compared with the base of the other document while the trailing `#` was still attached, so a name such as `DocumentRef-main-src` was not picked up.
- Differences that remain, three kinds.
  1. AI, Dataset, and ExpandedLicensing classes (5 inputs). They are outside the P0 scope (Core, Software, and SimpleLicensing), so Lean records a loss. 0.1 writes AIPackage and DatasetPackage as packages, and it folds an ExpandedLicensing license into an expression. Widening the scope removes this difference.
  2. Element count (6 inputs). 0.1 folds one file linked by `hasDistributionArtifact` into `packageFileName`. That is element-level correspondence, outside document-level correspondence.
  3. The stand-in Sbom (1 input). This needs a decision (section 5).
- 0.1 `query --format nt` includes derived edges that are not in the original input (`urn:bomsmith:rel:…`). The differential test removes them before comparing N-Triples.

## 4. Lean speed (W9)

The input is the image SBOM of AGL Vibrant Vimba 22.0.1 (SPDX 3.0.1, 84 MB, `agl-vimba-image-spdx3` in `tests/regression/sources.toml`). This environment has 2 cores and 7 GB of memory.

| Process | Time (wall clock) | CPU time | Peak memory | Triples |
| --- | --- | --- | --- | --- |
| Lean, `oracle read-jsonld` (parse JSON, build triples, group by subject) | 1.35 to 1.45 seconds | 1.2 seconds | 429 MB | 944,863 |
| 0.1, `bomsmith query --no-cache` (read and store the graph) | 0.8 to 1.2 seconds | 1.0 to 1.5 seconds | 160 to 179 MB | 944,863 (derived edges excluded) |

- The triple counts agree. On three small examples, triples that contain no blank node agree completely.
- Lean uses 1 thread. 0.1 runs parsing and storage side by side on 2 threads (ADR 0006). CPU time is almost the same. Lean's breakdown is 0.24 seconds to read the file, 0.48 to 0.50 seconds to parse JSON, 0.25 seconds for triples, and 0.23 to 0.25 seconds to group by subject.
- Lean uses about 2.5 times the memory. It holds the whole JSON as a `Lean.Json` tree, and it does not share triple strings. This is a guess. 0.1 holds each string once, in dictionary-coded quads. Streaming parse and string sharing should bring the memory down. This is also a guess.
- What cannot be compared. The Lean reader is minimal. It does not have the original-position index, the input checks, or the diagnostics that the 0.1 reader performs.

Recommendation: A, everything in Lean. The reader finishes in the same CPU time. Under the user's priority (performance first, memory second), the memory difference is not fatal. Choice C, a Lean core with a Rust shell, would mean maintaining the Lean and Rust boundary (the official documentation treats FFI as unstable) and two languages. Still, measure memory again with a streaming read at the start of P1, and confirm it on a 1 GB input (0.1's performance target), before treating the choice as final.

## 5. What needs a decision

1. Approval of the theorem statements (W5b). Decided on 2026-12-03: approved as they stand (`≈` means "has the same triples", and the element part of I6 stays as it is). The subjects are I2, I3, I6, and the definition of `LossComplete` (`Proofs/Project.lean`). Two further points.
   - W4 defines `≈` as "has the same triples (order and duplicates ignored)". W3 in the Doc says "equality of normal forms". The meaning is the same, and the proof stays short. To match equality of normal forms, add a sorting lemma.
   - The element part of I6 follows the definition that creates the loss (`Ctx.unsupported`), so it follows almost from the definition. To make it stronger, define "a type that cannot be written in SPDX 2.3" independently of the projection.
2. Whether the stand-in Sbom is a loss. On input that has no `SpdxDocument`, an Sbom stands in for the document (D1). 0.1 also records that Sbom as a loss. Lean does not. (a) Follow Lean. It is written as the document, so it is not lost. (b) Follow 0.1. The recommendation is (a). Decided on 2026-12-03: (a), follow Lean (recorded as D11 in `docs/development/mapping/spdx2-spdx3.md` section 10.1). This one difference in the differential test is an intended difference from 0.1.
3. The verification method for the implementation. Decided on 2026-12-03, the G0 verdict: A, everything in Lean. Measure the memory difference again with a streaming read at the start of P1.
4. How to treat SHACL-SPARQL. Still open (a decision item in the Doc).
5. The order in which P1 widens the scope. The AI, Dataset, and ExpandedLicensing classes (difference 1 in the differential test), and element-level correspondence (difference 2).

## 6. What P1 needs next

- `decode` scans the whole graph per subject, so it slows with the square of the input size. It is not usable at about 100 MB. Build a version that groups with a hash table, and prove that it returns the same result as the specified `decode`.
- The SPDX 3 JSON-LD reader written in W9 is not verified. To make the reader a subject of proof (a decision item in the Doc), define JSON syntax and the SPDX 3 serialization rules in Lean, and prove that the reader agrees with them.
- There is not yet a way to shrink an input that disagreed in the differential test and keep it in the corpus. That was part of the completion condition for W7.
