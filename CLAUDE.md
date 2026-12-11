# CLAUDE.md

This repository is the new bomsmith implementation. It reads SPDX 3, converts between formats, and checks SHACL conformance in Lean 4, together with a proof of correctness. The design and the P0 work items are in the design document "bomsmith redesign draft, Lean formal model".

Read these before you start:

0. `docs/worklog.md` is the work log. It records the current state and the next task.
1. `docs/spec.md` holds the requirements carried over from 0.1. The interface part is rewritten in the new design.
2. `docs/mapping/` holds the mappings between formats and the invariants (`spdx2-spdx3.md` section 10).
3. `docs/open-questions.md` records the open questions carried over from 0.1, and the decisions.
4. `docs/ambiguities.md` is the ambiguity ledger.

## Rules that always hold

- Do not rewrite the specification (`docs/spec.md`) on your own. Record a gap or a contradiction in `docs/open-questions.md`.
- Ship a feature together with a proof of its correctness. Do not stop at a differential test.
- Do not call a Lean theorem that still contains `sorry` finished. A finished module passes `lake build --wfail`.
- Do not use `native_decide`, `decide +native`, or a custom `axiom`. Check with `#print axioms` that each main theorem depends only on `propext`, `Classical.choice`, and `Quot.sound` (`lake test`).
- Do not change a theorem statement, the mapping, or an axiom without the user's approval. Do not weaken a statement so that a proof goes through.
- When Lean cannot prove a claim, record it as an SPDX 3 ambiguity in `docs/ambiguities.md`, and prefer the reading Lean can prove. Before the record, confirm that the failure is not a mistake in our definition or in the theorem statement.
- Cite the SPDX, CycloneDX, and SHACL specifications from the source, and keep the URL and the version. Do not copy the text of a standard into this repository.
- Do not use `unwrap`, `expect`, or `panic!` in Rust library code. `unsafe` is forbidden.

## Commands

```sh
cd formal && lake build --wfail && lake test && lake env leanchecker --fresh Bomsmith
cargo run -p xtask -- gen-lean      # Regenerate the generated file. CI fails when the diff is not empty.
```

## Language

- Documents in `docs/`, code, comments, and commit messages are in English.
