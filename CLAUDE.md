# CLAUDE.md

This repository is the new bomsmith implementation. It reads SPDX 3, converts between formats, and checks SHACL conformance in Rust. The Lean 4 model with the proofs is archived on the branch `lean-model` and gets no more commits. `docs/development/rust-implementation.md` connects its theorems to the Rust code. The design and the P0 work items are in the design document "bomsmith redesign draft, Lean formal model".

Read these before you start:

0. `docs/development/worklog.md` is the work log. It records the current state and the next task.
1. `docs/development/spec.md` holds the requirements carried over from 0.1. The interface part is rewritten in the new design.
2. `docs/development/mapping/` holds the mappings between formats and the invariants (`spdx2-spdx3.md` section 10).
3. `docs/development/open-questions.md` records the open questions carried over from 0.1, and the decisions.
4. `docs/development/ambiguities.md` is the ambiguity ledger.

## Rules that always hold

- Do not rewrite the specification (`docs/development/spec.md`) on your own. Record a gap or a contradiction in `docs/development/open-questions.md`.
- Read `TESTS.md` before you add, change, or remove a test, and follow it.
- Ship a feature together with tests that fail when its behavior breaks, and keep each property in the table "Theorems and their evidence in Rust" of `docs/development/rust-implementation.md` (J69 of `docs/development/open-questions.md`).
- Do not change the mapping without the maintainer's approval. Do not record new expected results to hide a difference that you cannot explain.
- Record a place where SPDX 3 has two readings in `docs/development/ambiguities.md`.
- Cite the SPDX, CycloneDX, and SHACL specifications from the source, and keep the URL and the version. Do not copy the text of a standard into this repository.

## Documents

- `README.md`, `spec-sources/packs/README.md`, `examples/`, and `docs/` outside `docs/development/` are for users. Keep the history of the work, decisions, proofs, and paths of the code out of them.
- `docs/development/` holds the records of the development. Write a decision, a survey, or a state of the work there.
- After a change of a text, run `suikou check` first. Then apply the pstack skills `no-prose`, `no-comments`, `deslop`, and `unslop` in this order. Where suikou and a pstack skill disagree, the pstack skill wins.

## Commands

```sh
python3 scripts/check_english.py
python3 scripts/check_sources.py
python3 scripts/check_japanese.py    # The Japanese texts of the site, with suikou.
scripts/check.sh                    # Every check of CI except the license check and the comparison with pyshacl.
cargo run -p xtask -- gen-rust      # Regenerate the generated files. CI fails when the diff is not empty.
python3 scripts/expected_results.py --write      # Record the results after a change of the output.
```

## Language

- A change of an English user document needs the same change in its Japanese version (`docs/ja/` or `README.ja.md`). `scripts/test_pages.py` compares their structure.
- Write commit messages in English.
