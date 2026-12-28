# Terms of the development records

The terms for users are in section 12 of [conversion-rules.md](../conversion-rules.md). This page has the terms that only the code and the development records use, and the names that a term replaced.

## Proofs and checks

| Term | Meaning |
| --- | --- |
| `bomsmith` | The program. It holds the conversions, the restoration, and `check`. |
| model, `oracle` | The Lean model on the branch `lean-model`, and its executable. |
| `Valid2` | The invariants I1 to I5 and I7, which each SPDX 2.3 output satisfies (`toSpdx2_valid`). It is not a check of the SPDX 2.3 JSON schema. |
| `tvOk`, `tvNorm` | The condition under which a tag-value round trip of `d` returns exactly `tvNorm d`, and that document (`docs/development/p1/stage1.md` section 5). |
| approved statement | A Lean statement of the model whose text the maintainer accepted. |
| contract | The list of checks that a conversion must pass: `docs/development/p1/e3-contract.md` and `docs/development/p1/e4-contract.md`. |
| seeded defect | A defect put in on purpose, to see that a check fails. |
| marker | A unique value in a test input that must reach the output or the report. |
| waiver | A validation result that a check accepts, with a written reason. |

## Labels

| Label | Meaning | Defined in |
| --- | --- | --- |
| B1 and up | An open question or a decision | `docs/development/open-questions.md` |
| C1 to C14 | A check of the conversion to SPDX 3 | `docs/development/p1/e3-contract.md` section 2 |
| D1 to D11 | A rule for the document level | `docs/development/mapping/spdx2-spdx3.md` section 10.1 |
| E0 to E9 | A work item. E3 is the conversion to SPDX 3, and E4 is the conversion to SPDX 2.3 | `docs/development/p1/stage1.md` |
| G1 and up | A gap in the mapping | `docs/development/ambiguities.md` |
| R1 to R16 | A check of the conversion to SPDX 2.3 | `docs/development/p1/e4-contract.md` section 2 |
| I1 to I7 | An invariant of the SPDX 2.3 output. I6 is about the losses and is not a part of `Valid2` | `docs/development/mapping/spdx2-spdx3.md` section 10.2 |
| T1 to T4, T6 | A theorem statement | `docs/development/p1/stage1.md` section 6 |

## Replaced names

`scripts/check_sources.py` fails when a Python, Rust, shell, or Markdown file uses a name of the column "Not". It skips records of the past and files copied from elsewhere (`TERM_EXEMPT` in the script). A replaced name that is also ordinary English, such as "guard" or "original entry", is not in the column.

| Term | Not |
| --- | --- |
| conversion to SPDX 2.3 | conversion back; way back; return trip; rules-back; back-fuzz; back-orders; losses-back; back-loss |
| external element | element of another document; elements of another document |
| retreat, retreated entry | kept entry; kept entries |
| substitute document | stand-in |
| generated identifier | made-up; mint; mints; minted; hash id |
| validity step | sealDoc; seal-repairs |
| code point order | text order |
| report | loss report |
| loss list, loss list file | loss file; loss files; loss-schema |
| synthesized | defaulted |
| seeded defect | planted failure; planted defect |

## Renamed commands, files, and values

These names changed on 2026-12-25. The old names no longer work.

| Old name | New name |
| --- | --- |
| `--loss-report` | `--loss-list` |
| `schema/loss-report.schema.json` | `schema/loss-list.schema.json` |
| `oracle loss-schema` | `oracle loss-list-schema` |
| `oracle rules-back` | `oracle rules-to-spdx2` |
| `oracle back-fuzz`, `oracle back-orders` | `oracle to-spdx2-fuzz`, `oracle to-spdx2-orders` |
| `oracle roundtrip --allow-back-loss` | `oracle roundtrip --allow-loss-to-spdx2` |
| the modes `r7` and `r8` of `oracle compare-docs` | `strict` and `allowed-losses` |
| the printed counters `losses-back`, `synthesized-back`, `with-back-loss`, and `seal-repairs` | `losses-to-spdx2`, `synthesized-to-spdx2`, `with-loss-to-spdx2`, and `validity-changes` |
| the side `back-loss` that `oracle roundtrip` and `oracle compare-docs` print | `loss-to-spdx2` |
| the loss kind `element-id` | `generated-identifier` |
| the loss list action `defaulted` | `synthesized` |
| `back.spdx.json` and `back.report.json` in `examples/` | `roundtrip.spdx.json` and `roundtrip.report.json` |
| `scripts/check_back.sh` and `scripts/check_back.py` | `scripts/check_to_spdx2.sh` and `scripts/check_to_spdx2.py` |
