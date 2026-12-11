# Conversion examples: SPDX 2.3 to SPDX 3.0.1

Each directory holds one conversion by bomsmith.

- `input.spdx.json` is the SPDX 2.3 input.
- `output.spdx3.json` is the SPDX 3.0.1 JSON-LD output.
- `report.json` is the loss report. It lists every field that is not in the output, and every node that the conversion made.

[The conversion rules](../docs/conversion-rules.md) explain each line of an output and each entry of a report.

## Where the inputs come from

The bomsmith project wrote every input. No input comes from a third party. The first seven are test inputs of bomsmith 0.1, kept under `tests/regression/`. The last two are test inputs of the conversion. `lossy` is malformed on purpose, so its output is not valid SPDX 3.0.1. The inputs, the outputs, and the reports are under the license of this repository, Apache-2.0.

## The examples

| Example | Input | Elements in the output | Losses | Loss patterns |
| --- | --- | --- | --- | --- |
| [`yocto-recipe-zlib`](yocto-recipe-zlib/) | `tests/regression/files/tests-data/yocto/recipe-zlib.spdx.json` | 11 | 1 | `no-assertion` 1 |
| [`yocto-zlib`](yocto-zlib/) | `tests/regression/files/tests-data/yocto/zlib.spdx.json` | 16 | 1 | `no-assertion` 1 |
| [`merge-a`](merge-a/) | `tests/regression/files/tests-data/merge/a.spdx.json` | 16 | 3 | `files-analyzed` 2, `no-assertion` 1 |
| [`document-ref-names`](document-ref-names/) | `tests/regression/inline/crates_bomsmith-fmt-spdx2_tests_spdx2__document_ref_names_survive__L1259.spdx2.json` | 9 | 2 | `files-analyzed` 1, `no-assertion` 1 |
| [`demo`](demo/) | `tests/regression/inline/crates_bomsmith-fmt-spdx2_tests_spdx2__top__L11.spdx2.json` | 25 | 2 | `files-analyzed` 1, `no-assertion` 1 |
| [`cli-convert`](cli-convert/) | `tests/regression/inline/crates_bomsmith_tests_cli__convert_cyclonedx__L258.spdx2.json` | 8 | 1 | `no-assertion` 1 |
| [`cli-policy`](cli-policy/) | `tests/regression/inline/crates_bomsmith_tests_cli__convert_with_policy__L156.spdx2.json` | 8 | 2 | `files-analyzed` 1, `no-assertion` 1 |
| [`lossy`](lossy/) | `tests/convert/lossy.spdx.json` | 19 | 35 | `actor` 3, `deprecated-field` 2, `external-ref-type` 2, `file-content-type` 1, `files-analyzed` 1, `license-comments` 3, `license-info-from-files` 1, `license-info-joined` 1, `no-assertion` 4, `notice-text` 1, `relationship-type` 2, `snippet-range` 2, `unknown-value` 5, `unmapped-field` 1, `unread-input` 2, `unresolved-reference` 4 |
| [`full`](full/) | `tests/convert/full.spdx.json` | 45 | 7 | `deprecated-field` 1, `license-comments` 3, `license-info-from-files` 1, `license-info-joined` 1, `notice-text` 1 |

## How to regenerate

```sh
scripts/gen_examples.sh
```

`scripts/check_convert.sh` runs the same command and fails when a file under `examples/` changes.
