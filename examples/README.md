# Conversion examples: SPDX 2.3 to SPDX 3.0.1 to SPDX 2.3

[Japanese](README.ja.md)

Each directory in the table below holds one conversion by bomsmith, and the conversion of its output to SPDX 2.3. `conversions/` holds the files of the [conversion examples](https://kazuyoshiakiyama.github.io/bomsmith/conversion-examples/) of the site, and `commands/` holds those of the [command examples](https://kazuyoshiakiyama.github.io/bomsmith/command-examples/).

- `input.spdx.json` is the SPDX 2.3 input.
- `output.spdx3.json` is the SPDX 3.0.1 JSON-LD output.
- `report.json` is the report. It lists every field that is not in the output, and every node that the conversion made.
- `roundtrip.spdx.json` is the SPDX 2.3 JSON document that the conversion of `output.spdx3.json` to SPDX 2.3 with `--keep-dependency-scope` gives.
- `roundtrip.report.json` is the report of that conversion to SPDX 2.3. It lists every part of `output.spdx3.json` that SPDX 2.3 cannot hold, and every value of `roundtrip.spdx.json` that is not in `output.spdx3.json`.

[The conversion rules](../docs/conversion-rules.md) explain each line of an output and each entry of a report.

## Where the inputs come from

The bomsmith project wrote every input. No input comes from a third party. `lossy` is malformed on purpose, so its output is not valid SPDX 3.0.1. bomsmith produced `roundtrip.spdx.json` and `roundtrip.report.json` from the outputs. The inputs, the outputs, the reports, and the converted SPDX 2.3 documents are under the license of this repository, Apache-2.0.

## The examples

| Example | Input | Elements in the output | Losses | Loss patterns | Losses to SPDX 2.3 | Loss patterns to SPDX 2.3 | Synthesized to SPDX 2.3 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [`yocto-recipe-zlib`](yocto-recipe-zlib/) | `tests/regression/files/tests-data/yocto/recipe-zlib.spdx.json` | 11 | 2 | `no-assertion` 1, `unknown-value` 1 | 0 | none | 3 |
| [`yocto-zlib`](yocto-zlib/) | `tests/regression/files/tests-data/yocto/zlib.spdx.json` | 16 | 3 | `no-assertion` 1, `relationship-source` 1, `unknown-value` 1 | 0 | none | 2 |
| [`merge-a`](merge-a/) | `tests/regression/files/tests-data/merge/a.spdx.json` | 16 | 4 | `files-analyzed` 2, `no-assertion` 1, `relationship-source` 1 | 0 | none | 4 |
| [`document-ref-names`](document-ref-names/) | `tests/regression/inline/crates_bomsmith-fmt-spdx2_tests_spdx2__document_ref_names_survive__L1259.spdx2.json` | 9 | 3 | `files-analyzed` 1, `no-assertion` 1, `relationship-source` 1 | 0 | none | 3 |
| [`demo`](demo/) | `tests/regression/inline/crates_bomsmith-fmt-spdx2_tests_spdx2__top__L11.spdx2.json` | 25 | 3 | `files-analyzed` 1, `no-assertion` 1, `relationship-source` 1 | 0 | none | 3 |
| [`cli-convert`](cli-convert/) | `tests/regression/inline/crates_bomsmith_tests_cli__convert_cyclonedx__L258.spdx2.json` | 8 | 1 | `no-assertion` 1 | 0 | none | 4 |
| [`cli-policy`](cli-policy/) | `tests/regression/inline/crates_bomsmith_tests_cli__convert_with_policy__L156.spdx2.json` | 8 | 2 | `files-analyzed` 1, `no-assertion` 1 | 0 | none | 4 |
| [`lossy`](lossy/) | `tests/convert/lossy.spdx.json` | 21 | 35 | `actor` 3, `deprecated-field` 2, `external-ref-type` 1, `file-content-type` 1, `files-analyzed` 1, `license-comments` 3, `license-info-from-files` 1, `license-info-joined` 1, `no-assertion` 4, `notice-text` 1, `relationship-source` 1, `relationship-type` 2, `snippet-range` 3, `unknown-value` 5, `unread-input` 2, `unresolved-reference` 4 | 9 | `external-document-checksum` 1, `unsupported-element` 5, `unsupported-property` 3 | 5 |
| [`full`](full/) | `tests/convert/full.spdx.json` | 48 | 9 | `deprecated-field` 1, `license-comments` 3, `license-info-joined` 1, `notice-text` 1, `relationship-source` 2, `snippet-range` 1 | 0 | none | 1 |
