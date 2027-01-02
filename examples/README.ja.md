# 変換の実例: SPDX 2.3 から SPDX 3.0.1、さらに SPDX 2.3 へ

[English](README.md)

このディレクトリは、bomsmith による変換の実例を収録している。下の表の各ディレクトリには、1つの変換と、その出力を SPDX 2.3 に変換した結果がある。`conversions/` には、サイトの[変換の実例](https://kazuyoshiakiyama.github.io/bomsmith/conversion-examples/ja/)のファイルがある。`commands/` にあるのは、[コマンドの実例](https://kazuyoshiakiyama.github.io/bomsmith/command-examples/ja/)のファイルである。

- `input.spdx.json` は、SPDX 2.3 の入力である。
- `output.spdx3.json` は、SPDX 3.0.1 JSON-LD の出力である。
- `report.json` は、変換の報告である。出力にないフィールドと、変換が作ったノードをすべて記録している。
- `roundtrip.spdx.json` は、`output.spdx3.json` を `--keep-dependency-scope` を指定して SPDX 2.3 に変換すると得られる SPDX 2.3 JSON の文書である。
- `roundtrip.report.json` は、この SPDX 2.3 への変換の報告である。`output.spdx3.json` のうち SPDX 2.3 が持てない部分と、`roundtrip.spdx.json` の値のうち `output.spdx3.json` にないものをすべて記録している。

出力の各行と報告の各項目は、[変換規則](../docs/ja/conversion-rules.md)で説明している。

## 入力の由来

入力はすべて bomsmith プロジェクトが書いたものであり、第三者に由来する入力はない。`lossy` は意図的に誤った形式にしてあるので、その出力は妥当な SPDX 3.0.1 ではない。`roundtrip.spdx.json` と `roundtrip.report.json` は、bomsmith が出力から作成した。入力、出力、報告、変換した SPDX 2.3 の文書のライセンスは、このリポジトリと同じ Apache-2.0 である。

## 実例の一覧

| 実例 | 入力 | 出力の要素数 | 損失 | 損失パターン | SPDX 2.3 への変換の損失 | SPDX 2.3 への変換の損失パターン | SPDX 2.3 への変換で合成した値 |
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
