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
