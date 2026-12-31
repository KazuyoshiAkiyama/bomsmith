# bomsmith の SBOM

この SBOM は、bomsmith {version} のビルドに使うクレートのリストである。このリストは[ビューアー](../sbom/viewer-ja.html)で見られる。次のファイルはダウンロードできる。

- SPDX 3.0.1 の [`bomsmith.spdx3.json`](../sbom/bomsmith.spdx3.json)
- CycloneDX 1.6 の [`bomsmith.cdx.json`](../sbom/bomsmith.cdx.json)

## 来歴

| 項目 | 値 |
| --- | --- |
| ソースコード | コミット [`{short_commit}`](https://github.com/KazuyoshiAkiyama/bomsmith/tree/{commit}) |
| コミットの時刻 | {created} |
| CycloneDX のファイルの生成 | [cargo-cyclonedx](https://github.com/CycloneDX/cyclonedx-rust-cargo) {generator}（Apache-2.0） |
| SPDX 3.0.1 への変換 | 同じコミットからビルドした bomsmith（Apache-2.0） |
| ビューアー | [spdx3tohtml](https://github.com/KazuyoshiAkiyama/spdx3tohtml)（MIT） |

このページと SBOM は、`main` ブランチを変更するたびに作り直される。SBOM の作成時刻はコミットの時刻なので、コミットとツールが同じであれば、同じファイルになる。どちらのファイルも [`scripts/self_sbom.py`](https://github.com/KazuyoshiAkiyama/bomsmith/blob/main/scripts/self_sbom.py) が生成する。このスクリプトは、bomsmith が使わないオプションのクレートを cargo-cyclonedx の出力から除き、ローカルのフォルダー名をコミットの URL に置き換える。

## 内容

| クレート | 数 |
| --- | --- |
| bomsmith のリポジトリのクレート | {own} |
| crates.io のクレート | {external} |
| そのうち、ビルド用の依存 | {build} |

このリストは Rust が対応するすべてのプラットフォームを対象とするため、1回のビルドで使うクレートはこれより少ない。テストだけで使うクレートと Rust の標準ライブラリは含まない。

bomsmith に組み込まれている JSON Schema と SPDX モデルは、この SBOM に含まれない。これらは [`THIRD-PARTY.md`](https://github.com/KazuyoshiAkiyama/bomsmith/blob/main/THIRD-PARTY.md) に記載している。また、cargo-cyclonedx がサプライヤーを出力しないため、SBOM にはサプライヤーの情報もない。
