# bomsmith

[English](README.md)

[![CI](https://github.com/KazuyoshiAkiyama/bomsmith/actions/workflows/ci.yml/badge.svg)](https://github.com/KazuyoshiAkiyama/bomsmith/actions/workflows/ci.yml)
[![GitHub Pages](https://github.com/KazuyoshiAkiyama/bomsmith/actions/workflows/pages.yml/badge.svg)](https://kazuyoshiakiyama.github.io/bomsmith/ja/)
[![crates.io](https://img.shields.io/crates/v/bomsmith)](https://crates.io/crates/bomsmith)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

<img src="docs/assets/logo-512.png" alt="bomsmith のロゴ。鍛冶屋が金床の上で依存グラフを打ち、火花が散っている" width="240">

bomsmith は、SBOM を SPDX 2.3、SPDX 3.0.1、CycloneDX 1.6 の間で変換するコマンドラインプログラムである。SBOM を検証する機能と、規則パックでチェックする機能も持つ。さらに、SBOM の比較、マージ、一部の取り出し、署名、ライセンス掲示の作成と、OpenVEX、CSAF、SPDX 3.0.1 の VEX 文書の処理ができる。

3つの形式は持てるデータが異なるので、変換によって値が失われることがある。bomsmith は、出力が持てない値をすべて報告する。これらの値を損失リストに保存することもでき、`bomsmith restore` はこのリストを使って入力を元に戻す。

## インストール

Rust のツールチェーンが必要である。次のコマンドは、[crates.io](https://crates.io/crates/bomsmith) のリリースをビルドする。`--locked` を付けると、Cargo は bomsmith のテストに使ったものと同じバージョンの依存パッケージを使う。

```sh
cargo install --locked bomsmith
```

リポジトリのソースをビルドする場合は、リポジトリをクローンし、その中で `cargo install --locked --path bomsmith` を実行する。

## 変換、復元、検証、チェック

次のコマンドは、リポジトリにある SPDX 3.0.1 のコンテキストファイルと実例を読む。そのため、先にリポジトリをクローンする。

```sh
git clone https://github.com/KazuyoshiAkiyama/bomsmith
cd bomsmith

# SPDX 2.3 JSON to SPDX 3.0.1
bomsmith convert json spec-sources/spdx-context.jsonld examples/full/input.spdx.json \
	output.spdx3.json report.json --loss-list losses.json

# The SPDX 2.3 document again
bomsmith restore spec-sources/spdx-context.jsonld output.spdx3.json losses.json \
	restored.spdx.json restore-report.json

# Validate the SPDX 3.0.1 document against the official schema and model
bomsmith validate spdx3 spec-sources/spdx-context.jsonld output.spdx3.json validation.json

# Check it against the NTIA Minimum Elements
bomsmith check spdx3 spec-sources/spdx-context.jsonld output.spdx3.json check.json --pack ntia
```

復元した文書が入力と同じ内容を持つ場合、`restore` は `givesInputBack=true` と表示する。SBOM の比較、マージ、一部の取り出し、署名、ライセンス掲示の作成、VEX 文書の処理の方法は、[コマンドの実例](https://kazuyoshiakiyama.github.io/bomsmith/command-examples/ja/)で示す。

## 文書

### bomsmith の利用

- [使い方](docs/ja/usage.md)は、各コマンドとそのファイル、終了コードを説明する。
  - [convert と restore が値を保つ方法](docs/ja/converting.md)は、入力の値を書く場所と、編集した出力に対する `bomsmith restore` の動作の仕様である。
  - [diff と drift が SBOM を比較する方法](docs/ja/comparing.md)は、`bomsmith diff` と `bomsmith drift` の比較の対象と、ポリシーによる判定の仕様である。
  - [merge が SBOM をまとめる方法](docs/ja/merging.md)は、`bomsmith merge` がまとめるコンポーネント、値、関係の仕様である。
  - [slice がコンポーネントを選択する方法](docs/ja/slicing.md)は、`bomsmith slice` が探索する関係と、停止する条件の仕様である。
  - [vex コマンドが判定を選択して確認する方法](docs/ja/vex.md)は、`bomsmith vex merge` が選択する判定と、`bomsmith vex drift` が報告する判定の仕様である。
  - [規則パックの書き方](docs/ja/custom-packs.md)は、組織の規則を `bomsmith check` に追加する方法を示す。
- [変換の実例](https://kazuyoshiakiyama.github.io/bomsmith/conversion-examples/ja/)と[コマンドの実例](https://kazuyoshiakiyama.github.io/bomsmith/command-examples/ja/)は、bomsmith の動作を実際のファイルで示す。英語版の[変換の実例](https://kazuyoshiakiyama.github.io/bomsmith/conversion-examples/)と[コマンドの実例](https://kazuyoshiakiyama.github.io/bomsmith/command-examples/)もある。

### 規則の参照

- [変換規則](docs/ja/conversion-rules.md)は、SPDX 2.3 と SPDX 3.0.1 の間の変換のリファレンスである。
- [損失リストと復元](docs/ja/loss-list.md)は、損失リストを読み書きするプログラムのための仕様である。
- [規則パック](spec-sources/packs/README.ja.md)は、`bomsmith check` で適用できる規則を示す。

### プロジェクトの情報

- [変更履歴](CHANGELOG.md)（英語）は、各バージョンの変更点を示す。
- [ロードマップ](docs/ja/roadmap.md)は、変換と検証を土台とする機能とその状態を示す。

bomsmith の開発に参加する場合は、[docs/development/](docs/development/README.md)（英語）から読む。

## ライセンス

bomsmith のライセンスは [Apache-2.0](LICENSE) である。ほかの提供元に由来するファイルのライセンスは、[THIRD-PARTY.md](THIRD-PARTY.md) と `REUSE.toml` に示す。
