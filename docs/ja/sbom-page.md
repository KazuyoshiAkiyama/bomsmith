# bomsmith の SBOM

この SBOM は、bomsmith {version} のビルドに使うクレート、その既知の脆弱性、bomsmith のリポジトリのファイルのリストである。このリストは[ビューアー](../sbom/viewer-ja.html)で見られる。次のファイルはダウンロードできる。

- SPDX 3.0.1 の [`bomsmith.spdx3.json`](../sbom/bomsmith.spdx3.json)
- CycloneDX 1.6 の [`bomsmith.cdx.json`](../sbom/bomsmith.cdx.json)

## 脆弱性

| 項目 | 値 |
| --- | --- |
| 既知の脆弱性の数 | {count} |
| スキャンの時刻 | {scanned} |
| 情報源 | [OSV](https://osv.dev)（RustSec の情報を含む） |

| 脆弱性 | クレート | 修正版 |
| --- | --- | --- |
{findings}

スキャンの対象は、この SBOM のすべてのクレートである。名前とバージョンだけを照合するため、表示された脆弱性が bomsmith に影響するとは限らない。メンテナンスが終了したという通知のように、脆弱性ではない情報は表示しない。脆弱性とスキャンの時刻は、どちらのファイルにも記録している。ビューアーでは、**脆弱性**タブに表示される。

## 来歴

| 項目 | 値 |
| --- | --- |
| ソースコード | コミット [`{short_commit}`](https://github.com/KazuyoshiAkiyama/bomsmith/tree/{commit}) |
| コミットの時刻 | {created} |
| CycloneDX のファイルの生成 | [cargo-cyclonedx](https://github.com/CycloneDX/cyclonedx-rust-cargo) {generator}（Apache-2.0） |
| SPDX 3.0.1 への変換 | 同じコミットからビルドした bomsmith（Apache-2.0） |
| ビューアー | [spdx3tohtml](https://github.com/KazuyoshiAkiyama/spdx3tohtml) {viewer}（MIT） |

このページと SBOM は、`main` ブランチを変更するたびに作り直される。変更がない日も、1日に1回スキャンして作り直す。そのたびに、ビューアーは最新版になる。OSV が応答しない場合、サイトには前回のページが残る。SBOM の作成時刻はコミットの時刻である。

どちらのファイルも [`scripts/self_sbom.py`](https://github.com/KazuyoshiAkiyama/bomsmith/blob/main/scripts/self_sbom.py) が生成する。このスクリプトは、bomsmith が使わないオプションのクレートを cargo-cyclonedx の出力から除き、ローカルのフォルダー名をコミットの URL に置き換える。

## ビルド

SPDX のファイルは、製品の作り方を、製品と同じ名前の Build 要素で記録している。入力はソースパッケージである。出力は製品と実行ファイルである。パラメーター `command` は、このコミットのソースコードで実行できる次のコマンドである。

```sh
{command}
```

この要素は、変換の後に `scripts/self_sbom.py` が追加する。Build 要素の入力はソースだけである。ビルドで使うクレートは、製品の依存として記録している。この要素には、ビルドの時刻、コンピューター、Rust コンパイラのバージョン、実行ファイルのハッシュがない。そのため、ダウンロードした実行ファイルの作り方を証明するものではない。

## 内容

| クレート | 数 |
| --- | --- |
| bomsmith のリポジトリのクレート | {own} |
| crates.io のクレート | {external} |
| そのうち、ビルド用の依存 | {build} |

このリストは Rust が対応するすべてのプラットフォームを対象とするため、1回のビルドで使うクレートはこれより少ない。テストだけで使うクレートと Rust の標準ライブラリは含まない。

cargo-cyclonedx がサプライヤーを出力しないため、この SBOM にはサプライヤーの情報がない。

| ファイル | 数 |
| --- | --- |
| コミットで Git が追跡するファイル | {files} |
| ライセンスの宣言があるファイル | {licensed} |
| ライセンスの宣言がないファイル | {unlicensed} |

SPDX のファイルには、`bomsmith` という名前のパッケージとして、製品、その実行ファイル、ソースを記録している。製品と実行ファイルのバージョンは {version} である。ソースのバージョンはコミットハッシュである。これらは [Build 要素](#ビルド)でつながっているため、ビューアーのパッケージツリーではこれらが1枚のカードにまとまる。**パッケージ**タブの表には、パッケージごとに1行を表示する。

CycloneDX のファイルでは、同じ名前のコンポーネントとしてソースを記録している。ただし、Build 要素は含まない。

各ファイルには、パスと SHA-256 のハッシュを記録している。これらのファイルは、コミットハッシュをバージョンとするソースパッケージ `bomsmith` に属する。ビューアーでは**ファイル**タブに表示される。パッケージツリーでファイルのリストを見るには、`bomsmith` のカードを選んでから、ソースコードの欄で、ソースの下にある**ファイル: {files}** を押す。シンボリックリンクのハッシュとライセンスは、リンク先のファイルのものである。Git が追跡しないビルドの生成物は含まない。

ファイルのライセンスと著作権者は、[REUSE のツール](https://reuse.software)が読み取った [`REUSE.toml`](https://github.com/KazuyoshiAkiyama/bomsmith/blob/main/REUSE.toml) の宣言である。このツールは、`*.spdx.json` のような SPDX 文書、ライセンスの本文、`REUSE.toml` 自身を対象にしない。そのため、これらのファイルのライセンスは空欄である。bomsmith に組み込まれている JSON Schema と SPDX モデルも、ファイルのリストに含まれる。その入手元は [`THIRD-PARTY.md`](https://github.com/KazuyoshiAkiyama/bomsmith/blob/main/THIRD-PARTY.md) に記載している。
