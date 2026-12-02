# CycloneDX の SBOM（生成ツールの出力）の特徴と問題点

主要な CycloneDX の生成ツール（cdxgen、cyclonedx-py、cargo-cyclonedx）の出力は、アプリケーションの依存関係については purl・版・ハッシュがよくそろっている。問題は、生成ツールごとに抜けるものが違うことである。供給者はどれも出さず、依存の木が欠けるものや、ライセンスが名前だけのものがある。どれも、ツールチェーンや lock ファイルの有無で中身が大きく変わる。

この文書は、問題を**認識しておくための記録**である。bomsmith では直さない。調べた日は 2026-10-24。あわせて、CycloneDX の仕様リポジトリの試験ファイルで bomsmith を試した結果も書く。

## 1. 調べたデータ

| 生成ツール | 対象 | 版 | 部品 | 依存（`dependsOn` の数） |
| --- | --- | --- | ---: | ---: |
| cdxgen 12.9.0 | npm のプロジェクト（jest・webpack・next など 426 パッケージ） | 1.6・1.7 | 500 | 960 |
| cdxgen 12.9.0 | Go（grype のソース、Go のツールチェーン無し） | 1.6・1.7 | 358 | 77 |
| cdxgen 12.9.0 | Rust（bomsmith のワークスペース） | 1.6・1.7 | 232 | 506 |
| cdxgen 12.9.0 | Python（Zephyr の `scripts`、requirements） | 1.6・1.7 | 182 | 0 |
| cyclonedx-py（cyclonedx-bom） | この環境の Python の環境 | 1.6・1.7 | 219 | 440 |
| cargo-cyclonedx 0.5.9 | Rust（bomsmith の各 crate） | 1.5 | 144（bomsmith） | 344 |

- この環境で生成した（npm・pip・cargo のレジストリだけを使った）。生成物はリポジトリには置かない。
- Syft は、この環境の Go の版では作れず、cdxgen の Go 解析も syft のソースでは失敗した（`go.mod` の手作業の解析で不正な purl が出た）。

## 2. 生成ツールごとの特徴と問題点

### 2.1 cdxgen

- **良い点**：
  - すべての部品に purl・版がある。
  - npm では、ハッシュ・ライセンス（ID）・外部参照もそろい、`evidence`（どのファイルから見つけたか）と `properties`（`SrcFile`・`ResolvedUrl` など）が付く。
  - `metadata.lifecycles`（`build`・`pre-build`）がある。
- **問題点**：
  - **ツールチェーンが無いと不完全**：Go のツールチェーンが無いと `go.mod` を手作業で解析し、依存の木がほぼ無い（358 部品に対して `dependencies` 4 項目）。cdxgen 自身も、結果が不完全だと警告する。syft のソースでは、不正な purl（`pkg:golang/../../../`）で失敗した。
  - **Python（requirements）**：版の固定が無い要件は版が無いまま（182 部品のうち 34）。依存の木も無い。
  - **ライセンス**：Go・Rust・Python ではライセンスが無い（npm 以外は取得していない。`FETCH_LICENSE` を有効にするとネットワークから取るが、この環境ではできない）。
  - **同じ bom-ref**：Rust のワークスペースでは、ワークスペースの crate が `metadata.component.components` と `components` の両方に同じ `bom-ref` で現れる（16 組）。CycloneDX では `bom-ref` は文書の中で一意でなければならない。
  - **同じ外部参照の重複**：同じ型・同じ URL の `externalReferences` が2回書かれた部品がある（npm の2部品）。
  - **供給者が無い**：`supplier` はどの部品にも無い。
- **1.6 と 1.7**：`--spec-version` を変えても、この調査では中身は同じだった（版の表記だけが違う）。

### 2.2 cyclonedx-py（Python の環境）

- **良い点**：purl・版・説明・外部参照がそろい、依存の木もある（219 部品、`dependsOn` 440）。
- **問題点**：
  - **キーの順序**：キーを辞書順に並べて書くので、`components` が先頭に、`bomFormat`・`specVersion` が最後に来る。先頭の数 KB で形式を判断するツールや、版を読んでから部品を検査するツールでは、形式が分からないか、違う版で検査される（bomsmith でも直した、4 節）。
  - **ライセンスが分類名**：62 個の部品のライセンスが、`License :: OSI Approved :: BSD License` のような PyPI の分類名（`license.name`）。SPDX の ID ではないので、ID で判定する SCA では独自ライセンス扱いになる。
  - **`metadata.component` が無い**：環境全体の BOM なので、根になる部品が無い。
  - **供給者が無い**。

### 2.3 cargo-cyclonedx

- **良い点**：purl・版・説明・外部参照・ライセンスがそろい、131/144 部品にハッシュ、100 部品に `author` がある。依存の木もある。
- **問題点**：
  - **既定の版が古い**：既定は 1.3、最大でも 1.5。1.6・1.7 の項目（`acknowledgement` など）は出せない。
  - **ライセンスがすべて式**：`MIT` のような単純な ID も `expression` で書く。
  - **crate ごとに1ファイル**：ワークスペースでは crate ごとに BOM ができる（この調査では 15 ファイル）。製品全体の BOM にするには統合が要る。
  - **供給者が無い**（`author` はある）。

### 2.4 共通

- **供給者（`supplier`）はどのツールも出さない**。NTIA・CISA の「供給者名」を満たさず、check の指摘の大半はこれになる。
- **脆弱性・VEX は入らない**（この調査ではネットワークを使えないため。cdxgen は脆弱性の照合を別の手順で行う）。
- **中身はツールチェーン・lock ファイル次第**：同じプロジェクトでも、ツールチェーンや lock ファイルの有無で、部品の数・依存の木・ライセンスが大きく変わる。

## 3. 既存の CycloneDX（bom-shelter の in-the-wild）

- 「CycloneDX」として集められた 16 件（2023年ごろ）。中身は、CycloneDX JSON 8 件（1.2〜1.4）、CycloneDX XML 5 件、SPDX 2.2 が1件、CycloneDX ではない独自の JSON（SCANOSS の出力）が2件だった。名前や置き場所が CycloneDX でも、中身は違うことがある。
- XML は bomsmith 0.1 では読めない（0.2 以降の候補）。独自の JSON と XML は「形式が分からない」として報告する。
- JSON では、その版のスキーマで次の入力の誤りがあった（8 件のうち 2 件。cyclonedx-python-lib の判定と一致）：`licenses` に `url` だけのライセンス（1.2）、`externalReferences` の `url` に `git@github.com:…`（URI ではない、1.4）。1.4 の文書には2つの `expression` を並べたものもあるが、1.4 では正しい（1.6 からは式は1つだけ。以前の bomsmith は 1.6 のスキーマで検査して誤りとしていた、4.3）。

## 4. bomsmith での結果

### 4.1 CycloneDX の仕様の試験ファイル

CycloneDX/specification（コミット `ad83dae`）の `tools/src/test/resources` にある、版ごとの試験ファイル（1.2〜1.7、valid 218 件・invalid 135 件）で試した。`cargo xtask fetch-testdata` で取得し、テスト（`specification_test_files`）で毎回確かめる。

- **判定**：valid はすべてスキーマの誤り無し、invalid はすべて誤りを検出する。1.2〜1.4 の `invalid-component-ref`（まったく同じ部品の繰り返し）は配列の `uniqueItems` の誤り（以前は検査できず、警告 `cdx/duplicate-bom-ref` だけだった）。cyclonedx-python-lib の判定と全件で一致する（`docs/testing.md`）。
- **往復**：valid の全件で、CycloneDX → CycloneDX と CycloneDX → SPDX 3 → CycloneDX の結果が元と一致する。違うのは、版（1.6 未満は 1.6 で書く）と、時刻の表記（`+00:00` は `Z`）だけ。

### 4.2 生成ツールの出力

- 全コマンドが成功し、変換の出力（SPDX 3・SPDX 2.3・CycloneDX）はすべて validate を通る。
- 往復（CycloneDX → CycloneDX、CycloneDX → SPDX 3 → CycloneDX）は、次の2つ以外は元と一致する。
  - 同じ `bom-ref` の部品（cdxgen の Rust）は1つにまとまる。
  - SPDX 3 を通すと、まったく同じ外部参照の重複が1つになる。
- 10万部品の合成の CycloneDX（79MB）の読み込みは、validate 6.1秒、変換 5.4〜5.7秒。

### 4.3 見つかった bomsmith の問題（直した）

- **1.7 のスキーマ検査が動いていなかった**：1.7 のスキーマが参照する `cryptography-defs.schema.json` を同梱していなかった。そのため検査器が作れず、何も検査しないまま通っていた（仕様の invalid 1.7 の 29 件のうち 25 件を見逃した）。同梱し、スキーマを読み込めないときは誤りとして知らせるようにした。
- **大きな配列以外を検査していなかった**：`components` などの項目だけを検査し、`bomFormat`・`serialNumber`・`metadata`・`compositions` などは検査していなかった。文書全体を検査するようにした。
- **キーを並べ替えた文書**（cyclonedx-py）：形式を判断できず、部品を 1.6 で検査していた。`bom-ref` や先頭のキーから判断し、`specVersion` より前の項目は 1.6 と 1.7 の両方で検査して、文書の版の結果だけを残すようにした。
- **往復で黙って落ちていた情報**：注釈の `annotator` の連絡先・版・サービス、外部参照の `properties`（1.7）と、同じ SPDX 3 の型になる外部参照の型、複数の `metadata.licenses`、1.7 のライセンスと式を混ぜた `licenses`、値の無いプロパティ、名前だけのライセンス（cyclonedx-py の分類名が `LicenseRef-…` の式になっていた）。どれも元に戻るようにした。
- **既存ツールとの突き合わせで見つかったもの**（`docs/testing.md`）：
  - 配列の `uniqueItems`（まったく同じ項目の繰り返しの禁止）を、項目ごとの検査では見ていなかった。
  - 1.2〜1.5 の文書を 1.6 のスキーマで検査していた（1.4 で正しい2つの式を誤りにしていた）。その版のスキーマで検査するようにした（1.2・1.3 は strict 版）。1.4 の2つの式を 1.6 に書くときは、元の JSON を戻さず AND で結んだ1つの式にする。
  - `type: file` の部品の `version`・`purl` を SPDX 3 のファイルに付け、SPDX 3 のスキーマの誤りになっていた（SPDX 3 ではパッケージにしか無い）。拡張に退避するようにした。
- **diff**：同じプロジェクトの2つの BOM でも `serialNumber` が違うと、文書の `describes` が変わったと報告していた。文書はどちらの側でも同じものとして比べるようにした。

## 出典

- [CycloneDX/specification](https://github.com/CycloneDX/specification)（`schema/`、`tools/src/test/resources`、コミット `ad83dae`）
- [cdxgen（@cyclonedx/cdxgen、npm）](https://www.npmjs.com/package/@cyclonedx/cdxgen)
- [cyclonedx-bom（cyclonedx-py、PyPI）](https://pypi.org/project/cyclonedx-bom/)
- [cargo-cyclonedx（crates.io）](https://crates.io/crates/cargo-cyclonedx)
- [chainguard-dev/bom-shelter](https://github.com/chainguard-dev/bom-shelter)
