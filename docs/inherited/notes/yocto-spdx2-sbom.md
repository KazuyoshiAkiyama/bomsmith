# Yocto の SPDX 2.2 SBOM の特徴と問題点

Yocto（Scarthgap まで）の create-spdx が出す SPDX 2.2 は、レシピ・パッケージごとに数千の文書へ分かれ、`externalDocumentRefs` で互いを参照する。イメージに入るパッケージは `CONTAINS` で分かる点が SPDX 3 版より扱いやすい。その一方で、purl が無く、ライセンスの結論・供給者・ダウンロード元もほぼ空欄で、スキャナに渡す前に手当てが要る。

この文書は、問題を**認識しておくための記録**である。bomsmith では直さない（データの意味に関わるため）。調べた日は 2026-10-23〜24。SPDX 3 版は `docs/notes/yocto-spdx3-sbom.md` にまとめた。

## 1. 調べたデータ

- 回帰テストでは、AGL の配布サーバから版を固定して取れる Unagi 21.0.4 の qemux86-64 イメージ（agl-ivi-demo-qt、6,181 文書）も使う（`cargo xtask fetch-agl`、`docs/testing.md` 8 節）。
- AGL Super Salmon（Yocto Scarthgap）の raspberrypi5 イメージ `agl-ivi-demo-flutter-raspberrypi5.spdx.tar.zst`。利用者が添付したもの（リポジトリには置かない）。
- 展開すると 8,756 文書と `index.json`、計 239MB。要素は約90万。
- 作成者は `Tool: OpenEmbedded Core create-spdx.bbclass`、`Organization: OpenEmbedded ()`、`Person: N/A ()` の3つ（全文書で同じ）。

| 文書の種類 | 数 | 中身 |
| --- | ---: | --- |
| パッケージ（`<パッケージ名>.spdx.json`） | 4,051 | バイナリパッケージ1個と、その中のファイル（計 98,939 個） |
| レシピ（`recipe-*.spdx.json`） | 672 | レシピ1個と、ダウンロードしたソース（計 2,579 個） |
| 実行時の依存（`runtime-*.spdx.json`） | 4,032 | パッケージの実行時の依存関係 |
| イメージ（`agl-ivi-demo-…-<日時>.spdx.json`） | 1 | イメージのパッケージ1個。8,064 の `externalDocumentRefs` |

## 2. 特徴（扱いやすい点）

- **出荷物の範囲が分かる**：イメージの文書が、入っているパッケージ 4,032 個を `CONTAINS` で指す。SPDX 3 版（Build の `hasInput` でしか分からない）より、普通のツールで読みやすい。
- **ファイルのハッシュ**：パッケージのファイル 98,939 個すべてに SHA1 と SHA256 がある。
- **依存関係**：実行時（`RUNTIME_DEPENDENCY_OF` 8,162）とビルド時（`BUILD_DEPENDENCY_OF` 7,948）が分かれている。
- **SPDX 2 なので読めるツールが多い**（ただし 5 節の分割の問題がある）。

## 3. データの問題点

### 3.1 文書が数千個に分かれている

- 1つのイメージが 8,756 文書になり、`externalDocumentRefs` は計 29,678。イメージの文書だけでは中身が分からず、全文書を一緒に読む必要がある。
- `index.json`（文書の一覧）は SPDX の文書ではない独自の形式。
- **影響**：1ファイルずつ読むツールでは、参照先（`DocumentRef-…:SPDXRef-…`）が解決できず、部品が空になるか、参照切れの誤りになる。アップロード型の SCA では、数千ファイルを1つの製品にまとめる手段が要る。

### 3.2 Package URL が無い

- どのパッケージにも purl が無い（Scarthgap の create-spdx は purl を出さない。SPDX 3 版の Wrynose から `pkg:yocto` が付く）。
- 識別子は、レシピのパッケージ 672 個のうち 647 個に付いた CPE（計 701 個）だけ。バイナリパッケージには CPE も無い。
- CPE の参照の種類が `http://spdx.org/rdf/references/cpe23Type`（URL の形）で、SPDX 2.2 の一覧の短い名前 `cpe23Type` ではない（URL の形は RDF での書き方）。bomsmith は 2026-10-25 から警告 `spdx2/external-ref` を出して `cpe23Type` として読む（以前は種類 other の外部参照とロスにしていた）。
- CPE 701 個のすべてで part が `*`、523 個は vendor も `*`（`cpe:2.3:*:*:taglib:2.0.1:…`）。
- AGL Unagi 21.0.4 の qemux86-64（2026-11-03 に確認、回帰テスト `crates/bomsmith/tests/agl.rs` の入力）では、CPE の版に `+` を `\+` と引用せずに入れたものが2つある（`cpe:2.3:*:*:cargo-c:0.10.14+cargo-0.89.0:…`、`xmlto:0.0.28+0.0.29`）。CPE 2.3 の形式文字列では英数字と `-`・`.`・`_` 以外の記号は引用が要るので、bomsmith は誤り（`ExternalIdentifierCpeSyntax`）にする。
- **影響**：purl で照合するツールでは照合できる部品が 0。CPE を `cpe23Type` という名前で探すツールは、URL の形の参照を見落とす（推測。参照の種類を文字列で比べる実装が多いため）。バイナリパッケージから CPE を引くには、`GENERATED_FROM` でレシピをたどる必要がある。

### 3.3 版

- バイナリパッケージ 4,051 個のうち 2,003 個の版が `+git` を含む（コミットハッシュ無し）。
- ダウンロードしたソース 2,579 個には版が無い（`downloadLocation` の URL にだけ版がある。うち 1,949 個は `crate://`）。

### 3.4 ライセンス・供給者・ダウンロード元

- `licenseConcluded` はすべての要素で `NOASSERTION`。ファイルの `licenseInfoInFiles` もすべて `NOASSERTION`。
- `licenseDeclared` はバイナリパッケージにはある（`GPL-2.0-only` 1,965 など）が、ソースのパッケージ 2,579 個はすべて `NOASSERTION`。
- 供給者は `Organization: OpenEmbedded ()`（空のメールアドレスの括弧付き）か `NOASSERTION`。上流の作者・配布元ではない。
- バイナリパッケージとレシピの `downloadLocation` は `NOASSERTION`。
- `_` を含む不正な LicenseRef（`LicenseRef-Firmware-atheros_firmware` など）が3か所。
- **影響**：結論のライセンスや供給者を求めるポリシー検査は全件が不合格。供給者で部品を分類できない。

### 3.5 中身の無い関係が大量にある

- バイナリパッケージの文書に、`ファイル GENERATED_FROM NOASSERTION` の関係が 659,805 個ある（関係全体の約8割）。ソースの情報を含めない設定（`SPDX_INCLUDE_SOURCES` が無効）のときに出る。
- **影響**：情報は無いのに読み込みと検査が重くなる（bomsmith でも要素の大半がこれ）。関係を数えるツールでは件数が水増しされる。

### 3.6 脆弱性の情報

- SPDX 2.2 には VEX の仕組みが無い。直した CVE は、レシピの `sourceInfo` に `CVEs fixed: CVE-2025-27363 CVE-2026-23865` のような自由文で入る（142 個のレシピに計 786 件）。
- **影響**：機械的には読めないので、スキャナはパッチで直した CVE も報告する（誤検知）。Bootlin の sbom-cve-check の文書も、SPDX 2.2 では CVE の状態をほとんど持てないとして SPDX 3 を勧めている。

### 3.7 その他

- ビルド用のレシピ（native）は `isNative` の注釈（218 個）で区別される。
- パッケージには `-ptest`（102）・`-locale`（102）・`-dev`（75）などもあり、イメージに入るのは 4,051 個のうち 4,032 個。

## 4. スキャナ・SCA に入れるときに問題になりそうな点

| 項目 | 予想される影響 |
| --- | --- |
| 文書の分割 | 1ファイルずつ読むツールでは参照が切れる。数千ファイルをまとめて渡す手段が要る |
| purl が無い | Snyk・OSV-Scanner・Trivy・FOSSA など purl で照合するツールでは、照合できる部品がほぼ 0 |
| CPE | レシピにだけあり、part・vendor が `*`。参照の種類が URL の形で、見落とすツールがありうる |
| 脆弱性 | 直した CVE が自由文なので、パッチ済みの CVE も報告される |
| ライセンス・供給者 | 結論のライセンス・供給者のポリシーが全件不合格 |
| 件数 | 中身の無い `GENERATED_FROM NOASSERTION` が 66万件。関係の数が水増しされ、重くなる |

Black Duck の Yocto 用ツール（bd-scan-yocto-via-sbom）は、Yocto の SPDX を使わず `license.manifest` を読み、自分で SPDX を作る。理由として、Yocto の SPDX には `NOASSERTION` の欄が多いことを挙げている。

## 5. bomsmith での結果

- ディレクトリを1つ渡せば、全文書をまとめて読み、文書間の参照も解決する（`index.json` は文書の一覧として扱う）。各コマンドは 21〜44 秒、メモリは 0.6〜2.4GB（`docs/benchmarks.md`）。
- この入力で見つかった bomsmith の問題（直した）：
  - 入力ごとの再整列による二乗の遅さ（validate 238秒 → 35秒）。
  - `ExternalMap` の照合の遅さ。
  - `index.json` を形式不明として止まった。
  - SPDX 2.3 の書き出しの `DocumentRef-` 付き SPDXID。
  - merge がレシピと同名・同版のパッケージをまとめた。
- 直さないもの：purl・版・供給者の補完、`GENERATED_FROM NOASSERTION` の削除、`sourceInfo` の CVE を VEX にすること。

## 出典

- [bd-scan-yocto-via-sbom（PyPI）](https://pypi.org/project/bd-scan-yocto-via-sbom/)
- [sbom-cve-check の文書（v1.2.0、SBOM）](https://sbom-cve-check.readthedocs.io/en/v1.2.0/sbom.html)
