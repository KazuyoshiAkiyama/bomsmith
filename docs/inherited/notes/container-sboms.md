# コンテナイメージの SBOM（syft・trivy・bom・tern）の特徴と問題点

コンテナイメージから SBOM を作る4つのツールは、同じイメージでも中身がまったく違う。syft と trivy はパッケージを詳しく並べ（syft はファイルと CPE まで）、bom（Kubernetes の sigs.k8s.io/bom）はイメージとレイヤーしか書かず、tern は OS のパッケージだけで purl が無い。「不明」を `NONE`（ライセンスが無い）と書く癖や、ツールの推定を「結論」の欄に入れる癖もある。

この文書は、問題を**認識しておくための記録**である。bomsmith では直さない。データは bom-shelter（Chainguard、2023-06-01 更新）のもので、**2022〜2023年ごろの各ツールの出力**である。今の版では直っている点もありうる。調べた日は 2026-10-24。

## 1. 調べたデータ

- bom-shelter の `in-the-lab/spdx-popular-containers`：人気のコンテナ約1,000個から、4つのツールで作った SPDX 3,397件（4.3GB）。bomsmith の異常終了の試験は全件で行った（`docs/notes/public-sboms.md`）。
- 中身の比較は、同じイメージ（airbyte・amazon の lambda・SAM・bitnami の nginx・redis・postgresql など）について、ツールごとに8件ずつ選んで集計した。

| ツール | 件数（全体） | SPDX | 8件の合計（パッケージ ／ ファイル ／ 関係） |
| --- | ---: | --- | --- |
| syft | 1,033 | 2.3 | 4,107 ／ 139,938 ／ 143,064 |
| trivy | 1,061 | 2.2 | 4,028 ／ 2,527 ／ 4,058 |
| bom | 1,070 | 2.3 | 72 ／ 0 ／ 68 |
| tern | 233 | 2.2 | 1,293 ／ 0 ／ 1,517 |

## 2. ツールごとの特徴と問題点

### 2.1 syft（Anchore）

- **良い点**：
  - ほぼすべてのパッケージに purl（npm・rpm・maven・pypi・golang など）と版がある。
  - rpm の purl には `distro` の修飾子がある。
  - イメージのファイル（8件で約14万）を `CONTAINS` で持つ。
  - パッケージをどこで見つけたかを `sourceInfo` に書く（`acquired package info from installed java archive: …`）。
- **問題点**：
  - **CPE が多すぎる**：1パッケージあたり平均 9.3 個の CPE がある。名前から機械的に作った候補（`cpe:2.3:a:aggs-matrix-stats-client:aggs-matrix-stats-client:…` など）で、誤検知の元になる。
  - **ライセンスの「結論」**：見つけたライセンスを `licenseConcluded` と `licenseDeclared` の両方に同じ値で入れる（1,941 件）。結論は人が下すものなので、ツールの推定が結論として扱われる。
  - **不明を `NONE` と書く**：699 件のパッケージで、ライセンスを `NONE`（ライセンスが無い）としている。不明なら `NOASSERTION` が正しい。
  - **ハッシュが少ない**：`checksums` があるのは 462 件（11%）。
  - **供給者が無い**：`supplier` は無く、`originator` を 3,112 件に書く。
  - テンプレートが残った purl（`pkg:npm/<%=%20sanitizedAppName%20%>@1.0.0`）が全体で2件あった。
  - **SPDX 2.3 の規則に合わない値**（spdx-tools が誤りとするもの）：ファイル名が `/etc/DIR_COLORS` のような絶対パス（8.1 はパッケージの根からの相対パス）。npm のパッケージの `downloadLocation` が `chalk/ansi-regex` のような GitHub の短縮形で、URL ではない（7.7）。

### 2.2 trivy（Aqua Security）

- **良い点**：ほぼすべてのパッケージに purl と版がある。レイヤーの情報を `attributionTexts` に書く。
- **問題点**：
  - **関係の種類の誤り**：文書の関係が `DESCRIBE`（正しくは `DESCRIBES`）。SPDX 2.2 に無い種類なので、厳しく検証するツールでは読めない（bomsmith は入力の誤りとして変換を拒否する。1,061 件すべて）。
  - **ハッシュが無い**：パッケージに `checksums` が無い。
  - **ライセンスの「結論」と `NONE`**：syft と同じく、推定を結論に入れ（3,295 件）、不明を `NONE` と書く（697 件）。
  - **CPE が無い**：照合は purl だけになる。
  - **供給者が無い**。

### 2.3 bom（sigs.k8s.io/bom）

- **良い点**：イメージとレイヤーの purl（`pkg:oci/…@sha256:…`）とダイジェストがあり、イメージの同一性ははっきりしている。
- **問題点**：
  - **中のパッケージが無い**：8件で 72 パッケージ（イメージとそのレイヤー）しかなく、OS やアプリのパッケージは書かれていない。
  - **イメージの版が空**：`versionInfo` が空文字列。
  - **`filesAnalyzed: false` なのに検証コードがある**：値が空の `packageVerificationCode` を書く。2.3 の 7.9 では `filesAnalyzed` が `false` なら省くべきもので、spdx-tools はこの文書を誤りとする（調べた bom の出力 8 件のすべて）。
  - **ライセンス・供給者が無い**。
- **影響**：脆弱性スキャナに渡しても、照合する部品がほぼ無い。イメージを指し示すための SBOM と考えたほうがよい。

### 2.4 tern（VMware）

- **良い点**：OS のパッケージ（Debian の dpkg など）の版がある。著作権表示（`copyright` ファイルの中身）を `copyrightText` に入れる。
- **問題点**：
  - **purl・CPE が無い**：照合できる識別子が無い。
  - **ライセンス**：宣言ライセンスがあるのは 308 件（24%）で、946 件は `NONE`。`Vim and MIT` のような小文字の演算子の式がある（SPDX 2.3 では演算子は大文字であるべき）。
  - **アプリのパッケージが無い**：OS のパッケージだけ。
  - **ハッシュが無い**（31 件だけ）。

## 3. スキャナ・SCA に入れるときに問題になりそうな点

| 項目 | syft | trivy | bom | tern |
| --- | --- | --- | --- | --- |
| 部品の識別 | purl ＋ 多数の CPE（誤検知の元） | purl | イメージだけ | 識別子無し |
| 読み込み | 問題なし | `DESCRIBE` で厳しい検証に落ちる | 問題なし | 問題なし |
| ライセンス | 推定が「結論」、不明が `NONE` | 同左 | 無し | 24%、`NONE` が多い |
| ハッシュ | 11% | 無し | イメージのダイジェスト | ほぼ無し |
| 供給者 | 無し（originator はある） | 無し | 無し | 無し |

- **ツールで結果が変わる**：同じイメージでも、部品の数が syft・trivy で数千、tern で数百、bom で数個と大きく違う。どのツールの SBOM かを確かめずに比べると、結論を誤る。
- **`NONE` と `NOASSERTION`**：`NONE` を「ライセンスが無い」と読む SCA では、不明なパッケージが「ライセンス無し（＝利用不可）」と判定されうる。

## 4. bomsmith での結果

- 全 3,397 件で異常終了は無く、最長は validate 8.4 秒、変換 15 秒。
- trivy の 1,061 件は `DESCRIBE` のため変換を拒否する（入力の誤り）。
- tern の小文字の演算子は、以前はライセンス式の誤りとしていたが、SPDX 3 の規則に合わせて直した。今は SPDX 2.3 の警告 `spdx2/license-expression`（`docs/notes/linux-kernel-sbom.md` の 5 節と同じ修正）。
- 既存ツールとの突き合わせ（`docs/testing.md`）の後、SPDX 2.3 の JSON Schema では表せない規則を警告にした：syft の絶対パスのファイル名（`spdx2/file-name`）と URL でない `downloadLocation`（`spdx2/download-location`）、bom の `filesAnalyzed: false` と検証コード（`spdx2/files-analyzed`）。
- 直さないもの：CPE の候補の整理、`NONE` の `NOASSERTION` への読み替え、`DESCRIBE` の読み替え。

## 出典

- [chainguard-dev/bom-shelter](https://github.com/chainguard-dev/bom-shelter)（`in-the-lab/spdx-popular-containers`）
