# Yocto の SPDX 3 SBOM の問題点と、スキャナ・SCA に入れるときの注意

Yocto（Wrynose）が出す SPDX 3 の SBOM は、形式としては正しく読めるが、「出荷物の一覧」として使うには癖が強い。そのため、OSS のスキャナや商用 SCA にそのまま入れると、読めない・数え過ぎる・VEX が効かない、のどれかになりやすい。

この文書は、それらの問題を**認識しておくための記録**である。データの意味に関わることなので、bomsmith では直さない（形式の変換と検査はするが、どれが出荷物か、どの識別子が正しいか、は決めない）。調べた日は 2026-10-23。ツールの対応状況はすぐ変わるので、使う前に各ツールの最新版で確かめること。

この後の各節は「データの事実 → なぜ問題か → スキャナ・SCA での影響」の順に書く。

## 1. 調べたデータ

- AGL Vibrant Vimba 22.0（Yocto Wrynose）、raspberrypi5 の `agl-ivi-demo-flutter-raspberrypi5.spdx.json`。利用者が添付したもの（リポジトリには置かない）。
- 1ファイル 90MB の JSON-LD、`specVersion` 3.0.1。作成ツールは `oe-spdx-creator 1.0`、作成者は Organization「OpenEmbedded」だけ。作成日時 2026-09-15。
- 集計は Python の小さなスクリプトで行った（scratchpad の `ana/`）。bomsmith の validate・check でも同じ傾向を確かめた。

| 要素 | 数 | 内容 |
| --- | ---: | --- |
| `software_File` | 80,614 | rootfs のファイル 78,586 と、パッチなどのビルド入力 |
| `software_Package` | 7,704 | recipe 684、package 4,166、source 2,853、rootfs 1（spdxId のパスで区別） |
| `build_Build` | 687 | タスク単位のビルド（`do_create_rootfs` など） |
| Relationship ／ LifecycleScopedRelationship | 12,826 ／ 13,064 | |
| `security_Vulnerability` | 174 | CVE の識別子だけ |
| VEX の関係 | 174 | Fixed 107、NotAffected 66、Affected 1 |
| `simplelicensing_LicenseExpression` ／ `SimpleLicensingText` | 301 ／ 178 | |

パッケージは4種類が混ざっている。

- **recipe**（`software_primaryPurpose` = `specification`）：レシピ。脆弱性と VEX はここに付く。
- **package**（`install`）：レシピが作るバイナリパッケージ（ipk など）。
- **source**（`source`）：ダウンロードしたソース（tarball・git）。
- **rootfs**：イメージの rootfs。名前だけで版が無い。

## 2. データの問題点

### 2.1 イメージに入っているパッケージが `contains` で表されていない

- rootfs から package への `contains` が無い。入っているものは「Build（`do_create_rootfs`）が 4,147 個の package を `hasInput` にして、rootfs を `hasOutput` にした」という形でしか分からない。
- package 4,166 個のうち rootfs の入力でないのは 19 個（`glibc-binary-localedata-*` 17個、設定の例 2個）。
- Sbom の根は rootfs と 4つのイメージファイル。`SpdxDocument` と `software_Sbom` の `element` は空で、要素は `@graph` に並んでいるだけ。
- **影響**：「Sbom の根から `contains` をたどって部品を集める」ツールでは、部品が 0 個になる。逆に「文書の全パッケージを部品とする」ツールでは、次の 2.2 のとおり数え過ぎになる。

### 2.2 出荷しないもの（ビルド時の要素）が同じ文書に入っている

- recipe 684 個のうち、イメージに入る package を作るのは 414 個。残りの 270 個はビルド用で、うち 227 個は `-native`（ホスト用のツール）。native の目印は OE 独自の拡張（`https://rdf.openembedded.org/spdx/3.0/recipe-extension` の `is-native`）だけで、SPDX の語彙には無い。
- source は 2,853 個あり、同じ名前の source が 611 組ある（例：`abseil-cpp-20260107.1.tar.gz` が2つ）。主に target 用と native 用のレシピが同じ tarball を別の要素として持つため。
- `sbomType` は `build`。つまり、出荷物の SBOM ではなくビルドの記録である。
- **影響**：全パッケージを数えると、1つのコンポーネントが recipe・package・source の最大3通り（native も入れると6通り）で現れる。出荷しない native のツールにも脆弱性が報告される。

### 2.3 Package URL（purl）

- package は自分の purl を持たず、作ったレシピの purl を持つ。package 4,166 個に対し、purl の種類は 411 しかない。例えば `pkg:yocto/raspberrypi/linux-raspberrypi@6.18.33%2Bgit` を 1,888 個（カーネルモジュールのパッケージ）が、`pkg:yocto/core/perl@5.42.0` を 810 個が共有している。
- purl の型は `yocto` が 4,713 個（recipe と package）、`pypi` 121、`github` 112（source）、`cargo` 15、`cpan` 1。
- `yocto` 型は purl-spec に登録された正式な型である（`types/yocto-definition.json`。名前空間はレイヤー名、名前は BPN、版は PV）。登録は 2026年7月（Black Duck のツールの説明による）。ただし、脆弱性データベースやスキャナの多くはまだこの型を扱わない（3節）。
- `pkg:github` の 112 個は、版が `@<sha>@<sha>` と二重になっている（例：`pkg:github/asciidoc/asciidoc-py@21e3…@21e3…`）。purl として壊れている。ソースに版と purl を付ける OE-core のパッチ（2026年3月の v9、状態は「Changes Requested」）と関係する可能性があるが、未確認。
- `pkg:cargo` の版は `1.0+git` のような PV で、crates.io の版ではない。
- **影響**：purl で部品を見分けるツールでは、package 同士が同じ部品として1つにまとまるか、同じ purl の部品が何百個も並ぶ。`yocto` 型を知らないツールは purl で照合できない。

### 2.4 版

- `+git` を含む版が 2,002 個ある（例：`0.0.24+git`）。コミットハッシュは版に入っていない（PV のまま）。
- source 2,853 個のうち 2,656 個は版が無い。git の source では、コミットは `software_downloadLocation`（`git+https://…@<sha>`）にだけある。
- **影響**：`+git` の版は上流のリリースと対応しないので、版の範囲による照合が当たらないか、外れる。

### 2.5 CPE

- CPE 6,883 個のすべてで part が `*`（a・o・h のどれでもよい）。うち 4,402 個は vendor も `*`（例：`cpe:2.3:*:*:acl:2.3.2:…`）。カーネルは `cpe:2.3:*:*:linux_kernel:6.18.33:…` と `cpe:2.3:*:linux:linux:6.18.33:…` の2つで、後者は製品名が違う。
- 1つの package に CPE が最大6個ある（curl は haxx・curl・libcurl・daniel_stenberg の組み合わせ）。CPE が無い package が 106 個ある。
- これは Yocto の `CVE_PRODUCT`（vendor を省略できる）から作っているためと考えられる（推測。CPE の形がその書き方と一致するため）。
- **影響**：vendor が `*` だと、同じ製品名の別のソフトウェアの CVE も候補になる（誤検知）。CPE が無い・違うと見落とす。
- 実測（2026-11-02、Grype 0.121.0 と実際の DB）：カーネルモジュールのパッケージ 1,884 個がすべてカーネルの CPE を持ち、それぞれに約 1,000 件のカーネルの CVE が当たるため、イメージ全体では Grype がメモリ 8GB で止まる。CPE の part を `a` にするとカーネルの CVE（part `o`）は当たらない。sbom-cve-check はレシピ単位で照合するのでこの問題は出ない（`docs/notes/scanners.md` §8.3）。

### 2.6 供給者と著作権

- どのパッケージにも `suppliedBy`・`originatedBy` が無い。著作権表示（`software_copyrightText`）も無い。
- **影響**：NTIA や CISA の最小要素（供給者名）を満たさない。SCA のポリシー検査で全件が不合格になる。

### 2.7 ライセンス

- `hasDeclaredLicense` だけで、`hasConcludedLicense` は無い。ファイルは 80,614 個のうち 1,679 個だけに宣言ライセンスがある。
- LicenseRef を含む式が 146 個ある。独自のライセンス本文は `simplelicensing_customIdToUri` で `SimpleLicensingText` に結ばれる。
- LicenseRef の名前に `_` を含むものが 27 個ある（例：`LicenseRef-Firmware-amd_pmf`）。SPDX のライセンス式の idstring は英数字・`-`・`.` なので、検証器によっては不正になる。
- **影響**：結論のライセンスを求める SCA では「未確定」になる。ライセンス式を厳しく検証する取り込み（Mend は検証に通らない SBOM を処理しない）で落ちる可能性がある。

### 2.8 脆弱性と VEX

- 脆弱性は 174 個で、すべてレシピの `CVE_STATUS` から来ている。深刻度・説明・CVSS は無い。
- VEX の対象は**レシピ**で、バイナリパッケージではない。174 個のうち 64 個は、イメージに入らないレシピ（native など）が対象。
- NotAffected 66 個のうち 42 個は `justificationType` が無く、`impactStatement` の自由文だけ。
- `statusNotes` は Yocto 独自の値：NotAffected は `cpe-incorrect` 20、`not-applicable-config` 16、`disputed` 15、`not-applicable-platform` 8、`upstream-wontfix` 5 など。Fixed はすべて `fix-file-included`（パッチファイルへの `patchedBy`）。
- カーネル（linux-raspberrypi）には VEX が1つも無い。
- **影響**：VEX をレシピに付けたまま渡すと、package を部品とするツールでは VEX がどの部品にも当たらない。`cpe-incorrect`・`disputed` を NotAffected とするのは Yocto の運用上の判断で、SCA 側の方針（例：disputed は残す）と合わないことがある。カーネルの CVE は評価されないまま大量に出る（Yocto はパッチで直すので、版だけの照合では直したものも出る）。

### 2.9 識別子・大きさ・その他

- spdxId は `http://spdx.org/spdxdocs/<名前>-<UUID>/<ハッシュ>/…` の長い IRI で、解決できない。
- `software_sourceInfo` に JSON の文字列（`{"FILENAME":…,"FILE_LAYERNAME":…}`）が入っている。
- どの関係にも `completeness` が無い。`dependsOn` が全部なのか一部なのか分からない。
- 1文書 90MB・要素約11万。全体をメモリに読むツールでは重い。

## 3. スキャナ・SCA に入れるときに問題になりそうな点

### 3.1 各ツールの対応状況（2026-10-23）

| ツール | SPDX 3 の入力 | 調べた結果 |
| --- | --- | --- |
| Trivy | 読めない（推測） | SPDX の判定は `SPDXID` が `SPDXRef-DOCUMENT` かどうか（`pkg/sbom/sbom.go`）。SPDX のライブラリは tools-golang v0.5.7（SPDX 2）。ドキュメントにも SPDX 3 の記載が無い |
| Syft ／ Grype | 読める | Syft v1.55.0（2026-10-19）に SPDX 3.0 の読み込みがあり、Grype v0.121.0 はその Syft を使う。中身は 3.2 |
| OSV-Scanner（osv-scalibr） | 読めない（推測） | tools-golang v0.5.7（SPDX 2）。osv-scalibr のコードに `yocto` 型の扱いが無い |
| Dependency-Track | 読めない | 取り込みは CycloneDX（5.1 で CycloneDX 1.7）。公開情報に SPDX の取り込みの記載が無い |
| Snyk（`snyk sbom test`） | 読めない | SPDX 2.3 JSON と CycloneDX 1.4〜1.6。purl の型は一覧にあるものだけで、`yocto`・`github` は無い |
| FOSSA | 読めない | SPDX 2.2・2.3（JSON）と CycloneDX 1.2〜1.6。purl で照合する |
| Mend | 読めない | SPDX 2.2・2.3。`primaryPackagePurpose` が `LIBRARY` のパッケージだけを処理する。検証に通らない SBOM は処理しない |
| Black Duck SCA | 読める（2025.7.0 から） | SPDX 3.0 の取り込み・書き出しに対応。ただし取り込み時に使うフィールドは公開文書から確かめられなかった。Black Duck は10年以上、Yocto のレシピに `openembedded` という origin を使っており、`pkg:yocto` とは違う |
| bd-scan-yocto-via-sbom（Black Duck の Yocto 用ツール） | 使わない | 1.4.10（2026-10-19）は Yocto の SPDX ではなく `license.manifest` を読み、自分で SPDX を作る（Yocto の SPDX は空欄が多いため、と説明している）。Yocto 6 以降は `cve_check` が無くなり、`core/yocto/sbom-cve-check` フラグメントの出力を読む |
| sbom-cve-check（Bootlin） | 読める | Yocto の SPDX 2.2 と 3.0 を読み、`CVE_STATUS` 由来の VEX も使う。Yocto の SBOM 専用。v1.2.0 の文書では Walnascar まで対応、Whinlatter は未検証 |

### 3.2 Syft ／ Grype で読んだときの動き（コードから）

Syft の `to_syft_model_v3.go`（v1.55.0）を読んで分かったこと。実際には動かしていない（この環境では Go のツールチェーンを取れなかった）。

- `generates` の起点を部品から外す。Yocto では recipe → package が `generates` なので、**recipe が全部外れる**。脆弱性と VEX はレシピに付いているので、それとの結び付きも消える。
- package（4,166）・source（2,853）・rootfs は部品になる。source が部品になるので、2.2 のとおり同じものを数え過ぎる。
- 関係は `contains`・`dependsOn`・`other` だけを使う。Build の `hasInput`・`hasOutput` は使わないので、「イメージに入っているか」の情報が消える。
- 脆弱性と VEX は読まない。Grype が受け付ける VEX は OpenVEX と CSAF だけ。bomsmith で OpenVEX にして `--vex` で渡すと、Vimba 22.0.1 では 8,488 件中 4,254 件が抑止された（`scanners.md` §9、2026-11-03）。
- `pkg:yocto` は Syft の型に無いので「不明な型」になる。Grype は不明な型を「stock」として CPE で照合する（既定で有効）。CPE の `*` は「何でもよい」として比べるので、vendor が `*` の CPE は製品名だけで当たる。
- `pkg:pypi` の部品は Python の照合（GHSA、CPE は既定で使わない）になる。

### 3.3 共通して起きそうなこと

1. **読めない**：SPDX 3 を読める主要ツールはまだ少ない（上の表では Syft・Grype・Black Duck・sbom-cve-check）。他のツールでは SPDX 2.3 か CycloneDX に変換する必要がある。変換では情報が落ちる（`docs/mapping/`）。SPDX 2.3 へは脆弱性・VEX・Build が落ちる。CycloneDX へは Build、ライフサイクルの範囲、2つ目以降の CPE などが落ちる（curl なら6個のうち5個）。
2. **部品の数え方が合わない**：recipe・package・source・native が全部「パッケージ」なので、何を部品とするかがツールごとに違う。結果の件数がツール間で大きく食い違う。
3. **出荷物の範囲が分からない**：入っているものは Build の `hasInput` でしか表せない。この関係を読まないツールでは、出荷する部品としない部品の区別がつかない。
4. **識別子で照合できない**：`pkg:yocto` を照合に使う脆弱性データベースは、調べた範囲では無い。CPE に頼ると、part・vendor が `*` のため誤検知が増える。Black Duck の `openembedded` origin とも一致しない。
5. **同じ purl の部品が大量にある**：purl で重複を除くツールでは数百の package が1つになり、除かないツールでは同じ指摘が数百回出る。
6. **VEX が効かない**：VEX がレシピに付いているので、package を部品とするツールでは当たらない。SPDX の VEX を読まないツールも多い。Yocto 独自の `statusNotes` は機械的に解釈されない。
7. **版の照合が外れる**：`+git` の版、パッチによる修正（版が変わらない）、版の無い source のため、版の範囲による照合は誤検知も見落としも起こす。カーネルは VEX が無いので、修正済みの CVE も多く出る。
8. **ポリシー検査で全件が不合格になる**：供給者・著作権・結論のライセンスが無い。
9. **取り込みで落ちる・重い**：不正な LicenseRef、壊れた `pkg:github` の purl、90MB・11万要素の1文書。

## 4. SPDX 2.2（Super Salmon）との違い

| | SPDX 2.2（create-spdx、Scarthgap） | SPDX 3（Wrynose） |
| --- | --- | --- |
| 文書 | レシピ・パッケージごとの文書（Salmon で 8,756 個）と `index.json`。`externalDocumentRefs` で互いを参照する | 1文書（90MB） |
| 読めるツール | SPDX 2 を読むツールは多いが、文書が数千個に分かれている。1文書ずつ読むツールでは参照が切れる | 少ない（3.1） |
| VEX | ほとんど持てない（sbom-cve-check の文書による） | レシピに付く |

Wrynose では SPDX 2 の出力が無くなったので、SPDX 2 を読むツールに入れるには変換が必要になる。

## 5. bomsmith との関係

- bomsmith は SPDX 3 を読み、SPDX 2.3・CycloneDX に変換できる（落ちるものはロスとして報告する）。3.1 で読めないツールに入れるときの変換には使える。
- check のパック（NTIA・CISA など）で、供給者の欠け、LicenseRef の不正、purl の形などを**検出する**ことはできる。
- 直さないもの：どのパッケージが出荷物か（native・source を外す）、package に正しい purl を付ける、VEX をレシピから package へ移す、CPE を直す。これらは Yocto 側（`SPDX_PACKAGE_URLS`、`CVE_PRODUCT` など）か、利用者の後処理で扱う。

## 出典

- [purl-spec `types/yocto-definition.json`](https://github.com/package-url/purl-spec)（main、2026-10-22 のコミット `c59d7a9` で確認）
- [OE-core パッチ「spdx: Add yocto PURLs」（2026-01-08、Accepted）](https://patchwork.yoctoproject.org/comment/34406/)
- [OE-core パッチ「spdx30: Include recipe base PURL in package external identifiers」（2026-02-21）](https://patchwork.yoctoproject.org/project/oe-core/patch/20260221042418.317535-9-stondo@gmail.com/)
- [OE-core パッチ「spdx30: Enrich source downloads with version and PURL」（v9、2026-03-12、Changes Requested）](https://patchwork.yoctoproject.org/project/oe-core/patch/20260312153845.164369-5-stondo@gmail.com/)
- [Trivy のドキュメント「SBOM」](https://trivy.dev/docs/latest/guide/target/sbom/)と、[aquasecurity/trivy](https://github.com/aquasecurity/trivy) のコード（2026-10-23 の main）
- [anchore/syft](https://github.com/anchore/syft) v1.55.0 と、[anchore/grype](https://github.com/anchore/grype) v0.121.0 のコード。[Grype の SPDX 3.0 対応の issue #2752](https://github.com/anchore/grype/issues/2752)
- [google/osv-scalibr](https://github.com/google/osv-scalibr) のコード（2026-10-22 の main）
- [Dependency-Track 5.1 のお知らせ（2026-08-31）](https://dependencytrack.org/news/dependency-track-5-1)、[Dependency-Track の文書（Executive Order 14028）](https://docs.dependencytrack.org/usage/executive-order-14028/)
- [Snyk CLI `sbom test`](https://docs.snyk.io/developer-tools/snyk-cli/commands/sbom-test)
- [FOSSA「Importing SBOMs」](https://docs.fossa.com/docs/sbom/importing-sboms)
- [Mend「SBOM schema import: SPDX」](https://docs.mend.io/platform/latest/sbom-schema-import-spdx)
- [Black Duck SCA 2025.7.0 の新機能](https://abb.app.blackduck.com/2026_1_1/doc/static/en-us/help/ReleaseNotes/2025.7.x/newAndChangedFeatures_2025_7_0.html)、[Black Duck の SBOM レポート](https://abb.app.blackduck.com/2026_1_1/doc/static/en-us/help/Reporting/software_bill_of_materials_report.html)
- [bd-scan-yocto-via-sbom（PyPI、1.4.10）](https://pypi.org/project/bd-scan-yocto-via-sbom/)
- [sbom-cve-check の文書（v1.2.0、SBOM）](https://sbom-cve-check.readthedocs.io/en/v1.2.0/sbom.html)
