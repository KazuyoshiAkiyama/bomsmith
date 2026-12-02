# 実在の SBOM の特徴と問題点（一覧）

実在の SBOM 7系統を bomsmith で試し、それぞれの特徴と問題点を文書にまとめた。どの SBOM も形式としてはほぼ正しいが、スキャナや SCA が部品を照合するための情報（purl・CPE・上流の版・供給者）は、生成元ごとに違う形で欠けている。結果は「見落とし」に寄るもの（AOSP・Linux）と、「誤検知・数え過ぎ」に寄るもの（Yocto・syft）に分かれた。

これらは、問題を**認識しておくための記録**である。データの意味に関わることは bomsmith では直さない（エンリッチは bomsmith の役割ではない）。bomsmith 自身の不具合は直し、各文書の「bomsmith での結果」に書いた。調べた日は 2026-10-23〜24。

## 文書

| 対象 | 文書 | 形式 | データ |
| --- | --- | --- | --- |
| Yocto（Scarthgap） | `yocto-spdx2-sbom.md` | SPDX 2.2、8,756 文書 | AGL Super Salmon の raspberrypi5 イメージ（239MB） |
| Yocto（Wrynose） | `yocto-spdx3-sbom.md` | SPDX 3.0.1、1文書 | AGL Vibrant Vimba の raspberrypi5 イメージ（90MB） |
| AOSP | `android-sbom.md` | SPDX 2.3 | Android 17 の CI のビルド（車載・電話の Cuttlefish、各 27MB） |
| Zephyr | `zephyr-sbom.md` | SPDX 2.3（tag-value）・3.0、各4文書 | 4.5.0-rc3、native_sim のサンプル2つ |
| Linux カーネル | `linux-kernel-sbom.md` | SPDX 3.0.1、3文書 | 7.3.0、tinyconfig・x86_64_defconfig（33MB） |
| CycloneDX の生成ツール | `cyclonedx-sboms.md` | CycloneDX 1.5〜1.7 | cdxgen・cyclonedx-py・cargo-cyclonedx の出力、仕様の試験ファイル 353 件 |
| コンテナイメージ | `container-sboms.md` | SPDX 2.2・2.3 | syft・trivy・bom・tern の出力（2022〜2023年、3,397 件） |

入手先の調査（Xen・CPython などを含む）と、SBOM のコーパス（bom-shelter）での試験の結果は `public-sboms.md`。

これらの SBOM と bomsmith の変換結果を OSS のスキャナ（Syft・Grype、Trivy、OSV-Scanner、Dependency-Track など）にかけた結果は `scanners.md`（2026-10-25）。

## 比較

部品の識別と付帯情報：

| 対象 | purl | CPE | 版 | ライセンス | 供給者 | ハッシュ |
| --- | --- | --- | --- | --- | --- | --- |
| Yocto SPDX 2.2 | 無し | レシピだけ、part・vendor が `*` | `+git`（ハッシュ無し）が半数 | 宣言だけ（バイナリ）、結論は全て `NOASSERTION` | `OpenEmbedded ()` | ファイルに SHA1・SHA256 |
| Yocto SPDX 3 | `pkg:yocto`（照合に使うツールが無い）。パッケージはレシピの purl を共有 | part が全て `*`、vendor `*` が多い | `+git`（ハッシュ無し） | 宣言だけ | 無し | ファイルに SHA256 |
| AOSP | 無し | 50 個だけ（古い版のものも） | build fingerprint。上流の版は別の要素に | すべて `LicenseRef-*` | Google、または URL | 3,250 個が空データの SHA1 |
| Zephyr | `pkg:github`（本体・モジュール） | 本体と一部のモジュール | あり（モジュールはコミット） | ファイルごとにあり | The Zephyr Project | SHA1・SHA256・SHA512 |
| Linux カーネル | 無し | 無し | あり（7.3.0） | ソースファイルごと | 無し | SHA256・gitoid |
| CycloneDX 生成ツール | あり | 無し | あり（固定の無い要件は無し） | ツール次第（無い・分類名・式だけ） | 無し | ツール次第 |
| コンテナ（syft・trivy） | あり | syft は 1部品に約9個 | あり | 推定を「結論」に、不明を `NONE` | 無し | 少ない・無し |

構造と脆弱性：

| 対象 | 依存関係 | 出荷物の範囲 | 脆弱性・VEX | スキャナでの傾向 |
| --- | --- | --- | --- | --- |
| Yocto SPDX 2.2 | 実行時・ビルド時あり | イメージの `CONTAINS` | 直した CVE が自由文 | 照合できない（purl 無し）＋パッチ済みの誤検知 |
| Yocto SPDX 3 | 実行時あり | Build の `hasInput` でしか分からない | レシピに VEX | 誤検知・数え過ぎ、VEX が効かない |
| AOSP | パッケージ間は無し | PRODUCT の `hasFiles`（ファイル単位） | 無し | 見落とし（ほぼ照合できない） |
| Zephyr | ビルドの関係あり | ビルドで使ったファイル | 無し | 本体は照合しやすい。使っていないモジュールで誤検知 |
| Linux カーネル | ビルドの来歴あり | 出力の文書 | 無し | 見落とし（カーネルを照合できない） |
| CycloneDX 生成ツール | ツール・ツールチェーン次第 | 根の部品 | 無し | 照合しやすいが、依存の木やライセンスが欠けることがある |
| コンテナ | syft はファイル単位 | イメージ | 無し | syft は CPE の誤検知、bom・tern は照合できない |

## 共通して見られる問題

- **供給者が無い**：Zephyr 以外は、上流の供給者を持たない（無い、生成元の名前、URL のどれか）。NTIA・CISA・BSI の最小要素の検査は、ほぼ全件がこれで不合格になる。
- **照合用の識別子が無いか、照合に使えない**：purl が無い（Yocto SPDX 2.2・AOSP・Linux）、照合に使えない型（`pkg:yocto`）、フォークの purl（Zephyr のモジュール）、`*` だらけの CPE（Yocto）、候補を並べただけの CPE（syft）。
- **版が上流の版ではない**：`+git`、build fingerprint、コミットハッシュ。版の範囲で照合できない。
- **ライセンスの欄の意味がずれる**：結論が全て `NOASSERTION`（Yocto）、推定を結論に入れる（syft・trivy）、不明を `NONE`（syft・trivy・tern）、SPDX の ID でない（AOSP の `LicenseRef-*`、cyclonedx-py の分類名）。
- **出荷するものとしないものが混ざる**：ビルド用の native レシピやソース（Yocto）、ビルドの途中のファイル（AOSP）、使っていないモジュール（Zephyr）。
- **SPDX 3 を読めるツールが少ない**：Yocto（Wrynose）・Linux・Zephyr が SPDX 3 を出し始めたが、読めるのは Syft・Grype・Black Duck など一部（2026-10 時点、`yocto-spdx3-sbom.md` の 3.1）。
- **生成ツールで中身が大きく変わる**：同じ対象でも、ツールやツールチェーン・lock ファイルの有無で、部品の数・依存関係・ライセンスが大きく違う（`cyclonedx-sboms.md`、`container-sboms.md`）。

## bomsmith での試験の範囲

- **形式**：SPDX 2.2・2.3（JSON・tag-value）、SPDX 3.0.1（独自の `@context` を含む）、CycloneDX 1.2〜1.7（JSON）。CycloneDX XML は 0.1 では読めない。
- **コマンド**：validate・check・convert（各形式）・merge・diff を、各データで実行した。変換の出力はすべて validate にかけた。
- **規模**：最大は Yocto SPDX 2.2 の 8,756 文書（239MB）。合成データでは 1GB まで（`docs/benchmarks.md`）。
- **コーパス**：bom-shelter の約3,500件で異常終了 0。CycloneDX の仕様の試験ファイル 353 件は、判定と往復をテスト（`specification_test_files`）で毎回確かめる。
- **既存ツールとの突き合わせ・決定性・壊れた入力**：`docs/testing.md`（spdx-tools・spdx3-validate・cyclonedx-python-lib と判定を比べ、見つかった不具合を直した）。
- **試していないもの**：公開済みの大きな CycloneDX（数万部品の実データ）、VEX を含む実データの CycloneDX、Java（Maven）・コンテナの CycloneDX、Kubernetes・NuttX・ESP-IDF の SBOM（配布元に接続できないため）。
