# 公開されている SBOM の調査と、bomsmith での試験

公開 SBOM を当たり、手に入ったもの（または公開の手順で作れたもの）で bomsmith の全コマンドを試した。調べた日は 2026-10-24。

結論を先に書く。

- Xen は SBOM を公開しておらず、作る仕組みもソースツリーに無い。
- Zephyr と Linux カーネルは、ビルドから SBOM を作る仕組みを本体に持つ。公開済みの SBOM ファイルは見つからなかったので、この環境でビルドして作った。
- 既存の SBOM を集めたコーパス（bom-shelter、約3,500件）では、bomsmith が異常終了したものは無かった。

それぞれの SBOM の特徴と問題点は、対象ごとの文書にまとめた。一覧と比較は `docs/notes/README.md`。この文書は、どこで手に入るか（入らないか）と、コーパスでの試験の結果を書く。

## 1. 一覧

| 対象 | 公開物 | 形式 | この調査での入手 | bomsmith |
| --- | --- | --- | --- | --- |
| Zephyr | 公開済みの SBOM は見つからない。`west spdx` でビルドから作る | SPDX 2.2・2.3（tag-value）、3.0（JSON-LD）、3.1（試験的） | 4.5.0-rc3 を native_sim でビルドして作成 | 全コマンド成功（直した点あり） |
| Linux カーネル | 公開済みの SBOM は見つからない。`make sbom` でビルドから作る | SPDX 3.0.1（JSON-LD、独自の `@context`） | 7.3.0 を tinyconfig・x86_64_defconfig でビルドして作成 | 全コマンド成功（直した点あり） |
| CycloneDX の生成ツール | 公開物は少ない。cdxgen・cyclonedx-py・cargo-cyclonedx で作る | CycloneDX 1.5〜1.7 | 実在のプロジェクトから作成。仕様の試験ファイルも使用 | 全コマンド成功（直した点あり） |
| Xen | 無い | — | — | — |
| CPython | リリースごとの SBOM は python.org で公開。リポジトリの `Misc/sbom.spdx.json` はその元になる部分的なもの | SPDX 2.3 JSON | リポジトリの分だけ（python.org はこの環境から取得できない） | 部分的な文書なので誤りになる（4 節） |
| bom-shelter（Chainguard） | 実在のプロジェクトの SBOM 59件と、コンテナから4つのツールで作った 3,397件 | SPDX 2.2・2.3、CycloneDX | GitHub から取得 | 異常終了 0（5 節） |

## 2. Zephyr と Linux カーネル

入手の手順と bomsmith での結果、データの特徴と問題点は、それぞれの文書にまとめた。

- Zephyr：`docs/notes/zephyr-sbom.md`（4.5.0-rc3、`west spdx`、SPDX 2.3・3.0）
- Linux カーネル：`docs/notes/linux-kernel-sbom.md`（7.3.0、`make sbom`、SPDX 3.0.1）

## 3. CycloneDX の生成ツール

公開済みの CycloneDX の SBOM で手に入るものは少なかったので、主要な生成ツール（cdxgen、cyclonedx-py、cargo-cyclonedx）で、実在のプロジェクトから作った。あわせて、CycloneDX の仕様リポジトリの試験ファイル（valid 218 件・invalid 135 件）でも試した。`docs/notes/cyclonedx-sboms.md` にまとめた。

## 4. Xen と CPython

- Xen：ソースツリー（xen-project/xen の GitHub ミラー、2026-10-22 のコミット `dbf9a09`）に SBOM の生成や SBOM という語は無い。機能安全の文書（`docs/fusa`）はある。公開 SBOM も見つからなかった。Xen の SBOM が必要なら、次のどれかになる。
  - Yocto の meta-virtualization でビルドする（Yocto の SPDX が出る）。
  - 配布元（ディストリビューションや製品のベンダー）に求める。
- CPython：リポジトリの `Misc/sbom.spdx.json`（main、2026-10-23）は、同梱する外部のライブラリ（expat・mpdecimal など）だけを書いた部分的な文書である。リリースのときに完全な SBOM が作られ、python.org で公開される。この部分的な文書には `documentNamespace`・`creationInfo`・`name` が無いので、bomsmith は誤りとして報告し、変換しない。また、`referenceCategory` に `PACKAGE_MANAGER`（`_`）を使っている。SPDX 2.3 の公式 JSON Schema は `PACKAGE-MANAGER` だけを許すので、スキーマの誤りになる。bom-shelter の他の SBOM にも同じ書き方がある。

## 5. bom-shelter のコーパス

- 入手：GitHub の chainguard-dev/bom-shelter（最終更新 2023-06-01）。
  - `in-the-wild`：実在のプロジェクトの SBOM 59件（SPDX 43、CycloneDX 16）。
  - `in-the-lab/spdx-popular-containers`：人気のコンテナ約1,000個から syft・trivy・bom・tern の4つで作った SPDX 3,397件（4.3GB）。
- 試したこと：
  - 全件に validate と convert（spdx3・cdx・spdx2-json）をかけ、終了コードと時間を記録した。
  - `in-the-wild` は、変換の出力も validate にかけた。

結果：

- **異常終了は 0 件**：panic・シグナル・時間切れ（300 秒）は無く、終了コードはすべて 0 か 1。
- **時間**：最長は validate 8.4 秒、convert 15 秒。全件の合計は validate 11 分、convert は変換先1つあたり 9〜11 分（2 並列で実行）。
- **trivy**：2022 年ごろの trivy が作った 1,061 件は、すべて変換を拒否した（終了コード 1）。関係の種類が `DESCRIBE`（正しくは `DESCRIBES`）で、入力の誤りになるため。
- **syft・tern**：`<%= sanitizedAppName %>` のようなテンプレートが残った purl（syft、2件）が validate の誤りになる。tern の 69件は `Vim and MIT` のような小文字の演算子で誤りになっていたが、これは bomsmith 側の誤りだった（Linux カーネルの SBOM で見つけて直した。今は SPDX 2.3 の警告 `spdx2/license-expression`）。変換はできる。
- ツールごとの中身の違い（syft・trivy・bom・tern）は `docs/notes/container-sboms.md` にまとめた。
- **出力の誤り**：`in-the-wild` で変換の出力が validate の誤りになったものは、どれも入力の誤り（不正な purl・ライセンス式、作成日時の小数秒、必須項目の欠けなど）がそのまま残ったものだった。変換で新しく生じた誤りは無かった。
  - convert は JSON Schema を検査せずに読むので、スキーマの誤りは警告なしに出力に残る。

## 6. その他の候補（この調査では取得していない）

- Kubernetes：リリースごとに SPDX の SBOM を公開している（bom-shelter に古い版がある）。
- Apache NuttX：FOSDEM 2025 で SBOM の取り組みが発表されている。
- ESP-IDF：`esp-idf-sbom`（PyPI）で、ビルドから SPDX を作れる。

どれも、配布元のサイトがこの環境の許可リストに無いか、ビルドにツールチェーンの取得が要る。必要なら、添付してもらうか、許可ドメインを追加してもらう。

## 出典

- [Linux カーネルの文書「KernelSbom」](https://docs.kernel.org/_sources/tools/sbom/sbom.rst.txt)、[torvalds/linux](https://github.com/torvalds/linux)（`scripts/sbom`、main のコミット `734bef5`）
- [Phoronix「SPDX SBOM Generation Tool Proposed For The Linux Kernel」（2026-01-19）](https://www.phoronix.com/news/SPDX-SBOM-Gen-Tool-Linux)
- [zephyrproject-rtos/zephyr](https://github.com/zephyrproject-rtos/zephyr)（`scripts/west_commands/spdx.py`、`scripts/pylib/zspdx`、main のコミット `2a9e8ac`）
- [FOSDEM 2026「SBOMs for Embedded Firmware: The Zephyr RTOS Case Study」](https://fosdem.org/schedule/event/ZXJD8E-sboms_for_embedded_firmware_the_zephyr_rtos_case_study)
- [xen-project/xen](https://github.com/xen-project/xen)
- [python/cpython](https://github.com/python/cpython)（`Misc/sbom.spdx.json`）
- [chainguard-dev/bom-shelter](https://github.com/chainguard-dev/bom-shelter)
