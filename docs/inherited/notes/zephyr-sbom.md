# Zephyr の SBOM の特徴と問題点

Zephyr の `west spdx` が出す SBOM は、今回見た組込み系の SBOM の中で識別子が最もよく整っている。Zephyr 本体に purl・CPE・版・供給者があり、ファイルにはハッシュ3種とライセンスがある。弱いのは、フォークしたモジュールの識別と、ビルドのターゲットのパッケージ（版・供給者が無い）である。

この文書は、問題を**認識しておくための記録**である。bomsmith では直さない。調べた日は 2026-10-24。入手の経緯は `docs/notes/public-sboms.md`。

## 1. 調べたデータ

- Zephyr main（4.5.0-rc3、コミット `2a9e8ac`）を取得した。`native_sim/native/64`（ホストの gcc）向けに2つのサンプルをビルドし、`west spdx --analyze-includes` で SPDX 2.3（tag-value）と 3.0（JSON-LD）を作った。
  - `samples/hello_world`：カーネルだけ。
  - `samples/subsys/fs/littlefs`：littlefs モジュールを使う。数字は特に断らない限りこちら。
- 公開済みの SBOM ファイルは見つからなかった。Zephyr は SBOM をビルドの成果物として作る方針で、FOSDEM 2026 でも CMake のビルドに組み込んだ生成として紹介されている。
- 3.1 は、Zephyr が使う `spdx-python-model`（PyPI の最新 0.0.6）に 3.1 のモデルが無く、作れなかった。
- 文書は4つで、`externalDocumentRefs`（2.3）・`import`（3.0）で結ばれている。

| 文書 | 内容 |
| --- | --- |
| `app` | アプリのソース |
| `zephyr` | Zephyr と各モジュールのソースのうち、ビルドで使ったファイル（314 個） |
| `build` | CMake のターゲットごとのパッケージ（16）と、ビルド（3.0 では `build_Build` 15 個） |
| `modules-deps` | west のマニフェストのモジュールごとの参照用パッケージ |

## 2. 特徴（扱いやすい点）

- **Zephyr 本体の識別子**：
  - purl `pkg:github/zephyrproject-rtos/zephyr@<コミット>`
  - CPE `cpe:2.3:o:zephyrproject:zephyr:4.5.0:rc3:…`（NVD の Zephyr の CPE と同じ vendor・product）
  - 版 `4.5.0-rc3`、供給者「The Zephyr Project」
- **上流の識別子がある場合がある**：mbedTLS の参照用パッケージには、上流の purl（`pkg:github/Mbed-TLS/mbedtls@v4.1.1`）と CPE（`trustedfirmware:mbed_tls:4.1.1`）がある。
- **ファイル**：ビルドで使ったファイルだけが並び、SHA1・SHA256・SHA512 と、`SPDX-License-Identifier` から読んだライセンスを持つ（littlefs の例で `Apache-2.0` 307、`BSD-3-Clause` 7、`NOASSERTION` 35）。
- **ビルドとのつながり**：`build` 文書が、CMake のターゲットとファイルを `GENERATED_FROM`・`STATIC_LINK`・`HAS_PREREQUISITE` で結ぶ。

## 3. データの問題点

### 3.1 フォークしたモジュールの識別

- Zephyr はモジュールを自分のフォークで持つことが多い。littlefs のソースのパッケージは、フォークの purl（`pkg:github/zephyrproject-rtos/littlefs@<コミット>`）だけで、版はコミットハッシュ、CPE は無い。
- mbedTLS は、ソースのパッケージがフォークの purl（`pkg:github/zephyrproject-rtos/mbedtls@<コミット>`）、参照用パッケージが上流の purl と CPE、と二重になっている。Zephyr 側の変更（`[zep noup]` のコミット）は、どちらの識別子にも表れない。
- **影響**：フォークの purl やコミットハッシュの版では、上流の脆弱性情報と照合できない。上流の識別子があるモジュールでも、フォークでの修正やずれは分からない。

### 3.2 ビルドのターゲットのパッケージ

- `build` 文書のパッケージ（CMake のターゲット、`kernel`・`drivers__flash`・`modules__littlefs` など 16 個）には、版・供給者・識別子・ライセンスの結論が無い。
- **影響**：check の NTIA・CISA の指摘（littlefs の例で、版・識別子・供給者が 17 件ずつ）は、ほぼこれらのパッケージによる。部品の一覧として数えると、識別できない部品が増える。

### 3.3 マニフェストに依存する参照用パッケージ

- `modules-deps` の参照用パッケージは、west のマニフェストにあるモジュールすべてについて作られる（ビルドで使ったかどうかによらない）。この調査ではマニフェストを絞ったので3個だが、通常のワークスペースではモジュールの数（数十）だけ並ぶ（推測。生成器のコメントに「マニフェストのモジュールごとに1つ」とあるため）。
- 使っていない mbedTLS も、ソースのパッケージ（ファイル 0 個）として `zephyr` 文書に現れる。
- **影響**：使っていないモジュールの脆弱性まで報告される（誤検知）。使ったかどうかは、ファイルがあるかどうかで見分けるしかない。

### 3.4 SPDX 3.0 の出力

- purl は `externalIdentifier` にだけあり、`software_packageUrl` は使っていない。
- `software_Sbom` は無く、`SpdxDocument` だけ。`software_sbomType` も無い（CISA の「生成の文脈」を満たさない）。
- 4文書がそれぞれ、作成者・ツール・ライセンスの要素を同じ IRI で書いている。
- `CreationInfo` に IRI を付けている（`"@id": "https://…/creationinfo"`）。SPDX 3.0.1 では許されるが、多くの例は空白ノードを使う。
- **影響**：`software_packageUrl` だけを見るツールは purl を見落とす（Syft は両方を見る）。IRI の `CreationInfo` や文書間の同じ要素の扱いは、ツールによって誤りになりうる（bomsmith でも直した、5 節）。

### 3.5 その他

- ツールチェーン（この調査ではホストの gcc）は、`--include-sdk` を付けない限り入らない。
- SPDX 2.3 の `build.spdx` には `DESCRIBES` が無い（パッケージ 13 個）。2.3 の 11.1 はパッケージが2つ以上あれば `DESCRIBES` を必須とするので、spdx-tools はこの文書を誤りとする。
- ファイルの所属は tag-value の並び順（パッケージの後に並ぶファイルはそのパッケージに含まれる、2.3 の 5.2.3）だけで表し、`CONTAINS` の関係は書かない（`zephyr.spdx` の 283 ファイルなど）。並び順を解釈しないツールでは、パッケージとファイルのつながりが失われる。
- 文書の名前空間は、指定しなければ実行ごとの UUID になる（`http://spdx.org/spdxdocs/zephyr-<UUID>`）。同じビルドでも実行ごとに IRI が変わる。
- bom-shelter には古い Zephyr の SBOM（v3.0.0-rc3）がある。そこでは `Apache-2.0 AND tag.` という不正なライセンス式が1つあった（ライセンスの行の読み取りの誤りと思われる）。今の版では起きていない。

## 4. スキャナ・SCA に入れるときに問題になりそうな点

| 項目 | 予想される影響 |
| --- | --- |
| 形式 | SPDX 2.3 は tag-value（`.spdx`）。JSON だけを読むツールでは変換が要る。SPDX 3.0 は読めるツールが少ない |
| Zephyr 本体 | purl（`pkg:github`）と CPE があるので照合しやすい。CPE で照合するツールでは Zephyr の CVE が出る |
| フォークのモジュール | フォークの purl とコミットハッシュの版では照合できない。上流の識別子は参照用パッケージにしかない |
| 使っていないモジュール | 参照用パッケージがマニフェスト全体を並べるので、誤検知が出る |
| 部品の数 | ビルドのターゲットのパッケージが識別子の無い部品として数えられる |
| 文書の分割 | 4文書を一緒に読む必要がある |

## 5. bomsmith での結果

- validate・check・convert（spdx3・cdx・spdx2-json・spdx2-tv）は、どれも 0.5 秒以内に終わり、変換の出力はすべて validate を通る（直した後）。
- この入力で見つかった bomsmith の問題（直した）：
  - SPDX 3.0 の4文書を一緒に読むと、共有する要素の繰り返しで `spdx3/duplicate-id` の警告が 16 件出た。同じファイルの中の繰り返しだけを報告するようにした。
  - IRI の `CreationInfo` を `spdxId` で書き出し、JSON Schema の誤りになっていた。要素でないクラスは IRI でも `@id` で書くようにした。
  - tag-value の並び順によるファイルの所属を読んでいなかった（パッケージとファイルのつながりが落ちていた）。読むようにし、書き出しもこの規則に合わせた（既存ツールとの突き合わせで発見、`docs/testing.md`）。
  - `build.spdx` の `DESCRIBES` の欠落を報告していなかった。警告 `spdx2/no-describes` を出す。SPDX 3.0 の4文書を SPDX 2.3 にまとめると、SPDX 2.3 に書けない根（ビルド）が `documentDescribes` に残っていた。
- 直さないもの：フォークのモジュールへの上流の識別子の付与、使っていないモジュールの除去、ビルドのターゲットへの版の付与。

## 出典

- [zephyrproject-rtos/zephyr](https://github.com/zephyrproject-rtos/zephyr)（`scripts/west_commands/spdx.py`、`scripts/pylib/zspdx`、main のコミット `2a9e8ac`）
- [FOSDEM 2026「SBOMs for Embedded Firmware: The Zephyr RTOS Case Study」](https://fosdem.org/schedule/event/ZXJD8E-sboms_for_embedded_firmware_the_zephyr_rtos_case_study)
- [chainguard-dev/bom-shelter](https://github.com/chainguard-dev/bom-shelter)（`in-the-wild/spdx/zephyr-v3.0.0-rc3.spdx`）
