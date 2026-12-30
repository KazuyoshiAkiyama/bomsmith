# 実際の SBOM による確認

この報告は、2026-12-29 に bomsmith を試した実際の SBOM、チェックで見つかったこと、元データに原因がある問題を示す。[英語版](real-sboms.md)もある。

## 結果

- 14の提供元の524ファイルを読んだ。異常終了したコマンドはなく、250秒を超えたものもない。
- bomsmith は、このうち518ファイルを変換した。残りの6ファイルは読み取りを拒否した。どの拒否にも、ファイル側の原因がある。
- 妥当な SPDX 2 と CycloneDX のファイルは、すべて妥当な SPDX 3.0.1 になった。そこからさらに変換した SPDX 2.3 と CycloneDX 1.6 も、すべて妥当だった。
- bomsmith の不具合が6件見つかった。5件は修正し、1件は残っている（「bomsmith の不具合」を参照）。
- 大部分のファイルは、NTIA、CISA、BSI の規則を満たさない。SBOM を生成するツールが、必要なフィールドを書かないためである。

この確認の前に Rust 版の bomsmith で試したのは、SPDX と CycloneDX の公式の例と、自動生成した文書だけである。`inherited/notes/` にある以前の調査は、バージョン0.1が対象である。

## データ

| 提供元 | ファイル数 | 形式 | 入手元 |
| --- | --- | --- | --- |
| Android | 2 | SPDX 2.3 | `ci.android.com` のブランチ `aosp-android-latest-release`、ビルド17174557にある、Cuttlefish の2つのターゲットの `sbom.spdx.json` |
| Zephyr | 20 | SPDX 2.1、2.3、3.0.1 | リリース `v3.7.0` と `v4.3.0` の2ファイル、`v4.5.1` の `hello_world` を自分でビルドして `west spdx` で作成した10ファイル、GitHub の `smhasan94/rollcall` のテストデータにある `west spdx` の8ファイル |
| Xen | 6 | SPDX 3.0.1 | GitHub の `harunobukurokawa/sbom-generate-workspace`、コミット `eb88427`。Xen Project ではなく第三者のものである |
| AMD の Xen | 3 | SPDX 2.2 | Xen の Yocto レシピ、リリース2024.2、2025.2、2026.1 |
| Eclipse S-CORE | 6 | SPDX 2.3、CycloneDX | `reference_integration` 1.0.0、`persistency` 1.1.0、`kyron` 1.0.1 |
| Yocto 5.3.4 | 2 | SPDX 3.0.1 | `qemux86-64` の2つのイメージ |
| Yocto 5.0.14 | 249 | SPDX 2.2 | `core-image-minimal-dev` のアーカイブ |
| syft 1.58.0 | 24 | SPDX 2.3、CycloneDX 1.6 | 8つのコンテナイメージを自分でスキャンしたもの |
| Trivy 0.77.0 | 24 | SPDX 2.3、CycloneDX | 同じ8つのイメージを自分でスキャンしたもの |
| リリース | 4 | SPDX 2.2、2.3 | Kubernetes 1.34.0、CPython 3.13.1、Microsoft sbom-tool 4.1.5 のマニフェスト、syft 1.58.0 のファイル `.sbom` |
| GitHub | 10 | SPDX 2.3 | `kubernetes/kubernetes` や `torvalds/linux` など、10の公開リポジトリの依存関係グラフ |
| bom-shelter | 52 | SPDX 2.1、2.2、2.3、CycloneDX | `chainguard-dev/bom-shelter` のディレクトリ `in-the-wild`、コミット `89ed494` |
| spdx-examples | 56 | SPDX 2、SPDX 3 | `spdx/spdx-examples`、コミット `08a3552` |
| bom-examples | 66 | CycloneDX | `CycloneDX/bom-examples`、コミット `7d9172d` |

この中で最大のファイルは、36 MB の Android の SBOM である。SBOM 自体は、このリポジトリに含めていない。

## 方法

各ファイルを、次の手順で確認した。制限時間は、手順ごとに250秒である。

1. ファイルに `validate` を実行する。
2. パック `core`、`ntia`、`cisa`、`bsi-tr-03183-2` で `check` を実行する。SPDX 2 と CycloneDX の場合、`check` は先にファイルを SPDX 3.0.1 に変換する。
3. SPDX 2 と CycloneDX のファイルを `convert` で SPDX 3.0.1 に変換してから、出力に `validate` を実行する。
4. SPDX 3.0.1 の文書を `convert` で SPDX 2.3 と CycloneDX 1.6 に変換してから、両方の出力に `validate` を実行する。

違反が1件もない場合を「合格」とする。元データの問題は、その後にファイル自体を読んで確認した。

## 提供元ごとの結果

「SPDX 3」「SPDX 2.3」「CycloneDX」の列は、存在する出力のうち `validate` に合格した数を示す。

| 提供元 | 入力の合格 | SPDX 3 | SPDX 2.3 | CycloneDX | NTIA | CISA | BSI |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Android | 0 / 2 | 0 / 2 | 2 / 2 | 2 / 2 | 0 | 0 | 0 |
| Zephyr | 18 / 20 | 13 / 15 | 16 / 20 | 18 / 20 | 4 | 0 | 0 |
| Xen | 0 / 6 | （入力） | 6 / 6 | 6 / 6 | 0 | 0 | 0 |
| AMD の Xen | 3 / 3 | 3 / 3 | 3 / 3 | 3 / 3 | 0 | 0 | 0 |
| Eclipse S-CORE | 6 / 6 | 6 / 6 | 6 / 6 | 6 / 6 | 0 | 0 | 0 |
| Yocto 5.3.4 | 2 / 2 | （入力） | 2 / 2 | 2 / 2 | 0 | 0 | 0 |
| Yocto 5.0.14 | 246 / 249 | 248 / 248 | 248 / 248 | 248 / 248 | 72 | 0 | 0 |
| syft | 24 / 24 | 24 / 24 | 24 / 24 | 24 / 24 | 0 | 0 | 0 |
| Trivy | 24 / 24 | 24 / 24 | 24 / 24 | 24 / 24 | 0 | 0 | 0 |
| リリース | 2 / 4 | 2 / 3 | 2 / 3 | 2 / 3 | 2 | 0 | 0 |
| GitHub | 3 / 10 | 10 / 10 | 10 / 10 | 10 / 10 | 0 | 0 | 0 |
| bom-shelter | 12 / 52 | 17 / 48 | 21 / 48 | 18 / 48 | 2 | 0 | 1 |
| spdx-examples | 40 / 56 | 30 / 30 | 56 / 56 | 56 / 56 | 5 | 0 | 1 |
| bom-examples | 59 / 66 | 66 / 66 | 66 / 66 | 59 / 66 | 0 | 0 | 0 |

Zephyr の妥当な SPDX 3 のうち2つは、変換した SPDX 2.3 が合格しない。この2つは、ほかの文書をハッシュなしで参照している。一方、SPDX 2.3 の `externalDocumentRefs` では、各項目にチェックサムが必要である。

違反が多かった規則を次に示す。

- NTIA: ほかの一意な識別子（347ファイル）、供給者（326）、バージョン（227）。
- CISA: 生成のコンテキスト（507ファイル）、製造者（425）、ハッシュ（417）。
- BSI: メールアドレスまたは URL を持つ SBOM の作成者（477ファイル）、実行可能、アーカイブ、構造化の各プロパティと、依存関係の完全性（それぞれ432）。

## AGL

Automotive Grade Linux は、イメージの SBOM を `download.automotivelinux.org` で公開している。これらは同じ日に、上の524ファイルの後で追加した。上の表の数には含まれない。

| 提供元 | ファイル数 | 形式 | 入手元 |
| --- | --- | --- | --- |
| Vimba 22.0.1 | 2 | SPDX 3.0.1 | `qemux86-64` の `agl-ivi-demo-qt`（83 MB）と、`raspberrypi5` の `agl-ivi-demo-flutter`（91 MB） |
| Unagi 21.0.4 | 6,182のうち407 | SPDX 2.2 | `qemux86-64` の `agl-ivi-demo-qt` のアーカイブ。4 MB を超える7ファイルと、無作為に選んだ400ファイル |

- 「方法」のどのコマンドも正常に終了し、すべてのファイルを変換できた。
- Unagi の407ファイルのうち406ファイルは妥当であり、その出力もすべて妥当だった。NTIA の規則は177ファイルが満たす。CISA と BSI の規則を満たすファイルはない。
- 妥当でないのは3ファイルであり、`validate` がその理由を示す。Vimba の2ファイルと Unagi の `linux-firmware` には、`LicenseRef-Firmware-adsp_sst` のように `_` を含むライセンス名がある。SPDX で使える文字は、英数字、`.`、`-` である。
- 91 MB のファイルは、全体で最大である。Vimba の2ファイルに対する全コマンドの時間とメモリは、`docs/development/rust-implementation.md` の「Large real SBOMs」にある。
- Vimba のファイルの入手元は、同じサイトのディレクトリ `AGL/release/vimba/22.0.1/` である。`dataLicense` の記載がないため、このリポジトリには入れていない。

## そのほかのコマンド

`restore`、`diff`、`drift`、`merge`、`slice`、`notice`、`sign`、`verify` を、AGL を含む同じ提供元の484ファイルで実行した。Yocto 5.0.14 は5件ごと、Unagi は40件ごとに1ファイルを選び、Unagi の大きい7ファイルを加えた。どのコマンドにも、実行する前から分かっている正しい結果がある。`slice` は SPDX 3.0.1 だけを読み取るため、ほかの形式のファイルでは `convert` の出力に対して実行した。

| コマンド | 成り立つべきこと | 結果 |
| --- | --- | --- |
| `restore` | 損失リストが戻せると示す場合に、入力へ戻る | 510件の変換のすべて。ほかの15件は、損失リストが戻せないと示し、実際に戻らない |
| `diff` | ファイルとそれ自身、ファイルとその SPDX 3 への変換結果に、差がない | すべて |
| `drift` | ファイルとそれ自身に、ドリフトがない | すべて |
| `merge` | 同じファイルを2つマージすると、各コンポーネントが1つになる。入力が妥当なら出力も妥当である | 1件を除くすべて（後述） |
| `slice` | 1つのコンポーネントを取り出した出力が、入力が妥当なら妥当である | パッケージのあるすべてのファイル |
| `notice` | CSV のファイルが各コンポーネントを数え、そこに名前があるライセンス本文には行がある | すべて |
| `sign`、`verify` | ファイルの署名が受け入れられる | すべて |

`merge` は `xen-safety-case-relationships.example.spdx.json` で止まる。このファイルは、ハイパーバイザーの宣言ライセンスとして SBOM 自身を指定している。そのため、`merge` には2つのライセンスに見える。

## 元データの問題

### Android

- 各 SBOM で、2組のファイルが同じ `SPDXID` を共有している。生成ツールがパスの `_` を `-` に置き換えるため、`kotlinx_coroutines_android` と `kotlinx-coroutines-android` が同じ識別子になる。SPDX 2.3 の識別子は、一意でなければならない。
- x86-64 の SBOM では、8,588ファイルのうち2,876ファイルの SHA1 が、空のファイルの値である。
- 853パッケージのうち55には `versionInfo` がなく、804には Package URL などの外部参照がない。

### Zephyr

- `zephyr-v3.7.0.spdx` は、35,873行で関係の種類を `describes` と書いている。SPDX 2.3 の列挙にあるのは `DESCRIBES` だけである。
- `zephyr-v3.7.0.spdx` はライセンス `UNLICENSED` を使用している。`zephyr-v4.3.0.spdx` には `LicenseInfoInFile: tag.` がある。どちらもライセンスの識別子ではない。後者は、ソースファイルの文の一部と考えられる。
- 作成者は `Person: Anonymous ()` と `Organization: Anonymous ()` である。これはツール `reuse` の既定値である。

### Xen（第三者）

- 生成された5ファイルは、種類 `gitoid` の値に SHA1 だけを書いている。該当は2,433箇所である。gitoid は `gitoid:blob:sha1:…` の形式で書く。
- この5ファイルの `@context` は、独自の接頭辞を加えたリストである。SPDX 3.0.1 の JSON Schema で許可されるのは、公式のコンテキストだけである。
- `xen-safety-case-relationships.example.spdx.json` は、抽象クラスである `Artifact` を使用している。

### Eclipse S-CORE

ファイルは妥当である。`reference_integration` の SBOM では、422パッケージのうち187にバージョンがなく、188に Package URL がない。

### Yocto

- 5.0.14 では、248文書のうち2つに、`SPDXRef-Recipe-gcc-cross-x86_64` のような `_` を含む `SPDXID` がある。SPDX 2 で使用できるのは、英字、数字、`.`、`-` である。
- このアーカイブには `index.json` もある。これはインデックスであり、SPDX の文書ではないので、bomsmith は読み取りを拒否する。
- 5.3.4 の SPDX 3 は、2ファイルとも妥当である。

### リリースと GitHub

- sbom-tool のマニフェストは、21箇所でライセンスに `OTHER` を使用していて、2つの `LicenseRef-` を定義していない。Package URL の1つは `https://github.com/actions/virtual-environments` であり、`pkg:` で始まらない。
- syft のリリースにあるファイル `.sbom` は、syft 独自の JSON 形式である。bomsmith は読み取りを拒否する。
- GitHub の10の SBOM のうち7つでは、パッケージが使用する `LicenseRef-scancode-…` が `hasExtractedLicensingInfos` で定義されていない。

### 公開コレクション

- bom-shelter は、見つかった SBOM をそのまま集めたものなので、妥当でないファイルが多い。18ファイルに、誤った形式の CPE 名が767件ある。例えば `cpe:2.3:a:golang:x/oauth2:…` では、`/` がエスケープされていない。21ファイルでは、秒の小数部を持つなど、作成日時の形式が誤っている。15ファイルには、誤った `SPDXID` がある。
- bomsmith は、bom-shelter の4ファイルの読み取りを拒否する。`maubot-spdx.json` はライセンス本文のリスト、`bashrc2-sbom-cdx.json` はスキャナーの出力なので、どちらも SBOM ではない。`powershell.spdx.json` では、`hasFiles` が配列ではない。`powershell-2.2.6.spdx.json` では、文書の後に Web ページの文字列が続いている。
- spdx-examples の SPDX 3 の16ファイルは、ライセンス式に `NOASSERTION` を使用している。SPDX 3.0.1 には、このための `NoAssertionLicense` がある。
- bom-examples の7ファイルは、1.6 のスキーマに合わない。例えば4ファイルには、IRI 参照ではない URL がある。

## bomsmith の不具合

| 不具合 | 見つかったデータ | 状態 |
| --- | --- | --- |
| コメントだけが異なる関係が、複数のコメントを持つ1つの要素になり、SPDX 3 として妥当でなかった | Yocto 5.0.14 の28ファイル | 修正済み（B66） |
| ファイルの種類 `IMAGE` が、CycloneDX 1.6 では許可されないメディアタイプ `image/*` になった | Android、Zephyr | 修正済み |
| `validate` が、`DocBook-XML` のように SPDX License List 3.24.0 より新しいライセンス名を違反とした | syft、Trivy | 修正済み（B68） |
| SPDX 3.0.1 のモデルの規則に違反したとき、メッセージが空だった | 複数 | 修正済み |
| 単独の復帰（CR）が tag-value の行の終わりにならず、複数のフィールドが1つのファイル名になった | bom-shelter の `cbor-sbom.spdx` と `xml2json-sbom.spdx`。`validate` が60件と26件の違反を報告した | 修正済み。`validate` の違反は0件 |
| 同じ `SPDXID` を持つ2つの要素が、2つの名前を持つ1つの SPDX 3 の要素になる | Android | 未対応。入力が妥当でなく、`validate` が報告する |

## 限界

- SPDX 3 の Xen のファイルは、第三者が作成したものである。Xen Project が公開する SBOM は見つからなかった。
- CISA と BSI のパックは草案であり、標準に詳しい人のレビューを受けていない。
- Android の SBOM は、市販の端末ではなくビルドサーバーのものである。
- `slice` は各ファイルの1つのコンポーネントだけで、`merge` は同じファイル2つだけで試した。
