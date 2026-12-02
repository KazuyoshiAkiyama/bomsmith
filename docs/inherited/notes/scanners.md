# bomsmith の出力をスキャナにかけた結果

bomsmith が変換した SBOM（SPDX 2.3 JSON・tag-value、SPDX 3.0.1、CycloneDX 1.6）を、SBOM を読む OSS のスキャナと検査ツールにかけ、元の SBOM と同じに読まれるかを調べた（2026-10-25）。見つかった bomsmith の問題は直した（5 節）。スキャナ側の問題は直していない（6 節）。2026-11-02 に、各ツールの実際の脆弱性 DB に接続できるようになったので、同じ比較をやり直した（8 節）。

## 1. 方法

### 1.1 ツール

| ツール | 版 | 使い方 |
| --- | --- | --- |
| Syft | 1.55.0 | `syft convert`（Grype が SBOM を読むのと同じ読み込み器） |
| Grype | 0.121.0 | `grype sbom:<file>` |
| Trivy | 0.76.1 | `trivy sbom`（パッケージ一覧はライセンススキャナで、脆弱性は自作の DB で） |
| OSV-Scanner | 2.7.0 | `osv-scanner scan source -L <file> --offline-vulnerabilities` |
| Dependency-Track | 4.14.6 | API サーバーをこの環境で動かし、BOM を登録して部品を数える（CycloneDX だけ） |
| sbomqs（Interlynk） | 2.1.3 | 品質スコア |
| sbom-scorecard（eBay） | 0.0.7 | 品質スコア |
| ntia-conformance-checker | 6.0.0 | NTIA 最小要素（SPDX 2 だけ） |
| sbom-utility（CycloneDX） | 1.0.1 | スキーマ検査 |
| cyclonedx-cli | 0.33.1 | スキーマ検査 |

- **脆弱性 DB**（2〜7 節）：2026-10-25 の時点では、この環境から各ツールの DB の配布元（grype.anchore.io、ghcr.io、api.osv.dev、NVD）に接続できなかった（実際の DB での結果は 8 節）。GitHub Advisory Database（GitHub 上の OSV 形式、GitHub-reviewed の約3.7万件）から、Grype の v6 DB（公開されているスキーマ 6.1.10 の SQLite）、Trivy の DB（trivy-db の `ghsa` と同じ変換で BoltDB）、OSV-Scanner のオフライン DB（エコシステムごとの zip）を作った。3つのスキャナが同じ情報で照合するので、違いは SBOM の読み方の違いになる。対象は言語のパッケージ（npm・PyPI・Go・crates.io・Maven・NuGet など）だけで、OS のパッケージ（Debian・Ubuntu）、Yocto、CPE での照合（NVD）は対象外。
- **商用ツール**（Snyk、Black Duck、FOSSA、Mend など）は、試用にもアカウントとトークンが要るので試していない。

### 1.2 入力

| 名前 | 形式 | 作成 | 部品 |
| --- | --- | --- | --- |
| syft-ubuntu-s・syft-ubuntu-c | SPDX 2.3 JSON・CycloneDX 1.7 | Syft でこの環境（Ubuntu）を走査 | 2,962（ファイル 6.4万） |
| cdxgen-npm・cdxgen-go・cdxgen-py | CycloneDX 1.6 | cdxgen | 219〜501 |
| cargo-rust | CycloneDX 1.5 | cargo-cyclonedx（bomsmith 自身） | 126 |
| shelter-chronicle・shelter-powershell・shelter-k8s・shelter-redis | SPDX 2.2 JSON・tag-value、CycloneDX 1.4 | bom-shelter（Syft、Microsoft SBOM Tool、k8s bom、cyclonedx-npm） | 135〜515 |
| aosp | SPDX 2.3 JSON | AOSP の CI | 727（ファイル 9千） |
| yocto-agl | SPDX 3.0.1 | Yocto（AGL、90MB） | 7,290 |
| yocto22-openssl・yocto22-curl | SPDX 2.2 JSON | Yocto（レシピの文書） | 1 |
| kernel-src | SPDX 3.0.1 | Linux の `make sbom` | ファイル 2,333 |
| zephyr | SPDX 2.3 tag-value | Zephyr の `west spdx` | 1（ファイル 282） |

それぞれを bomsmith で4形式に変換し（ポリシーはすべて annotate）、元と変換後の計80ファイルに全ツールをかけた。

## 2. 形式ごとに読めるか

| 形式 | Syft・Grype | Trivy | OSV-Scanner | Dependency-Track | sbomqs | sbom-scorecard | NTIA | sbom-utility |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SPDX 2.3 JSON | ○ | ○ | ○ | ×（CycloneDX だけ） | ○ | ○ | ○ | ○ |
| SPDX 2.3 tag-value | ○ | ○ | ○ | × | ○ | ○ | ○ | ×（JSON だけ） |
| SPDX 3.0.1 | △（下記） | × | × | × | △（点が低い） | ×（25点固定） | × | × |
| CycloneDX 1.6 | ○ | ○ | ○ | ○ | ○ | ×（0点か25点） | － | ○ |

- **SPDX 3.0.1 を読めるのは Syft・Grype だけ**。それも、他の文書の要素を参照する文書（`ExternalMap` で宣言した参照。SPDX 2 の `DocumentRef-` から変換したもの、Zephyr・Yocto 2.2・k8s）と、`@context` が配列の文書（Linux カーネル）は読めない。Syft の SPDX 3 の読み込み器（spdx/tools-golang）に、外部の要素を受け付ける処理が無い（ソースで確認）。
- **SPDX 3 しか無い SBOM は、変換すればスキャナにかけられる**。Yocto の SPDX 3 は、元のままでは Trivy・OSV-Scanner が読めず Grype は 0 件だったが、SPDX 2.3 にすると Trivy が 136 パッケージ、OSV-Scanner が 796 パッケージ・11 件の脆弱性を読んだ。
- sbom-scorecard は CycloneDX 1.6 を正しく採点できない（元の cdxgen の BOM も 0 点。1.4 の BOM は 100 点）。

## 3. 元と変換後の比較

脆弱性の数（GitHub Advisory Database で照合。「元」は元の SBOM、他は bomsmith の出力）：

| 入力 | ツール | 元 | CycloneDX | SPDX 2.3 JSON | tag-value | SPDX 3 |
| --- | --- | --- | --- | --- | --- | --- |
| cdxgen-py | OSV／Grype／Trivy | 107／144／144 | 107／144／144 | 107／144／144 | 107／144／144 | －／144／－ |
| cdxgen-go | OSV／Grype／Trivy | 15／16／15 | 同じ | 同じ | 同じ | －／16／－ |
| shelter-chronicle | OSV／Grype／Trivy | 176／176／176 | 同じ | 同じ | 同じ | －／176／－ |
| shelter-powershell | OSV／Grype／Trivy | 26／26／26 | 同じ | 同じ | 同じ | －／26／－ |
| shelter-redis | OSV／Grype／Trivy | 102／102／76 | 102／102／76 | 102／102／102 | 102／102／102 | －／102／－ |
| syft-ubuntu-c | OSV／Grype／Trivy | 0／280／280 | 同じ | 同じ | 同じ | 読めない |

- 照合できたすべての入力で、元と同じ形式に書き直したもの（CycloneDX → CycloneDX、SPDX 2 → SPDX 2）は元と同じ脆弱性を出した（直した後。5 節）。別の形式にしたときの違いは、どれもスキャナが形式ごとに読み方を変えることで説明できる（4 節。例：Trivy は shelter-redis の CycloneDX から SPDX より少ないパッケージを読む）。
- 読まれるパッケージ・purl・CPE・ライセンスの数も、同じ形式どうしでは元と変換後で同じ（Syft・Trivy・Dependency-Track で比べた）。別の形式では、Syft が読むパッケージが AOSP（363 → 727。4 節）と Yocto の SPDX 3（元には 7,704 パッケージがあるが、Syft の SPDX 3 の読み込み器は 7,290 しか読まない。変換後は 7,704）で増える。Dependency-Track は bomsmith の CycloneDX を 18 件すべて受け付けた（元の shelter-redis は URL の形で拒否された。5 節）。元も登録できたもの（cdxgen の3件、cargo-rust、syft-ubuntu-c）は、部品・purl・ライセンスの数が元と一致した（syft-ubuntu-c は 65,378／2,329／1,238）。CycloneDX にするとファイルも部品になるので、Dependency-Track・sbomqs の部品数はファイルの分だけ増える。
- Yocto 2.2 の CPE は、元のままでは Syft が CPE として読まない（種類が RDF の形 `http://spdx.org/rdf/references/cpe23Type`）。変換後は CPE として読まれる（2026-10-25 に直した読み込み）。
- 品質スコア（sbomqs）は、CycloneDX から SPDX 2.3 にすると少し上がり（cdxgen-npm 6.96 → 7.30）、SPDX から CycloneDX にすると下がる（shelter-powershell 6.96 → 5.38。ファイルも部品として数えられ、版・purl のある部品の割合が下がるため）。

## 4. 変換後に増えた・減った検出（スキャナの読み方の違い）

- **Grype と AOSP**：Grype は種類（purl）の無いパッケージを名前だけで全エコシステムと照合する（stock matcher）。AOSP のパッケージ `TensorFlow` は版がコミットハッシュやビルドの指紋で、PyPI の tensorflow の脆弱性に誤って当たる（元で 439 件）。変換後の SPDX 2.3 では Syft が読むパッケージが 363 → 727 に増え、誤検出も増えた（882 件）。Syft は元の `GENERATED_FROM` の起点のパッケージを読まず、bomsmith が書く逆向きの `GENERATES` では読むため（SPDX 3 には `generates` しか無い）。CycloneDX にすると誤検出は 0 件になる。
- **Grype と Syft の SPDX**：Syft 自身が書いた SPDX と CycloneDX では、Grype の Python の検出が 35 件違う（SPDX 245 件、CycloneDX 280 件）。bomsmith の変換後も元の形式と同じ数になる。
- **Trivy と CycloneDX**：shelter-redis で、Trivy は CycloneDX から 436、SPDX から 515 のパッケージを読み、脆弱性は 76 件と 102 件。元の CycloneDX でも同じ。
- **OSV-Scanner と CycloneDX の名前**：OSV-Scanner は CycloneDX の部品を purl ではなく `name` で照合する（osv-scalibr のソースで確認。SPDX では purl の名前を使う）。Yocto の部品は名前が `python3-pip-native`、purl が `pkg:pypi/pip` なので、CycloneDX では見つからない（Yocto の SPDX 2.3 で 11 件、CycloneDX で 1 件）。
- **metadata.component**：Grype・Trivy・OSV-Scanner は `metadata.component`（BOM の主題）を照合しない。部品が1つの SBOM（Yocto のレシピの文書）を CycloneDX にすると、何も照合されない（SPDX 2.3 なら Grype が1件）。CycloneDX の意味どおりの扱いだが、注意が要る。

## 5. 見つかった bomsmith の問題（直した）

1. **CycloneDX で、根の下の部品をすべて `metadata.component` の中に入れていた**。Syft の SPDX（ディレクトリの根が全パッケージを `CONTAINS` する）を変換すると、OSV-Scanner がパッケージを1つも見つけなかった（元の CycloneDX では 2,325）。根の子は最上位の `components` に置き、`contains` はプロパティ `bomsmith:cdx-contained-by` で残すようにした（`docs/mapping/spdx3-cdx16.md` の 5 節）。
2. **SPDX 2.3 tag-value で、参照先の空の外部参照（`ExternalRef: <text>OTHER buildMeta </text>`）を書いていた**。Syft・Trivy・sbomqs が文書全体を読めなかった。CycloneDX の URL の無い外部参照から来る。参照先が空・空白入りのものは書かずにロスにした。
3. **SPDX 2 の JSON で値が `null` の項目があると、要素ごと読めなかった**（Microsoft SBOM Tool の `"hasFiles": null` で 330 パッケージすべて）。無いものとして読み、警告 `spdx2/null-value` を出すようにした。
4. **CycloneDX の URL を Dependency-Track が受け付けなかった**（`git@github.com:org/repo.git` は RFC 3987 の IRI 参照でない）。元の shelter-redis は登録できず、bomsmith の出力は登録できるようにした（`ssh://git@github.com/org/repo.git` に書き換える）。
5. **CycloneDX の `email` にメールアドレスでない値を書いていた**（Syft の `名前 (A <a@x>, B <b@y>)`）。sbom-utility がスキーマ違反にした。読み込みで括弧の中が1つのメールアドレスでなければ名前の一部にし、書き出しでもアドレスの形のときだけ書く。npm の `名前 <メール> (URL)` の URL もメールとして読んでいた（同じ修正）。
6. **CycloneDX の `group` を SPDX の名前に含めていなかった**（`@babel` と `core` が `core` だけになる）。Grype・Trivy が名前で照合するので、shelter-redis の SPDX で4件少なかった。npm・Composer では `group/name` にした。
7. **SPDX 2 の `Creator: Organization:` が CycloneDX で黙って落ちていた**。`metadata.manufacturer`（1.6 の「BOM を作った組織」）にした。ツール `name-version` は `name` と `version` に分けた（sbomqs の `sbom_tool_version`）。

## 6. スキャナ側の問題（直さない）

- Trivy・OSV-Scanner・Dependency-Track・sbom-utility・NTIA チェッカーは SPDX 3 を読めない。Syft は外部の要素の参照と配列の `@context` を読めない（2 節）。
- OSV-Scanner は CycloneDX の部品を `name` で照合し、`metadata.component` の下の部品も読まない（4 節）。
- Grype は種類の無いパッケージを名前だけで照合し、誤検出が出る（4 節）。
- Syft の SPDX には参照先の無い関係がある（12 件）。bomsmith は報告してそのまま変換するが、SPDX 3 にすると Syft 自身が読めない。
- sbom-scorecard は CycloneDX 1.6 を採点できない。Dependency-Track は JSON で送る BOM が約 20MB を超えると接続が切れる（multipart なら送れる）。
- Syft の SPDX の読み込みは `cpe22Type` の CPE を読まず、purl の無いパッケージの種類を空にする。Grype はそれを名前だけで照合する（AOSP で誤検出。8.2）。
- Trivy は SPDX の OS を SPDXID の接頭辞 `SPDXRef-OperatingSystem` でしか判定しない（8.2）。Trivy・OSV-Scanner は `pkg:yocto` で照合しない（8.3）。
- Grype は Yocto のイメージ全体ではメモリが足りない（カーネルの CPE を持つカーネルモジュール。8.3）。
- sbom-cve-check は Yocto の形（文書の根が `software_Sbom`、SPDX 2 はレシピごとのファイル）しか読まない（8.3）。

## 7. 再現

作業のスクリプト（DB の作成 `grypedb.py`・`trivydb.py`、走査 `run.py`・`osv.py`・`vuln.py`・`dt.py`、集計 `report.py`。8 節は実際の DB での走査 `real.py`、集計 `report-real.py`、sbom-cve-check の DB の設定 `db.toml`）は作業ディレクトリに置き、リポジトリには入れていない（外部ツールと外部データに依存するため）。

## 8. 実際の DB での再検証（2026-11-02）

接続先の許可が通ったので、各ツールの配布元の DB で 3 節の比較をやり直し、Yocto 向けの照合ツールと SPDX 3 の公式検証器も加えた。変換は 5 節と下の 8.4 の修正の後の bomsmith で作り直した。

### 8.1 ツールと DB

| ツール | DB |
| --- | --- |
| Grype 0.121.0 | grype.anchore.io の v6 DB（スキーマ 6.1.10、2026-11-02 作成）。NVD・GHSA・各ディストリビューション・Bitnami など |
| Trivy 0.76.1 | ghcr.io の trivy-db（2026-11-02 更新） |
| OSV-Scanner 2.7.0 | api.osv.dev に問い合わせ（オンライン） |
| sbom-cve-check 1.3.5 | NVD（fkie-cad/nvd-json-data-feeds、2026-10-25 の取得）。Yocto の SPDX 3 を CPE で照合し、Yocto の VEX（`cve-status`）を反映する |
| spdx3-validate 0.0.7 | SPDX 3.0.1 の JSON Schema と SHACL の形で検査（SPDX の公式の検証器） |

### 8.2 元と変換後の比較

検出数（Grype／Trivy／OSV-Scanner。「元」は元の SBOM の形式）：

| 入力 | 元 | CycloneDX | SPDX 2.3 JSON | tag-value | SPDX 3 |
| --- | --- | --- | --- | --- | --- |
| cdxgen-py | 156／156／265 | 同じ | 同じ | 同じ | 156／－／－ |
| cdxgen-go | 41／37／53 | 同じ | 同じ | 同じ | 41／－／－ |
| cdxgen-npm | 5／5／5 | 同じ | 同じ | 同じ | 5／－／－ |
| cargo-rust | 0／0／2 | 同じ | 同じ | 同じ | 0／－／－ |
| shelter-chronicle | 280／273／454 | 同じ | 同じ | 同じ | 280／－／－ |
| shelter-powershell | 28／28／28 | 同じ | 同じ | 同じ | 28／－／－ |
| shelter-redis（元は CycloneDX） | 106／79／106 | 同じ | 106／107／106 | 106／107／106 | 106／－／－ |
| syft-ubuntu-c（元は CycloneDX） | 6,554／945／1,990 | 同じ | 6,554／719／1,127 | 同じ（SPDX 2.3 JSON と） | 読めない |
| syft-ubuntu-s（元は SPDX） | 6,518／719／1,127 | 6,554／719／1,990 | 同じ | 同じ | 読めない |
| aosp | 751／0／0 | 314／0／0 | 1,515／0／0 | 1,515／0／0 | 751／－／－ |
| yocto22-curl | 0／0／0 | 54／0／－ | 54／0／0 | 54／0／0 | 読めない |
| yocto22-openssl | 0／0／0 | 23／0／－ | 23／0／0 | 23／0／0 | 読めない |
| yocto-agl（元は SPDX 3） | Grype は止まる／－／－ | Grype は止まる／1／2 | Grype は止まる／1／30 | 同じ | 試していない／－／－ |
| zephyr・kernel-src・shelter-k8s | 0 か － | 0 か － | 0 か － | 0 か － | 0 か読めない |

「－」は読めない（Trivy・OSV-Scanner は SPDX 3 を読まない。OSV-Scanner は照合できるパッケージの無い SBOM を誤りとする。`metadata.component` しか無い CycloneDX、ファイルだけの kernel-src など）。

- **同じ形式どうしでは、元と変換後で検出が同じ**（AOSP を除く）。脆弱性の ID と部品の組まで一致した。AOSP は SPDX 2.3 → SPDX 2.3 で 751 → 1,515 に増える（4 節と同じ理由。Syft が `GENERATES` で起点のパッケージを読む）。
- **別の形式での違いは、元の 2 つの形式どうしでも同じ違いが出る**。Syft が同じ走査から書いた SPDX（syft-ubuntu-s）と CycloneDX（syft-ubuntu-c）は、元どうしで Grype 6,518 と 6,554、Trivy 719 と 945、OSV 1,127 と 1,990 で、bomsmith の変換後も出力の形式の側の数になる。
  - Trivy は OS を SPDXID の接頭辞 `SPDXRef-OperatingSystem` で判定する（Trivy 0.76.1 の `pkg/sbom/spdx/unmarshal.go`）。Syft の SPDX も bomsmith の SPDX もこの名前でないので、Ubuntu のパッケージを照合せず、その脆弱性 226 件が出ない。CycloneDX では `operating-system` の部品で判定できる。
  - OSV-Scanner の違いはすべて Go の標準ライブラリ（`stdlib`）で、版を CycloneDX では `go1.22.2`、SPDX では `1.22.2` として問い合わせる（CycloneDX だけで出るもの 1,141 件、SPDX だけで出るもの 278 件）。
- **Yocto 2.2 のレシピの文書は、変換すると Grype が CPE で照合できる**（curl 54 件、openssl 23 件。元はどちらも 0 件）。元の CPE は種類が RDF の形（`http://spdx.org/rdf/references/cpe23Type`）で、Syft が CPE として読まない（3 節）。Trivy と OSV-Scanner は CPE で照合しないので 0 件のまま。
- **AOSP は形式で照合のしかたが変わる**。SPDX では Syft がパッケージの種類を空にし、Grype が名前だけで Bitnami の脆弱性に当てる（版はコミットハッシュやビルドの指紋で、比較が意味を持たない。TensorFlow だけで 701 件）。CycloneDX では種類が `UnknownPackage` になって名前の照合をせず、CPE（50 部品）で照合する（libxml2 81 件、curl 59 件など、CPE の版で比べる）。Syft の SPDX の読み込みは `cpe22Type` の CPE を読まず（AOSP の CPE 50 個のうち 48 個）、CycloneDX の `cpe` は 2.2 の形でも読む。
- OSV-Scanner の問い合わせが、一度だけエラー無しで 0 件を返した（syft-ubuntu の 2,325 パッケージ）。やり直すと 1,990 件だった。オンラインの照合では、0 件の結果を確かめ直す必要がある。

### 8.3 Yocto の SBOM

- **Grype は AGL のイメージ全体ではメモリ（8GB）が足りず止まる**。Yocto の CPE は part が `*` で、カーネルモジュールのパッケージ（1,884 個）がすべてカーネルの CPE（`cpe:2.3:*:*:linux_kernel:…`）を持つ。1 パッケージにつき約 1,000 件のカーネルの CVE が当たり、先頭の 20 パッケージ（うち 5 個がカーネルモジュール）だけでも 5,065 件になる（CPE の part を `a` にすると 5 件）。元の SPDX 3 と bomsmith の SPDX 2.3・CycloneDX のどれでも同じで、データとスキャナの組み合わせの問題（`docs/notes/yocto-spdx3-sbom.md` §2.5）。
- カーネルモジュールを除いた 5,819 パッケージでは、Grype の検出が SPDX 2.3 と CycloneDX で一致した（13,524 件、1,498 の CVE、1,250 パッケージ）。直す前の CycloneDX は 89 件少なかった（2 つ目以降の CPE を落としていた。8.4）。
- **sbom-cve-check は、元の SPDX 3 と bomsmith が SPDX 3 に書き直したもので結果が完全に一致した**（CSV が同一。190 レシピ、19,837 行、うち affected 1,240、fixed 18,551、not_affected 46）。直す前の bomsmith の出力は読めなかった（8.4）。
- sbom-cve-check は、文書の根がちょうど 1 つの `software_Sbom` である SPDX 3（Yocto の形）しか読まない。SPDX 2.2 から変換した curl・openssl の SPDX 3 は「Sbom が無い」として読めなかったので、利用者の判断で bomsmith の SPDX 3 をこの形にした（`docs/open-questions.md` B21）。直した後は、SPDX 2.2・2.3 tag-value・CycloneDX から変換した SPDX 3 も読めるが、照合するのは目的が `install`・`specification` のパッケージ（Yocto の形）だけなので、結果は 0 行になる。SPDX 2 の入力は Yocto のレシピごとのファイルの並び（ディレクトリか `.spdx.tar`）だけを受け付けるので、1 つの文書の SPDX 2 は試せない。
- Trivy と OSV-Scanner は `pkg:yocto` で照合しない。Yocto の SBOM で照合されるのは PyPI・crates.io の purl を持つ部品だけで、検出は Trivy 1 件、OSV-Scanner 30 件。OSV-Scanner の CycloneDX の結果（2 件）が少ないのは 4 節の名前の照合のため。

### 8.4 見つかった bomsmith の問題（直した）

1. **CycloneDX に書く CPE を辞書順の最初にしていた**。Yocto は NVD に合う CPE を先頭に置く。curl では `curl:curl` が選ばれ、Grype の検出が 0 件だった。文書の順で最初のものにした。
2. **2 つ目以降の CPE を CycloneDX で落としていた**（ロス）。CPE 2.3 は、Syft が書き Syft・Grype が読むプロパティ `syft:cpe23` にし、読み込みでも CPE に戻すようにした。AGL の CycloneDX の Grype の検出が SPDX 2.3 と同じになった。
3. **秒の小数のある時刻をそのまま SPDX 3 に書いていた**（Syft の `2021-11-13T19:38:32.447065011Z`）。SPDX 3 の時刻は `YYYY-MM-DDThh:mm:ssZ` で、spdx3-validate が Schema 違反にした。秒未満を切り捨て、時差を UTC に直して書く。
4. **SPDX 3 の拡張のプロパティの値を、型を落として読んでいた**。Yocto の `is-native: true` を文字列 `"true"` として読み、`["true"]` と書いていた。SPDX の Python のバインディング（sbom-cve-check が使う）が読めなかった。JSON の真偽値・数は JSON-LD の型（xsd:boolean・xsd:integer・xsd:double）で読み、値が 1 つなら配列にせずに書く。

### 8.5 公式のデータとの照合

- **SPDX License List**：同梱の識別子（3.29.0、ライセンス 740・例外 86、廃止の印）は spdx.org の現行の一覧（3.29.0、2026-09-16）と一致した。
- **SPDX 3.0.1**：同梱のモデル（`spdx-model.ttl`）と context は spdx.org の公開物とバイト単位で同じ。JSON Schema は、spdx.org の `schema/3.0.1/spdx-json-schema.json`（2025-11-21 更新）が作り直された形（クラスごとに `if`/`then`/`else`）で、同梱の spdx-spec の gh-pages の版と違う。クラスの集合は同じで、試した 4 ファイルはどちらでも合格した（`crates/bomsmith-model/data/README.md`）。
- **CycloneDX**：同梱の JSON Schema（1.2〜1.7、`spdx`・`jsf`・`cryptography-defs`）は cyclonedx.org の公開物と JSON として同じ（バイトの違いは整形だけ）。
- **spdx3-validate**：bomsmith の SPDX 3 の出力は、次を除いて合格した。shelter-chronicle と aosp は元の SBOM に同じ SPDXID の要素が 2 つあり（bomsmith は警告を出す）、1 つの要素に `software_sourceInfo`・`name` が 2 つずつになる（データの問題）。syft-ubuntu-c（6.4 万要素）は 40 分で終わらなかった（それより大きい yocto-agl は試していない）。元の kernel-src は `@context` が配列なので spdx3-validate が読まない。

### 8.6 試していないこと

- **Dependency-Track での脆弱性の照合**：NVD のミラーに数 GB、作業領域の空きが 6GB 程度で、前回はデータの置き場で領域が尽きた。Grype・Trivy・OSV-Scanner と sbom-cve-check で同じ DB を照合したので、省いた。
- **cve-bin-tool**：NVD の取得が同じく大きい。Yocto と NVD の CPE の照合は sbom-cve-check で確かめた。
- **実データの取り直し**：AGL・AOSP・カーネルの SBOM は、以前に受け取った・作ったものを使った。
- 商用ツール（1.1 と同じ理由）。

## 9. VEX を Grype に渡す（2026-11-03）

bomsmith の OpenVEX 出力（ADR 0007）を Grype の `--vex` に渡し、VEX が照合結果に効くかを確かめた。Grype が受け付ける VEX は OpenVEX と CSAF で、CycloneDX の `vulnerabilities[].analysis` も SPDX 3 の VEX も読まない（2.3 と同じ）。

- 入力：AGL Vimba 22.0.1 の SPDX 3（`cargo xtask fetch-agl` と同じもの）。Yocto の VEX（`cve-status` から作られた `security_Vex*`）を 391 文持つ（fixed 285・not_affected 105・affected 1）。
- 変換：`bomsmith convert --to openvex`（CVSS などの評価は OpenVEX に無いので落とす。ポリシー `"spdx3-to-openvex/unsupported" = "drop"`）と `bomsmith convert --to cdx`（カーネルモジュールを除いたもの。モジュールを含むと Grype がこの環境のメモリで落ちる。yocto-spdx2-sbom.md）。
- 製品の識別子：`pkg:yocto` 379・`pkg:pypi` 11・`pkg:cpan` 1。どの文も製品は1つ。
- 結果（Grype 0.121.0、8.1 と同じ DB）：VEX 無しで 8,488 件、`--vex` 付きで 4,234 件。4,254 件が `ignoredMatches` に移り、理由は VEX の fixed 3,208・not_affected 1,046。affected の文は抑止しない（正しい）。
- 1つの文で多くの照合が消えるのは、Yocto のバイナリパッケージ（`-dev`・`-dbg` など）がレシピと同じ purl を持ち、レシピに付いた VEX がその全部に当たるため。Yocto の VEX の単位（レシピ）と Grype の照合の単位（パッケージ）は違うが、同じ purl なので結果は Yocto の意図どおりになる。
- 照合の鍵は purl：OpenVEX の製品の `@id` が purl なら、Grype は部品の purl と比べる。bomsmith は製品に purl があれば `@id` を purl にし、無ければ要素の IRI にする（`docs/mapping/spdx3-openvex.md`）。IRI の製品は Grype では何にも当たらない。

同じ SPDX 3 を `bomsmith convert --to csaf` で CSAF 2.0 の VEX にして `--vex` に渡しても、結果は OpenVEX と同じだった（8,488 件中 4,254 件を抑止、fixed 3,208・not_affected 1,046）。Yocto の脆弱性には説明が無いので、CSAF の VEX プロファイルが求める `notes` が欠け、ロス `spdx3-to-csaf/profile` を drop にして書いた（Grype はそれでも読む）。

CycloneDX VEX（部品の無い BOM で `affects[].ref` が BOM-Link）を使う場合は、指す先の SBOM と `bomsmith merge` して OpenVEX にすれば Grype に渡せる（formats.md §11 の BOM-Link）。
