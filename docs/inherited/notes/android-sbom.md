# AOSP の SBOM の問題点と、スキャナ・SCA に入れるときの注意

AOSP の CI が作る SBOM（SPDX 2.3）は、形式はほぼ正しいが、部品を外部の世界と結び付ける情報（purl、上流の版、SPDX のライセンス ID）がほとんど無い。そのため、スキャナや SCA に入れると「読めるが、ほとんど何も照合できない」になりやすい。Yocto の SPDX 3（`docs/notes/yocto-spdx3-sbom.md`）とは逆の癖である。Yocto は情報が多すぎて誤検知が増え、AOSP は少なすぎて見落とす。

この文書は、それらの問題を**認識しておくための記録**で、bomsmith では直さない（エンリッチは bomsmith の役割ではない）。調べた日は 2026-10-24。ツールの対応状況は Yocto の文書の 3.1（2026-10-23）を前提にしている。

各節は「データの事実 → なぜ問題か → スキャナ・SCA での影響」の順に書く。

## 1. 調べたデータ

- AOSP の CI、ブランチ `aosp-android-latest-release`、ビルド 16644040。Android 17（`CP2A.260605.016`）、2026-10-18 のビルド。利用者が ci.android.com から取得して添付したもの（リポジトリには置かない）。
- `aosp_cf_arm64_auto-userdebug`（車載の Cuttlefish、27.6MB）と `aosp_cf_arm64_only_phone-userdebug`（電話の Cuttlefish、26.3MB）。どちらも SPDX 2.3 JSON の1文書。数字は特に断らない限り auto のもの。
- 作成者は `Organization: Google` だけで、ツール名は無い。
- 生成は AOSP の `build/make/tools/sbom/gen_sbom.py`（GitHub のミラーで確認。ミラーは 2025-03-26 で止まっているので、現在の版とは違う可能性がある）。

| 要素 | 数 | 内容 |
| --- | ---: | --- |
| パッケージ | 727 | PRODUCT 1、PLATFORM 1、SOURCE 339、PREBUILT 24、UPSTREAM 362（SPDXID の接頭辞で区別） |
| ファイル | 9,236 | イメージのファイル 4,084（PRODUCT の `hasFiles`、`/` で始まる）と、ビルドの途中のファイル 5,152（静的ライブラリ・jar など） |
| 関係 | 41,494 | STATIC_LINK（ファイル → ファイル）32,945、GENERATED_FROM（ファイル → パッケージ）8,186、VARIANT_OF（SOURCE・PREBUILT → UPSTREAM）363 |
| 独自ライセンス（`hasExtractedLicensingInfos`） | 757 | |

パッケージの種類：

- **PRODUCT**：イメージ全体。版は build fingerprint。イメージのファイルを `hasFiles` で持つ。
- **PLATFORM**：AOSP 本体（Google が書いたコード）。
- **SOURCE**・**PREBUILT**：ソースからビルドした・ビルド済みで取り込んだ外部のプロジェクト（`external/*` など）。版は build fingerprint。
- **UPSTREAM**：SOURCE・PREBUILT の上流。METADATA ファイルの版（コミット・タグ）を持つ。SOURCE・PREBUILT から `VARIANT_OF` で結ばれる。

## 2. データの問題点

### 2.1 Package URL（purl）が1つも無い

- どのパッケージにも purl が無い。外部参照は CPE だけで、SOURCE の 50 個にしか無い（CPE 2.2 形式 48、CPE 2.3 形式 2）。UPSTREAM には CPE も無い。
- **影響**：purl で照合するツールでは、照合できる部品が 0 になる。

### 2.2 版が上流の版ではない

- SOURCE・PREBUILT・PLATFORM の版はすべて build fingerprint（`generic/aosp_cf_arm64_auto/…:userdebug/test-keys`）で、部品の版ではない。
- 上流の版は UPSTREAM にだけあり、そこへは `VARIANT_OF` をたどらないと着かない。UPSTREAM 362 個の版は、数字の版 193、40桁のコミットハッシュ 97、無し 61、その他 11（`bzip2-1.0.8`、`release/14.2.0`、`mksh-R59c`、`2006/12/28` など）。
- CPE の版と UPSTREAM の版が合うのは 50 個のうち 9 個だけ。36 個は UPSTREAM の版がコミットハッシュで比べられず、合わないものもある（例：iproute2 は CPE が `3.4.0`、UPSTREAM が `v4.14.1`）。SQLite の CPE には版が無い（`cpe:/a:sqlite:sqlite`）。
- カーネルは `kernel-prebuilts-6.12-arm64`（PREBUILT と UPSTREAM）だけで、版も CPE も無い。名前の `6.12` 以外にカーネルの版が分からない。
- **影響**：版の範囲による照合ができない。カーネルの CVE は1件も出ない（Yocto と逆で、見落としになる）。

### 2.3 ライセンスが SPDX の ID になっていない

- ライセンスはすべて独自の `LicenseRef-*` で、本文が 757 個ある。名前はプロジェクトのパスから作られている（`LicenseRef-external-zxing-license` など）。Apache-2.0 も `LicenseRef-Android-Apache-2.0` になっている。
- パッケージは `licenseDeclared` だけで、`licenseConcluded` は無い。ファイルは `licenseConcluded` を持つが、1,614 個は `NOASSERTION`。
- **影響**：ライセンスを ID で判定する SCA では、すべて「不明な独自ライセンス」になる。本文の照合（テキストマッチ）ができるツールでなければ、ライセンスのポリシーが効かない。

### 2.4 供給者

- SOURCE・PREBUILT・PLATFORM・PRODUCT の 365 個は `Organization: Google`（取り込んだ外部のプロジェクトも Google になる）。
- UPSTREAM 362 個のうち 120 個は `NOASSERTION`。残りは homepage の URL を組織名にしている（`Organization: https://crates.io/crates/…` が 157、`https://github.com/…` が 33 など）。gen_sbom.py の処理（homepage があれば `Organization: <homepage>`）のとおり。
- **影響**：NTIA・CISA の「供給者名」は形式上は満たすが、URL を組織名として扱うことになる。SCA の供給者の分類や集計には使えない。

### 2.5 依存関係が無い

- パッケージ間の関係は `VARIANT_OF` だけで、`DEPENDS_ON`・`CONTAINS` は無い。ファイル間の `STATIC_LINK` と、ファイルから作ったパッケージへの `GENERATED_FROM` だけがある。
- イメージのファイル 4,084 個のうち 2,908 個は、GENERATED_FROM の先が PLATFORM だけ。
- **影響**：パッケージ単位の依存の木を作るツールでは、全部が平らに並ぶ。どのファイルがどの部品から来たかを知るには、GENERATED_FROM をたどる必要がある。

### 2.6 ファイルとハッシュ

- ファイルの 5,152 個はイメージに入らない、ビルドの途中のもの（静的ライブラリ・jar）。STATIC_LINK の相手として入っている。
- 3,250 個のファイルの SHA1 が `da39a3ee…`（長さ 0 のデータの SHA1）。jar 2,182、静的ライブラリ 1,015 で、イメージのファイルでも 53 個ある（`/odm/etc/passwd` など）。ハッシュを計算した時点でファイルが無かったか空だった可能性がある（推測。jar・.a が空であることは通常無いため）。
- **影響**：ハッシュで部品を見分けるツールでは、3,250 個が同じものに見える。ハッシュによる改ざんの確認にも使えない。
- ファイル名の約半分（車載 9,236 個のうち 4,084 個、電話 8,736 個のうち 3,920 個）が `/debug_ramdisk/adb_debug.prop` のような絶対パス。SPDX 2.3 の 8.1 はパッケージの根からの相対パス（通常は `./` で始める）とするので、spdx-tools などの厳しい検証では誤りになる。
- 2つのパッケージの `downloadLocation` が `http://google3/photos/editing/formats/image_io` のような Google 社内のホストを指す。URL としては正しいが外からは取得できず、spdx-tools はドメイン名でないホストとして誤りにする（車載）。

### 2.7 同じ SPDXID を持つファイル

- auto で3組、phone で4組。kotlinx-coroutines の jar は、パスの `-` と `_` が SPDXID では同じ文字になるため衝突している（`kotlinx-coroutines-android` と `kotlinx_coroutines_android`）。phone の `/dtb.img` は同じパス・同じハッシュで3回現れる。
- SPDX 2.3 では SPDXID は文書の中で一意でなければならない。
- **影響**：厳しい検証（Mend は検証に通らない SBOM を処理しない）で落ちる可能性がある。SPDXID で要素を引くツールでは、どちらか一方が消える。

### 2.8 その他

- `primaryPackagePurpose` がどのパッケージにも無い。
- `downloadLocation` は 365 個が `NONE`、294 個が `NOASSERTION`。実際の場所があるのは 68 個（UPSTREAM）。
- 脆弱性の情報は無い（SPDX 2.3 には VEX が無い。Android はセキュリティ情報を別の公表物で出している）。
- 文書の作成者にツール名が無い（CISA の「ツール名」を満たさない）。

## 3. スキャナ・SCA に入れるときに問題になりそうな点

SPDX 2.3 JSON なので、読めるツールは多い（Dependency-Track だけは CycloneDX への変換が必要）。問題は読んだ後に起きる。

| ツール | 予想される結果 | 根拠 |
| --- | --- | --- |
| Snyk（`snyk sbom test`） | ほぼ何も検査されない | 部品は purl で識別されている必要がある（Snyk の文書） |
| OSV-Scanner | ほぼ何も検査されない（推測） | purl で照合し、名前と版だけでは照合できない（解説記事） |
| Trivy | ほぼ何も検査されない（推測） | SPDX の外部参照から purl を取り、それで生態系を決める（コード） |
| Grype | CPE のある 50 個だけ照合される | purl が無いと CPE で照合する。`--add-cpes-if-none` で名前から CPE を作れるが、版が fingerprint やコミットハッシュなので当たりにくい |
| FOSSA | 照合が弱い | purl で照合する（FOSSA の文書）。purl が無いときの扱いは未確認 |
| Mend | 処理されない可能性が高い | `primaryPackagePurpose` が `LIBRARY` のパッケージだけを処理し、検証に通らない SBOM は処理しない（Mend の文書）。STATIC_LINK は扱える |
| Black Duck SCA | 名前の照合しだい | 取り込み時の照合方法は公開文書で確かめられなかった。名前（`external/*` のプロジェクト名）と UPSTREAM の版で照合できるかは未確認 |
| Dependency-Track | 照合が弱い | CycloneDX に変換すれば読めるが、purl が無く、CPE は 50 個だけ |

### 3.1 共通して起きそうなこと

1. **照合できない**：purl が無く、CPE は 50 個で、版は fingerprint かコミットハッシュ。脆弱性の照合はほぼ空になる。結果が「脆弱性 0」でも、安全という意味ではない。
2. **カーネルを見落とす**：カーネルの版も CPE も無い。
3. **上流の情報が別の要素にある**：上流の版と場所は UPSTREAM にあり、`VARIANT_OF` をたどらないと分からない。この関係を読むツールは少ない（推測。調べた範囲で、VARIANT_OF を照合に使うと書いたツールは無かった）。
4. **ライセンスが判定できない**：すべて `LicenseRef-*`。本文の照合ができないツールでは、全部が独自ライセンスとして扱われる。
5. **依存の木が無い**：パッケージ間の関係が無いので、直接・推移の依存の区別ができない。
6. **出荷物とビルドの途中の区別**：イメージのファイル（PRODUCT の `hasFiles`）とビルドの途中のファイルが同じ文書にある。ファイル単位で数えるツールでは過大になる。
7. **取り込みで落ちる**：同じ SPDXID、空の SHA1。

## 4. Yocto の SPDX 3 との比較

| | AOSP（SPDX 2.3） | Yocto Wrynose（SPDX 3） |
| --- | --- | --- |
| 識別子 | purl 無し、CPE 50（SOURCE だけ） | purl はあるが `pkg:yocto` を照合に使うツールが無い。CPE は part・vendor が `*` |
| 版 | build fingerprint。上流の版は UPSTREAM に | PV（`+git` を含む） |
| ライセンス | すべて `LicenseRef-*`（本文付き） | SPDX の式。一部が LicenseRef |
| 供給者 | Google、または homepage の URL | 無し |
| 依存 | パッケージ間は無し（ファイルの STATIC_LINK） | 実行時の dependsOn あり |
| 出荷物の範囲 | PRODUCT の `hasFiles`（ファイル単位） | Build の `hasInput`（パッケージ単位） |
| 脆弱性・VEX | 無し | レシピに付く |
| スキャナでの傾向 | 見落とし（照合できない） | 誤検知と数え過ぎ |

## 5. bomsmith との関係

- bomsmith は読み・検査・変換ができる（全コマンドが1〜3秒、`docs/benchmarks.md`）。同じ SPDXID は警告 `spdx2/duplicate-id`、絶対パスのファイル名は警告 `spdx2/file-name` で知らせる。
- check のパックで、依存関係が無い、purl が無い、供給者が無い、などを**検出する**ことはできる。
- 直さないもの：purl の付与、UPSTREAM の版を部品へ移す、`LicenseRef-*` を SPDX の ID に読み替える、カーネルの版を補う。これらは AOSP 側（METADATA ファイル）か、利用者の後処理で扱う。

## 出典

- [Create a software bill of materials (SBOM) | AOSP](https://source.android.com/docs/setup/create/create-sbom)
- [aosp-mirror/platform_build](https://github.com/aosp-mirror/platform_build)（`tools/sbom/gen_sbom.py`、2025-03-26 のコミット `045a3d6`）
- [Snyk CLI `sbom test`](https://docs.snyk.io/developer-tools/snyk-cli/commands/sbom-test)
- [How to Scan SPDX and CycloneDX SBOMs with OSV-Scanner（OneUptime）](https://oneuptime.com/blog/post/2026-07-23-scan-spdx-cyclonedx-osv/view)
- [aquasecurity/trivy](https://github.com/aquasecurity/trivy)（`pkg/sbom/spdx/unmarshal.go`、2026-10-23 の main）
- [anchore/grype](https://github.com/anchore/grype)（`cmd/grype/cli/options`、2026-10-23 の main）
- [FOSSA「Importing SBOMs」](https://docs.fossa.com/docs/sbom/importing-sboms)
- [Mend「SBOM schema import: SPDX」](https://docs.mend.io/platform/latest/sbom-schema-import-spdx)
