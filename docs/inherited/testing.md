# 試験の範囲と結果

bomsmith の試験は、自動テスト、公式の試験データ、実在の SBOM、既存ツールとの突き合わせ、決定性、壊れた入力の6つの層で行った。自動テスト以外は、このリポジトリに入れない外部データと外部ツールを使うので、手順と結果をここに記録する。最終更新は 2026-10-25。

## 1. 層ごとの概要

| 層 | 内容 | 実行 |
| --- | --- | --- |
| 自動テスト | 178 件（crate ごとの単体・結合テスト） | `cargo test --workspace`（CI） |
| Yocto 実データ（AGL）の回帰テスト | AGL の公開 SBOM 2 件（Unagi 21.0.4 の SPDX 2.2・6,181 文書、Vimba 22.0.1 の SPDX 3.0.1）で全コマンド（8 節） | `cargo xtask fetch-agl` の後に `cargo test --release -p bomsmith --test agl -- --ignored`（CI は週1回と手動、`.github/workflows/agl.yml`） |
| 公式の試験データ | W3C SHACL 試験集（core・sparql）、SPDX の例（2.2・2.3・3.0）、CycloneDX の公式サンプル 52 件と仕様の試験ファイル 353 件、CSAF 2.0 の例 19 件 | `cargo xtask fetch-testdata` の後に `cargo test`（無ければ飛ばす） |
| 実在の SBOM | Yocto（SPDX 2.2・3.0.1）、AOSP、Zephyr、Linux カーネル、CycloneDX の生成ツール、コンテナ（bom-shelter 約 3,500 件） | 手作業（`docs/notes/`、`docs/benchmarks.md`） |
| 既存ツールとの突き合わせ | spdx-tools・spdx3-validate・cyclonedx-python-lib と判定を比べる（3 節） | 手作業 |
| 決定性 | スレッド数と実行回数を変えて出力を比べる（4 節） | 手作業 |
| 壊れた入力 | 変異させた入力で異常終了・停止・メモリの膨張が無いか（5 節） | 手作業 |

## 2. 自動テストで毎回確かめていること

- **SHACL**：W3C の試験集で 120/121 件に合格（`w3c_test_suite`。不合格の1件の理由はテストに記録）。SPDX 3.0.1 の公式モデルでの結果は pyshacl と一致する（open-questions B18 の1点を除く）。
- **往復変換**：SPDX の例と CycloneDX の公式サンプルが、宣言したロス以外は元に戻る（`official_examples_round_trip` ほか）。
- **CycloneDX の仕様の試験ファイル**（`specification_test_files`）：valid 218 件はスキーマの誤りが無く、CycloneDX → CycloneDX と CycloneDX → SPDX 3 → CycloneDX で元に戻り、SPDX 3 の形も SPDX 3 の JSON Schema を通る。invalid 135 件はすべて誤りになる。
- **merge と check の結合テスト**（`crates/bomsmith/tests/cli.rs`、`tests/data/merge`・`tests/data/vex`）：SPDX 2.3 と CycloneDX を同じ purl でまとめる、単一値の競合を `first`・`last`・`all`・`fail` で決める（未決なら終了コード 3）、同じ入力で同じバイト列、入力の順を入れ替えても内容は同じ（diff で差なし）、まとめた文書が validate を通る。check の結果が SPDX 2.3・CycloneDX の入力ファイルの行を指す（JSON・SARIF）。OpenVEX・CycloneDX VEX（BOM-Link）を SBOM とまとめる。
- **規則ごとの小さなテスト**：診断のコード・位置・重大度、ポリシーと終了コード、`/dev/null` などの特殊な出力先。

## 3. 既存ツールとの突き合わせ（2026-10-25）

### 3.1 方法

| 形式 | 既存ツール | bomsmith |
| --- | --- | --- |
| SPDX 2.2・2.3（JSON・tag-value） | spdx-tools 0.8.5（`pyspdxtools -i`） | `bomsmith validate` |
| SPDX 3.0.1 | spdx3-validate 0.0.7（JSON Schema と pyshacl。spdx.org の代わりに同梱のコンテキスト・モデル・スキーマを渡した） | `bomsmith validate` |
| CycloneDX 1.2〜1.7 | cyclonedx-python-lib 11.12.0（`JsonStrictValidator`、文書の版） | `bomsmith validate --no-model --no-semantic`（スキーマの層だけ） |

- 入力：SPDX の例、bom-shelter（in-the-wild と、コンテナの SBOM の抜き取り 32 件）、AOSP、Zephyr、Linux カーネル（tinyconfig）、CycloneDX の仕様の試験ファイル 353 件、生成ツールの出力。
- 出力：上の入力すべてを bomsmith で各形式に変換・統合したもの（形式ごとに約 500 件）。
- 合否（終了コード）を比べ、違ったものは両方の診断を読んで原因を分けた。2.5MB を超えるファイルは、既存ツールが遅いため一部だけ（AOSP の SPDX 2.3 は個別に実行）。

### 3.2 結果

合否（終了コード）の一致。「既存のみ誤り」は既存ツールだけが誤りとしたもの（理由は 3.4）。2.5MB を超えて既存ツールを動かさなかったものは数えていない。

| 対象 | 件数 | 一致 | 既存のみ誤り | bomsmith のみ誤り |
| --- | ---: | ---: | ---: | ---: |
| CycloneDX の入力（仕様の試験ファイル・bom-shelter・生成ツール） | 379 | 379 | 0 | 0 |
| CycloneDX の出力（正しい入力から） | 270 | 270（すべて正しい） | 0 | 0 |
| SPDX 2 の入力 | 99 | 80 | 19（うち 18 件は bomsmith も警告） | 0 |
| SPDX 2.3 JSON の出力（正しい入力から） | 294 | 232（すべて正しい） | 62 | 0 |
| SPDX 2.3 tag-value の出力（正しい入力から） | 294 | 231（すべて正しい） | 63 | 0 |
| SPDX 3 の入力 | 28 | 25 | 3（Linux の独自の `@context`） | 0 |
| SPDX 3 の出力（正しい入力から） | 179 | 179（すべて正しい） | 0 | 0 |

- 正しい入力から作った bomsmith の出力は、既存ツールが誤りとしたものを含めて、規格に照らして誤りのあるものは無かった（既存ツールの誤り判定は、すべて 3.4 の理由による）。例外は、SHA1 の無いファイルを持つ SPDX 3（Linux の `make sbom`）からの SPDX 2.3 の出力で、2.3 の 8.4 に合わない（open-questions B19）。誤りのある入力から作った出力は、入力の誤りをそのまま持ち越す（直さない）。
- 「bomsmith のみ誤り」は、正しい入力では 0 件。誤りのある入力（CycloneDX の仕様の invalid 試験ファイルと bom-shelter）の SPDX 3 の出力 9 件では、bomsmith のコアパックだけが purl・ライセンス ID の誤りを報告した（3.4）。
- CycloneDX の出力を検査した 270 件には、1.4 の2つの式を 1.6 に書いたもの（直す前は既存ツールが誤りとした）を含む。

### 3.3 見つかった bomsmith の不具合（直した）

| 形式 | 不具合 | 見つけたツール |
| --- | --- | --- |
| CycloneDX | 配列の `uniqueItems`（まったく同じ項目の繰り返し）を、項目ごとの検査では見ていなかった | cyclonedx-python-lib |
| CycloneDX | 1.2〜1.5 の文書を 1.6 のスキーマで検査し、1.4 で正しい文書（2つの式）を誤りにしていた | cyclonedx-python-lib |
| CycloneDX → SPDX 3 | `type: file` の部品の版・purl を SPDX 3 のファイルに付け、SPDX 3 のスキーマ違反の出力になっていた | spdx3-validate（bomsmith 自身の validate でも出る） |
| CycloneDX 1.4 → 1.6 | 2つの式を元のまま 1.6 に書き、1.6 のスキーマ違反の出力になっていた | cyclonedx-python-lib |
| SPDX 2 tag-value | パッケージの後に並ぶファイルをそのパッケージに含めていなかった（2.3 の 5.2.3）。書き出しもこの規則に合っていなかった | spdx-tools（`filesAnalyzed` の誤りの調査から） |
| SPDX 2.3 の書き出し | `filesAnalyzed: false` なのにファイル・検証コードがある、書けない根を `documentDescribes` に入れる、根が無いと `DESCRIBES` が無い、`dataLicense` が CC0-1.0 でない、定義の無い `LicenseRef-`、URL でない `homepage`・`downloadLocation`、大文字のチェックサム、tag-value の `DocumentName: NOASSERTION` | spdx-tools |
| SPDX 3 → SPDX 2.3 | 名前の無いエージェントを `Organization: ` と書いていた、名前空間の外のカスタムライセンスに `SPDXRef-` の ID を付けていた、他の文書の要素の参照（`ExternalMap`）が `DocumentRef-` にならず参照先の無い ID になっていた・文書のチェックサムが無かった（SPDX 3 の公式の例 3〜7・AI の例） | spdx-tools |
| SPDX 3 の書き出し | `xsd:decimal` を JSON の数で書き、JSON-LD では `4.8269E-3` のような不正な decimal になっていた（AI の例） | spdx3-validate（pyshacl） |
| SPDX 2 の読み込み | JSON Schema で表せない 2.3 の規則を検査していなかった。警告にした：`spdx2/files-analyzed`・`file-name`・`download-location`・`value-case`・`no-describes`・`undefined-license-ref`・`checksum-value`・`file-checksum` | spdx-tools |

### 3.4 既存ツールと判定が違うまま残るもの

| 対象 | 既存ツール | bomsmith | 理由 |
| --- | --- | --- | --- |
| SPDX 2 の 2.3 の規則（3.3 の最後の行） | 誤り | 警告 | 読み込みと変換を止めないため（`spdx2/duplicate-id` と同じ扱い） |
| `MPL-2.0-no-copyleft-exception`・`GPL-2.0-with-classpath-exception` | 例外 ID の誤用として誤り | 正しい | どちらも SPDX ライセンス一覧の**ライセンス** ID（3.29.0）。spdx-tools が `-exception` で終わる語を例外とみなしているため（推測：ライセンス一覧で確かめた結果と、誤りの文面から） |
| BLAKE3 のチェックサム（64桁） | 256 桁以上が必要として誤り | 正しい | BLAKE3 の既定の出力は 256 ビット（64 桁）。spdx-tools がビットと桁を取り違えている（推測） |
| パッケージの無い SPDX 2.3 文書（CycloneDX の空の BOM から） | `DESCRIBES` が無いとして誤り | 正しい | 2.3 の 11.1 は、パッケージが2つ以上あるときに必須とする |
| パッケージ1つと、その後に並ぶファイル（tag-value） | `DESCRIBES` が無いとして誤り | 正しい | 5.2.3 によりファイルはパッケージに含まれ、パッケージは1つ |
| tag-value の `ExternalDocumentRef` の SHA256 のチェックサム（SPDX 3 の例7から） | 読めない | 正しい | 6.6 のチェックサムは 8.4 の形式（SHA1 に限らない）。spdx-tools の tag-value の文法が SHA1 だけを受け付けている（推測。JSON では同じ値を受け付けるため） |
| `http://google3/...`（AOSP） | ドメイン名でないとして誤り | 正しい | URL としては正しい（社内のホスト。`docs/notes/android-sbom.md`） |
| SPDX 2.2 の `LicenseInfoInFile` の欠落 | 2.2 では必須として誤り | 報告しない | bomsmith は 2.2 を 2.3 として読む（2.3 では任意） |
| 独自の `@context`（Linux の `make sbom`） | 読めない | 読める | spdx3-validate は文字列1つのコンテキストだけを受け付ける |
| SPDX 3 の不正なライセンス ID（`Apache-2`） | 正しい | 誤り | bomsmith はコアパックでライセンス式の中身も検査する（SPDX 3 の公式モデルの外） |
| SHA1 の無いファイル（SPDX 3 → SPDX 2.3） | 誤り | 警告 | open-questions B19（要レビュー） |

### 3.5 tools-java との突き合わせ（2026-11-03）

仕様書 §13 が名指しする tools-java（spdx/tools-java 2.0.7、`Verify`）でも同じ比較をした。入力は SPDX の例（2.2・2.3・3.0 の 56 件）と実在の SBOM（bom-shelter、Syft、Yocto 2.2、Zephyr、Linux カーネル。AGL・AOSP は大きいので除く）、出力はそれぞれを bomsmith で SPDX 2.3 JSON・tag-value・SPDX 3 にしたもの。計 256 件。

| | 件数 | 両方とも合格 | 両方とも不合格 | tools-java だけ不合格 | bomsmith だけ不合格 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 入力 | 64 | 57 | 4 | 3 | 0 |
| bomsmith の出力 | 192 | 159 | 4 | 26 | 3 |

- **両方とも不合格**はすべて元の SBOM の問題（Syft の参照先の無い関係、bom-shelter の同じ SPDXID・スキーマ違反、カーネルの gitoid）とその持ち越し。
- **tools-java だけ不合格**（理由はすべて tools-java の読み方か、3.4 と同じ解釈の違い）：
  - 他の文書の要素の参照（`DocumentRef-x:SPDXRef-y`）を「要素が無い」とする（15 件。Yocto 2.2 の元の SBOM も）。tools-java は参照先の文書を読めないと検証できない。
  - `filesAnalyzed` が真（または省略）のパッケージに検証コードが無いと誤りにする（10 件）。2.3 の 7.9 の表は「Required: Yes」だが多重度は「0..1」で、bomsmith は多重度に従って省略を認める。
  - SHA1 の無いファイル（2 件。B19）、外部文書の参照の SHA256 のチェックサム（1 件。3.4）。
  - 同じ spdxId の要素が2つある SPDX 3 の例（AI の例1）を読めない。bomsmith は警告 `spdx3/duplicate-id` を出してまとめる。
- **bomsmith だけ不合格**：CPE の版の `+` を引用していない（bom-shelter の Syft の CPE が SPDX 2.3 の出力に持ち越されたもの、2 件）、Linux カーネルの gitoid（1 件）。どちらも元のデータの問題で、bomsmith のコアパックが検査し tools-java は検査しない。
- 見つけた bomsmith の不足（直した）：大文字小文字だけが違う `LicenseRef-` の定義（Syft の `LicenseRef-BSD-3-Clause-Google` と `LicenseRef-BSD-3-clause-Google`）を報告していなかった。付録 D.2 はライセンス識別子を大文字小文字を区別せずに照合するので、tools-java は同じ要素の重複として読めない。警告 `spdx2/license-ref-case` を加えた。

### 3.6 大きなファイルでの突き合わせ（2026-11-04）

3.1 では 2.5MB までに限った既存ツールを、大きな入力で動かした（2コア・8GB、bomsmith のビルドと同時に動かした回もある）。入力は合成データ（`cargo xtask gen-synthetic` の 1万・10万パッケージ。ほとんどの要素がパックの規則に違反するが、形式としては正しい）と、AGL の実データ（Vimba の SPDX 3、84MB。Unagi の最大の文書 qtbase-ptest、SPDX 2.2・39MB）と、それぞれを bomsmith で各形式にしたもの。ツールごとに上限時間を決めた（Python のツールは 30〜60 分）。スクリプトは scratchpad の `bigcmp/`（消える可能性あり）。

| 入力 | 大きさ | bomsmith | spdx-tools | tools-java | cyclonedx-python | spdx3-validate |
| --- | --- | --- | --- | --- | --- | --- |
| 合成 1万の SPDX 3 | 11MB | 合格・0.8秒・44MB | — | — | — | 合格・964秒・615MB |
| 合成 1万の SPDX 2.3 JSON | 11MB | 合格・0.7秒 | 合格・76秒 | 合格・4.7秒 | — | — |
| 合成 1万の SPDX 2.3 tag-value | 7MB | 合格・0.6秒 | 合格・78秒 | 合格・11秒 | — | — |
| 合成 1万の CycloneDX | 8MB | 合格・0.7秒 | — | — | 合格・253秒 | — |
| 合成 10万の SPDX 3 | 115MB | 合格・5.6秒・228MB | — | — | — | 実行せず（1万で16分） |
| 合成 10万の SPDX 2.3 JSON | 108MB | 合格・7.8秒・350MB | 実行せず | 合格・15秒・2.8GB | — | — |
| 合成 10万の SPDX 2.3 tag-value | 70MB | 合格・6.6秒・372MB | 30分で終わらず | 合格・96秒・3.3GB | — | — |
| 合成 10万の CycloneDX | 79MB | 合格・8.1秒・306MB | — | — | 60分で終わらず | — |
| qtbase-ptest（元の SPDX 2.2 JSON） | 39MB | 合格・2.3秒 | 合格・215秒 | 合格・9.3秒 | — | — |
| qtbase-ptest の tag-value | — | 合格・2.0秒 | 合格・297秒 | 合格・6.9秒 | — | — |
| qtbase-ptest の CycloneDX | — | 合格・2.3秒 | — | — | 合格・125秒 | — |
| Vimba の SPDX 2.3 JSON・tag-value | — | 誤り（データ） | 30分で終わらず | 誤り（データ） | — | — |
| Vimba の CycloneDX | 52MB | 誤り（データ） | — | — | 30分で終わらず | — |

- 結果の食い違いは、直した後には無い。Vimba の誤りは両方とも元のデータのもの（ライセンス式の文法、`LicenseRef-Firmware-via_vt6656` のような `_` を含む ID。tools-java は後者で検査を止める。`docs/notes/yocto-spdx3-sbom.md`）。
- **見つけて直した bomsmith の不具合**：(1) SpdxDocument の無い SPDX 3（Sbom と要素だけ、合成データがこの形）を SPDX 2.3 にすると `created`（必須）が無く、文書名が `NOASSERTION`（spdx-tools が tag-value で読めない）だった。Sbom を文書の代わりにする。(2) SPDX 2 を SPDX 2 に戻すと `externalDocumentRefs` の名前がハッシュに変わり、ライセンス式の `DocumentRef-recipe-qtbase:LicenseRef-…` が宙に浮いた。名前を `namespaceMap` に残す。
- 既存ツールは Python のものが入力の大きさに比べて遅く（spdx3-validate は 11MB で16分、cyclonedx-python は 8MB で4分）、10万パッケージ級ではこの環境の上限時間に収まらなかった。tools-java は速いが、10万パッケージで 3GB 前後を使う（bomsmith は 0.2〜0.4GB）。

## 4. 決定性（2026-10-25）

- 方法：5つの実データ（AOSP の SPDX 2.3 27MB、Linux の x86_64_defconfig の SPDX 3.0.1 3文書、Zephyr の SPDX 2.3 4文書、Yocto（AGL Vimba）の SPDX 3.0.1 90MB、cdxgen の CycloneDX 1.7）に、8つの処理（validate、check の4パック、merge で spdx3・spdx2-json・spdx2-tv・cdx、diff、normalize）を、`BOMSMITH_THREADS` を 1・2・4・既定（CPU 数）にして各2回、計 320 回実行した。`SOURCE_DATE_EPOCH` は固定した。
- 結果：40 の組み合わせのすべてで、8回の出力の SHA-256 が一致した（空の出力も無い）。この節の修正をすべて入れた後の版（コミット `c38cbc6`）でもう一度実行し、同じく全件一致した。
- 実行した環境は 2 CPU。CPU の多い環境でのスレッド数（8 以上）は試していない。

## 5. 壊れた入力（2026-10-25）

### 5.1 変異による試験

- 方法：小さな正しい SBOM 23 件（SPDX 2.2・2.3 の JSON と tag-value、SPDX 3.0.1、CycloneDX 1.4・1.7）を種にし、1回ごとに変異を1〜3個加えて、validate・convert（spdx3・spdx2-tv・cdx）・check のどれかを実行した。変異は、JSON の構造の変更（値を別の型・巨大な文字列・別の場所の値に置き換える、削除する、配列の項目を増やす、キーの名前を変える）と、バイト列の変更（途中で切る、バイトを書き換える、不正な UTF-8、100万段の入れ子、巨大な数・文字列、重複するキー、tag-value の行の重複・削除）。1回の実行に 60 秒・アドレス空間 2GB の上限を付けた。
- 異常とみなしたもの：終了コードが 0〜3 以外（panic は 101）、シグナルによる終了、時間切れ、メモリ確保の失敗、`/dev/null` が置き換わる。
- 結果：6万回（乱数の種を変えて1万回ずつ6回。最後の1万回はこの節の修正をすべて入れた版）で異常は 0 件。終了コードは 0 が約 38%、1（入力の誤り）が約 62%。10 秒を超えた実行も無い。
- この試験の途中で、`convert -o /dev/null` が出力の名前の変更で `/dev/null` を通常のファイルに置き換えることが分かった（root で実行していたため、環境の `/dev/null` が壊れた）。通常のファイルでない出力先には直接書くように直した（`docs/formats.md` §13）。

### 5.2 大きさの極端な入力

| 入力 | 結果 |
| --- | --- |
| AOSP の SPDX 2.3（27MB）を途中で切ったもの | 1.0 秒・59MB、`json/syntax` の誤り |
| 1,000万段の入れ子 | 0.1 秒、256 段を超えた所で `json/syntax` の誤り（入れ子の上限） |
| 200MB の文字列1つ | 2〜3 秒、780〜960MB（文字列を保持するため） |
| 最上位のキーが 200 万個の SPDX 2 文書（25MB） | 直す前は 10 万個で 58 秒（キーの重複の検査が2乗）。直した後は 200 万個で 18 秒・2.4GB（下の注を参照） |
| 空の部品 `{}` が 200 万個の CycloneDX（6MB） | validate 52 秒・4.1GB、convert 64 秒・2.4GB（下の注を参照） |
| 同じ spdxId の要素 10 万個、1つの要素への関係 10 万個、終点 10 万個の関係、同じ bom-ref の部品 10 万個、`DESCRIBES` 10 万個 | どれも数秒・数百 MB 以内で、5万と10万で時間・メモリはほぼ比例 |

注：メモリは入力の大きさよりも**診断の数**と、**大きな配列の外にある値**の大きさで決まる。空の部品 200 万個は、部品ごとに3件（`type`・`name` が無い、同じ項目の繰り返し）、計 600 万件の診断になり、1件あたり約 600 バイトを使う。最上位の 200 万個のキーは、配列の項目のように1つずつ処理せず、文書の残りとしてまとめて保持する。どちらも実在の SBOM では起きにくいが、ほとんどの要素が同じ誤りを持つ大きな文書では、診断の数に比例してメモリが増える（check にはルールごとの出力件数の上限があるが、validate と入力の診断には無い）。

## 6. 規約に照らした追加の試験（2026-10-25）

SPDX 2.3（2.2.2 も）・SPDX 3.0.1・CycloneDX 1.6 の規約を読み直し、検査や試験の無かった規則を約70件挙げ、影響の大きい順（高・中・低）に検査とテストを加えた。各規則は、正しい例が通ることと誤った例が報告されることの両方をテストにした（`spdx2_reader_codes`・`cdx_reader_codes`・`security_range_and_collection_rules`・`identifier_and_hash_formats`・`lite_profile_and_custom_ids`・`expanded_licensing_becomes_expressions` ほか）。コードと規則は `docs/formats.md` の 4 節と §4.1。

| 優先度 | 加えた検査・修正 |
| --- | --- |
| 高 | SPDX 2 の文書の項目（版・データライセンス・文書の ID・名前空間・識別子の形）、自分を DESCRIBES する文書、SPDX 3 の1ファイル1文書、CycloneDX の `compositions` の参照先と BOM-Link、VEX の規則（起点・関係の種類・not affected の理由）、評価の関係の種類、EPSS の範囲、範囲の順序、コレクションの規則、VEX の理由の CycloneDX との対応、根の無い文書の根 |
| 中 | SPDX 2 の外部参照（付録 F）、`homepage`、2.3 の `AdditionRef-`、tag-value の列挙値、外部識別子・内容識別子の形式（CycloneDX の `omniborId`・`swhid` も）、ハッシュの桁数、`customIdToUri`、Lite プロファイル、CycloneDX の同じ `ref` の `dependencies`、ExpandedLicensing の構造の SPDX 2.3・CycloneDX への書き出し（以前はロス） |
| 低 | `FilesAnalyzed` の値、tag-value の複数行の式・`ExternalRefComment` の位置、相互参照の URL、SPDX 2.2 だけで必須の項目、CycloneDX の `urn:cdx:` で始まる `bom-ref`・型 `data` 以外の `data` |

検査しないことにしたもの：

- SPDX 3 の `dataLicense` を CC0-1.0 に限ること。SPDX 3.0.1 には規定が無い（SPDX 2.3 の 6.2 だけ）。
- `swid` の外部識別子の形式。SPDX 3.0.1 は RFC 9393 の tag-id を指すだけで、文字列の形を決めていない。
- CycloneDX の型 `data` の部品に `data` が無いこと（should）。

実データでの影響（新しい規則に当たったもの）：公式の例・CycloneDX の仕様の試験ファイル・bom-shelter（in-the-wild）・Zephyr・AOSP・CycloneDX の生成ツールの出力では0件。Linux カーネルの SPDX 3 は gitoid の値が URI の形でなく `ContentIdentifierFormat` の誤りになる（データの問題。`docs/notes/linux-kernel-sbom.md` の 3.6）。Yocto の SPDX 3 は `customIdToUri` が `SimpleLicensingText` を指していて、これは SimpleLicensing プロファイルの独自ライセンスなので正しいものとして扱うようにした。cdxgen の作者の文字列（npm の `name <email> (url)`）を SPDX 2 に書いて読み直すと、URL が電子メールとして読まれていたので直した（`(...)` が電子メールでなければ名前の一部とする）。

## 7. スキャナでの読み込み（2026-10-25）

bomsmith の出力が、SBOM を読む OSS のスキャナ（Syft・Grype、Trivy、OSV-Scanner、Dependency-Track）と検査ツール（sbomqs、sbom-scorecard、NTIA チェッカー、sbom-utility、cyclonedx-cli）で元の SBOM と同じに読まれるかを、実データ 16 件とその変換 64 件で調べた。脆弱性 DB は GitHub Advisory Database から作り（配布元に接続できないため）、3つのスキャナが同じ情報で照合するようにした。照合できたすべての入力で、変換後は元と同じ脆弱性を出した（直した後）。見つかった bomsmith の問題 7 件（CycloneDX の `metadata.component` への入れ子、tag-value の空の外部参照、JSON の `null`、Dependency-Track が受け付けない URL など）は直した。結果は `docs/notes/scanners.md`。

2026-11-02 に、各スキャナの実際の DB（Grype・Trivy の配布 DB、OSV の API）と、Yocto 向けの sbom-cve-check（NVD）、SPDX 3 の公式検証器 spdx3-validate で確かめ直した。同じ形式どうしでは元と変換後の検出が一致し（AOSP を除く。Syft の読み方の違い）、Yocto の SPDX 3 を書き直したものは sbom-cve-check の結果が元と完全に一致した。見つかった bomsmith の問題 4 件（CycloneDX の CPE の選び方と 2 つ目以降の CPE、SPDX 3 の時刻の小数、拡張のプロパティの値の型）は直した。同梱の SPDX License List・SPDX 3 のモデルと context・CycloneDX の Schema は公開物と一致した（SPDX 3 の JSON Schema は spdx.org の版が作り直された形）。結果は `docs/notes/scanners.md` の 8 節。

## 8. Yocto 実データ（AGL）の回帰テスト（2026-11-03）

仕様書 §13 の「Yocto の実データを回帰テストに使う」の実装。データはリポジトリに置かず、`cargo xtask fetch-agl` が AGL の配布サーバ（download.automotivelinux.org）から版を固定して取り、SHA-256 を確かめて `target/testdata/agl` に置く。同じイメージ（agl-ivi-demo-qt、qemux86-64）の2つの版：

| 版 | 形式 | 規模 |
| --- | --- | --- |
| Unagi 21.0.4（2026-09-22） | Yocto の SPDX 2.2（レシピ・パッケージごとの 6,181 文書、`.spdx.tar.zst`） | パッケージ 5,821、ファイル 109,659、関係 約105万 |
| Vimba 22.0.1（2026-10-28） | SPDX 3.0.1（1つの JSON-LD、84MB） | パッケージ 6,229、ファイル 79,914、関係 20,299 |

テスト（`crates/bomsmith/tests/agl.rs`、3件、release ビルドで約5分）：

- validate：規則が評価できずに終わる（`shacl/failure`）ものが無く、誤りはデータ自身の問題だけで件数も固定（`_` を含む LicenseRef、`+` を引用していない CPE の版、`customIdToUri` のキー）。
- 4形式への変換：すべて成功し、パッケージ・ファイルの数が元と同じで、変換後の誤りもデータの問題の持ち越しだけ。
- SPDX 3 → SPDX 3：正規形がバイト単位で同じ、diff の差が無い。
- SPDX 3 とその CycloneDX の merge：ファイルはすべて、パッケージもほぼすべてまとまる。
- 参照パック（NTIA・CISA・BSI の下書き）が最後まで評価できる。

作る過程で見つけた bomsmith の問題（直した）：

1. **SPDX 2.2 の AGL で、ハッシュの桁数の規則が 60 秒の上限で評価できなかった**。焦点の中に空白ノードの外部マップ（`externalDocumentRefs` から 22,158 個）があり、1つずつ評価されていた。焦点を要素にし、外部マップは文書から検査する規則に分けた（SHACL の評価 64 秒 → 7.6 秒。`docs/benchmarks.md`）。
2. **SPDX 2 → 3 で、Sbom にも文書と同じ要素の一覧を持たせていた**（B21 の変更で入った）。一覧が二重になり、AGL の SPDX 3 出力が 987MB → 841MB に減った。
3. **merge で、Yocto のレシピと `-native` の変種が同定できなかった**。両方が同じ purl を持ち関係で結ばれているため、purl では同一性を決められず IRI で同定していた。CycloneDX にした文書とは IRI が違うので、元の文書と CycloneDX を merge すると 3,412 パッケージが重複した。purl が使えないときは名前と版で試すようにした（重複は 581 に減った）。残りはレシピとそのバイナリパッケージ（名前・版・purl が同じで関係で結ばれる）で、CycloneDX ではその区別（SPDX 3 の目的 `specification`・`install`）が拡張のプロパティにしか残らないため。

## 9. ファジング（2026-11-03）

cargo-fuzz 0.13.2（libFuzzer、nightly）で、カバレッジを使うファジングをした（対象は7つ）。対象と手順は `fuzz/README.md`、週1回の CI は `.github/workflows/fuzz.yml`（各対象5分、止めない）。読み込みの対象は、入力を読んだ後に全形式で書き出して読み戻すので、読み込み・書き出しの両方を通る。確かめるのは「何を入れてもパニックしない」こと。

種は `cargo xtask fetch-testdata` の例（SPDX の例、CycloneDX の公式サンプル、OpenVEX の例と AGL から作った OpenVEX の一部）。オプションは `-max_len=65536 -rss_limit_mb=3072 -timeout=20`。

| 対象 | 時間 | 実行回数 | カバレッジ（cov・ft） | 最大 RSS | 結果 |
| --- | --- | --- | --- | --- | --- |
| `spdx3` | 20分 | 71,563 | 22,421・77,127 | 705MB | 異常なし |
| `spdx2_json` | 30分 | 61,915 | 24,877・86,211 | 679MB | 異常なし |
| `spdx2_tv` | 20分 | 61,195 | 18,940・70,682 | 623MB | 異常なし |
| `cdx` | 30分 | 29,067 | 29,930・108,174 | 653MB | 異常なし |
| `openvex` | 20分 | 78,720 | 17,446・46,911 | 586MB | 異常なし |
| `csaf`（2026-11-04 追加） | 15分 | 51,637 | 17,696・62,244 | 598MB | 異常なし |
| `identifiers`（ライセンス式・purl・CPE・semver・日時） | 20分 | 21,604,167 | 2,086・7,871 | 517MB | 異常なし |

パニック・20秒を超える入力・メモリの上限超えは無かった。形式の対象は1回ごとに JSON Schema の検査と5形式の書き出し・読み戻しをするので、毎秒数十回と遅い（2コアの環境で2対象ずつ並列）。実行回数が少ないので、長く回すほど新しい経路が見つかる余地は残る。

## 10. 試していないもの

- CycloneDX XML（0.1 では読めない）、SPDX 2 の RDF・YAML。
- 10万パッケージ級の入力に対する Python の既存ツール（spdx3-validate・spdx-tools・cyclonedx-python）での検証。上限時間に収まらなかった（3.6）。
- 公開済みの大きな CycloneDX（`docs/notes/README.md` の「試していないもの」）。VEX を含む実データは AGL Vimba の SPDX 3（Yocto の VEX 391 文）で試した（`docs/notes/scanners.md` §9）。
- 商用のスキャナ（Snyk、Black Duck、FOSSA、Mend など。試用にもアカウントが要る）。
- Dependency-Track の脆弱性の照合と cve-bin-tool（NVD の取得に数 GB 要る。`docs/notes/scanners.md` §8.6）。
