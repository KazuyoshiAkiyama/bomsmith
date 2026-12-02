# 未決事項と暫定案

各項目には「暫定案」を置く。実装は暫定案で進めてよいが、暫定案に依存するコードには `// PROVISIONAL(Bn)` コメントを付け、後で差し替えられるよう局所化する。

状態の凡例：**暫定**＝暫定案で実装してよい / **要レビュー**＝Claudeが草案を作り、人間の承認後に確定 / **要判断**＝人間の判断があるまで該当タスクに着手しない / **決定**＝確定（spec.mdへ反映済み）

| ID | 項目 | 状態 |
| --- | --- | --- |
| B1 | SPDX 3.0.1 ⇔ CycloneDX 1.6 のマッピング表とロスのパターン目録 | 要レビュー |
| B2 | CycloneDX固有概念の退避先（拡張領域） | 暫定 |
| B3 | ポリシーファイル・プロジェクト設定・独自JSONレポートの形式 | 暫定 |
| B4 | CLIのサブコマンドと引数体系 | 暫定 |
| B5 | グラフの格納先 | 決定（ADR 0002：自作のメモリ上の辞書化四つ組格納＋spareval） |
| B6 | `store`と`fmt-*`の間のストリームのインターフェース | 暫定（M1のADRで確定） |
| B7 | 合成データによるベンチマークをCIに入れるか | 暫定（2026-11-03 に参考ジョブ `bench.yml` を追加） |
| B8 | ストリーミングJSONパーサの選定 | 暫定（M0のADRで確定） |
| B9 | ~~VRONへの依存方法~~ | 廃止（ADR 0001） |
| B10 | リファレンスパック（CISA・BSI・NTIA）の内容 | 要レビュー（利用者の判断により、0.1では判定ロジックまで下書きし「要レビュー」と明記する） |
| B11 | テストデータの入手方法 | 暫定（Yocto実データは AGL の公開 SBOM で確認済み） |
| B12 | SPDX 2.3 ⇔ SPDX 3.0.1 のマッピング表 | 要レビュー |
| B13 | SHACLエンジンの選定と実行時間の上限 | 決定（ADR 0002：自作、SPARQLはspareval。上限は暫定） |
| B14 | パックの設定 `pack.toml` の形式 | 暫定（M7 で実装。`docs/formats.md` §10） |
| B15 | ホスト関数の名前空間と一覧 | 決定（`docs/formats.md` §6） |
| B16 | 派生辺の語彙と展開の方法 | 決定（`urn:bomsmith:rel:<種類>`、名前付きグラフ `urn:bomsmith:graph:derived`。`docs/formats.md` §8） |
| B17 | 取り込み済みグラフのキャッシュ（spec §11） | 暫定（2026-11-03 に既定で無効のキャッシュを実装） |
| B18 | 他の文書の要素への参照と公式モデルの `sh:class` | 暫定 |
| B19 | SHA1 の無いファイルの SPDX 2.3 への書き出し | 要レビュー |
| B20 | SPDX 2.3 の `OPERATING_SYSTEM` と `OPERATING-SYSTEM` | 決定（`OPERATING-SYSTEM` で書く） |
| B21 | SPDX 3 への変換で文書の根を `software_Sbom` にするか | 決定（Sbom を根にする） |
| B22 | musl の静的バイナリでの配布 | 決定（要件から外す） |
| B23 | OpenVEX を spec §2 の形式に加えるか | 決定（加える） |
| B24 | CSAF 2.0 を spec §2 の形式に加えるか、その対応表 | 形式は決定（加える）。対応表と Schema を同梱しないことは要レビュー |
| B25 | 型を持たない文書外の要素への関係を SPDX 2.3 にどう書くか | 決定（書かずにロス） |

## B1 SPDX 3.0.1 ⇔ CycloneDX 1.6 のマッピング

**暫定案**：M5の最初のタスクで、Claudeが両仕様の原典を読み、`docs/mapping/spdx3-cdx16.md` に対応表を書く。対応がない項目は、そのまま「ロスのパターン」として目録に載せる。人間の承認があるまで、変換の実装はマッピング表の確定部分だけに限る。

## B2 CycloneDX固有概念の退避先

**暫定案**：SPDX 3.0.1 の Extension プロファイル（`extension` プロパティと拡張クラス）を使う。CycloneDXの`properties`はExtensionプロファイルの対応クラスに、services・formulation・compositionsなどは独自名前空間の拡張クラスに退避する。M1で3.0.1の原典を確認し、ADRで確定する。

補足：公式モデルに `Extension/CdxPropertiesExtension`（`cdxPropName`・`cdxPropValue`）があることを確認済み。

M6 での実装：独自の拡張クラスは作らず、すべて `CdxPropertiesExtension` の項目にした。CycloneDX の `properties` は元の名前、それ以外は `bomsmith:cdx:<フィールド>`（値は JSON の文字列）。サービスだけは関係の参照先になるため要素（`software_Package`）にした（`docs/mapping/spdx3-cdx16.md` §2）。BSI TR-03183-2 の `bsi:component:*` プロパティもこれで運べば、SHACLのルールから検査できる。

## B3 設定・ポリシー・レポートの形式

**暫定案**
- プロジェクト設定：`bomsmith.toml`。パック、除外、キャッシュ、既定のポリシーファイルを指定する。
- ポリシーファイル：`bomsmith-policy.toml`。キーはロス／競合のパターンID、値は選択肢のID。
- 独自JSONレポート：`docs/formats.md` にJSON Schemaとして定義する。
- 3つとも、M3（設定とレポート）、M4（ポリシー）の各フェーズで `docs/formats.md` に仕様を書いてから実装する。

## B4 CLIのサブコマンド

**暫定案**
```
bomsmith convert   <input> --to <spdx2-json|spdx2-tv|spdx3|cdx> [-o out] [--policy file]
bomsmith validate  <input> [--format sarif|json|text]
bomsmith check     <input> --pack <dir> [--pack <dir> ...] [--format ...]
bomsmith merge     <input>... [-o out] [--policy file]
bomsmith diff      <old> <new> [--format ...]
bomsmith query     <input> <sparql | --file query.rq> [-o out]
bomsmith normalize <input> [-o out]
bomsmith cache     <list|clear>
```
入力は1ファイル、ディレクトリ、マニフェスト、`-`（stdin）のいずれかを受け付ける。

## B5 グラフの格納先

**決定（2026-10-18、ADR 0002）**：自作のメモリ上の格納（項の辞書化と整列済み四つ組配列）。Oxigraph の `Store` は計測でメモリが約3倍になったため採らない。以下は当初の暫定案。

**暫定案**：SHACLエンジンが読める格納先を選ぶ。候補は Oxigraph（メモリ上、またはRocksDBによるディスク上）と、エンジンが持つメモリ上のグラフ。B13の比較で、1GB級の入力での時間とピークメモリを測ってADRで確定する。旧案のheed（LMDB）による独自索引は、SHACLエンジンから読めないため取り下げる。

## B6 ストリームのインターフェース

**暫定案**：`fmt-*` は `Iterator<Item = Result<IngestEvent, Diagnostic>>` を返す。`IngestEvent` は「ハブ型の要素」と「その要素と入れ子のノードの位置（JSON Pointer、行・列）」を持つ。`store` はハブ型をRDFに変換して格納し、ノード（IRIまたは空白ノード）から位置を引ける索引を作る。M1のADRで確定する。

## B7 ベンチマーク

**暫定案**：採用する。GB級の合成データ生成器を `xtask` に置き、ピークメモリと処理時間を計測するCIジョブを作る。最初は失敗してもビルドを止めない参考ジョブとする。

**実装（2026-11-03）**：`cargo xtask bench-cli <パッケージ数>` と `.github/workflows/bench.yml`（main への push と手動、既定10万パッケージ・約115MB、`continue-on-error`）。結果はジョブの要約（表）と成果物 `bench-results`（JSON）。GitHub のランナーは性能がばらつくので、閾値で落とすことはせず、退行は要約を見比べて探す。GB 級は時間がかかるため手動実行の入力で指定する。

## B8 ストリーミングJSONパーサ

**暫定案**：位置（行・列）とJSON Pointerを追跡でき、要素単位で値を取り出せるものを選ぶ。候補は `struson`、`serde_json` の `StreamDeserializer` と独自の位置追跡の組み合わせ。M0のADRで確定する。

## B9 VRONへの依存方法

**廃止**：ルール言語をSHACLに変えたため不要になった（ADR 0001）。

## B10 リファレンスパックの内容

**要判断**：標準の文面の解釈を伴うため、人間がレビューする。Claudeは条項番号と要約だけのルール骨格（IDと`ref`）までを作ってよい。判定ロジックの確定は人間の承認後とする。

**M7 での実装（利用者の判断により判定ロジックまで下書き、要レビュー）**：`packs/ntia`（NTIA 2021 のデータ項目7つ）、`packs/cisa`（CISA 2026 のデータ項目のうち文書から判定できるもの）、`packs/bsi`（BSI TR-03183-2 2.1.0 の §5.2.1・§5.2.2 の必須項目）。2026-11-03 に `packs/cisa-vex`（CISA Minimum Requirements for VEX 2023。文書の作成者・作成日時・ステートメントの有無、ステートメントの版・日時の順序、製品の識別子と供給者（SHOULD は warning）、脆弱性の識別子と説明、not_affected の理由、affected の対処）を同じ扱いで加えた。SPDX 3 に対応するプロパティのない文書の版・最終更新日時は検査しない。すべて `status = "draft"` で、レポートに「draft pack」と出る。標準の原文は転載せず、ルールの `rdfs:comment` は bomsmith の言葉の要約、`rdfs:seeAlso` に原典の URL を置いた。

レビューで決めてほしい点：
1. CISA 2026 は公表文書（版 2.1、2026-07-29。CISA の URL は取得できず、IC3 の写し `https://www.ic3.gov/CSA/2026/260729.pdf` で確認）と照合した（2026-10-19）。これにより「Component Producer」を、作成した主体（`originatedBy`）だけで判定するよう改めた（供給者は別の役割）。文書は Producer・Hash・Version・License に「不明」を明示することを認めているが、SPDX 3 で不明をどう表すかは未決で、現状は値が無ければ違反になる。SBOM Author Signature・SBOM Version・SBOM Tool Version は判定していない（SPDX 3 に専用のプロパティが無い）。
2. BSI の「配布ライセンス」を宣言または結論のライセンス関係で読んでいる。実行可能・アーカイブ・構造化・ファイル名は、BSI の CycloneDX プロパティ分類（`bsi:component:*`、CycloneDX から読むと拡張項目に残る）か SPDX 3 の目的（`executable`・`archive`）で判定する。SPDX 3 での正式な表し方は要確認。
3. 3つとも対象は `software_Package` だけ（ファイルやスニペットは対象外）。CycloneDX のサービスも `software_Package` として読むため対象になる。
4. NTIA・CISA の「依存関係」は、`contains` か `dependsOn` の関係に加わっていればよいとした。

## B11 テストデータ

**暫定案**
- SPDX・CycloneDXの公式サンプルは、取得スクリプト（`xtask fetch-testdata`）でコミット固定のURLから取得し、SHA-256で検証する。サンプル本体はリポジトリにコミットせず、ライセンスを確認したものだけを置く。
- Yoctoの実データ：利用者から AGL の公開 SBOM（Super Salmon、`agl-ivi-demo-flutter-raspberrypi5.spdx.tar.zst`、SPDX 2.2、8756文書・239MB、2026-10-23）を受け取り、全コマンドで試した（`docs/benchmarks.md`）。さらに Yocto 6.0（Wrynose）を使う AGL Vibrant Vimba の同じイメージの SBOM（SPDX 3.0.1、1つの JSON-LD、90MB・要素約11.6万）でも試した。データ本体はリポジトリに置かず、同じ構成の小さな合成データ（`tests/data/yocto`・`tests/data/yocto-spdx3`）を回帰テストに使う。この環境からは AGL の配布サーバ（download.automotivelinux.org）に接続できないため、自動取得はしていない。
- 取得している外部データ（`xtask/src/main.rs` の `TESTDATA`、コミット固定。SHA-256 の代わりに git のコミットで固定）：W3C data-shapes（SHACL テストスイート）、spdx/spdx-examples（GPL-3.0、同梱しない）、CycloneDX/bom-examples（CC0-1.0）。

## B12 SPDX 2.3 ⇔ SPDX 3.0.1 のマッピング

**暫定案**：M4の最初のタスクで、SPDX 3.0.1仕様の移行に関する付録を原典として、Claudeが `docs/mapping/spdx2-spdx3.md` に対応表を書く。人間の承認までは、確定部分だけを実装する。

## B13 SHACLエンジンの選定と実行時間の上限

**暫定案**：Rust製の候補（rudof の `shacl`、`oxirs-shacl`、`purrdf-shapes`、Oxigraph上の自作）を比較し、ADRで確定する。比較の観点は、SPDX公式モデルと試作パックでの結果の正しさ（pyshaclとの突き合わせ）、SPARQLの拡張関数（ホスト関数）を登録できるか、大規模入力での時間とピークメモリ、ビルドの容易さ、保守の状況である。

SPARQLの制約は計算量を読み込み時に限定できないため、ルールごとの実行時間の上限を設け、超えたらそのルールのerrorとして報告して評価を続ける。

M7 での補足：事前束縛を代入で行い最適化器を使うよう改めた（ADR 0002）。上限はデータを読むたびに確かめるため、メモリ上の直積では遅れて効く。

## B14 パックの設定 `pack.toml`

**暫定案**
```toml
[pack]
id = "bsi-acme"
version = "1.2.0"
extends = "bsi-tr-03183-2@2.1.0"   # 単一継承。省略可
shapes = ["shapes/*.ttl"]          # SHACLの形を書いたファイル

[sets]                             # 集合。親の同名の集合を置き換える
approved-licenses = { file = "sets/approved-licenses.txt" }

[override]                         # 親パックのルール（形のIRI）への上書き
"bsi:hash-sha512" = { severity = "warning" }
"bsi:effective-licence" = { disabled = true }

[pass]
max = { error = 0, warning = 50 }
rules = ["acme:safety-tags"]

[host]
functions = ["purl.valid", "license.valid"]   # 使うホスト関数。無ければ読み込みを拒否する
```

M7 での実装：上の案に `[pack] title`・`status`（`draft`）と `[prefixes]` を足した。集合は `file` か `values` で与え、SPARQL からはホスト関数 `set.contains`・`set.items` で使う。集合 `spdx-licenses`・`spdx-exceptions` は同梱の SPDX License List を置き換える。詳細は `docs/formats.md` §10。

## B15 ホスト関数

**暫定案**：SPARQLの拡張関数として、bomsmith固有の名前空間（仮に `urn:bomsmith:fn:`）に登録する。初期の一覧は `purl.valid`、`cpe.valid`、`license.valid`（SPDXライセンス式の構文と識別子）、`license.within`（式が使う識別子が集合に収まるか）、`semver.valid`。パック向けに、これらを包んだSHACLの制約部品を同梱パック `packs/core/` に置く。

## B16 派生辺

**暫定案**：取り込みの後、評価の前に、`Relationship` ノードを `from` から `to` への直接の辺に展開する。述語は関係の種類ごとに bomsmith 固有の名前空間に置く（例：`dependsOn` → 仮に `urn:bomsmith:rel:dependsOn`）。検証結果の位置は元の `Relationship` ノードの位置を報告する。SHACL Advanced Features の規則（`sh:rule`）では書かない。エンジンによって対応が分かれるためである。

## B17 取り込み済みグラフのキャッシュ

**問題**：spec §11 は取り込み済みグラフを `$XDG_CACHE_HOME` に置いて再利用できるとする。自作の格納（ADR 0002）には直列化の形式がまだ無い。

**選択肢**：(a) 0.1 で辞書と四つ組配列をそのまま書き出す独自形式を作る。(b) 0.1 では実装せず、読み込み速度（1GB で約45秒）で足りるかを利用者の声で判断する。

**暫定案**：(b)。「できる」の規定であり必須ではないと読む。格納形式の版をキーに含める設計は保ったまま、0.2 以降で (a) を検討する。

**実装（2026-11-03、利用者の依頼「全部実施」による）**：(a) を、既定では無効の機能として入れた（`--cache` か `[cache] enabled = true`。formats.md §14）。2026-10-20 の確認（作業ディレクトリを作らない）に合わせ、有効にしない限りディレクトリは作らない。キーは spec §11 の3つ（内容のハッシュ、ツールの版、格納形式の版）に、読み込みの設定・入力の名前・実行ファイルの大きさと更新時刻を加えた（開発中のビルドで古いエントリを使わないため）。

（2026-10-20 利用者と確認）作業ディレクトリは作らない。途中データは1回の実行の中でしか使えないため、一時ファイル（`docs/formats.md` §13）で足りる。読み込みの繰り返しが問題になったら、キャッシュより先に1回の起動で複数の処理を流す方式を検討する。

## B18 他の文書の要素への参照と公式モデルの `sh:class`

**問題**：公式モデルの形は `to` などの値に `sh:class core:Element` を課す。他の文書の要素（SPDX 2 の `DocumentRef-`、CycloneDX の BOM-Link）は、この入力に型の記述が無いため、正しい文書でも `shacl/Class` の違反になる。SPDX 3 は `ExternalMap` で宣言した要素の参照を許す。

**暫定案**：値が `ExternalMap` の `externalSpdxId` で宣言されているときに限り、`sh:class` の違反を validate の結果から除く（`crates/bomsmith-validate`）。宣言の無い参照は `urn:bomsmith:pack:core:ReferencedElementDefined` で報告する。pyshacl とはこの点だけ結果が異なる。


## B19 SHA1 の無いファイルの SPDX 2.3 への書き出し（要レビュー）

**問題**：SPDX 2.3 の 8.4 は、ファイルの `checksums` に SHA1 を必須（1..1）とする。SPDX 3・CycloneDX のファイルは SHA256 だけのことが多い（Yocto の SPDX 3、Linux の `make sbom`）。SHA1 は元のデータから作れない。spdx-tools はこれを誤りとする（既存ツールとの突き合わせ、`docs/testing.md`）。

**選択肢**：(a) ファイルのまま書き、SPDX 2.3 の規則に合わないことを受け入れる（bomsmith の validate は警告 `spdx2/file-checksum` を出す）。(b) チェックサムの無いファイルと同じく、目的 `FILE` のパッケージとして書く（規則には合うが、Yocto・カーネルでは数千のファイルがパッケージになり、部品の一覧として読むツールでは数え過ぎになる）。

**暫定案**：(a)。構造を保つほうが実用上の害が小さいと判断した（推測：SCA はファイルを部品として数えないため）。利用者の判断を待つ。

## B20 SPDX 2.3 の `OPERATING_SYSTEM` と `OPERATING-SYSTEM`

**問題**：SPDX 2.3 の本文（7.24 Primary Package Purpose）は `OPERATING-SYSTEM`、同じ版の JSON Schema（タグ `v2.3`）は `OPERATING_SYSTEM` と書く。正誤版 2.3.1（タグ `v2.3.1`）で Schema が `OPERATING-SYSTEM` に直された（2026-11-02 に spdx-spec のタグで確認）。bomsmith が同梱するのは 2.3 の Schema。

**決定**（2026-11-02、利用者の判断「本文、実際に流通している形式に合わせる」）：書き出しは `OPERATING-SYSTEM`。本文・2.3.1 の Schema のほか、tools-golang（Syft・Trivy が使う）の読み書きと spdx-tools（Python）の tag-value がこの綴り（spdx-tools の JSON は `OPERATING_SYSTEM`）。読み込みはどちらも受け付ける（大文字小文字・`-`/`_` を区別しない）。同梱の 2.3 の Schema での検査も、読み込んだ Schema の列挙に `OPERATING-SYSTEM` を足してどちらも受け付ける（ファイルは書き換えない。`crates/bomsmith-fmt-spdx2/src/schema.rs`）。なお Trivy は OS を目的ではなく SPDXID の接頭辞 `SPDXRef-OperatingSystem` で判定するので、どちらの綴りでも OS として扱われない（`docs/notes/scanners.md` §8）。

## B21 SPDX 3 への変換で文書の根を `software_Sbom` にするか

**問題**：sbom-cve-check（Yocto 用の CVE 照合ツール）は、`SpdxDocument` の `rootElement` がちょうど1つの `software_Sbom` でないと読まない（Yocto の SPDX 3 の形）。bomsmith は SPDX 2.3 から変換すると文書の根を `documentDescribes` の要素にし、CycloneDX から変換すると文書と別に `software_Sbom` を作るが、文書の根は部品のままにする。SPDX 3.0 の仕様（Annex「Differences from previous editions」）は、SPDX 2 の文書を `software_Sbom` にすることを求めていない。

**決定**（2026-11-02、利用者の判断「sbom-cve-check に合わせる」）：SPDX 2.3・CycloneDX から SPDX 3 にするとき、文書の `rootElement` を `software_Sbom` 1つにし、その Sbom の `rootElement` を今までの根（`documentDescribes`・`metadata.component`）にする（Yocto と同じ形）。Sbom の IRI は SPDX 2 からは `<名前空間>sbom`（SPDX 2 の識別子と重ならない）、CycloneDX からは `<名前空間>SPDXRef-Sbom`。SPDX 2.3・CycloneDX に書き戻すときは Sbom の根を使い、文書の根の Sbom は要素のロスにしない。merge は入力の Sbom を1つにまとめるので、出力も同じ形になる。

確認（2026-11-02）：sbom-cve-check は bomsmith の SPDX 3（SPDX 2.2・2.3 tag-value・CycloneDX から）を読めるようになった。ただし照合するのは目的が `install`・`specification` のパッケージ（Yocto の形）だけなので、Yocto 以外の SBOM では結果が0行になる。

## B22 musl の静的バイナリでの配布

**決定**（2026-11-03、利用者の判断「musl は一旦要件から外す」）：spec §12 の配布から musl の静的バイナリを外し、利用者の指示に基づいて spec.md の該当行を直した。リリースは GitHub Actions の `ubuntu-22.04` でビルドした glibc のバイナリ（`x86_64-unknown-linux-gnu`）、コンテナイメージは `rust:1-bookworm` でビルドして `gcr.io/distroless/cc-debian12` に置く。CI の musl のビルドは外した。

## B23 OpenVEX を spec §2 の形式に加えるか

**問題**：利用者の指示「VEX 系の機能は充実させたい」（2026-11-03）を受けて、OpenVEX 0.2.0 の読み書きを加えた（ADR 0007）。spec §2 は初期リリースの形式を SPDX 2.3・SPDX 3.0.1・CycloneDX 1.6 以降に限っている。OpenVEX は対象外の一覧にも無い。

**暫定案**：実装は加え、spec.md は書き換えない。承認されたら §2 の形式の表に「OpenVEX 0.2.0、JSON、VEX の文だけ（SBOM ではない）」を足す。

**決定**（2026-11-04、利用者の指示「OpenVEX と CSAF を spec §2 の対応形式の表に加えてよい」）：spec §2 の形式の表と §3 の crate の図に加えた。spec.md の変更は 11-04 に一度行ったが、そのコミットが作業環境の入れ替えで失われたため、2026-12-02 に利用者の了承を得て作り直した。

## B24 CSAF 2.0 を spec §2 の形式に加えるか、その対応表（対応表は要レビュー）

**問題**：利用者の指示「VEX 系の機能は充実させたい」（2026-11-03）を受けて、CSAF 2.0 の読み込み（どのカテゴリでも製品の状態を VEX にする）と VEX プロファイルの書き出しを加えた（ADR 0008）。spec §2 の形式の表に無い。対応表（`docs/mapping/spdx3-csaf.md`）には、action statement から対処のカテゴリが分からないときに `mitigation` とする、製品の木の枝を供給者・製品名・版の3段に組み直す、といった判断が含まれる。

**暫定案**：実装は加え、spec.md は書き換えない。承認されたら §2 の表に「CSAF 2.0、JSON、製品の状態（書き出しは VEX プロファイル。SBOM ではない）」を足す。OASIS の JSON Schema は同梱しない（ADR 0008）。

**決定**（2026-11-04、B23 と同じ利用者の指示）：spec §2 の形式の表と §3 の crate の図に加えた（2026-12-02 に作り直し。B23 と同じ事情）。対応表（`docs/mapping/spdx3-csaf.md`）と、JSON Schema を同梱しないことは、引き続き要レビュー。

## B25 型を持たない文書外の要素への関係を SPDX 2.3 にどう書くか

**問題**：SPDX 3 の入力で、関係の端が型を持たない要素（文書の外にあり、`import` の `ExternalMap` も無いもの）だと、SPDX 2.3 の書き出しは `SPDXRef-<IRI のハッシュ>` を参照先にして関係を書く。その識別子の要素は書かれないので、参照先の無い関係になる（`docs/mapping/spdx2-spdx3.md` §10.2 の I3 に反する）。ロス `spdx3-to-spdx2/element-id` は宣言される。2026-12-02、W1 の草案作りの中で見つけた。再現する入力（`tests/data` には無い）：

```json
{"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
 {"type": "CreationInfo", "@id": "_:ci", "specVersion": "3.0.1", "created": "2026-12-02T00:00:00Z", "createdBy": ["https://e.org/o"]},
 {"type": "Organization", "spdxId": "https://e.org/o", "creationInfo": "_:ci", "name": "O"},
 {"type": "SpdxDocument", "spdxId": "https://e.org/d#SPDXRef-DOCUMENT", "creationInfo": "_:ci", "name": "d", "rootElement": ["https://e.org/d#SPDXRef-p"], "element": ["https://e.org/d#SPDXRef-p", "https://e.org/d#SPDXRef-r"]},
 {"type": "software_Package", "spdxId": "https://e.org/d#SPDXRef-p", "creationInfo": "_:ci", "name": "p", "software_packageVersion": "1"},
 {"type": "Relationship", "spdxId": "https://e.org/d#SPDXRef-r", "creationInfo": "_:ci", "from": "https://e.org/d#SPDXRef-p", "relationshipType": "dependsOn", "to": ["https://other.example/x#pkg-x"]}
]}
```

出力の関係は `SPDXRef-p DEPENDS_ON SPDXRef-166e3fdbd610daf5` で、`SPDXRef-166e3fdbd610daf5` の要素は無い。

**選択肢**：(a) 端が書けない関係（§10.1 の D10）と同じに扱い、関係を書かずにロス `unsupported-element` にする。(b) 端を `NOASSERTION` にして関係を残し、ロスに元の IRI を書く（`relatedSpdxElement` の側だけで使える。起点の側なら (a)）。(c) 外部文書を合成して `DocumentRef-` で参照する（6.6 はチェックサムを必須とするが、元のデータに無いので作れない）。

**決定**（2026-12-02、利用者の判断「B25 は今すぐ直す。0.1 の不具合として暫定案で」）：(a)。型を持たない端は、`NONE`・`NOASSERTION`・他の文書の要素（`import` の `ExternalMap` か、その名前空間の下の `SPDXRef-`）のときだけ書く。それ以外は D10 と同じく関係を書かず、ロス `spdx3-to-spdx2/unsupported-element` にする（関係の情報は注釈に残る）。実装は `from_hub.rs` の `Builder::resolvable`、テストは `crates/bomsmith-fmt-spdx2/tests/spdx2.rs` の `untyped_end_of_no_document_is_a_loss`。
