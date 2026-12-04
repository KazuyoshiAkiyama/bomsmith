# P1 第1段：要素レベルの対応

- 計画と定理の文面のドラフト：Claude Docs「bomsmith 再設計の叩き台（Lean 形式モデル）」の「P1 第1段：要素レベルの対応（計画）」と「P1 第1段：定理の文面のドラフト（レビュー待ち）」（https://claude.ai/artifact/ECYjqf87tXuvCXrYp768qP）
- 作業項目：E0 対応表を Lean のデータに、E1 SPDX 2.3 の要素モデルと JSON、E2 CycloneDX 1.6 のモデル、E3 2.3 → 3、E4 3 → 2.3 の要素レベル化、E5 SPDX 3 ↔ CycloneDX、E6 定理の文面のレビュー、E7 証明、E8 要素レベルの差分テスト、E9 曖昧さの台帳

## 1. 決定（2026-12-03）

| # | 内容 |
| --- | --- |
| 1 | I5（SPDXID が重ならない）：ハッシュの ID が衝突したときだけ、決まった規則で接尾辞を付ける。衝突しない限り 0.1 と同じ出力。重ならないことは構成から証明する |
| 2 | T3（2.3 → 3 → 2.3 の往復）の等しさ：配列の順序と重複を無視した等しさ |
| 3 | PATCH_APPLIED：2.3 → 3 で宣言したロス（`spdx2-to-spdx3/relationship-type`）とする。対応表 §6 に記録した |
| 4 | チェックサムのアルゴリズムの表：0.1 の `maps.rs` の `HASHES` をそのまま対応表 §5 に加える（17行。§3 の注） |

## 2. E0 の進み具合

| 表 | 対応表の節 | Lean | 証明した事実 | 0.1 との照合 |
| --- | --- | --- | --- | --- |
| 関係の種類（45行） | §6 | `Mapping/Relationship.lean` | `Rel2.toSpdx3_inj`（区別できないのは PATCH_FOR と PATCH_APPLIED だけ）、`Rel2.ofSpdx3_toSpdx3`（読み戻すと元の種類。PATCH_APPLIED だけ PATCH_FOR になる）、`Rel2.ofSpdx3_toSpdx3_of_not_loss`（宣言したロスの無い種類はすべて元に戻る） | 45行一致 |
| `primaryPackagePurpose`（12行） | §3 | `Mapping/Enums.lean` | `Purpose2.ofSpdx3_toSpdx3`（すべて元に戻る） | 12行一致 |
| 外部参照の種類（13行） | §4 | 同上 | `RefTarget.toType2_ofType2`（既知の種類はすべて、区分とともに元に戻る） | 13行一致 |
| ファイルの種類（11行） | §5 | 同上 | `FileType2.ofSpdx3_toSpdx3`（すべて元に戻る） | 11行一致 |
| チェックサムのアルゴリズム（17行） | §5 | 同上 | `Hash2.ofSpdx3_toSpdx3`（すべて元に戻る）、`Hash2.ofSpdx3_eq_none`（2.3 に無いのは `sha3_224`・`crystalsDilithium`・`crystalsKyber`・`falcon`・`other` の5つだけ） | 17行一致 |

- SPDX 3 の側は、生成した語彙の型（`Model.V`、`gen-lean` が公式のモデルから作る）の値しか書けない。公式の語彙に無い値を書くと型の誤りになる。生成した型の値の IRI の一覧が公式の語彙と一致することは `all_iri`（`rfl`）で確かめている。
- 0.1 との照合：`(cd formal && lake exe oracle tables) > lean.tsv` と `python3 -I scripts/compare_tables.py lean.tsv <0.1>/crates/bomsmith-fmt-spdx2/src/maps.rs`。98行すべて一致。比べ方の検査として、1行の値を変えると不一致になることも確かめた。0.1 の対応するテストは `relationships_round_trip`（`tests/regression/TESTS.tsv` の62行目）。

## 3. E0 で分かったこと（2026-12-03 にどちらも決定済み。§1 の3・4）

1. **PATCH_APPLIED は往復しない**：対応表（と SPDX「Using SPDX」の移行の表）は PATCH_FOR と PATCH_APPLIED をどちらも `patchedBy`（`from` と `to` を入れ替え）にする。SPDX 3 の側で区別できないため、読み戻すと PATCH_FOR になる（0.1 も同じ）。このままでは T3 が PATCH_APPLIED を含む文書で成り立たない。案：(a) 2.3 → 3 で PATCH_APPLIED にロス（`spdx2-to-spdx3/relationship-type`。annotate なら元の種類を注釈に残す）を宣言し、T3 はロスを除いた等しさで成り立たせる、(b) T3 の前提 `WellFormed2` から PATCH_APPLIED を除く。推奨は (a)（情報が落ちることを利用者に見せられ、定理も弱めずに済む）。**決定：(a)**。
2. **ハッシュのアルゴリズムの表が対応表に無い**：`checksums` の `algorithm`（SPDX 2.3 の `SHA1` など）と SPDX 3 の `HashAlgorithm`（`sha1` など）の対応は、0.1 の `maps.rs` の `HASHES` にだけあり、`docs/mapping/spdx2-spdx3.md` に無い。E0 の原則（表に無い規則は書けない）に従い、対応表に表を加える案を出した。**決定：0.1 の表をそのまま加える**。なお、報告では「19行」としたが、0.1 の `HASHES` は17行（SPDX 2.3 の 7.10 の17のアルゴリズムすべて）で、加えたのも17行。数え間違いだった。

## 4. E1：SPDX 2.3 の要素モデルと JSON

- モデル：`formal/Bomsmith/Spdx2/Json.lean`。SPDX 2.3 の JSON の直列化をそのまま持つ（文書、パッケージ、ファイル、スニペット、関係、注釈、外部参照、抽出したライセンスなど。項目は 0.1 の `model.rs` と同じ）。列挙とライセンス式は書かれた文字列のまま持ち、解釈は対応（`Mapping/`）が行う。モデルの知らない項目は、0.1 と同じく読み込みで無視する。
- JSON の値：`formal/Bomsmith/Json/Value.lean`。オブジェクトを連想リストで持つ自前の値（`JV`）。テキストとの変換は `Lean.Json` を通し、検証しない境界とする（P0 の N-Triples の読み込みと同じ扱い）。
- 定理：`Doc.read_write`（`Doc.read d.write = .ok d`。書いた値を読むと同じ文書に戻る。前提は無い）。**文面は 2026-12-03 に利用者が承認し、証明した**（標準の公理だけ、`leanchecker --fresh` も通る）。
- 証明の形：`formal/Bomsmith/Proofs/Spdx2Json.lean` は `scripts/gen_json_lemmas.py` が `Spdx2/Json.lean` の `fields`・`readObj` から生成する（CI で生成し直して差分を検査）。キーごとに「書いたオブジェクトでキーを引くと、そのキーの部分を引くのと同じ」「そのキーを読むと元の値」の補題を作り、構造ごとの定理はそれで書き換えるだけにした。1つの `simp` で構造全体を扱うと、`Package`（28項目）と `Doc` でカーネルが時間とメモリを使い果たした（ビルドが 7GB で落ちた）。原因は、読み込みの関数全体をカーネルに展開形と比べさせたこと（`show` や `bind_ok` での書き換え）で、キーの検索まで評価させていた。今の形はこのファイル単独で16秒・640MB。
- 実データでの確認：`lake exe oracle spdx2-json FILE…`。公式の例（spdx-examples の SPDX 2.2・2.3 の18件）と 0.1 の試験の入力3件の計21件で、読んで書いて読み直すと同じ文書になった（値のまま、テキストを経由しても）。無視した項目は無かった（空の `externalDocumentRefs` が書き出しで省かれるだけ）。

## 5. E1：tag-value の読み書き

- 実装：`formal/Bomsmith/Spdx2/TagValue.lean`。JSON と同じ文書のモデル（`Spdx2.Json.Doc`）に読み、そこから書く。0.1 の `read_tv.rs`・`write.rs` の振る舞いを写した。
- 2層：
  - 字句の層：ファイルは `Tag: value` の行の並び（`Line`）。改行や前後の空白を含む値は `<text>…</text>` で書く（`renderLines`・`lexLines`）。
  - 文書の層：要素は最初のタグ（`PackageName`・`FileName`・`SnippetSPDXID`・`LicenseID`・`Annotator`・`Reviewer`・`Relationship`）で始まり、次の要素の始まりで終わる（`toLines`・`ofLines`）。
- テキストを行に分けるところ（`readText`・`writeText`。LF での分割）は検証しない境界にした。JSON での `Lean.Json` と同じ扱い。
- tag-value は JSON のモデルのすべては持てない。そこで2つを定義した。
  - `tvNorm d`：`d` を書いて読んだときに tag-value が持つもの。`documentDescribes` と `hasFiles` は関係になる（tag-value に項目が無い）。ファイルは書いた順（どのパッケージにも含まれないもの、次に各パッケージのもの）。パッケージの後に書いたファイルごとに `CONTAINS` の関係が加わる（2.3 の 5.2.3）。
  - `tvOk d`：往復が正確になる条件（判定できる）。1行に並べて書く項目（関係の両端と種類、チェックサム、外部参照、他の文書の参照など）が空白を含まない語であること、要素の SPDXID が重ならないこと（注釈は SPDXREF で相手を指す）、`<text>` で書く値が `</text>` を含まないこと、スニペットの範囲がバイトか行のどちらかで参照先がスニペットのファイルであること、`Reviewer` があること、など。
- 定理（文面は **2026-12-05 に利用者が承認**。`tvNorm`・`tvOk` の定義を含む。**2026-12-05 に証明済み**）：`readLines_writeLines`（`tvOk d = true → readLines (writeLines d) = (tvNorm d, [])`。警告も出ない）。`formal/Bomsmith/Proofs/TagValue/RoundTrip.lean`。承認された文面と定義（`Spdx2/TagValue.lean`）は変えていない。公理は `propext`・`Classical.choice`・`Quot.sound` だけ（`lake test`、`leanchecker --fresh`）。
- 証明の構成（`formal/Bomsmith/Proofs/TagValue/`、約2,700行）：
  - `Chars.lean`・`Lex.lean`：字句の層。`lexLines_renderLines`（書いた行を読むと、警告なしで元の `Line` の並びに戻る）。
  - `Fields.lean`：1行に並べて書く値（チェックサム、関係、外部参照、範囲、検証コードなど）が読み戻せること。
  - `Reads.lean`・`Blocks.lean`：行番号に依らない「読む」の関係と、要素1つ分の行（パッケージ、ファイル、スニペット、ライセンス、注釈、レビュー、関係、ヘッダ）を読んだ後の状態。
  - `Doc.lean`：`toLines d` は「ヘッダ＋要素の並び」であること、要素の並びを読んだ後の状態（各リストと、パッケージの後のファイルの組）。
  - `Finish.lean`：`finish` が注釈を相手の要素に配ること。SPDXID が重ならなければ、各要素には自分の注釈だけが戻る。
  - `RoundTrip.lean`：書くタグがすべて字句の層で読めること、`tvOk` から各条件を取り出すこと、全体の組み立て。
- 証明で分かったこと：`tvOk` の条件はすべて証明のどこかで使った（余分な条件は無い）。文面と定義に直すところは無かった。
- 証明の前の確認：
  - 実データ：公式の tag-value の例12件と、JSON の21件（計33件）で `tvOk` が成り立ち、往復が `tvNorm` と一致した（`oracle spdx2-tv`）。
  - 乱数の試験：`oracle spdx2-tv-fuzz`。構文に効く文字（空白、改行、`:`、`<text>`、`</text>`、`#`、`(`、`,` など）を混ぜた文書100万件のうち `tvOk` を満たした 181,046件で、反例は0件。条件を1つ緩める（SPDXID に空白を許す）と反例が出ることも確かめた（20万件で1,552件）。CI でも2万件を回す。
  - 0.1 との差分テスト：`BOMSMITH_01=<0.1> python3 -I scripts/tv_difftest.py <oracle> <作業ディレクトリ> FILE…`。0.1 に2つのファイルを SPDX 2.3 JSON に変換させ、結果のテキストを比べる。読み込み（tag-value と、Lean がそれを読んで書いた JSON）は12件すべて一致。0.1 が書いた tag-value の読み込みは21件すべて一致。書き出し（JSON と、Lean がそれを書いた tag-value）は21件のうち20件が一致し、残る1件は下の違い3（CR）だけが原因。

### 0.1 との違い（意図したもの）

| # | 違い | 理由 |
| --- | --- | --- |
| 1 | `Reviewer`・`ReviewDate`・`ReviewComment` と `FileDependency` を書く（0.1 は読むが書かない） | 書いて読むと元に戻るようにするため |
| 2 | `hasFiles`（SPDX 2.2 の JSON の項目）を `CONTAINS` の関係として書く | tag-value に項目が無い。落とさずに関係にする |
| 3 | `<text>` の中の行末の CR を値の一部として残す（0.1 は行末の CR を落とす） | CRLF を含む値（公式の例 `appbomination.spdx.json` の `extractedText`）が往復で変わらないようにするため。`<text>` の外の CR は空白として除く |
| 4 | 複数行の `<text>` の1行目の末尾の空白を残す（0.1 は落とす。0.1 で確かめた） | 0.1 の誤り（1行目を `<text>` ごと前後で刈り込んでいる） |
| 5 | 空白は ASCII の空白・タブ・CR・LF（0.1 は Unicode の空白） | 2.3 の仕様に定義が無い。全角の空白などを値の一部として残す |
| 6 | 値が `<text>` で始まるときも `<text>` で包む（0.1 は包まず、読み戻すと変わる） | 往復のため |
| 7 | `PackageVerificationCode` の除外ファイルの並びは、末尾の `)` を1つだけ除く（0.1 はすべて除く） | `)` で終わるファイル名を読めるようにするため |
| 8 | チェックサムの形でない `PackageChecksum`・`FileChecksum` に警告を出す（0.1 は黙って無視） | 黙って落とさない |
| 9 | `SPDXREF` がこの文書のどの要素も指さない注釈は、警告を出して読まない | モデルに置き場所が無い。0.1 の扱いは未確認（判断待ち Q3） |

### 残っていること

- `ArtifactOfProjectName` などのタグと JSON の `artifactOfs`：0.1 は読んでロス（`spdx2-to-spdx3/deprecated-field`）にする。Lean のモデルにはまだ項目が無く、tag-value では「知らないタグ」の警告、JSON では無視になる。E3 でロスを宣言できるように、モデルに項目を加える。
- 速さ：定義はリストで書いた仕様で、`ownerOf`（ファイルがどのパッケージの後に来るか）はファイル×パッケージ×関係の回数だけ比べる。大きな文書では遅い。速い版と、同じ結果になることの証明は第4段で行う。

## 6. 2.3 → 3 の変換の型と、定理の文面のドラフト（2026-12-05 に承認）

`formal/Drafts/Stage1.lean`（ビルドの対象の外。`lake env lean Drafts/Stage1.lean` で型を検査）。

### 決めた型

- `toSpdx3 : Doc → Out3`。`Out3` は三つ組のグラフと、宣言したロスの並び。ロスは返すだけで、annotate・drop・fail のポリシーは後の層で当てる。
- ロスの場所 `Loc`：文書の項目、要素（SPDXID で指す）の項目、関係（識別子が無いので関係そのもの）。
- 変換の形：`toSpdx3 d` は、文書の項目（`items d`）ごとに対応表の規則（`rule d i`）を当てた結果の和に、どの項目のものでもない構造の三つ組（`structural d`。要素の型と IRI、`CreationInfo`、Sbom と既定の根）を足したもの。`items` は JSON の書き出しから作るので、`Doc.read_write` により文書のすべてを覆う。

### 定理の文面

| # | 名前 | 内容 | 備考 |
| --- | --- | --- | --- |
| T1 | `toSpdx3_sound` | 出力の三つ組はすべて、構造の三つ組か、ある項目に規則を当てた結果 | `toSpdx3` の形から成り立つ（ドラフトの中で証明済み）。三つ組から項目をたどれることが用途 |
| T2 | `toSpdx3_complete` | 規則の結果は出力に入る。どの項目も黙って落とさない：三つ組を出すか、ロスを宣言するか、「情報を持たない項目」（`NoInformation`。1つずつ理由を付けて列挙）に当たる | 中身は最後の部分 |
| T3 | `roundtrip_2_3_2` | `WellFormed2 d` なら、2.3 → 3 → 2.3 の結果は `norm23 d` と等しく（配列の順序と重複を無視）、戻りではロスが出ない | **当初の案から変えた**（下） |
| T3 | `norm23_losses` | `norm23` が保たない項目には、その場所にロスが宣言されている（か、情報を持たない項目） | T3 と合わせて「戻らないものは宣言されている」 |
| T4 | `toSpdx2_valid` | どんな SPDX 3 の入力でも、書いた SPDX 2.3 の文書は I1〜I5・I7 を満たす | I4 のチェックサムは Q4 |
| T6 | `toSpdx2_respects_equiv` | 結果は三つ組の順序に依らない | ハッシュの ID の衝突時の接尾辞も、順序に依らない規則にする必要がある |

- **T3 を変えた理由**：当初は「元の文書から宣言したロスを除いたものと等しい」としていた。実際には、ロスは「項目が消える」だけではない。`downloadLocation: NONE` は `NOASSERTION` になって戻り、`PATCH_APPLIED` は `PATCH_FOR` になり、`filesAnalyzed` は戻りで計算し直される（対応表 §8）。そこで、往復で文書がどうなるかを SPDX 2.3 の側だけで書いた関数 `norm23` を置き、「結果は `norm23 d` と等しい」「`norm23` が変えた所にはロスがある」の2つに分けた。tag-value の `tvNorm` と同じ形。弱めてはいない（等しさの相手がはっきりした）。
- まだ中身の無い定義（`structural`・`rule`・`NoInformation`・`norm23`・`KnownValues`・`toSpdx2`）は、E3・E4 で中身を書いた時点で、もう一度レビューに出す。

### 判断が要る点（2026-12-05 決定：Q1〜Q5 すべて推奨どおり）

T1〜T4・T6 の文面も同日に承認された。中身の無い定義（`structural`・`rule`・`NoInformation`・`norm23`・`KnownValues`・`toSpdx2`）は、E3・E4 で中身を書いた時点でもう一度レビューに出す。

| # | 点 | 案 | 推奨（＝決定） |
| --- | --- | --- | --- |
| Q1 | T1・T2 の形 | (a) 変換を「項目ごとの規則の和」として定義する（T1 は定義から成り立ち、T2 は「黙って落とさない」が中身）、(b) 対応表を関係として別に書き、関数がそれを満たすことを証明する（同じ対応を2回書くことになる） | (a) |
| Q2 | T3 の形 | `norm23` を使う上の形でよいか | よい（上の理由） |
| Q3 | tag-value の、相手のいない注釈 | (a) 警告を出して読まない、(b) 文書の注釈として読む、(c) 読み込みの誤りにする | (a) |
| Q4 | 他の文書のチェックサムが入力に無いとき（2.3 の 6.6 は必須。0.1 はチェックサム無しで書く） | (a) 参照は書き、ロス（か警告）を宣言する。T4 の I4 のチェックサムは「入力にあれば」の条件付きにする、(b) その `externalDocumentRefs` を書かず、そこへの関係をロスにする（T4 は無条件になるが、失うものが増える） | (a)。手元のコーパスでは、`ExternalMap` を持つ6件の18個すべてがチェックサムを持ち、この場合は起きていない（AGL と Yocto の例は `ExternalMap` 自体を持たない）。頻度は分からないため、推奨の根拠は「参照を落とすと関係の意味が変わるが、チェックサムの欠けは宣言できる」という考えだけ |
| Q5 | tag-value のテキストを行に分ける部分 | (a) 検証しない境界のままにする、(b) これも証明の範囲に入れる | (a)（`Lean.Json` と同じ扱い。分けた後の字句と文書の層は証明する） |
