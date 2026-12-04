# 作業記録（Claude 用）

新しいセッションは最初にこのファイルを読み、「次にやること」から再開する。設計の方針と P0 の作業項目は Claude Docs「bomsmith 再設計の叩き台（Lean 形式モデル）」（https://claude.ai/artifact/ECYjqf87tXuvCXrYp768qP）。

## 前提

- 利用者の指示（2026-12-03）：P0 を W0 → W2 → W3 → W5 → W5b → W4・W6 → W7 → W9 の順で進める。判断が要る分岐は選択肢として報告に残し、進められる部分は先に進める。
- 成果物はバンドルで利用者の手元のリポジトリに取り込む（GitHub には上げていない）。
- コミットの末尾：`Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>`（2026-12-03 のモデルの切り替えより後。それより前は Opus 5.5）と `Claude-Session: https://claude.ai/code/session_01VBWQgM46AgtqooFwEu6zhD`。

## 環境メモ

- Lean は elan で入れる（`~/.elan/bin`）。版は `formal/lean-toolchain`（v4.36.0）、Batteries は v4.36.0（`lake-manifest.json` で固定）。
- `leanchecker` は既定の方式だとこの環境で落ちる（終了コード 139）。`--fresh` なら通る（約4分。Lean 本体の宣言も検査し直すため）。

## 進捗

| 日付 | 内容 |
| --- | --- |
| 2026-12-05 | P1 E1：tag-value の往復 `readLines_writeLines` を証明した（`formal/Bomsmith/Proofs/TagValue/`、8ファイル・約2,700行。構成は `docs/p1/stage1.md` §5）。承認された文面と定義は変えていない。`Drafts/TagValue.lean` は削除し、CI の検査からも外した。`lake build --wfail`・`lake test`（公理の検査に追加）・`leanchecker --fresh`・乱数の試験2万件が通る。`tvOk` の条件はすべて証明で使った |
| 2026-12-05 | 利用者の承認：Q1〜Q5 は推奨どおり（T1・T2 は「項目ごとの規則の和」の定義、T3 は `norm23` の形、相手のいない注釈は警告して読まない、他の文書のチェックサムが無いときは参照を書いてロスを宣言し I4 のその部分は条件付き、テキストを行に分ける部分は検証しない境界）。T1〜T4・T6 の文面と、`readLines_writeLines` の文面（`tvNorm`・`tvOk` を含む）も承認 |
| 2026-12-03 | P1 第1段：2.3 → 3 の変換の型を決め、T1〜T4・T6 の文面のドラフトを `formal/Drafts/Stage1.lean` に置いた（レビュー待ち。`docs/p1/stage1.md` §6）。変換は「項目ごとの規則の和＋構造の三つ組」、T3 は `norm23`（往復で文書がどうなるかを 2.3 の側だけで書いた関数）との等しさに変えた。判断待ち Q1〜Q5 |
| 2026-12-03 | P1 E1：tag-value の読み書き（`Spdx2/TagValue.lean`）。字句の層（`Tag: value` の行、`<text>`）と文書の層。`tvNorm`（tag-value が持てる形）と `tvOk`（往復が正確になる条件）を定義し、文面 `readLines_writeLines` を `formal/Drafts/TagValue.lean` に置いた（レビュー待ち）。実データ33件、乱数の文書100万件（`tvOk` は 181,046件）で反例なし。0.1 との差分テスト（`scripts/tv_difftest.py`）は、読み込み12件・0.1 が書いた tag-value の読み込み21件が一致、書き出しは21件のうち20件が一致（残りは CR の扱いの意図した違い）。0.1 との違いは `docs/p1/stage1.md` §5 |
| 2026-12-03 | P1 開始。利用者の決定：SHACL-SPARQL は (b)＋(c) で断片の形式化を目標にし、仕様は 0.1 から引き継いだパックの制約（公式のモデルは SPARQL を使わないため読み替え）。P1 の順序は 要素レベルの対応 → SHACL の意味論 → JSON-LD の読み込みの検証 → `decode` の性能。VALUES の1件はパックを FILTER IN に書き換える。I5 は衝突時だけ接尾辞、T3 は順序と重複を無視した等しさ |
| 2026-12-03 | P1 I1：SPARQL の棚卸し（`docs/p1/sparql-inventory.md`）。rdflib と spargebra で独立に数え、33件すべてで一致（CI の `sparql-inventory`）。公式のモデルは SPARQL 0件。付録 A に反する VALUES の1件を書き換えた（同 §7）。EXISTS の置換の既知の問題のうち、残るのは外側の変数が空白ノードのときだけ |
| 2026-12-03 | P1 E1：`Doc.read_write` の文面を利用者が承認し、証明した（`Proofs/Spdx2Json.lean`、`scripts/gen_json_lemmas.py` で生成）。標準の公理だけ、`leanchecker --fresh` も通る。カーネルが大きな構造で時間切れになる問題は、キーごとの補題と書き換えだけの証明にして解消した（`docs/p1/stage1.md` §4） |
| 2026-12-03 | P1 E1：SPDX 2.3 の要素モデルと JSON の読み書き（`Spdx2/Json.lean`、`Json/Value.lean`）。定理の文面 `Doc.read_write` を `formal/Drafts/Spdx2Json.lean` に置いた（ビルドの対象の外、レビュー待ち）。`oracle spdx2-json` で公式の例など21件が読み書きで元に戻ることを確かめた |
| 2026-12-03 | 利用者の決定：PATCH_APPLIED は 2.3 → 3 で宣言したロス（`spdx2-to-spdx3/relationship-type`）。チェックサムのアルゴリズムの表（0.1 の `HASHES`、17行。報告の「19行」は誤り）を対応表 §5 に加えた。Lean にも `Rel2.lossOnRead`・`Hash2` を入れ、0.1 と98行一致 |
| 2026-12-03 | P1 E0：対応表の列挙の表（関係45行、目的12行、外部参照13行、ファイルの種類11行）を Lean のデータにした（`Mapping/`）。生成器が語彙ごとの型（`Model.V`）を作るようにし、SPDX 3 の側は公式の語彙の値しか書けない。0.1 の `maps.rs` と81行すべて一致。PATCH_APPLIED が往復しないこと、ハッシュの表が対応表に無いことが分かった（`docs/p1/stage1.md` §3、判断待ち） |
| 2026-12-03 | 利用者の決定：W5b の定理の文面を現状で承認（`≈` は同じ三つ組を持つこと、I6 の要素の部分も現状のまま）。代役の Sbom は Lean の扱いに揃えてロスにしない（D11 に記録。差分テストの model-violations の1件は 0.1 との意図した違い） |
| 2026-12-03 | 利用者の決定（G0 の判定）：実装の検証方式は A（全部 Lean）。Claude Docs の決定事項と `docs/p0/g0-report.md` §5 に記録した |
| 2026-12-03 | W9・W8：Lean で SPDX 3 の JSON-LD を読む最小の処理（`Spdx3/JsonLd.lean`、`oracle read-jsonld`）。AGL Vimba の 84MB で 1.35〜1.45秒・429MB、0.1（release）は 0.8〜1.2秒・160〜179MB、三つ組は同じ 944,863。G0 報告は `docs/p0/g0-report.md`（推奨は A、判断待ちの項目あり）。0.1 の `query --format nt` は派生の辺（`urn:bomsmith:rel:…`）を含むので、差分テストではこれを除いた |
| 2026-12-03 | W7：`BOMSMITH_01=<0.1 の bomsmith> cargo run -p xtask -- diff-test`。SPDX 3 の入力（spdx-examples の25件、回帰の入力7件）を、0.1 で N-Triples と SPDX 2.3 にし、Lean の `oracle project` と文書単位の要約（名前空間、describes、externalDocumentRefs、要素の数、要素のロス）を比べる。0.1 の出力で I1・I4・I5・I7 も検査する。結果（`tests/difftest/last-report.txt`）：32件のうち一致20件、違い12件、失敗0件。0.1 の出力の I1・I4・I5・I7 の違反は0件。差分テストで Lean 側の誤りを2つ見つけて直した（D2 の「最も多い接頭辞」を省いていた、D6 で namespaceMap の名前空間を `#` 付きで比べていた）。残る違いは3種類：(1) AI・Dataset・ExpandedLicensing のクラスはこの P0 の範囲（Core・Software・SimpleLicensing）の外なので Lean ではロスになる（5件）、(2) 0.1 は `hasDistributionArtifact` のファイルを `packageFileName` にまとめるので要素の数が違う（要素単位の対応で、文書単位の外。6件）、(3) 代役の Sbom（SpdxDocument の無い入力）を 0.1 はロスにし、Lean はロスにしない（判断が要る。1件） |
| 2026-12-03 | W6：I2・I3・I6 を証明した（`Proofs/Project.lean`、`project_sound`）。鍵の補題は `ref_resolves`（射影が作る参照はすべて文書の中で解決する）。標準の公理だけ（`lake test`）、`leanchecker --fresh` も通る。行数：証明 223 行（W4 の 34 を含む）、モデル 429 行（RDF・ノード・SPDX 2.3 の文書・射影）で、証明とモデルの比は約 0.5:1（Cedar は約 3.4:1）。I6 の要素の部分は、ロスを作る定義に沿うのでほぼ定義から従う |
| 2026-12-03 | W5・W5b：SPDX 2.3 の文書単位のモデル（`Spdx2/Document.lean`、参照は構造を持つ `Ref`）と射影 `project`（`Spdx2/Project.lean`、D1〜D11）。定理の文面（I2・I3・I6 と `project_sound`）を `sorry` 付きで先にコミットした（24c04e4）。文面は利用者のレビュー待ち |
| 2026-12-03 | W3・W4：RDF のグラフ（リスト、同じ三つ組を持つことで同値）、主語ごとのノードへの `decode`（部分関数）と `encode`（全域）、`decode g = some m → encode m ≈ g` の証明（`Proofs/RoundTrip.lean`）。N-Triples の読み込み（検証しない境界）。spdx-examples の SPDX 3 の例25件をすべて decode できた（G0 の条件2）。0.1 の `query --format nt` で N-Triples にした |
| 2026-12-03 | W2：`cargo run -p xtask -- gen-lean` が `spec-sources/spdx-model.ttl` から `formal/Bomsmith/Generated/Model.lean` を作る（Core・Software・SimpleLicensing の34クラス、14の語彙、77のプロパティ、クラスごとの SHACL のプロパティ・シェイプ）。先頭に入力の SHA-256 と生成器の版。モデルが使う SHACL の構成（path・class・datatype・minCount・maxCount・nodeKind・in・pattern・message・not の2つの形）以外に出会うと失敗する。カーネルで確かめる事実：全クラスの列挙、IRI からクラスへの逆引き（`Model/Facts.lean`）。公理の検査が `sorry` と `decide +native` を拒むことも確かめた |
| 2026-12-03 | W0：リポジトリを作り、`formal/`（Lean 4.36.0、Batteries だけに依存）、主要な定理の公理を検査する `#assert_standard_axioms`（`lake test`）、CI（`lake build --wfail`、`lake test`、`leanchecker --fresh`、生成物の差分）、`scripts/check.sh` を置いた。0.1（`49ddfcd`）から試験と機能仕様を写した（`docs/inherited/README.md`） |

## 次にやること

1. E3：`structural`・`rule`・`NoInformation`・`norm23`・`KnownValues` の中身（対応表 §1〜§7）。モデルに `artifactOfs` を加える。0.1 との要素レベルの差分テスト（E8）と一緒に進める。
2. E4：`toSpdx2`（P0 の `project` を要素レベルに広げ、JSON のモデルに書く）。ハッシュの ID の衝突時の接尾辞は、三つ組の順序に依らない規則にする（T6）。
3. 第2段の準備：断片の意味論の定義（I2）、空白ノードの置換の扱い（I3）。
