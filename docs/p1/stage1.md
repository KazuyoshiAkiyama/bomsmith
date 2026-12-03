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
