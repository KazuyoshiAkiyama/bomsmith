# P1 第1段：要素レベルの対応

- 計画と定理の文面のドラフト：Claude Docs「bomsmith 再設計の叩き台（Lean 形式モデル）」の「P1 第1段：要素レベルの対応（計画）」と「P1 第1段：定理の文面のドラフト（レビュー待ち）」（https://claude.ai/artifact/ECYjqf87tXuvCXrYp768qP）
- 作業項目：E0 対応表を Lean のデータに、E1 SPDX 2.3 の要素モデルと JSON、E2 CycloneDX 1.6 のモデル、E3 2.3 → 3、E4 3 → 2.3 の要素レベル化、E5 SPDX 3 ↔ CycloneDX、E6 定理の文面のレビュー、E7 証明、E8 要素レベルの差分テスト、E9 曖昧さの台帳

## 1. 決定（2026-12-03）

| # | 内容 |
| --- | --- |
| 1 | I5（SPDXID が重ならない）：ハッシュの ID が衝突したときだけ、決まった規則で接尾辞を付ける。衝突しない限り 0.1 と同じ出力。重ならないことは構成から証明する |
| 2 | T3（2.3 → 3 → 2.3 の往復）の等しさ：配列の順序と重複を無視した等しさ |

## 2. E0 の進み具合

| 表 | 対応表の節 | Lean | 証明した事実 | 0.1 との照合 |
| --- | --- | --- | --- | --- |
| 関係の種類（45行） | §6 | `Mapping/Relationship.lean` | `Rel2.toSpdx3_inj`（区別できないのは PATCH_FOR と PATCH_APPLIED だけ）、`Rel2.ofSpdx3_toSpdx3`（読み戻すと元の種類。PATCH_APPLIED だけ PATCH_FOR になる） | 45行一致 |
| `primaryPackagePurpose`（12行） | §3 | `Mapping/Enums.lean` | `Purpose2.ofSpdx3_toSpdx3`（すべて元に戻る） | 12行一致 |
| 外部参照の種類（13行） | §4 | 同上 | `RefTarget.toType2_ofType2`（既知の種類はすべて、区分とともに元に戻る） | 13行一致 |
| ファイルの種類（11行） | §5 | 同上 | `FileType2.ofSpdx3_toSpdx3`（すべて元に戻る） | 11行一致 |

- SPDX 3 の側は、生成した語彙の型（`Model.V`、`gen-lean` が公式のモデルから作る）の値しか書けない。公式の語彙に無い値を書くと型の誤りになる。生成した型の値の IRI の一覧が公式の語彙と一致することは `all_iri`（`rfl`）で確かめている。
- 0.1 との照合：`(cd formal && lake exe oracle tables) > lean.tsv` と `python3 -I scripts/compare_tables.py lean.tsv <0.1>/crates/bomsmith-fmt-spdx2/src/maps.rs`。81行すべて一致。比べ方の検査として、1行の値を変えると不一致になることも確かめた。0.1 の対応するテストは `relationships_round_trip`（`tests/regression/TESTS.tsv` の62行目）。

## 3. E0 で分かったこと（判断が要る）

1. **PATCH_APPLIED は往復しない**：対応表（と SPDX「Using SPDX」の移行の表）は PATCH_FOR と PATCH_APPLIED をどちらも `patchedBy`（`from` と `to` を入れ替え）にする。SPDX 3 の側で区別できないため、読み戻すと PATCH_FOR になる（0.1 も同じ）。このままでは T3 が PATCH_APPLIED を含む文書で成り立たない。案：(a) 2.3 → 3 で PATCH_APPLIED にロス（`spdx2-to-spdx3/relationship-type`。annotate なら元の種類を注釈に残す）を宣言し、T3 はロスを除いた等しさで成り立たせる、(b) T3 の前提 `WellFormed2` から PATCH_APPLIED を除く。推奨は (a)（情報が落ちることを利用者に見せられ、定理も弱めずに済む）。対応表の変更になるので承認が要る。
2. **ハッシュのアルゴリズムの表が対応表に無い**：`checksums` の `algorithm`（SPDX 2.3 の `SHA1` など）と SPDX 3 の `HashAlgorithm`（`sha1` など）の対応は、0.1 の `maps.rs` の `HASHES` にだけあり、`docs/mapping/spdx2-spdx3.md` に無い。E0 の原則（表に無い規則は書けない）に従い、対応表に表を加える案を出す（0.1 の19行をそのまま。承認が要る）。
