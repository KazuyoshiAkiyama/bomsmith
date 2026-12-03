# 0.1 から引き継いだもの

bomsmith 0.1（凍結。将来 GitHub に上げるときは `bomsmith-0.1` としてアーカイブ）のコミット `49ddfcd710b56c5804c5d77314ff4168816d1f75` から、試験と機能仕様を写した。コードとインターフェース（CLI、設定、パックの形式、ポリシーとレポートのファイル形式）は引き継がない。

| ここ | 0.1 での場所 | 中身 |
| --- | --- | --- |
| `docs/spec.md` | `docs/spec.md` | 要件（版 0.2、2026-11-04 の追記を含む）。インターフェースを決めている節は新しい設計で書き直す |
| `docs/mapping/` | `docs/mapping/` | 形式間の対応表。`spdx2-spdx3.md` §10 は文書単位の対応（D1〜D11）と不変条件（I1〜I7） |
| `docs/open-questions.md` | `docs/open-questions.md` | B1〜B25 の未決事項と決定 |
| `docs/inherited/notes/` | `docs/notes/` | 実データ（Yocto、AGL、Zephyr、Linux、AOSP など）で見つけたデータの問題と、ツールの振る舞いの記録 |
| `docs/inherited/testing.md` | `docs/testing.md` | 0.1 の試験の方法と結果 |
| `spec-sources/spdx-model.ttl`・`spdx-context.jsonld` | `crates/bomsmith-model/data/` | SPDX 3.0.1 の公式モデルと JSON-LD コンテキスト（0.1 に同梱していたもの） |
| `spec-sources/packs/` | `packs/` | 適合性のルールパック（SHACL）。規則の中身を機能仕様として引き継ぐ。`pack.toml` の形式は引き継がない。引き継いだ後の書き換えは `docs/p1/sparql-inventory.md` §7 に記録する |
| `tests/regression/files/` | `tests/data/`、`crates/*/tests/data/` | 回帰の入力ファイル |
| `tests/regression/inline/` | テストのコードに埋め込まれた入力 | 0.1 のテストの中の文字列から抜き出した入力（`INDEX.tsv` に元の場所）。`format!` で組み立てる入力は含まれない |
| `tests/regression/TESTS.tsv` | 各 crate のテスト | 0.1 のテストの一覧（182件、説明のコメント付き）。機能仕様を抜き出すときの索引 |
| `tests/regression/sources.toml` | `xtask` | 取得して使う外部の入力（公式の例、W3C の試験、AGL の実データ、合成の入力） |

0.1 の ADR は引き継いでいない。仕様の水準の決定（SHACL で規則を書く、ハブを RDF グラフにする）は Doc の決定事項にある。
