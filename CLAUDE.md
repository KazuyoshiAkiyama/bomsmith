# CLAUDE.md

このリポジトリは bomsmith の新しい実装である。SPDX 3 の読み込み、形式間の変換、SHACL による適合性チェックを、Lean 4 で正しさを証明しながら実装する。設計の方針と P0 の作業項目は Claude Docs「bomsmith 再設計の叩き台（Lean 形式モデル）」（https://claude.ai/artifact/ECYjqf87tXuvCXrYp768qP）にある。

作業を始める前に読むもの：

0. `docs/worklog.md` — 作業記録（直近の状態と次にやること）
1. `docs/spec.md` — 0.1 から引き継いだ要件（インターフェースの部分は新しい設計で書き直す）
2. `docs/mapping/` — 形式間の対応表と不変条件（`spdx2-spdx3.md` §10）
3. `docs/open-questions.md` — 0.1 からの未決事項と決定
4. `docs/ambiguities.md` — 仕様の曖昧さの台帳

## 絶対に守ること

- 仕様書（`docs/spec.md`）を勝手に書き換えない。欠けや矛盾は `docs/open-questions.md` に書く。
- 機能は、その正しさの証明と一緒に入れる。証明をやめて差分テストだけにはしない。
- Lean で `sorry` の残る定理を「完成」と呼ばない。完成したモジュールは `lake build --wfail` で通す。
- `native_decide`・`decide +native`・独自の `axiom` は使わない。主要な定理は `#print axioms` で `propext`・`Classical.choice`・`Quot.sound` だけであることを確かめる（`lake test`）。
- 定理の文面、仕様（対応表）、公理は、利用者の承認なしに変えない。証明が通らないときに文面を弱めない。
- Lean で証明できない箇所は SPDX 3 の曖昧さとして `docs/ambiguities.md` に記録し、解釈は証明できる側に寄せる。記録の前に、こちらの定義や文面の誤りでないことを確かめる。
- SPDX・CycloneDX・SHACL の仕様は原典を参照し、URL と版を残す。標準の原文をリポジトリに転載しない。
- Rust のライブラリのコードで `unwrap`・`expect`・`panic!` を使わない。`unsafe` は禁止。

## コマンド

```sh
cd formal && lake build --wfail && lake test && lake env leanchecker --fresh Bomsmith
cargo run -p xtask -- gen-lean      # 生成物を作り直す（差分が出たら CI で失敗）
```

## 言語

- 文書（`docs/`）は日本語。コード・コメント・コミットメッセージは英語。
