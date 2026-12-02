# 作業記録（Claude 用）

新しいセッションは最初にこのファイルを読み、「次にやること」から再開する。設計の方針と P0 の作業項目は Claude Docs「bomsmith 再設計の叩き台（Lean 形式モデル）」（https://claude.ai/artifact/ECYjqf87tXuvCXrYp768qP）。

## 前提

- 利用者の指示（2026-12-03）：P0 を W0 → W2 → W3 → W5 → W5b → W4・W6 → W7 → W9 の順で進める。判断が要る分岐は選択肢として報告に残し、進められる部分は先に進める。
- 成果物はバンドルで利用者の手元のリポジトリに取り込む（GitHub には上げていない）。
- コミットの末尾：`Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` と `Claude-Session: https://claude.ai/code/session_01VBWQgM46AgtqooFwEu6zhD`。

## 環境メモ

- Lean は elan で入れる（`~/.elan/bin`）。版は `formal/lean-toolchain`（v4.36.0）、Batteries は v4.36.0（`lake-manifest.json` で固定）。
- `leanchecker` は既定の方式だとこの環境で落ちる（終了コード 139）。`--fresh` なら通る（約2分。Lean 本体の宣言も検査し直すため）。

## 進捗

| 日付 | 内容 |
| --- | --- |
| 2026-12-03 | W2：`cargo run -p xtask -- gen-lean` が `spec-sources/spdx-model.ttl` から `formal/Bomsmith/Generated/Model.lean` を作る（Core・Software・SimpleLicensing の34クラス、14の語彙、77のプロパティ、クラスごとの SHACL のプロパティ・シェイプ）。先頭に入力の SHA-256 と生成器の版。モデルが使う SHACL の構成（path・class・datatype・minCount・maxCount・nodeKind・in・pattern・message・not の2つの形）以外に出会うと失敗する。カーネルで確かめる事実：全クラスの列挙、IRI からクラスへの逆引き（`Model/Facts.lean`）。公理の検査が `sorry` と `decide +native` を拒むことも確かめた |
| 2026-12-03 | W0：リポジトリを作り、`formal/`（Lean 4.36.0、Batteries だけに依存）、主要な定理の公理を検査する `#assert_standard_axioms`（`lake test`）、CI（`lake build --wfail`、`lake test`、`leanchecker --fresh`、生成物の差分）、`scripts/check.sh` を置いた。0.1（`49ddfcd`）から試験と機能仕様を写した（`docs/inherited/README.md`） |

## 次にやること

1. W3：グラフ層（N-Quads の読み込み、正規形）と decode・encode。
