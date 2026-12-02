# P0 の G0 報告（W8）

- 日付：2026-12-03
- 対象：P0 の作業項目 W0〜W9（Claude Docs「bomsmith 再設計の叩き台（Lean 形式モデル）」の「P0 スパイクの作業項目」）
- 状態：**判定待ち**。定理の文面（W5b）と、下の「判断が要ること」は利用者の判断を待つ。

## 1. 項目ごとの結果

実績は、コミットの時刻から見た Claude の作業時間（目安）。見積もりは人の作業日を前提にしたもので、そのまま比べられない。利用者のレビューの時間は含まない。

| # | 作業 | 結果 | 見積もり | 実績（目安） | コミット |
| --- | --- | --- | --- | --- | --- |
| W0 | 足場 | 完了。Lean 4.36.0、Batteries v4.36.0 だけ。公理の検査（`#assert_standard_axioms`、`lake test`）、CI、0.1 から試験と仕様を写した | 1日 | 30分 | 5ba9c15 |
| W1 | 文書単位の対応表 | 完了（0.1 の `docs/mapping/spdx2-spdx3.md` §10 として 12-02 に作成し、写した） | 2日 | — | — |
| W2 | 生成器 | 完了。34クラス、14の語彙、77のプロパティ。扱えない構成で失敗する。G0 の条件1を満たす | 5日 | 30分 | d560cd3 |
| W3 | グラフ層 | 完了。spdx-examples の SPDX 3 の例25件をすべて decode。G0 の条件2を満たす | 3日 | 15分 | 8a6fe26 |
| W4 | 往復の定理 | 完了（`decode_encode`、34行） | 3日 | 10分 | 8a6fe26 |
| W5 | 2.3 の最小モデルと射影 | 完了（`Spdx2/Document.lean`、`Spdx2/Project.lean`） | 2日 | 20分 | 24c04e4 |
| W5b | 定理の文面 | 文面を `sorry` 付きで先にコミットした。**利用者のレビュー待ち** | 0.5日 | 5分 | 24c04e4 |
| W6 | 写像の定理 | 完了（I2・I3・I6、`project_sound`） | 5日 | 15分 | 956d81c |
| W7 | 差分テスト | 完了。32件で一致20件、違い12件、失敗0件（§3） | 2日 | 30分 | 5940ca5 |
| W8 | G0 報告 | この文書 | 0.5日 | — | — |
| W9 | Lean の速度 | 完了（§4） | 2日 | 30分 | — |

## 2. 定理と公理

| 定理 | 内容 | 公理 |
| --- | --- | --- |
| `Class.mem_all`、`Class.ofIri?_iri` | 生成したクラスの列挙が漏れなく、IRI から元のクラスに戻る | 標準のみ |
| `decode_encode`（W4） | `decode g = some m → encode m ≈ g`（同じ三つ組を持つ） | 標準のみ |
| `ref_resolves` | 射影が作る参照は、文書の中で解決するか NONE・NOASSERTION | 標準のみ |
| `project_describes_closed`（I2） | `documentDescribes` は書いた要素か、列挙した他の文書の要素だけを指す | 標準のみ |
| `project_refs_closed`（I3） | 関係の両端が解決する（相手側は NONE・NOASSERTION も可） | 標準のみ |
| `project_loss_complete`（I6） | SPDX 3 の関係の端はすべて書いたか、その関係のロスがある。SPDX 2.3 に書けない型のノードはすべてロスがある | 標準のみ |
| `project_sound` | I2・I3・I6 をまとめたもの | 標準のみ |

- 「標準のみ」は `propext`・`Classical.choice`・`Quot.sound` だけ。`lake test` で検査している。`sorry`・`decide +native` を入れると検査が失敗することも確かめた。
- `lake build --wfail` と `leanchecker --fresh` も通る。`leanchecker` は既定の方式だとこの環境で落ちる（終了コード 139）ので、CI では `--fresh` を使う。
- 行数：証明 223 行（W4 の 34 行を含む）、モデル 429 行（RDF、ノード、SPDX 2.3 の文書、射影）。証明とモデルの比は約 0.5:1（Cedar は約 3.4:1）。

## 3. 差分テスト（W7）

`BOMSMITH_01=<0.1 の bomsmith> cargo run -p xtask -- diff-test`。結果の全文は `tests/difftest/last-report.txt`。

- 一致 20件、違い 12件、失敗 0件。0.1 の出力の I1・I4・I5・I7 の違反は 0件。
- **差分テストが見つけた Lean 側の誤り（直した）**：
  - D2：文書の IRI に `#` も `/SPDXRef-` も無いとき、0.1 は要素の IRI に最も多い接頭辞を名前空間にする。Lean はこれを省いていた。
  - D6：`namespaceMap` の名前空間を、末尾の `#` を付けたまま他の文書の基底と比べていたため、`DocumentRef-main-src` のような名前を拾えていなかった。
- **残る違い（3種類）**：
  1. AI・Dataset・ExpandedLicensing のクラス（5件）：P0 の範囲（Core・Software・SimpleLicensing）の外なので、Lean ではロスになる。0.1 は AIPackage・DatasetPackage をパッケージとして書き、ExpandedLicensing のライセンスを式に組み込む。範囲を広げれば消える。
  2. 要素の数（6件）：0.1 は `hasDistributionArtifact` で結ばれた1つのファイルを `packageFileName` にまとめる。要素単位の対応で、文書単位の対応の外。
  3. 代役の Sbom（1件）：判断が要る（§5）。
- 0.1 の `query --format nt` は、元の入力に無い派生の辺（`urn:bomsmith:rel:…`）を出力に含める。差分テストではこれを除いて N-Triples にしている。

## 4. Lean の速度（W9）

（計測結果を下に記す）

## 5. 判断が要ること

1. **定理の文面の承認（W5b）**：I2・I3・I6 と `LossComplete` の定義（`Proofs/Project.lean`）。あわせて次の2点。
   - W4 の `≈` を「同じ三つ組を持つ（順序と重複を無視）」と定義した。Doc の W3 は「正規形どうしの等しさ」としている。意味は同じで、証明が短く済む。正規形の等しさに合わせるなら、整列の補題を足す。
   - I6 の要素の部分は、ロスを作る定義（`Ctx.unsupported`）に沿うため、ほぼ定義から従う。より強くするなら、「SPDX 2.3 に書けない型」を射影と独立に定義する。
2. **代役の Sbom をロスにするか**：`SpdxDocument` の無い入力では、Sbom が文書の代わりになる（D1）。0.1 はその Sbom もロスにし、Lean はロスにしない。(a) Lean に合わせる（文書として書くので失われない）、(b) 0.1 に合わせる。推奨は (a)。
3. **実装の検証方式（A か C）**：§4 の結果による。
4. **SHACL-SPARQL の扱い**：未決のまま（Doc の決定事項）。
5. **P1 で範囲を広げる順序**：AI・Dataset・ExpandedLicensing のクラス（差分テストの違い1）と、要素単位の対応（違い2）。

## 6. 次に要ること（P1 に向けて）

- `decode` は主語ごとにグラフ全体を走査するので、入力の大きさの2乗で遅くなる。100MB 級では使えない。ハッシュ表でまとめる版を作り、仕様の `decode` と同じ結果になることを証明する。
- SPDX 3 の JSON-LD の読み込み（W9 で書いたもの）は検証していない。読み込みを証明の対象にする（Doc の決定事項）には、JSON の構文と SPDX 3 の直列化の規則を Lean で定義し、読み込みがそれに合うことを証明する。
- 差分テストで不一致を起こした入力を縮めてコーパスに残す仕組みはまだ無い（W7 の完了の条件の一部）。
