# SPARQL の使用状況の棚卸し（P1 第2段の準備、I1・I3）

- 日付：2026-12-03
- 対象：`spec-sources/packs/` の Turtle（0.1 から引き継いだパック）と `spec-sources/spdx-model.ttl`（SPDX 3.0.1）
- 作り方：`python3 -I scripts/sparql_inventory.py --markdown`（rdflib 7.6.0）。同じ特徴を spargebra 0.4.8 でも数え（`cargo run -p xtask -- sparql-features`）、`--compare` で突き合わせた。**33件すべてで一致**（不一致 0件）。比べ方の検査として、片方の数を1つ変えると不一致として検出されることも確かめた。
- 参照した仕様：
  - SHACL 1.0（W3C 勧告 2017-07-20）、https://www.w3.org/TR/2017/REC-shacl-20170720/ 。§5（SPARQL に基づく制約）、§6（制約コンポーネント）、付録 A（事前の束縛）
  - SPARQL 1.1 Query Language（W3C 勧告 2013-03-21）、https://www.w3.org/TR/2013/REC-sparql11-query-20130321/ 。§18（代数）、§18.6（EXISTS の評価）

## 1. 結論

1. **公式のモデル（`spdx-model.ttl` 3.0.1）は SPARQL を1つも使わない**。シェイプは SHACL Core だけ。SPARQL の制約は、引き継いだパックの中にだけある。
2. パックの問い合わせは33件（SELECT 28件、ASK 5件）。内訳は、`sh:sparql` の制約 27件、制約コンポーネントの検査器 6件（ASK の `sh:validator` 5件、SELECT の `sh:propertyValidator` 1件）。
3. 使う代数の演算は少ない：BGP、Filter、Join、Union、Extend（BIND）、Project、Distinct、EXISTS・NOT EXISTS（書き換えの前は Values が1件あった）。**OPTIONAL（LeftJoin）、MINUS、集約、部分問い合わせ、SERVICE、GRAPH、ORDER BY・LIMIT は無い**。
4. **付録 A に反するのは1件だった**：`cisa-vex.ttl` の `DocumentHasStatement` が、`$this` を事前に束縛される問い合わせの中で `VALUES` を使っていた。付録 A は、事前の束縛を使う問い合わせに `VALUES` を禁じ、違反する形状グラフでは処理系が失敗を報告しなければならない（MUST）としている。**2026-12-03 の決定でパックを書き換えた**（§7）。今は33件すべてが付録 A に適合する。
5. **EXISTS の評価の問題になる形は、ほぼ無い**（§4）。本体に BIND・VALUES・UNION を含む EXISTS は、外側と事前に束縛された変数しか共有しない。外側の変数を共有する19件は、本体が BGP と FILTER だけ。ただし、外側の変数が空白ノードに束縛されたときの置換（§4 の問題3）は残る。

## 2. 全体の数

| 区分 | 内容 |
| --- | --- |
| 演算（出現回数） | BGP 69、Filter 50、Extend 35、Project 33、NOT EXISTS 29、Union 20、Join 4、EXISTS 4、Distinct 2（§7 の書き換えの前は Filter 49、Join 5、Values 1） |
| 組み込みの関数（使う問い合わせの数） | STR 18、ISLITERAL 6、REGEX 4、STRAFTER 3、IF 3、STRSTARTS 2、CONTAINS 1、IRI 1、STRDT 1、ISIRI 1 |
| 演算子（同） | `!` 16、`&&` 15、`IN` 6、`=` 4、`||` 4、`>` 2（`!=` と `NOT IN` は `!` と `=`・`IN` に分けて数えた。spargebra の表現に合わせるため） |
| ホストの関数（同） | `purl.valid` 2、`cpe.valid` 2、`hash.digits` 2、`hash.valid` 2、`license.valid` 1、`license.problem` 1、`license.within` 1、`semver.valid` 1、`set.contains` 1（パックの集合の参照。`bsi/pack.toml` の `[host]`） |
| プロパティパス（同） | 系列 `/` 5、選択 `|` 2、`$PATH` 1。逆向き・閉包（`*`・`+`・`?`）・否定は無い |
| 事前の束縛（同） | `$this` 28、`$value` 5、`$PATH` 1、パラメータ（`$purl`・`$cpe`・`$licenseExpression`×2・`$semver`・`$licensesWithin`） |

- 系列のパスは、SPARQL 1.1 §18.2.2.4 の変換で三つ組のパターンの結合になる（閉包の中を除く）。spargebra はこの変換の後の代数を返すため、系列は rdflib の構文の側でだけ数えた。閉包の中の系列は無い。
- `$PATH` は SHACL 1.0 §6.3 により、述語の位置でパスの SPARQL 構文に置き換える。棚卸しでは仮の IRI に置き換えて解析した。

## 3. 第2段で Lean に定義する断片（I2 の案）

棚卸しから、意味論を定義する範囲は次で足りる。

- 代数：BGP（パスは IRI と選択、系列は BGP に変換）、Join、Filter、Union、Extend、Project、Distinct、ASK、EXISTS・NOT EXISTS。
- 式：変数、IRI、リテラル、`!`、`&&`、`||`、`=`、`>`、`IN`、IF、および上の10個の組み込みの関数。エラーの扱い（SPARQL 1.1 §17.2 の3値の論理）を含める。
- ホストの関数9個：証明付きの組み込みの関数として定義する（I5）。`set.contains` はパックの設定の集合の参照で、他の8個は構文の検査。
- VALUES は要らない（§7 の書き換えで無くなった）。REGEX は正規表現の意味論が要る（XPath 関数の正規表現。§17.4.3.14）。使われる正規表現は固定の文字列4種類なので、まずそれらに限って定義する案を検討する。

## 4. EXISTS と事前の束縛（I3）

- SHACL 1.0 付録 A は、事前の束縛を置換ではなく、BGP・パス・`Graph(変数, …)` の出現ごとに「事前の束縛を1行だけ持つ表との結合」に書き換えることで定義する。このため `$this` が空白ノードでも、空白ノードが変数のように振る舞う問題は起きない。
- 一方、EXISTS の本体は SPARQL 1.1 §18.6 の置換（`substitute`）で評価する。この定義には知られた問題がある（P. F. Patel-Schneider による整理：https://lists.w3.org/Archives/Public/public-sparql-exists/2016Jul/0014.html ）。
  1. 本体が部分問い合わせや VALUES だけのとき、評価が定義されない
  2. 外側の BIND の変数を、本体の部分問い合わせの射影に置換してしまう
  3. 外側の変数が空白ノードに束縛されると、置換された空白ノードが本体の BGP の中で変数のように振る舞う
  4. 本体に MINUS があると、置換で定義域が交わらなくなり、結果が変わる
  5. BIND と部分問い合わせで、外側と結び付かない変数が置換される
- パックの EXISTS の本体33件の内訳：

| 外側と共有する変数（事前の束縛を除く） | 本体の演算 | 件数 |
| --- | --- | --- |
| 無し | BGP だけ、または FILTER・UNION・JOIN・EXTEND を含む | 13 |
| 無し | VALUES を含む（`DocumentHasStatement`。§7 で FILTER に書き換えた） | 1 |
| `?value` | BGP だけ | 10 |
| `?value` | BGP と FILTER | 2 |
| `?target` | BGP だけ | 6 |
| `?product` | BGP だけ | 1 |

- 問題1・2・4・5 は、部分問い合わせ・VALUES・BIND・MINUS が要る。共有する変数のある本体には、これらが無い。問題1 は VALUES の1件にだけ関係する（ただし本体は VALUES だけではないため、該当しない見込み。推測：本体は VALUES と BGP の結合であり、問題1 の「VALUES だけ」に当たらない）。
- **問題3 は残る**：`?value`・`?target`・`?product` が空白ノードに束縛されると、置換で本体の BGP の空白ノードになり、任意の項に一致しうる。SPDX 3 の JSON-LD では `CreationInfo` などが空白ノードになるため、起こりうる（推測：対象の19件の変数が空白ノードに束縛されるかは、問い合わせごとの確認が要る）。第2段では、Lean の定義で置換した空白ノードを定数として扱う案を検討し、実装（0.1 が使う oxigraph）の振る舞いとの差を確かめる。決着しなければ SPDX 3 ではなく SHACL・SPARQL の曖昧さとして台帳に記録する。

## 5. 決定（2026-12-03）

1. **仕様の読み替え**：P1 の決定1の「公式の SHACL-SPARQL 制約」は実在しないため、仕様として扱うのは「0.1 から引き継いだパックの SHACL-SPARQL 制約」とする（利用者が承認。Claude Docs の決定事項も直した）。
2. **VALUES の1件**：パックの問い合わせを `FILTER (?c IN (…))` に書き換える（§7）。

## 6. 問い合わせごとの一覧

列の意味：演算は代数の演算と出現回数（`×n`）、関数は組み込みの関数とホストの関数（`fn:`）、パスはプロパティパスの演算子、事前の束縛は問い合わせが使う事前に束縛された変数、付録 A は付録 A の制限への適合。表は `python3 -I scripts/sparql_inventory.py --markdown` の出力（演算子の列は省いた）。

| ファイル | 持ち主 | 役割 | 形 | 演算 | 関数 | パス | 事前の束縛 | 付録 A |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| bsi/shapes/bsi.ttl | urn:bomsmith:pack:bsi-tr-03183-2:Hash | constraint | SELECT | bgp, filter×2, not-exists, project | STR, STRAFTER, fn:set.contains | — | $this | 適合 |
| bsi/shapes/bsi.ttl | urn:bomsmith:pack:bsi-tr-03183-2:ArchiveProperty | constraint | SELECT | bgp×2, filter, not-exists, project, union |  | alt, seq | $this | 適合 |
| bsi/shapes/bsi.ttl | urn:bomsmith:pack:bsi-tr-03183-2:StructuredProperty | constraint | SELECT | bgp, filter, not-exists, project |  | seq | $this | 適合 |
| bsi/shapes/bsi.ttl | urn:bomsmith:pack:bsi-tr-03183-2:SbomCreator | constraint | SELECT | bgp×3, filter, join, not-exists, project, union |  | seq | $this | 適合 |
| bsi/shapes/bsi.ttl | urn:bomsmith:pack:bsi-tr-03183-2:DependenciesWithCompleteness | constraint | SELECT | bgp, filter, not-exists, project |  | — | $this | 適合 |
| bsi/shapes/bsi.ttl | urn:bomsmith:pack:bsi-tr-03183-2:ExecutableProperty | constraint | SELECT | bgp×2, filter, not-exists, project, union |  | alt, seq | $this | 適合 |
| bsi/shapes/bsi.ttl | urn:bomsmith:pack:bsi-tr-03183-2:Filename | constraint | SELECT | bgp×2, filter×2, not-exists, project, union |  | seq | $this | 適合 |
| cisa-vex/shapes/cisa-vex.ttl | urn:bomsmith:pack:cisa-vex:Supplier | constraint | SELECT | bgp×3, filter, not-exists×2, project |  | — | $this | 適合 |
| cisa-vex/shapes/cisa-vex.ttl | urn:bomsmith:pack:cisa-vex:DocumentHasStatement | constraint | SELECT | bgp, filter×2, not-exists, project |  | — | $this | 適合 |
| cisa/shapes/cisa.ttl | urn:bomsmith:pack:cisa:SbomGenerationContext | constraint | SELECT | bgp, filter, not-exists, project |  | — | $this | 適合 |
| cisa/shapes/cisa.ttl | urn:bomsmith:pack:cisa:ComponentDependencyRelationship | constraint | SELECT | bgp×2, filter×2, not-exists, project, union |  | — | $this | 適合 |
| core/shapes/core.ttl | urn:bomsmith:pack:core:LitePackage | constraint | SELECT | bgp×20, exists×2, extend×9, filter×11, join, not-exists×8, project, union×8 |  | — | $this | 適合 |
| core/shapes/core.ttl | urn:bomsmith:pack:core:CustomIdToUri | constraint | SELECT | bgp×10, exists×2, extend×7, filter×4, join, not-exists×4, project, union×3 | CONTAINS, IRI, REGEX, STR | — | $this | 適合 |
| core/shapes/core.ttl | urn:bomsmith:pack:core:CollectionWithoutDocuments | constraint | SELECT | bgp×2, project, union |  | — | $this | 適合 |
| core/shapes/core.ttl | urn:bomsmith:pack:core:ExternalIdentifierPurlSyntax | constraint | SELECT | bgp, extend, filter, project | STR, fn:purl.valid | — | $this | 適合 |
| core/shapes/core.ttl | urn:bomsmith:pack:core:DeclaredInExternalMap | constraint | SELECT | bgp, extend×3, filter, join, not-exists, project, union×2 | STR, STRDT | — | $this | 適合 |
| core/shapes/core.ttl | urn:bomsmith:pack:core:LiteSbom | constraint | SELECT | bgp×2, filter, not-exists, project |  | — | $this | 適合 |
| core/shapes/core.ttl | urn:bomsmith:pack:core:ExternalIdentifierEmail | constraint | SELECT | bgp, extend, filter, project | REGEX, STR | — | $this | 適合 |
| core/shapes/core.ttl | urn:bomsmith:pack:core:LiteDocument | constraint | SELECT | bgp×2, filter, not-exists, project |  | — | $this | 適合 |
| core/shapes/core.ttl | urn:bomsmith:pack:core:ContentIdentifierFormat | constraint | SELECT | bgp, extend×3, filter, project | IF, REGEX, STR | — | $this | 適合 |
| core/shapes/core.ttl | urn:bomsmith:pack:core:LiteAgent | constraint | SELECT | bgp×2, distinct, filter, not-exists, project | ISIRI, STR, STRSTARTS | — | $this | 適合 |
| core/shapes/core.ttl | urn:bomsmith:pack:core:HashValueLengthImport | constraint | SELECT | bgp, extend×3, filter, project | STR, STRAFTER, fn:hash.digits, fn:hash.valid | — | $this | 適合 |
| core/shapes/core.ttl | urn:bomsmith:pack:core:LiteSpecVersion | constraint | SELECT | bgp, distinct, filter, project | STR, STRSTARTS | — | $this | 適合 |
| core/shapes/core.ttl | urn:bomsmith:pack:core:ExternalIdentifierCpeSyntax | constraint | SELECT | bgp, extend, filter, project | STR, fn:cpe.valid | — | $this | 適合 |
| core/shapes/core.ttl | urn:bomsmith:pack:core:ExternalIdentifierFormat | constraint | SELECT | bgp, extend×3, filter, project | IF, REGEX, STR | — | $this | 適合 |
| core/shapes/core.ttl | urn:bomsmith:pack:core:HashValueLength | constraint | SELECT | bgp, extend×3, filter, project | STR, STRAFTER, fn:hash.digits, fn:hash.valid | — | $this | 適合 |
| lib/components.ttl | bsm:SemverConstraintComponent | validator | ASK | filter, project | ISLITERAL, STR, fn:semver.valid | — | $semver, $value | 適合 |
| lib/components.ttl | bsm:LicenseExpressionConstraintComponent | validator | ASK | filter, project | ISLITERAL, STR, fn:license.valid | — | $licenseExpression, $value | 適合 |
| lib/components.ttl | bsm:PurlConstraintComponent | validator | ASK | filter, project | ISLITERAL, STR, fn:purl.valid | — | $purl, $value | 適合 |
| lib/components.ttl | bsm:LicenseExpressionConstraintComponent | property-validator | SELECT | bgp, extend, filter, project | IF, ISLITERAL, STR, fn:license.problem | $PATH | $PATH, $licenseExpression, $this | 適合 |
| lib/components.ttl | bsm:LicensesWithinConstraintComponent | validator | ASK | filter, project | ISLITERAL, STR, fn:license.within | — | $licensesWithin, $value | 適合 |
| lib/components.ttl | bsm:CpeConstraintComponent | validator | ASK | filter, project | ISLITERAL, STR, fn:cpe.valid | — | $cpe, $value | 適合 |
| ntia/shapes/ntia.ttl | urn:bomsmith:pack:ntia:DependencyRelationship | constraint | SELECT | bgp×2, filter×2, not-exists, project, union |  | — | $this | 適合 |

## 7. パックの書き換えの記録

| 日付 | ファイル | シェイプ | 変更 | 理由 |
| --- | --- | --- | --- | --- |
| 2026-12-03 | `spec-sources/packs/cisa-vex/shapes/cisa-vex.ttl` | `DocumentHasStatement` | `NOT EXISTS` の本体の `VALUES ?c { 4つのクラス } ?s a ?c .` を `?s a ?c . FILTER (?c IN (4つのクラス))` にした | SHACL 1.0 付録 A は、事前の束縛を使う問い合わせに VALUES を禁じる。利用者の決定（§5） |

- 意味が変わらないことの確認：VALUES と BGP の結合は、BGP の解のうち `?c` が4つのどれかであるものだけを残す。`IN` は IRI どうしを RDF の項の等しさで比べる（SPARQL 1.1 §17.4.1.9）ので、同じ解を残す。rdflib の SPARQL の評価で、VEX の4クラス・他の2クラスの組み合わせ（0〜2個、22通りのグラフ）について、書き換えの前後で結果が一致することも確かめた。
- 0.1 のパック（`bomsmith-0.1` の `packs/`）は凍結しており、書き換えていない。差分テストで 0.1 と比べるときは、この1件の問い合わせの形が違う（結果は同じ）。
