# merge が SBOM をまとめる方法

[English](../merging.md)

`bomsmith merge` は、複数の SBOM から1つの SPDX 3.0.1 の SBOM を作成する。この文書は、どのコンポーネントを同じものと判定するか、入力の値が異なる場合に出力がどの値になるか、関係をどのようにまとめるかを規定する。コマンドライン、ポリシーのファイル、報告は、[SBOM のマージ](usage.md#sbom-のマージ)にある。

## 同じコンポーネントの判定

`merge` は、コマンドラインの順に入力を読んで、それまでの結果に1つずつ加える。新しい入力のコンポーネントは、その結果にあるコンポーネントの1つとだけまとめる。

### 規則の順序

規則は次の順に適用する。ある規則で対応したコンポーネントは、次の規則の対象にならない。

| 規則 | 両方の入力で同じ値 | 対応しない例 |
| --- | --- | --- |
| 1 | Package URL とバージョン | `pkg:npm/log@1.0` と `pkg:npm/log@2.0` |
| 2 | SPDX 3 の IRI、名前、バージョン。バージョンが片方の入力にだけある場合も、同じとみなす。 | 1つの IRI に2つのバージョンがある。この場合、`merge` は2で終わる。 |
| 3 | ハッシュと名前 | MD5、MD4、SHA-1 のような弱いハッシュだけが同じ |
| 4 | 名前、バージョン、供給者 | 片方の入力に供給者がない、または供給者が不明である |

規則1は、`arch` などの修飾子を含む Package URL の全体を比較する。修飾子が異なるコンポーネントも、後の規則で対応することがある。

次の例では、どちらの入力にも、Package URL が同じ `openssl 3.0.11` がある。太い線の四角はルート要素である。破線の四角は、その文書にない要素を表す。

**入力1**

![入力1](../assets/figures/merge-components-first.svg)

1つ目の入力では、`shop 1.0` が `log 1.0` と `openssl 3.0.11` に依存する。

**入力2**

![入力2](../assets/figures/merge-components-second.svg)

2つ目の入力では、`admin 2.0` が `openssl 3.0.11` と `log 2.0` に依存する。

**出力**

![出力](../assets/figures/merge-components-output.svg)

出力には `openssl 3.0.11` が1つだけあって、両方の入力の関係を持つ。`log 1.0` と `log 2.0` は、2つのコンポーネントのまま残る。

バージョンのない名前だけでは、同じと判定しない。そのため、入力の情報が少ないコンポーネントを、`merge` が2回書くことがある。

### 1つの入力に複数ある同じパッケージ

1つの入力に、同じパッケージが複数あることもある。例えば、インストール先ごとに1つずつ書いた SBOM がこれにあたる。この場合は、もう一方の入力のコンポーネントと1つずつまとめる。`merge` は、1つの入力の中にあるコンポーネントを互いに統合しない。

### 入力の順序

入力は、`OLD NEW...` のように、古いものから新しいものの順に指定する。`merge` は、後の入力ほど新しいことを前提とする。順序は、次の点に影響する。

- 対応するコンポーネントが変わることがある。
- 2つの入力に同じ値がある場合は、古い入力の書き方で出力に書く。
- ポリシーの `use = "first"` は古い入力、`use = "last"` は新しい入力を表す。

`merge` は、順序が正しいかどうかを検査しない。この文書で新しい SBOM を使用すると定めた規則では、順序と異なる場合も、SBOM にある日付で決まる。日付で決まらない場合は、順序で決まる。2つのツールの SBOM のように同じ時期のものは、コンポーネントの情報が多いほうを先に指定する。

## 値のまとめ方

まとめたコンポーネントは、両方の入力の値を持つ。ハッシュのように複数の値を持てるフィールドでは、すべての値を出力に書く。ただし、分かっている値が別の入力にある場合、不明を表す値は書かない。値を1つしか持てないフィールドでは、`merge` が2つの値を比較する。

### 不明を表す値

不明を表す値は、SBOM の作成者がその値を述べていないことを示す。`merge` は、`NOASSERTION`、要素 `NoAssertionElement`、`ai_autonomyType` などのフィールドの値 `noAssertion` を、不明を表す値として扱う。`NONE` と `NoneElement` は、対象がないことを述べているので、分かっている値である。

### 値が1つのフィールドの扱い

| 入力1 | 入力2 | 出力 |
| --- | --- | --- |
| 値がある | 値がない、または不明を表す値 | その値 |
| 値がある | 同じ値 | その値 |
| 値がある | 同じ値で、情報が多い | 情報が多いほうの値 |
| 値がある | 異なる値 | 相違とみなす。ポリシーがなければ、出力を書かずに1で終わる。 |

SPDX 3では、ライセンスを関係で記述し、その関係は独自の作成者と日時を持つ。入力1のライセンスが `NOASSERTION` で、入力2にライセンスがある場合、出力は入力2の関係を持つ。そのため、ライセンスの作成者は変わらない。`merge` は、入力1の関係と、その関係への注釈や関係を削除する。この場合は、報告の `leftOut` に `annotation of a relationship` または `relationship of a relationship` が入る。

### 書き方だけが違う値

同じ値でも、ツールによって書き方が異なることがある。また、片方にだけ詳しい情報があることもある。規則によって対応したコンポーネントでは、`merge` は次の違いを相違とみなさない。

| フィールド | 入力1 | 入力2 | 出力 |
| --- | --- | --- | --- |
| `purl` の修飾子 | `pkg:deb/debian/a@1` | `pkg:deb/debian/a@1?arch=amd64` | 入力2 |
| `purl` のエポック | `pkg:deb/debian/a@1:2.5` | `pkg:deb/debian/a@2.5?epoch=1` | 入力1 |
| `purl` のディストリビューション | `distro=debian-12` | `distro=12` | 入力1 |
| `cyclonedx.licenses` の詳しい情報 | `{"id": "MIT"}` | `{"id": "MIT", "url": "https://opensource.org/licenses/MIT"}` | 入力2 |
| `cyclonedx.licenses` の並び順 | `GPL-2.0-only`、`MIT` | `MIT`、`GPL-2.0-only` | 入力1 |
| `supplier` | `Example` | `Organization: Example (info@example.org)` | 入力2 |

2つのライセンスのリストがそれぞれ相手にないフィールドを持つ場合は、相違とみなす。別の値を選ぶ場合は、そのフィールドの `resolve` 項目で指定する。

### 配布ファイルのチェックサム

パッケージは、`a-1.tgz` のような配布ファイルを、関係 `hasDistributionArtifact` で持つことがある。SPDX 2.3 の変換は、`packageFileName` とパッケージのチェックサムからこのファイルを作成する。2つの入力が、同じパッケージに同じ名前のファイルを持ち、チェックサムが異なる場合、`merge` は新しい SBOM のファイルを使用し、`warning:` の行を表示する。

日付には、ファイルの作成情報にある `created` を使用する。SPDX 2.3 では、文書の `created` である。この日付は SBOM を作成した日時であり、ファイルをビルドした日時ではない。そのため、警告は1件ずつ確認する必要がある。

| 入力1 | 入力2 | 出力 |
| --- | --- | --- |
| `a-1.tgz`、SHA-256 は `1111...`、作成は 2026-01-01 | `a-1.tgz`、SHA-256 は `2222...`、作成は 2026-03-01 | 入力2のファイル。警告を表示する |
| `a-1.tgz`、SHA-256 は `1111...`、作成は 2026-03-01 | `a-1.tgz`、SHA-256 は `2222...`、作成は 2026-01-01 | 入力1のファイル。警告を表示する |
| `a-1.tgz`、SHA-256 は `1111...`、作成は 2026-01-01 | `a-1.tgz`、SHA-256 は `2222...`、作成は 2026-01-01 | 入力2のファイルと、順序で決まったという警告 |
| `a-1.tgz`、SHA-256 は `1111...` | `a-1.whl`、SHA-256 は `2222...` | 両方のファイル |

入力が3つ以上ある場合は、そのファイルを持つ最も新しい SBOM で決まる。日付が同じ場合は、コマンドラインで後に書いた入力を新しいとみなす。日付がないか正しくない入力がある場合は、順序だけで決まる。

`merge` は、同じアルゴリズムのチェックサムだけを比較する。共通のアルゴリズムがない2つのファイルは、両方とも残る。1つの入力が、1つのパッケージに同じ名前のファイルを複数持つこともある。このようなファイルどうしは比較しない。

古いファイルは、ほかのチェックサム、ライセンス、スニペット、注釈とともに出力から除く。これらは、異なる内容についての記述だからである。ただし、2つ目のパッケージからの関係など、ほかの関係がそのファイルを参照している場合は残す。両方のファイルのチェックサムと日付は、報告の `replaced` にある。その `decidedBy` は、日付で決まった場合は `created`、順序で決まった場合は `order` である。`hashes` の `resolve` 項目がある場合は、日付より先にその項目で決まる。

この規則は、パッケージ自体のチェックサムには適用しない。パッケージ自体のチェックサムが異なる場合、`merge` は `hashes` の相違を報告する。

### サポート状況と AI の値

コンポーネントのサポート状況は、時間とともに変わる。そのため、次のフィールドの値が2つの入力で異なる場合も、新しい SBOM の値を使用し、`warning:` の行を表示する。

| SPDX 3 のフィールド | `merge` が比較する値 | ポリシーでの名前 |
| --- | --- | --- |
| `supportLevel` | `support` と `endOfSupport` のような値 | `supportLevel` |
| `ai_metric` | `accuracy` のような、1つのキーの値 | `metric` |
| `ai_hyperparameter` | `learningRate` のような、1つのキーの値 | `hyperparameter` |

日付には、コンポーネントの作成情報にある `created` を使用する。日付が同じ場合は、コマンドラインで後に書いた入力の値を使用する。日付がない入力がある場合も同じである。1つの入力が、`support` と `deployed` のように複数の値を持つこともある。その場合、出力の値は、このフィールドを持つ最も新しい入力の値と完全に一致する。`supportLevel` の `noAssertion` は、別の入力にサポート状況がある場合、値がないものとして扱う。

## 関係のまとめ方

出力は、すべての入力の関係を持つ。関係の両端は、まとめたコンポーネントに変わる。2つの入力に同じ内容の関係がある場合は、出力では1つになる。

1つの関係の両端が、同じコンポーネントにまとまることがある。例えば、入力2が、自分の `c 1` は入力1の `c 1` の子孫であると述べていて、両方の Package URL が同じ場合である。この場合、出力はこの関係を持たない。`warning:` の行がその関係を示し、報告の `joinedEnds` にリストがある。

その関係が持つほかの対象は残る。出力から除いた関係への注釈も出力から除き、`leftOut` に `annotation of a relationship` と書く。入力の中で初めから自分自身を指している関係も残る。

### ライセンス

コンポーネントは、種類が `hasDeclaredLicense` または `hasConcludedLicense` の関係を複数持つことがある。両方の入力のライセンスが同じ場合、`merge` は、それぞれの関係に対応する関係を次の順に検索する。

1. IRI が同じ関係
2. 内容が同じ関係
3. ほかの内容に相違がないことを優先して、ライセンスが同じ関係

そのため、入力の中での関係の順序は結果に影響しない。入力2が入力1より多くの関係で同じライセンスを述べている場合、等しい関係がなければ、余った関係も出力に残る。規則3で対応した2つの関係のコメントが異なる場合は、相違になる。

### 依存関係

2つのツールが、同じコンポーネントに異なる依存関係を書くことがある。`merge` は、依存先をすべて残して、それと矛盾する記述を削除する。対象は、種類が `dependsOn` で、開始と終了の日時がない関係である。

| 入力1 | 入力2 | 出力 |
| --- | --- | --- |
| 依存なし（`NoneElement`） | `b` | `b` |
| `b` と `c`、`completeness` は `complete` | `b` と `d` | `b` と `c`、`completeness` は `noAssertion`。加えて `d` |
| `b` と `c`、`completeness` は `complete` | `b` | `b` と `c`、`completeness` は `complete` |
| `b` と `c` | `b` と `d` | 1つの関係に `b` と `c`、別の関係に `d` |
| `b`、`scope` は `test` | `b`、`scope` は `build` | 両方の関係 |
| 依存なし、`scope` は `runtime` | `b`、`scope` は `test` | 両方の関係 |

スコープのない記述は、どのスコープの記述とも矛盾することがある。コメントのような別の内容を持つ関係と、ほかの要素が参照する関係では、重複する依存先も維持する。依存先がないという記述を削除する場合は、そのコメントと、その記述への注釈や関係も削除する。

次の例では、1つ目の入力が、`httpretty 0.2.0` に依存先はないと記述している。`NoneElement` は、SPDX 3 でこの記述に使う要素である。

**入力1**

![入力1](../assets/figures/merge-dependencies-first.svg)

1つ目の入力は、`httpretty 0.2.0` に依存先はないと記述している。

**入力2**

![入力2](../assets/figures/merge-dependencies-second.svg)

2つ目の入力は、`httpretty 0.2.0` が `x/tools 0.53.0` に依存すると記述している。

**出力**

![出力](../assets/figures/merge-dependencies-output.svg)

出力には依存関係だけが残る。依存先がないという記述は残らない。

どちらの入力が正しいかを、`merge` は判断できない。依存先の記述が欠けると脆弱性を見落とすおそれがあるため、依存関係のほうを残す。`info:` の行は、対象のコンポーネントの数と、3つまでの名前を示す。報告の `dependencies` には、すべてのリストがある。この規則は、1つの入力の中にある矛盾も修正する。`statement` の値は、出力に残らない記述を表す `none` か `complete` である。

### ビルド

SPDX 3 の `build_Build` 要素は、ビルドの入力と出力を結び付ける。ビルドの種類だけを書くツールもあるので、異なる製品のビルドが同じに見えることがある。そのため `merge` は、次の場合にだけ2つのビルドを1つにまとめる。

- IRI が同じである。
- 作成情報を除くすべてのプロパティが同じで、`hasInput` と `hasOutput` の関係が指す対象もすべて同じである。さらに、対象が少なくとも1つ分かっている。

次の表のビルドは、どれも `build_buildType` が同じで、IRI は異なる。

| 入力1のビルド | 入力2のビルド | 出力 |
| --- | --- | --- |
| `source-a` から `product-a` | `source-a` から `product-a` | 1つのビルド |
| `source-a` から `product-a` | `source-b` から `product-b` | 2つのビルド |
| `source-a` から `product-a` | `source-a` と `source-b` から `product-a` | 2つのビルド |
| 入力も出力もない | 入力も出力もない | 2つのビルド |

2つの対象は、`merge` が1つにまとめた場合か、IRI が同じ場合に、同じものと判定される。SBOM は、別のファイルにある対象を参照することがある。この対象を比較できるように、対象を含むファイルを、ビルドを含むファイルより先に指定する。

## 入力全体についての記述

出力には新しい `software_Sbom` が1つあり、作成者は bomsmith である。この `software_Sbom` は、入力の文書がルートとして持つ `software_Sbom` を置き換える。入力には、「この文書のライセンスはすべて確認済み」のような、その入力全体についての記述が含まれることがある。このような記述は、ほかの内容も含む出力には当てはまらない。そのため `merge` は、すべての入力の SBOM に同じ記述がある場合だけ、新しい文書または `software_Sbom` にその記述を残す。

それ以外の記述は、新しい `software_Sbom` への注釈に移す。bomsmith は、この注釈を入力ごとに1つ作成し、入力の名前、識別子、日時を書く。1行が1つの記述であり、そのすべてのプロパティを JSON で書く。次の例は、種類が `source` で、確認の注釈がある SBOM の場合である。

```text
The input "shop" (https://example.org/shop#doc, created 2026-01-01T00:00:00Z) states this about itself, and not about the merged document:
- annotation: {"annotationType":"review","creationInfo":{"created":"2026-01-02T00:00:00Z","createdBy":"Ann"},"spdxId":"https://example.org/shop#note","statement":"Every license in this document is checked","subject":"the input"}
- sbomType: "source"
```

| 入力の記述 | すべての入力の SBOM にある場合に、出力に残るか |
| --- | --- |
| `software_sbomType`。種類ごとに判定する | 残る |
| 文書または `software_Sbom` の `externalIdentifier` と `externalRef` | 残る |
| 文書または `software_Sbom` の `comment`、`description`、`summary` と、`software_Sbom` の `name` | 残る |
| 文書または `software_Sbom` への注釈 | 作成者、日時、本文が同じ場合は残る |
| 文書または `software_Sbom` からの関係と、それらへの関係。`describes` と `contains` を除く | 残る |
| 作成情報のコメント | 残らない。常に注釈に書く |

引用した記述への注釈と、その記述からの関係、その記述だけへの関係も、同じ注釈に移す。ほかの要素も参照する関係からは、引用した記述への参照だけを除いて、報告の `leftOut` に `reference to a quoted statement` と書く。文書のルートではない `software_Sbom` は、入力の一部だけを説明するため、そのまま残す。

この判定では、入力のうち VEX の文書を SBOM に数えない。すべての入力が VEX の文書である場合、この節の規則は適用しない。CycloneDX では SBOM 全体に注釈を付けられないため、出力を CycloneDX に変換すると、この注釈は損失として報告される。SPDX 2.3 に変換した場合は残る。

## 結果の読み方

`merge` は、確認が必要な内容を、件数より前に表示する。

### 出力の行

| 行 | 意味 | 終了コード |
| --- | --- | --- |
| `! openssl 3.0.11: supplier: ...` | ポリシーの項目で決まらない相違 | 1 |
| `warning: a 1: hashes: a-1.tgz sha256:2222... of 2026-03-01T00:00:00Z replaces ...` | 1つの配布ファイルのチェックサムか、時間とともに変わるフィールドの値が、2つの入力で異なる。出力には新しい SBOM の値がある。報告の `replaced` に両方のリストがある。 | 0 |
| `warning: a 1: supportLevel: endOfSupport replaces support, because the dates do not decide and its input is the later one (new.json)` | 上の行と同じ場合で、日付が同じか、日付がない入力がある。出力には、後の入力の値がある。入力が `OLD NEW...` の順であることを確認する。 | 0 |
| `warning: c 1: descendantOf: the output does not have this relationship, because its two ends are now one component` | `merge` が、関係の両端のコンポーネントを1つにまとめた。例は[関係のまとめ方](#関係のまとめ方)にある。 | 0 |
| `warning: only a VEX document has ...` | どの SBOM にもないコンポーネントへの判定が、VEX 文書にある | 0 |
| `info: shop.json: an annotation has its statements about itself that not every input makes: sbomType` | この注釈は[入力全体についての記述](#入力全体についての記述)で説明する。報告の `inAnnotation` に記述のリストがある。 | 0 |
| `info: 2 names and versions are on several components: ...` | 出力に同じコンポーネントが2回ある可能性がある。報告の `repeated` にリストがある。 | 0 |
| `info: 2 components have a statement of no dependencies and also dependencies: ...` | 出力には依存関係がある | 0 |
| `info: 2 components have a complete list of dependencies that lacks another stated one: ...` | リストがすべてを含むという記述は残らない | 0 |
| `...: https://e.org/1#a is another element in an input before it` | 1つの IRI が2つの要素を指している。どちらかの入力の名前空間を変更する。 | 2 |

### 実際の SBOM での例

cdxgen と Syft で作成した GitHub CLI 2.96.0 の2つの SBOM を、最初の入力の値を使うポリシーでマージした。cdxgen の SBOM は、43個の Go モジュールに依存先はないと記述している。一方、Syft の SBOM には、これらの依存関係がある。出力では、43個のすべてに Syft の依存関係が残る。
