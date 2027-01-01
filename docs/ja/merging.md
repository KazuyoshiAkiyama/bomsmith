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
| 2 | SPDX 3 の IRI、名前、バージョン | 1つの IRI に2つのバージョンがある。この場合、`merge` は2で終わる。 |
| 3 | ハッシュと名前 | MD5、MD4、SHA-1 のような弱いハッシュだけが同じ |
| 4 | 名前、バージョン、供給者 | 片方の入力に供給者がない |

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

入力の順序によって、対応するコンポーネントが変わることがある。また、同じ内容の値は、最初の入力のものを出力に書く。このため、コンポーネントの情報が最も多い SBOM を最初に指定する。

## 値のまとめ方

まとめたコンポーネントは、両方の入力の値を持つ。ハッシュのように複数の値を持てるフィールドでは、すべての値を出力に書く。値を1つしか持てないフィールドでは、`merge` が2つの値を比較する。

### 値が1つのフィールドの扱い

| 入力1 | 入力2 | 出力 |
| --- | --- | --- |
| 値がある | 値がない、または `NOASSERTION` | その値 |
| 値がある | 同じ値 | その値 |
| 値がある | 同じ値で、情報が多い | 情報が多いほうの値 |
| 値がある | 異なる値 | 相違とみなす。ポリシーがなければ、出力を書かずに1で終わる。 |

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

## 関係のまとめ方

出力は、すべての入力の関係を持つ。関係の両端は、まとめたコンポーネントに変わる。2つの入力に同じ内容の関係がある場合は、出力では1つになる。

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

## 結果の読み方

`merge` は、確認が必要な内容を、件数より前に表示する。

### 出力の行

| 行 | 意味 | 終了コード |
| --- | --- | --- |
| `! openssl 3.0.11: supplier: ...` | ポリシーの項目で決まらない相違 | 1 |
| `warning: only a VEX document has ...` | どの SBOM にもないコンポーネントへの判定が、VEX 文書にある | 0 |
| `info: 2 names and versions are on several components: ...` | 出力に同じコンポーネントが2回ある可能性がある。報告の `repeated` にリストがある。 | 0 |
| `info: 2 components have a statement of no dependencies and also dependencies: ...` | 出力には依存関係がある | 0 |
| `info: 2 components have a complete list of dependencies that lacks another stated one: ...` | リストがすべてを含むという記述は残らない | 0 |
| `...: https://e.org/1#a is another element in an input before it` | 1つの IRI が2つの要素を指している。どちらかの入力の名前空間を変更する。 | 2 |

### 実際の SBOM での例

cdxgen と Syft で作成した GitHub CLI 2.96.0 の2つの SBOM を、最初の入力の値を使うポリシーでマージした。cdxgen の SBOM は、43個の Go モジュールに依存先はないと記述している。一方、Syft の SBOM には、これらの依存関係がある。出力では、43個のすべてに Syft の依存関係が残る。
