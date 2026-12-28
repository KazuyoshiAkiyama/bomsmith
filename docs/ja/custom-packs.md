# 規則パックの書き方

[English](../custom-packs.md)

この手引きは、組織の規則を bomsmith に追加して、`bomsmith check --pack ID` で適用する方法を示す。規則は、Turtle ファイルに書く SHACL のシェイプである。bomsmith はパックをプログラムに組み込むので、リポジトリから自分用の bomsmith をビルドする。Rust を書く必要はない。

Rust のツールチェーンと、リポジトリのクローンが必要である。規則が対象とする SPDX 3.0.1 のクラスとプロパティの知識も必要である。bomsmith は、SPDX 2.3 と CycloneDX を SPDX 3.0.1 に変換してからパックを適用する。そのため、規則は SPDX 3.0.1 に対して1回だけ書けばよい。

## パックの作成

例のパック `acme` は、各パッケージについて次のことを規則にする。供給者の名前がある。ライセンスがリストにある。ハッシュのアルゴリズムが許可されている。

ディレクトリ `spec-sources/packs/acme/` を作成して、次のファイルを置く。ディレクトリの名前には、英小文字、数字、`-` を使用する。

### `pack.toml`

```toml
[pack]
id = "acme"
version = "1.0.0"
title = "SBOM rules of Acme"
```

`id` は、`--pack` に指定する名前である。bomsmith がこのファイルから読むのはこの行だけなので、`version` と `title` は人が読むためのものである。2つのパックに同じ `id` を付けることはできない。

### `shapes/acme.ttl`

```turtle
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix core: <https://spdx.org/rdf/3.0.1/terms/Core/> .
@prefix software: <https://spdx.org/rdf/3.0.1/terms/Software/> .
@prefix licensing: <https://spdx.org/rdf/3.0.1/terms/SimpleLicensing/> .
@prefix bsm: <urn:bomsmith:sh:> .
@prefix acme: <urn:acme:sbom:> .

acme:Supplier a sh:NodeShape ;
  rdfs:label "Supplier" ;
  sh:targetClass software:Package ;
  sh:property [
    sh:path core:suppliedBy ;
    sh:qualifiedValueShape bsm:StatedAgent ; sh:qualifiedMinCount 1 ;
    sh:message "the package has no supplier"@en ] .

acme:License a sh:NodeShape ;
  rdfs:label "Allowed licenses" ;
  sh:targetClass licensing:LicenseExpression ;
  sh:property [
    sh:path licensing:licenseExpression ;
    sh:severity sh:Warning ;
    bsm:licensesWithin "Apache-2.0 BSD-3-Clause CC0-1.0 MIT" ] .

acme:HashAlgorithm a sh:NodeShape ;
  rdfs:label "Allowed hash algorithms" ;
  sh:targetClass software:Package ;
  sh:sparql [
    sh:message "the hash has an algorithm that is not allowed"@en ;
    sh:select """
      SELECT $this ?value WHERE {
        $this <https://spdx.org/rdf/3.0.1/terms/Core/verifiedUsing> ?hash .
        ?hash <https://spdx.org/rdf/3.0.1/terms/Core/algorithm> ?value .
        FILTER (!<urn:bomsmith:fn:set.contains>("hash-algorithms", STRAFTER(STR(?value), "/HashAlgorithm/")))
      }""" ] .
```

ファイルの名前は、末尾が `.ttl` であれば自由に決めてよい。1つのパックに複数のファイルを置くこともできる。`urn:acme:sbom:Supplier` のような各シェイプの IRI は、報告での規則の名前になる。組織に固有の接頭辞を使用する。規則を変更するときも、IRI は変えない。

ライセンスのリストに `CC0-1.0` があるのは、SBOM の文書自体のライセンスもライセンス式だからである。

### `sets/hash-algorithms.txt`

```text
# One member on each line.
sha256
sha384
sha512
```

セットは、規則が `set.contains` で読むリストである。セットの名前は、ファイルの名前から `.txt` を除いたものである。空行と、`#` で始まる行は数えない。セットを使用しないパックには、`sets/` ディレクトリは不要である。

## ビルドと実行

1. パックをプログラムに組み込む。ファイルに誤りがある場合、最初のコマンドは、パックの名前と原因を表示して停止する。

	```sh
	cargo run -p xtask -- gen-rust
	cargo build --release
	```

2. 文書をチェックする。

	```sh
	target/release/bomsmith check json spec-sources/spdx-context.jsonld \
		examples/full/input.spdx.json report.json --pack acme
	```

3. 規則ごとに、規則を満たす小さな文書と、規則に違反する小さな文書でテストする。何も見つけない規則は、要素を1つも選択していない可能性もある。

規則が違反を見つけると、コマンドは終了コード1で終わる。重大度が `sh:Warning` または `sh:Info` の結果は、終了コードを変えない。`--pack ntia --pack acme` のように `--pack` を複数回指定すると、自分のパックをほかのパックと一緒に適用できる。

## 規則の書き方

規則は、名前を持ち、1つ以上のターゲットを持つ `sh:NodeShape` である。ターゲットは要素を選択し、制約はそれぞれの要素が満たす条件を示す。

| ターゲット | 選択される要素 |
| --- | --- |
| `sh:targetClass` | そのクラスとサブクラスの要素 |
| `sh:targetSubjectsOf` | そのプロパティを持つ要素 |
| `sh:targetObjectsOf` | そのプロパティの値 |

クラスとプロパティは、SPDX 3.0.1 のものに限る。規則が存在しない名前を使用していると、`gen-rust` は停止する。そのため、入力の誤りが、一度も適用されない規則になることはない。ターゲットのない規則、自分自身を使用するシェイプ、SHACL が無視する位置に書いた重大度やメッセージがある場合も停止する。ただし、IRI と文字列を比較するクエリのように、検出できない誤りもある。そのため、規則に違反する SBOM を使って、規則を1つずつテストする。

使用できる SHACL の部分を次に示す。ほかの部分があると、`gen-rust` は停止する。

| 目的 | 部分 |
| --- | --- |
| 値 | `sh:class`, `sh:datatype`, `sh:nodeKind`, `sh:in`, `sh:hasValue`, `sh:pattern`, `sh:minInclusive`, `sh:maxInclusive`, `sh:lessThanOrEquals` |
| 値の個数 | `sh:minCount`, `sh:maxCount`, `sh:qualifiedValueShape` と `sh:qualifiedMinCount` の組 |
| 組み合わせ | `sh:property`, `sh:not`, `sh:and`, `sh:or` |
| クエリ | `sh:sparql` と `sh:select` の組 |
| 報告 | `sh:message`, `sh:severity`（値は `sh:Violation`, `sh:Warning`, `sh:Info`） |

- `sh:path` には、1つのプロパティか、`( core:creationInfo core:createdBy )` のように順にたどるプロパティのリストを書く。
- `sh:severity` と `sh:message` は、制約と同じ角括弧の中に書く。クエリの場合は、`sh:message` を `sh:sparql` の角括弧の中に書き、`sh:severity` を `sh:sparql` と並べて書く。`sh:severity` がない場合、結果は違反になる。1つの規則に書けるメッセージは、1つの言語の1つだけである。
- `sh:pattern` は、`^` で始めて `$` で終える。
- `sh:nodeKind` の値は、`sh:IRI`、`sh:Literal`、`sh:BlankNodeOrIRI` のいずれかである。
- `sh:minInclusive` と `sh:maxInclusive` の時刻は、`"2026-01-01T00:00:00Z"^^xsd:dateTimeStamp` の形式で書く。
- `sh:minCount 1` は、空の文字列と `NOASSERTION` も受け入れる。値に実際の内容が必要な場合は、次の節のシェイプを `sh:qualifiedValueShape` で使用する。

## 共通の部品

`spec-sources/packs/lib/components.ttl` は、すべてのパックで使用できる。

| `sh:qualifiedValueShape` に書くシェイプ | 値として数える条件 |
| --- | --- |
| `bsm:Stated` | 空の文字列と `NOASSERTION` 以外の文字列である |
| `bsm:StatedAgent` | 人、組織、ツールが、名前または識別子を持つ |
| `bsm:StatedLicense` | ライセンス式が、ライセンスを示すか、`NONE` と述べる |
| `bsm:StatedHash` | ハッシュが値を持つ |

| 制約 | 意味 |
| --- | --- |
| `bsm:licenseExpression true` | 各値は、妥当な SPDX ライセンス式である |
| `bsm:licensesWithin "MIT Apache-2.0"` | ライセンス式の各ライセンスは、リストにある |
| `bsm:purl true` | 各値は、妥当な Package URL である |
| `bsm:cpe true` | 各値は、妥当な CPE 名である |
| `bsm:semver true` | 各値は、Semantic Versioning 2.0.0 のバージョンである |

## クエリの書き方

2つ以上の要素を調べる規則には、`sh:sparql` を使用する。クエリは、結果ごとに1行を返す。`$this` は選択された要素であり、`?value` は報告に示す値である。

- クエリには、完全な IRI を書く。Turtle ファイルの接頭辞は、クエリの中では使用できない。
- チェックは、関係ごとに、`from` から各 `to` への直接のリンクを追加する。リンクの名前は、`urn:bomsmith:rel:` に関係の種類を続けたものである。例えば、`$this <urn:bomsmith:rel:dependsOn> ?other` は、パッケージの依存先を見つける。
- 使用できる関数は、`STR`、`IRI`、`ISIRI`、`ISLITERAL`、`CONTAINS`、`STRSTARTS`、`STRAFTER`、`STRDT`、フラグのない `REGEX`、`IF` である。ホスト関数 `<urn:bomsmith:fn:set.contains>` は、パックにあるセットの名前と文字列を受け取る。
- `REGEX` のパターンは、`^` で始まり `$` で終わる文字列を引用符で囲んで書く。
- 正規表現のバックスラッシュは、`\\\\` と書く。Turtle と SPARQL が、それぞれ1回ずつ解釈するためである。

次の規則は、自分自身に依存するパッケージを見つける。

```turtle
acme:SelfDependency a sh:NodeShape ;
  sh:targetClass software:Package ;
  sh:sparql [
    sh:message "the package depends on itself"@en ;
    sh:select "SELECT $this WHERE { $this <urn:bomsmith:rel:dependsOn> $this }" ] .
```

## 誤りの修正

| `gen-rust` のメッセージ | 原因 |
| --- | --- |
| `… is no class of SPDX 3.0.1`, `… is no property of SPDX 3.0.1` | 名前が誤っているか、接頭辞が別のプロファイルのものである |
| `the shape … does not exist` | 共通のシェイプまたはパックのシェイプの名前が誤っている |
| `unknown key sh:…` | bomsmith が対応していない SHACL の部分を使用している |
| `… selects no element` | シェイプにターゲットがなく、ほかのシェイプからも使用されていない |
| `… not anchored at both ends` | パターンに `^` または `$` がない |
| `no constraint in …` | シェイプにパスやメッセージはあるが、値が満たすべき条件がない |
| `… is no .ttl file`, `… is not in shapes/` | ファイルの拡張子または置き場所が異なるため、そのままでは効果がない |
| `unknown function …` | 上のリストにない関数をクエリで使用している |

## パックの管理

パックのディレクトリは、組織のリポジトリで管理する。ビルドの前に、これを bomsmith のクローンへコピーする。bomsmith を更新したときは、`gen-rust` を再度実行する。生成されたファイル `crates/bomsmith-check/src/generated.rs` は、パックのリポジトリにコミットしない。

リポジトリの `spec-sources/packs/` にあるパックは、より大きな例である。その規則を変更する場合は、ディレクトリをコピーして、コピーに別のディレクトリ名、別の `id`、規則の別の接頭辞を付ける。2つのパックに同じ IRI の規則があると、`gen-rust` は停止する。
