# 損失リストと復元

[English](../loss-list.md)

損失リストは、`bomsmith convert` が出力とともに書く JSON ファイルである。入力の値のうち出力から元に戻せないものを、その位置とともに持つ。`bomsmith restore` は、出力と損失リストを読んで入力を元に戻す。

SPDX 2.3、SPDX 3.0.1、CycloneDX 1.6 はデータモデルが異なるので、ほかの形式に対応する位置がない値がある。変換は、このような値を意味の異なる位置に無理に書くことはしない。その値を損失として宣言して、損失リストに保存する。

この文書は、損失リストを読み書きするプログラムのために、ファイルのバージョン5を規定する。変換の規則は [conversion-rules.md](conversion-rules.md) にある。

## コマンド

```sh
bomsmith convert (json|tv|spdx3|cdx|spdx3-to-cdx) CONTEXT INPUT OUTPUT REPORT.json --loss-list LOSSES.json [--fail-on-loss]
bomsmith restore CONTEXT OUTPUT LOSSES.json RESTORED.json REPORT.json
```

`CONTEXT` は、`spec-sources/spdx-context.jsonld` のような、SPDX 3.0.1 の JSON-LD コンテキストファイルである。

- `--loss-list` がない場合、`bomsmith convert` は損失リストを書かない。規則が損失を宣言したときは、そのことを標準エラー出力に1行で示す。損失リストを書かない場合、この文書で述べる比較はしない。比較には、変換そのものより長い時間がかかるためである。
- `--fail-on-loss` があって `--loss-list` がない場合、この行は `bomsmith: spdx2-to-spdx3: 3 losses (no-assertion 1, spelling 2)` のように損失の件数を示す。
- `--fail-on-loss` がある場合、`summary.total` が0でなく、0以外の終了コードになるほかの条件にも当てはまらなければ、`bomsmith convert` は終了コード3で終わる。このオプションがなければ、損失によって終了コードは変わらない。
- `bomsmith restore` は、変換の方向を損失リストから読み取る。
- `bomsmith restore` は、読めないファイルがある場合、上限を超えるファイルがある場合、損失リストのバージョンが5でない場合に、何も書かずに終了コード2で終わる。それ以外の場合は、終了コード0で終わる。
- `bomsmith convert` は、最初のファイルを書く前に損失リストを作る。損失リストを作れない場合は、何も書かずに終了コード2で終わる。
- どちらのコマンドも、ファイルを書けない場合は終了コード2で終わる。その前に書いたファイルは残る。

## 保証

出力と損失リストから入力が元に戻る場合、`givesInputBack` は `true` である。このとき、変更されていない出力から復元した文書は入力と等しい。違いがあるとすれば、次のものに限られる。

- 配列のメンバーの順序と、メンバーの重複
- オブジェクトのキーの順序
- `5` に対する `5.0` のような、数値の書き方
- SPDX 3 の文書で、メンバーが1つの配列とそのメンバー単独のどちらで書くか
- SPDX 3 の文書で、`spdxId` に対する `@id` のような、同じ IRI を表すキーまたは値の名前
- SPDX 3 の文書で、識別子以外のキーを持たないノードオブジェクト
- SPDX の文書で、値が空の配列であるキー
- SPDX 3 の文書で、空ノードのラベル、ノードを入れ子にするか `@graph` に書くか、複数の場所が1つの空ノードを共有するか等しい空ノードを別々に持つか
- SPDX 3 の文書で、`name` の文字列 `"true"` に対する `true` のような、リーダーが変える値の JSON の型

入力が tag-value の場合、復元した文書は同じ文書の SPDX 2.3 JSON になる。

変換は損失リストを書く前に、自分が作った損失リストを読んで文書を復元してから、その結果を入力と比較する。`givesInputBack` は、この比較の結果である。入力が SPDX 3 の場合は、さらに入力の統一形式を読み直して、2つのグラフをデータ型を除いて比較する。

次の場合、`givesInputBack` は `false` になる。

- `unread` に項目がある。変換が、入力のその部分を読まなかったためである。
- SPDX 3 の入力に空ノードの環がある。「SPDX 3 の文書」の節のラベルでは、このようなノードを区別できないことがある。このようなノードを必要とする SBOM はない。
- SPDX 3 の入力の統一形式を、リーダーが拒否する。例えば、要素のプロパティを1つのオブジェクトにまとめると上限を超える場合である。
- SPDX 3 の入力で、統一形式ではリンクになる位置に文字列がある。例えば、`suppliedBy` の完全な IRI をキーとする文字列である。

`bomsmith restore` は、`input.contentSha256` を使ってこの比較をやり直せる。復元した文書のダイジェストを計算するので、このコマンドが示す `givesInputBack` は、損失リストが変更された場合にも正しい。

出力が変更された場合、`bomsmith restore` は何も保証しない。このときの動作は「復元」の節に示す。

## 変換の方向

| `from` | `to` | メッセージでの名前 |
| --- | --- | --- |
| SPDX 2.3（JSON または tag-value） | SPDX 3.0.1 | `spdx2-to-spdx3` |
| SPDX 3.0.1 | SPDX 2.3 | `spdx3-to-spdx2` |
| CycloneDX 1.6 | SPDX 3.0.1 | `cyclonedx-to-spdx3` |
| SPDX 3.0.1 | CycloneDX 1.6 | `spdx3-to-cyclonedx` |

逆変換は、反対方向の変換である。その結果を、再変換した文書と呼ぶ。変換と復元は、どちらも出力のテキストからこの文書を計算するので、同じ文書を扱うことになる。

第3の形式を経由する変換には、ステップごとに1つの損失リストがある。あるステップの `output.sha256` は、次のステップの `input.sha256` である。最初の入力を復元するには、まず最後のステップについて `bomsmith restore` を実行して、その結果を1つ前のステップの出力として使う。2回目以降の復元が受け取る文書は、損失リストが示す内容を持つが、バイト列は異なることがある。異なる場合、`bomsmith restore` は警告を表示して、その文書を変更された文書として扱う。

## ファイル

次の例は、パッケージの `primaryPackagePurpose` が `library` である SPDX 2.3 の文書の損失リストである。逆変換は、SPDX 2.3 の定義どおりに `LIBRARY` と書く。

```json
{
  "version": 5,
  "tool": "bomsmith",
  "toolVersion": "0.2.1",
  "from": {
    "version": "2.3",
    "format": "SPDX",
    "serialization": "JSON"
  },
  "to": {
    "version": "3.0.1",
    "format": "SPDX",
    "serialization": "JSON-LD"
  },
  "input": {
    "documentId": "https://example.org/d",
    "sha256": "<64 hexadecimal digits>",
    "contentSha256": "<64 hexadecimal digits>"
  },
  "output": {
    "documentId": "https://example.org/d#SPDXRef-DOCUMENT",
    "sha256": "<64 hexadecimal digits>"
  },
  "givesInputBack": true,
  "summary": {
    "total": 1,
    "byKind": {
      "spelling": 1
    }
  },
  "renamed": [],
  "convertedOnly": [],
  "losses": [
    {
      "kind": "spelling",
      "action": "rewritten",
      "location": {
        "element": "SPDXRef-p",
        "field": "/primaryPackagePurpose"
      },
      "original": "library",
      "converted": "LIBRARY",
      "detail": "<the meaning of the kind>"
    },
    {
      "kind": "synthesized",
      "action": "synthesized",
      "location": {
        "element": "",
        "field": "/relationships/-"
      },
      "converted": {
        "relatedSpdxElement": "SPDXRef-p",
        "relationshipType": "DESCRIBES",
        "spdxElementId": "SPDXRef-DOCUMENT"
      },
      "detail": "<the meaning of the kind>"
    }
  ],
  "unread": []
}
```

このファイルは UTF-8 の JSON で、インデントは空白2つ、末尾は改行である。ファイル自体の作成時刻は持たないので、同じ入力と同じ出力からは同じバイト列が得られる。JSON Schema は `schema/loss-list.schema.json` であり、`bomsmith loss-list-schema` で表示できる。

| メンバー | 内容 |
| --- | --- |
| `version` | `5`。種類またはメンバーの意味が変わると、値が上がる。種類を追加しただけでは変わらない。 |
| `tool`、`toolVersion` | `bomsmith` と、リポジトリの `Cargo.toml` にある `version`。 |
| `from`、`to` | `format`、その `version`、`serialization`。`serialization` は `JSON`、`JSON-LD`、`tag-value` のいずれかである。 |
| `input`、`output` | `sha256` は、ファイルのバイト列の SHA-256（FIPS 180-4）である。`documentId` は、SPDX 2.3 の文書では `documentNamespace`、SPDX 3 の文書では `SpdxDocument` の IRI、CycloneDX の文書では `serialNumber` である。文書にこれがない場合は空になる。 |
| `input.contentSha256` | 入力の内容のダイジェスト。「正規テキスト」の節を参照。`givesInputBack` が `true` になり得ない場合は、このメンバーがない。 |
| `givesInputBack` | 「保証」の節を参照。 |
| `summary` | `byKind` は、`losses` のうち元の値を持つ項目と `unread` の項目の、種類ごとの件数である。`total` は、種類 `other-form` を除いた合計である。 |
| `renamed` | SPDX 3 の入力のノードのうち、逆変換の後に識別子が変わるもの。それぞれ `original` と `converted` を持つ。 |
| `convertedOnly` | 再変換した文書の識別子のうち、入力にないか、入力に2回以上あるもの。 |
| `losses` | 損失の項目。「項目」の節を参照。 |
| `unread` | 入力のうち、変換が読まない部分。 |

`unread` の項目は、`kind`、`location`、`original`、`detail` を持つ。`location` は、入力の最上位からの JSON Pointer（RFC 6901）か、tag-value の場合は `line` と番号である。復元はこれらの項目を使わないが、人は利用できる。

## 正規テキスト

JSON の値の正規テキストは、同じことを述べるすべての JSON ファイルに共通する1つのテキストである。この文書で述べるダイジェストは、正規テキストを UTF-8 で表したバイト列の SHA-256 である。

| 値 | 正規テキスト |
| --- | --- |
| 文字列 | エスケープは `\"`、`\\`、`\b`、`\f`、`\n`、`\r`、`\t` である。U+0020 より前のほかの文字は、`\u` と小文字の16進数4桁で書く。それ以外の文字は、そのまま書く。 |
| 数値 | 10進数で書く。指数、`+`、小数部の末尾の0、0だけの小数部は書かない。例えば、`1e2` は `100`、`1.50` は `1.5`、`-0` は `0` になる。 |
| 配列 | メンバーの正規テキストをコードポイントの順に並べる。同じテキストは1回だけ書く。 |
| オブジェクト | キーをコードポイントの順に並べて、それぞれに値の正規テキストを付ける。 |

各部分の間に空白は入れない。例えば、`{"b": [2, 1.0, 2], "a": null}` の正規テキストは `{"a":null,"b":[1,2]}` である。

`input.contentSha256` は、入力の内容のダイジェストである。内容とは、次の文書を指す。

| 入力 | 内容 |
| --- | --- |
| SPDX 2.3 JSON | JSON の文書から、値が空の配列であるキーを除いたもの |
| SPDX 2.3 tag-value | 文書の SPDX 2.3 JSON から、同じキーを除いたもの |
| SPDX 3.0.1 | 「SPDX 3 の文書」の節の統一形式 |
| CycloneDX 1.6 | JSON の文書 |

## 事実

損失リストは、入力と再変換した文書を、2つの事実の集合として比較する。事実とは、ある位置にある値である。

識別子を持つオブジェクトを要素と呼ぶ。識別子は、次のキーのいずれかの値である。

| 形式 | キー |
| --- | --- |
| SPDX 2.3 | `SPDXID`、`licenseId` |
| SPDX 3.0.1 | `spdxId`、`@id` |
| CycloneDX 1.6 | `bom-ref` |

値が文字列である最初のキーを識別子として使う。空の文字列は要素を表さない。文書に2回以上現れる識別子は1つのオブジェクトを指さないので、このような識別子を持つオブジェクトは要素ではない。2つの文書の一方にだけある識別子も同様である。文書の残りの部分は、名前が空の要素とする。

位置は、要素、その要素からのキーのパス、配列のメンバーとキーの値を区別する印から成る。文書の事実は次のとおりである。

- オブジェクトでも配列でもない値は、その位置にある1つの事実である。空のオブジェクトと空の配列も同様である。
- オブジェクトは分解して、キーごとにパスを1ステップ延ばす。
- 要素ではない配列のメンバーは、全体で1つの事実である。その中にあるものは、すべてこの事実に含まれる。
- 要素は、それを持つ位置で、その要素を指す1つの事実になる。要素の中のキーのパスは、その要素から始まる。識別子も、これらのキーの1つである。

SPDX の文書では、値が空の配列であるキーは事実にならない。

2つの事実は、位置が等しく同じ要素を指す場合、または位置と値の正規テキストが等しい場合に、等しいとする。

配列のメンバーに番号はない。同じメンバーを持つ2つの配列は、順序にかかわらず同じ事実になる。

`packages` のような SPDX 2.3 のリストは、要素のリストである。したがって、失われた `supplier` はそのパッケージの事実になり、リストの中でのパッケージの番号は影響しない。

## 項目

項目は、2つの事実の集合の間にある1つの違いを表す。

| メンバー | 内容 |
| --- | --- |
| `kind` | 値が異なる理由。「種類」の節を参照。 |
| `action` | その位置の値が入力にだけある場合は `dropped`、両方の文書に値があって異なる場合は `rewritten`、再変換した文書にだけある場合は `synthesized` である。 |
| `location` | `element` は要素の識別子であり、文書の場合は空になる。`field` は、その要素からの JSON Pointer である。 |
| `original`、`converted` | 入力の値と、再変換した文書の値。 |
| `originalElement`、`convertedElement` | 文書のその位置に要素がある場合に、`original` または `converted` の代わりに書く、その要素の識別子。 |
| `detail` | 人が読むための、種類の意味。SPDX 2.3 への変換の損失では、`Detail:` の後の文字列が報告の detail である。注釈から失われる作成者については、最初の1人を示す。 |

配列のメンバーの場合、`field` は `/-` で終わる。RFC 6901 の `-` は最後のメンバーの次を表す。RFC 6902 ではその位置にメンバーを追加する。パスの末尾にある `-` という名前のキーは、RFC 6901 が使わない `~2` で表す。

配列のメンバーの値が変わった場合は、2つの項目になる。失われたメンバーが `dropped`、新しいメンバーが `synthesized` である。配列には両者に共通する位置がないので、この2つが対応することはファイルに書かれない。

項目は失われた値を1つだけ持ち、その値を含むリスト全体は持たない。ファイルの大きさは、違いの大きさに比例する。SPDX 3 の文書では、コピーされた空ノードをそれを持つ位置ごとに記録する。その大きさは、位置ごとに最大16ノード、約16 KiB のテキストである。

## SPDX 3 の文書

SPDX 3 の文書はグラフであり、1つのグラフを表す JSON-LD のテキストは多数ある。そのため、比較では両方の文書を同じ統一形式にそろえる。

1. ノードに入力の識別子を付ける。SPDX 2.3 と CycloneDX はすべての IRI を保存するわけではないので、逆変換の後に要素の IRI が変わることがある。`renamed` はこのような組をすべて記録しており、文書を復元するプログラムに必要なのはこのリストだけである。`converted` が同じ組が2つある場合は、最後の組を適用する。変換は、自分の規則が作った組を把握している。ほかのノードについては、内容が同じ2つのノードを組にする。出力には、組の `original` の名前をすでに持つ別のノードがあることもある。その場合は、2つのノードが1つにならないように、もう1つの組によって、そのノードに使われていない名前を付ける。
2. それぞれの空ノードに、内容から作ったラベルを付ける。内容が等しい2つの空ノードは、1つになる。
3. `renamed` のうち、識別子が `_:` で始まる組をこれらのラベルに適用する。これらの組は `CreationInfo` のノードを指す。この手順と手順1では、すべての組を同時に適用する。
4. 小さい空ノードを、それを持つ位置ごとに書く。これにより、位置の数による違いがなくなる。
5. トリプルを JSON にする。

### トリプル

リーダーは、文書の `@graph` のメンバーを SPDX 3.0.1 のコンテキストファイルを使って読む。`spdxId` または `@id` がノードオブジェクトの名前であり、`type` または `@type` がそのクラスを示す。ノードオブジェクトからは、クラスごとに1つ、プロパティのメンバーごとに1つのトリプルができる。文字列が IRI、語彙の名前、リテラルのどれであるかは、コンテキストファイルが決める。

次の場合、リーダーは [JSON-LD 1.1](https://www.w3.org/TR/2020/REC-json-ld11-20200716/) と異なる動作をする。

| 入力 | リーダー | JSON-LD 1.1 |
| --- | --- | --- |
| コンテキストになく、IRI でもないキー | キーを述語とするトリプル | トリプルなし |
| `Agent` のような、`spdxId` に書かれた語彙の名前 | その名前の IRI | 基底 IRI からの相対 IRI |
| `spdxId` に書かれたほかの相対 IRI | 書かれたとおりの文字列 | 基底 IRI からの相対 IRI |
| コンテキストにデータ型の指定がない、小数部のある数値または10^21以上の数値 | `xsd:decimal`。整数の場合は `xsd:integer` | `xsd:double` |
| プロパティの値としての `null`、またはリストの中のリスト | 文書を拒否する | `null` を除去するか、リストを平坦にする |
| 文字列ではない `type` の値 | トリプルなし | `null` を除去して、ほかの値を拒否する |
| ノードオブジェクトの中の `@value`、`@set`、ほかのキーワード、文書の中のコンテキスト、短縮 IRI | 通常のプロパティと文字列 | それぞれの固有の意味 |

値のデータ型は、空ノードのラベルに影響する。データ型は次の規則で決まる。

- コンテキストファイルにあるプロパティの `@type` が、データ型になる。ただし、`@id` と `@vocab` を除く。
- このデータ型がない場合、文字列は `xsd:string`、真偽値は `xsd:boolean`、小数部のある数値は `xsd:decimal`、ほかの数値は `xsd:integer` になる。例えば、`5.0` は整数の `5` である。
- 数値のテキストは、その正規テキストである。

### 空ノードのラベル

ラベルは、`b` とダイジェストの先頭の16進数32桁から成る。ダイジェストは、ノードのトリプルごとに1つのオブジェクトを持つ配列の正規テキストから計算する。このオブジェクトは、述語の IRI を持つ `property` と、値を表す次のメンバーを持つ。

| 値 | メンバー |
| --- | --- |
| IRI | `iri` |
| リテラル | `text` と、データ型の IRI を持つ `datatype` |
| 空ノード | そのノードのラベルを持つ `label` |

ノードには、その値にある空ノードがすべてラベルを持った時点でラベルを付ける。自分のトリプルを持たない空ノードの配列は空である。この順序では、環のノードと、環に到達するパスがあるノードにはラベルが付かない。これらのノードは、最初にラベルを `b` とする。その後、ラベルを65回計算する。毎回の計算には、前の回のラベルを使う。

### 空ノードのコピー

空ノードの大きさは、1と、すべての IRI とリテラルの合計1,024バイトごとの1と、値にある空ノードの大きさを足した値である。1,024バイトに満たない端数は含めない。ノードの型は IRI に含めるが、述語は含めない。

`CreationInfo` には大きさがなく、ほかのノードの大きさの計算では0とする。自分のトリプルを持たないノードと、ほかのノードの型であるノードも同様である。

大きさが16以下のノードは、それを持つ位置ごとにコピーする。大きさが16を超えるノードと、大きさのない値のうちこの3種類以外のものを持つノードは、大きさがないものとして扱い、コピーしない。そのため、この3種類のノードを含まない環には大きさがない。

### JSON 形式

`@context` は `https://spdx.org/rdf/3.0.1/spdx-context.jsonld` である。`@graph` には、トリプルを持つ IRI のノードごとに1つ、ほかのオブジェクトに含まれない空ノードごとに1つのオブジェクトがある。

IRI のあるノードは、その IRI を `spdxId` に持つ。ただし、ノードのクラスのいずれかが後に示すクラスのリストにあれば、`@id` に持つ。`@graph` にある空ノードは、`_:` とラベルを `@id` に持つ。

ちょうど1つのトリプルの値である空ノードは、`@id` を持たないオブジェクトとして、その位置に書く。トリプルの数は、前の節のコピーをした後の数である。ただし、ほかのノードの型であるノードと、`@graph` のノードから到達するパスがないノードは、`@graph` に残る。例えば、外部のどのノードからも参照されない環のノードである。

`bomsmith` が読むオブジェクトと配列は最大64階層なので、深い空ノードも `@graph` に残る。空ノードの階層数は、その中のオブジェクトになる空ノードの階層数の最大値に1を加えた値であり、そのようなオブジェクトがなければ1である。30階層の空ノードは `@graph` に残り、それを持つノードの階層数には含めない。したがって、どの長さの鎖も30ノードずつに分けて書かれる。

`type` はクラスを持つ。クラスとプロパティは SPDX 3.0.1 のコンテキストファイルでの名前で書き、このファイルに名前がなければ IRI で書く。名前が複数ある場合は、コードポイントの順で最初のものを使う。

値が1つのプロパティはその値を持ち、値が複数のプロパティは配列を持つ。後に示すプロパティは、値が1つでも配列を持つ。例えば、1つのパッケージへの関係の `to` は、メンバーが1つの配列である。

値の書き方は、コンテキストファイルにあるプロパティの `@type` で決まる。

| 値 | `@type` | JSON |
| --- | --- | --- |
| IRI | 固有の語彙を持つ `@vocab` | IRI から語彙の IRI を除いた残り。ただし、残りが空の場合、`:` を含む場合、コンテキストファイルにある名前と同じ場合は、次の行のとおりに書く。 |
| IRI | `@id`、または固有の語彙を持たない `@vocab` | コンテキストファイルでの名前、または IRI |
| IRI | それ以外、またはなし | IRI を `spdxId` に持つオブジェクト |
| この位置のオブジェクトにならない空ノード | `@id` または `@vocab` | `_:` とラベル |
| この位置のオブジェクトにならない空ノード | それ以外、またはなし | `_:` とラベルを `@id` に持つオブジェクト |
| `xsd:integer`、`xsd:nonNegativeInteger`、`xsd:positiveInteger` | すべて | 数値の正規テキストがリテラルのテキストと同じ場合は、数値 |
| `xsd:boolean` | すべて | リテラルが `true` または `false` の場合は、その真偽値 |
| `xsd:decimal` | なし、`@id`、または `@vocab` | 正規テキストに小数部があり、リテラルのテキストと同じ場合は、数値 |
| ほかのリテラル | すべて | 文字列 |

次のプロパティは、常に配列を持つ。

<!-- array properties -->
```text
ai_domain ai_finetuningEnergyConsumption ai_hyperparameter ai_inferenceEnergyConsumption ai_metric
ai_metricDecisionThreshold ai_modelDataPreprocessing ai_modelExplainability ai_standardCompliance
ai_trainingEnergyConsumption ai_typeOfModel build_configSourceDigest build_configSourceEntrypoint
build_configSourceUri build_environment build_parameter createdBy createdUsing
dataset_anonymizationMethodUsed dataset_dataPreprocessing dataset_datasetType dataset_knownBias
dataset_sensor element expandedlicensing_member expandedlicensing_seeAlso extension
extension_cdxProperty externalIdentifier externalRef identifierLocator import locator namespaceMap
originatedBy packageVerificationCodeExcludedFile profileConformance rootElement
simplelicensing_customIdToUri software_additionalPurpose software_attributionText
software_contentIdentifier software_sbomType standardName supportLevel to verifiedUsing
```

次のクラスには `spdxId` がないため、そのノードの IRI は `@id` に書く。

<!-- classes with @id -->
```text
CreationInfo DictionaryEntry ExternalIdentifier ExternalMap ExternalRef Hash IntegrityMethod
NamespaceMap PackageVerificationCode PositiveIntegerRange ai_EnergyConsumption
ai_EnergyConsumptionDescription extension_CdxPropertiesExtension extension_CdxPropertyEntry
software_ContentIdentifier
```

### 失われた要素

再変換した文書に対応する要素がない入力の要素は、全体が失われる。この項目の位置は文書の `/@graph/-` であり、`original` は要素全体である。

## 復元

復元の手順は次のとおりである。

1. 出力を逆変換する。この手順は、変換が読むものを読む。さらに、必須のキーがないために `bomsmith convert` が拒否する CycloneDX の出力も受け付ける。ノードには `renamed` の識別子を付ける。
2. 文書を事実に分解する。`convertedOnly` の識別子を持つオブジェクトは、要素ではない。
3. それぞれの `converted` または `convertedElement` の事実を削除する。
4. それぞれの `original` または `originalElement` の事実を追加する。
5. 事実から文書を書く。SPDX 3 の文書に `@graph` の事実がない場合は、そこに空の配列を書く。

`REPORT.json` は、次のメンバーを持つ。

- `outputMatches` は、出力の SHA-256 が `output.sha256` と一致するかどうかを示す。
- `givesInputBack` は、復元した文書の内容のダイジェストが `input.contentSha256` である場合に `true` になる。SPDX 3 では、この内容は統一形式であるが、`RESTORED.json` は共有されるノードをそれぞれ1回だけ書く。
- `applied` は、復元が適用した項目の件数である。
- `notApplied` は、適用しなかった項目のリストである。
- `lostEdits` は、変更された出力と、復元した文書をもう一度変換した結果との相違のリストである。項目の形式は[失われた編集](#失われた編集)に示す。

### 変更された出力

SHA-256 が一致しない場合、このコマンドは警告を表示する。人が加えた変更は、損失リストより優先される。そのために、位置が同じ配列のメンバーの項目のうち、`type` が同じものをグループにする。グループのいずれかの項目の `converted` の値が文書に残っていない場合は、そのグループの項目を1つも適用しない。人がメンバーの1つを変更したことは分かるが、どの `original` がそれに対応するかはファイルに書かれていないためである。`type` のないメンバーどうしは、同じ `type` のメンバーとみなす。

`LifecycleScopedRelationship` と `Relationship` も、同じ `type` とみなす。例えば、SPDX 2.3 の出力から関係を1つ削除すると、依存関係のスコープはどれも復元されない。編集する出力にスコープを残すには、`--keep-dependency-scope` を指定して変換する。

ほかの項目は、次のいずれかに当てはまる場合にだけ適用する。

- 項目に変換後の値があり、文書のその位置に同じ値が残っている。
- 項目に変換後の値がなく、文書にその要素が残っていて、位置が未使用で、`original` が文書にある要素の識別子を持たない。`original` がこのような識別子を持つ場合、その要素は人が追加し直したものである。

`documentDescribes` と `hasFiles` のメンバーには、もう1つ条件がある。メンバーが変換された関係が、同じ名前の要素を指して、文書に残っていることである。この関係は、文書からの `DESCRIBES` またはパッケージからの `CONTAINS` である。逆向きの `DESCRIBED_BY` と `CONTAINED_BY` も、この関係とみなす。名前は `DocumentRef-x:` を除いて比較する。

種類が `unresolved-reference` の項目には、この条件を適用しない。この種類のメンバーは、関係に変換されていないためである。

位置が未使用かどうかは、次の条件で決まる。このとき、適用するすべての項目の `converted` の値の事実は除いて考える。

- キーの位置は、その位置、その位置にある配列のメンバー、それより長いパスのいずれにも事実がない場合に未使用である。
- 配列のメンバーの位置は、その位置の事実がすべて配列のメンバーであり、それより長いパスに事実がない場合に未使用である。

`notApplied` には、これら以外の項目と、復元した文書が値を持たない項目が記録される。

このコマンドは、項目を1つずつ独立に判定する。そのため、出力の1つの変更が2つの項目に関係する場合に、片方だけが適用されることがある。例えば、SPDX 2.3 の出力で `fileTypes` のメンバーが1つ削除されると、ファイルの主な用途は元に戻るが、追加の用途は `notApplied` に記録される。

値を削除する場合は注意が必要である。変換ですでに失われていた値は、出力に現れていなかったので、復元によって元に戻る。

### 失われた編集

SHA-256 が異なる場合、このコマンドは、復元した文書をもう一度変換し、その結果を変更された出力と比較する。比較の前に、損失リストと同じように、両方の文書を事実に分解する。見つかった相違をそれぞれ `lostEdits` に示し、その件数を警告に表示する。各項目には次のメンバーがある。

- `location` は、損失リストの項目と同じ形式である。
- `value` は、変更された出力にある値である。その場所に値がない場合は省略する。例えば、削除した値を損失リストが元に戻した場合である。
- `restored` は、復元した文書から得られる値である。値が得られない場合は省略する。

SPDX 3 の出力では、要素の識別子の変更のうち元に戻らなかったものと、SPDX 3 のコンテキストにないキーも `lostEdits` に示す。どの出力でも、サロゲートペアの片方だけを含む文字列を `lostEdits` に示す。

損失リストからは、変換で指定したオプションが分からない。そのため、このコマンドは、出力を変えるオプションをそれぞれ試し、相違が最も少ない結果を使用する。変換が作成した識別子は、復元の後に別の要素を示すことがある。そのため、このような要素は内容でも対応付ける。

次のものは、リストに含めない。

- 種類が `other-form` の相違
- 文書または SBOM の `element` の値
- 変換がほかの値から作成する識別子の相違
- 変換が内容から作成した `serialNumber` と `documentNamespace` の相違
- `--repeat-purl` が書く `externalIdentifier` の有無で、ほかに相違がない場合の相違
- CycloneDX の入力の `timestamp` を変換で使用できない場合の、SPDX 3 の出力の `created` の相違

変換がほかの値から作成する識別子の末尾は、ハイフンと8桁または16桁の16進数である。この16進数だけが復元した側と異なる場合に、リストから除く。`created` を除くのは、損失リストから変換の時刻が分からないためである。

次の場合は、編集した値以外のものもリストに入ることがある。

- 変更した値から、変換が別の値を作成していた場合。例えば、古い Package URL を持つ `externalIdentifier` がこれにあたる。
- 変換が、配列の最初の要素をほかの要素と区別して扱う場合。例えば、`fileTypes` や、1つのパッケージにある複数の CPE 名がこれにあたる。復元では、配列の要素の順序が変わることがある。
- CycloneDX の入力に、名前が同じで `bom-ref` のないコンポーネントが複数ある場合。
- 変更した SPDX 2.3 の出力に、`DEPENDS_ON` と、`RUNTIME_DEPENDENCY_OF` のようなスコープを示す種類の両方がある場合。1回の変換は、スコープのある依存関係を、どちらか一方の形だけで書く。

復元した文書をもう一度変換できない場合、`lostEdits` は `null` になり、警告に理由を示す。

## 種類

`schema/loss-list.schema.json` に、すべての種類とその意味がある。

- `spdx2-to-spdx3` の種類は、変換規則の第8節の各パターンの名前から、先頭の方向の部分を除いたものである。
- `spdx3-to-spdx2` の種類は、第11節の損失パターンである。
- `spdx3-to-cyclonedx` の種類は、`unsupported`、`node-iri`、`unread-input`、`lone-surrogate` である。
- `cyclonedx-to-spdx3` は、読んだ入力の部分をすべて保存する。そのため、固有の種類は `lone-surrogate` だけである。

ほかの種類は、どの方向の変換でも現れる。

- `synthesized` は、入力にない値である。形式が必須とするために変換が追加した値か、逆変換が追加した値である。
- `other-form` は、損失ではなく、逆変換が別の位置または別の形で書く値である。例えば、`SpdxDocument` がルートとして指すパッケージは、逆変換の後には、間に入る `software_Sbom` から指される。また、`Person: Bob <b@e.example>` は、名前とメールアドレスが同じ `Person: Bob (b@e.example)` になって戻る。復元で元の形に戻せるように、この値もファイルに記録する。`total` と `--fail-on-loss` の対象には含めない。
- `other-value` は、どの規則も損失として宣言していないが、逆変換が別の値を書く値である。例えば、追加の用途があるファイルの `software_primaryPurpose` である。SPDX 2.3 の `fileTypes` は、どの用途が主であるかを示さないためである。この種類は損失に含める。ただし、SPDX 2.3 の `dataLicense` と CycloneDX の `specVersion` は、出力がその値を持つので、この場合 `other-form` になる。
- `not-returned` は、どの規則も損失として宣言せず、逆変換がそのテキストをまったく書かない値である。キーの値については、両方の文書の同じ位置にあるテキストを、逆変換が書いたテキストとはみなさない。例えば、`www.example.org` のように URI スキームのない `homepage` である。SPDX 3 の出力はこの値を持つが、SPDX 2.3 への変換はこれを書かない。この種類は損失に含める。

項目は比較から得られるものであり、規則はその理由を説明するだけである。そのため、規則に損失の宣言が漏れていても、項目がなくなることはなく、これらの種類のいずれかの項目になる。

## ほかのプログラム

文書を復元するプログラムには、[変換規則](conversion-rules.md)の逆変換と、この文書の「正規テキスト」「事実」「項目」「SPDX 3 の文書」「復元」の節が必要である。`scripts/test_loss_list_spec.py` は、このようなプログラムを Python で書いたものである。ただし、逆変換には `bomsmith` を呼び出す。それ以外に bomsmith のコードは使わない。自分の結果は `bomsmith restore` の結果と比較する。

## 上限

損失リストは、入力の値をさらに構造で包んで持つ。そのため、上限は変換規則の第13節と同じであるが、階層は192、異なるプロパティ名は8,192個までとする。変換は入力の複数の文字列を1つに結合することがあるので、文字列と識別子の長さに上限はない。

`bomsmith restore` は、1つの要素を2つの位置に書く損失リストを拒否する。

入力が第13節の上限にちょうど達している場合、`bomsmith convert` が終了コード0で終わっても、その損失リストから `bomsmith restore` で使える文書が得られないことがある。次の場合が知られているが、これに当てはまる SBOM は知られていない。

- 64文字の10進数がある場合。この数値の正規テキストは64文字より長くなることがあり、そのとき `bomsmith restore` は損失リストを拒否する。
- SPDX 3 の入力で、それぞれの要素を1つのオブジェクトにまとめると、要素のプロパティ、型、またはプロパティ名の数が入力の上限を超える場合。識別子のないオブジェクトに損失リストが付ける識別子も、プロパティの数に含める。`givesInputBack` は `false` になる。`bomsmith restore` は損失リストまたは復元した文書を拒否する。
- 256個のプロパティを持ち、識別子のない SPDX 3 のオブジェクトが、2つの要素に現れる場合。`givesInputBack` は `true` になるが、復元した文書はこのオブジェクトを `@id` を付けて1回だけ書く。プロパティが257個になるので、`bomsmith convert` はこの文書を拒否する。

損失リストの値が変更された場合、`bomsmith restore` は、第13節の上限を超える SPDX 2.3 の文書を書くことがある。`bomsmith convert` は、その文書を拒否する。

## バージョン

この文書は、バージョン5を対象とする。`bomsmith restore` が読むのは、バージョン5だけである。
