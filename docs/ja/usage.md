# 使い方

[English](../usage.md)

bomsmith は、SBOM を変換、チェック、比較して、リリースの準備をするプログラムである。この文書は、これらの作業の順にコマンドを説明する。`diff` から `verify` までのコマンドは、[コマンドの実例](https://kazuyoshiakiyama.github.io/bomsmith/command-examples/ja/)で実際のファイルを使って示す。どのコマンドも、ファイルを読んでファイルを書く。警告とエラーは標準エラー出力に出る。`convert spdx3`、`restore`、`validate`、`check`、`diff`、`drift`、`merge`、`slice`、`notice`、`sign`、`verify` は、標準出力に要約を表示する。

`CONTEXT` は、SPDX 3.0.1 の JSON-LD コンテキストファイルである。リポジトリの `spec-sources/spdx-context.jsonld` にあり、SPDX も <https://spdx.org/rdf/3.0.1/spdx-context.jsonld> で公開している。bomsmith はネットワークを使わないので、どのコマンドでもこのファイルを引数で指定する。

`bomsmith --help` は各コマンドの使い方を、`bomsmith --version` はバージョンを表示する。どちらも標準出力に表示し、終了コード0で終わる。

## SBOM の形式の変換

変換は、SBOM を別の形式で書く。変換先の形式にない値は、別のファイルに保存して、入力の復元に使用できる。

### SBOM の変換

```sh
bomsmith convert FORMAT CONTEXT INPUT OUTPUT REPORT
```

| `FORMAT` | 入力 | 出力 |
| --- | --- | --- |
| `json` | SPDX 2.3 JSON | SPDX 3.0.1 JSON-LD |
| `tv` | SPDX 2.3 tag-value | SPDX 3.0.1 JSON-LD |
| `cdx` | CycloneDX 1.6 JSON | SPDX 3.0.1 JSON-LD |
| `spdx3` | SPDX 3.0.1 JSON-LD | SPDX 2.3 JSON |
| `spdx3-to-cdx` | SPDX 3.0.1 JSON-LD | CycloneDX 1.6 JSON |

`REPORT` は、損失を記録する JSON ファイルである。損失とは、`OUTPUT` が持たない値を指す。SPDX 2.3 と CycloneDX の間で変換する場合は、先に SPDX 3.0.1 へ変換する。

| オプション | 効果 |
| --- | --- |
| `--loss-list FILE` | `bomsmith restore` で入力を元に戻せるように、失われた値を `FILE` に書く。変換にかかる時間は長くなる。 |
| `--fail-on-loss` | 出力だけでは入力の値が元に戻らない場合に、終了コード3で終わる。これは[損失リスト](loss-list.md)の `summary.total` が0でない場合であり、`REPORT` の損失の件数とは異なることがある。この場合も出力は書かれる。 |
| `--tv FILE` | `spdx3` で使うと、文書を tag-value でも書く。文書を tag-value で表せない場合は、すでにある `FILE` を削除して、終了コード1で終わる。 |
| `--repeat-purl` | `json`、`tv`、`cdx` で使うと、それぞれの `software_packageUrl` を、種類が `packageUrl` の `externalIdentifier` としても書く。Package URL を `externalIdentifier` からだけ読むツールに使う。ドキュメントによると、Black Duck がこれにあたる。 |
| `--assume-library` | `spdx3-to-cdx` で使うと、`software_packageUrl` があり用途がないパッケージの種類を `library` と書く。指定しない場合、種類は `application` になる。用途がないパッケージを `metadata.component` に書く場合は、常に `application` になる。`application` を無視するツールに使う。ドキュメントによると、Mend と GitLab がこれにあたる。 |
| `--keep-dependency-scope` | `spdx3` で使うと、`scope` のある `dependsOn` の関係を、`log RUNTIME_DEPENDENCY_OF app` のように、スコープを示す SPDX 2.3 の種類で書く。指定しない場合は `app DEPENDS_ON log` と書き、スコープは損失になる。その出力からは、開発用の依存関係と実行時の依存関係を区別できない。Checkmarx と Mend の文書には `DEPENDS_ON` があり、スコープを示す種類はない。 |
| `--nt FILE` | `json`、`tv`、`cdx` で使うと、出力を N-Triples でも書く。 |
| `--verify` | `spdx3-to-cdx` 以外の形式で使うと、出力を読み直して、変換した文書と比較する。 |

CycloneDX の入力に `metadata.timestamp` がない場合は、実行時の時刻が `created` になる。環境変数 [`SOURCE_DATE_EPOCH`](https://reproducible-builds.org/specs/source-date-epoch/) に1970年からの秒数を設定すると、別の時刻を指定できる。これにより、ビルドで同じ出力を再現できる。

### 入力の復元

```sh
bomsmith restore CONTEXT OUTPUT LOSSES RESTORED REPORT
```

`OUTPUT` と `LOSSES` は、変換の出力と損失リストである。`RESTORED` には元に戻した入力が書かれ、`REPORT` はそれが入力と同じ内容を持つかどうかを示す。入力が tag-value の場合、`RESTORED` は同じ文書の SPDX 2.3 JSON になる。

復元の前に `OUTPUT` を編集してもよい。その場合は編集した内容が損失リストより優先され、失われた値のうち編集後の `OUTPUT` に当てはまらなくなったものは、それぞれ `REPORT` に記録される。編集した内容のうち `RESTORED` にないものも、`REPORT` に記録される。正確な保証は、[損失リストと復元](loss-list.md)に示す。

2つのステップで変換した場合は、最後のステップから先に復元する。それぞれの値を書く場所は、[convert と restore が値を保つ方法](converting.md)に例で示す。

## 検証とチェック

`validate` は、ファイルが形式の仕様に従っているかを確認する。`check` は、内容が標準を満たすかを確認する。

### SBOM の検証

```sh
bomsmith validate FORMAT CONTEXT INPUT REPORT [--sarif FILE]
```

`validate` は、文書がその形式の仕様に従っているかどうかを判定する。判定には、プログラムに組み込まれた公式の規則を使う。

| `FORMAT` | 入力 | 規則 |
| --- | --- | --- |
| `json` | SPDX 2.3 JSON | SPDX 2.3.1 の JSON Schema と、それに続く SPDX 2.3 用の規則 `core` |
| `tv` | SPDX 2.3 tag-value | 同じ規則を、文書の JSON 形式に適用する |
| `cdx` | CycloneDX 1.6 JSON | CycloneDX 1.6 の JSON Schema と、それに続く CycloneDX 用の規則 `core` |
| `spdx3` | SPDX 3.0.1 JSON-LD | SPDX 3.0.1 の JSON Schema と、それに続く `bomsmith check` の規則パック `spdx-3.0.1` と `core` |

SPDX 2.3.1 は SPDX 2.3 の誤りを訂正したバージョンであり、形式は変わらない。CycloneDX 1.5 のように別のバージョンを示す文書には警告が出るが、表の規則はその文書にも適用される。

SPDX 2.3 用の規則 `core` は、JSON Schema では検出できない誤りを検出する。

| 規則 | 結果の意味 |
| --- | --- |
| `spdx2/duplicate-id` | 2つの要素、2つの抽出されたライセンス、または2つの外部文書が、同じ識別子を持つ。 |
| `spdx2/undefined-reference` | 文書にない要素または外部文書を参照している。 |
| `spdx2/license-expression` | ライセンスが正しいライセンス式でないか、その識別子が SPDX License List にない。 |
| `spdx2/undefined-license` | 文書が `LicenseRef-` を定義していないか、その `DocumentRef-` を宣言していない。 |
| `spdx2/package-url`、`spdx2/cpe` | ロケーターが、その種類の構文に従っていない。 |
| `spdx2/checksum-length` | チェックサムの長さが、アルゴリズムの長さと異なる。これは警告である。 |
| `spdx2/file-checksum` | ファイルに SHA1 のチェックサムがない。これは警告である。 |

CycloneDX 用の規則 `core` も、これに近い。

| 規則 | 結果の意味 |
| --- | --- |
| `cyclonedx/duplicate-id` | 文書の2つの部分が、同じ `bom-ref` を持つ。 |
| `cyclonedx/undefined-reference` | 文書にない `bom-ref` を参照している。これは警告である。 |
| `cyclonedx/license-expression` | `expression` が正しいライセンス式でない。 |
| `cyclonedx/package-url`、`cyclonedx/cpe` | `purl` または `cpe` が、その構文に従っていない。 |
| `cyclonedx/checksum-length` | ハッシュの長さが、アルゴリズムの長さと異なる。これは警告である。 |

`tv` の場合、報告には規則の集まり `tag-value` も加わる。これは bomsmith が読めない行を、メンバー `line` で1行ずつ示す。形式に反する行は違反になる。2つある `DocumentComment` の1つ目のように、それ以外の理由で読まれない行は警告になる。ほかの結果が持つのは、文書の JSON 形式での JSON Pointer であり、行番号はない。

このコマンドは規則の集まりごとに1行を表示して、違反が見つかった場合は終了コード1で終わる。`REPORT` の形式は、`check` の報告と同じである。それぞれの結果は、規則、`location` の JSON Pointer、その行と桁、メッセージを持つ。

```json
{
  "rule": "spdx-3.0.1.schema.json#/$defs/prop_Annotation_annotationType/enum",
  "severity": "violation",
  "component": "enum",
  "location": "/@graph/5/annotationType",
  "line": 87,
  "column": 25,
  "value": "nice",
  "message": "the value is not one of \"other\" or \"review\""
}
```

SPDX 3 のオブジェクトに許可されないプロパティがあり、そのオブジェクトまたはその一部に別の違反もある場合、報告には別の違反だけが出ることがある。その違反を修正してから、もう一度検証する。

### 標準に基づく SBOM のチェック

```sh
bomsmith check FORMAT CONTEXT INPUT REPORT [--pack ID]... [--sarif FILE]
```

`FORMAT` は、`validate` と同じく `json`、`tv`、`cdx`、`spdx3` のいずれかである。例えば、次のコマンドは CycloneDX の文書を NTIA Minimum Elements に照らしてチェックする。

```sh
bomsmith check cdx spec-sources/spdx-context.jsonld bom.cdx.json report.json --pack ntia
```

規則パックは、SHACL の規則の集まりである。`spdx3` で `--pack` を指定しない場合は、`spdx-3.0.1` と `core` を適用する。ほかの形式では `--pack` が必須である。このコマンドはパックごとに1行を表示して、違反が見つかったパックがある場合は終了コード1で終わる。`REPORT` には、それぞれの違反が要素と規則とともに記録される。

| パック | 規則 |
| --- | --- |
| `spdx-3.0.1` | SPDX 3.0.1 の公式モデル |
| `core` | ライセンス式の構文など、モデルでは表せないチェック |
| `ntia` | NTIA Minimum Elements（2021）のデータフィールド |
| `cisa` | CISA 2026 Minimum Elements のデータフィールド |
| `cisa-vex` | CISA Minimum Requirements for VEX（2023） |
| `bsi-tr-03183-2` | BSI TR-03183-2 2.1.0 の必須データフィールド |
| `blackduck` | Black Duck SCA が SBOM を読む条件 |
| `mend` | Mend が SBOM を読む条件 |
| `gitlab` | GitLab の依存関係の一覧が SBOM を読む条件 |
| `checkmarx` | Checkmarx One SCA が SBOM を読む条件 |
| `snyk` | `snyk sbom test` が SBOM を読む条件 |

規則は SPDX 3.0.1 を対象とするので、bomsmith はほかの形式を先にメモリ上で変換する。そのため、報告の `focus` は変換後の文書にある要素の IRI である。入力での要素の位置は、`location`、`line`、`column` が示す。`bom-ref` のないコンポーネントのように要素の位置が見つからない場合と、`tv` の場合は、これらのメンバーがない。`check` は、タイムスタンプのない CycloneDX の文書に実行時の時刻を追加しない。したがって、タイムスタンプの規則は、タイムスタンプがないことを検出できる。

標準のためのパックでは、空の文字列、空白だけの文字列、`NOASSERTION` を値とみなさない。`NONE` は、ないことを述べているので値とみなす。同じ識別子を持つ2つのパッケージのような形式の誤りは `validate` が検出するので、先に `validate` を実行する。

標準のためのパックは草案であり、その標準に詳しい人のレビューをまだ受けていない。

#### 製品が読まないコンポーネントの検出

商用の製品は、有効な SBOM のコンポーネントでも、メッセージを表示せずに無視することがある。このようなコンポーネントを取り込みの前に検出するには、製品のパックを適用する。

```sh
bomsmith check json spec-sources/spdx-context.jsonld sbom.spdx.json report.json --pack mend
```

報告の結果には、次のどちらかの重大度がある。

- 違反は、製品がそのコンポーネントを無視するか、識別しないことを示す。例えば、Checkmarx は Package URL のないコンポーネントを無視する。
- 警告は、結果が製品の設定、形式、バージョンによって変わること、またはドキュメントに結果の記載がないことを示す。

パックの規則は、2027-01-02 の時点で各製品の公開ドキュメントにあった条件である。bomsmith を実際の製品でテストしたことはない。パックは、SBOM の次の部分をチェックしない。

- SBOM のただ1つのルートである製品自体。ルートが複数ある SBOM では、それぞれのルートをチェックする。
- CycloneDX の `file` 型のコンポーネントと、CycloneDX のサービス。
- CycloneDX のコンポーネントの位置。GitLab はほかのコンポーネントの中にあるコンポーネントを無視するが、パック `gitlab` はこれを報告しない。
- ファイルの形式、形式のバージョン、ファイルの大きさ。

Black Duck が VEX を読むのは SPDX 3.0 だけである。SBOM がほかの形式の場合、パック `blackduck` の VEX についての結果は、`convert` の出力に当てはまる。

自分の組織の規則でチェックする場合は、[規則パックを書く](custom-packs.md)。

## 比較、マージ、分割

これらのコマンドは、SPDX 2.3、SPDX 3.0.1、CycloneDX を読む。ただし、`slice` が読むのは SPDX 3.0.1 だけである。

### 2つの SBOM の比較

```sh
bomsmith diff CONTEXT OLD NEW REPORT
```

`OLD` と `NEW` の形式は異なっていてもよい。各ファイルの形式は、bomsmith が判定する。例えば次のコマンドは、2つのリリースを比較する。

```sh
bomsmith diff spec-sources/spdx-context.jsonld app-1.0.spdx.json app-1.1.cdx.json diff.json
```

このコマンドは、差分のあるコンポーネントを1行ずつ表示してから、件数を表示する。

```text
- left-pad 1.3.0
+ zlib 1.3.1
~ openssl 3.0.1: version: 3.0.1 -> 3.0.2; concludedLicense: Apache-2.0 -> (none)
? lodash 3.0.0, lodash 4.0.0 -> lodash 4.1.0, lodash 5.0.0
components: added=1 removed=1 changed=1 ambiguous=1
relationships: added=1 removed=1
not compared: relationships=4
```

`-` は削除、`+` は追加、`~` は変更されたコンポーネントを示す。`?` は、どのコンポーネントがどれに変わったかを bomsmith が決められないグループである。最後の行は、このグループのコンポーネントの関係など、bomsmith が比較できないものの数である。`REPORT` は、同じ内容の JSON に、識別子、Package URL、個々の関係を加えたものである。SBOM に差分があっても、`diff` は0で終わる。

識別子、並び順、作成日時だけの違いは、差分として扱わない。比較するフィールドと、2つの SBOM から同じコンポーネントを見つける規則は、[diff と drift が SBOM を比較する方法](comparing.md)で、図を使って規定する。同じソフトウェアでも、ツールが異なれば SBOM の書き方も異なる。できるだけ、同じツールで作成した SBOM を比較する。

### 承認されていない変更の検出

```sh
bomsmith drift CONTEXT APPROVED CURRENT REPORT [--policy FILE] [--sarif FILE]
```

`drift` は、承認済みの SBOM と、同じソフトウェアの新しい SBOM を比較する。ポリシーで許可されていない変更があると1で終わるので、ビルドをそこで止められる。bomsmith はシステムをスキャンしない。新しい SBOM は、承認済みの SBOM と同じツールで作成する。

`--policy` を指定しない場合は、`diff` が検出する変更がすべて違反になる。ダウンロード場所のように `diff` が比較しないフィールドの変更は、`drift` でも検出しない。ポリシーは TOML ファイルであり、許可する変更ごとに1つの項目を書く。

```toml
[[allow]]
change = "changed"
purl = "pkg:deb/debian/*"
fields = ["version", "purl", "hashes"]
update = "patch"
reason = "Security updates of Debian"
expires = 2027-06-30

[[allow]]
change = "added"
name = "ca-certificates"
reason = "Ticket 1234"
```

スキャナーは、`distro=debian-12.11` のような OS のバージョンを、各 Package URL に書くことがある。この場合に OS を更新すると、`drift` は変わっていないパッケージも報告する。次の項目は Package URL の変更を許可する。バージョンの変更は違反のまま残る。

```toml
[[allow]]
change = "changed"
purl = "pkg:deb/debian/*"
fields = ["purl"]
reason = "The Package URL has the version of Debian"
```

| キー | 意味 |
| --- | --- |
| `change` | `added`、`removed`、`changed`、`ambiguous`、`relationship-added`、`relationship-removed` のいずれか。必須。 |
| `name`、`purl` | 対象のコンポーネント。少なくとも一方が必須で、両方を書いた場合は両方に一致する必要がある。末尾の `*` は、任意の続きを表す。バージョンのない `purl` は、すべてのバージョンに一致する。`repository_url`、`download_url`、`vcs_url` は別の入手元を示すので、これらを含む Package URL は、`?` のない `purl` には一致しない。変更されたコンポーネントは、承認済みの SBOM の値が一致し、さらに新しい名前とパッケージが同じであるか、一致する必要がある。`ambiguous` の場合は、グループのすべてのコンポーネントが一致する必要がある。関係の場合は、その起点のコンポーネントが対象になる。 |
| `reason` | 変更を許可する理由。必須。 |
| `fields` | `changed` だけで使う。変わってもよいフィールドを、`diff` の報告にある名前で指定する。省略した場合は、どのフィールドが変わってもよい。 |
| `update` | `changed` だけで使う。`patch` ではバージョンの最初の2つの数、`minor` では最初の1つの数が同じでなければならない。バージョンは、Package URL に含まれるものも含めて、新しくなる必要がある。数だけが異なる必要があるので、`1.2.3` から `1.2.4-beta` への変更には一致しない。 |
| `expires` | 項目の有効期限の日付（UTC）。この日を過ぎると、変更は再び違反になる。 |

知らないキーや誤った値はエラーになるので、入力の誤りによって変更が許可されることはない。同じコンポーネントかどうかは、`diff` と同じ規則で判定する。追加または削除されたコンポーネントの関係は、別の違反としては報告しない。ただし、値がすべて同じ別のコンポーネントが両方の SBOM にある場合は報告する。

`REPORT` と SARIF ファイルの形式は、`check` と同じである。比較できないフィールドと関係の数は警告で示し、どの変更にも一致しない項目は情報として示す。`SOURCE_DATE_EPOCH` が設定されている場合、`drift` は今日の代わりにその日付を使う。

### SBOM のマージ

```sh
bomsmith merge CONTEXT OUTPUT REPORT [--policy FILE] [--name NAME] [--namespace IRI] OLD NEW...
```

`merge` は、製品の各部分の SBOM のような2つ以上の SBOM から、1つの SPDX 3.0.1 の SBOM を作成する。`merge` は後の入力ほど新しいことを前提とするため、古いものから新しいものの順に指定する（[入力の順序](merging.md#入力の順序)）。入力の形式は異なっていてもよい。入力のコンポーネントと関係は、すべて出力に含まれる。`merge` が複数の入力に同じコンポーネントを見つけた場合は、1つにまとめて、すべての入力の関係を付ける。

Package URL とバージョンが同じコンポーネントと、それより弱い3つの規則のいずれかで対応するコンポーネントを、同じものと判定する。出力に名前とバージョンが同じコンポーネントが複数ある場合は、`info:` で始まる行にその数を示し、報告の `repeated` にそのリストを示す。

片方の入力に依存先がないという記述があり、別の入力に依存関係がある場合は、依存関係を出力に書いて、`info:` の行で知らせる。コンポーネント、値、関係の規則は、[merge が SBOM をまとめる方法](merging.md)で、図を使って規定する。

値を1つしか持てないフィールドで2つの入力の値が異なる場合、`merge` はその相違をリストに示し、出力を書かずに1で終わる。値がない場合と `NOASSERTION` の場合は、相違とみなさない。ポリシーは TOML ファイルであり、どちらの入力の値を使うかを指定する。

```toml
[[resolve]]
field = "supplier"
name = "openssl*"
use = "last"
reason = "The SBOM of the vendor comes last"

[[resolve]]
field = "comment"
use = "first"
reason = "Only a note of the tool"
```

| キー | 意味 |
| --- | --- |
| `field` | 対象のフィールド。報告にある名前で指定する。`*` はすべてのフィールドを表す。必須。 |
| `use` | `first` ではコマンドラインで先に書いた入力（古いほう）の値、`last` では後に書いた入力の値を使う。必須。 |
| `reason` | その入力の値を使う理由。必須。 |
| `name` | コンポーネントの名前とバージョン。例えば `openssl 3.0.11` と書く。末尾の `*` は、任意の続きを表す。どちらの入力での名前を書いてもよい。`name` を省略した場合は、すべてのコンポーネントが対象になる。 |

同じ製品の同じ脆弱性に、`affects` と `doesNotAffect` のような異なる判定を付けた2つの VEX の記述も、相違とみなす。このフィールドは `vexStatus` であり、`name` には `CVE-2026-0001` のような脆弱性の識別子も指定できる。出力には、ポリシーで選んだ入力の記述だけが残る。

一致する項目が複数ある場合は、最初の項目に従う。報告には、ポリシーで決まったものも含めて、すべての相違を両方の値とともに示す。これにより、出力に含まれない値も報告には残る。

出力は、新しい文書と、すべての入力のルート要素を持つ1つの新しい `software_Sbom` を含む。この2つの作成者は bomsmith であり、ほかの要素は、最初に現れた入力での作成者と日時を維持する。新しい文書の名前は `--name` で、識別子の先頭は `--namespace` で指定する。省略した場合、`merge` は入力の名前を並べて名前とし、入力の文書から識別子を作る。

コメントや `software_sbomType` のような、1つの入力だけにあるその入力全体についての記述は、新しい `software_Sbom` への注釈に移す（[入力全体についての記述](merging.md#入力全体についての記述)）。出力に残らないものは、報告の `leftOut` に示す。例えば、ほかの入力が適合しないプロファイルがこれにあたる。

入力は、マージの前に SPDX 3 へ変換される。SPDX 2.3 の値のうち SPDX 3 にないものは、その種類を警告に示す。CycloneDX の SBOM をマージした結果を CycloneDX へ戻すと、2つのサービスや脆弱性の `bom-ref` が同じになることがある。この重複は `validate cdx` で検出できる。

入力には、`vex to-spdx3` で作った VEX 文書も指定できる。その判定は、SBOM の対応するコンポーネントに結び付く。どの SBOM にもないコンポーネントへの判定がある場合は、そのコンポーネントも出力に加え、名前を警告で示す。

1つの IRI が2つの入力で別の要素を指す場合、`merge` は2で終わる。その場合は、どちらかの入力の名前空間を変更する。

### SBOM の一部の取り出し

```sh
bomsmith slice CONTEXT INPUT OUTPUT REPORT --root COMPONENT... [--up] [--depth N] [--type TYPE...]
  [--scope SCOPE...] [--drop-references] [--name NAME] [--namespace IRI]
```

`slice` は、`--root` で指定したコンポーネントと、その構成要素や依存先をすべて含む SPDX 3.0.1 の SBOM を作成する。SBOM のうち1つの製品に関する部分だけを顧客に渡す場合に使用する。

`INPUT` は SPDX 3.0.1 のファイルである。ほかの形式の SBOM では、[`bomsmith convert`](#sbom-の変換) の出力を `INPUT` に指定する。

`COMPONENT` には、`openssl` のような名前、`openssl 3.0.11` のような名前とバージョン、`pkg:deb/debian/openssl` のような Package URL、要素の IRI のいずれかを指定する。末尾の `*` は任意の続きを、バージョンのない Package URL はすべてのバージョンを表す。複数のコンポーネントが一致する場合は、すべてが対象になる。対象は、報告の `roots` に示す。一致するものがない場合は2で終わる。

| オプション | 意味 |
| --- | --- |
| `--up` | 構成要素の代わりに、指定したコンポーネントを使用している側を取り出す。 |
| `--depth N` | 指定したコンポーネントから、最大で `N` 個の関係をたどる。 |
| `--type TYPE` | `dependsOn` のような、指定した SPDX 3 の種類の関係だけをたどる。 |
| `--scope SCOPE` | `runtime` のような、指定したスコープの関係と、スコープのない関係だけをたどる。`--scope runtime` は、製品の実行に必要なコンポーネントを取り出す。 |
| `--drop-references` | 出力に含まれない構成要素の識別子を除く。 |

`--root`、`--type`、`--scope` は複数回指定できる。

予想より手前で停止した可能性がある場合、`slice` はその理由を `info:` の行に示す。例えば、コンポーネントがどの製品の構成要素であるかを書いていない SBOM がこれにあたる。探索する関係、スコープとビルドと CycloneDX の印の扱い、停止する条件は、[slice がコンポーネントを選択する方法](slicing.md)で規定する。

残ったコンポーネントの作成者、ライセンス、注釈、脆弱性、VEX の記述は出力に含まれる。一方、そのコンポーネントを使用している側のコンポーネントを指す関係は、出力に含まれない。VEX の記述などの関係が、出力に含まれないコンポーネントも指していた場合は、その関係は残ったものだけを指す。このとき、完全性は `incomplete` になる。製品の一部についての記述では、その部分の識別子が残る。

`--depth`、`--type`、`--scope`、`--up` を指定すると、残ったコンポーネントの構成要素が出力に含まれないことがある。その場合も、関係には構成要素の識別子が残る。要素がこのファイルにないことは、`ExternalMap` で示す。`--drop-references` は、これらの識別子を除く。その部分についての VEX の記述は、製品全体の判定に変わらないように、記述ごと除く。除いた数は、報告の `referencesDropped` に示す。

`slice` は、自由記述の文章と、残った要素の識別子を変更しない。識別子は製品の名前を含むことがあるため、出力を渡す前に内容を確認する。残った要素の作成者も出力に含まれる。例えば、SBOM を作成した組織がこれにあたる。

`bomsmith convert cdx` が書いたファイルには、SPDX 3 にない CycloneDX のデータも含まれる。出力に含まれないものがある場合、`slice` は、このデータのうち、ほかのコンポーネントを指す可能性があるものを除く。例えば、pedigree がこれにあたる。除いたものは、報告の `leftOut` に示す。

出力は、bomsmith を作成者とする新しい文書を持つ。文書のコメントは、より大きな SBOM の一部であることを示す。`--name` と `--namespace` の働きは `merge` と同じである。

## リリースの準備

これらのコマンドは、リリースに添付するファイルの作成と、SBOM の署名の検証を行う。

### ライセンス掲示の作成

```sh
bomsmith notice CONTEXT INPUT OUTPUT REPORT [--format (txt|csv|html|md)]... [--license-texts DIR]
  [--files] [--fail-on-missing]
```

`notice` は、第三者のソフトウェアを示すためにリリースに添付する掲示を作成する。この掲示は、各パッケージの名前、バージョン、ライセンス、著作権表示、帰属表示と、ライセンスの本文を含む。同じ本文は1回だけ載せる。

`OUTPUT` には、拡張子のない名前を指定する。同じ内容の掲示をすべての形式で書き、形式の名前がファイルの拡張子になる。例えば `OUTPUT` が `NOTICE` の場合は、`NOTICE.txt`、`NOTICE.csv`、`NOTICE.html`、`NOTICE.md` を書く。`--format` を付けると、指定した形式だけを書く。

`notice` は、結論されたライセンス（concluded）を使用し、それがない場合は宣言されたライセンス（declared）を使用する。本文が SBOM にあれば、それを使用する。SPDX License List のライセンスの本文が SBOM にない場合は、[license-list-data](https://github.com/spdx/license-list-data) をダウンロードして、そのディレクトリ `text` を `--license-texts` で指定する。

```sh
git clone --depth 1 --branch v3.29.0 https://github.com/spdx/license-list-data
bomsmith notice spdx-context.jsonld app.spdx.json NOTICE report.json --license-texts license-list-data/text
```

| オプション | 意味 |
| --- | --- |
| `--format FORMAT` | この形式だけを書く。`txt`、`csv`、`html`、`md`（Markdown）のいずれかを指定する。複数の形式を選択する場合は、オプションを繰り返す。 |
| `--license-texts DIR` | SBOM にないライセンスの本文を、このディレクトリから読む。 |
| `--files` | ファイルとスニペットも載せる。これらは独自のライセンスと著作権表示を持つことがある。 |
| `--fail-on-missing` | 不足がある場合は3で終わる。 |

CSV のファイルは、カンマで区切る。文書の名前、各コンポーネント、各ライセンス本文が、それぞれ1行になる。列 `kind` は `document`、`component`、`licenseText` のいずれかであり、コンポーネントの `licenseTexts` は、本文の行の `name` を示す。`count` は同じ内容のコンポーネントの数で、空のセルは SBOM にない値を表す。Excel で文字が正しく表示されるように、ファイルはバイト順マーク付きの UTF-8 で書く。

`=`、`+`、`-`、`@` とその全角文字で始まるセルには、先頭に `'` を付ける。表計算ソフトがセルを数式として実行する可能性があるためである。例えば、名前 `@angular/core` は `'@angular/core` になるが、`packageUrl` には正確な名前が残る。この対策は、カンマを区切り文字として読む場合にだけ有効である。Excel のセルに入るのは32,767文字までなので、これより長いライセンス本文は別の形式で読む。

`notice` は推測で補わない。ライセンスか著作権表示のないパッケージと、本文のないライセンスは、報告の `missing` に示す。多くのスキャナーは著作権表示を書かないので、このリストは長くなることが多い。不足している文章は、パッケージのソースから取得して SBOM に追加する。

`Not MIT licensed` のように、ライセンス式の形で書かれていないライセンスは、全体を1つの名前として `missing` に示す。必要な本文を判断できないためである。

掲示には、ビルドだけに必要なものも含めて、SBOM のすべてのパッケージが載る。リリースに含まれるパッケージがそれより少ない場合は、先に [`slice`](#sbom-の一部の取り出し) を `--scope runtime` を付けて実行し、その出力を `notice` に渡す。この掲示は法的な助言ではなく、ライセンスの義務を満たすことを保証しない。

### SBOM への署名

```sh
bomsmith sign INPUT SIGNATURE --key FILE
bomsmith verify INPUT SIGNATURE --key FILE
```

`sign` は、ファイル `INPUT` の署名を新しいファイル `SIGNATURE` に書く。`INPUT` は変更せず、その形式は問わない。`verify` は、公開鍵と対になる秘密鍵で署名が作られたことと、ファイルが変更されていないことを検査する。両方を満たす場合は0で、満たさない場合は1で終わる。

鍵のファイルは `--key` で指定する。`sign` にはパスワードのない P-256 の秘密鍵（PKCS #8 の PEM 形式）が、`verify` には公開鍵が必要である。これらの鍵は OpenSSL で作成できる。

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out sbom.key
openssl pkey -in sbom.key -pubout -out sbom.pub
bomsmith sign app.spdx.json app.spdx.json.sigstore.json --key sbom.key
bomsmith verify app.spdx.json app.spdx.json.sigstore.json --key sbom.pub
```

秘密鍵は公開しない。パスワード付きの鍵を使用する場合は、OpenSSL に鍵を読み込ませる。これにより、保護されていない鍵がディスクに残らない。

```sh
openssl pkey -in locked.key | bomsmith sign app.spdx.json app.spdx.json.sigstore.json --key /dev/stdin
```

公開鍵は、SBOM とは別の経路で受信者に渡す。3つのファイルを同じ経路で渡すと、SBOM、署名、鍵をまとめて差し替えられる可能性がある。

署名の対象は、ファイルのバイト列である。変換、マージ、スライス、空白の変更をした場合は、新しいファイルに署名し直す。署名は時刻を含まない。また、bomsmith は鍵が失効したかどうかを確認しない。

署名のファイルは [Sigstore bundle](https://docs.sigstore.dev/about/bundle/) であり、受信者は [cosign](https://github.com/sigstore/cosign) 3 でも検証できる。

```sh
cosign verify-blob-attestation --key sbom.pub --bundle app.spdx.json.sigstore.json \
  --type urn:bomsmith:signature:v1 --rekor-threshold=0 app.spdx.json
```

bomsmith はオフラインで動作し、Sigstore の公開ログに記録しない。そのため、`--rekor-threshold=0` が必要である。

## VEX 文書の管理

`vex` のコマンドは、製品の VEX の判定を別のファイルで管理する。`vex merge` が判定を選択する規則と、`vex drift` が判定を報告する条件は、[vex コマンドが判定を選択して確認する方法](vex.md)で、図を使って規定する。

### VEX 文書の読み取り

VEX 文書は、製品が脆弱性の影響を受けるかどうかを示す。bomsmith は [OpenVEX](https://github.com/openvex/spec) 0.2 と [CSAF](https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html) 2.0 を読む。CSAF では、カテゴリが `csaf_vex` の文書を読む。別のカテゴリの CSAF 文書は、カテゴリ名を示す警告を表示して無視する。

```sh
bomsmith vex validate CONTEXT INPUT REPORT [--sarif FILE]
bomsmith vex to-spdx3 CONTEXT INPUT OUTPUT REPORT
```

`vex validate` は、`INPUT` をその形式の公式 JSON Schema だけで検査する。形式は内容から判別し、OpenVEX 0.2、CSAF 2.0、CycloneDX 1.6、SPDX 3.0.1 に対応する。`REPORT` の形式は `validate` の報告と同じである。CSAF の場合は、CSAF の仕様の6節にあるテストを実行していないことも `REPORT` に記載する。

`vex to-spdx3` は、OpenVEX か CSAF の文書の判定を SPDX 3.0.1 の文書として書く。OpenVEX の場合、出力のパッケージは、判定に書かれた Package URL の名前とバージョンを持つ。CSAF の場合は、`product_name` と `product_version` のブランチの値を持つ。ブランチがなければ、Package URL の値を使う。出力は SBOM ではなく、そのことを次の形で示す。

- `software_Sbom` はなく、プロファイルは `security` だけである。`SpdxDocument` のコメントにも、SBOM ではないと書かれている。
- `SpdxDocument` の外部参照は、OpenVEX 文書の `@id` を持つ。CSAF の場合は、カテゴリが `self` の参照の `url` を持つ。
- 判定の `createdBy` は OpenVEX 文書の作者か CSAF 文書の発行者であり、`CreationInfo` のコメントは元の文書を示す。SBOM にマージしても、この2つは残る。

`REPORT` には2つのリストがある。`losses` は、OpenVEX で定義されていないフィールドなど、出力にない値を示す。`warnings` は、SPDX 3 にないハッシュアルゴリズムなど、出力で別の形になった値を示す。製品、脆弱性、既知の状態のいずれかがない判定はエラーになる。`action_statement` のない `affected` と、`justification` も `impact_statement` もない `not_affected` もエラーになる。どちらも、OpenVEX と SPDX 3 で必須の値だからである。

CSAF でも、同じ理由が必要である。`known_affected` の製品には `remediations` の項目が、`known_not_affected` の製品には `flags` の項目かカテゴリが `impact` の脅威が必要である。部品の中の部品を示す製品は、SPDX 3 に書く場所がないためエラーになる。出力には、CVSS 2 と CVSS 3 のスコアも入る。

CycloneDX 文書の VEX の判定を変換する場合は、`bomsmith convert cdx` を使う。

### SBOM からの VEX の判定の取り出し

```sh
bomsmith vex extract CONTEXT SBOM REPORT [--openvex FILE] [--csaf FILE [CSAF OPTIONS]] [--sbom FILE]
```

`vex extract` は、SBOM に含まれる VEX の判定を、`--openvex` のファイルに OpenVEX 0.2 の文書として、`--csaf` のファイルに CSAF 2.0 の文書として書く。両方を同時に指定できる。CSAF OPTIONS は「[CSAF の書き出し](#csaf-の書き出し)」で説明する。`SBOM` には、`merge` が読む形式のほか、`vex to-spdx3` で作った文書も指定できる。VEX の判定がない SBOM はエラーになる。

`--sbom FILE` を指定すると、セキュリティの要素を除いた SBOM も SPDX 3.0.1 で書く。除く対象は、脆弱性、VEX、CVSS、EPSS、SSVC などのすべての評価と、脆弱性を指す関係である。セキュリティ勧告のアドレスなど、パッケージの外部参照は残る。`vex to-spdx3` の文書のように、入力のルートが VEX の判定だけの場合は、SBOM が残らないため `--sbom` はエラーになる。

`REPORT` の `openvex.losses` は、OpenVEX の文書にない値を示す。例えば、CVSS のスコア、脆弱性への注釈、作者が撤回した判定、VEX の判定がない脆弱性が該当する。`openvex.warnings` は、スキャナーが照合できない、Package URL のない製品を示す。`removed` は、`--sbom` の SBOM から除いた要素の数を示す。

OpenVEX の作者は、文書全体で1つである。SBOM の判定に複数の作者がいる場合は、`author` に全員を書き、警告で示す。

### VEX 文書のマージ

```sh
bomsmith vex merge CONTEXT OUTPUT REPORT --to (openvex|csaf|spdx3) [--policy FILE] [CSAF OPTIONS] INPUT INPUT...
```

`vex merge` は、複数の VEX 文書を1つにまとめる。入力には、OpenVEX と CSAF のほか、VEX の判定を含む SPDX 3 か CycloneDX の SBOM を指定できる。出力の形式は `--to` で指定する。出力に入るのは、VEX の判定と、判定の対象の製品だけである。脆弱性と製品の組ごとに、次の順で判定を1つ選ぶ。

1. 同じ作者の判定が食い違う場合は、最も新しい判定を採用する。
2. 作者が違う判定の状態が食い違う場合は、ポリシーで決める。
3. 残った判定の状態が同じ場合は、最も新しい判定を採用する。

1つの入力が `security_withdrawnTime` で撤回した判定は、どの入力の判定も採用しない。対象になるのは、IRI が同じ判定である。

`--to csaf` では、出力の製品の CVSS 2 と CVSS 3 のスコアも書く。同じ脆弱性と製品のスコアが入力によって違う場合は、採用した判定と同じ入力のスコアを書く。その入力にスコアがない場合は、最後の入力のスコアを書く。`REPORT` は、書かなかったスコアを示す。

同じ製品かどうかは、`merge` と同じ規則で判断する。同じ脆弱性かどうかは CVE 識別子で判断し、CVE がない場合は別の識別子を使う。製品の一部への判定と、製品全体への判定は比較しない。

```toml
authors = ["security@example.com", "Upstream *"]

[[exception]]
vulnerability = "CVE-2026-0001"
product = "pkg:npm/a@1.0"
author = "Upstream *"
reason = "The upstream project tested this version"
```

`authors` では、先に書いた作者を優先する。作者は名前かメールアドレスで指定し、末尾の `*` は任意の文字列を表す。`exception` は `authors` より優先される。この項目には、`author`、`reason` と、`vulnerability` か `product` が必要である。`product` には、Package URL か、名前とバージョンを指定する。Package URL のバージョンは省略できる。

ポリシーで決まらない場合、`vex merge` は判定を表示して、出力を書かずに終了コード1で終わる。`REPORT` の `lost` は、採用しなかった判定とその理由を示す。`differences` は、脆弱性の説明など、入力の間で異なるその他の値を示す。この場合は、先の入力の値を採用する。

### CSAF の書き出し

`vex extract --csaf FILE` と `vex merge --to csaf` は、カテゴリが `csaf_vex` の CSAF 2.0 の文書を書く。CSAF の必須項目には、SBOM にない値がある。その値は、CSAF OPTIONS として指定する。

```sh
bomsmith vex extract spdx-context.jsonld app.cdx.json report.json --csaf example-2026-0001.json \
  --publisher-name "Example Security" --publisher-namespace https://example.com --publisher-category vendor \
  --title "VEX of app 2.1.0" --tracking-id EXAMPLE-2026-0001 --tracking-status final \
  --revision-summary "Initial version" --default-note "See the CVE record."
```

| オプション | CSAF での値 |
| --- | --- |
| `--publisher-name` | 発行者の名前 |
| `--publisher-namespace` | 発行者の IRI。Web サイトのアドレスなどを指定する |
| `--publisher-category` | `coordinator`、`discoverer`、`other`、`translator`、`user`、`vendor` のいずれか |
| `--title` | 文書のタイトル |
| `--tracking-id` | 文書の識別子。バージョンが変わっても同じ値を使う |
| `--tracking-status` | `draft`、`final`、`interim` のいずれか |
| `--revision-summary` | このバージョンでの変更の要約 |
| `--note CVE=TEXT` | 1つの脆弱性の注記。説明がある場合は置き換える。複数回指定できる |
| `--default-note` | 説明も `--note` もない、すべての脆弱性の注記 |
| `--previous FILE` | 新しい文書で置き換える、前の CSAF 文書 |

端末で実行した場合は、不足している値をコマンドが質問する。角括弧の中の候補は、Enter キーで採用できる。最後に、同じ回答になるオプションを表示する。CI のように端末がない場合は、不足しているオプションを表示し、何も書かずに終了コード2で終わる。

`--previous` を指定すると、発行者、タイトル、識別子、状態、改訂履歴を前の文書から引き継ぎ、バージョンを1つ上げる。この場合も `--revision-summary` は必要である。CSAF のファイルから `vex to-spdx3` で作った文書も、これらの値を持つ。そのため、その文書から書いた CSAF は、元のファイルの次のバージョンになる。

状態が `not_affected` の判定には正当化の理由か影響の説明が、`affected` の判定には対応の説明が必要である。これらの理由は判定の作者にしか書けない。そのため、不足している場合は該当する判定を表示し、何も書かない。SBOM の判定が互いに矛盾する場合も、`vex extract --csaf` は判定を表示して何も書かない。この場合は、`vex merge` でポリシーを指定する。

対応の説明は、カテゴリが `mitigation` の対応策になる。ただし、`vendor_fix: Update to 2.1.1` のように CSAF のカテゴリで始まる行には、そのカテゴリを使う。

`REPORT` は、EPSS のスコアや CycloneDX の SBOM の CVSS の評価など、CSAF の文書にない値を示す。次の警告も出力する。

- 製品に Package URL も CPE もないため、スキャナーが照合できない。
- ファイル名が、CSAF の規則で識別子から決まる名前と異なる。
- 判定に、発行者と違う作者か、独自の日時がある。CSAF の発行者と日時は、文書全体で1つである。

マージした後は、CSAF の入力にある脅威や対応策の `url` がどの製品のものかを判断できない。そのため、これらは出力に書かず、`REPORT` に示す。

出力は CSAF のスキーマで検査する。CSAF の仕様の6節にあるテストは実行しない。

### VEX 文書の比較

```sh
bomsmith vex diff CONTEXT OLD NEW REPORT
```

`vex diff` は、`NEW` で追加、削除、変更された判定を表示する。入力には、OpenVEX と CSAF のほか、VEX の判定を含む SPDX 3 か CycloneDX の SBOM を指定できる。1つの判定は、1人の作者が、1つの製品の1つの脆弱性について述べた内容である。同じ製品と脆弱性について、同じ作者の判定がファイルに複数ある場合は、最も新しい判定を比較する。

比較するのは、状態、根拠、影響の説明、状態の補足、対応の内容である。`REPORT` の `onlyTimeChanged` は、時刻だけが変わった判定の件数を示す。違いがあっても、終了コードは0である。

### 見直しが必要な VEX の判定の検出

```sh
bomsmith vex drift CONTEXT VEX SBOM REPORT [--approved FILE] [--detected FILE]... [--policy FILE] [--sarif FILE]
```

`vex drift` は、`VEX` の判定を、今の SBOM である `SBOM` と照合する。違反を検出すると終了コード1で終わるため、CI のジョブを止められる。

| 検出項目 | 意味 | 重大度 |
| --- | --- | --- |
| `version-changed` | 判定の対象の製品か部品が、SBOM には別のバージョンでしか存在しない。 | 違反 |
| `fixed-but-detected` | 判定は `fixed` だが、スキャナーがその脆弱性をまだ検出している。`--detected` が必要である。 | 違反 |
| `basis-changed` | 判定は `not_affected` だが、製品、部品、またはそれらが必要とするものが承認後に変わった。`--approved` が必要である。 | 違反 |
| `conflict` | 判定が食い違い、ポリシーでも決まらない。 | 違反 |
| `product-gone` | 判定の対象の製品か部品が SBOM にない。 | 警告 |
| `undecided` | スキャナーが検出した脆弱性について、判定がない。`--detected` が必要である。 | 警告 |

`--approved` には、判定を承認した時点の SBOM を指定する。`vex drift` は、両方の SBOM で `contains` や `dependsOn` などの関係を最後までたどる。比較するのはバージョンである。両方の SBOM に同じアルゴリズムのハッシュがある場合は、ハッシュも比較する。設計、開発、ビルド、テストのための関係は対象にしない。

ツールや形式が違うと、記載されるコンポーネントと関係も変わる。このため、2つの SBOM は同じツールを使い、同じ形式で作成する。

`--detected` には、CycloneDX、SPDX 3、OpenVEX、CSAF のいずれかで書かれたスキャナーの結果を指定する。このオプションは複数回指定できる。スキャナーが製品の部品を示している場合は、製品についての判定がその部品にも適用される。例えば Trivy では、`trivy image --format cyclonedx --scanners vuln` でこの形式のファイルを作成できる。`--policy` の形式は `vex merge` と同じである。

バージョンのない Package URL への判定は、すべてのバージョンを対象とする。製品への判定は、その製品が必要とするものからスキャナーが検出した脆弱性も対象に含む。オプションを省略した場合は、確認できなかった項目を `not-checked` で示す。

## 結果の形式と終了コード

この節の内容は、複数のコマンドに共通する。

### SARIF 形式での結果の出力

`validate`、`check`、`drift`、`vex validate`、`vex drift` で `--sarif FILE` を指定すると、結果を SARIF 2.1.0 でも書く。GitHub などのコードスキャンのサービスは、このファイルを SBOM の該当する行に表示できる。違反は `error`、警告は `warning` になる。ファイルには `INPUT` のパスがそのまま入るので、リポジトリのルートからのパスで指定する。位置のない結果は1行目になる。GitHub が1つのファイルで受け付ける結果は、25,000件までである。

### 終了コード

| コード | 意味 |
| --- | --- |
| 0 | コマンドが成功した。`restore` は、`givesInputBack` が `false` の場合も0で終わる。 |
| 1 | `validate`、`check`、`drift`、`vex validate`、`vex drift` のいずれかが違反を検出したか、`--verify` が違いを検出したか、`--tv` の文書を tag-value で表せないか、`merge` か `vex merge` がポリシーで決まらない相違を検出したか、`verify` が有効でない署名を検出した。 |
| 2 | 引数が誤っているか、ファイルを読み書きできないか、入力が[上限](conversion-rules.md#13-入力の上限)を超えているか、VEX の判定を出力の形式で書けない。 |
| 3 | `--fail-on-loss` の指定があり、損失リストの `summary.total` が0でない。または、`--fail-on-missing` の指定があり、`notice` に不足がある。 |

### 規則の表示

`bomsmith rules` と `bomsmith rules-to-spdx2` は、SPDX 2.3 と SPDX 3.0.1 の間の規則を表示する。`bomsmith tables` は値の対応表を、`bomsmith cdx-tables` は CycloneDX の対応表を表示する。`bomsmith loss-list-schema` は、損失リストの JSON Schema を表示する。
