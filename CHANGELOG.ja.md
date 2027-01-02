# 変更履歴

[English](CHANGELOG.md)

このファイルは、bomsmith の各バージョンの変更のうち、利用者に影響するものを示す。

## 未リリース

### 追加

- `check` に、規則パック `blackduck`、`mend`、`gitlab`、`checkmarx`、`snyk` を追加した。各製品の公開文書で読み飛ばすとされているコンポーネントを検出する。
- SPDX 3.0.1 を出力する `convert` に、オプション `--repeat-purl` を追加した。各 `software_packageUrl` を `externalIdentifier` にも書く。
- `convert spdx3-to-cdx` に、オプション `--assume-library` を追加した。Package URL があって用途がないパッケージの種類を、`application` ではなく `library` と書く。
- `convert spdx3-to-cdx` は、パッケージの `software_packageUrl` を繰り返すだけの `externalIdentifier` を、損失として報告しない。
- 規則パックから `purl.type` を呼び出せる。Package URL の種類を小文字で返す。

### 変更

- `convert spdx3` は、スコープのある `dependsOn` の関係を、パッケージから依存先への `DEPENDS_ON` で書く。以前は、`RUNTIME_DEPENDENCY_OF` のような、スコープを示す逆向きの種類で書いていた。スコープは損失になるため、`--fail-on-loss` の終了コードは 3 になり、`restore` がスコープを元に戻す。オプション `--keep-dependency-scope` を指定すると、スコープを示す種類で書く。指定しない場合、依存先が `NONE` か `NOASSERTION` の、スコープのある依存関係も書く。以前は書いていなかった。
- SPDX 2.3 への変換は、文書が記述する対象を `DESCRIBES` の関係だけで示す。以前の JSON の出力は、SPDX 2.3.1 で非推奨になった `documentDescribes` を使っていた。`DESCRIBES` の関係だけを持つ SPDX 2.3 の文書は、フィールドが増えずに元に戻る。`documentDescribes` を持つ文書では、各メンバーが損失（`relationship-source`）になり、`restore` がこのフィールドを元に戻す。
- `BlackDuck-Component` のように SPDX 3 が定義していない SPDX 2.3 の外部参照の種類を、変換で残す。種類は `externalRef` のコメントにあり、SPDX 2.3 への変換がそこから読み取る。以前は、種類が `other` になっていた。また、種類が `other` の `externalRef` に1単語のコメントがある場合も、そのコメントが SPDX 2.3 での種類になる。
- `convert spdx3-to-cdx` は、Black Duck の識別子を、Black Duck の文書にあるプロパティとしても書く。
- `restore` には、損失リストを書いたときと同じバージョンの bomsmith を使用する。0.2.1 以前の損失リストには `documentDescribes` がないため、このバージョンではこのフィールドを元に戻せない。その場合、`givesInputBack` は `false` になる。
- 編集した出力の値が元に戻らない場合、`restore` は `warning:` の行を表示する。例えば、SPDX 2.3 に戻すときの `supportLevel` がこれにあたる。報告の `lostEdits` に、これらの値のリストがある。以前は、このような編集がメッセージなしに失われていた。
- 出力からファイルまたはその関係を削除した場合、`restore` は `hasFiles` のそのメンバーを元に戻さない。
- `merge` は、Package URL とバージョンが同じコンポーネントを、入力の間で1つずつ対応させてまとめる。1つの入力に同じパッケージが複数ある場合も同じである。以前は、このようなコンポーネントが別々に残った。値が異なる場合は、相違になる。
- `merge` がまとめる2つのコンポーネントで、一方の Package URL にだけ `distro` などの修飾子が多い場合、出力には修飾子の多い方を書く。以前は、相違になっていた。
- `merge` は、同じ値の表記の違いを相違として報告しない。対象は、エポックをバージョンに書くか `epoch` に書くか、`distro` にディストリビューションの名前があるかどうか、CycloneDX の `licenses` の順序である。ライセンスまたは供給者の詳細が1つの入力にだけある場合、出力にはその詳細がある。
- CycloneDX から SPDX 3 への変換は、`publisher` と `supplier.name` にある `Ann <ann@example.org>` のようなメールアドレスを、供給者の外部識別子として読み取る。以前は、名前の中に残っていた。
- `merge` は、`NoAssertionElement` と値 `noAssertion` を、`NOASSERTION` と同じく不明な値として扱い、ほかの入力にある既知の値で置き換える。以前は、相違になっていた。また、供給者がどちらも不明であることを理由に、2つのコンポーネントを1つにまとめることはなくなった。
- `merge` は、1つのコンポーネントが持つ複数のライセンスの関係を、内容で比較する。以前は位置で比較していたため、同じライセンスでも順序が異なると相違になった。
- `merge` は、両端が1つのコンポーネントになる関係を出力に書かず、`warning:` の行を表示して、報告の `joinedEnds` に示す。以前は、コンポーネントからそれ自身への関係が出力にあった。
- `merge` は、出力に書かなかった関係への注釈を、別の入力にある場合も削除する。以前は、出力にない要素を参照する注釈が残った。
- `merge` は、SPDX 3 の IRI と名前が同じ2つのコンポーネントを、バージョンが一方の入力にだけある場合もまとめる。以前は、終了コード2で終了した。
- 名前とバージョンが同じコンポーネントが出力に複数ある場合、`merge` は `info:` の行を表示する。報告の `repeated` にリストがある。
- `merge` は、名前とハッシュが同じ2つのファイルを、異なるコンポーネントに含まれる場合はまとめない。異なるファイルのスニペットもまとめない。以前は、2つのパッケージの `./LICENSE` が1つのファイルになり、一方のパッケージの著作権表示がもう一方にも適用された。
- 出力に同じファイルまたは同じ脆弱性が複数ある場合、`merge` は `info:` の行を表示する。報告の `repeatedFiles` と `repeatedVulnerabilities` にリストがある。
- `merge` は、ほかの入力に依存先があるコンポーネントについて、依存先がないとは書かない。ほかの入力にある依存先が抜けているリストには、完全であるという印を付けない。該当するコンポーネントの件数を `info:` の行に、リストを報告の `dependencies` に示す。以前は、両方の記述が出力にあった。
- `merge` は、コンポーネントの `dependsOn` の各対象を、スコープごとに1回だけ書く。以前は、2つの関係が同じ対象を持つことがあった。
- `merge` は、IRI が異なる2つのビルドを、入力と出力も同じ場合にだけまとめる。以前は、種類とパラメーターが同じであれば、異なる製品のビルドも1つになった。その結果、どちらの製品も両方のソースから作られたという記述になった。
- コンポーネントのライセンスが後の入力にだけある場合、`merge` はそのライセンスの作成者と日付を残す。以前は、`NOASSERTION` と書いていた前の入力の作成者が、そのライセンスを記述したことになっていた。
- SPDX 2.3 と SPDX 3 の間の変換で、2種類の関係の向きを修正した。`A DYNAMIC_LINK B` は `A hasDynamicLink B` に、`A FILE_MODIFIED B` は `B modifiedBy A` になる。以前は、SPDX の移行表の以前のバージョンと同じく、どちらも逆向きだった。以前のバージョンの bomsmith で SPDX 2.3 から変換した SPDX 3 のファイルは逆向きのままなので、SPDX 2.3 のファイルをもう一度変換する。
- SPDX 2.3 の `packageFileName` のような、パッケージの1つの配布ファイルについて、`merge` の2つの入力のチェックサムが異なる場合、出力には新しい SBOM のファイルを書き、`warning:` の行に両方を示す。報告の `replaced` にリストがある。日付が同じか、日付がない場合は、コマンドラインで後にある入力を使用する。以前は、メッセージを表示せずに両方のファイルを出力していた。
- 2つの入力で、`supportLevel` の値、または `ai_metric` か `ai_hyperparameter` の1つのキーの値が異なる場合も、`merge` は新しい SBOM の値を使用する。以前は、メッセージを表示せずに両方の値を出力していた。`supportLevel` の `noAssertion` よりも、ほかの値を優先する。
- `diff` と `drift` は、SPDX 2.3 の `packageFileName` とそのチェックサムを、`fileName` という名前のパッケージの値として読む。このようなパッケージの更新は、1件の変更になる。以前は、ファイルが2つ目のコンポーネントになっていた。
- `diff`、`drift`、`merge` は、識別子のないライセンスを、`"BSD-like"` のように入力にある名前で示す。以前は、`LicenseRef-bomsmith-7dcd871a75fd34d2` のような、bomsmith が作った識別子を示していた。
- `slice` は、SPDX 3.0.1 のすべての関係の種類を、[表](docs/ja/slicing.md#関係の種類ごとの動作)のとおりに扱う。
  - 文書、例、証拠は選択するが、それらに含まれるものは選択しない。
  - `testedOn`、`hasHost` と、ビルド以外の要素の間の `ancestorOf`、`descendantOf` は、`--type` で指定した場合だけ探索する。
  - ビルドからその子ビルドへ進む。以前は、子から親へ進んでいた。
  - RPM のような配布ファイルから、その中のパッケージへ進む。
  - `NoneElement` または `NoAssertionElement` を持つ記述を、どのオプションでも残し、これらの要素から先へは進まない。以前は、`--drop-references` がこの記述を削除していた。
  - `--scope` を指定した場合、入力にスコープがない `hasTest` や `usesTool` などの種類を `runtime` とみなさない。
- `software_sbomType` や文書のレビューのように、一部の入力だけが自身の全体について記述していることを、`merge` はマージした SBOM についての記述として書かない。この記述は、新しい `software_Sbom` への注釈に、入力の名前と日付を付けて書く。以前は出力に残らなかった入力の文書のコメントも、この注釈にある。
- `merge` の使い方の表示で、入力の名前が `OLD NEW...` になった。`merge` は、入力が古い順に並んでいることを想定している。
- `slice` の報告に、`relationshipsLeftOut` を追加した。選択したコンポーネントの関係のうち、出力にないものの件数を種類ごとに示す。また、`componentsRead` と `componentsWritten` は、パッケージ、ファイル、スニペット、ビルドを別々に数える。
- `slice` は、ファイルとともにそのスニペットも選択する。
- `slice --scope runtime` は、ビルドを通って、用途が `install` または `archive` の入力へ進む。例えば、Yocto のイメージに入っているパッケージがこれにあたる。以前は、イメージで停止していた。
- `slice --scope` は、CycloneDX のコンポーネントの印を読む。`--scope runtime` では、`scope: excluded` のコンポーネントと npm の開発用の依存関係を出力に含めない。
- 指定したコンポーネントの構成要素が入力に書かれていない場合、ビルドの入力に用途がない場合、出力のコンポーネントが開発用の印を持つコンポーネントに依存している場合に、`slice` は `info:` の行を表示する。報告には、`rootsWithoutParts`、`componentsNotReached`、`buildInputsWithoutPurpose`、`developmentInUse` がある。

### 修正

- `slice` の出力に、選択したコンポーネントを使う側のコンポーネントの名前が入ることがあった。`other` などの関係が別のファイルを指す場合と、関係が別の関係についてのものである場合に発生した。妥当な SPDX 3 にならない出力も1例あった。
- `slice` は、入力の文書への注釈を新しい文書に付けること、`ExternalMap` を繰り返すこと、すべてのコンポーネントを含む出力を一部と呼ぶことがなくなった。`--up` では、クラス `Bom` の SBOM のルートがルートのまま残る。
- `slice` と `convert spdx3-to-cdx` を続けて実行した後も、脆弱性の各 `affects` は、ファイルにあるコンポーネントを指す。
- `bomsmith --help` と `bomsmith --version` は、標準出力に表示して終了コード0で終了する。0.2.0 では、使い方を標準エラー出力に表示して、終了コード2で終了していた。
- SPDX 2.3 の出力でスコープのある関係を削除または変更した場合に、`restore` が元の関係を戻すことと、ほかの関係を二重に書くことがなくなった。

## バージョン 0.2.1

### セキュリティ

- `serde_json` を 1.0.154 から 1.0.157 に更新した。この更新で、RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659 が修正される。

## バージョン 0.2.0

### 追加

- `bomsmith vex` で、OpenVEX 0.2、CSAF 2.0、SPDX 3.0.1 の VEX 文書を扱える。各コマンドの説明は、[使い方](docs/ja/usage.md#vex-文書の読み取り)にある。
  - `vex validate` は、文書をその形式の公式 JSON Schema で検証する。
  - `vex to-spdx3` は、OpenVEX または CSAF の文書を SPDX 3.0.1 に変換する。
  - `vex extract` は、SBOM にある VEX の記述を OpenVEX または CSAF で書き出す。セキュリティの要素を除いた SBOM も書き出せる。
  - `vex merge` は、複数の文書を1つにまとめる。作者の判定が食い違う場合は、ポリシーで決定する。
  - `vex diff` は、2つの文書の間で異なる判定を列挙する。
  - `vex drift` は、判定を最新の SBOM とスキャナーの結果に照らして確認し、違反があれば失敗する。
- `merge` のポリシーに、フィールド `vexStatus` を指定できる。出力に書く VEX の記述を、どの入力から取るかを選択する。

### 変更

- `slice` は SPDX 3.0.1 だけを読む。SPDX 2.3 または CycloneDX の場合は、先に `bomsmith convert` を実行し、その出力を使用する。
- 2つの入力が、同じ製品の1つの脆弱性に異なる VEX の状態を付けている場合、`merge` は停止する。0.1.0 では、警告を表示せずに両方の状態を出力していた。入力を選択するには、ポリシーに `vexStatus` を設定する。フィールドが `*` の項目も、VEX の状態を決定する。
- 2つの入力が、作者の異なる VEX の記述に1つの IRI を使っている場合、`merge` は終了コード2で終了する。0.1.0 では、警告を表示せずに、2つの記述のうち1つだけを出力していた。
- `merge` は、VEX の記述だけを持つ文書も読む。その記述を SBOM のコンポーネントに結び付け、どの SBOM にもないコンポーネントの名前を警告に示す。
- `merge` の報告に、リスト `onlyInVex` を追加した。`leftOut` の `annotation of a license` は、`annotation of a relationship` になった。
- `slice` は、IRI ではない `--namespace` を拒否する。

### 修正

- `slice` が、製品の一部分についての VEX の記述を、製品全体についての記述に変えることがあった。修正後は、その部分の識別子を残す。`--drop-references` を指定した場合は、記述を出力に含めず、報告で件数を示す。
- `slice` が、脆弱性の `tools` に、出力にないコンポーネントの名前を書くことがあった。
- ポリシーによって削除したライセンスの関係に対して、`merge` が関係を書くことがあり、出力が妥当ではなかった。

## バージョン 0.1.0

最初のリリースである。内容は[リリースノート](https://github.com/KazuyoshiAkiyama/bomsmith/releases/tag/v0.1.0)（英語）にある。
