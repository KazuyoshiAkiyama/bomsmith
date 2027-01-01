# slice がコンポーネントを選択する方法

[English](../slicing.md)

`bomsmith slice` は、`--root` で指定したコンポーネントから SPDX 3.0.1 の SBOM の関係を探索して、コンポーネントを選択する。この文書は、どの関係をどの向きに探索するか、どこで停止するかを規定する。コマンドラインと出力は、[SBOM の一部の取り出し](usage.md#sbom-の一部の取り出し)にある。

## 関係の探索

次の規則は、どのオプションでも同じである。`--up` は探索の向きを逆にする。`--type`、`--scope`、`--depth` は、探索する関係を限定する。

### 処理の順序

1. `--root` に一致するコンポーネントを探す。これらは、必ず出力に含まれる。
2. それぞれのコンポーネントから、オプションが許すすべての関係を探索して、その先にあるコンポーネントを選択する。
3. 選択したコンポーネントから手順2を繰り返して、新しいコンポーネントが見つからなくなると終わる。`--depth N` を指定した場合は、`N` 個の関係を探索したところで停止する。
4. 選択したコンポーネントのライセンス、作成者、注釈、VEX の記述などのデータと、選択したスニペットのファイルを加える。ここで加えたものからは、関係を探索しない。

複数の経路で到達したコンポーネントも、出力には1回だけ含まれる。同じコンポーネントを2回探索することはないので、関係が循環していても `slice` は終了する。

### 関係の種類ごとの動作

SPDX 3 の関係は、`from` の要素から `to` の要素への向きを持つ。どちらの端が構成要素であるかは、関係の種類によって異なる。`slice` は全体から構成要素の向きに探索する。`--up` を指定した場合は、構成要素から全体の向きに探索する。次の表は、SPDX 3.0.1 のすべての関係の種類を示す。

| `slice` の動作 | 関係の種類 |
| --- | --- |
| `to` を選択して、その先へ進む | `contains`、`dependsOn`、`expandsTo`、`hasAddedFile`、`hasDataFile`、`hasDynamicLink`、`hasInput`、`hasOptionalComponent`、`hasOptionalDependency`、`hasPrerequisite`、`hasProvidedDependency`、`hasStaticLink`、`hasTest`、`hasTestCase`、`patchedBy`、`trainedOn`、`usesTool` |
| `from` を選択して、その先へ進む | `copiedTo`、`generates`、`hasOutput`、`packagedBy` |
| `to` を選択して、そこで停止する | `hasDependencyManifest`、`hasDocumentation`、`hasEvidence`、`hasExample`、`hasMetadata`、`hasRequirement`、`hasSpecification` |
| `from` からは `to` を選択して停止する。`to` からは `from` を選択して、その先へ進む。 | `hasDistributionArtifact` |
| `--type` で指定した場合だけ探索する | `hasHost`、`testedOn` |
| 要素によって異なる（表の下で説明する） | `ancestorOf`、`descendantOf` |
| 探索しない | `affects`、`amendedBy`、`availableFrom`、`configures`、`coordinatedBy`、`delegatedTo`、`describes`、`doesNotAffect`、`exploitCreatedBy`、`fixedBy`、`fixedIn`、`foundBy`、`hasAssessmentFor`、`hasAssociatedVulnerability`、`hasConcludedLicense`、`hasDeclaredLicense`、`hasDeletedFile`、`hasVariant`、`invokedBy`、`modifiedBy`、`other`、`publishedBy`、`reportedBy`、`republishedBy`、`serializedInArtifact`、`underInvestigationFor` |

- `hasOutput` は、`from` がビルド、`to` がその成果物の関係である。そのため、`slice` は成果物からビルドを選択し、そのビルドから `hasInput` の先にある入力を選択する。
- 文書、使用例、証拠は、コンポーネントについての情報である。その中身はコンポーネントの構成要素ではないので、`slice` はそこで停止する。
- `hasDistributionArtifact` は、RPM のような、パッケージを配布するファイルを示す。`--root` でこのファイルを指定すると、パッケージとその構成要素も出力に含まれる。パッケージを指定すると、このファイルは出力に含まれるが、ファイルの中のほかのパッケージは含まれない。
- `testedOn` と `hasHost` の先は、テストやビルドを実行したシステムのような、別の製品である。
- ビルドの間の `ancestorOf` は、ビルドからその子ビルドへの関係である。`slice` は、ビルドの子ビルドを選択するが、子ビルドの親は選択しない。ビルド以外の要素の間では、どちらの種類も製品の別のバージョンを示すので、`--type` で指定した場合だけ探索する。このときは、子孫から祖先の向きに進む。

`--type` を指定した場合は、指定した種類の関係だけを探索する。探索しない種類を指定すると、エラーになる。

`NoneElement` と `NoAssertionElement` はコンポーネントではなく、対象がないこと、または作成者が知らないことを表す。`slice` は、これらの先へ進まない。また、どのオプションでも、この記述を出力に残す。

## スコープの指定による違い

`--scope` は、製品の実行に必要なものなど、指定したフェーズに出力を限定する。

### スコープ

関係のスコープは、製品のどのフェーズでその関係が成り立つかを示す。値は `build`、`design`、`development`、`other`、`runtime`、`test` のいずれかである。スコープはコンポーネントではなく関係に付く。そのため、同じコンポーネントが、ある製品では `test` の依存先、別の製品では `runtime` の依存先になることがある。

`--scope` がない場合、`slice` はすべてのスコープの関係を探索する。`--scope` がある場合は、スコープを次のように扱う。

| 関係のスコープ | `--scope runtime` | `--scope runtime --scope test` |
| --- | --- | --- |
| `runtime` | 探索する | 探索する |
| `test` | 探索しない | 探索する |
| `build` | [ビルドを通る場合](#ビルド)だけ探索する | [ビルドを通る場合](#ビルド)だけ探索する |
| `design`、`development`、`other` | 探索しない | 探索しない |
| スコープなし | 次の表の種類を除いて探索する | 次の表の種類を除いて探索する |

スコープのない関係を探索するのは、ほかのフェーズの関係であるとは入力に書かれていないためである。SPDX 2.3 と CycloneDX の SBOM の多くは、このような依存関係だけを持つ。ただし、名前がフェーズを示す種類もある。このような関係にスコープがない場合、`slice` は次のスコープとみなす。これは SPDX 3 の定義ではないので、入力にスコープがあれば、それを優先する。

| スコープのない関係の種類 | みなすスコープ |
| --- | --- |
| `hasTest`、`hasTestCase`、`testedOn` | `test` |
| `generates`、`hasHost`、`hasInput`、`hasOutput` | `build` |
| `usesTool` | `runtime` 以外のすべて |

### ビルド

Yocto のようなビルドシステムの SBOM では、イメージとその中のパッケージが、ビルドを通してだけつながっていることが多い。ビルドの `hasInput` と `hasOutput` は、ビルド中に起きたことを示すため、どちらもスコープが `build` である。しかし、ビルドがイメージにインストールしたパッケージは、実行時にもイメージの中にある。

そのため、`--scope runtime` を指定すると、`slice` は、スコープが `build` の関係で示されたビルドの各入力の `software_primaryPurpose`（用途）を確認する。

| 入力の用途 | `slice` の動作 |
| --- | --- |
| `install` または `archive` | その入力とビルドを選択する |
| `source` や `patch` などのほかの用途 | その入力を選択しない |
| 用途なし | その入力を選択せず、件数を `info:` の行に示す |

用途が `install` か `archive` の入力が1つもないビルドは、選択しない。`--scope runtime --scope build` を指定すると、`--scope` がない場合と同じように、すべての入力を探索する。

次の例では、イメージをアーカイブから作成し、そのアーカイブを、ソースからビルドしたパッケージで作成している。青い四角は選択した要素、破線の四角は選択しなかった要素、太い線の四角は `--root` の要素である。四角の2行目は用途であり、ビルドでは `Build` と書いてある。括弧の中は関係のスコープである。

**`--root image`**

![--root image](../assets/figures/slice-build-all.svg)

`--scope` がない場合、`slice` はすべての関係を探索して、8つの要素をすべて選択する。

**`--root image --scope runtime`**

![--root image --scope runtime](../assets/figures/slice-build-runtime.svg)

`--scope runtime` では、`make-image` と `make-rootfs` を通る。`make-tool` は、入力がソースだけなので選択しない。

**`--root lib --up --scope runtime`**

![--root lib --up --scope runtime](../assets/figures/slice-build-up.svg)

`--up` では、`lib` から `image` まで、同じビルドを通って構成要素から全体の向きに探索する。

用途が `install` や `archive` の入力が成果物の中に入ることは、SPDX 3 の定義ではなく bomsmith の規則である。ソースのアーカイブに `archive` の用途を書くツールの SBOM では、そのソースも出力に含まれる。

### コンポーネントの印

CycloneDX の依存関係にはスコープがなく、代わりにコンポーネントに印が付く。`bomsmith convert cdx` は、この印を残す。`--scope` を指定すると、`slice` はこれらの印を読む。

| CycloneDX の印 | `--scope runtime` での動作 |
| --- | --- |
| 値が `true` のプロパティ `cdx:npm:package:development` | 選択しない。`--scope development` では選択する。 |
| `scope` が `excluded` で、上のプロパティなし | 選択しない。`runtime` 以外のスコープでは選択する。 |
| `scope` が `required` か `optional`、または印なし | 選択する |

次の例では、`app` が4つのコンポーネントに依存し、`linter` が `lint-rules` に依存している。四角の2行目は印である。

**`--root app`**

![--root app](../assets/figures/slice-marks-all.svg)

`--scope` がない場合は、印を読まずにすべてのコンポーネントを選択する。

**`--root app --scope runtime`**

![--root app --scope runtime](../assets/figures/slice-marks-runtime.svg)

`--scope runtime` では、`linter` と `test-kit` を選択しない。印のない `lint-rules` にも到達しない。

**`--root app --scope runtime --scope test`**

![--root app --scope runtime --scope test](../assets/figures/slice-marks-test.svg)

`--scope test` も指定すると `test-kit` を選択する。開発用の印を持つ `linter` は選択しない。

選択しなかったコンポーネントから先は探索しない。そのため、開発用ツールの依存先も、ほかの経路で到達しない限り出力に含まれない。`--root` で指定したコンポーネントは、印に関係なく選択する。

印と依存関係は矛盾することがある。例えば、製品のコンポーネントが依存しているコンポーネントに、SBOM の生成ツールが開発用の印を付けている場合である。このとき、`slice` は印に従って、そのコンポーネントの名前を `info:` の行に示す。

## 結果の読み方

SBOM にすべての関係が書かれているとは限らないので、出力が予想より小さいことがある。

### slice が停止する条件

予想より手前で停止した可能性がある場合、`slice` は標準出力に `info:` の行を書く。この行は終了コードに影響しない。報告にも同じ情報があり、プログラムから読み取れる。

| 理由 | 行の文 | 報告のメンバー |
| --- | --- | --- |
| 指定したコンポーネントに、構成要素や依存先への関係がない。または、その先が `NoAssertionElement` だけである。`hasDocumentation` のように、`slice` が先へ進まない種類の関係は数えない。 | `the input does not state the parts or dependencies of …` | `rootsWithoutParts`、`componentsNotReached` |
| ビルドの入力に用途がない | `--scope runtime left out inputs of builds that have no primary purpose: …` | `buildInputsWithoutPurpose` |
| 開発用の印を持つコンポーネントに、選択したコンポーネント（入力のルートを除く）が依存している | `--scope left out components that have the mark of a development dependency, but that a component in the output depends on: …` | `developmentInUse` |

SPDX 3 の関係は、`startTime` と `endTime` を持つことがある。`slice` はこれらを読まないので、終了した関係も探索する。

`componentsNotReached` は、オプションに関係なく、入力のどのルート要素からも到達できないコンポーネントの数である。このようなコンポーネントは、どの製品に属するかが入力に書かれていないので、出力に加えない。

1つ目の理由で停止した場合は、依存関係を書く生成ツールか形式で SBOM を作成する。2つ目と3つ目の場合は、`--scope` なしでも `slice` を実行し、2つの出力を [`bomsmith diff`](usage.md#2つの-sbom-の比較) などで比較する。

`slice` は、入力にないコンポーネントでも停止する。そのコンポーネントを指す関係を探索した場合、その識別子は出力に残るが、`--drop-references` を指定すると除かれる。

### 出力に含まれないもの

出力には、選択したコンポーネントを使うコンポーネントの名前を含めない。ある製品の顧客に、別の製品のことを知らせないためである。そのため `slice` は、反対側のコンポーネントが出力にない関係を除く。ただし、オプションによって除かれた構成要素への関係は残す。除いた関係にも、別の製品の中にあるライブラリについての VEX の記述のように、有用な情報が含まれることがある。報告の `relationshipsLeftOut` は、除いた関係の件数を種類ごとに示す。

次の例は、設定ファイルを1つ持ち、2つの製品に含まれる `app` を `--root` に指定した場合の報告である。

```json
"relationshipsLeftOut": { "configures": 1, "contains": 2 }
```

スニペットは、関係で示されていなくてもファイルの一部なので、ファイルとともに残る。ただし、文書のファイルのように、`slice` がそのファイルより先へ進まない場合は残らない。文書への注釈のような、入力全体についての記述は、出力の内容には該当しない。この場合は、`leftOut` に `annotation of the document` が入る。`cyclonedx.compositions` のように、`bom-ref` でコンポーネントを指す CycloneDX のデータも `leftOut` に入る。

`componentsRead` と `componentsWritten` は、パッケージ、ファイル、スニペット、ビルドを分けて数える。入力が名前を示すすべてのコンポーネントが、ほかのファイルにあるものも含めて出力にある場合、新しい文書には、大きな SBOM の一部であるというコメントが付かない。

### マージした SBOM からの取り出し

[`merge`](merging.md) は、複数の入力にあるコンポーネントを1つにまとめ、まとめたコンポーネントはすべての入力の関係を持つ。そのため、マージした SBOM に `slice` を使うと、共有するコンポーネントについてほかの入力だけが記述した構成要素、作成者、VEX の記述も出力に含まれる。例えば、入力1に `shop` が `openssl` に依存すると書かれ、入力2に `openssl` が `zlib` に依存すると書かれているとする。マージした SBOM から `shop` を取り出すと `zlib` が含まれるが、入力1から取り出すと含まれない。

1つの入力の記述だけが必要な場合は、マージする前に、その入力に `slice` を使う。

### 実際の SBOM での例

次の表は、各 SBOM のルート要素を指定した `slice` の出力にあるパッケージの数である。Yocto のイメージでは、`ext4` のファイルシステムを指定した。

| SBOM | 入力のパッケージ | `--scope` なし | `--scope runtime` |
| --- | --- | --- | --- |
| Yocto 5.3.4 の `core-image-minimal` | 144 | 144 | 40 |
| Yocto 5.3.4 の `core-image-full-cmdline` | 696 | 696 | 454 |
| axios 1.23.0、npm 11.21.3 の CycloneDX | 682 | 682 | 26 |
| axios 1.23.0、cdxgen 12.9.5 の CycloneDX | 1,020 | 1,005 | 148 |
| コンテナーイメージ `alpine` 3.23、Syft 1.58.0 の CycloneDX | 18 | 1 | 1 |

- Yocto のイメージの40個と454個は、インストールされた39個と453個のパッケージと、ルートファイルシステムのアーカイブ1個である。残りの大部分は、ソースのアーカイブである。
- npm は、axios のパッケージのうち656個に開発用の印を付けている。26個は、axios 本体と、実行時の依存先25個である。
- cdxgen は、axios の開発用の依存先の一部に印を付けていない。`info:` の行は、選択したパッケージが依存しているのに印があるパッケージが68個あることを示す。この行が名前を示すのは3個までで、報告にはすべての名前がある。
- Syft は、イメージがパッケージを含むという関係を書かない。`slice` は、このことを `info:` の行に示す。Syft の SPDX 2.3 の出力には、この関係がある。
