# 変換規則: SPDX 2.3 から SPDX 3.0.1

[English](../conversion-rules.md)

このページは、bomsmith が SPDX 2.3 の文書を SPDX 3.0.1 の JSON-LD に変換するときに何を書くかを規定する。規則は厳密であり、入力が決まれば、すべてのノード、すべての識別子、報告のすべての項目を予測できる。第1節から第10節は、この変換を規定する。第11節は SPDX 3.0.1 から SPDX 2.3 への変換を規定する。第12節は bomsmith が独自の意味で使う用語を定義する。第13節は入力の上限を示す。

- 入力は、SPDX 2.3 の JSON または tag-value である。SPDX 2.2 の文書も同じ方法で読む。
- 出力は、1つの SPDX 3.0.1 JSON-LD 文書と、1つの JSON の報告である。
- コマンド `bomsmith rules` と `bomsmith tables` は、このページの表を出力する。
- SPDX の手引きが選択の余地を残している箇所では、bomsmith が1つを選ぶ。この選択は、レビューの後に変わることがある。[development/ambiguities.md](../development/ambiguities.md) に、その大部分のリストがある。

リーダーが読むフィールドは、どれも、出力の1つ以上のトリプルになるか、報告の損失になるか、または第9節のリストに含まれる。リーダーが読まない入力を報告がどう示すかは、第8節で説明する。ただし、空の配列を持つキーと、tag-value のコメント行は報告に含まれない。出力のトリプルは、どれも、第2節の固定の構造か、1つの入力フィールドの規則から生じる。

## 1. 識別子

SPDX 3 は、各要素を IRI で表す。変換は、この IRI を文書の名前空間から組み立てる。

- `documentNamespace` が `#` か `/` で終わる場合は、それをベースとする。それ以外の場合は、`documentNamespace` の後に `#` を付けたものをベースとする。
- `SPDXID` が `SPDXRef-x` の要素の IRI は、`<base>SPDXRef-x` である。文書自身の IRI は `<base>SPDXRef-DOCUMENT` である。
- 抽出されたライセンス `LicenseRef-x` の IRI は、`<base>LicenseRef-x` である。
- 参照 `DocumentRef-d:SPDXRef-x` の IRI は、`<base of d>SPDXRef-x` である。`d` のベースは、`externalDocumentRefs` にある `DocumentRef-d` という名前の項目の `spdxDocument` から、同じ規則で組み立てる。その名前の項目がない場合、この参照は未解決になる。その結果は第7節に示す。
- 関係の中では、`NONE` は `https://spdx.org/rdf/3.0.1/terms/Core/NoneElement` であり、`NOASSERTION` は `https://spdx.org/rdf/3.0.1/terms/Core/NoAssertionElement` である。

SPDX 3 の要素には、SPDX 2.3 の識別子を持たないものがある。変換は、これらの IRI を内容のハッシュから生成する。そのため、同じ入力からは常に同じ IRI が得られる。

| 要素 | IRI | ハッシュの入力 |
| --- | --- | --- |
| Sbom | `<base>sbom` | なし |
| 関係 | `<base>SPDXRef-Relationship-<16 hex>` | `from` の IRI、SPDX 3 の関係の種類、ライフサイクルスコープまたは空文字列、`to` の IRI、コメントがある場合はそのコメント |
| ライセンス式 | `<base>SPDXRef-LicenseExpression-<16 hex>` | 式の文字列 |
| Person、Organization、Tool、SoftwareAgent | `<base>SPDXRef-Actor-<kind>-<8 hex>` | 名前、メールアドレスまたは空文字列 |
| 注釈 | `<base>SPDXRef-Annotation-<16 hex>` | 対象の IRI、日付、種類、注釈者、コメント |
| `licenseInfoFromFiles` の注釈 | `<base>SPDXRef-Annotation-<16 hex>` | パッケージの IRI、statement |
| `packageFileName` から作るファイル | `<base>SPDXRef-File-<16 hex>` | パッケージの `SPDXID`、ファイル名 |

ハッシュは64ビットの FNV-1a である。オフセット基底は `0xcbf29ce484222325`、素数は `0x100000001b3` である。入力は、上記の順に並べたフィールドの UTF-8 のバイト列を、1バイトの `0x1F` で連結したものである。`<16 hex>` は、結果を16桁の小文字の16進数で表したものである。`<8 hex>` は、その先頭の8桁である。

アクターの IRI は、同じ種類の2つのアクターの `<8 hex>` が等しい場合と、入力の `SPDXID` か参照がその IRI になる場合に衝突する。衝突した場合は、その IRI を持つ各アクターに、名前、メールアドレスの順で整列した順序で `-1`、`-2` のように番号を付ける。番号を付けた IRI が入力の識別子と一致する場合、その番号は使わない。衝突しないアクターの IRI には、接尾辞を付けない。

ハッシュの対象となるフィールドが同じ2つの入力は、1つの要素を共有する。例えば、`A DEPENDS_ON B` と `B DEPENDENCY_OF A` は、1つの `dependsOn` 関係になる。フィールドが異なっていてもハッシュが等しければ、同じように1つの要素を共有する。実際に偶然起こることはないが、そのような入力を意図的に作ることはできる。この場合、出力にはコメントを2つ持つ要素ができ、`bomsmith validate` がこれを報告する。

ハッシュ、外部識別子、外部マップ、範囲は要素ではない。これらはそれぞれ空ノードである。JSON-LD の出力では、それぞれを所有者の中に入れ子にする。

## 2. 変換が常に書く構造

次のノードは、特定の1つのフィールドから生じるものではない。

- 文書の IRI を持つ `SpdxDocument` を1つ書く。
- `specVersion` が `3.0.1` の `CreationInfo` を、空ノード `_:creationinfo` として1つ書く。すべての要素がこれを指す。ただし、第6節で説明する `Annotation` は例外である。
- `<base>sbom` に `software_Sbom` を1つ書く。文書の `rootElement` は、この Sbom である。
- パッケージ、ファイル、スニペットのそれぞれに対して、`software_Package`、`software_File`、`software_Snippet` を1つずつ書く。`hasExtractedLicensingInfos` の各項目に対しては、`expandedlicensing_CustomLicense` を1つずつ書く。
- 文書の `element` のリストは、Sbom と、変換が書くすべての要素を持つ。生成した要素も含む。Sbom は `element` のリストを持たない。
- Sbom の `rootElement` のリストは、文書が記述する対象を持つ。対象は、`documentDescribes` の各メンバー、文書が `DESCRIBES` で指す各要素、文書に対して `DESCRIBED_BY` である各要素である。文書自身がルートになることはない。これでルートが1つもない場合は、すべてのパッケージをルートとする。文書にパッケージもない場合は、すべてのファイルをルートとする。

## 3. フィールドの規則

以下の各表は、SPDX 2.3 のモデルが持つすべてのフィールドを示す。入力にないフィールドについては、何も書かず、何も宣言しない。損失の列は、第8節のパターンの名前を、接頭辞 `spdx2-to-spdx3/` を省略して示す。

### 文書

<!-- generated: fields document -->
| SPDX 2.3 のフィールド | SPDX 3.0.1 の出力 | 損失 |
| --- | --- | --- |
| `spdxVersion` | なし | `unknown-value` |
| `SPDXID` | なし |  |
| `documentNamespace` | なし | `spelling` |
| `dataLicense` | dataLicense（LicenseExpression） | `empty-value` |
| `name` | name |  |
| `externalDocumentRefs` | import（ExternalMap）、namespaceMap（NamespaceMap） | `spelling`, `unknown-value` |
| `comment` | comment |  |
| `documentDescribes` | describes 関係、Sbom の rootElement | `unresolved-reference`, `relationship-source`, `spelling` |
| `annotations` | Annotation | `unknown-value`, `actor` |
| `revieweds` | Annotation（review） | `actor` |
<!-- /generated -->

### 作成情報

<!-- generated: fields creationInfo -->
| SPDX 2.3 のフィールド | SPDX 3.0.1 の出力 | 損失 |
| --- | --- | --- |
| `creationInfo/created` | created |  |
| `creationInfo/creators` | createdBy、createdUsing | `actor` |
| `creationInfo/comment` | comment |  |
| `creationInfo/licenseListVersion` | すべての LicenseExpression の licenseListVersion | `spelling`, `unmapped-field` |
<!-- /generated -->

### 抽出されたライセンス

<!-- generated: fields license -->
| SPDX 2.3 のフィールド | SPDX 3.0.1 の出力 | 損失 |
| --- | --- | --- |
| `licenseId` | なし |  |
| `extractedText` | simplelicensing_licenseText |  |
| `name` | name |  |
| `comment` | comment |  |
| `seeAlsos` | expandedlicensing_seeAlso |  |
<!-- /generated -->

### パッケージ

<!-- generated: fields package -->
| SPDX 2.3 のフィールド | SPDX 3.0.1 の出力 | 損失 |
| --- | --- | --- |
| `SPDXID` | なし |  |
| `name` | name |  |
| `versionInfo` | software_packageVersion |  |
| `packageFileName` | software_File、hasDistributionArtifact 関係 |  |
| `supplier` | suppliedBy | `no-assertion`, `empty-value`, `actor` |
| `originator` | originatedBy | `no-assertion`, `empty-value`, `actor` |
| `downloadLocation` | software_downloadLocation | `no-assertion`, `empty-value` |
| `filesAnalyzed` | なし | `files-analyzed` |
| `packageVerificationCode` | verifiedUsing（PackageVerificationCode） |  |
| `checksums` | verifiedUsing（Hash） | `spelling`, `unknown-value` |
| `homepage` | software_homePage | `no-assertion`, `empty-value` |
| `sourceInfo` | software_sourceInfo |  |
| `licenseConcluded` | LicenseExpression への hasConcludedLicense 関係 | `empty-value` |
| `licenseInfoFromFiles` | Annotation（other） | `license-info-from-files` |
| `licenseDeclared` | LicenseExpression への hasDeclaredLicense 関係 | `empty-value` |
| `licenseComments` | なし | `license-comments` |
| `copyrightText` | software_copyrightText | `empty-value` |
| `summary` | summary |  |
| `description` | description |  |
| `comment` | comment |  |
| `externalRefs` | packageUrl、externalIdentifier、contentIdentifier、externalRef | `spelling`, `external-ref-type` |
| `attributionTexts` | software_attributionText |  |
| `primaryPackagePurpose` | software_primaryPurpose | `spelling`, `unknown-value` |
| `releaseDate` | releaseTime |  |
| `builtDate` | builtTime |  |
| `validUntilDate` | validUntilTime |  |
| `annotations` | Annotation | `unknown-value`, `actor` |
| `hasFiles` | contains 関係 | `unresolved-reference`, `relationship-source`, `spelling` |
<!-- /generated -->

### ファイル

<!-- generated: fields file -->
| SPDX 2.3 のフィールド | SPDX 3.0.1 の出力 | 損失 |
| --- | --- | --- |
| `SPDXID` | なし |  |
| `fileName` | name、software_fileKind |  |
| `fileTypes` | software_primaryPurpose、software_additionalPurpose、contentType | `spelling`, `file-content-type`, `unknown-value` |
| `checksums` | verifiedUsing（Hash） | `spelling`, `unknown-value` |
| `licenseConcluded` | LicenseExpression への hasConcludedLicense 関係 | `empty-value` |
| `licenseInfoInFiles` | LicenseExpression への hasDeclaredLicense 関係 | `no-assertion`, `empty-value`, `license-info-joined` |
| `licenseComments` | なし | `license-comments` |
| `copyrightText` | software_copyrightText | `empty-value` |
| `comment` | comment |  |
| `noticeText` | なし | `notice-text` |
| `fileContributors` | originatedBy（Person） |  |
| `attributionTexts` | software_attributionText |  |
| `annotations` | Annotation | `unknown-value`, `actor` |
| `fileDependencies` | なし | `deprecated-field` |
<!-- /generated -->

### スニペット

<!-- generated: fields snippet -->
| SPDX 2.3 のフィールド | SPDX 3.0.1 の出力 | 損失 |
| --- | --- | --- |
| `SPDXID` | なし |  |
| `snippetFromFile` | software_snippetFromFile、contains 関係 | `unresolved-reference`, `snippet-range` |
| `ranges` | software_byteRange、software_lineRange | `snippet-range` |
| `licenseConcluded` | LicenseExpression への hasConcludedLicense 関係 | `empty-value` |
| `licenseInfoInSnippets` | LicenseExpression への hasDeclaredLicense 関係 | `no-assertion`, `empty-value`, `license-info-joined` |
| `licenseComments` | なし | `license-comments` |
| `copyrightText` | software_copyrightText | `empty-value` |
| `comment` | comment |  |
| `name` | name |  |
| `attributionTexts` | software_attributionText |  |
| `annotations` | Annotation | `unknown-value`, `actor` |
<!-- /generated -->

SPDX 3.0.1 では、1つのスニペットが持てるバイト範囲と行範囲は1つずつである。どちらも1から数える。`ranges` の1つの項目は、2つの `offset` の値からバイト範囲を、2つの `lineNumber` の値から行範囲を与える。1つの項目が両方を持つこともできる。変換は、最初のバイト範囲と最初の行範囲を書く。次の各場合は、`snippet-range` を宣言する。

- すでに書いた種類の範囲が後に続く場合、その範囲は書かない。detail は `byte B-E` または `line B-E` である。書いた範囲と等しい範囲は、比較が重複を無視するので宣言しない。
- 始まりか終わりが0の範囲は書かない。detail は同じ形式である。
- offset の組と行番号の組がどちらも不完全な項目は書かない。detail は `no offset or line number` である。
- 書いた範囲のポインターの `reference` が、`snippetFromFile` のファイルではない場合と、文書自身のファイルを `DocumentRef-` の名前で指す場合は、宣言した上で範囲を書く。detail はその参照である。SPDX 2.3 への変換は、ファイルの `SPDXID` を書く。
- SPDX 2.3 への変換は、書いた各範囲を独立した項目として書く。この項目は、両方のポインターに `reference` を持ち、数値はその種類のものだけを持つ（第11節）。別の形で戻る項目は、上記のどの場合にも当てはまらなければ、ここで宣言する。例えば、両方の組を持つ項目、`reference` のないポインター、バイト範囲の片方のポインターにある `lineNumber` が該当する。detail は `the conversion to SPDX 2.3 writes the range in another form` である。
- `DocumentRef-x:SPDXRef-far` のように、`snippetFromFile` が外部文書のファイルを指すスニペットは、`snippetFromFile` の位置で宣言する。SPDX 2.3 への変換が、このようなスニペットを書かないためである。detail は `snippetFromFile` の値である。
- `ranges` に項目がないスニペットは、`ranges` の位置で宣言する。SPDX 2.3 への変換が、範囲のないスニペットを書かないためである。detail は `no range` である。

### 列挙値

`primaryPackagePurpose` は、大文字への変換と、`_` から `-` への読み替えの後に照合する。そのため、`OPERATING_SYSTEM` と `OPERATING-SYSTEM` は同じ値である。

<!-- generated: table purpose -->
| SPDX 2.3 | SPDX 3.0.1 |
| --- | --- |
| `APPLICATION` | `application` |
| `FRAMEWORK` | `framework` |
| `LIBRARY` | `library` |
| `CONTAINER` | `container` |
| `OPERATING-SYSTEM` | `operatingSystem` |
| `DEVICE` | `device` |
| `FIRMWARE` | `firmware` |
| `SOURCE` | `source` |
| `ARCHIVE` | `archive` |
| `FILE` | `file` |
| `INSTALL` | `install` |
| `OTHER` | `other` |
<!-- /generated -->

`fileTypes` のメンバーは、大文字と小文字を区別せずに照合して、用途またはコンテンツタイプに変換する。最初の用途は `software_primaryPurpose` になり、2つ目以降の用途は `software_additionalPurpose` になる。最初のコンテンツタイプは `contentType` になる。SPDX 3.0.1 ではコンテンツタイプが1つに限られるため、2つ目以降は損失 `file-content-type` になる。

<!-- generated: table file -->
| fileTypes のメンバー | 変換先 | SPDX 3.0.1 |
| --- | --- | --- |
| `SOURCE` | `purpose` | `source` |
| `BINARY` | `content` | `application/octet-stream` |
| `ARCHIVE` | `purpose` | `archive` |
| `APPLICATION` | `purpose` | `application` |
| `AUDIO` | `content` | `audio/*` |
| `IMAGE` | `content` | `image/*` |
| `TEXT` | `content` | `text/plain` |
| `VIDEO` | `content` | `video/*` |
| `DOCUMENTATION` | `purpose` | `documentation` |
| `SPDX` | `content` | `text/spdx` |
| `OTHER` | `purpose` | `other` |
<!-- /generated -->

チェックサムの `algorithm` は、大文字と小文字を区別せずに照合する。表にないアルゴリズムのチェックサムは、SPDX 3 のアルゴリズム `other` として値を保持して、損失 `unknown-value` を宣言する。

<!-- generated: table hash -->
| SPDX 2.3 | SPDX 3.0.1 |
| --- | --- |
| `ADLER32` | `adler32` |
| `BLAKE2b-256` | `blake2b256` |
| `BLAKE2b-384` | `blake2b384` |
| `BLAKE2b-512` | `blake2b512` |
| `BLAKE3` | `blake3` |
| `MD2` | `md2` |
| `MD4` | `md4` |
| `MD5` | `md5` |
| `MD6` | `md6` |
| `SHA1` | `sha1` |
| `SHA224` | `sha224` |
| `SHA256` | `sha256` |
| `SHA3-256` | `sha3_256` |
| `SHA3-384` | `sha3_384` |
| `SHA3-512` | `sha3_512` |
| `SHA384` | `sha384` |
| `SHA512` | `sha512` |
<!-- /generated -->

`packageFileName` を持つパッケージに対しては、その名前の `software_File` を作って、`hasDistributionArtifact` 関係でパッケージと結ぶ。この場合、パッケージの `checksums` は、パッケージではなくこのファイルに付ける。

### パッケージの外部参照

出力は `referenceType` で決まる。値は `referenceLocator` である。`comment` は新しいノードに保持する。ノードのラベルは、パッケージ、SPDX 3 の種類、ロケーターから作る。参照にコメントがあれば、それも使う。そのため、コメントだけが異なる2つの参照は、2つのノードになる。

<!-- generated: table ref -->
| referenceType | referenceCategory | SPDX 3.0.1 | 種類 |
| --- | --- | --- | --- |
| `purl` | `PACKAGE-MANAGER` | `identifier` | `packageUrl` |
| `cpe22Type` | `SECURITY` | `identifier` | `cpe22` |
| `cpe23Type` | `SECURITY` | `identifier` | `cpe23` |
| `swid` | `SECURITY` | `identifier` | `swid` |
| `gitoid` | `PERSISTENT-ID` | `content` | `gitoid` |
| `swh` | `PERSISTENT-ID` | `content` | `swhid` |
| `advisory` | `SECURITY` | `reference` | `securityAdvisory` |
| `fix` | `SECURITY` | `reference` | `securityFix` |
| `url` | `SECURITY` | `reference` | `securityOther` |
| `maven-central` | `PACKAGE-MANAGER` | `reference` | `mavenCentral` |
| `npm` | `PACKAGE-MANAGER` | `reference` | `npm` |
| `nuget` | `PACKAGE-MANAGER` | `reference` | `nuget` |
| `bower` | `PACKAGE-MANAGER` | `reference` | `bower` |
<!-- /generated -->

- `purl` は、パッケージの唯一の `purl` であり、かつコメントを持たない場合に `software_packageUrl` になる。それ以外の場合は、種類が `packageUrl` の `externalIdentifier` になる。`--repeat-purl` を指定すると、`software_packageUrl` の値を、この `externalIdentifier` としても書く。
- 表にない種類は、種類が `other` の `externalRef` になる。その `comment` の1行目に `BlackDuck-Component` のような種類を書き、参照のコメントがあれば2行目から書く。
- 種類 `other` には、この行は要らない。コメントだけを書くとほかの種類として読まれる場合にだけ、1行目に `other` を書く。
- 空白か制御文字を含む種類、`cdx:` で始まる種類、および種類の後の空のコメントは、`comment` では表せない。この場合は、種類 `other` の参照として書き、元の種類は損失 `external-ref-type` で示す。
- `referenceCategory` が表のカテゴリーと異なる場合と、表にない種類で `OTHER` ではない場合は、損失 `external-ref-type` を宣言する。カテゴリーは、大文字への変換と、`_` から `-` への読み替えの後に比較する。

## 4. 作成情報とアクター

アクターの文字列は、`Person: name (email)`、`Organization: name (email)`、`Tool: name` のいずれかの形式である。

- 人と組織では、末尾の `(email)` がメールアドレスであり、空の丸括弧はメールアドレスがないことを表す。このような丸括弧がない場合は、後述の任意の文字列の規則でメールアドレスを探す。
- メールアドレスは、アクターが持つ種類 `email` の `externalIdentifier` になる。
- これ以外の形式の文字列は、損失 `actor` になる。

`creators` は `CreationInfo` の内容になる。人と組織は、それぞれ `createdBy` の要素になる。ツールは、それぞれ `createdUsing` の `Tool` 要素になる。リストに人も組織もない場合は、各ツールを同じ名前の `SoftwareAgent` としても `createdBy` に入れる。SPDX 3.0.1 が、ここに `Agent` を要求するためである。

`supplier` と `originator` には、人か組織を指定できる。`NOASSERTION` は損失 `no-assertion` になり、空の値は損失 `empty-value` になる。ツールと、ほかの形式の文字列は、損失 `actor` になる。

`fileContributors` の各メンバーは `Person` になる。SPDX 2.3 はこのフィールドの形式を規定していないので、任意の文字列の規則を適用する。空の丸括弧は名前の一部とする。

### 文字列からのメールアドレスの検出

メールアドレスの形式は、[HTML の `input type=email`](https://html.spec.whatwg.org/multipage/input.html#valid-e-mail-address) に従う。`@` の前には、英字、数字、HTML が許可する記号を置ける。その後には、英字、数字、ハイフンからなるラベルをドットで区切って並べる。ただし、次の点が HTML と異なる。

- あらゆる文字体系の文字と数字を許可する。
- `/` は許可しない。そのため、`mastodon.social/@bob` はメールアドレスではない。
- 最後のラベルが数字だけの場合は許可しない。そのため、`lodash@4.17.21` はメールアドレスではない。

1. `(email)` で終わる文字列からは、そのメールアドレスを取り出す。その前の文字列は、別のメールアドレスを含んでいても名前とする。
2. それ以外の文字列からは、メールアドレスをちょうど1つ含む場合に、それを取り出す。このメールアドレスは、括弧の中にあるか、空白で区切られた ASCII 文字の単語である。括弧は `()`、`<>`、`[]`、`「」`、`『』`、`【】`、`〈〉`、`《》`、`（）`、`＜＞` である。
3. 括弧を除いた残りの文字列を名前とする。何も残らない場合と、ASCII の約物だけが残る場合は、メールアドレスを名前としても使う。唯一の例外は `Person: (email)` と `Organization: (email)` で、この場合は名前が空になる。
4. このようなメールアドレスを含まない文字列は、全体を名前とする。

| メンバー | 名前 | メールアドレス |
| --- | --- | --- |
| `Bob (b@e.example)` | `Bob` | `b@e.example` |
| `Bob <b@e.example>` | `Bob` | `b@e.example` |
| `Δ「y@e.example」` | `Δ` | `y@e.example` |
| `Modified by Bob b@e.example` | `Modified by Bob` | `b@e.example` |
| `Bob <b@e.example> (Example Corp)` | `Bob (Example Corp)` | `b@e.example` |
| `b@e.example` | `b@e.example` | `b@e.example` |
| `Bob (Example Corp)` | `Bob (Example Corp)` | なし |
| `Bob (@bob)` | `Bob (@bob)` | なし |
| `Bob <b@e.example>, Ann <a@e.example>` | `Bob <b@e.example>, Ann <a@e.example>` | なし |
| `Bob <mailto:b@e.example>` | `Bob <mailto:b@e.example>` | なし |

SPDX 2.3 への変換は、`name (email)` を書く。名前がメールアドレスと同じ貢献者については、メールアドレスだけを書く。名前とメールアドレスは変わらないので、入力が別の形式であっても損失ではない。報告もこれを示さない。損失リストは、元の文字列を `other-form` として保存する。この項目は損失の数に入らず、`bomsmith restore` は元の文字列を書く。

変換は、作成者や作成日時を補わない。`created` がない入力と、作成者がない入力からは、SPDX 3.0.1 の検証が拒否する `CreationInfo` ができる。

## 5. ライセンス式

ライセンスのフィールドは、SPDX ライセンス式を文字列として持つ。変換はこの文字列をそのまま保持して、ライセンスの要素には分解しない。

- 式は、1つの `simplelicensing_LicenseExpression` 要素になる。文書のどこにあっても、同じ文字列は同じ要素になる。
- `licenseConcluded` と `licenseDeclared` は、所有者からこの要素への `hasConcludedLicense` 関係または `hasDeclaredLicense` 関係になる。
- `NOASSERTION` と `NONE` は式ではない。関係は、`expandedlicensing_NoAssertionLicense` または `expandedlicensing_NoneLicense` を指す。
- 空の値の場合も、関係は `expandedlicensing_NoAssertionLicense` を指す。このとき、損失 `empty-value` を宣言する。空の値の規則は第7節に示す。
- 式のオペランドのうち、`LicenseRef-` で始まるものと、文書が宣言されている `DocumentRef-d:LicenseRef-x` のそれぞれについて、オペランドからその IRI への `simplelicensing_customIdToUri` の項目を要素に加える。
- `licenseListVersion` は、すべてのライセンス式の要素に書く。`3.21` のように `.` が1つの値には、`.0` を付け加える。SPDX 3.0.1 が3つの部分を要求するためである。ライセンス式の要素がない文書には、このバージョンを書く場所がない。その結果は第9節に示す。
- `dataLicense` はライセンス式の要素になり、文書は `dataLicense` でこれを指す。

`licenseInfoInFiles` と `licenseInfoInSnippets` はリストだが、SPDX 3 の宣言されたライセンスは1つである。変換は、`NONE`、`NOASSERTION`、空のメンバーをリストから除き、残りのメンバーを ` AND ` で連結する。2つ以上のメンバーを連結する場合は、空白を含むメンバーを先に丸括弧で囲む。

- 2つ以上のメンバーを連結した場合は、`license-info-joined` を宣言する。メンバーの境界は出力に残らない。
- ほかのメンバーとともにあるキーワードを除いた場合は、`no-assertion` を宣言する。`NONE` と `NOASSERTION` の両方を持つリストも、出力が `NOASSERTION` だけを保持するので、同じ宣言になる。
- 空のメンバーは `empty-value` を宣言する。
- キーワードと空のメンバーだけのリストは、`NOASSERTION` か空のメンバーを含む場合は `expandedlicensing_NoAssertionLicense` を指す。それ以外の場合は `expandedlicensing_NoneLicense` を指す。

## 6. 関係と注釈

`spdxElementId` は `from` になり、`relatedSpdxElement` は `to` になる。「入れ替え」の列が `true` の場合は、両端を入れ替える。ライフサイクルスコープのある行は、その `scope` を持つ `LifecycleScopedRelationship` になる。

<!-- generated: table rel -->
| SPDX 2.3 | SPDX 3.0.1 | 入れ替え | ライフサイクルスコープ |
| --- | --- | --- | --- |
| `AMENDS` | `amendedBy` | `true` | `-` |
| `ANCESTOR_OF` | `ancestorOf` | `false` | `-` |
| `BUILD_DEPENDENCY_OF` | `dependsOn` | `true` | `build` |
| `BUILD_TOOL_OF` | `usesTool` | `true` | `build` |
| `CONTAINED_BY` | `contains` | `true` | `-` |
| `CONTAINS` | `contains` | `false` | `-` |
| `COPY_OF` | `copiedTo` | `true` | `-` |
| `DATA_FILE_OF` | `hasDataFile` | `true` | `-` |
| `DEPENDENCY_MANIFEST_OF` | `hasDependencyManifest` | `true` | `-` |
| `DEPENDENCY_OF` | `dependsOn` | `true` | `-` |
| `DEPENDS_ON` | `dependsOn` | `false` | `-` |
| `DESCENDANT_OF` | `descendantOf` | `false` | `-` |
| `DESCRIBED_BY` | `describes` | `true` | `-` |
| `DESCRIBES` | `describes` | `false` | `-` |
| `DEV_DEPENDENCY_OF` | `dependsOn` | `true` | `development` |
| `DEV_TOOL_OF` | `usesTool` | `true` | `development` |
| `DISTRIBUTION_ARTIFACT` | `hasDistributionArtifact` | `false` | `-` |
| `DOCUMENTATION_OF` | `hasDocumentation` | `true` | `-` |
| `DYNAMIC_LINK` | `hasDynamicLink` | `false` | `-` |
| `EXAMPLE_OF` | `hasExample` | `true` | `-` |
| `EXPANDED_FROM_ARCHIVE` | `expandsTo` | `true` | `-` |
| `FILE_ADDED` | `hasAddedFile` | `true` | `-` |
| `FILE_DELETED` | `hasDeletedFile` | `true` | `-` |
| `FILE_MODIFIED` | `modifiedBy` | `true` | `-` |
| `GENERATED_FROM` | `generates` | `true` | `-` |
| `GENERATES` | `generates` | `false` | `-` |
| `HAS_PREREQUISITE` | `hasPrerequisite` | `false` | `-` |
| `METAFILE_OF` | `hasMetadata` | `true` | `-` |
| `OPTIONAL_COMPONENT_OF` | `hasOptionalComponent` | `true` | `-` |
| `OPTIONAL_DEPENDENCY_OF` | `hasOptionalDependency` | `true` | `-` |
| `OTHER` | `other` | `false` | `-` |
| `PACKAGE_OF` | `packagedBy` | `true` | `-` |
| `PATCH_FOR` | `patchedBy` | `true` | `-` |
| `PATCH_APPLIED` | `patchedBy` | `true` | `-` |
| `PREREQUISITE_FOR` | `hasPrerequisite` | `true` | `-` |
| `PROVIDED_DEPENDENCY_OF` | `hasProvidedDependency` | `true` | `-` |
| `REQUIREMENT_DESCRIPTION_FOR` | `hasRequirement` | `true` | `-` |
| `RUNTIME_DEPENDENCY_OF` | `dependsOn` | `true` | `runtime` |
| `SPECIFICATION_FOR` | `hasSpecification` | `true` | `-` |
| `STATIC_LINK` | `hasStaticLink` | `false` | `-` |
| `TEST_CASE_OF` | `hasTestCase` | `true` | `-` |
| `TEST_DEPENDENCY_OF` | `dependsOn` | `true` | `test` |
| `TEST_OF` | `hasTest` | `true` | `-` |
| `TEST_TOOL_OF` | `usesTool` | `true` | `test` |
| `VARIANT_OF` | `hasVariant` | `true` | `-` |
<!-- /generated -->

キー `*` は、`relationships` の1つの項目を表す。

<!-- generated: fields relationship -->
| SPDX 2.3 のフィールド | SPDX 3.0.1 の出力 | 損失 |
| --- | --- | --- |
| `*` | 関係の表に従い、Relationship または LifecycleScopedRelationship | `relationship-type`, `unresolved-reference` |
<!-- /generated -->

- `relatedSpdxElement` が `NONE` の場合は、`completeness` を `complete` とする。`NOASSERTION` の場合は `noAssertion` とする。
- `comment` は保持する。
- `PATCH_APPLIED` と `PATCH_FOR` は、SPDX 3 では同じ関係になる。そのため、`PATCH_APPLIED` は `relationship-type` を宣言する。
- 表にない種類については、何も書かずに `relationship-type` を宣言する。
- 外部文書にある端に対しては、文書の `import` のリストに `ExternalMap` を加える。その `externalSpdxId` は端の IRI、`locationHint` は外部文書の `spdxDocument`、`verifiedUsing` は `externalDocumentRefs` の項目のチェックサムである。
- `externalDocumentRefs` の各項目自体に対しても、同じチェックサムを持つ外部文書の `ExternalMap` と、`DocumentRef-` の名前から外部文書のベースへの `NamespaceMap` を加える。
- 文書からの `describes` 関係については、その `to` を Sbom のルートにも加える。
- 1つの端が、文書の中で複数の名前を持つことがある。`externalDocumentRefs` の2つの項目が同じ名前空間を持つ場合と、項目が文書自身の名前空間を持つ場合である。このとき、関係は次の小節に従って項目の退避も伴う。

### 退避した項目

変換は、関係のノードになる `relationships` の項目を、SPDX 2.3 への変換がそのノードだけからは書けない場合に保存する。次のいずれかに当たる場合である。

- 端の名前が曖昧である。SPDX 3 では1つの要素の IRI は1つなので、項目が2つの名前のどちらを使っていたかは IRI からは分からない。第1節のベース（文書のベースと、`externalDocumentRefs` の各項目のベース）のうち2つ以上が端のベースと等しい場合に、その端の名前は曖昧である。あるベースが別のベースの先頭部分であるだけでは、名前は曖昧にならない。
- ノードの元になった項目が、第11節に従ってそのノードから書く項目と異なる。第11節は、関係の表の1つの行と両端の1つの順序を選択して、ノードのコメントごとに1つの項目を書く。コメントがなければ、コメントのない項目を1つ書く。そのため、`CONTAINED_BY`、`DEPENDENCY_OF`、`PATCH_APPLIED` のように行や順序が異なる項目は保存する。スニペットのファイルからスニペットへの、コメントのない `CONTAINS` の項目も同様である。第11節はこのノードを `snippetFromFile` と読み、関係を書かない。

- 関係は、Extension プロファイルの `CdxPropertiesExtension` を `extension` として持つ。
- ノードの元になった `relationships` の各項目は、その `cdxProperty` の中の1つの `CdxPropertyEntry` になる。JSON-LD ファイルでは、項目が1つの場合も `extension_cdxProperty` を配列として書く。`cdxPropName` は `bomsmith:spdx2:relationship` である。`cdxPropValue` は、項目全体を空白なしの JSON で表した文字列である。
- 項目を保存しても、報告の損失は増えない。SPDX 2.3 への変換が、その項目を戻せるためである。戻す条件は第11節に示す。`PATCH_APPLIED` の `relationship-type` のように、上記の規則が項目に対して宣言する損失は残る。

### フィールドと注釈

ほかの要素を指すフィールドは、同じ形の関係になる。`hasFiles` と `snippetFromFile` は `contains` になり、`documentDescribes` は `describes` になり、`packageFileName` は `hasDistributionArtifact` になる。

出力からは、`describes` 関係や `contains` 関係の元がフィールドなのか `relationships` の項目なのかは分からない。変換が、両方に対して1つの関係を書くためである。関係の元になる項目がすべてコメントを持つ場合、フィールドから別の関係は作らない。これらのノードは、退避した項目を持たない。フィールドについては、報告が `relationship-source` を宣言する（第11節）。SPDX 2.3 への変換が、フィールドではなく関係を書くためである。

- `documentDescribes` の各メンバーは、`documentDescribes` の位置の損失になる。detail はそのメンバーである。SPDX 2.3 への変換は、`documentDescribes` を書かず、文書からの `DESCRIBES` 関係を書く。[SPDX 2.3.1 の JSON Schema](https://github.com/spdx/spdx-spec/blob/v2.3.1/schemas/spdx-schema.json) は、`documentDescribes` と `hasFiles` を非推奨とし、関係の使用を求めている。
- 関係が別の名前で戻る `documentDescribes` のメンバーは、`documentDescribes` の位置の `spelling` にもなる。detail はそのメンバーである。2つの `DocumentRef-` の名前が1つの名前空間を表す場合、この変換は、コードポイント順で最初の名前を書く。その名前空間が文書自身のものである場合、文書の要素を指すメンバーは、その要素の `SPDXID` として戻る。
- `hasFiles` の各メンバーは、`hasFiles` の位置の損失になる。detail はそのメンバーである。SPDX 2.3 への変換は、`hasFiles` を書かない。
- 関係が別の名前で戻る `hasFiles` のメンバーは、`hasFiles` の位置の `spelling` にもなる。detail はそのメンバーである。名前は、`documentDescribes` の規則に従う。`relationships` の項目がメンバーの名前を保持している場合も、この損失になる。

注釈は `Annotation` 要素になる。`comment` は `statement` になる。`annotationType` の `REVIEW` は `review` に、`OTHER` は `other` になる。それ以外の値は、損失 `unknown-value` を宣言して `other` とする。

各注釈は独自の `CreationInfo` を持つ。その `created` は `annotationDate` である。作成者は第4節の規則で変換した `annotator` である。日付と注釈者が同じ注釈は、1つの `CreationInfo` を共有する。

`revieweds` の項目は、文書に対する種類 `review` の注釈になる。この注釈は、元の項目を `CdxPropertiesExtension` の中に、`bomsmith:spdx2:reviewed` という名前で、小節「退避した項目」の形式で保存する。文書の注釈が、種類 `REVIEW` と、同じ日付、注釈者、コメントを持つために同じノードになる場合、ノードはその注釈も `bomsmith:spdx2:annotation` という名前で保存する。SPDX 2.3 への変換がこれらの項目を戻す条件は、第11節に示す。

パッケージの `licenseInfoFromFiles` は、パッケージに対する種類 `other` の1つの `Annotation` になる。この形式は、SPDX の 2.3 から 3.0 への移行ガイドが推奨するものである。`statement` は、`SPDX 2.X LicenseInfoInFiles: ` の後に、メンバーを元の順序のまま `, ` で連結したものである。注釈者が書いたものではないので、この注釈は文書の `CreationInfo` を持つ。空のメンバー、`, ` を含むメンバー、`externalDocumentRefs` が名前空間を与えていない `DocumentRef-` の名前を持つメンバーのいずれかがあるリストは書かない。この場合は、SPDX 2.3 への変換が同じリストを読み取れないので、損失 `license-info-from-files` になる。

## 7. NOASSERTION、NONE、空のフィールド、存在しないフィールド

| フィールド | `NOASSERTION` | `NONE` | 空 | 存在しない |
| --- | --- | --- | --- | --- |
| `downloadLocation`, `homepage` | 書かない。損失 `no-assertion`。 | 書かない。損失 `no-assertion`。 | 書かない。損失 `empty-value`。 | 書かない。 |
| `supplier`, `originator` | 書かない。損失 `no-assertion`。 | 損失 `actor`。 | 書かない。損失 `empty-value`。 | 書かない。 |
| `licenseConcluded`, `licenseDeclared` | `expandedlicensing_NoAssertionLicense` | `expandedlicensing_NoneLicense` | `expandedlicensing_NoAssertionLicense`。損失 `empty-value`。 | 関係を書かない。 |
| `dataLicense` | `expandedlicensing_NoAssertionLicense` | `expandedlicensing_NoneLicense` | `expandedlicensing_NoAssertionLicense`。損失 `empty-value`。 | tag-value では空と同じ。JSON ではエラー。 |
| `licenseInfoInFiles`, `licenseInfoInSnippets` | 第5節を参照。 | 第5節を参照。 | 第5節を参照。 | 関係を書かない。 |
| `copyrightText` | 文字列のまま保持する。 | 文字列のまま保持する。 | `NOASSERTION`。損失 `empty-value`。 | 書かない。 |
| `relatedSpdxElement` | `NoAssertionElement`、`completeness` は `noAssertion` | `NoneElement`、`completeness` は `complete` | そのまま書く。妥当ではない。 | 起こらない。 |

値は、文字を持たない場合と、空白文字だけの場合に空である。空の値は何も主張していない。これを表すために、SPDX 3 には厳密な用語がある。

- [`NoAssertionLicense`](https://github.com/spdx/spdx-3-model/blob/3.0.1/model/ExpandedLicensing/Individuals/NoAssertionLicense.md) は、作成者が情報を提供しない場合に使うライセンスである。
- [`copyrightText`](https://github.com/spdx/spdx-3-model/blob/3.0.1/model/Software/Properties/copyrightText.md) は、空の文字列に `NOASSERTION` の意味を与える。
- URL、供給者、作成元には、このような用語がない。プロパティを省略することが、何も主張しないことを表す。

空の文字列は出力に残らず、SPDX 3 を経由する往復でも戻らない。SPDX 2.3 への変換は、パッケージ、ファイル、スニペットのライセンスと、`copyrightText` と、`downloadLocation` に `NOASSERTION` を書く。`dataLicense` には、SPDX 2.3 が許可する唯一の値である `CC0-1.0` を書くが、`homepage`、`supplier`、`originator` は書かない。これらの形はすべて SPDX 2.3 が許可している。`--fail-on-loss` が数える損失 `empty-value` が、報告と損失リストに記録される。損失リストを使う `bomsmith restore` は空の文字列を戻す。

`versionInfo` や `comment` のような、ほかのフィールドの空の値は、通常の文字列としてそのまま書く。

URI スキームのない `homepage` と `downloadLocation` は、SPDX の公式コンバーターと同様に、そのまま書く。SPDX 2.3 への変換は、このような値を書けないので、`unsupported-property` を宣言する。最初の変換の報告は何も宣言しない。

変換は、存在しないフィールドを `NOASSERTION` で補わない。SPDX 3.0.1 は、プロパティを省略することで「主張なし」を表す。

`DocumentRef-d` という名前の `externalDocumentRefs` の項目がない場合、参照 `DocumentRef-d:…` は解決できない。変換は、その参照先を指すはずの関係、ルート、プロパティを書かず、損失 `unresolved-reference` を宣言する。

## 8. 報告

報告は、2つのリストを持つ JSON オブジェクトである。

```json
{
	"losses": [
		{
			"pattern": "spdx2-to-spdx3/no-assertion",
			"location": {"kind": "package", "id": "SPDXRef-p", "field": "downloadLocation"},
			"detail": "NOASSERTION"
		}
	],
	"synthesized": [
		{"node": "https://example.org/d#sbom", "type": ["software_Sbom"], "from": [{"kind": "structure"}]}
	]
}
```

### 損失

損失は、入力の情報が出力にないこと、または、逆変換しても元に戻らない形で出力にあることを示す。各損失は、パターン、フィールドの位置、`detail` を持つ。

detail は、失われた値を入力の表記のまま示す。4つのパターンには独自の形式がある。

- リストごと削除されたフィールドは、メンバーを `, ` で連結したものを示す。
- `external-ref-type` は、`referenceCategory`、空白、`referenceType` を順に示す。
- `snippet-range` は、第3節の形式のいずれかを示す。
- `unmapped-field` と、位置が `input-path` の損失は、値を空白なしの JSON で示す。各オブジェクトのキーはアルファベット順に並べる。文字列の引用符は残す。

<!-- generated: patterns -->
| パターン | 意味 |
| --- | --- |
| `spdx2-to-spdx3/no-assertion` | キーワード NONE または NOASSERTION を保持する SPDX 3 のプロパティがないので、削除する。 |
| `spdx2-to-spdx3/empty-value` | 値が空か空白文字だけなので、何も主張していない。SPDX 3 では、ライセンスは NoAssertionLicense に、著作権表示は NOASSERTION になり、ほかのフィールドのプロパティは書かない。そのため、空の文字列は戻らない。 |
| `spdx2-to-spdx3/files-analyzed` | SPDX 3 には filesAnalyzed のプロパティがないので、値 false を削除する。 |
| `spdx2-to-spdx3/license-info-from-files` | licenseInfoFromFiles のメンバーが、空であるか、リストの区切り文字を含むか、externalDocumentRefs に名前空間とともに書かれていない DocumentRef- を指している。リストが注釈から元に戻らないので、削除する。 |
| `spdx2-to-spdx3/license-comments` | SPDX 3 には licenseComments のプロパティがないので、文字列を削除する。 |
| `spdx2-to-spdx3/external-ref-type` | 外部参照のカテゴリーが、種類に対応するカテゴリーと異なる。対応するカテゴリーは、対応表にある種類では表のカテゴリー、表にない種類では OTHER である。参照は種類に従って書き、カテゴリーを削除する。外部参照のコメントで表せない種類は、種類も削除する。 |
| `spdx2-to-spdx3/file-content-type` | ファイルに複数のコンテンツタイプがあり、SPDX 3 は最初の1つだけを保持する。 |
| `spdx2-to-spdx3/notice-text` | SPDX 3 には noticeText のプロパティがないので、文字列を削除する。 |
| `spdx2-to-spdx3/deprecated-field` | SPDX 2.3 の非推奨のフィールドに対応するものが SPDX 3 にないので、削除する。 |
| `spdx2-to-spdx3/relationship-type` | 関係の種類が対応表にないか、SPDX 3 では別の種類と区別できない（PATCH_APPLIED と PATCH_FOR）。 |
| `spdx2-to-spdx3/relationship-source` | SPDX 2.3.1 は、documentDescribes と hasFiles を非推奨とし、関係の使用を求めている。メンバーは関係になり、SPDX 2.3 への変換は、フィールドではなくその関係を書く。 |
| `spdx2-to-spdx3/spelling` | SPDX 2.3 への変換は、SPDX 2.3 が定める表記で値を書く。そのため、detail が示す元の表記は戻らない。 |
| `spdx2-to-spdx3/unresolved-reference` | 参照の DocumentRef- の名前が externalDocumentRefs にない。そのため、参照先を指すはずのものを削除する。 |
| `spdx2-to-spdx3/unknown-value` | 列挙値が対応表にないので、other に置き換えるか、削除する。 |
| `spdx2-to-spdx3/actor` | アクターの文字列が、Person、Organization、Tool のいずれかの後に名前が続く形ではないか、このフィールドでは許可されないので、削除する。 |
| `spdx2-to-spdx3/license-info-joined` | 1つのファイルまたはスニペットの複数のライセンス式を、AND で1つの式に連結する。 |
| `spdx2-to-spdx3/snippet-range` | スニペットの範囲が、SPDX 3 で表せないか、同じ種類の2つ目の範囲であるか、別のファイルを指しているか、SPDX 2.3 への変換が別の形で書くものである。または、スニペットが外部文書のファイルのものである。そのため、範囲またはスニペットを削除するか、書き換える。 |
| `spdx2-to-spdx3/unmapped-field` | このフィールドを変換する規則がないか、値の型が想定と異なるので、削除する。 |
| `spdx2-to-spdx3/unread-input` | リーダーが入力のこの部分を読まなかったので、変換しない。 |
| `spdx2-to-spdx3/lone-surrogate` | 入力に、ペアになっていない \ud800 から \udfff までの Unicode エスケープがある。これは文字ではないので、U+FFFD で置き換える。元の値は、エスケープを文字列として示す。 |
| `spdx2-to-spdx3/repeated-identifier` | 入力が、複数の要素に同じ識別子を与えているか、複数の外部文書参照に同じ名前空間を与えている。そのため、出力ではこれらが1つのノードになり、どの値がどれに由来するかは分からない。 |
<!-- /generated -->

位置は、次のいずれかの形式である。

| `kind` | ほかのキー | 意味 |
| --- | --- | --- |
| `document` | `field` | 文書のフィールド。`creationInfo` のフィールドは `creationInfo/<key>` と書く。 |
| `package`, `file`, `snippet` | `id`, `field` | その `SPDXID` を持つ要素のフィールド。 |
| `license` | `id`, `field` | その `licenseId` を持つ、抽出されたライセンスのフィールド。 |
| `relationship` | `spdxElementId`, `relationshipType`, `relatedSpdxElement` | 1つの関係。 |
| `input-path` | `path` | JSON の入力のうち、リーダーが読まなかった部分、単独のサロゲートを含む部分、または識別子が重複する部分を指す JSON Pointer。tag-value の入力では、文書を SPDX 2.3 JSON で表したときの JSON Pointer になる。 |
| `input-line` | `line` | tag-value の入力のうち、リーダーが読まなかった行。 |
| `input` | なし | tag-value の入力全体。リーダーのメッセージが行を示さない場合に使う。 |

最後の3種類の位置は、変換前の入力の位置を表す。

- SPDX 2.3 のモデルにない JSON のキーは、その JSON Pointer の位置の `unread-input` になる。値が空の配列であるキーは報告しない。空の配列と、キーが存在しないことは、同じ意味を持つためである。
- リーダーが拒否する tag-value の行は、その行の `unread-input` になる。detail は、リーダーのメッセージ、`: `、その行をこの順に並べたものである。
- リーダーが受け付けても保持しない tag-value の行は、その行の `unread-input` になる。detail はその行である。変換は、入力の行と、読み取った文書の行を比較して、このような行を検出する。各値は、リーダーが解析した結果で比較する。空白が2つある `Relationship` の行のように、書き出した形と表記だけが異なる行は、損失ではない。よくあるのは、1回しか使えないタグを繰り返した場合である。リーダーはこのようなタグの最後の値を保持するので、それより前の各行は、同じ値を持つ場合でも損失になる。
- tag-value の入力の行は、改行（LF）、復帰（CR）、またはその両方で終わる。`<text>` の中の復帰は、値の一部である。
- `<text>` で囲まれた値の detail は、値のすべての行を含む。
- 同じ行の `</text>` の後にある文字列は、その行の `unread-input` になる。
- SPDX 2.3 では、各要素が独自の `SPDXID` を持つ。パッケージ、ファイル、スニペット、抽出されたライセンスが1つの識別子を共有する場合と、そのいずれかが文書の識別子を持つ場合は、出力では1つのノードがこれらのすべての値を持つ。2つ目以降の各要素は、その JSON Pointer の位置の `repeated-identifier` になる。損失リストのファイルの `original` は、リーダーが読み取った要素の全体である。リーダーが読まなかった部分は、別の損失になる。リーダーが最初の要素と同じ値を読み取った要素は、損失にならない。
- `externalDocumentRefs` の2つの項目は、名前が同じ場合も異なる場合も、同じ名前空間を持つことがある。1つの項目が `checksum` を持つ場合は、`checksum` のない各項目も `repeated-identifier` になる。入力にその項目があったことが、出力からは分からないためである。
- 単独のサロゲートは、ペアになっていない `\ud800` から `\udfff` までの Unicode エスケープである。これを含む JSON の文字列とキーは、その JSON Pointer の位置の `lone-surrogate` になる。このエスケープは文字を表さないので、出力では U+FFFD に置き換わる。ポインター、detail、`original` の中では、単独のサロゲートを、バックスラッシュ、`u`、4桁の数字からなる文字列で表す。単独のサロゲートを含むキーは、その値の全体とともに1つの損失になる。この値の中のオブジェクトで、2つのキーがこの表記で等しくなる場合、`original` はその一方だけを持ち、同じ部分についての別の損失が両方を持つ。出力がこのエスケープを持たないので、`action` は `dropped` になる。この項目は復元できない。
- `#` で始まる tag-value の行は、ファイルのコメントであって文書のフィールドではないので、報告しない。
- 非推奨の `artifactOfs` フィールドと、`ArtifactOf` で始まる tag-value のタグは、`unread-input` ではなく `deprecated-field` になる。

変換は損失を返すだけであり、損失に応じた処理はしない。特定のパターンで失敗させる、失われた値を注釈に残すといった方針は適用しない。唯一の例外は、次の小節で説明するコマンドのオプション `--fail-on-loss` で、このオプションは終了コードを変える。

### 損失リストのファイル

`--loss-list FILE` は、失われた各値を記録したファイルを書く。`bomsmith restore` は、出力とこのファイルから入力を復元する。ファイルの形式、復元、`--fail-on-loss` は [loss-list.md](loss-list.md) で規定する。

### 合成したノード

`synthesized` は、識別子が入力の `SPDXID` にも `licenseId` にも由来しない、出力のすべてのノードのリストである。これには、生成した要素、Sbom、各 `CreationInfo` が該当する。`from` は、ノードを書いた規則の対象となった入力の位置を示す。第2節の構造の場合は `{"kind": "structure"}` を示す。`from` に複数の項目があるノードは、複数の入力フィールドを1つにまとめたものである。例えば、2つのパッケージの供給者である1つの `Organization` は、両方の `supplier` フィールドを示す。

## 9. 情報を持たないフィールド

次のフィールドについては、何も書かず、何も宣言しない。該当するフィールドはこれがすべてである。

<!-- generated: noinfo -->
| 位置 | 条件 | 理由 |
| --- | --- | --- |
| `document:SPDXID` | 常に | 文書の IRI のローカル部分である。 |
| `document:spdxVersion` | 値が SPDX-2.3 または空 | 出力は SPDX 3.0.1 であり、specVersion がそれを示す。空の値はバージョンを示さない。 |
| `document:documentNamespace` | 常に | 文書のすべての IRI の接頭辞である。 |
| `document:creationInfo/creators` | 値が空の配列 | 空のリストは作成者を示さない。 |
| `package:SPDXID` | 常に | 要素の IRI のローカル部分である。 |
| `file:SPDXID` | 常に | 要素の IRI のローカル部分である。 |
| `snippet:SPDXID` | 常に | 要素の IRI のローカル部分である。 |
| `license:licenseId` | 常に | ライセンスの IRI のローカル部分である。 |
| `package:filesAnalyzed` | 値が true | true は既定値である（SPDX 2.3 の条項 7.8）。 |
<!-- /generated -->

これ以外で何も書かれないフィールドは、`unmapped-field` として宣言する。形式の正しい入力でこれが起こるのは、変換がライセンス式の要素を1つも書かない文書に `licenseListVersion` がある場合だけである。このような文書では、`dataLicense` が空、`NONE`、`NOASSERTION` のいずれかであり、式を持つライセンスのフィールドがない。

## 10. 制限

- 入力が妥当な SPDX 2.3 であれば、出力は妥当な SPDX 3.0.1 である。変換は、不正な形式の日付、空の作成者リスト、重複した `SPDXID` をそのまま保持する。この場合、出力は対応する箇所で妥当ではなくなる。重複した `SPDXID` は、損失 `repeated-identifier` にもなる（第8節）。
- 注釈者のない注釈とレビューからは、`createdBy` のない `CreationInfo` ができる。SPDX 3.0.1 の検証はこれを拒否する。SPDX 2.3 では、注釈者は必須である。
- 等しい tag-value の行が複数ある場合、報告は、前にある行をリーダーが保持しなかった行として宣言する。リーダーがどの要素にも結び付けなかった注釈が、その前にある、結び付けられた注釈と同じ行を繰り返す場合、報告の行番号は、結び付けられた注釈の行番号になる。損失の数と文字列は正しい。
- 閉じていない tag-value の `<text>` は、入力の末尾まで続く。報告は、それが始まる行を示す。それ以降のすべての行がこの1つの損失に含まれる。
- 入力のどの要素にも該当しない参照 `SPDXRef-x` は、検査せずに `<base>SPDXRef-x` と書く。この場合、出力は、自身が記述していないノードを指す。
- 外部の要素への参照には、この出力では型がない。SPDX 3 は `ExternalMap` を通じてこの参照を許可しているが、すべての `to` に型を要求するバリデーターはこれを報告する。

## 11. SPDX 3.0.1 から SPDX 2.3 へ

この節は、SPDX 3.0.1 の JSON-LD 文書を SPDX 2.3 へ変換するときに、bomsmith が書く内容を示す。SPDX 2.3 に値を書くフィールドがある場合、規則は第1節から第7節が書く内容を逆向きに読む。値を書くフィールドがない場合、変換はその値を損失として宣言する。

- 入力は、SPDX 3.0.1 の JSON-LD 文書1つである。どのプロファイルのノードを含んでいてもよい。
- 出力は、SPDX 2.3 の JSON 文書1つと、JSON の報告1つである。指定した場合は、同じ文書を tag-value でも書く。
- コマンド `bomsmith rules-to-spdx2` は、この節の表を出力する。
- コードポイント順は、IRI とリテラルの字句形式を、1文字ずつコードポイントで比較する順序である。変換は、グラフを読む前に、各空ノードにラベルを付ける。このラベルは、ノードのプロパティと値、およびそのノードを指すノードとプロパティから作る。コードポイント順では、空ノードをこのラベルで比較する。そのため、出力は入力のラベルに依存しない。
- 条項番号は、SPDX 2.3 仕様（https://github.com/spdx/spdx-spec 、タグ `v2.3`）の条項を示す。クラスとプロパティは、SPDX 3.0.1 モデル（`spec-sources/spdx-model.ttl`、https://spdx.org/rdf/3.0.1/terms/ ）の用語であり、SPDX 3.0.1 の JSON-LD コンテキストでの名前で書く。

変換は、すべての値について次の規則に従う。

- 入力の値が出力にない場合は、その値を持つノードの損失が報告にある。空ノードの値をどのノードの損失とするかは、報告の小節で示す。
- 出力の値が入力の値のコピーでない場合は、報告の `synthesized` のリストに項目がある。

これらの規則の既知の例外は、制限の小節に示す。

### 妥当性ステップ

変換の最後のステップは、文書が次の条件を満たすようにする。文書と各要素は、SPDX 2.3 が必須とするフィールドを持つ。ただし、外部文書のチェックサムと、スニペットのバイト範囲および名前を除く。文書内の参照はすべて、文書の要素か、externalDocumentRefs にある外部文書の要素を指す。ライセンス式が使う `LicenseRef-` と `DocumentRef-` は、すべて定義されている。同じ識別子は2回現れない。

妥当性ステップは、必須フィールドがないか空である場合に、そのフィールドを補う。補ったフィールドは、理由 `SPDX 2.3 requires this field, and the node has no value for it.` とともに `synthesized` に記録する。条件に反する値は削除するか置き換えて、文書ノードの損失 `invalid-output` として宣言する。その detail は、JSON テキストで表したフィールドの位置、`: `、変更内容を連結したものである。この節の規則に従えば、妥当性ステップが削除する値は残らない。`invalid-output` になる入力は知られていない。

入力のトリプルの順序を変えても、配列のメンバーの順序を除いて、出力は変わらない。

妥当性ステップは、次の値を補う。

| フィールド | 妥当性ステップが書く値 |
| --- | --- |
| `creationInfo/created` | `1970-01-01T00:00:00Z` |
| `creationInfo/creators` | `Tool: bomsmith` |
| 文書の `name` | `document` |
| `documentNamespace` | `https://spdx.org/spdxdocs/bomsmith-document` |
| パッケージの `name`、ファイルの `fileName` | `NOASSERTION` |
| パッケージの `downloadLocation` | `NOASSERTION` |
| 抽出されたライセンスの `extractedText` | `NOASSERTION` |
| `hasExtractedLicensingInfos` | ライセンス式が使い、どのカスタムライセンスも定義していない `LicenseRef-` ごとに、`extractedText` が `NOASSERTION` の項目を1つ |

### コマンド

`bomsmith convert spdx3` で変換を実行する。

```sh
bomsmith convert spdx3 CONTEXT INPUT.spdx3.json OUTPUT.spdx.json REPORT.json [--tv FILE] [--verify] [--loss-list FILE] [--fail-on-loss]
```

- `CONTEXT` は、`spec-sources/spdx-context.jsonld` などの SPDX 3.0.1 の JSON-LD コンテキストファイルである。リーダーはこのファイルを使って、入力が指定する `@context` は取得しない。
- リーダーは、`@id` のないノードオブジェクトに `_:g0`、`_:g1` のように順に名前を付ける。入力にあるラベル、つまり `_:` で始まる文字列は使わない。そのため、入力のラベルが原因で2つのノードオブジェクトが1つのノードになることはない。
- コマンドは、文書を `OUTPUT.spdx.json` に、報告を `REPORT.json` に書く。どちらのパスについても、存在しないディレクトリを作成する。
- `--tv FILE` を指定すると、文書を tag-value でも `FILE` に書く。tag-value で文書を表せない場合は、`FILE` を書かず、すでにあるファイルは削除する。そのうえで、標準エラー出力に `FILE: the document cannot be written as tag-value` と表示する。改行と `</text>` を含むライセンス式は、この例である。
- `--verify` を指定すると、書いた JSON テキストを再び読み込んで文書と比較する。tag-value で文書を表せる場合は、tag-value のテキストも再び読み込む。違いはそれぞれ標準エラー出力に表示する。
- `--loss-list FILE` と `--fail-on-loss` の動作は、[loss-list.md](loss-list.md) のとおりである。
- コマンドは、標準出力に1行を表示する。この行は `valid2=`、`tvOk=`、`losses=`、`synthesized=` とそれぞれの値を、タブで区切って持つ。`valid2` は、文書が妥当性ステップの条件を満たすかどうかを表し、常に `true` である。文書が SPDX 2.3 の JSON Schema に対して妥当であることを意味するものではない。`tvOk` は、tag-value で文書を表せるかどうかを表す。`losses` と `synthesized` は、報告の項目の件数である。

| 終了コード | 条件 |
| --- | --- |
| 0 | コマンドは文書と報告を書き、終了コード1の条件はどれも成立しない。 |
| 3 | `--fail-on-loss` の指定があり、損失リストの `total` が0ではなく、終了コード1の条件はどれも成立しない。文書、報告、損失リストのファイルは書かれている。 |
| 1 | `--tv` の指定があり、tag-value で文書を表せない。または、`--verify` が違いを検出した。文書と報告は書かれている。 |
| 2 | 引数が使い方に合わない、コンテキストファイルか入力ファイルを読めない、入力のグラフの主語がリテラルである、入力が第13節の上限を超えている、JSON-LD リーダーが入力を拒否した、のいずれかである。コマンドは何も書かない。 |

### 文書

文書ノードは、主語がコードポイント順で最初の `SpdxDocument` である。入力に `SpdxDocument` がない場合は、同じ順序で最初の `software_Sbom` をその代わりとする。この場合、そのクラスは detail が `type software_Sbom` の `unsupported-property` になる。ほかの `SpdxDocument` は、すべて `unsupported-element` になる。

ベースは、文書の IRI の先頭から最後の `#` まで（その文字を含む）の部分である。IRI に `#` がない場合は、最後の `/SPDXRef-` の前にある `/` まで（その文字を含む）の部分である。文書の IRI からベースが得られない場合は、グラフの主語の IRI から同じ規則で得られるもののうち、最も多いものをベースとする。同数の場合は、コードポイント順で最初のものとする。どの主語の IRI からも得られない場合、ベースは `https://spdx.org/spdxdocs/bomsmith-<hex>#` である。`<hex>` は入力のトリプルのハッシュであり、空ノードのラベルに依存しない。

文書のフィールドの値は、次のとおりである。

- `spdxVersion` は `SPDX-2.3` である。報告は、これを常に `synthesized` に記録する。
- `dataLicense` は `CC0-1.0` である。報告は、これを `synthesized` に記録する。ただし、入力の `dataLicense` が、式が `CC0-1.0` の `simplelicensing_LicenseExpression` である場合を除く。それ以外の `dataLicense` は `unsupported-property` になる。
- `SPDXID` は `SPDXRef-DOCUMENT` である。報告は、これを `synthesized` に記録する。ただし、文書ノードの IRI が、ベースの後に `SPDXRef-DOCUMENT` を続けたものである場合を除く。
- `documentNamespace` は、ベースから末尾の `#` を除いたものである。ベースが文書の IRI から得られたものでない場合、報告は `documentNamespace` を `synthesized` に記録する。
- `name` は、文書ノードの `name` である。`""` または `NOASSERTION` の `name` は、detail が `name <value>` の `unsupported-property` になる。その場合、文書には名前がないものとして扱う。
- 名前がない場合の `name` は、コードポイント順で最初の文書のルートの `name` であり、それもない場合は `documentNamespace` の最後のパスセグメントである。報告は、どちらの値も `synthesized` に記録する。`""` または `NOASSERTION` であるルートの名前やセグメントは、値として使わない。どちらからも値が得られない場合は、妥当性ステップが `document` を書く。
- `comment` は、文書ノードの `comment` である。
- `creationInfo/created` は、文書ノードの `CreationInfo` の `created` である。`CreationInfo` のノードが2つある場合、変換はコードポイント順で最初のものを読む。もう一方は、要素が持つほかの `creationInfo` と同じく、文書ノードの `unsupported-property` になる。この `created` がない場合は、入力のすべての `CreationInfo` ノードのうち、コードポイント順で最初の `created` を使って、報告はこれを `synthesized` に記録する。どの `CreationInfo` にも `created` がない場合は、妥当性ステップが `1970-01-01T00:00:00Z` を書く。
- `creationInfo/creators` は、`createdBy` と `createdUsing` にある各アクターの文字列を、アクターの小節の規則に従って持つ。文字列のないアクターは、detail が `createdBy <IRI>` または `createdUsing <IRI>` の、文書ノードの `unsupported-property` になる。どの作成者にも文字列がない場合は、妥当性ステップが `Tool: bomsmith` を書く。
- `creationInfo/comment` は、`CreationInfo` の `comment` である。`3.0.1` 以外の `specVersion` は `unsupported-property` になる。
- `creationInfo/licenseListVersion` は、出力のフィールドが使うライセンス式の `simplelicensing_licenseListVersion` から得る。値 `a.b.0` は `a.b` と書く。式によって値が異なる場合は、コードポイント順で最初の値を書く。書いた値との違いが末尾の `.0` だけではない式は、それぞれその式の `unsupported-property` になる。
- 文書は、各ルートへの `DESCRIBES` 関係を持つ。出力は `documentDescribes` を持たない。ルートは、文書ノードの `rootElement` のメンバーである。`software_Sbom`、`Bom`、`Bundle`、`ElementCollection` であるルートは、それ自身の `rootElement` のメンバーに置き換えて扱う。この関係の対象になるのは、出力に書かれるルートか、外部要素であるルートである。文書自身、`NoneElement`、`NoAssertionElement` は対象にならない。文書からの `describes` 関係がすでにルートを指している場合、変換は2つ目の関係を加えない。報告は、加えた関係をそれぞれ `synthesized` に記録する。
- どのルートもこの関係の対象にならない場合は、出力に書かれたパッケージとファイルのうち、出力の `CONTAINS` 関係の `relatedSpdxElement` ではないものがすべて対象になる。報告は、これらの関係をそれぞれ `synthesized` に記録する。
- 文書ノードまたはそのルート Sbom の `rootElement` のメンバーが出力にない場合は、そのノードの `unsupported-property` になる。detail は `rootElement <IRI>` であり、空ノードの場合は `rootElement` とその短縮表記である。例えば、どのトリプルの主語でもない IRI、作成者の文字列が表す `Person`、出力に書かれた注釈、出力に書かれた関係がこれに当たる。
- 出力にあるとみなすのは、文書、ルート Sbom、および文書からの `DESCRIBES` 関係が指す各要素である。そのため、ルートの `NoneElement` は、出力に `SPDXRef-DOCUMENT DESCRIBES NONE` がある場合は損失にならず、ない場合は損失になる。
- ルート自身に、ノードのどの部分も書かれないことを表す `unsupported-element` の損失がある場合、そのルートにはこの損失を付けない。`Bundle` や空ノードのパッケージのように、どの規則も読まないノードには、そのような損失がある。書かれないスニペットと注釈、`to` のないライセンスの関係、`unsupported-element` の損失のために SPDX 2.3 の関係にならない関係も同じである。ルートのほかの損失は、この行の損失の代わりにならない。例えば、関係は書かれるが1つの `to` が `unsupported-element` になる場合や、`relationship-type` がこれに当たる。
- 空ノードも同じ規則に従う。作成者の文字列が表す空ノードの `Person` には損失 `rootElement Person` があり、空ノードのパッケージには、出力に書くノードの小節が示す損失だけがある。
- 文書ノードまたはそのルート Sbom の `element` のメンバーのうち、どのトリプルの主語でもないものは、detail が `element <IRI>` の、そのノードの `unsupported-property` になる。外部要素も例外ではなく、書かれた関係が `DocumentRef-d:SPDXRef-x` として指している場合も同じである。ノードとして存在するメンバーは、そのノードの規則に従って、書かれるか、損失として宣言される。
- どのトリプルの主語でもない空ノードは、短縮表記が空である。そのため、detail は末尾に空白の付いた `rootElement ` または `element ` になる。
- `externalDocumentRefs` は、外部文書の小節のとおりに外部文書を持つ。
- `annotations` は、注釈の小節のとおりに文書の注釈を持つ。
- `hasExtractedLicensingInfos` は、IRI を持つ `expandedlicensing_CustomLicense` ごとに項目を1つ持つ。フィールドがそのライセンスを使うかどうかは問わない。
- `revieweds` は、退避した項目からだけ書く（後述の小節「注釈の退避した項目」）。それ以外の場合、種類が `review` の注釈は、種類が `REVIEW` の注釈として書く。

文書ノードの `rootElement` のメンバーのうち、コードポイント順で最初の `software_Sbom` は、文書の一部として扱う。関係の端や注釈の対象がこの Sbom を指す場合は、`SPDXRef-DOCUMENT` と書く。その `name` は、出力が同じ値を文書の `name` として持つ場合を除いて、`unsupported-property` になる。その `rootElement` と `element` は、上記の文書ノードの規則に従う。`software_sbomType` のように表に行のないプロパティは、すべて `unsupported-property` になる。ほかのコレクションは、すべて `unsupported-element` になる。

#### SpdxDocument

<!-- generated: back props SpdxDocument -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `name` | name | `unsupported-property` |
| `comment` | comment |  |
| `creationInfo` | creationInfo | `unsupported-property` |
| `dataLicense` | dataLicense | `unsupported-property` |
| `rootElement` | relationships (DESCRIBES) | `unsupported-property` |
| `element` | （なし: 要素はそれぞれの規則で書く） | `unsupported-property` |
| `namespaceMap` | externalDocumentRefs/externalDocumentId | `unsupported-property` |
| `import` | externalDocumentRefs | `unsupported-property` |
<!-- /generated -->

#### software_Sbom（ルート）

<!-- generated: back props software_Sbom (root) -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `rootElement` | relationships (DESCRIBES) | `unsupported-property` |
| `element` | （なし） | `unsupported-property` |
| `name` | （なし: 文書の名前） | `unsupported-property` |
| `creationInfo` | （なし: 文書の作成情報） | `unsupported-property` |
<!-- /generated -->

#### CreationInfo（文書）

<!-- generated: back props CreationInfo (document) -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `created` | creationInfo/created |  |
| `createdBy` | creationInfo/creators | `unsupported-property` |
| `createdUsing` | creationInfo/creators | `unsupported-property` |
| `specVersion` | （なし: 3.0.1） | `unsupported-property` |
| `comment` | creationInfo/comment |  |
<!-- /generated -->

### 識別子

入力のノードの IRI は、それぞれ元に戻るか、損失になる。元に戻るとは、出力を SPDX 3 へ変換したときに、その IRI を持つノードが得られることをいう。戻らない IRI は、書かれないノードの損失 `unsupported-element` か `relationship-type`、または要素の損失 `generated-identifier` に現れるか、それ以外の場合は、ノードのクラスを detail とする、そのノードの損失 `node-iri` に現れる。1つのプロパティ、1つの端、またはノードの下の空ノードについての損失は、これに数えない。SPDX 2.3 は、アクター、注釈、関係、ライセンス式の識別子を保持しない。そのため、これらのノードは、IRI が第2節から第7節の生成するものと同じ場合を除いて、損失 `node-iri` になる。

出力に書かれる要素の `SPDXID` は、その IRI から作る。

- IRI が、ベース、`SPDXRef-`、1文字以上の ASCII 英字、数字、`.`、`-` を連結したものである要素は、そのローカル部分を使う。ただし、ローカル部分が `SPDXRef-DOCUMENT` の場合を除く。
- IRI が、ベース、`LicenseRef-`、同じ種類の文字を連結したものである `expandedlicensing_CustomLicense` は、そのローカル部分を `licenseId` として使う。
- ほかの要素には `SPDXRef-<16 hex>` を、ほかのカスタムライセンスには `LicenseRef-<16 hex>` を付ける。`<16 hex>` は、IRI から求める第1節のハッシュである。報告には、そのノードの損失 `generated-identifier` があり、detail は新しい識別子である。
- その `SPDXRef-` の識別子をほかの要素がすでに持つ場合、`<16 hex>` は、IRI と10進数のカウンターという2つのフィールドから求める第1節のハッシュになる。カウンターは1から順に試して、どの要素も持たない識別子になる最初の数とする。`LicenseRef-` の識別子とほかのカスタムライセンスにも、同じ規則を適用する。
- 生成する `LicenseRef-` の識別子は、入力にある `LicenseRef-` のオペランドとも重ならないようにして、カウンターはこれらも飛ばす。ライセンス式のオペランドは、丸括弧を空白とみなしたときの、式のテキストの単語である。入力の `LicenseRef-` のオペランドとは、`simplelicensing_licenseExpression` の値にあるオペランドのうち、`LicenseRef-` で始まるものをいう。書かれないノードの値も含めて、入力にあるすべての値を対象とする。`DocumentRef-d:LicenseRef-x` のようなオペランドは、外部文書のライセンスを指すので対象としない。そのため、生成した識別子がオペランドの指すものを変えることはない。2番目の規則によるカスタムライセンスの識別子ではないオペランドには、ライセンスの小節のとおり、テキストが `NOASSERTION` の項目が残る。

最初の2つの規則に当たる要素の識別子を先に決める。その後、ほかの要素の識別子を IRI のコードポイント順に決める。2つの要素が同じ識別子を持つことはない。

外部要素への参照は、`DocumentRef-d:SPDXRef-x` の形になる。この規則は、外部文書の小節に示す。

### 出力に書くノード

- 書かれるノードには、SPDX 2.3 で表せるクラスが1つある。ほかのクラスはすべて、detail が `type <class>` の `unsupported-property` になる。これに当たるのは、`ai_AIPackage` と `dataset_DatasetPackage`、出力の関係がスコープを持たない `LifecycleScopedRelationship`、IRI のない `SoftwareAgent`、および第1節が `Tool` に付ける IRI を持つ `SoftwareAgent` である。
- `software_Package`、`ai_AIPackage`、`dataset_DatasetPackage` は、パッケージである。AI プロファイルと Dataset プロファイルのプロパティには行がないので、その値はそれぞれ `unsupported-property` になる。
- `software_File` は、SPDX 2.3 で書ける `Hash` を持つ場合に、ファイルとして書く。このハッシュのアルゴリズムは、第3節のハッシュの表にあるものである。
- ディレクトリのように、このハッシュを持たない `software_File` は書かない。SPDX 2.3 がファイルのチェックサムを必須とするためである（条項 8.4）。これは、detail が `no checksum` の `unsupported-element` になる。このファイルを一方の端に持つ関係は、書けない端の規則に従う。このファイルからのライセンスの関係は `relationship-type` になる。
- SPDX 3 への変換が `packageFileName` から作った `software_File` は、パッケージの小節のとおりに、元のパッケージへ書き戻す。
- `software_Snippet` は、`software_snippetFromFile` がファイルとして書かれ、2つの数を持つバイト範囲または行範囲がある場合に、スニペットとして書く。範囲は、クラス `PositiveIntegerRange` のノードである。それ以外のスニペットは `unsupported-element` になる。detail は `no software_snippetFromFile` か `no software_byteRange` であり、両方に当たる場合は、それぞれを detail とする損失が1つずつある。数は、`0` や `007` のように、1文字以上の ASCII 数字からなるリテラルである。リテラル `+5`、`1_0`、`-1` は数ではない。
- 主語が空ノードである要素は書かない。識別子の元になる IRI がないためである。これは `unsupported-element` になる。
- どの規則も読まないほかのノードは、すべて `unsupported-element` になる。detail は、ノードのクラスを `,` で連結したものである。クラスのない空ノードの detail は、報告の小節で定める短縮表記である。例えば、脆弱性、ビルド、VEX の関係、書かれたフィールドが使わないライセンスノード、書かれた文字列が表さないアクター、どのノードも使わない `CreationInfo` がこれに当たる。どの規則も読まない空ノードに、IRI を持つどのノードからも到達できない場合、損失の位置は文書ノードになる。

ノードの表に行のないプロパティは、値ごとに1つの `unsupported-property` になる。行が受け付けない値も同じである。そのような値は、以下の小節で示す。値を1つだけ持つフィールドは、コードポイント順で最初の値を使い、ほかの値はそれぞれ `unsupported-property` になる。

子ノードを取るプロパティは、値が子のクラスのノードである場合にだけ、その値を読む。

| プロパティ | 子のクラス |
| --- | --- |
| `creationInfo` | `CreationInfo` |
| `verifiedUsing` | `Hash`。パッケージの検証コードの場合は `PackageVerificationCode` |
| `externalIdentifier` | `ExternalIdentifier` |
| `software_contentIdentifier` | `software_ContentIdentifier` |
| `externalRef` | `ExternalRef` |
| `namespaceMap` | `NamespaceMap` |
| `import` | `ExternalMap` |
| `simplelicensing_customIdToUri` | `DictionaryEntry` |
| `software_byteRange`、`software_lineRange` | `PositiveIntegerRange` |

- それ以外の値は、プロパティを持つノードの `unsupported-property` になる。型のないノードも、そのような値である。detail は、報告の小節に従って、プロパティと値を示す。例えば、種類が `cpe23` で識別子が `x` の、空ノードの `ExternalIdentifier` では `externalRef cpe23 x` になり、`Person` では `creationInfo <IRI>` になる。
- このような値のノードは子として読まず、そのノード自身の規則と損失に従う。空ノードの場合は、どの規則も読まないノードになる。例えば、上記の `ExternalIdentifier` は、detail が `externalRef/ExternalIdentifier` の `unsupported-element` になる。IRI を持つノードはそのクラスの規則に従うので、上記の `Person` は、書かれた文字列がどれもそれを表さない場合に `unsupported-element` になる。
- `externalIdentifier`、`externalRef`、`software_contentIdentifier`、`import`、`namespaceMap`、またはスニペットの範囲にある、型のないノードは書かない。コミット `b728c96` より前の変換は、このようなノードを子として読んで、出力に書いていた。
- 書かれないスニペットは、範囲のこのような値について、この `unsupported-property` の損失を宣言する。この場合、値の空ノード自身には `unsupported-element` の損失がない。この規則は、スニペットの小節に示す。

以下の各表は、1種類のノードの各プロパティに対応する SPDX 2.3 のフィールドを示す。`Losses`（損失）の列は、行が受け付けない値について宣言する損失パターンを、接頭辞 `spdx3-to-spdx2/` を省いて示す。この列は完全なリストではなく、完全な規則は表の前後の文章にある。この列が空の行でも、値を1つだけ持つフィールドの2つ目以降の値と、テキストを取るフィールドのリテラルではない値は、それぞれ `unsupported-property` になる。

各要素には `creationInfo` がある。これが文書ノードの `CreationInfo` であるか、それと同じプロパティと値を持つ `CreationInfo` である場合、変換は何も宣言しない。それ以外の `creationInfo` は、detail が `creationInfo <created> <agents>` の、その要素の `unsupported-property` になる。入力に文書ノードがない場合は、要素の `creationInfo` がすべてこの損失になる。

### パッケージ

パッケージのテキストのフィールドは、対応するプロパティのコピーである。`name`、`versionInfo`、`sourceInfo`、`copyrightText`、`summary`、`description`、`comment`、`releaseDate`、`builtDate`、`validUntilDate` がこれに当たる。`attributionTexts` は、`software_attributionText` のすべての値を持つ。テキストの規則が受け付けるのはリテラルだけなので、IRI または空ノードの値は `unsupported-property` になる。`""` の `name` も `unsupported-property` になり、その場合は、名前のないパッケージと同じく、妥当性ステップが `NOASSERTION` を書く。ほかのフィールドには、次の規則を適用する。

- `filesAnalyzed` は、パッケージに `packageVerificationCode` と `licenseInfoFromFiles` がなく、そのパッケージから書かれたファイルへの `CONTAINS` 関係も出力にない場合に、`false` になる。報告は、この値を `synthesized` に記録する。それ以外の場合はフィールドを書かず、SPDX 2.3 はこれを `true` と解釈する（条項 7.8）。
- `supplier` と `originator` は、アクターの小節の規則に従って、`Person` または `Organization` の文字列を取る。ほかのアクターと、文字列のないアクターは `unsupported-property` になる。
- `downloadLocation` と `homepage` は、`https:` や `git+ssh:` などの URI スキームで始まる値と、値 `NONE` および `NOASSERTION` を取る。それ以外の値は `unsupported-property` になる。パッケージに `downloadLocation` がない場合は、妥当性ステップが `NOASSERTION` を書く。
- `primaryPackagePurpose` は、第3節の用途の表を逆向きに読んで決める。`model` のように行のない用途は `unsupported-property` になる。`software_additionalPurpose` には行がない。
- `checksums` は、アルゴリズムが第3節のハッシュの表にある各 `Hash` の、アルゴリズムと値を持つ。値は小文字で書く。これによって値が変わる場合、報告はパッケージの `checksums` を `synthesized` に記録して、その `value` は、アルゴリズムを付けない小文字の値とする。入力の表記は、detail が `verifiedUsing <algorithm>:<value>` の `unsupported-property` になる。ほかのアルゴリズムのハッシュと値のないハッシュは、detail が `verifiedUsing <algorithm>:<value>` の `unsupported-property` になる。1つの `Hash` の2つ目のアルゴリズムと2つ目の値も `unsupported-property` になる。
- `packageVerificationCode` は、アルゴリズムが `sha1` の `PackageVerificationCode` を取り、その値をそのまま、除外ファイルとともに書く。ほかのアルゴリズムのコードは `unsupported-property` になる。コードが複数ある場合は、値のコードポイント順で最初のものを書いて、ほかのコードはそれぞれ `unsupported-property` になる。
- `licenseConcluded` と `licenseDeclared` は、ライセンスの小節のとおりに、ライセンスの関係から得る。
- `licenseInfoFromFiles` は、注釈の小節のとおりに、注釈から得る。
- `licenseComments` と `hasFiles` は書かない。`contains` 関係は `CONTAINS` 関係のままとする。

#### software_Package

<!-- generated: back props software_Package -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `name` | name | `unsupported-property` |
| `software_packageVersion` | versionInfo |  |
| `suppliedBy` | supplier | `unsupported-property` |
| `originatedBy` | originator | `unsupported-property` |
| `software_downloadLocation` | downloadLocation | `unsupported-property` |
| `software_homePage` | homepage | `unsupported-property` |
| `software_sourceInfo` | sourceInfo |  |
| `software_copyrightText` | copyrightText |  |
| `summary` | summary |  |
| `description` | description |  |
| `comment` | comment |  |
| `software_attributionText` | attributionTexts |  |
| `software_primaryPurpose` | primaryPackagePurpose | `unsupported-property` |
| `releaseTime` | releaseDate |  |
| `builtTime` | builtDate |  |
| `validUntilTime` | validUntilDate |  |
| `verifiedUsing` | checksums | `unsupported-property` |
| `verifiedUsing` | packageVerificationCode | `unsupported-property` |
| `software_packageUrl` | externalRefs（PACKAGE-MANAGER、purl） | `unsupported-property` |
| `externalIdentifier` | externalRefs | `unsupported-property` |
| `software_contentIdentifier` | externalRefs | `unsupported-property` |
| `externalRef` | externalRefs | `unsupported-property` |
| `creationInfo` | （なし: 文書の作成情報） | `unsupported-property` |
<!-- /generated -->

#### Hash

<!-- generated: back props Hash -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `algorithm` | checksums/algorithm | `unsupported-property` |
| `hashValue` | checksums/checksumValue |  |
<!-- /generated -->

#### PackageVerificationCode

<!-- generated: back props PackageVerificationCode -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `algorithm` | checksums/algorithm | `unsupported-property` |
| `hashValue` | checksums/checksumValue |  |
| `packageVerificationCodeExcludedFile` | packageVerificationCode/packageVerificationCodeExcludedFiles | `unsupported-property` |
<!-- /generated -->

#### 外部参照

`externalRefs` は、パッケージの外部参照を持つ。

- `software_packageUrl` は、カテゴリーが `PACKAGE-MANAGER`、種類が `purl` の参照になる。
- `externalIdentifier`、`externalRef`、`software_contentIdentifier` は、第3節の参照の表を逆向きに読んで参照にする。SPDX 3 のノードの種類によって行を選ぶ。
- 種類が `other` の `externalRef` は、カテゴリーが `OTHER` の参照になる。`comment` の1行目が第3節の規則で種類と読める場合は、それを `referenceType` とし、残りの行をコメントとする。それ以外の場合は、種類を `other` とし、`comment` の全体をコメントとする。そのため、`support` のような1単語のコメントは種類になる。SPDX 3 への変換は、この参照を同じノードに戻す。
- 行のないほかの種類の `externalIdentifier`、`externalRef`、`software_contentIdentifier` は書かず、`unsupported-property` になる。`cve` や `vcs` のような種類には、SPDX 2.3 での名前がないためである。
- ノードは、値とコメントの組ごとに参照を1つ作り、コメントがない場合は値ごとに参照を1つ作る。値は、`identifier`、各 `locator`、または `software_contentIdentifierValue` である。そのため、1つの値と2つのコメントを持つノードからは、2つの参照ができる。第3節はコメントごとに別のノードを作るので、このようなノードを書かない。
- 空の値と、空白を含む値は、detail が `<property> <type> <value>` の `unsupported-property` になる。種類または値のないノードは `unsupported-property` になる。

`ExternalIdentifier` の規則は、次のとおりである。

<!-- generated: back props ExternalIdentifier -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `externalIdentifierType` | externalRefs/referenceType |  |
| `identifier` | externalRefs/referenceLocator |  |
| `comment` | externalRefs/comment |  |
<!-- /generated -->

`ExternalRef` の規則は、次のとおりである。

<!-- generated: back props ExternalRef -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `externalRefType` | externalRefs/referenceType |  |
| `locator` | externalRefs/referenceLocator |  |
| `comment` | externalRefs/comment |  |
<!-- /generated -->

`software_ContentIdentifier` の規則は、次のとおりである。

<!-- generated: back props software_ContentIdentifier -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `software_contentIdentifierType` | externalRefs/referenceType |  |
| `software_contentIdentifierValue` | externalRefs/referenceLocator |  |
| `comment` | externalRefs/comment |  |
<!-- /generated -->

#### software_File（パッケージの配布ファイル）

第3節は、`packageFileName` をファイルとして書いて、パッケージと `hasDistributionArtifact` 関係で結び付ける。次の条件がすべて成立する場合、変換はそのファイルをパッケージの `packageFileName` と `checksums` に戻す。

- 関係には、`from` が1つ、`to` が1つ、種類が `hasDistributionArtifact` の1つだけがあり、`creationInfo` 以外にほかのプロパティがない。
- `from` はパッケージとして書かれ、それ自身の `Hash` を持たない。
- ファイルのクラスは `software_File` だけである。ファイルには `name` が1つあり、`creationInfo`、`verifiedUsing`、値が `file` の `software_fileKind` 以外にほかのプロパティがない。
- ファイルの各 `Hash` には、`algorithm` が1つ、`hashValue` が1つあり、ほかのプロパティがない。
- ファイルの IRI は、ベースの後に `SPDXRef-File-<16 hex>` を続けたものである。この部分は、パッケージの `SPDXID` とファイル名から求める第1節のハッシュである。
- この関係の `to` とコレクションの `element` のリストを除いて、このファイルを指すトリプルがない。

この場合、ファイルと関係は書かず、これらについての損失も宣言しない。小文字ではないファイルのハッシュ値は、パッケージの `checksums` の規則に従う。SPDX 2.3 で書けないファイルのハッシュは、detail が `verifiedUsing <algorithm>:<value>` の、パッケージの `unsupported-property` になる。ほかのファイルはファイルの規則に従い、ファイルが書かれる場合は、関係を `DISTRIBUTION_ARTIFACT` として書く。

<!-- generated: back props software_File (distribution file of a package) -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `name` | packageFileName |  |
| `software_fileKind` | （なし: file） |  |
| `verifiedUsing` | checksums | `unsupported-property` |
| `creationInfo` | （なし: 文書の作成情報） | `unsupported-property` |
<!-- /generated -->

### ファイル

ファイルのフィールドは、次のとおりである。

- `fileName` は、ファイルの `name` である。`""` の `name` は、パッケージの `name` の規則に従う。
- `fileTypes` は、`software_primaryPurpose`、`software_additionalPurpose`、`contentType` の値を、第3節のファイルの種類の表を逆向きに読んで持つ。用途 `library` やコンテンツタイプ `application/json` のように行のない値は、`unsupported-property` になる。
- `checksums` は、パッケージの規則に従う。
- `copyrightText`、`comment`、`attributionTexts` は、パッケージのテキストの規則に従う。
- `fileContributors` は、`originatedBy` の各アクターの名前を持つ。アクターにメールアドレスがある場合は、その後に空白と `(<email>)` を続ける。名前がメールアドレスと同じ場合は、名前だけを書く。このフィールドはアクターの種類を保持しないので、`Person` ではないアクターは `unsupported-property` にもなる。`name` のないアクターは `unsupported-property` になる。
- 第4節は、2つの場合を除いて、この文字列から同じ名前とメールアドレスを読み取る。1つは、メールアドレスのないアクターの名前が `Bob (b@e.example)` のような形である場合であり、もう1つは、メールアドレスのあるアクターの名前が空である場合である。どちらの場合も、アクターの `name` は `unsupported-property` になる。ほかに例外はなく、メールアドレスは常に第4節の形である。
- 値が `file` の `software_fileKind` については、何も宣言しない。ほかの値は `unsupported-property` になる。
- `licenseConcluded` と `licenseInfoInFiles` は、ライセンスの小節のとおりに、ライセンスの関係から得る。
- `licenseComments`、`noticeText`、`fileDependencies` は書かない。

#### software_File

<!-- generated: back props software_File -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `name` | fileName | `unsupported-property` |
| `software_primaryPurpose` | fileTypes | `unsupported-property` |
| `software_additionalPurpose` | fileTypes | `unsupported-property` |
| `contentType` | fileTypes | `unsupported-property` |
| `verifiedUsing` | checksums | `unsupported-property` |
| `software_copyrightText` | copyrightText |  |
| `comment` | comment |  |
| `software_attributionText` | attributionTexts |  |
| `originatedBy` | fileContributors | `unsupported-property` |
| `software_fileKind` | （なし: file） | `unsupported-property` |
| `creationInfo` | （なし: 文書の作成情報） | `unsupported-property` |
<!-- /generated -->

### スニペット

スニペットのフィールドは、次のとおりである。

- `snippetFromFile` は、`software_snippetFromFile` のファイルの `SPDXID` である。
- `ranges` は、`software_byteRange` ごとに範囲を1つ持ち、その後ろに `software_lineRange` ごとに範囲を1つ持つ。同じ種類の2つの範囲は、空ノードのコードポイント順に並べる。これは数の順序とは異なる。例えば、10から30のバイト範囲は、9から20のバイト範囲より前になる。範囲の2つのポインターは、どちらもファイルの `SPDXID` である `reference` を持つ。バイト範囲は `offset` の値になり、行範囲は `lineNumber` の値になる。2つの数の一方が欠けた範囲は、detail が `<property> <begin>-<end>` の `unsupported-property` になる。数ではない `beginIntegerRange` または `endIntegerRange` の値も `unsupported-property` になる。その detail は `<property>/<number property> <value>` であり、例えば `software_byteRange/beginIntegerRange +5` や `software_byteRange/beginIntegerRange https://ex.org/5` である。
- 型のないノードなど、`PositiveIntegerRange` のノードではない `software_byteRange` または `software_lineRange` の値は、範囲ではない。書かれるスニペットでは、出力に書くノードの小節にある子ノードの規則によって、`unsupported-property` になる。
- 書かれないスニペットは、範囲にならない `software_byteRange` または `software_lineRange` の値ごとに、上の2つの項目の損失を宣言する。このような値は、2つの数の一方が欠けた範囲か、`PositiveIntegerRange` のノードではない値である。その値の空ノード自身には、`unsupported-element` の損失がない。スニペットの損失が、スニペットのどの部分も書かれないことを表すためである。同じ理由で、2つの数を持つ範囲にも損失がない。この場合、その範囲の `beginIntegerRange` または `endIntegerRange` の2つ目以降の値と、`comment` などのほかのプロパティは、書かれるスニペットではそれぞれ宣言されるが、書かれないスニペットではそれ自身の損失にならない。
- `name`、`copyrightText`、`comment`、`attributionTexts` は、パッケージのテキストの規則に従う。`""` の `name` は、そのまま書く。SPDX 2.3 の条項 9.9 が、スニペットの名前を任意とするためである。SPDX 2.3 の JSON Schema は名前を必須とするので、入力のスニペットに `name` がない場合、出力はスキーマに適合しない。
- `licenseConcluded` と `licenseInfoInSnippets` は、ライセンスの小節のとおりに、ライセンスの関係から得る。

ファイルからスニペットへの `contains` 関係は、`from` と `to` が1つずつで、`creationInfo` 以外にほかのプロパティがない場合は書かない。スニペットの `snippetFromFile` が、すでに同じことを表すためである。

#### software_Snippet

<!-- generated: back props software_Snippet -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `name` | name |  |
| `software_snippetFromFile` | snippetFromFile | `unsupported-property` |
| `software_byteRange` | ranges | `unsupported-property` |
| `software_lineRange` | ranges | `unsupported-property` |
| `software_copyrightText` | copyrightText |  |
| `comment` | comment |  |
| `software_attributionText` | attributionTexts |  |
| `creationInfo` | （なし: 文書の作成情報） | `unsupported-property` |
<!-- /generated -->

#### PositiveIntegerRange

<!-- generated: back props PositiveIntegerRange -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `beginIntegerRange` | ranges/startPointer |  |
| `endIntegerRange` | ranges/endPointer |  |
<!-- /generated -->

### 関係

関係のノードのうち3種類は、所有者のフィールドになる。書かれた要素からの `hasConcludedLicense` 関係または `hasDeclaredLicense` 関係は、ライセンスの小節のとおりに、ライセンスのフィールドになる。パッケージに戻す配布ファイルの `hasDistributionArtifact` 関係は、`packageFileName` になる。ファイルからそのスニペットへの `contains` 関係は、`snippetFromFile` と同じ内容である。これらのノードの規則は、表「関係（所有者のフィールド）」に示す。

ほかの `Relationship` と `LifecycleScopedRelationship` は、`to` と `comment` の組ごとに1つの SPDX 2.3 の関係として書く。

- 表「関係の種類」は、SPDX 3 の種類とライフサイクルスコープの組ごとに、SPDX 2.3 の種類を示す。`spdxElementId` は `from` であり、`relatedSpdxElement` は `to` である。「入れ替え」の列が `true` の場合は、両端を入れ替える。
- スコープのある `dependsOn` の関係には、スコープなしの行を使う。例えば、スコープが `runtime` の `app dependsOn log` は `app DEPENDS_ON log` になり、スコープは損失になる。`--keep-dependency-scope` を指定すると、スコープのある行を使い、`log RUNTIME_DEPENDENCY_OF app` と書く。
- 2つの行が同じ SPDX 3 の種類とスコープになる場合、表には `from` を `spdxElementId` のままにする行を載せる。この行では `NONE` または `NOASSERTION` が `spdxElementId` に入る場合は、両端を入れ替える行を使う。例えば、`A dependsOn B` は `A DEPENDS_ON B` になり、`NoAssertionElement dependsOn B` は `B DEPENDENCY_OF NOASSERTION` になる。これらの規則が `PATCH_APPLIED` を書くことはない。退避した項目（後述の小節「退避した項目」）からは、書かれることがある。
- 種類とスコープの組に行がない場合は、detail が `<type>` または `<type> <scope>` の `relationship-type` になり、何も書かない。その種類のどの行でも `NONE` または `NOASSERTION` が `spdxElementId` に入る場合も同じである。
- 種類にスコープなしの行があり、関係のスコープを持つ行がない場合は、スコープなしの行で書く。スコープは、detail が `scope <IRI>` の `unsupported-property` になる。
- 端は、文書ノードとそのルート Sbom の場合は `SPDXRef-DOCUMENT`、書かれた要素の場合はその `SPDXID`、`NoneElement` の場合は `NONE`、`NoAssertionElement` の場合は `NOASSERTION`、外部要素の場合は `DocumentRef-d:SPDXRef-x` と書く。
- ほかの端は書けない。これに当たるのは、クラスを持つが書かれないノード、空ノード、およびどのノードにも外部文書にもない IRI である。書けない `to` は、その関係の `unsupported-element` になり、ほかの `to` の値は書かれる。detail は `to <IRI>` であり、空ノードの場合は `to` とその短縮表記である。書けない `from` は、detail が `from <IRI>` の損失 `unsupported-element` を1つ生じる。関係に `to` の値が2つ以上ある場合は、detail の後に空白と `(<n> targets)` を続ける。この場合は何も書かない。
- `from`、`to`、`relationshipType` のいずれかがない関係は、detail が `no from`、`no to`、`no relationshipType` の `unsupported-element` になる。
- 値が `complete` の `completeness` については、ノードから得られる関係がすべて `NONE` を指す場合、何も宣言しない。値が `noAssertion` の `completeness` については、ノードから得られる関係がすべて `NOASSERTION` を指す場合、何も宣言しない。それ以外の `completeness` は `unsupported-property` になる。
- 関係が1つも得られない関係ノードは、上記の損失だけを宣言する。ほかのプロパティは、それ自身の損失にならない。

文書からの `describes` 関係は、`DESCRIBES` 関係として書く。

#### 退避した項目

関係は、第6節の小節「退避した項目」のとおり、元になった SPDX 2.3 文書の項目を持つことがある。ノードの内容が今もその項目と一致する場合、変換はその項目を書く。その条件は次のとおりであり、すべて成立する必要がある。

- 名前が `bomsmith:spdx2:relationship` の `cdxPropValue` のうち少なくとも1つが、第6節が関係について書くテキストである。そのような値は、それぞれ1つの項目である。メンバーを追加したものなど、ほかの形の値は項目ではなく、`unsupported-property` になる。
- 出力の `DocumentRef-` の名前を使って第6節の規則を項目に適用すると、ノードの `from`、`to`、`relationshipType`、`scope`、`completeness`、`comment` を過不足なく持つ1つのノードになる。
- 項目の各端は、上記の規則がその端について書く参照と同じである。違ってもよいのは、`DocumentRef-` の名前だけである。

スコープのある `dependsOn` の関係が持つ、`RUNTIME_DEPENDENCY_OF` のような項目は、`--keep-dependency-scope` を指定しない場合、`DEPENDS_ON` で書く。`relatedSpdxElement` が `NOASSERTION` の場合は `DEPENDENCY_OF` で書く。両端の名前は、その項目にある名前を使う。

条件が成立しないのは、誰かがノードか文書の名前を編集した場合である。この場合は、上記の規則で関係を書く。退避した項目はそれぞれ、detail が `extension/extension_cdxProperty bomsmith:spdx2:relationship <entry>` の、その関係の `unsupported-property` になる。名前の異なる `CdxPropertyEntry` は、どちらの場合も、同じ形の `unsupported-property` になる。関係が1つも得られない関係ノードには、関係の小節に示した損失だけがあり、退避した項目もこれらの損失に含まれる。

変換が加える `DESCRIBES` 関係と `filesAnalyzed` は、退避した項目の表記に依存しない。

#### Relationship

<!-- generated: back props Relationship -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `from` | spdxElementId、relatedSpdxElement | `unsupported-property` |
| `to` | relatedSpdxElement、spdxElementId |  |
| `relationshipType` | relationshipType | `unsupported-property` |
| `scope` | relationshipType | `unsupported-property` |
| `comment` | comment | `unsupported-property` |
| `completeness` | （なし: NONE または NOASSERTION） | `unsupported-property` |
| `extension` | （退避した項目） | `unsupported-property` |
| `creationInfo` | （なし: 文書の作成情報） | `unsupported-property` |
<!-- /generated -->

#### 関係または注釈の CdxPropertiesExtension

<!-- generated: back props CdxPropertiesExtension (of a relationship or an annotation) -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `extension_cdxProperty` | （退避した項目） | `unsupported-property` |
<!-- /generated -->

<!-- generated: back props CdxPropertyEntry -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `extension_cdxPropName` | （項目の種類） |  |
| `extension_cdxPropValue` | （退避した項目） |  |
<!-- /generated -->

#### 関係の種類

<!-- generated: back rel -->
| SPDX 3.0.1 の種類 | ライフサイクルスコープ | SPDX 2.3 の種類 | 入れ替え |
| --- | --- | --- | --- |
| `amendedBy` | `-` | `AMENDS` | `true` |
| `ancestorOf` | `-` | `ANCESTOR_OF` | `false` |
| `dependsOn` | `build` | `BUILD_DEPENDENCY_OF` | `true` |
| `usesTool` | `build` | `BUILD_TOOL_OF` | `true` |
| `contains` | `-` | `CONTAINS` | `false` |
| `copiedTo` | `-` | `COPY_OF` | `true` |
| `hasDataFile` | `-` | `DATA_FILE_OF` | `true` |
| `hasDependencyManifest` | `-` | `DEPENDENCY_MANIFEST_OF` | `true` |
| `dependsOn` | `-` | `DEPENDS_ON` | `false` |
| `descendantOf` | `-` | `DESCENDANT_OF` | `false` |
| `describes` | `-` | `DESCRIBES` | `false` |
| `dependsOn` | `development` | `DEV_DEPENDENCY_OF` | `true` |
| `usesTool` | `development` | `DEV_TOOL_OF` | `true` |
| `hasDistributionArtifact` | `-` | `DISTRIBUTION_ARTIFACT` | `false` |
| `hasDocumentation` | `-` | `DOCUMENTATION_OF` | `true` |
| `hasDynamicLink` | `-` | `DYNAMIC_LINK` | `false` |
| `hasExample` | `-` | `EXAMPLE_OF` | `true` |
| `expandsTo` | `-` | `EXPANDED_FROM_ARCHIVE` | `true` |
| `hasAddedFile` | `-` | `FILE_ADDED` | `true` |
| `hasDeletedFile` | `-` | `FILE_DELETED` | `true` |
| `modifiedBy` | `-` | `FILE_MODIFIED` | `true` |
| `generates` | `-` | `GENERATES` | `false` |
| `hasPrerequisite` | `-` | `HAS_PREREQUISITE` | `false` |
| `hasMetadata` | `-` | `METAFILE_OF` | `true` |
| `hasOptionalComponent` | `-` | `OPTIONAL_COMPONENT_OF` | `true` |
| `hasOptionalDependency` | `-` | `OPTIONAL_DEPENDENCY_OF` | `true` |
| `other` | `-` | `OTHER` | `false` |
| `packagedBy` | `-` | `PACKAGE_OF` | `true` |
| `patchedBy` | `-` | `PATCH_FOR` | `true` |
| `hasProvidedDependency` | `-` | `PROVIDED_DEPENDENCY_OF` | `true` |
| `hasRequirement` | `-` | `REQUIREMENT_DESCRIPTION_FOR` | `true` |
| `dependsOn` | `runtime` | `RUNTIME_DEPENDENCY_OF` | `true` |
| `hasSpecification` | `-` | `SPECIFICATION_FOR` | `true` |
| `hasStaticLink` | `-` | `STATIC_LINK` | `false` |
| `hasTestCase` | `-` | `TEST_CASE_OF` | `true` |
| `dependsOn` | `test` | `TEST_DEPENDENCY_OF` | `true` |
| `hasTest` | `-` | `TEST_OF` | `true` |
| `usesTool` | `test` | `TEST_TOOL_OF` | `true` |
| `hasVariant` | `-` | `VARIANT_OF` | `true` |
<!-- /generated -->

#### 関係（所有者のフィールド）

<!-- generated: back props Relationship (field of its owner) -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `from` | （フィールドの所有者） | `unsupported-property` |
| `to` | （フィールドの値） |  |
| `relationshipType` | （フィールド） | `unsupported-property` |
| `creationInfo` | （なし: 文書の作成情報） | `unsupported-property` |
<!-- /generated -->

### ライセンス

書かれたパッケージ、ファイル、スニペットからの `hasConcludedLicense` 関係または `hasDeclaredLicense` 関係は、その要素のフィールドになる。それぞれの `to` は、指しているライセンスノードの文字列になる。

| ライセンスノード | 文字列 |
| --- | --- |
| `NoAssertionLicense`、`NoneLicense` | `NOASSERTION`、`NONE` |
| `simplelicensing_LicenseExpression` | `simplelicensing_licenseExpression` の値 |
| `expandedlicensing_ListedLicense`、`expandedlicensing_ListedLicenseException` | IRI が `https://spdx.org/licenses/<id>` または `http://spdx.org/licenses/<id>` の場合の `<id>` |
| `expandedlicensing_CustomLicense` | 識別子の小節による `licenseId` |
| `expandedlicensing_ConjunctiveLicenseSet`、`expandedlicensing_DisjunctiveLicenseSet` | メンバーの文字列をコードポイント順に並べて、` AND ` または ` OR ` で連結したもの |
| `expandedlicensing_OrLaterOperator` | `expandedlicensing_subjectLicense` の文字列の後に `+` を続けたもの |
| `expandedlicensing_WithAdditionOperator` | `expandedlicensing_subjectExtendableLicense` の文字列、` WITH `、`expandedlicensing_subjectAddition` の文字列を連結したもの |

異なる文字列を2つ以上持つ集合では、空白を含むメンバーの文字列を丸括弧で囲む。次の場合、ライセンスノードには文字列がない。

- `NoAssertionLicense` または `NoneLicense` が、集合または演算子の一部である。
- `simplelicensing_LicenseExpression` に値がないか、値が2つあるか、値が空であるか、値が空白だけである。
- SPDX License List にあるライセンスまたは例外の `<id>` が空であるか、ASCII 英字、数字、`.`、`-`、`+` 以外の文字を含む。
- カスタムライセンスの主語が空ノードである。
- 集合にメンバーがない。演算子に対象がないか、対象が2つあるか、対象の文字列が空白を含む。
- `WithAdditionOperator` の追加条項が `expandedlicensing_ListedLicenseException` ではない。`CustomLicenseAddition` は、このような追加条項である。
- 構成部分に文字列がないか、構造が自分自身を含む。
- 文字列のオペランドが `DocumentRef-` で始まり、externalDocumentRefs にある外部文書 `DocumentRef-d` についての `DocumentRef-d:` では始まらない。オペランドの定義は、識別子の小節にある。

ノードに文字列がない `to` からは、値が得られない。これは、detail が `to <IRI>` の、その関係の `unsupported-property` になる。この構造のノードのうち、書かれたフィールドが使わないものは、それぞれ `unsupported-element` になる。

- パッケージの `licenseConcluded` と `licenseDeclared`、およびファイルとスニペットの `licenseConcluded` は、値を1つだけ持つ。値が複数ある場合は、コードポイント順で最初の文字列を書いて、ほかの `to` はそれぞれの関係の `unsupported-property` になる。
- `licenseInfoInFiles` と `licenseInfoInSnippets` は、`hasDeclaredLicense` のすべての `to` の文字列を持つ。
- `to` のないライセンスの関係は、detail が `no to` の `unsupported-element` になる。`comment` など、行のないプロパティは、その関係の `unsupported-property` になる。
- 書かれないノードからのライセンスの関係は、ほかの関係と同じように扱う。関係の表にはその行がないので、`relationship-type` になる。
- `simplelicensing_customIdToUri` の項目のうち、`LicenseRef-x` を、ベースの後に `LicenseRef-x` を続けたものに対応させる項目と、`DocumentRef-d:LicenseRef-x` を、外部文書 `DocumentRef-d` の名前空間の下の IRI に対応させる項目については、何も宣言しない。SPDX 2.3 では、ライセンスの定義がこの対応を保持するためである。ただし、式がそのライセンスを使い、IRI が同じ `LicenseRef-x` で終わる必要がある。それ以外の項目は `unsupported-property` になる。
- IRI を持つ `expandedlicensing_CustomLicense` は、それぞれ `hasExtractedLicensingInfos` の1つの項目になる。`simplelicensing_licenseText` がない場合は、妥当性ステップが、値が `NOASSERTION` の `extractedText` を書く。
- 書かれた式が使い、どのカスタムライセンスも定義していない `LicenseRef-` には、その `licenseId` と、値が `NOASSERTION` の `extractedText` を持つ項目を作る。これは妥当性ステップが書いて、報告は `synthesized` に記録する。
- SPDX 2.3 は、SPDX License List にあるライセンスと例外を `<id>` だけで表す。型と `creationInfo` を除くノードの各プロパティは、値ごとに1つの、ライセンスノードの `unsupported-property` になる。detail は `<property> <value>` であり、例えば `name MIT License` である。

#### simplelicensing_LicenseExpression

<!-- generated: back props simplelicensing_LicenseExpression -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `simplelicensing_licenseExpression` | ライセンス式 |  |
| `simplelicensing_licenseListVersion` | creationInfo/licenseListVersion | `unsupported-property` |
| `simplelicensing_customIdToUri` | （なし: ライセンスの定義） | `unsupported-property` |
| `creationInfo` | （なし: 文書の作成情報） | `unsupported-property` |
<!-- /generated -->

#### DictionaryEntry

<!-- generated: back props DictionaryEntry -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `key` | （なし: ライセンスの定義） |  |
| `value` | （なし: ライセンスの定義） |  |
<!-- /generated -->

#### expandedlicensing_ConjunctiveLicenseSet、expandedlicensing_DisjunctiveLicenseSet

<!-- generated: back props expandedlicensing_ConjunctiveLicenseSet, expandedlicensing_DisjunctiveLicenseSet -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `expandedlicensing_member` | 式のメンバー |  |
| `creationInfo` | （なし: 文書の作成情報） | `unsupported-property` |
<!-- /generated -->

#### expandedlicensing_OrLaterOperator

<!-- generated: back props expandedlicensing_OrLaterOperator -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `expandedlicensing_subjectLicense` | 式のライセンス |  |
| `creationInfo` | （なし: 文書の作成情報） | `unsupported-property` |
<!-- /generated -->

#### expandedlicensing_WithAdditionOperator

<!-- generated: back props expandedlicensing_WithAdditionOperator -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `expandedlicensing_subjectExtendableLicense` | 式のライセンス |  |
| `expandedlicensing_subjectAddition` | 式の例外 |  |
| `creationInfo` | （なし: 文書の作成情報） | `unsupported-property` |
<!-- /generated -->

#### expandedlicensing_CustomLicense

<!-- generated: back props expandedlicensing_CustomLicense -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `simplelicensing_licenseText` | extractedText |  |
| `name` | name |  |
| `comment` | comment |  |
| `expandedlicensing_seeAlso` | seeAlsos |  |
| `creationInfo` | （なし: 文書の作成情報） | `unsupported-property` |
<!-- /generated -->

### アクター

SPDX 2.3 は、アクターを文字列で書く。`creators`、`supplier`、`originator`、`annotator` が、この文字列を持つ。

| クラス | 文字列 |
| --- | --- |
| `Person` | `Person: <name> (<email>)` |
| `Organization` | `Organization: <name> (<email>)` |
| `Tool`、`SoftwareAgent` | `Tool: <name>` |

- 名前は、アクターの `name` である。
- メールアドレスは、種類が `email` の `externalIdentifier` のノードが持つアドレスのうち、第4節のメールアドレスの形であって、コードポイント順で最初のものである。
- メールアドレスがない場合、文字列は名前で終わる。第4節が名前の末尾をメールアドレスまたは空の丸括弧として読む場合は、変換が ` ()` を追加する。例えば、名前が `Bob (bob@x.example)` でメールアドレスのない人は、`Person: Bob (bob@x.example) ()` になる。
- ノードの種類とアドレスは、コードポイント順で最初の `externalIdentifierType` と最初の `identifier` で決まる。ノードは、これより多くの値を持つことがある。ほかの `identifier` と、ほかの `externalIdentifierType` は、それぞれ `unsupported-property` になる。
- `Tool` と `SoftwareAgent` の文字列には、メールアドレスがない。そのメールアドレスは、ファイルの `fileContributors` の文字列がそれを持つ場合を除いて、`unsupported-property` になる。アクターのほかの `externalIdentifier` も `unsupported-property` になる。
- クラスが単なる `Agent` であるアクターと、`name` のないアクターには、文字列がない。そのアクターを指すプロパティは、detail が `<property> <IRI>` の、プロパティを持つノードの `unsupported-property` になる。
- `supplier` と `originator` は、`Person` または `Organization` だけを取る。アクターが複数ある場合は、コードポイント順で最初の文字列を書く。
- 書かれた文字列のどれにも現れないアクターは、`unsupported-element` になる。

#### Person、Organization、Tool、SoftwareAgent

<!-- generated: back props Person, Organization, Tool, SoftwareAgent -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `name` | （文字列の中の名前） |  |
| `externalIdentifier` | （文字列の中のアドレス） | `unsupported-property` |
| `creationInfo` | （なし: 文書の作成情報） | `unsupported-property` |
<!-- /generated -->

#### ExternalIdentifier（アクター）

<!-- generated: back props ExternalIdentifier (of an actor) -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `externalIdentifierType` | （アドレスの種類） | `unsupported-property` |
| `identifier` | （文字列の中のアドレス） | `unsupported-property` |
<!-- /generated -->

### 外部文書

外部文書の名前空間は、その名前ごとに `externalDocumentRefs` の項目を1つ作る。文書ノードは、2つのプロパティで外部文書を指す。

- `import` の各 `ExternalMap` には、名前空間が1つある。コードポイント順で最初の `externalSpdxId` の `SPDXRef-` より前の部分が `#` または `/` で終わる場合は、その部分が名前空間であり、それ以外の場合は `locationHint` が名前空間である。どちらもないマップは、detail が `import` と最初の `externalSpdxId` からなる、文書ノードの `unsupported-property` になる。2つ目以降の `externalSpdxId` は、名前空間のないマップの場合も含めて、それぞれ detail が `import/externalSpdxId <IRI>` の、文書ノードの `unsupported-property` になる。どのトリプルの主語でもない `import` のメンバーも同じであり、detail は `import <IRI>`、空ノードの場合は `import ` である。
- `namespaceMap` の `NamespaceMap` は、コードポイント順で最初の `prefix` と最初の `namespace` で読む。その `prefix` が `DocumentRef-` で始まり、その `namespace` が空でも `#` でもない場合、マップはその名前空間の外部文書に名前を付ける。ほかの `NamespaceMap` は、detail が `namespaceMap` とマップの短縮表記からなる `unsupported-property` になる。
- 2つ目以降の `prefix` と `namespace` は、マップ全体が損失である場合も含めて、それぞれ detail が `namespaceMap/prefix <value>` または `namespaceMap/namespace <value>` の、文書ノードの `unsupported-property` になる。

末尾の `#` だけが異なる2つの名前空間は、1つの名前空間として扱う。項目のフィールドは、次のとおりである。

- `spdxDocument` は、名前空間から末尾の `#` を除いたものである。
- `externalDocumentId` は、その名前空間の `NamespaceMap` の `prefix` である。2つのマップが2つの接頭辞を付けている名前空間は、2つの項目になる。
- 2つの項目が同じ `externalDocumentId` を持つことはない。2つの名前空間が同じ接頭辞を持つ場合は、コードポイント順で最初の名前空間がそれを保持する。この順序では、名前空間を末尾の `#` を除いて比較する。もう一方の名前空間が保持できない接頭辞は、detail が `namespaceMap <prefix> <namespace>` の、文書ノードの `unsupported-property` になる。detail の名前空間は、入力に書かれているとおりのものである。
- 接頭辞を保持しない名前空間には、`DocumentRef-<16 hex>` を付ける。これは、入力に書かれているとおりの名前空間から求める第1節のハッシュである。その名前がすでに接頭辞またはほかの生成した名前である場合、`<16 hex>` は、要素の識別子の規則と同じく、名前空間とカウンターから求めるハッシュになる。生成する名前は、名前空間のコードポイント順に決める。
- 生成する名前は、入力のライセンス式が使う `DocumentRef-` の名前とも重ならないようにして、カウンターはこれらも飛ばす。このような名前は、`DocumentRef-` で始まるオペランドの最初の `:` より前の部分であり、`:` がない場合はオペランド全体である。オペランドの定義は、識別子の小節にある。書かれたフィールドが使わない値も含めて、入力にあるすべての `simplelicensing_licenseExpression` の値を対象とする。そのため、入力が定めていない名前で文書を指す式には、ライセンスの小節の損失が残る。接頭辞は、この規則の影響を受けない。`namespaceMap` の接頭辞を使う式は、その接頭辞の文書を指す。
- 報告は、生成した名前をそれぞれ `synthesized` に記録する。理由は `No namespaceMap prefix of this namespace starts with DocumentRef-, so the name is generated from a hash.` である。ほかの名前空間が保持している接頭辞をその名前空間が持つ場合、理由は `Another namespace keeps each namespaceMap prefix of this namespace, so the name is generated from a hash.` である。
- `checksum` は、`externalSpdxId` が `SPDXRef-DOCUMENT` で終わるマップにある、SPDX 2.3 で書けるハッシュから得る。`<ALGORITHM>:<value>` のコードポイント順で最初のものを書く。これらのマップにそのようなハッシュがない場合は、その名前空間のほかのすべてのマップが共通に持つハッシュのうち、同じ順序で最初のものをチェックサムとする。値は小文字で書く。これによって値が変わる場合、報告は `externalDocumentRefs` を `synthesized` に記録して、その `value` は、アルゴリズムを付けない小文字の値とする。入力の表記は、detail が `import/verifiedUsing <algorithm>:<value>` の `unsupported-property` になる。
- チェックサムが得られない場合は、項目にチェックサムを書かず、detail が `<externalDocumentId> <spdxDocument>` の、文書ノードの損失 `external-document-checksum` になる。SPDX 2.3 はチェックサムを必須とする（条項 6.6）ので、この項目は妥当な SPDX 2.3 ではない。
- マップのほかのハッシュは、それぞれ detail が `import/verifiedUsing <algorithm>:<value>` の、文書ノードの `unsupported-property` になる。
- 名前空間との違いが末尾の `#` だけではない `locationHint` は、detail が `import/locationHint <value>` の `unsupported-property` になる。

外部要素への参照は `DocumentRef-d:<local part>` である。要素は、名前空間がその IRI の最も長い接頭辞になる外部文書に属する。どの名前空間でも始まらず、マップの `externalSpdxId` である IRI は、そのマップの文書に属する。`DocumentRef-d` は、コードポイント順で最初の、その文書の名前である。外部要素になりうるのは、入力にクラスがない IRI だけである。

1つの外部文書の要素のローカル部分は、その文書の名前空間をベースとして、識別子の小節の規則で決める。同じ文書の異なる要素が、同じローカル部分を持つことはない。

- `SPDXRef-DOCUMENT` は、そのまま使う。
- 名前空間、`SPDXRef-`、1文字以上の ASCII 英字、数字、`.`、`-` を連結した IRI は、そのローカル部分を保つ。
- ほかの要素には、IRI から求める第1節のハッシュを使った `SPDXRef-<16 hex>` を付ける。同じ文書のほかの要素がすでにそのローカル部分を持つ場合は、IRI とカウンターからハッシュを求める。これらの要素のローカル部分は、IRI のコードポイント順に決める。

文書の要素とは、入力の IRI のうち、クラスを持つノードの IRI ではないものをいう。各主語、クラス以外のプロパティの各値、およびマップの各 `externalSpdxId` が対象になる。そのため、どの関係も指していない要素がローカル部分を持つことがあり、その場合は、ほかの要素にカウンターを使う。

生成したローカル部分を持つ要素を指す関係には、それぞれ、detail がローカル部分の損失 `generated-identifier` がある。変換が加える `DESCRIBES` 関係は、この損失にならない。報告はそれを `synthesized` に記録する。

#### NamespaceMap

<!-- generated: back props NamespaceMap -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `prefix` | externalDocumentRefs/externalDocumentId | `unsupported-property` |
| `namespace` | externalDocumentRefs/spdxDocument | `unsupported-property` |
<!-- /generated -->

#### ExternalMap

<!-- generated: back props ExternalMap -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `externalSpdxId` | externalDocumentRefs/spdxDocument | `unsupported-property` |
| `locationHint` | externalDocumentRefs/spdxDocument | `unsupported-property` |
| `verifiedUsing` | externalDocumentRefs/checksum | `unsupported-property` |
<!-- /generated -->

### 注釈

`subject` が文書ノード、そのルート Sbom、または書かれた要素である `Annotation` は、その所有者の `annotations` の1つの項目になる。

- `annotationType` は、`review` の場合は `REVIEW`、`other` の場合は `OTHER` である。
- `comment` は、`statement` である。
- `annotationDate` は、注釈の `CreationInfo` の `created` である。`CreationInfo` のノードが2つある場合は、文書と同じく、コードポイント順で最初のものを読む。
- `annotator` は、その `CreationInfo` の `createdBy` と `createdUsing` にあるアクターの文字列のうち、コードポイント順で最初のものである。ほかのアクターはそれぞれ、detail が `createdBy <IRI>` または `createdUsing <IRI>` の `unsupported-property` になる。報告は、これらのアクターを `CreationInfo` ごとに1つの項目にまとめる。

SPDX 2.3 で表せない注釈は書かない。欠けている部分ごとに、注釈の損失 `unsupported-element` がある。注釈は、ほかの損失を宣言しない。それぞれの detail は、欠けている部分を示す。

- `no subject`。対象が文書ノード、そのルート Sbom、書かれた要素のいずれでもない場合は `subject <IRI>`。
- `no created`。
- `CreationInfo` がどのアクターも指していない場合は `no createdBy`。アクターを指しているが、どれにも文字列がない場合は、アクターごとに detail `createdBy <IRI>` または `createdUsing <IRI>` を1つ。
- 種類がないか、`review` でも `other` でもない場合は `no annotationType`。
- `no statement`。SPDX 2.3 が `comment` を必須とするためである。

#### パッケージのライセンス情報

次の条件がすべて成立する場合、注釈はパッケージの `licenseInfoFromFiles` になり、`annotations` の項目にはならない。

- 注釈には、書かれた `software_Package` である `subject` が1つ、値が `other` の `annotationType` が1つ、`statement` が1つある。
- 注釈の `creationInfo` は1つであり、文書が持つノードと同じである。SPDX 2.3 文書の注釈にはそれ自身の `CreationInfo` が付く（第6節）ので、同じテキストであっても注釈のままになる。
- `statement` は、`SPDX 2.X LicenseInfoInFiles: ` の後に、`, ` で区切った、空のメンバーのないリストを続けたものである。
- リストの中の `DocumentRef-` の名前は、すべて `externalDocumentRefs` の項目の名前である。SPDX 2.3 は、ほかの名前を持てない。

1つのパッケージにこのような注釈が複数ある場合は、それぞれのメンバーを続けて書く。

#### 注釈の退避した項目

注釈は、第6節の小節「フィールドと注釈」のとおり、元になった SPDX 2.3 文書の項目を持つことがある。ノードの内容が今も各項目と一致する場合、変換は注釈ではなくその項目を書く。その条件は次のとおりであり、すべて成立する必要がある。

- 名前が `bomsmith:spdx2:reviewed` または `bomsmith:spdx2:annotation` の `cdxPropValue` のうち少なくとも1つが、`revieweds` の項目または文書の `annotations` の項目について第6節が書くテキストである。ほかの形の値は項目ではなく、`unsupported-property` になる。
- `subject` は、文書ノードである。
- 各項目について、`annotationType` が `review` で項目の種類が `REVIEW` であり、`created` が項目の日付である。
- `statement` は、項目のコメントである。コメントのない `revieweds` の項目からはコメントが得られないので、どの項目にもコメントがないノードには `statement` が不要である。
- `CreationInfo` のアクターは、第4節の方法で読んだ、各項目のレビュー担当者または注釈者である。項目にそれがないか、第4節で読めない場合は、アクターがない。第4節が `Tool:` のアクターについて書く `SoftwareAgent` と `Tool` のように、同じ文字列になる2つのアクターは、1つと数える。

この場合、`revieweds` の各項目は `revieweds` の項目になり、ほかの項目はそれぞれ文書の注釈になる。条件が成立しない場合は、上記の規則で注釈を書いて、退避した項目はそれぞれ、detail が `extension/extension_cdxProperty <name> <entry>` の、その注釈の `unsupported-property` になる。SPDX 2.3 で表せない注釈には、上記の損失だけがあり、退避した項目もこれらの損失に含まれる。

#### Annotation

<!-- generated: back props Annotation -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `subject` | （注釈の所有者） | `unsupported-property` |
| `annotationType` | annotationType | `unsupported-property` |
| `statement` | comment |  |
| `creationInfo` | annotationDate、annotator | `unsupported-property` |
| `extension` | （退避した項目） | `unsupported-property` |
<!-- /generated -->

#### Annotation（パッケージのライセンス情報）

<!-- generated: back props Annotation (license information of a package) -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `subject` | （パッケージ） |  |
| `annotationType` | （なし: other） |  |
| `statement` | licenseInfoFromFiles |  |
| `creationInfo` | （なし: 文書の作成情報） | `unsupported-property` |
<!-- /generated -->

#### CreationInfo（注釈）

<!-- generated: back props CreationInfo (annotation) -->
| SPDX 3.0.1 のプロパティ | SPDX 2.3 のフィールド | 損失 |
| --- | --- | --- |
| `created` | annotationDate |  |
| `createdBy` | annotator | `unsupported-property` |
| `createdUsing` | annotator | `unsupported-property` |
| `specVersion` | （なし: 3.0.1） | `unsupported-property` |
<!-- /generated -->

### 報告

報告は、2つのリストを持つ JSON オブジェクトである。次の例は、`tests/convert/rich.spdx3.json` を変換して得たものである。

```json
{
	"losses": [
		{
			"pattern": "spdx3-to-spdx2/unsupported-property",
			"location": {"kind": "node", "id": "https://example.org/spdx/rich#SPDXRef-pkg"},
			"detail": "software_homePage mk013-not-a-url"
		}
	],
	"synthesized": [
		{
			"location": {"kind": "document", "field": "spdxVersion"},
			"value": "SPDX-2.3",
			"reason": "SPDX 2.3 requires the version."
		}
	]
}
```

損失の位置は、入力のノードであり、その IRI で示す。空ノードの値についての損失は、空ノードだけを経由してその空ノードに到達できる、IRI を持つ最も近いノードに位置する。同じ距離のノードが2つある場合は、IRI が小さいほうに位置する。その detail は、`import/locationHint` のように、空ノードに至るプロパティで始まり、それぞれのプロパティの後に `/` が付く。IRI を持つどのノードからも到達できない空ノードについての損失は、文書ノードに位置する。

複数の注釈が1つの `CreationInfo` を共有することがあり、その場合は同じ作成者を失う。報告は、注釈と作成者の組ごとの項目の代わりに、`CreationInfo` について1つの項目を持つ。

```json
{
	"pattern": "spdx3-to-spdx2/unsupported-property",
	"location": {"kind": "nodes", "ids": ["https://example.org/a#note1", "https://example.org/a#note2"]},
	"details": ["createdBy https://example.org/a#bob", "createdUsing https://example.org/a#scanner"]
}
```

`ids` の各ノードは、`details` の各値を失う。どちらの配列もコードポイント順である。`ids` は、その `CreationInfo` を使い、出力に書かれる注釈を持つ。失われた作成者のない注釈には、このような項目がない。注釈または作成者が1つの場合も、項目はこの形になる。次の種類の損失は、1つのノードの形のままである。

- 注釈が空ノードである。
- `CreationInfo` が IRI を持ち、SPDX 2.3 でアクターを書けない。この損失は `CreationInfo` に位置する。

報告は、各損失とその位置を示す。detail は、値の全体を持つとは限らない。失われた値は、損失リストのファイルの `original` にある。

`unsupported-property` の detail は、プロパティの用語、空白、値を連結したものである。リテラルはそのテキストで、IRI はそのままの形で表す。空ノードは短縮表記で表して、ラベルは使わない。

| 空ノード | 短縮表記 |
| --- | --- |
| `Hash`、`PackageVerificationCode` | `<algorithm>:<hashValue>` |
| `ExternalIdentifier` | `<externalIdentifierType> <identifier>` |
| `ExternalRef` | `<externalRefType>` の後に、各 `locator` を空白に続けて並べたもの |
| `software_ContentIdentifier` | `<software_contentIdentifierType> <software_contentIdentifierValue>` |
| `ExternalMap` | `<externalSpdxId>` |
| `NamespaceMap` | `<prefix> <namespace>` |
| `DictionaryEntry` | `<key> <value>` |
| `CdxPropertyEntry` | `<cdxPropName> <cdxPropValue>` |
| `PositiveIntegerRange` | `<beginIntegerRange>-<endIntegerRange>` |
| `CreationInfo` | `<created>` の後に、`createdBy` と `createdUsing` の各 IRI を、コードポイント順に、それぞれ空白に続けて並べたもの |
| クラスのないノード | プロパティの値をコードポイント順に並べて、空白で連結したもの |
| ほかのノード | クラスを `,` で連結したもの |

アルゴリズムと種類は、`sha1` や `cpe23` のようなローカル名で表す。ほかのパターンの detail は、上記の各小節に示したものである。

合成した値の項目は、第8節の位置の形で、出力のフィールドに位置する。項目は、変換が書いた `value` と、`reason` を持つ。リストである値は、`["Tool: bomsmith"]` のように JSON テキストで書く。

どちらのリストも、項目を空白のない JSON テキストにしたときの順に並べて、同じ項目を2回は書かない。変換は報告を返すだけであり、その内容に応じた処理はしない。

#### 損失パターン

<!-- generated: back patterns -->
| パターン | 意味 |
| --- | --- |
| `spdx3-to-spdx2/unsupported-element` | SPDX 2.3 がこの要素を持てないか、関係の一方の端がそのような要素であるため、書かれない。 |
| `spdx3-to-spdx2/unsupported-property` | SPDX 2.3 にこのプロパティまたは値のフィールドがないか、値を1つだけ持つフィールドに対してノードが複数の値を持つため、値は書かれない。 |
| `spdx3-to-spdx2/relationship-type` | この SPDX 3 の種類と方向に対応する関係の種類が SPDX 2.3 にないため、関係は書かれない。 |
| `spdx3-to-spdx2/generated-identifier` | IRI が文書の名前空間の外にあるか、そのローカル部分が SPDX 2.3 の識別子ではないため、要素には IRI のハッシュから生成した識別子が付く。 |
| `spdx3-to-spdx2/node-iri` | SPDX 2.3 がこのノードの識別子を保持しないか、文書に別の識別子を付けるため、IRI は書かれない。 |
| `spdx3-to-spdx2/external-document-checksum` | 外部文書について、SPDX 2.3 で書けるチェックサムが入力にないため、SPDX 2.3 が必須とするチェックサムなしで参照を書く。 |
| `spdx3-to-spdx2/unread-input` | JSON-LD リーダーが入力のこの部分を読まないため、何も変換されない。 |
| `spdx3-to-spdx2/lone-surrogate` | 入力に、ペアになっていない \ud800 から \udfff までの Unicode エスケープがある。これは文字ではないため、U+FFFD に置き換わる。元の値は、エスケープをテキストとして示す。 |
| `spdx3-to-spdx2/invalid-output` | 文書を無効にする出力の一部を、変換が削除したか置き換えた。これは変換の欠陥である。 |
<!-- /generated -->

### 往復変換で変わる内容

SPDX 2.3 文書を SPDX 3.0.1 へ変換して戻すと、4種類の例外を除いて、元の文書になる。例外は、どちらかの報告に損失があるフィールド、第9節のフィールド、SPDX 2.3 への変換の報告の `synthesized` のリストにある値、および後述する8つの書き換えである。それぞれの書き換えでは、SPDX 3 への変換が2つの入力から同じ出力を作るが、損失を宣言しない。そのため、SPDX 2.3 への変換は2つのうちの一方を返す。関係については、最初の報告に、順序を問わず同じ両端を持つ関係の損失がある場合、それをその関係の損失とみなす。

SPDX 2.3 への変換の報告に要素の `unsupported-element` があり、結果にその要素がない場合、この説明は、その要素のフィールドと、その要素を指す関係、`documentDescribes` のメンバー、`hasFiles` のメンバーには当てはまらない。結果に同じ種類で同じ識別子の要素がある場合は、その要素が結果にあるとみなす。この場合、説明はその要素のフィールドにも当てはまる。文書には常に当てはまる。

1. `documentDescribes` のメンバーは、文書からの `DESCRIBES` 関係として戻る。
2. パッケージの `hasFiles` のメンバーは、パッケージからの `CONTAINS` 関係として戻る。
3. `CONTAINED_BY`、`DEPENDENCY_OF`、`DESCRIBED_BY`、`GENERATED_FROM`、`PREREQUISITE_FOR` は、両端を入れ替えた `CONTAINS`、`DEPENDS_ON`、`DESCRIBES`、`GENERATES`、`HAS_PREREQUISITE` として戻る。
4. `revieweds` の項目は、種類が `REVIEW` の、文書の注釈として戻る。レビュー担当者は注釈者に、レビューの日付は注釈の日付になり、コメントは変わらない。書き換えた `revieweds` のメンバーに損失が当てはまるのは、そのメンバーの元のフィールドに損失がある場合だけである。元のフィールドは、`revieweds` の項目では `revieweds` であり、種類が `REVIEW` の注釈では `annotations` である。文書が両方のフィールドに持つレビューには、両方の損失が必要である。
5. スニペットの `snippetFromFile` のファイルからそのスニペットへの、コメントのない `CONTAINS` 関係は戻らない。
6. ポインターが `offset` と `lineNumber` の両方を持つ範囲は、オフセットの範囲と行番号の範囲の2つになって戻る。
7. 値は、1つの表記に統一されて戻る。`fileTypes`、`primaryPackagePurpose`、`referenceCategory` は大文字になり、`primaryPackagePurpose` と `referenceCategory` は `_` ではなく `-` を使う。`licenseListVersion` の末尾には `.0` が付かない。`Person` と `Organization` の末尾には、その前のテキストが `)` で終わる場合を除いて、空の `()` が付かない。`documentNamespace` と `spdxDocument` の末尾には `#` が付かない。`checksumValue` は小文字になる。
8. `reference` のない範囲のポインターは、`snippetFromFile` のファイルを指す `reference` を持って戻る。

退避した項目（第6節）を保持する関係は、その項目として戻るので、書き換え3では変わらない。ただし、`--keep-dependency-scope` を指定しない場合、依存関係のスコープは損失になる。注釈が保持する `revieweds` の項目は、そのままの形で戻るので、書き換え4では変わらない。

書き換え1から3では、入力の2つのフィールドが1つの関係になることがある。例えば、`documentDescribes` のメンバーと、文書からの `DESCRIBES` 関係がある場合である。SPDX 3 への変換の損失がこの関係に当てはまるのは、報告が2つのフィールドのそれぞれに損失を持つ場合だけである。

### 制限

- 変換は、形式の誤った値をそのままコピーする。例えば、改行を含むライセンス式、16進数ではないハッシュ値、日付ではない `created` である。SPDX 2.3 の JSON Schema は、この出力を受け付ける。SPDX 3 への変換の同じ制限は、第10節に示す。
- JSON-LD リーダーは、`@language` の有無にかかわらず、値オブジェクト `{"@value": …}` を空ノードとして読む。そのため、変換からはリテラルが見えない。プロパティは `unsupported-property` に、空ノードは `unsupported-element` になる。
- JSON-LD リーダーは、`@graph` のメンバーを読む。それ以外はすべて、detail が JSON Pointer と値からなる、文書の `unread-input` になる。これに当たるのは、`@graph` と並ぶキー、`https://spdx.org/rdf/3.0.1/spdx-context.jsonld` 以外の `@context`、ファイルの中で `@context` が定義する用語、ノードの2つ目の識別子、ほかのどこからも指されていない識別子だけを持つノード、および文字列ではない `type` のメンバーである。値が空の配列であるキーは報告しない。
- 単独のサロゲートを含む文字列またはキーは、第8節と同じく、文書の `lone-surrogate` になる。
- 形だけが異なる入力は、同じ出力と同じ報告になることがある。このような入力は同じことを述べているので、変換は何も宣言しない。変換が区別しないものは次のとおりである。
  - 順序が異なるか、重複しているプロパティの値。
  - 数値と、同じ数字の文字列。および範囲の `007` と `7`。
  - `createdBy` の `Tool` と、`createdUsing` の `Tool`。
  - `externalIdentifier` のパッケージ URL と、`software_packageUrl` のパッケージ URL。
  - 書かれた関係がすべて `NONE` を指す場合の、`completeness` がないことと、値 `complete`。
  - ルート Sbom を指す関係の端または注釈の対象と、文書を指すもの。
  - 文書が指すルート要素と、ルート Sbom が指すルート要素。
  - `element` のメンバーが異なるルート Sbom。
  - `software_fileKind` がないことと、値 `file`。
- 2つのバイト範囲を持つスニペットは、両方の範囲とともに書く。条項 9.3 が許すバイト範囲は1つであるが、第3節は SPDX 2.3 の範囲をそれぞれ1つの値として書くので、往復変換にはすべての範囲が必要である。
- 行範囲だけを持つスニペットは、バイト範囲なしで書く。条項 9.3 は、バイト範囲を必須とする。
- IRI が `#SPDXRef-DOCUMENT` の文書では、ベースが `#` になり、名前空間が空になる。この場合は、妥当性ステップが名前空間 `https://spdx.org/spdxdocs/bomsmith-document` を書いて、報告はこれを `synthesized` に記録する。IRI が `#` で始まらない要素には、それぞれ生成した識別子を付ける。
- 内容と所有者が等しい2つの空ノードのラベルは、入力の順序で決まるカウンターによって異なる。出力がこのカウンターに依存する入力は知られていない。
- `licenseListVersion` の `a.b.0` は `a.b` と書くが、`synthesized` には記録しない。2つの表記は同じ値であるためである。
- SPDX 2.3 は、外部文書をリストに持つが、その要素は持たない。出力から戻らない `externalSpdxId` は、`import` のリストのほかの損失がそれを示す場合を除いて、detail が `import/externalSpdxId <IRI>` の、文書の `unsupported-property` になる。
- 名前空間のない `ExternalMap` には、detail が `import` と最初の `externalSpdxId` からなる、マップ全体についての損失が1つあり、ほかの `externalSpdxId` ごとに損失が1つある。名前空間にならない `locationHint`、`definingArtifact`、そのマップの `comment` は、それ自身の損失にならない。損失リストのファイルは、マップの損失の `original` にこれらを持つ。名前空間のあるマップでは、これらをそれぞれ宣言する。名前空間のないマップのハッシュは `unsupported-element` になる。
- 書かれないスニペットの、2つの数を持つ範囲には損失がない。この場合、その範囲の `beginIntegerRange` または `endIntegerRange` の2つ目以降の値と、ほかのプロパティは、書かれるスニペットではそれぞれ宣言されるが、それ自身の損失にならない。損失リストのファイルは、スニペットの損失の `original` にこれらを持つ。

## 12. 用語

この節は、このページ、[loss-list.md](loss-list.md)、および bomsmith のファイルが独自の意味で使う用語を定義する。SPDX、RDF、SHACL が定義する用語は、それぞれの意味のまま使う。

### 変換

| 用語 | 意味 |
| --- | --- |
| SPDX 3 への変換 | SPDX 2.3 から SPDX 3.0.1 への変換（第1節から第10節）。 |
| SPDX 2.3 への変換 | SPDX 3.0.1 から SPDX 2.3 への変換（第11節）。入力が以前に SPDX 2.3 であったかどうかは問わない。 |
| 往復変換 | SPDX 3 へ変換してから SPDX 2.3 へ変換すること。別の順序の場合は、本文で示す。 |
| 逆変換 | 出力を、入力の形式へ変換すること。`bomsmith convert --loss-list` と `bomsmith restore` が実行する。 |
| 再変換した文書 | 損失リストを使わない、逆変換の結果。 |
| 変換規則 | 1つのフィールドまたはプロパティについて、変換が何をするか。 |
| 外部文書 | この文書が参照するほかの文書。SPDX 2.3 では `externalDocumentRefs`、SPDX 3 では `import` または `namespaceMap` で参照する。 |
| 外部要素 | 外部文書の要素。 |
| 退避、退避した項目 | 値の退避とは、元の形を SPDX 3 の出力の拡張に保存することである。これにより、誰もノードを編集していない場合は、SPDX 2.3 への変換が値を元のまま返す。退避した項目は、この方法で保存した、`relationships`、`revieweds`、`annotations` のいずれかの1つの項目の JSON テキストである（第6節）。 |
| 曖昧な名前 | SPDX 2.3 文書がその要素に複数の名前を持つ場合の、端の名前。例えば、1つの名前空間に2つの `DocumentRef-` の名前がある場合である。 |
| アクター | 人、組織、またはツール。SPDX 2.3 の文字列と SPDX 3 の要素の両方を指す。SPDX 3 では、`Tool` は `Agent` ではない。 |
| 端 | 関係の一方の側。SPDX 3 では `from` または `to`、SPDX 2.3 では `spdxElementId` または `relatedSpdxElement` である。両端を入れ替えるとは、2つの側を交換することである。 |
| 所有者 | フィールドを持つ要素、または空ノードに到達する要素。 |
| ベース | IRI のローカル部分より前のテキスト。末尾の `#` または `/` を含む（第1節）。 |
| ルート Sbom | 文書の `rootElement` にある `software_Sbom`。 |
| 代替文書 | グラフに `SpdxDocument` がない場合に、文書として使う最初の `software_Sbom`。 |
| 配布ファイル | `packageFileName` から作り、`hasDistributionArtifact` でパッケージと結び付けた `software_File`。 |
| 生成した識別子 | 入力に適切なものがないために、変換がハッシュから計算した識別子または名前。 |
| 妥当性ステップ | SPDX 2.3 への変換の最後のステップ（第11節）。必須フィールドを補って、文書を無効にするものを削除する。 |
| 構造トリプル | SPDX 3 の出力のトリプルのうち、特定の1つのフィールドに由来しないもの（第2節）。 |
| コードポイント順 | 文字列の、Unicode コードポイントによる順序。空ノードは、その内容で順序を決める。 |
| 短縮表記 | `detail` の中で空ノードを表す形（第11節）。 |

### 損失と報告

| 用語 | 意味 |
| --- | --- |
| 損失 | 入力の情報のうち、出力にないもの、または往復変換で戻らない形で出力にあるもの。 |
| 宣言した損失 | 報告に記録された損失。 |
| 損失の種類、損失パターン | 損失の分類。損失リストのファイルは、`spelling` のような種類を示す。報告が示すパターンは、`spdx2-to-spdx3/spelling` のように、種類の前に方向を付けたものである。 |
| 報告 | `bomsmith convert` のファイル `REPORT.json`。`losses` と `synthesized` を持つ（第8節）。 |
| 損失リスト、損失リストのファイル | `--loss-list` のファイル（[loss-list.md](loss-list.md)）。`bomsmith restore` が使えるように、元の値を持つ。 |
| 復元 | `bomsmith restore` を使って、出力と損失リストのファイルから入力を作り直すこと。損失リストのファイルがなくても戻る値は、復元されるのではなく、往復変換で保たれる。 |
| 合成した | 入力にそれ自身の値または識別子がない、出力の値またはノードについていう。損失リストは、このような値を種類と動作がどちらも `synthesized` のものとして記録する。 |
| 表記 | 同じ値の複数の書き方のうちの1つ。例えば、大文字と小文字の違いがある。 |
| 情報なし | 出力のほかの部分から分かるフィールドについていう。出力にも損失にもならない（第9節）。 |

## 13. 入力の上限

`bomsmith convert` と `bomsmith restore` は、次の上限のいずれかを超える SBOM を、終了コード2で拒否して、出力を書かない。メッセージは、上限と位置を示す。位置は、JSON Pointer、バイトのオフセット、行番号、文書全体のいずれかである。上限とちょうど等しい入力は受け付ける。これらの上限は、SBOM が持ちうる量を余裕を持って見積もった値である。

| 対象 | 上限 |
| --- | --- |
| 入れ子になったオブジェクトと配列。最も外側のものを含む | 64階層 |
| 文字列。エスケープを読んだ後の UTF-8 での長さ | 4,194,304バイト |
| リーダーが全体を読まない tag-value の入力の値。タグとすべての行を含む | 4,194,304バイト。行末のキャリッジリターンも数える。 |
| 識別子。`spdxId`、`@id`、`SPDXID`、`documentNamespace`、`bom-ref`、`serialNumber` の値である | 32,768バイト |
| プロパティ名 | 1,024バイト |
| 数値。入力に書かれているとおりの長さ。tag-value の入力のスニペットの範囲にあるものも含む | 64文字 |
| JSON の入力の数値に指数を適用したもの。例えば `1e-3` は `0.001` になる。入力に書かれているゼロもすべて数える。 | 64文字 |
| 1つのオブジェクトのプロパティ | 256 |
| 各オブジェクトの、`type` または `@type` の値であるリストの項目 | 100 |
| 1つの文書の異なるプロパティ名 | 4,096 |
| `@graph` のメンバー、`packages`、`files`、`snippets` のメンバーの合計、または最上位の `components`、`services`、`vulnerabilities` のメンバーの合計 | 8,388,608 |

ほかのリストの長さとファイルの大きさには、上限がない。tag-value の入力では、ほかの上限を、文書を SPDX 2.3 の JSON で表したものに適用するので、オフセットはその JSON テキストでの位置である。`#` で始まるコメント行と、リーダーが取り除く空白には、上限がない。`bomsmith restore` が読む損失リストの上限は、[loss-list.md](loss-list.md) に示す。

コマンドが書くファイルはチェックしないが、SPDX 3 からの変換は、4,194,304バイトを超えるライセンス式を書かない。`bomsmith restore` は、1つの要素の型とプロパティを1つのオブジェクトに書く。そのため、これらを複数のリストやオブジェクトに分けている入力からは、上限を超えるファイルができることがある。

SPDX 3.0.1 のコンテキストファイルは、256を超える用語を定義している。そのため、`@context` がこれらの用語をすべて持つオブジェクトである入力は拒否される。SPDX 3.0.1 では `@context` がコンテキストファイルを URL で参照するので、このような入力は認められていない（<https://spdx.github.io/spdx-spec/v3.0.1/serializations/>、「JSON-LD context file」）。

## 14. SPDX と CycloneDX の間の経路

SPDX 3.0.1 は、CycloneDX 1.6 へ直接変換する。もう1つの経路は、まず SPDX 2.3 へ、次に SPDX 3.0.1 へ戻してから、CycloneDX へ変換する。bomsmith が、SPDX 2.3 から CycloneDX への独自の規則を持たないためである。直接の経路のほうが損失が少ない。38個の SPDX 3 文書での損失は、次のとおりであった。

| | 直接 | SPDX 2.3 を経由 |
| --- | --- | --- |
| 38個のうち、この経路の損失のほうが少ない文書 | 32 | 0 |
| 損失の合計 | 338 | 501 |
| CycloneDX へのステップの `unsupported` | 321 | 321 |
| ほかの損失 | 17 | 180 |

6個の文書では、失われる値の数がどちらの経路でも同じである。SPDX 2.3 へのステップでは、要素、プロパティ、IRI の損失が増える。この経路で損失が減る文書はない。

種類が `other` の `externalRef` のうち、コメントが種類 `BlackDuck-Component`、`BlackDuck-ComponentVersion`、`BlackDuck-ComponentOrigin` を示すものは、CycloneDX では2か所に書く。1つは `externalReferences` の項目、もう1つはコンポーネントのプロパティである。プロパティの名前は種類、値はロケーターになる。Black Duck の[ドキュメント](https://docs.blackduck.com/r/blackduck/2026.11/black-duck-documentation/sbom-import-field-mapping.html)によると、Black Duck はこのプロパティから自社の識別子を読む。

SPDX 2.3 と CycloneDX は、SPDX 3.0.1 を経由して相互に変換する。損失リストは、ステップごとに1つ作る（[loss-list.md](loss-list.md) の「変換の方向」）。
