# SPDX 2.3 ⇔ SPDX 3.0.1 のマッピング

- 状態：**要レビュー**（open-questions B12）。人間の確認前の草案として実装している。
- 原典：SPDX「Using SPDX」の付録 *Differences from previous editions*（A.1 Differences between V3.0 and V2.3、https://github.com/spdx/using `docs/diffs-from-previous-editions.md`、コミット `10e4b14`、Community-Spec-1.0）、SPDX 2.3 仕様と JSON Schema（https://github.com/spdx/spdx-spec タグ `v2.3`）、SPDX 3.0.1 の公式モデル（`spdx-model.ttl`）。
- 表の「根拠」列：**移行**＝上記付録に書かれた対応、**判断**＝付録に記述が無く bomsmith が決めた対応（レビューの重点）。
- 対応の無い情報は、ロスのパターン（`crates/bomsmith-resolve/src/catalog.rs`）として扱い、ポリシーで annotate（注釈として残す）・drop（落とす）・fail（止める）を選ぶ（spec §6）。

## 1. 識別子と文書

| SPDX 2.3 | SPDX 3.0.1 | 根拠 |
| --- | --- | --- |
| 要素の `SPDXID`（`SPDXRef-x`） | IRI `<documentNamespace>#SPDXRef-x`（名前空間が `#` か `/` で終わるときは `#` を足さない） | 移行（名前空間＋`#`） |
| `DocumentRef-d:SPDXRef-x` | IRI `<参照先の documentNamespace>#SPDXRef-x`。参照先は `externalDocumentRefs` から引く | 移行 |
| 文書（`SPDXRef-DOCUMENT`） | `SpdxDocument`（同じ規則の IRI）。`name`・`comment` はそのまま | 移行 |
| `documentDescribes`、`DESCRIBES` 関係 | `describes` 関係（`SpdxDocument` から）と、`software_Sbom`（`<名前空間>sbom`）の `rootElement`。文書の `rootElement` はその Sbom 1つ（Yocto の SPDX 3 と同じ形。sbom-cve-check がこの形しか読まない。利用者の判断、`docs/open-questions.md` B21）。要素の一覧（`element`）は文書だけが持つ（Yocto と同じ。Sbom にも持たせると一覧が二重になり、AGL の SPDX 2.2 では出力が約 150MB 増えた）。何も `DESCRIBES` していないとき（2.3 の 11.1 はパッケージが1つなら省略を許す）はパッケージ（無ければファイル）を根にする。文書が自分自身を `DESCRIBES` するものは根にしない（警告 `spdx2/describes-document`） | 判断 |
| `externalDocumentRefs[]` | `SpdxDocument.import` の `ExternalMap`（`externalSpdxId` は参照先文書の IRI、`verifiedUsing` は `Hash`）。参照された外部要素ごとに `ExternalMap` も作り、`locationHint` に参照先文書の名前空間を入れる。`DocumentRef-` の名前は `SpdxDocument.namespaceMap`（`prefix`＝名前、`namespace`＝参照先の名前空間＋`#`）に残す（ライセンス式の `DocumentRef-x:LicenseRef-y` が同じ名前で書き戻るように） | 移行。ただし `externalSpdxId` は接頭辞付きの短い形ではなく完全な IRI にする。付録の `definingArtifact` は値域が `Artifact` で `SpdxDocument` を指せない（公式モデルの検証に失敗する）ため、`locationHint` で代える（判断） |
| `dataLicense` | `SpdxDocument.dataLicense`（`LicenseExpression` 要素） | 判断 |
| `spdxVersion` | 出力の `CreationInfo.specVersion` は `3.0.1` | 移行（版は3.0系） |

## 2. 作成情報

| SPDX 2.3 | SPDX 3.0.1 | 根拠 |
| --- | --- | --- |
| `creationInfo` | 文書ごとに1つの `CreationInfo`（空白ノード）。すべての要素がこれを指す | 判断 |
| `created` | `created` | 移行 |
| `creators` の `Person: 名前 (メール)` | `Person` 要素を `createdBy` に。メールは `externalIdentifier`（`email`）。最後の括弧の中がメールアドレスの形でないとき（npm の `名前 <メール> (URL)`、syft の `名前 (A <a@x>, B <b@y>)`）は、括弧も名前の一部にする。書き出しで名前が `)` で終わりメールが無いときは ` ()` を付ける（読み戻したとき括弧がメールにならないように） | 移行・判断 |
| `creators` の `Organization: …` | `Organization` 要素を `createdBy` に | 移行 |
| `creators` の `Tool: …` | `Tool` 要素を `createdUsing` に。`Person`・`Organization` が無ければ同じ名前の `SoftwareAgent` を `createdBy` に | 移行 |
| `creationInfo.comment` | `CreationInfo.comment` | 判断 |
| `licenseListVersion`（`3.x`） | 作った `LicenseExpression` の `licenseListVersion`（パッチ版 `.0` を補う） | 移行（パッチ版の補完） |

人（`Person` など）の IRI は `<名前空間>#SPDXRef-Actor-<種類>-<名前とメールのハッシュ8桁>`（判断）。

## 3. パッケージ

| SPDX 2.3 | SPDX 3.0.1 | 根拠 |
| --- | --- | --- |
| `name` | `name` | 移行 |
| `versionInfo` | `software_packageVersion` | 移行 |
| `packageFileName`（＋`checksums`） | `software_File`（名前＝ファイル名、`verifiedUsing`＝チェックサム）と `hasDistributionArtifact` 関係 | 移行 |
| `checksums`（`packageFileName` 無し） | パッケージの `verifiedUsing`（`Hash`） | 判断 |
| `supplier` / `originator` | `suppliedBy` / `originatedBy`（`Person`・`Organization`） | 移行 |
| `downloadLocation` | `software_downloadLocation`。`NONE`・`NOASSERTION` は省く（ロス：`spdx2-to-spdx3/no-assertion`） | 判断 |
| `homepage` | `software_homePage`。`NONE`・`NOASSERTION` は省く（同上） | 移行（名前）／判断（キーワード） |
| `filesAnalyzed` | なし（ロス：`spdx2-to-spdx3/files-analyzed`。`false` のときだけ発生） | 移行（削除） |
| `packageVerificationCode` | `verifiedUsing` の `PackageVerificationCode`（`sha1`、除外ファイル） | 判断 |
| `sourceInfo` | `software_sourceInfo` | 判断 |
| `licenseConcluded` / `licenseDeclared` | `hasConcludedLicense` / `hasDeclaredLicense` 関係で `simplelicensing_LicenseExpression` 要素へ。`NOASSERTION`・`NONE` は `expandedlicensing_NoAssertionLicense`・`expandedlicensing_NoneLicense` | 判断 |
| `licenseInfoFromFiles` | なし（ロス：`spdx2-to-spdx3/license-info-from-files`。annotate は付録の推奨する注釈の形） | 移行 |
| `licenseComments` | なし（ロス：`spdx2-to-spdx3/license-comments`） | 判断 |
| `copyrightText` | `software_copyrightText`（`NONE`・`NOASSERTION` もそのまま） | 判断 |
| `summary`・`description`・`comment` | `summary`・`description`・`comment` | 判断 |
| `attributionTexts` | `software_attributionText` | 判断 |
| `primaryPackagePurpose` | `software_primaryPurpose`（下表） | 移行 |
| `releaseDate`・`builtDate`・`validUntilDate` | `releaseTime`・`builtTime`・`validUntilTime` | 移行 |
| `externalRefs` | 4章 | 移行 |
| `annotations` | 7章 | 移行 |
| `hasFiles`（2.2 以前） | `contains` 関係 | 判断 |
| tag-value でパッケージの後に並ぶファイル | そのパッケージからの `contains` 関係（2.3 の 5.2.3「ファイルは直前のパッケージ情報に属するとみなす」） | 移行 |

`primaryPackagePurpose`：`APPLICATION`→`application`、`FRAMEWORK`→`framework`、`LIBRARY`→`library`、`CONTAINER`→`container`、`OPERATING-SYSTEM`（`OPERATING_SYSTEM` も読む）→`operatingSystem`、`DEVICE`→`device`、`FIRMWARE`→`firmware`、`SOURCE`→`source`、`ARCHIVE`→`archive`、`FILE`→`file`、`INSTALL`→`install`、`OTHER`→`other`。`OPERATING-SYSTEM` は 2.3 の本文（7.24）・2.3.1 の JSON Schema・tools-golang（Syft・Trivy が使う）の綴りで、書き出しはこれにする。2.3 の JSON Schema の `OPERATING_SYSTEM` も読み、同梱の 2.3 の Schema での検査はどちらも受け付ける（`docs/open-questions.md` B20）。

## 4. 外部参照

| SPDX 2.3 の `referenceType` | SPDX 3.0.1 | 根拠 |
| --- | --- | --- |
| `purl`（1つだけ、コメント無し） | `software_packageUrl` | 移行 |
| `purl`（それ以外） | `externalIdentifier`（`packageUrl`） | 移行 |
| `cpe22Type`・`cpe23Type`・`swid` | `externalIdentifier`（`cpe22`・`cpe23`・`swid`） | 移行 |
| `gitoid`・`swh` | `software_contentIdentifier`（`gitoid`・`swhid`） | 移行 |
| `advisory`・`fix`・`url` | `externalRef`（`securityAdvisory`・`securityFix`・`securityOther`） | 移行（url）／判断 |
| `maven-central`・`npm`・`nuget`・`bower` | `externalRef`（`mavenCentral`・`npm`・`nuget`・`bower`） | 判断 |
| その他（`OTHER` 区分など） | `externalRef`（`other`、ロス：`spdx2-to-spdx3/external-ref-type`） | 判断 |

`referenceLocator` は `locator`（外部識別子は `identifier`）、`comment` は `comment`。

## 5. ファイル・スニペット

| SPDX 2.3 | SPDX 3.0.1 | 根拠 |
| --- | --- | --- |
| `fileName` | `name`、`software_fileKind` は `file` | 移行 |
| `checksums` | `verifiedUsing` | 移行 |
| `fileTypes` | 用途は `software_primaryPurpose`（2つ目以降は `software_additionalPurpose`）、内容は `contentType`（下表。複数あればロス：`spdx2-to-spdx3/file-content-type`） | 移行（表） |
| `licenseConcluded` | `hasConcludedLicense` 関係 | 判断 |
| `licenseInfoInFiles` | `hasDeclaredLicense` 関係（式を `AND` でつなぐ） | 判断 |
| `fileContributors` | `originatedBy` の `Person` | 移行 |
| `noticeText` | なし（ロス：`spdx2-to-spdx3/notice-text`） | 判断 |
| `artifactOfs`・`fileDependencies` | なし（ロス：`spdx2-to-spdx3/deprecated-field`） | 判断 |
| スニペット `snippetFromFile` | `software_snippetFromFile` と、ファイルからの `contains` 関係 | 移行 |
| スニペット `ranges`（`offset`／`lineNumber`） | `software_byteRange`／`software_lineRange`（`PositiveIntegerRange`） | 移行 |
| スニペット `licenseInfoInSnippets` | `hasDeclaredLicense` 関係 | 判断 |

`fileTypes`：`ARCHIVE`→用途 `archive`、`BINARY`→内容 `application/octet-stream`、`SOURCE`→用途 `source`、`TEXT`→内容 `text/plain`、`APPLICATION`→用途 `application`、`AUDIO`→`audio/*`、`IMAGE`→`image/*`、`VIDEO`→`video/*`、`DOCUMENTATION`→用途 `documentation`、`SPDX`→内容 `text/spdx`、`OTHER`→用途 `other`。

`checksums` の `algorithm`（7.10・8.4）→ `Hash` の `algorithm`（2026-12-03 に 0.1 の `crates/bomsmith-fmt-spdx2/src/maps.rs` の `HASHES` から追加。利用者の承認）：

| SPDX 2.3 | SPDX 3.0.1 | SPDX 2.3 | SPDX 3.0.1 |
| --- | --- | --- | --- |
| `ADLER32` | `adler32` | `SHA1` | `sha1` |
| `BLAKE2b-256` | `blake2b256` | `SHA224` | `sha224` |
| `BLAKE2b-384` | `blake2b384` | `SHA256` | `sha256` |
| `BLAKE2b-512` | `blake2b512` | `SHA3-256` | `sha3_256` |
| `BLAKE3` | `blake3` | `SHA3-384` | `sha3_384` |
| `MD2` | `md2` | `SHA3-512` | `sha3_512` |
| `MD4` | `md4` | `SHA384` | `sha384` |
| `MD5` | `md5` | `SHA512` | `sha512` |
| `MD6` | `md6` | | |

読み込みでは大文字と小文字を区別しない。SPDX 3 の `sha3_224`・`crystalsDilithium`・`crystalsKyber`・`falcon`・`other` は SPDX 2.3 に無い（3 → 2.3 ではそのチェックサムがロス）。

## 6. 関係

`spdxElementId` が `from`、`relatedSpdxElement` が `to`。下表で入れ替えが「Y」なら `from` と `to` を入れ替える。ライフサイクルの欄に値があれば `LifecycleScopedRelationship` の `scope` にする。関係の IRI は `<名前空間>#SPDXRef-Relationship-<from・種類・to のハッシュ16桁>`（判断）。`comment` はそのまま。

`relatedSpdxElement` が `NONE` なら `to` は `NoneElement`・`completeness` は `complete`、`NOASSERTION` なら `NoAssertionElement`・`noAssertion`（移行）。

| SPDX 2.3 | SPDX 3.0.1 | 入れ替え | ライフサイクル |
| --- | --- | --- | --- |
| AMENDS | amendedBy | Y | |
| ANCESTOR_OF | ancestorOf | | |
| BUILD_DEPENDENCY_OF | dependsOn | Y | build |
| BUILD_TOOL_OF | usesTool | Y | build |
| CONTAINED_BY | contains | Y | |
| CONTAINS | contains | | |
| COPY_OF | copiedTo | Y | |
| DATA_FILE_OF | hasDataFile | Y | |
| DEPENDENCY_MANIFEST_OF | hasDependencyManifest | Y | |
| DEPENDENCY_OF | dependsOn | Y | |
| DEPENDS_ON | dependsOn | | |
| DESCENDANT_OF | descendantOf | | |
| DESCRIBED_BY | describes | Y | |
| DESCRIBES | describes | | |
| DEV_DEPENDENCY_OF | dependsOn | Y | development |
| DEV_TOOL_OF | usesTool | Y | development |
| DISTRIBUTION_ARTIFACT | hasDistributionArtifact | | |
| DOCUMENTATION_OF | hasDocumentation | Y | |
| DYNAMIC_LINK | hasDynamicLink | Y | |
| EXAMPLE_OF | hasExample | Y | |
| EXPANDED_FROM_ARCHIVE | expandsTo | Y | |
| FILE_ADDED | hasAddedFile | Y | |
| FILE_DELETED | hasDeletedFile | Y | |
| FILE_MODIFIED | modifiedBy | | |
| GENERATED_FROM | generates | Y | |
| GENERATES | generates | | |
| HAS_PREREQUISITE | hasPrerequisite | | |
| METAFILE_OF | hasMetadata | Y | |
| OPTIONAL_COMPONENT_OF | hasOptionalComponent | Y | |
| OPTIONAL_DEPENDENCY_OF | hasOptionalDependency | Y | |
| OTHER | other | | |
| PACKAGE_OF | packagedBy | Y | |
| PATCH_FOR | patchedBy | Y | |
| PATCH_APPLIED | patchedBy | Y | |
| PREREQUISITE_FOR | hasPrerequisite | Y | |
| PROVIDED_DEPENDENCY_OF | hasProvidedDependency | Y | |
| REQUIREMENT_DESCRIPTION_FOR | hasRequirement | Y | |
| RUNTIME_DEPENDENCY_OF | dependsOn | Y | runtime |
| SPECIFICATION_FOR | hasSpecification | Y | |
| STATIC_LINK | hasStaticLink | | |
| TEST_CASE_OF | hasTestCase | Y | |
| TEST_DEPENDENCY_OF | dependsOn | Y | test |
| TEST_OF | hasTest | Y | |
| TEST_TOOL_OF | usesTool | Y | test |
| VARIANT_OF | hasVariant | Y | |

`PATCH_APPLIED` は `PATCH_FOR` と同じ `patchedBy`（入れ替え）になり、SPDX 3 では区別できない（3 → 2.3 では `PATCH_FOR` に戻る）。そのため 2.3 → 3 で `PATCH_APPLIED` はロス（`spdx2-to-spdx3/relationship-type`。annotate では元の種類を注釈に残す）とする（2026-12-03 決定。利用者の承認）。

付録の表で「various lifecycle scope」とある行は、スコープを付けない（判断）。DYNAMIC_LINK の「build, runtime」も同様に付けない（判断）。

## 7. 注釈・ライセンス

| SPDX 2.3 | SPDX 3.0.1 | 根拠 |
| --- | --- | --- |
| 要素の `annotations[]`、文書の `annotations[]` | `Annotation` 要素（`subject`＝要素、`statement`＝`comment`、`annotationType`＝`review`／`other`）。作成情報は注釈ごとに作り、`createdBy`＝`annotator`、`created`＝`annotationDate` | 移行 |
| `revieweds[]`（非推奨） | `annotationType` が `review` の `Annotation`（`subject`＝文書） | 判断 |
| `hasExtractedLicensingInfos[]` | `expandedlicensing_CustomLicense`（IRI `<名前空間>#LicenseRef-x`、`name`、`comment`、`simplelicensing_licenseText`、`expandedlicensing_seeAlso`）。式から使う `LicenseRef-x` は `simplelicensing_customIdToUri` で結ぶ | 移行（CustomLicense）／判断（結び方） |
| ライセンス式 | 式ごとに1つの `simplelicensing_LicenseExpression`（IRI `<名前空間>#SPDXRef-LicenseExpression-<式のハッシュ16桁>`）。文字列はそのまま | 判断 |

## 8. SPDX 3.0.1 → SPDX 2.3

上の対応を逆にたどる。加えて次を決める（すべて判断）。

- 1つの SPDX 2.3 文書に書く。名前空間は最初の `SpdxDocument` の IRI から `#…` を除いたもの（無ければ要素の IRI から推定し、それも無ければ `https://spdx.org/spdxdocs/bomsmith-<内容のハッシュ>`）。
- 名前空間の外にある要素は `SPDXRef-` ＋ IRI のハッシュの識別子にする（ロス：`spdx3-to-spdx2/element-id`）。外部文書（`ExternalMap`）の名前空間の下の IRI は `DocumentRef-…:SPDXRef-…` で参照するが、この文書にパッケージ・ファイル・スニペットとして書く要素には使わない（複数の文書を1つにまとめたとき、`SPDXID` に `DocumentRef-` が付かないように）。
- `externalDocumentRefs` は文書の `import`（`ExternalMap`）から作る。他の文書の名前空間は、`externalSpdxId` が `…/SPDXRef-DOCUMENT` ならその前、`<名前空間>#SPDXRef-…`・`<名前空間>/SPDXRef-…` ならその前、どちらでもなければ `locationHint`。`DocumentRef-` の名前は、その名前空間に対する `namespaceMap` の接頭辞があればそれ、無ければ名前空間のハッシュ。チェックサム（2.3 の 6.6 で必須）は文書の `ExternalMap` のもの、無ければ、その文書の要素の `ExternalMap` がすべて同じチェックサムを持つときにそれを使う（SPDX 2 から変換した文書は、文書のチェックサムを要素ごとの `ExternalMap` に写すため。判断）。SPDX 2 の識別子でない IRI（`urn:uuid:…`）の他の文書の要素は `DocumentRef-…:SPDXRef-<IRI のハッシュ>` で参照する（ロス：`spdx3-to-spdx2/element-id`）。
- `documentDescribes` は文書の `rootElement`。それが `software_Sbom` などの集まりなら、その `rootElement`（Yocto の SPDX 3 と bomsmith の変換は文書の根を Sbom にし、Sbom の根をイメージや主題にする）。文書の根の Sbom は SPDX 2 の文書そのものとして扱い、要素のロスにしない（`software_sbomType` と、文書と違う Sbom の名前はプロパティのロス）。SPDX 2.3 に書けない根（Zephyr の SPDX 3 のビルドなど）は入れない（参照先の無い `documentDescribes` になるため）。
- 根が無い（CycloneDX の `metadata.component` が無いなど）ときは、他の要素に含まれないパッケージとファイルをすべて `documentDescribes` にする（2.3 の 11.1。パッケージが2つ以上あれば `DESCRIBES` は必須）。tag-value では `documentDescribes` の代わりに `Relationship: SPDXRef-DOCUMENT DESCRIBES …` を書く。
- 文書の `name` が無いときは、最初の根の名前（CycloneDX の `metadata.component` など）、それも無ければ名前空間の最後の部分（`urn:uuid:` の UUID など）にする（`DocumentName: NOASSERTION` を読めない tag-value の読み込み器があるため。spdx-tools 0.8.5）。
- `dataLicense` は常に `CC0-1.0`（2.3 の 6.2）。SPDX 3 の `dataLicense` が他のもの（CycloneDX の `metadata.licenses` など）ならロス（`spdx3-to-spdx2/unsupported-property`）。
- ライセンスの構造（ExpandedLicensing の `ConjunctiveLicenseSet`・`DisjunctiveLicenseSet`・`OrLaterOperator`・`WithAdditionOperator`）は1つの式にする（`AND`・`OR`・`+`・`WITH`。集合の要素は RDF では順序が無いので、書いた文字列の順に並べる。複合の要素は括弧で囲む）。式に書いた構造の要素と、License List の `ListedLicense`・`ListedLicenseException` の要素（本文は License List のもの）はロスにしない。`CustomLicense` は `LicenseRef-` の識別子で書き、`hasExtractedLicensingInfos` に定義を書く。`CustomLicenseAddition`（`AdditionRef-`）は 2.3 に無いので、それを含む構造はロス（`spdx3-to-spdx2/unsupported-property`）。`NONE`・`NOASSERTION` が集合の中にあるときも同じ（式の中に書けない）。
- 式で使う `LicenseRef-` に定義（`CustomLicense`）が無いときは、`hasExtractedLicensingInfos` に `extractedText` が `NOASSERTION` の項目を加える（10.1 で定義は必須。本文は元のデータに無い）。
- 外部参照の参照先（locator）が空のもの、空白を含むもの（URL の空白は `%20` にする）は書かずにロス（`spdx3-to-spdx2/unsupported-property`。7.21。CycloneDX の URL の無い外部参照から来る。空の参照先は tag-value の読み込み器を壊す：syft・Trivy が読めなかった）。
- `downloadLocation`・`homepage` は URL（スキームのあるもの）・`NONE`・`NOASSERTION` だけを書く。それ以外はロス（`downloadLocation` は `NOASSERTION`）。
- チェックサムの16進数は小文字にする（7.10）。SHA1 の無いファイルはファイルのまま書く（2.3 の 8.4 には合わない。open-questions B19）。
- パッケージの `filesAnalyzed` は、ファイルを含まず（`contains` の終点にファイルが無い）、`packageVerificationCode` も無いときだけ `false` にする（2.3 の 7.8「false ならファイルを含まない」、7.9 の検証コードは false なら省く）。
- tag-value では、どのパッケージにも含まれないファイルを最初のパッケージより前に、パッケージに含まれるファイルはそのパッケージの直後に書く（2.3 の 5.2.3。ファイルは直前のパッケージに属するとみなされるため。複数のパッケージに含まれるファイルは最初のパッケージの後に書き、他は関係で表す）。
- SPDX 2.3 で書けるハッシュ（`checksums`）を1つも持たないファイル（ディレクトリ、内容識別子だけのファイルなど）は、パッケージとして書く。SPDX 2.3 はファイルにチェックサムを必須としているため。`primaryPackagePurpose` は `FILE`（ディレクトリなら `OTHER`）、`filesAnalyzed` は他のファイルを含まなければ `false`、`downloadLocation` は `NOASSERTION` とし、名前・ライセンス・著作権・コメントを写す。関係はそのまま残る（判断。ロス：`spdx3-to-spdx2/unsupported-element`）。
- 端が SPDX 2.3 に書けない要素（ビルド、脆弱性、エージェントなど。パッケージ・ファイル・スニペット・この文書・`NONE`/`NOASSERTION` 以外の型を持つ要素）の関係は書かない（参照先の無い関係になるため。ロス：`spdx3-to-spdx2/unsupported-element`）。型の無い要素（他の文書の要素など）への関係は従来どおり書く。起点が書けない要素で、終点が複数ある関係（ビルドの `hasInput` など）は、終点ごとではなく関係ごとに1つのロスにする（詳細は終点の数）。
- `NoAssertionElement`・`NoneElement` は SPDX 2.3 では `relatedSpdxElement` にしか書けない。これらが `spdxElementId` 側に来る関係（`X GENERATED_FROM NOASSERTION` を読んだ `NoAssertionElement generates X` など）は、逆向きの種類で書く。
- `Person`・`Organization`・`Tool`・`SoftwareAgent` は要素にせず、`creators`・`supplier`・`originator` の文字列にする。
- `hasDistributionArtifact` で結ばれたファイルが1つで、名前とハッシュしか持たないときは、`packageFileName` と `checksums` に戻す。
- `software_packageUrl` は `externalRefs`（`PACKAGE-MANAGER`／`purl`）に戻す。
- 対応の無い要素（脆弱性、VEX、ビルド、AI・データセット固有の情報など）とプロパティは、ロス（`spdx3-to-spdx2/unsupported-element`・`unsupported-property`）。annotate を選ぶと、文書または要素の注釈（`annotationType` は `OTHER`、注釈者は `Tool: bomsmith`）に書く。
- SPDX 2.3 に無い関係の種類はロス（`spdx3-to-spdx2/relationship-type`）。annotate は `OTHER`＋コメント。
- 複数の `to` を持つ関係は、`to` ごとの関係に分ける。
- SPDX 2.3 で必須の項目が無いときは `NOASSERTION` を書く（`downloadLocation`、文書の `dataLicense` は `CC0-1.0`）。

## 9. 未確定の点（レビューで決めること）

1. `licenseInfoInFiles` を宣言ライセンスとして扱うか（現状：扱う）。
2. ライセンス式を `simplelicensing_LicenseExpression` にするか、`expandedlicensing` の構造に展開するか（現状：前者）。
3. 作成者の SoftwareAgent の補完（`Tool` のみのとき）の書き方。
4. ~~型を持たない文書外の要素への関係の書き方~~ → 書かずにロス（open-questions B25 で決定、§10.1 の D10）。

## 10. SPDX 3.0.1 → SPDX 2.3 の文書単位の対応と不変条件（草案）

- 状態：**要レビュー**（B12 の一部）。Lean 形式化の P0 の作業 W1 として作った草案。
- 位置づけ：§8 の箇条書きのうち文書単位の決定を、表（10.1）と不変条件（10.2）の形に整理したもの。§8 を置き換えない。両者が食い違ったときは食い違いとして直す（どちらかを黙って正にしない）。
- 文書単位とは：書き出す SPDX 2.3 が1つの文書として成り立つための決定を指す。何を文書とするか、何を describes するか、どの識別子が参照できるか、書かないものをどう宣言するか。要素ごとのプロパティの対応（§3〜§7）は含めない。
- 原典：SPDX 2.3 仕様（https://github.com/spdx/spdx-spec タグ `v2.3`、コミット `aadf3b0`）の 6 章（文書作成情報）、7.1・7.2・7.7〜7.9、8.1・8.2・8.4、9.1〜9.3、10.1、11.1。SPDX 3.0.1 の公式モデル（`spdx-model.ttl`）。
- 実装：`crates/bomsmith-fmt-spdx2/src/from_hub.rs` の `build`。表の「実装」列は、2026-12-02 時点の実装（`e1cfdd8`）の該当箇所を示す。

### 10.1 対応表

| # | 決めること | SPDX 3.0.1 から | SPDX 2.3 へ | 原典 | 根拠 | 実装 |
| --- | --- | --- | --- | --- | --- | --- |
| D1 | 文書とみなすもの | IRI の順で最初の `SpdxDocument`。無ければ最初の `software_Sbom` が代役になる | `SPDXRef-DOCUMENT` の文書1つ | 6.3 | 判断 | `doc`、`stand_in` |
| D2 | 名前空間 | 文書の IRI の `#`（または `/SPDXRef-` の前の `/`）まで。文書が無ければ、要素の IRI で最も多い同じ接頭辞。それも無ければ `https://spdx.org/spdxdocs/bomsmith-<要素の IRI のハッシュ>` | `documentNamespace` | 6.5 | 判断 | `ns_base` |
| D3 | 文書名 | 文書の `name`、無ければ根の `name`（根が Sbom ならその根の `name`）、無ければ名前空間の最後の部分。代役の Sbom は自分の `name`、無ければ根の `name` | `name` | 6.4 | 判断 | `header.name` |
| D4 | 作成時刻・作成者 | 文書（または代役）の `creationInfo` の `created`・`createdBy`・`createdUsing`。`created` が無ければ全 `CreationInfo` で最も早いもの、それも無ければ `1970-01-01T00:00:00Z`（読み込みで警告。例：`cdx/missing-timestamp`）。作成者が無ければ `Tool: bomsmith-<版>` | `creationInfo.created`・`creators` | 6.8・6.9 | 判断 | `header.creation_info` |
| D5 | データライセンス | 常に `CC0-1.0`。他の `dataLicense` はロス（`unsupported-property`） | `dataLicense` | 6.2 | 移行 | `header.data_license` |
| D6 | 他の文書 | 文書の `import`（`ExternalMap`）を名前空間ごとにまとめる。名前は `namespaceMap` の接頭辞、無ければ `DocumentRef-<名前空間のハッシュ>`。チェックサムは文書の `ExternalMap` のもの、無ければ要素の `ExternalMap` に共通の1つ | `externalDocumentRefs` | 6.6 | 移行＋判断 | `ext`、`prefixes` |
| D7 | この文書に書く要素 | 型が `software_Package`（`ai_AIPackage`・`dataset_DatasetPackage` を含む）・`software_File`・`software_Snippet` の要素。SPDX 2.3 で書けるハッシュを持たないファイルは、目的 `FILE`（ディレクトリは `OTHER`）のパッケージとして書く | `packages`・`files`・`snippets` | 7・8・9 | 判断 | `written_here`、`file_as_package` |
| D8 | 要素の識別子 | 名前空間の下の `SPDXRef-`・`LicenseRef-` はそのまま。他の文書の名前空間の下は `DocumentRef-x:SPDXRef-…`（D7 でこの文書に書く要素には使わない）。それ以外は `SPDXRef-<IRI のハッシュ>`（ロス `element-id`） | `SPDXID` と参照 | 7.2・8.2・9.1 | 判断 | `Builder::id` |
| D9 | describes | 文書（または代役）の `rootElement`。根が `software_Sbom`・`Bom`・`Bundle`・`ElementCollection` なら、その `rootElement`。この文書に書かず `DocumentRef-` でもない根は除く。空になったら、`CONTAINS` されていないパッケージとファイルをすべて | `documentDescribes`（tag-value は `DESCRIBES` の関係） | 11.1 | 判断 | `root_ids`、`document_describes` |
| D10 | 端が書けない関係 | 端が、型を持ち D7 に当たらない要素（ビルド、脆弱性、エージェントなど）か、型を持たず SPDX 2.3 で名指せない要素（`NONE`・`NOASSERTION`・他の文書の要素のどれでもないもの。B25）の関係は書かず、ロス（`unsupported-element`）にする。起点が書けず終点が2つ以上なら関係ごとに1件、それ以外は終点ごとに1件 | （書かない） | 11.1 | 判断 | `held`、`resolvable`、`dropped` |
| D11 | 書けない要素 | D7、作成者の文字列、ライセンス式などのどれにも当たらない型の要素は、ロス（`unsupported-element`）にする。文書の根の Sbom と、`SpdxDocument` の無い入力で文書の代わりになる Sbom（D1）はロスにしない（代役は 2026-12-03 の利用者の決定。0.1 は代役をロスにしていた。`software_sbomType` と、文書と違う Sbom の名前はプロパティのロス） | （書かない。annotate なら注釈） | — | 判断（B21） | `mapped_types` |

### 10.2 不変条件

書き出した SPDX 2.3 文書と、宣言したロスの一覧について、常に成り立つべき条件。Lean の P0 では I2・I3・I6 を証明し、残りは判定関数にして差分テスト（W7）で検査する。

| ID | 不変条件 | 関わる決定 | 原典 | 破れていた修正 | P0 での扱い |
| --- | --- | --- | --- | --- | --- |
| I1 必須項目 | `spdxVersion`、`dataLicense`（`CC0-1.0`）、`SPDXID`（`SPDXRef-DOCUMENT`）、`name`（`NOASSERTION` でない）、`documentNamespace`、`creationInfo.created`、`creators`（1つ以上）がある | D1〜D5 | 6.1〜6.5・6.8・6.9 | `bca9ae2`（Sbom だけの入力で `created` が無かった） | 判定関数 |
| I2 describes の閉包 | `documentDescribes` の各値は、この文書に書いた要素か、`externalDocumentRefs` で定義した `DocumentRef-x:…` | D7〜D9 | 11.1 | `acc79da`（書かない Sbom を指した）、`4a5f7d5`（書けない根） | 証明 |
| I3 関係の端の閉包 | 各関係の `spdxElementId` は、書いた要素・`SPDXRef-DOCUMENT`・定義した `DocumentRef-x:…` のどれか。`relatedSpdxElement` はそれに加えて `NONE`・`NOASSERTION` でもよい | D6〜D8・D10 | 11.1 | `acc79da`（約2.4万の参照先の無い関係） | 証明 |
| I4 参照名の定義 | 文書に現れる `DocumentRef-x`（ライセンス式の中を含む）はすべて `externalDocumentRefs` で定義し、各定義は名前空間とチェックサムを持つ。SPDX License List に無い `LicenseRef-` はすべて `hasExtractedLicensingInfos` で定義する | D6 | 6.6・10.1 | `531e4a4`（名前がハッシュに変わった） | 判定関数 |
| I5 識別子の一意性 | パッケージ・ファイル・スニペットの `SPDXID` と、`hasExtractedLicensingInfos` の `licenseId` は、それぞれ文書の中で重複しない | D8 | 7.2・8.2・9.1・10.1 | `139aa44` | 判定関数 |
| I6 ロスの完全性 | 入力の要素と、関係の端のうち、書かなかったものはすべてロスとして宣言している。粒度は D10 のとおり（起点が書けない関係は関係ごとに1件） | D10・D11 | spec §6（ロスのポリシー） | `acc79da`、`087d6ae`（終点ごとのロスで出力が 505MB に） | 証明 |
| I7 要素の必須項目 | パッケージは `name`・`SPDXID`・`downloadLocation` を持ち、`filesAnalyzed` が `false` なら検証コードを持たない。ファイルは `fileName`・`SPDXID`・SHA1 のチェックサムを持つ。スニペットは `SPDXID`・`snippetFromFile`・範囲を持つ | D7 | 7.1・7.2・7.7〜7.9・8.1・8.2・8.4・9.1〜9.3 | `167175d`（チェックサムの無いファイル） | 判定関数。B19 が決まるまで、SHA1 以外のハッシュだけを持つファイルは例外 |

I4 は Doc の P0 案（DocumentRef のみ）を広げ、`LicenseRef-` の定義（10.1）も含めた。どちらも「使った名前は定義されている」という同じ形の条件のため。

### 10.3 現状の確認（2026-12-02）

- `tests/data` の入力 12 件（SPDX 2.2・3.0.1、CycloneDX、OpenVEX、CSAF。Yocto の2文書をまとめたものも）を SPDX 2.3 に変換し、I1〜I5・I7 を出力から検査した。違反は無かった。検査スクリプトは作業用で、リポジトリには入れていない（P0 の W7 で判定関数として作り直す）。
- 違反を1つ見つけ、同じ日に直した（I3、B25）。型を持たない要素が文書の外にあり、`import` の `ExternalMap` も無い場合に起きる。そのような要素への関係は `SPDXRef-<IRI のハッシュ>` を参照先にして書かれるが、その識別子の要素は書かれない。ロス `element-id` は宣言されるので I6 は満たす。原因は D10 の「書ける端」の判定で、型の無い要素を書けるものとして扱っていること（`held` の `types.is_empty()`）。再現する入力と選んだ直し方は open-questions B25。直した後、同じ入力と `tests/data` の 12 件で I1〜I5・I7 の違反は無い。
