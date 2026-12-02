# SPDX 3.0.1 ⇔ CycloneDX 1.6 のマッピング

- 状態：**要レビュー**（open-questions B1・B2）。人間の確認前の草案として実装している。
- 原典：CycloneDX 1.6 JSON Schema（`schema/bom-1.6.schema.json`、https://github.com/CycloneDX/specification コミット `ad83dae`、Apache-2.0）、SPDX 3.0.1 公式モデル。両者の公式の対応表は無いため、すべて bomsmith の判断である。
- 読み込みは 1.6 と 1.7 を受け付け（1.5 以前は 1.6 として読み、警告）、書き出しは 1.6。ただし元が CycloneDX 1.7 の文書は 1.7 として書き戻す（1.7 にしかないフィールドが 1.6 のスキーマに通らないため）。
- 検証：CycloneDX 公式サンプル（https://github.com/CycloneDX/bom-examples コミット `7d9172d`、CC0-1.0、`cargo xtask fetch-testdata` で取得）のうち 1.4〜1.7 の52件で、CycloneDX → SPDX 3 → CycloneDX がフィールド単位で元と一致する（違いは UTC への時刻の正規化と `specVersion` だけ。`crates/bomsmith-fmt-cdx/tests/cdx.rs`）。spdx-examples の SPDX 2/3 文書56件の CycloneDX 出力は、すべて CycloneDX 1.6 の JSON Schema と bomsmith の検証を通り、2回目の変換で同じバイト列になる。

## 1. 方針

1. **CycloneDX → SPDX 3 はロスを出さない**。対応の無いフィールドは、SPDX 3 の Extension プロファイルの `extension_CdxPropertiesExtension` に入れる（B2）。CycloneDX の `properties` は元の名前の項目に、それ以外のフィールドは名前 `bomsmith:cdx:<フィールド名>`、値は元の JSON（文字列化）の項目にする。
2. **CycloneDX に書き戻すとき、`bomsmith:cdx:*` の項目は元のフィールドに戻す**。これで CycloneDX → SPDX 3 → CycloneDX は元の情報を保つ。
3. **SPDX 3 → CycloneDX で表せない情報はロス**（`spdx3-to-cdx/unsupported`）。annotate を選ぶと、コンポーネント（または `metadata`）の `properties` に `bomsmith:spdx3:<プロパティ>` として残す。

## 2. 文書

| CycloneDX | SPDX 3.0.1 |
| --- | --- |
| `serialNumber`（`urn:uuid:…`） | 名前空間 `<serialNumber>#`。無ければ `urn:bomsmith:cdx:<ファイル名のハッシュ>#` |
| BOM 全体 | `SpdxDocument`（`<名前空間>SPDXRef-DOCUMENT`）と `software_Sbom`（`<名前空間>SPDXRef-Sbom`、`rootElement`＝`metadata.component`）。文書の `rootElement` はその Sbom 1つ（Yocto の SPDX 3 と同じ形。利用者の判断、`docs/open-questions.md` B21） |
| `metadata.timestamp` | `CreationInfo.created` |
| `metadata.authors[]` | `Person`（`name`、`email` は `externalIdentifier`）を `createdBy` |
| `metadata.manufacturer.name`（1.6、BOM を作った組織） | `Organization` を `createdBy`（元の JSON は拡張項目にも残す）。逆向きでは、`createdBy` の最初の `Organization` を `metadata.manufacturer` にし、2つ目以降はロス（SPDX 2 の `Creator: Organization:` が CycloneDX で落ちていた） |
| `metadata.tools.components[]`（1.4 形式の `tools[]` も） | `Tool` を `createdUsing`（名前は `name-version`）。著者が無ければ同名の `SoftwareAgent` を `createdBy`。逆向きでは、`name-版`（最後の `-` の後が数字か `v`＋数字。SPDX 2 の 6.8 の書き方）を `name` と `version` に分ける |
| `metadata.lifecycles[].phase` | `software_sbomType`：design→design、pre-build→source、build→build、post-build→deployed、operations→runtime、discovery→analyzed、decommission→（拡張） |
| `metadata.component` | パッケージ（3章）。Sbom の `rootElement`。無いときは最上位の部品とサービスを Sbom の `rootElement` にし、そのことを `SpdxDocument` の拡張の印（`bomsmith:cdx-roots`）で残す（書き戻すとき `metadata.component` を作らない）。部品もサービスも無い BOM は Sbom が空になる |
| `metadata.licenses` | `SpdxDocument.dataLicense`。項目が複数、または `license.id` でも `expression` でもない項目があるときは、元の JSON を拡張項目 `bomsmith:cdx:metadata.licenses` にも残す |
| `version`、`specVersion`、`metadata.supplier`・`manufacturer`（上の対応に加えて）・`manufacture`、`compositions`（4章で使う分以外）、`formulation`、`declarations`、`definitions`、`signature`、文書の `properties` | `SpdxDocument` の拡張項目 |
| 文書の `externalReferences` | `SpdxDocument` の `externalRef` |
| `services[]` | `software_Package`（`name`・`software_packageVersion`・`description`、`provider` は `suppliedBy`）。`comment` にサービスである旨を書き、元の JSON は拡張項目 `bomsmith:cdx:service` に残す。入れ子の `services` も同じく要素にし、拡張項目 `bomsmith:cdx:nestedService` で印を付ける。他のツールと違う扱いで、理由は ADR 0004 |
| 無い `metadata.timestamp`・`serialNumber`、空の `components` などの配列 | 拡張項目に `null`／`[]` として記録し、書き戻すときに補わない |

## 3. コンポーネント

| CycloneDX | SPDX 3.0.1 |
| --- | --- |
| `type` が `file` | `software_File`（`software_fileKind`＝`file`） |
| その他の `type` | `software_Package`。`software_primaryPurpose`：application・framework・library・container・platform・firmware・device はそのまま、operating-system→operatingSystem、device-driver→deviceDriver、machine-learning-model→model、data→data、cryptographic-asset→other（＋拡張） |
| `bom-ref` | IRI `<名前空間><bom-ref をパーセント符号化>`。無ければ `<名前空間>bomsmith-<位置のハッシュ>` |
| `name`・`version`・`description` | `name`・`software_packageVersion`・`description`。`purl` が npm・Composer で `group` があるときは、名前を `group/name`（`@babel/core`）にする（SPDX のツールの名前の付け方。名前で照合するスキャナが `core` では見つけられない：Grype で脆弱性が4件減っていた）。書き戻すときは `group/` を除く（判断）。`software_packageVersion` は SPDX 3 ではパッケージにしか無いので、`type` が `file` の `version` は元の JSON を拡張項目 `bomsmith:cdx:version` に残す |
| `supplier.name` | `suppliedBy`（`Organization`） |
| `manufacturer.name`（1.6）、`authors[]` | `originatedBy`（`Organization`／`Person`） |
| `hashes[]` | `verifiedUsing`（`Hash`。MD5→md5、SHA-1→sha1、SHA-256→sha256、SHA-384、SHA-512、SHA3-256→sha3_256、SHA3-384、SHA3-512、BLAKE2b-256→blake2b256、BLAKE2b-384、BLAKE2b-512、BLAKE3→blake3） |
| `licenses`（`acknowledgement` が concluded のもの） | `hasConcludedLicense` 関係 |
| `licenses`（それ以外） | `hasDeclaredLicense` 関係。`expression` はそのまま、`license.id` の列は `AND` でつなぐ、`license.name` は `LicenseRef-<名前>` の `CustomLicense` |
| `licenses` の対応が正確でないとき（同じ種類の項目が複数、`acknowledgement` が無い、`text`・`url` などがある、空の配列） | 上の関係に加えて、元の JSON を拡張項目 `bomsmith:cdx:licenses` に残す |
| `copyright` | `software_copyrightText` |
| `purl` | `software_packageUrl`（`file` では拡張項目 `bomsmith:cdx:purl`） |
| `cpe` | `externalIdentifier`（`cpe:2.3:` なら cpe23、`cpe:/` なら cpe22）。逆向きで CPE が複数あるときは、文書に現れた順で最初のものを `cpe` にする（Yocto は NVD に合う CPE を先頭に並べ、スキャナは `cpe` しか読まないため。辞書順で選ぶと curl が `curl:curl` になり、Grype の検出が 40 件から 0 件に落ちた）。2つ目以降の CPE 2.3 はプロパティ `syft:cpe23` にする（Syft が書き、Syft・Grype が CPE として読む形。読み込みでも `syft:cpe23` を CPE にする）。2つ目以降の CPE 2.2 はロス |
| `omniborId[]`・`swhid[]` | `software_contentIdentifier`（gitoid・swhid） |
| `externalReferences[]` | 下表の `externalRef`。最初の `website` は `software_homePage`、最初の `distribution` は `software_downloadLocation` にも入れる（パッケージだけ）。`url`・`type`・`comment` 以外の項目（`hashes`、1.7 の `properties` など）がある、または型が他の型と同じ SPDX 3 の型になる（`exploitability-statement` など）ときは、元の JSON を拡張項目 `bomsmith:cdx:externalReferences` にも残す |
| `mime-type` | `contentType`（SPDX 3 ではファイルにしか無いので、`file` 以外では拡張項目 `bomsmith:cdx:mime-type`） |
| `components[]`（入れ子） | 親からの `contains` 関係 |
| `properties[]` | 拡張項目（元の名前） |
| `group`・`scope`・`publisher`・`swid`・`pedigree`・`evidence`・`releaseNotes`・`modelCard`・`data`・`cryptoProperties`・`tags`・`modified`・`author`・`signature` | 拡張項目 `bomsmith:cdx:<名前>` |

外部参照の型：vcs→vcs、issue-tracker→issueTracker、website→altWebPage、advisories→securityAdvisory、mailing-list→mailingList、social→socialMedia、chat→chat、documentation→documentation、support→support、source-distribution→sourceArtifact、distribution→altDownloadLocation、license→license、build-meta→buildMeta、build-system→buildSystem、release-notes→releaseNotes、security-contact→securityPolicy、attestation→secureSoftwareAttestation、threat-model→securityThreatModel、adversary-model→securityAdversaryModel、risk-assessment→riskAssessment、vulnerability-assertion・exploitability-statement→vulnerabilityExploitabilityAssessment、pentest-report→securityPenTestReport、static-analysis-report→staticAnalysisReport、dynamic-analysis-report→dynamicAnalysisReport、runtime-analysis-report→runtimeAnalysisReport、component-analysis-report→componentAnalysisReport、certification-report→certificationReport、quality-metrics→qualityAssessmentReport、rfc-9116→securityPolicy、その他→other（元の型は `comment` の先頭に `cdx:<型>` として残す）。

## 4. 依存関係・構成・脆弱性・注釈

| CycloneDX | SPDX 3.0.1 |
| --- | --- |
| `dependencies[]` の `ref`→`dependsOn[]` | `dependsOn` 関係（`ref` から各 `dependsOn` へ、1つの関係に `to` を並べる） |
| `dependsOn` が空 | `to`＝`NoneElement`、`completeness`＝`complete`（CycloneDX は依存の無いものを空で書く）。キーそのものが無いときも同じに読み、拡張項目 `bomsmith:cdx:dependency.dependsOn` で印を付ける |
| `dependencies[].provides` | `ref` の要素の拡張項目 `bomsmith:cdx:dependency.provides` |
| BOM-Link（`urn:cdx:<serialNumber>/<version>#<bom-ref>`）への参照 | その URN を IRI のまま使い（`#` の後はパーセント符号化）、`SpdxDocument.import` の `ExternalMap`（`externalSpdxId`）で他の文書の要素として宣言する。指す先の BOM と一緒に merge すると、その要素になる（formats.md §11） |
| `metadata.component` もコンポーネントも無い BOM（CycloneDX VEX） | `software_Sbom` の `rootElement` は脆弱性 |
| `compositions[]` の `dependencies` と `aggregate` | その要素の `dependsOn` 関係の `completeness`：complete→complete、incomplete・incomplete_*・partial→incomplete、unknown・not_specified→noAssertion |
| `vulnerabilities[]` | `security_Vulnerability`（`name`＝`id`、`id` を `externalIdentifier`（CVE なら cve、それ以外は securityOther。`source.url` は `identifierLocator`）、`description`、`security_publishedTime`・`security_modifiedTime`）。元の JSON は拡張項目にも残し、書き出しではそれを使う（`bom-ref` と `affects[].ref` は、まとめや BOM-Link の解決で要素の名前が変わっていれば今の名前に直し、元の JSON に無い対象は足す）。IRI は `bom-ref` から、無ければ内容のハッシュから作る（同じ `id` の項目が分析ごとに並ぶことがあるため、`id` は使わない） |
| `affects[]` と `analysis.state` | exploitable→`security_VexAffectedVulnAssessmentRelationship`（`affects`、`security_actionStatement`＝`analysis.detail`、無ければ `response` を並べた文字列）、not_affected・false_positive→`…VexNotAffected…`（`doesNotAffect`、`security_impactStatement`＝`detail`。`analysis.justification` は下の表で `security_justificationType` に、対応の無い値は `impactStatement` に「CycloneDX justification: <値>」として残す。`detail` も `justification` も無いときは「CycloneDX analysis state: <値>」）、resolved・resolved_with_pedigree→`…VexFixed…`（`fixedIn`）、in_triage→`…VexUnderInvestigation…`（`underInvestigationFor`）、`analysis` 無し→`hasAssociatedVulnerability`（要素から脆弱性へ） |
| `annotations[]` | `Annotation`（`subject`＝各 `subjects`、`statement`＝`text`、作成情報は `timestamp` と `annotator`）。`annotator` が種類と名前だけで表せない（連絡先、コンポーネントの版、サービスなど）ときは、元の JSON を拡張項目 `bomsmith:cdx:annotator` にも残す |

VEX の理由（`analysis.justification` ↔ `security_justificationType`）：

| CycloneDX | SPDX 3.0.1 |
| --- | --- |
| `code_not_present` | `vulnerableCodeNotPresent` |
| `code_not_reachable` | `vulnerableCodeNotInExecutePath` |
| `protected_by_mitigating_control` | `inlineMitigationsAlreadyExist` |
| `requires_configuration`・`requires_dependency`・`requires_environment`・`protected_by_compiler`・`protected_at_runtime`・`protected_at_perimeter` | 対応無し（`impactStatement` に残す） |
| 対応無し（ロス） | `componentNotPresent`・`vulnerableCodeCannotBeControlledByAdversary` |

`componentNotPresent` は CycloneDX では部品を `affects` に挙げないことで表すため、対応させない（判断）。

## 5. SPDX 3.0.1 → CycloneDX 1.6

上の対応を逆にたどる。加えて次を決める。

- `serialNumber` は、名前空間が `urn:uuid:` ならそれ、そうでなければ文書の IRI のハッシュから作った UUID（決定的）。`version` は 1。
- `metadata.component` は `SpdxDocument`（無ければ `Sbom`）の最初の `rootElement`。文書の根が Sbom なら、その Sbom の `rootElement` も候補にする（Yocto の SPDX 3）。
- 脆弱性の `id` は `name`、無ければ `externalIdentifier` の識別子（cve を優先）。`analysis.detail` は VEX の関係の `security_impactStatement`・`security_actionStatement`・`security_statusNotes` の最初にあるもの。
- パッケージとファイルをコンポーネントにする。`contains` の子が親を1つだけ持つときは入れ子にし、そうでなければ平らに並べる。ただし `metadata.component`（根）の子は入れ子にせず最上位の `components` に置き、プロパティ `bomsmith:cdx-contained-by`（値は根の `bom-ref`）で `contains` を残す（読み戻すと `contains` に戻る）。スキャナは `metadata.component` の下を読まないため（OSV-Scanner は syft のディレクトリの根の下に入れたパッケージを1つも見つけなかった。`docs/notes/scanners.md`）。CycloneDX から読んだ BOM で元から `metadata.component` の下に部品があったもの（cdxgen の Go のワークスペース）は、その印（`bomsmith:cdx-nested-in-metadata`）を残して元どおり入れ子にする。
- 作成者などの `email` は、メールアドレスの形（`ローカル部@ドメイン`、空白・`<>`・`,` を含まない）のときだけ書く。そうでない値（syft の `名前 (A <a@x>, B <b@y>)` から読んだもの）は名前の後に括弧で付ける（スキーマの `idn-email` に合わないため）。
- `bom-ref` は、IRI が名前空間の下にあれば残りの部分（パーセント符号化を戻す）、そうでなければ IRI そのもの。
- `dependsOn` 関係を `dependencies` に、`completeness` を `compositions` に戻す。`NoneElement` への関係は空の `dependsOn`。
- 宣言・結論のライセンスは `licenses` に `acknowledgement` 付きで書く（式が1つなら `expression`）。1.7 で書くときは、ライセンスと式を1つの `licenses` に並べられるので、すべて書く（1.6 ではどちらか一方で、合わないものはロス）。
- この文書の独自ライセンス（`CustomLicense`）1つだけを指す式（`LicenseRef-…`）は、`license.name`（と `text`）で書く。
- ライセンスの構造（ExpandedLicensing の集合と演算子）は、SPDX 2.3 と同じ規則で1つの式にする（`docs/mapping/spdx2-spdx3.md` の 8 節）。式の中の `CustomLicense`・`CustomLicenseAddition` は `LicenseRef-`・`AdditionRef-` の識別子だけになるので、本文はロス（`simplelicensing_licenseText`）。
- 文書の `dataLicense` は、単純な ID なら `metadata.licenses` の `license.id`、それ以外は `expression` にする。
- 値の無い CycloneDX のプロパティ（`value` は省略できる）は、拡張項目でも値を持たず、書き戻すときも `value` を書かない。
- `metadata.timestamp` は UTC（`Z`）で書く（`+00:00` などの時差付きの表記は同じ時刻の `Z` になる）。
- `summary`・`comment`・`software_sourceInfo`・`software_attributionText`・`releaseTime`・`builtTime`・`validUntilTime`・`supportLevel` など、CycloneDX に場所の無いプロパティはロス（`spdx3-to-cdx/unsupported`）。値が入れ子のノード（例：`ai_hyperparameter` の `DictionaryEntry`）は `key=… value=…` の形で記す。
- `dependsOn`・`contains`・ライセンス・`describes`・VEX 以外の関係、ライフサイクルの範囲、対応の無い要素（ビルドなど）、`PackageVerificationCode` などハッシュでない `verifiedUsing`、2つ目以降の CPE 2.2 もロス（2.3 は `syft:cpe23`、`cpe` の行）。annotate は `bomsmith:spdx3:relationship` などのプロパティ（名前と値で並べる）。
- `bomsmith:cdx:*` の拡張項目は、ハブから組み立てた値より優先して元のフィールドに戻す（CycloneDX → SPDX 3 → CycloneDX で元を保つため）。
- ライセンス：CycloneDX は「ライセンスの列」か「式1つ」のどちらかしか持てない。宣言されたライセンス（無ければ最初のもの）が License List の識別子か `CustomLicense` なら列にし、識別子でない式は落とす。そうでなければその式1つにし、残りを落とす（どちらもロス）。`NOASSERTION` は書かない。`NONE` はロス。
- `externalReferences` の `url` は、空白と制御文字をパーセント符号化する（CycloneDX の `iri-reference` が許さないため。Yocto の `downloadLocation` に空白を含む URL がある）。他の文字は書かれたまま。
- `contentType` は `type/subtype` だけを `mime-type` に書く（CycloneDX の形式はパラメータを許さない）。パラメータがあればロス。
- `dependsOn` の端が書き出せる要素（コンポーネント、サービス、BOM-Link、名前空間の下の型の無い参照）でなければ、その端をロスにする（他の文書の要素を指す依存など）。
- 読み込みで作った `bom-ref`（`bomsmith-` と16桁の16進）は、他から参照されていなければ書かない。
- 並びは決定的：コンポーネント・依存・脆弱性は `bom-ref`（または IRI）の順。元の配列の順は保たない。

## 6. 未確定の点（レビューで決めること）

1. `license.id` が複数並ぶときの結合（現状：`AND`）。
2. ~~`SpdxDocument` と `Sbom` の両方を作ること~~ → 利用者の判断で決定：文書の根を Sbom にする（B21）。
3. 拡張項目の名前空間 `bomsmith:cdx:` と、値を JSON 文字列で持つこと。
4. VEX の `actionStatement` が無いときの補い方。
5. ~~サービスを `software_Package` として表すこと~~ → 利用者の判断で決定（ADR 0004）。
6. 元が 1.7 の文書を 1.7 で書き戻すこと（spec は「1.6 以上」）。
7. 拡張項目による書き戻しを、ハブの値より優先すること（ハブを編集した後に CycloneDX へ書くと、古い拡張項目の値が勝つ）。
