# SPDX 3.0.1 ⇔ CSAF 2.0（VEX）の対応

CSAF 2.0（OASIS 標準、2022-11）の JSON と、SPDX 3.0.1 の Security プロファイルの対応。実装は `crates/bomsmith-fmt-csaf`、判断は ADR 0008。参照した原典：CSAF 2.0 の仕様と JSON Schema（https://github.com/oasis-tcs/csaf 、コミット c8047c8、`csaf_2.0/prose/csaf-v2-editor-draft.md`・`csaf_2.0/json_schema/csaf_json_schema.json`）。章番号はその仕様のもの。要レビュー（open-questions B24）。

## 1. 文書

| CSAF | SPDX 3.0.1 |
| --- | --- |
| `document` 全体 | `SpdxDocument` の拡張項目 `bomsmith:csaf:document`（JSON のまま。書き出しはこれを使い、`category` を `csaf_vex`、`csaf_version` を `2.0` にする） |
| `document.title` | `SpdxDocument.name` |
| `document.publisher.name` | 作成情報の `createdBy`（Organization） |
| `document.tracking.generator.engine` | 作成情報の `createdUsing`（Tool、名前と版） |
| `document.tracking.current_release_date` | 作成情報の `created`（無ければ `initial_release_date`） |
| 要素の IRI | `<publisher.namespace>/csaf/<tracking.id のファイル名（5.1）>#…`（`document`・`product-<ID>`・`vulnerability-<CVE>`・`statement-<n>-<リスト>-<ID>` など）。名前空間か ID が無ければ `urn:bomsmith:csaf:<ハッシュ>#` |
| `product_tree.product_groups` | 文書の拡張項目 `bomsmith:csaf:product_groups`（読み込みでは各項目の `group_ids` を製品 ID に展開する） |

SPDX 3 から書くとき（CSAF から読んだのでない文書）：`publisher` は作成者の名前と文書 IRI の `#` より前（`category` は `other`）、`title` は文書の名前、`tracking` は ID `BOMSMITH-<文書 IRI からの UUID>`・状態 `final`・版 `1`・日時は作成日時・改訂履歴1件。

## 2. 製品の木

| CSAF | SPDX 3.0.1 |
| --- | --- |
| `branches[]`・`full_product_names[]` の `full_product_name` | `software_Package`（IRI は製品 ID から） |
| 枝 `vendor` の名前 | `suppliedBy`（Organization） |
| 枝 `product_name` の名前 | `name`（枝が無ければ purl の名前、それも無ければ `full_product_name.name`） |
| 枝 `product_version` の名前 | `software_packageVersion`（枝が無ければ purl の版） |
| 枝 `product_version_range` | 拡張項目 `bomsmith:csaf:product_version_range` |
| その他の枝（`architecture` など） | 拡張項目 `bomsmith:csaf:branch:<カテゴリ>`（書き戻さない） |
| `full_product_name.name`（`name` と違うとき） | 拡張項目 `bomsmith:csaf:full_product_name` |
| `product_id` | 拡張項目 `bomsmith:csaf:product_id`（書き出しで、重ならなければ同じ ID を使う。それ以外は `CSAFPID-NNNN`） |
| `product_identification_helper.purl` | `software_packageUrl` |
| `…cpe` | `externalIdentifier`（`cpe:2.3:` で始まれば cpe23、それ以外は cpe22） |
| `…hashes[]` | `verifiedUsing` の `Hash`（`comment` はファイル名）。アルゴリズムは OpenSSL の名前（`sha256`・`sha3-256` など）と SPDX 3 の値を対応させ、対応の無いものは拡張項目 |
| その他の識別の手がかり（`sbom_urls`・`serial_numbers` など） | 拡張項目 `bomsmith:csaf:helper`（JSON） |
| `relationships[]`（X の `category` Y、製品 ID Z） | Z は「Y の中の X」：Z を名指す文は `to`＝Y、`security_assessedElement`＝X。Z の ID は X の拡張項目 `bomsmith:csaf:relationship_id`、`default_component_of` 以外のカテゴリは `bomsmith:csaf:relationship` に残す |

書き出し：文と点数が名指す製品だけを、供給者 → 製品名 → 版の枝にする（版の無いもの、同じ供給者・名前・版の2つ目以降は `full_product_names`）。`to` と評価対象の組は `relationships` の製品にする。

## 3. 脆弱性

| CSAF | SPDX 3.0.1 |
| --- | --- |
| 脆弱性 | `security_Vulnerability`（`name` は CVE、無ければ最初の `ids`、無ければ `title`） |
| `cve` | `externalIdentifier`（cve） |
| `ids[]` | `externalIdentifier`（CVE なら cve、それ以外は securityOther。`system_name` は `issuingAuthority`） |
| `notes[]` の description・summary | `description`・`summary` |
| `release_date` | `security_publishedTime` |
| `references[]` | `externalRef`（`self` は securityAdvisory、それ以外は securityOther） |
| 製品を名指す項目（`product_status`・`flags`・`scores`）と impact の `threats` を除いた全体 | 拡張項目 `bomsmith:csaf:vulnerability`（書き出しの土台。残った `threats`・`remediations` の製品 ID は、出力にある製品に絞り、グループは展開する） |

SPDX 3 から書くとき：`cve`（cve の識別子か CVE 形式の名前）、`ids`（その他の識別子。`system_name` は `issuingAuthority`、無ければ GHSA などの接頭辞から、それも無ければ `Other`）、`notes`（description・summary。どちらも無ければ `spdx3-to-csaf/profile`）、`release_date`、`references`。

## 4. 製品の状態

製品の状態のリストの製品ごとに、VEX の関係を1つ作る（`from`＝脆弱性、`to`＝製品）。`security_vexVersion`＝`tracking.version`、`security_publishedTime`＝`initial_release_date`、`security_modifiedTime`＝`current_release_date`。

| リスト | SPDX 3.0.1 | 書き出し |
| --- | --- | --- |
| `known_not_affected` | `security_VexNotAffectedVulnAssessmentRelationship`（doesNotAffect） | `known_not_affected` |
| `known_affected`・`first_affected`・`last_affected` | `…VexAffected…`（affects） | `known_affected` |
| `fixed`・`first_fixed`・`recommended` | `…VexFixed…`（fixedIn） | `fixed` |
| `under_investigation` | `…VexUnderInvestigation…`（underInvestigationFor） | `under_investigation` |

`first_affected`・`last_affected`・`first_fixed`・`recommended` は `security_statusNotes` に「CSAF product status: <リスト>」と残し、書き出しでそのリストに戻す。同じ状態の2つのリストにある製品は1つの関係にする（先のリストが残る）。

| CSAF | SPDX 3.0.1 |
| --- | --- |
| `flags[].label`（その製品に当たるもの） | `security_justificationType`（5つの値は OpenVEX と同じ1対1） |
| `threats[]`（`category`＝impact）の `details`・`date` | `security_impactStatement`・`security_impactStatementTime`（複数は改行で結ぶ） |
| `remediations[]` の `category`・`details`・`date` | known_affected の製品：`security_actionStatement`＝「<カテゴリ>: <詳細>」（複数は改行）、`security_actionStatementTime` |

書き出し：フラグは justification ごと、impact は文ごと、対処は CSAF から読んだもの（その製品に当たるもの）を優先し、無い製品は action statement の各行を「カテゴリ: 詳細」として分ける（カテゴリが CSAF の値でなければ `mitigation`）。

## 5. 点数と脅威

| CSAF | SPDX 3.0.1 |
| --- | --- |
| `scores[].cvss_v3` | 製品ごとの `security_CvssV3VulnAssessmentRelationship`（hasAssessmentFor。`security_score`＝`baseScore`、`security_severity`＝`baseSeverity`、`security_vectorString`） |
| `scores[].cvss_v2` | `security_CvssV2VulnAssessmentRelationship` |
| （書き出しのみ）`security_ExploitCatalogVulnAssessmentRelationship` | `threats[]`（`category`＝exploit_status、「Listed in the <catalogType> exploit catalog: <locator>」） |
| CVSS v4・EPSS・SSVC | 対応無し（`spdx3-to-csaf/unsupported`） |

## 6. 読み込みの診断

| コード | 内容 |
| --- | --- |
| `csaf/missing-field` | CSAF Base・VEX プロファイルが必須とする項目が無い（4.1・4.5）、製品に ID が無い、関係の項目が足りない |
| `csaf/unknown-product` | 製品の木に無い製品 ID |
| `csaf/duplicate-product-id` | 同じ製品 ID の2つ目以降（最初のものを使う） |
| `csaf/not-affected-reason`・`csaf/affected-action` | VEX プロファイルで、known_not_affected の製品にフラグも impact の脅威も無い、known_affected の製品に対処が無い |
| `csaf/invalid-value` | フラグのラベルが CSAF の値でない |
| `csaf/unsupported-hash` | SPDX 3 に対応の無いハッシュのアルゴリズム（拡張項目に残す、警告） |
| `csaf/version`・`csaf/unknown-field` | `csaf_version` が 2.0 でない、最上位に CSAF に無い項目（いずれも警告） |
| `csaf/syntax` | JSON の誤り |
