# SPDX 3.0.1 ⇔ OpenVEX 0.2.0 のマッピング

OpenVEX は VEX の文（statement）だけを持つ形式で、SBOM ではない。bomsmith は OpenVEX を読んで SPDX 3 の Security プロファイルの要素（脆弱性と VEX の関係）にし、SPDX 3 のグラフ（SPDX 2.3・CycloneDX から読んだものを含む）の VEX の関係を OpenVEX に書く（ADR 0007）。

参照した原典：OpenVEX Specification v0.2.0（https://github.com/openvex/spec の `OPENVEX-SPEC.md`、コミット `93139bd`、2026-10-30）と同じリポジトリの JSON Schema（`openvex_json_schema.json`、同梱）。SPDX 3.0.1 の Security プロファイル（https://spdx.github.io/spdx-spec/v3.0.1/model/Security/）。VEX の最小要件は CISA の Minimum Requirements for VEX（2023-04）。

## 1. 文書

| OpenVEX | SPDX 3.0.1 |
| --- | --- |
| 文書 | `SpdxDocument`（spdxId は `@id`）。`rootElement` は VEX の関係（文）、`element` は作った要素すべて |
| `@id` | 文書の IRI。bomsmith が作る IRI（脆弱性・部品・文・作成者）はこの下に置く（`<@id>#statement-<番号>` など）。IRI でなければ誤り `openvex/missing-field` にし、ファイル名のハッシュから作る |
| `author` | `CreationInfo.createdBy` の `Agent`（`名前 <メール>` ならメールを `externalIdentifier` の email に） |
| `timestamp` | `CreationInfo.created`（UTC・秒までに直す） |
| `tooling` | `CreationInfo.createdUsing` の `Tool` |
| `role`・`last_updated`・`version` | 文書の拡張項目 `bomsmith:openvex:role` など（SPDX 3 に場所が無い。書き戻す） |

## 2. 文

1つの文を1つの VEX の関係にする。

| OpenVEX の `status` | SPDX 3.0.1 の型 | `relationshipType` |
| --- | --- | --- |
| `not_affected` | `security_VexNotAffectedVulnAssessmentRelationship` | `doesNotAffect` |
| `affected` | `security_VexAffectedVulnAssessmentRelationship` | `affects` |
| `fixed` | `security_VexFixedVulnAssessmentRelationship` | `fixedIn` |
| `under_investigation` | `security_VexUnderInvestigationVulnAssessmentRelationship` | `underInvestigationFor` |

| OpenVEX | SPDX 3.0.1 |
| --- | --- |
| `@id` | 関係の spdxId（無ければ `<文書>#statement-<番号>`） |
| `vulnerability` | `from` の `security_Vulnerability`（下記） |
| `products` | `to`（下記） |
| `products[].subcomponents` | `security_assessedElement`。SPDX 3 は関係ごとに1つなので、部品が複数あれば部品ごとに関係を分ける（`<文の IRI>-<番号>`） |
| `timestamp`・`last_updated` | `security_publishedTime`・`security_modifiedTime`（UTC・秒まで） |
| `version` | `security_vexVersion` |
| `status_notes` | `security_statusNotes` |
| `justification` | `security_justificationType`（下表。5つとも一対一） |
| `impact_statement` | `security_impactStatement` |
| `action_statement`・`action_statement_timestamp` | `security_actionStatement`・`security_actionStatementTime` |
| `supplier` | `suppliedBy` の `Agent` |

| OpenVEX の `justification` | SPDX 3.0.1 の `VexJustificationType` |
| --- | --- |
| `component_not_present` | `componentNotPresent` |
| `vulnerable_code_not_present` | `vulnerableCodeNotPresent` |
| `vulnerable_code_not_in_execute_path` | `vulnerableCodeNotInExecutePath` |
| `vulnerable_code_cannot_be_controlled_by_adversary` | `vulnerableCodeCannotBeControlledByAdversary` |
| `inline_mitigations_already_exist` | `inlineMitigationsAlreadyExist` |

文の製品を文書から受け継ぐ書き方（OpenVEX の Inheritance、in-toto などの包む文書の主題）は読まない。製品の無い文は誤り `openvex/missing-field` にして読まない。

## 3. 脆弱性

| OpenVEX | SPDX 3.0.1 |
| --- | --- |
| `vulnerability.@id` | 脆弱性の spdxId（無ければ `<文書>#vulnerability-<名前のハッシュ>`。同じ名前は文書の中で1つの要素） |
| `name` | `name` と、`externalIdentifier`（CVE の形なら `cve`、それ以外は `securityOther`） |
| `description` | `description` |
| `aliases` | `externalIdentifier`（同じく `cve` か `securityOther`） |

## 4. 製品と部品

| OpenVEX | SPDX 3.0.1 |
| --- | --- |
| 識別子・ハッシュを持つもの、`@id` が purl のもの | `software_Package`。spdxId は `@id`（purl でない IRI のとき）、そうでなければ `<文書>#component-<内容のハッシュ>` |
| `identifiers.purl`（または purl の `@id`） | `software_packageUrl` |
| `identifiers.cpe23`・`cpe22` | `externalIdentifier` の `cpe23`・`cpe22` |
| `hashes` | `verifiedUsing` の `Hash`（`sha-256`→`sha256` など）。`blake2s-256` は SPDX 3 に無いので警告 `openvex/unsupported-hash` にし、拡張項目に残す |
| `@id` だけ（purl でない IRI） | 他の文書の要素への参照：その IRI をそのまま `to` などに使い、文書の `import` の `ExternalMap` で宣言する。SBOM と merge すると、同じ IRI の要素に VEX が付く |

## 5. SPDX 3.0.1 → OpenVEX

上の対応を逆にたどる。加えて次を決める。

- 書くのは4つの VEX の関係だけ。パッケージやファイルなど VEX でない要素は書かず、ロスにもしない（OpenVEX は SBOM ではない）。VEX の関係が1つも無ければ、OpenVEX は文を1つ以上要求するので、変換は誤りで終わる。
- 文書の `@id` は `SpdxDocument` の IRI（無ければ文の IRI から作った決定的な `urn:uuid:`）。`author` は作成者（`名前 <メール>`）、無ければ `NOASSERTION`。`version` は拡張項目、無ければ 1。
- 製品の `@id` は purl があれば purl、無ければ要素の IRI。`identifiers` に purl・cpe23・cpe22（各1つ）、`hashes` に対応するハッシュ。`security_assessedElement` は各製品の `subcomponents` にする。
- 脆弱性の `name` は `name`、無ければ cve の識別子、無ければ最初の識別子。他の `cve`・`securityOther` の識別子は `aliases`。
- 文は IRI の順に並べる（出力は決定的）。
- ロス（`spdx3-to-openvex/unsupported`。OpenVEX の JSON Schema が他のフィールドを許さないので、選べるのは drop か fail だけ）：VEX でない評価（CVSS v2・v3・v4、EPSS、SSVC、悪用カタログ）、VEX の文が無い脆弱性（状態が無い。CycloneDX の `analysis` の無い脆弱性など）、`security_withdrawnTime`、`security_impactStatementTime`、整数でない `security_vexVersion`、OpenVEX に無い理由。

## 6. 検査

読み込みでは、OpenVEX の JSON Schema（文ごとと、文以外の文書のフィールド）で検査し（`openvex/schema`）、加えて次を報告する。

| コード | 内容 |
| --- | --- |
| `openvex/not-affected-reason` | `not_affected` の文に `justification` も `impact_statement` も無い（誤り。OpenVEX と CISA の最小要件で必須） |
| `openvex/affected-action` | `affected` の文に `action_statement` が無い（誤り。同） |
| `openvex/missing-field` | 文書の `@id`、文の `status`・製品、脆弱性の `name`、部品の `@id`・`identifiers` が無い |
| `openvex/invalid-value` | `status`・`justification` が OpenVEX の値でない |
| `openvex/invalid-iri` | 部品の `@id` が IRI でない（識別子から IRI を作る） |
| `openvex/unsupported-hash` | SPDX 3 に無いハッシュ（`blake2s-256`） |
| `openvex/syntax` | JSON の構文誤り |

## 7. 確認

- AGL Vimba 22.0.1 の SPDX 3（Yocto の VEX を持つ）を OpenVEX にすると 391 文（fixed 285、not_affected 105、affected 1）になり、OpenVEX の JSON Schema に合う。同じ SBOM の CycloneDX（カーネルモジュールを除く 5,631 部品）を Grype 0.121.0 にかけると、OpenVEX を `--vex` で渡したときに 8,488 件のうち 4,254 件が抑止された（fixed 3,208、not_affected 1,046）。Yocto のバイナリパッケージはレシピと同じ purl を持つので、レシピに付いた VEX がバイナリパッケージの検出に当たる（2026-11-03）。
