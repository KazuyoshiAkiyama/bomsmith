# Mapping between SPDX 3.0.1 and CSAF 2.0 (VEX)

Correspondence between CSAF 2.0 JSON (OASIS standard, 2022-11) and the SPDX 3.0.1 Security profile. The implementation is `crates/bomsmith-fmt-csaf`. The decision is ADR 0008. Sources. The CSAF 2.0 specification and JSON Schema (https://github.com/oasis-tcs/csaf, commit c8047c8, `csaf_2.0/prose/csaf-v2-editor-draft.md` and `csaf_2.0/json_schema/csaf_json_schema.json`). Section numbers are those of that specification. Needs review (open-questions B24).

## 1. Document

| CSAF | SPDX 3.0.1 |
| --- | --- |
| The whole `document` | An extension property of `SpdxDocument`, `bomsmith:csaf:document` (kept as JSON). Writing uses this value, sets `category` to `csaf_vex`, and sets `csaf_version` to `2.0`. |
| `document.title` | `SpdxDocument.name` |
| `document.publisher.name` | `createdBy` in the creation information (an Organization) |
| `document.tracking.generator.engine` | `createdUsing` in the creation information (a Tool, name and version) |
| `document.tracking.current_release_date` | `created` in the creation information. If it is absent, use `initial_release_date`. |
| Element IRIs | `<publisher.namespace>/csaf/<file name of tracking.id (5.1)>#…` (`document`, `product-<ID>`, `vulnerability-<CVE>`, `statement-<n>-<list>-<ID>`, and similar). If the namespace or the id is absent, `urn:bomsmith:csaf:<hash>#`. |
| `product_tree.product_groups` | A document extension property, `bomsmith:csaf:product_groups`. On read, each entry's `group_ids` are expanded to product ids. |

When writing from SPDX 3 a document that was not read from CSAF, `publisher` is the creator's name and the document IRI up to but not including `#` (`category` is `other`). `title` is the document name. `tracking` uses id `BOMSMITH-<UUID from the document IRI>`, status `final`, version `1`, the creation time as the dates, and one revision-history entry.

## 2. Product tree

| CSAF | SPDX 3.0.1 |
| --- | --- |
| `full_product_name` of `branches[]` and of `full_product_names[]` | `software_Package` (the IRI comes from the product id) |
| Name of a `vendor` branch | `suppliedBy` (an Organization) |
| Name of a `product_name` branch | `name`. If there is no such branch, the purl name. If that is also absent, `full_product_name.name`. |
| Name of a `product_version` branch | `software_packageVersion`. If there is no such branch, the purl version. |
| A `product_version_range` branch | Extension property `bomsmith:csaf:product_version_range` |
| Other branches, such as `architecture` | Extension property `bomsmith:csaf:branch:<category>`. These are not written back. |
| `full_product_name.name`, when it differs from `name` | Extension property `bomsmith:csaf:full_product_name` |
| `product_id` | Extension property `bomsmith:csaf:product_id`. On write, reuse the same id when it does not collide. Otherwise use `CSAFPID-NNNN`. |
| `product_identification_helper.purl` | `software_packageUrl` |
| `…cpe` | `externalIdentifier` (`cpe23` when it starts with `cpe:2.3:`, otherwise `cpe22`) |
| `…hashes[]` | A `Hash` in `verifiedUsing` (`comment` is the file name). Map OpenSSL algorithm names (`sha256`, `sha3-256`, and similar) to SPDX 3 values. An algorithm with no mapping stays in an extension property. |
| Other identification helpers, such as `sbom_urls` and `serial_numbers` | Extension property `bomsmith:csaf:helper` (JSON) |
| `relationships[]` (category Y of X, product id Z) | Z is "X inside Y". A statement that names Z has `to` = Y and `security_assessedElement` = X. Z's id is the extension property `bomsmith:csaf:relationship_id` on X. A category other than `default_component_of` is kept in `bomsmith:csaf:relationship`. |

On write, only products named by a statement or by a score become branches, in the order supplier, then product name, then version. A product with no version, and every product after the first with the same supplier, name, and version, goes in `full_product_names`. A pair of `to` and the assessed element becomes a product in `relationships`.

## 3. Vulnerability

| CSAF | SPDX 3.0.1 |
| --- | --- |
| A vulnerability | `security_Vulnerability`. `name` is the CVE, otherwise the first `ids` entry, otherwise `title`. |
| `cve` | `externalIdentifier` (cve) |
| `ids[]` | `externalIdentifier` (cve when it is a CVE, otherwise securityOther). `system_name` is `issuingAuthority`. |
| description and summary in `notes[]` | `description` and `summary` |
| `release_date` | `security_publishedTime` |
| `references[]` | `externalRef` (`self` is securityAdvisory, anything else is securityOther) |
| The vulnerability object, excluding entries that name a product (`product_status`, `flags`, and `scores`) and excluding impact `threats` | Extension property `bomsmith:csaf:vulnerability`. This is the base for writing. Product ids that remain in `threats` and `remediations` are limited to products present in the output, and groups are expanded. |

When writing from SPDX 3, emit `cve` (a cve identifier, or a name in CVE form), `ids` (the other identifiers; `system_name` is `issuingAuthority`, otherwise a prefix such as GHSA, otherwise `Other`), `notes` (description and summary; if both are absent, `spdx3-to-csaf/profile`), `release_date`, and `references`.

## 4. Product status

For each product in a product-status list, create one VEX relationship (`from` = the vulnerability, `to` = the product). `security_vexVersion` = `tracking.version`. `security_publishedTime` = `initial_release_date`. `security_modifiedTime` = `current_release_date`.

| List | SPDX 3.0.1 | On write |
| --- | --- | --- |
| `known_not_affected` | `security_VexNotAffectedVulnAssessmentRelationship` (doesNotAffect) | `known_not_affected` |
| `known_affected`, `first_affected`, and `last_affected` | `…VexAffected…` (affects) | `known_affected` |
| `fixed`, `first_fixed`, and `recommended` | `…VexFixed…` (fixedIn) | `fixed` |
| `under_investigation` | `…VexUnderInvestigation…` (underInvestigationFor) | `under_investigation` |

`first_affected`, `last_affected`, `first_fixed`, and `recommended` are kept in `security_statusNotes` as `CSAF product status: <list>`, and writing returns the product to that list. A product that appears in two lists of the same status becomes one relationship. The earlier list is the one that remains.

| CSAF | SPDX 3.0.1 |
| --- | --- |
| `flags[].label` that applies to that product | `security_justificationType`. The five values are the same one-to-one mapping as OpenVEX. |
| `details` and `date` of a `threats[]` entry whose `category` is impact | `security_impactStatement` and `security_impactStatementTime`. Several values are joined with newlines. |
| `category`, `details`, and `date` of `remediations[]` | For a product in known_affected, `security_actionStatement` is `<category>: <details>` (several values use newlines), and `security_actionStatementTime`. |

On write, flags are grouped by justification, and impact statements are grouped by statement. For remediation, prefer what was read from CSAF and applies to that product. For a product that has none, split each line of the action statement into `category: details`. If the category is not a CSAF value, use `mitigation`.

## 5. Scores and threats

| CSAF | SPDX 3.0.1 |
| --- | --- |
| `scores[].cvss_v3` | One `security_CvssV3VulnAssessmentRelationship` per product (hasAssessmentFor). `security_score` = `baseScore`, `security_severity` = `baseSeverity`, and `security_vectorString`. |
| `scores[].cvss_v2` | `security_CvssV2VulnAssessmentRelationship` |
| `security_ExploitCatalogVulnAssessmentRelationship` (write only) | `threats[]` with `category` = exploit_status, and the text `Listed in the <catalogType> exploit catalog: <locator>`. |
| CVSS v4, EPSS, and SSVC | No correspondence (`spdx3-to-csaf/unsupported`). |

## 6. Read diagnostics

| Code | Meaning |
| --- | --- |
| `csaf/missing-field` | A field required by the CSAF Base profile or the VEX profile is absent (4.1 and 4.5), a product has no id, or a relationship entry is missing a field. |
| `csaf/unknown-product` | A product id that is not in the product tree. |
| `csaf/duplicate-product-id` | A second or later occurrence of the same product id. The first one is used. |
| `csaf/not-affected-reason` and `csaf/affected-action` | Under the VEX profile, a known_not_affected product has neither a flag nor an impact threat, or a known_affected product has no remediation. |
| `csaf/invalid-value` | A flag label is not a CSAF value. |
| `csaf/unsupported-hash` | A hash algorithm with no SPDX 3 correspondence. It is kept in an extension property. This is a warning. |
| `csaf/version` and `csaf/unknown-field` | `csaf_version` is not 2.0, or a top-level field is not a CSAF field. Both are warnings. |
| `csaf/syntax` | The JSON is not valid. |
