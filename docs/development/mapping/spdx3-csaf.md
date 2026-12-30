# Mapping between SPDX 3.0.1 and CSAF 2.0 (VEX)

Correspondence between CSAF 2.0 JSON (OASIS standard, 2022-11) and the SPDX 3.0.1 Security profile. The decisions are B24 and B78. bomsmith reads and writes only documents with the `category` `csaf_vex` and the `csaf_version` `2.0`, and ignores a document of another category with a warning that names it. Sources. The CSAF 2.0 specification and JSON Schema (https://github.com/oasis-tcs/csaf, commit c8047c8, `csaf_2.0/prose/csaf-v2-editor-draft.md` and `csaf_2.0/json_schema/csaf_json_schema.json`). Section numbers are those of that specification.

## 1. Document

| CSAF | SPDX 3.0.1 |
| --- | --- |
| The whole `document` | An extension property of `SpdxDocument`, `bomsmith:csaf:document` (kept as JSON). Writing uses this value for the fields that no option sets. |
| The new document | An `SpdxDocument` with the same form as the one of OpenVEX: no `software_Sbom`, `profileConformance` `security` only, the same `comment`, the publisher and bomsmith in `createdBy`, and an `externalRef` of type `vulnerabilityExploitabilityAssessment`. Its `locator` is the `url` of the reference with the category `self`, or else the start of the element IRIs. |
| `document.title` | `SpdxDocument.name` |
| `document.publisher.name` | `createdBy` in the creation information (an Organization) |
| `document.tracking.generator.engine` | `createdUsing` in the creation information (a Tool, name and version) |
| `document.tracking.current_release_date` | `created` in the creation information. If it is absent, use `initial_release_date`. |
| Element IRIs | `<publisher.namespace>/csaf/<hash of tracking.id>/<file name of tracking.id (5.1)>#…` (`document`, `product-<ID>`, `vulnerability-<CVE>`, `statement-<n>-<list>-<ID>`, and similar). The hash tells apart two identifiers that give one file name. If the namespace or the id is absent, `urn:bomsmith:csaf:<hash>#`. |
| `product_tree.product_groups` | A document extension property, `bomsmith:csaf:product_groups`. On read, each entry's `group_ids` are expanded to product ids. |

### Values that an SBOM does not have

CSAF requires these fields. `vex extract --csaf` and `vex merge --to csaf` take each one from the first source that has it: the option, the document of `--previous`, the terminal.

| CSAF | Option | Suggestion at the terminal |
| --- | --- | --- |
| `publisher.name` | `--publisher-name` | The creator of the SBOM when it is an organization |
| `publisher.namespace` | `--publisher-namespace` | None |
| `publisher.category` | `--publisher-category` | `vendor` |
| `title` | `--title` | The name of the `SpdxDocument` |
| `tracking.id` | `--tracking-id` | None |
| `tracking.status` | `--tracking-status` | `final` |
| `summary` of the new entry in `tracking.revision_history` | `--revision-summary` | `Initial version`, only for the first version |
| `notes` of a vulnerability without a description | `--note CVE=TEXT` for one, `--default-note TEXT` for the rest | None. The terminal asks once for all of them. |

- **With a terminal.** The CLI asks for each absent value on standard error and shows the suggestion, which the Enter key accepts. A value that the schema does not allow is asked again. At the end, the CLI prints the options that give the same result, so that the user can copy them into a CI job.
- **Without a terminal.** The command writes nothing, lists every absent option in one message, and exits with 2. It uses no suggestion, because nobody has seen it.
- **The library** returns the list of absent values. Only the CLI asks.

No option exists for what bomsmith knows. `category` is `csaf_vex`, `csaf_version` is `2.0`, and `tracking.generator.engine` is bomsmith. `tracking.version` is `1`, or one more than in `--previous`. `initial_release_date` is the time of the run, or the value of `--previous`. `current_release_date` is the time of the run, or `SOURCE_DATE_EPOCH`.

`--previous FILE` names the CSAF document that the new one replaces. The new document keeps its `tracking.id`, its publisher, its title, and its `revision_history`, and adds one entry. An option still wins, except `--tracking-id`, which must be the same as in `--previous`.

CSAF derives the name of the file from `tracking.id` (section 5.1). When the name of the output is another one, the report has a warning with the right name.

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

When writing from SPDX 3, emit `cve` (a cve identifier, or a name in CVE form), `ids` (the other identifiers; `system_name` is `issuingAuthority`, otherwise a prefix such as GHSA, otherwise `Other`), `notes` (description and summary; if both are absent, `--note` or `--default-note`), `release_date`, and `references`.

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

CSAF forbids one product in two contradicting lists of one vulnerability (test 6.1.6) and one CVE in two vulnerabilities (test 6.1.23). Statements about one CVE therefore become one vulnerability. When two statements contradict each other, the command fails and names them, and `vex merge` with a policy resolves them.

A `known_not_affected` product needs a flag or an impact statement, and a `known_affected` product needs a remediation (section 4.5). When the SBOM has none, the command fails and lists the statements, because only the author can give the reason.

On write, flags are grouped by justification, and impact statements are grouped by statement. For remediation, prefer what was read from CSAF and applies to that product. For a product that has none, split each line of the action statement into `category: details`. If the category is not a CSAF value, use `mitigation`.

## 5. Scores and threats

| CSAF | SPDX 3.0.1 |
| --- | --- |
| `scores[].cvss_v3` | One `security_CvssV3VulnAssessmentRelationship` per product (hasAssessmentFor). `security_score` = `baseScore`, `security_severity` = `baseSeverity`, and `security_vectorString`. |
| `scores[].cvss_v2` | `security_CvssV2VulnAssessmentRelationship` |
| `security_ExploitCatalogVulnAssessmentRelationship` (write only) | `threats[]` with `category` = exploit_status, and the text `Listed in the <catalogType> exploit catalog: <locator>`. |
| CVSS v4, EPSS, and SSVC | No correspondence (`spdx3-to-csaf/unsupported`). |

## 6. Checks

`vex validate` checks the file against the CSAF JSON Schema and nothing else. The schema does not check the VEX profile. For example, it accepts a document with the category `csaf_vex` and without `product_tree`, and one product in two contradicting lists. The report says that these tests of CSAF did not run.

The commands that convert stop on what they cannot read, and name the place in the file:

| Input | What happens |
| --- | --- |
| The JSON is not valid, or `csaf_version` is not `2.0` | Error |
| `category` is not `csaf_vex` | A warning, and the file is ignored |
| A product id that is not in the product tree, or one that occurs twice | Error |
| A product without an id, or a relationship entry with an absent field | Error |
| A flag label that CSAF does not have | Error |
| A hash algorithm that SPDX 3 does not have | It is kept in an extension property. |

The schema can be shipped. The notice of the [CSAF 2.0 specification](https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html) allows copies that are not changed and that have the copyright notice, and the specification names the schema as a part of the same work product. The schema refers to the CVSS 2.0, 3.0, and 3.1 schemas of FIRST, and each of these files has the text of a BSD license with three clauses. bomsmith ships the four files unchanged and names their terms in `THIRD-PARTY.md` and `NOTICE`.
