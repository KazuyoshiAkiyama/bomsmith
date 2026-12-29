# Mapping between SPDX 3.0.1 and OpenVEX 0.2.0

OpenVEX holds only VEX statements. It is not an SBOM. bomsmith reads OpenVEX into elements of the SPDX 3 Security profile (a vulnerability and VEX relationships). It writes the VEX relationships of an SPDX 3 graph, including a graph read from SPDX 2.3 or from CycloneDX, out as OpenVEX (B23, B78).

Sources. OpenVEX Specification v0.2.0 (`OPENVEX-SPEC.md` in https://github.com/openvex/spec, commit `93139bd`, 2026-10-30) and the JSON Schema in the same repository (`openvex_json_schema.json`). The SPDX 3.0.1 Security profile (https://spdx.github.io/spdx-spec/v3.0.1/model/Security/). The minimum requirements for VEX are CISA's Minimum Requirements for VEX (2023-04).

## 1. Document

| OpenVEX | SPDX 3.0.1 |
| --- | --- |
| Document | `SpdxDocument` with the spdxId `<@id>#document`, because it is another document than the VEX document. `rootElement` holds the VEX relationships, which are the statements. There is no `software_Sbom` and no `Bundle`, and `profileConformance` is `security` only, so that a program can see that the document is no SBOM. |
| `@id` | An `externalRef` of the `SpdxDocument`, of type `vulnerabilityExploitabilityAssessment`, with the `@id` as its `locator`. IRIs that bomsmith creates, for a vulnerability, a component, a statement, or an author, are placed under it, for example `<@id>#statement-<number>`. If the value is not an IRI, they are placed under an IRI from a hash of the contents. |
| `author` | An `Agent` in `createdBy` of the `CreationInfo` of every element. When the value is `name <email>`, the email goes in an `externalIdentifier` of type email. |
| `timestamp` | `created` of that `CreationInfo`, normalized to UTC and to the second. |
| `tooling` | A `Tool` in `createdUsing` of that `CreationInfo`, next to the `Tool` bomsmith. |
| `role`, `last_updated`, and `version` | Document extension properties such as `bomsmith:openvex:role`. SPDX 3 has no place for them. They are written back. |

The `SpdxDocument` has a `CreationInfo` of its own. Its `createdBy` has the author and bomsmith, because the author made the statements and bomsmith made the document, and its `created` is the time of the conversion. Two texts tell a reader where the document comes from:

- The `comment` of the `SpdxDocument` is "Made by bomsmith from a VEX document. This is not an SBOM. It lists only the products that the VEX statements name, and their dependencies are unknown."
- The `comment` of the `CreationInfo` of every other element is "Made by bomsmith from the VEX document <@id>". `merge` drops the comment of a document but keeps this one, so a component still shows its origin in a merged SBOM.

## 2. Statement

One statement becomes one VEX relationship.

| OpenVEX `status` | SPDX 3.0.1 type | `relationshipType` |
| --- | --- | --- |
| `not_affected` | `security_VexNotAffectedVulnAssessmentRelationship` | `doesNotAffect` |
| `affected` | `security_VexAffectedVulnAssessmentRelationship` | `affects` |
| `fixed` | `security_VexFixedVulnAssessmentRelationship` | `fixedIn` |
| `under_investigation` | `security_VexUnderInvestigationVulnAssessmentRelationship` | `underInvestigationFor` |

| OpenVEX | SPDX 3.0.1 |
| --- | --- |
| `@id` | The relationship spdxId. If it is absent, `<document>#statement-<number>`. |
| `vulnerability` | `from`, a `security_Vulnerability` (see below). |
| `products` | `to` (see below). |
| `products[].subcomponents` | `security_assessedElement`. SPDX 3 allows one per relationship, so several components split the relationship, one per component (`<statement IRI>-<number>`). |
| `timestamp` and `last_updated` | `security_publishedTime` and `security_modifiedTime` (UTC, to the second). |
| `version` | `security_vexVersion` |
| `status_notes` | `security_statusNotes` |
| `justification` | `security_justificationType` (the table below). All five values are one-to-one. |
| `impact_statement` | `security_impactStatement` |
| `action_statement` and `action_statement_timestamp` | `security_actionStatement` and `security_actionStatementTime` |
| `supplier` | An `Agent` in `suppliedBy`. |

| OpenVEX `justification` | SPDX 3.0.1 `VexJustificationType` |
| --- | --- |
| `component_not_present` | `componentNotPresent` |
| `vulnerable_code_not_present` | `vulnerableCodeNotPresent` |
| `vulnerable_code_not_in_execute_path` | `vulnerableCodeNotInExecutePath` |
| `vulnerable_code_cannot_be_controlled_by_adversary` | `vulnerableCodeCannotBeControlledByAdversary` |
| `inline_mitigations_already_exist` | `inlineMitigationsAlreadyExist` |

A statement without a `timestamp` takes the one of the document. OpenVEX also lets a statement take its products from a wrapping document such as in-toto. A single file does not have them, so a statement with no products is an error that names the statement.

## 3. Vulnerability

| OpenVEX | SPDX 3.0.1 |
| --- | --- |
| `vulnerability.@id` | The vulnerability spdxId. If it is absent, `<document>#vulnerability-<hash of the name>`. The same name is one element inside the document. |
| `name` | `name`, and an `externalIdentifier` (`cve` when the name has CVE form, otherwise `securityOther`). |
| `description` | `description` |
| `aliases` | `externalIdentifier`, again `cve` or `securityOther`. |

## 4. Product and component

| OpenVEX | SPDX 3.0.1 |
| --- | --- |
| A value that has an identifier or a hash, or whose `@id` is a purl | `software_Package`. The spdxId is `@id` when that `@id` is an IRI and not a purl. Otherwise it is `<document>#component-<hash of the contents>`. |
| `identifiers.purl`, or an `@id` that is a purl | `software_packageUrl` |
| `identifiers.cpe23` and `cpe22` | `externalIdentifier` of type `cpe23` or `cpe22`. |
| `hashes` | A `Hash` in `verifiedUsing` (`sha-256` becomes `sha256`, and the same for the other algorithms). `blake2s-256` is not in SPDX 3, so it is the warning `openvex/unsupported-hash` and is kept in an extension property. |
| `@id` only, an IRI that is not a purl | A reference to an external element. That IRI is used as-is for `to` and for the other ends, and it is declared in the document `import` as an `ExternalMap`. After a merge with an SBOM, the VEX attaches to the element with the same IRI. |
| The version of a purl | `software_packageVersion`. The name of the purl is `name`. |

## 5. SPDX 3.0.1 to OpenVEX

Follow the correspondence above in reverse. Also apply the following.

- Write only the four VEX relationships. An element that is not a VEX relationship, such as a package or a file, is not written, and it is not recorded as a loss. OpenVEX is not an SBOM. If there is no VEX relationship, conversion ends in an error, because OpenVEX requires one or more statements.
- The document `@id` is the `locator` of the `vulnerabilityExploitabilityAssessment` reference when bomsmith made the SPDX 3 document from one VEX document. Otherwise it is a deterministic `urn:uuid:` built from the statement IRIs, because the VEX document is another document than the SBOM. `author` is the creator, written as `name <email>`. If there is no creator, use `NOASSERTION`. `version` is the extension property, or 1 when that property is absent.
- A product `@id` is the purl when there is one, and otherwise the element IRI. The report counts and lists the products without a purl, because a scanner cannot match them. `identifiers` holds one purl, one cpe23, and one cpe22. `hashes` holds the hashes that have a correspondence. Each `security_assessedElement` becomes `subcomponents` of that product.
- A vulnerability `name` is `name`, otherwise the cve identifier, otherwise the first identifier. The other `cve` and `securityOther` identifiers become `aliases`.
- Sort the statements by time and then by IRI. The output is deterministic, and a reader that takes the last statement takes the newest one, as spdx3tohtml does.
- Losses, code `spdx3-to-openvex/unsupported`. The OpenVEX JSON Schema allows no extra fields, so the only choices are drop or fail. The losses are an assessment that is not VEX (CVSS v2, v3, and v4, EPSS, SSVC, and the exploit catalog), a vulnerability with no VEX statement (no status, for example a CycloneDX vulnerability with no `analysis`), `security_withdrawnTime`, `security_impactStatementTime`, a `security_vexVersion` that is not an integer, and a justification that OpenVEX does not have.

## 6. Checks

`vex validate` checks the file against the OpenVEX JSON Schema (`openvex_json_schema.json`, under CC0-1.0) and nothing else. The schema already refuses a `not_affected` statement with neither `justification` nor `impact_statement`, an `affected` statement without `action_statement`, and an unknown `status` or `justification`.

The commands that convert stop on what they cannot read, and name the place in the file:

| Input | What happens |
| --- | --- |
| The JSON is not valid, or the version in `@context` is not 0.2.x | Error |
| A statement has no product, no vulnerability name, or no known status | Error |
| A component has no `@id` and no `identifiers` | Error |
| A component `@id` is not an IRI | The IRI is built from the identifiers, and the report says so. |
| A hash that SPDX 3 does not have (`blake2s-256`) | It is kept in an extension property. |

## 7. What was checked

This measurement was made with bomsmith 0.1.

AGL Vimba 22.0.1 SPDX 3, which carries Yocto's VEX, becomes 391 OpenVEX statements (fixed 285, not_affected 105, affected 1), and the result matches the OpenVEX JSON Schema. The CycloneDX of the same SBOM (5,631 components, excluding kernel modules) was scanned with Grype 0.121.0. Passing that OpenVEX as `--vex` suppressed 4,254 of 8,488 findings (fixed 3,208, not_affected 1,046). A Yocto binary package has the same purl as its recipe, so a VEX attached to the recipe matches a finding on the binary package (2026-11-03).
