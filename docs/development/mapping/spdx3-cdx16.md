# Mapping between SPDX 3.0.1 and CycloneDX 1.6

- Status: approved by the maintainer on 2026-12-26 (open-questions B1 and B2).
- Sources. The CycloneDX 1.6 JSON Schema (`schema/bom-1.6.schema.json`, https://github.com/CycloneDX/specification commit `ad83dae`, Apache-2.0) and the official SPDX 3.0.1 model. There is no official mapping table between the two, so every row is a bomsmith judgment. The lifecycles and some external-reference types follow protobom (https://github.com/protobom/protobom commit `38ec1bf`).
- Read accepts 1.6 and 1.7. A document of 1.5 or earlier is read as 1.6, with a warning. Write emits 1.6. A document whose source was CycloneDX 1.7 is written back as 1.7, because a field that exists only in 1.7 does not pass the 1.6 schema.
- Check. Of the official CycloneDX samples (https://github.com/CycloneDX/bom-examples commit `7d9172d`, CC0-1.0, fetched by `cargo xtask fetch-testdata`), the 52 documents of versions 1.4 to 1.7 round-trip CycloneDX to SPDX 3 to CycloneDX and agree field by field. The only differences are normalization of the time to UTC and `specVersion` (`crates/bomsmith-fmt-cdx/tests/cdx.rs`). The CycloneDX output of 56 SPDX 2 and SPDX 3 documents from spdx-examples all pass the CycloneDX 1.6 JSON Schema and bomsmith's validation, and a second conversion produces the same bytes.

## 1. Policy

1. CycloneDX to SPDX 3 emits no loss. A field with no correspondence goes into `extension_CdxPropertiesExtension` of the SPDX 3 Extension profile (B2). A CycloneDX `properties` entry keeps its original name. Every other field becomes an entry named `bomsmith:cdx:<field name>`, whose value is the original JSON, stringified.
2. When writing back to CycloneDX, a `bomsmith:cdx:*` entry returns to the original field. CycloneDX to SPDX 3 to CycloneDX therefore keeps the original information.
3. Information that SPDX 3 to CycloneDX cannot express is a loss (`spdx3-to-cdx/unsupported`). If annotate is chosen, it is kept on the component (or on `metadata`) as a property `bomsmith:spdx3:<property>`.

## 2. Document

| CycloneDX | SPDX 3.0.1 |
| --- | --- |
| `serialNumber` (`urn:uuid:…`) | Namespace `<serialNumber>#`. If it is absent, `urn:bomsmith:cdx:<hash of the file name>#`. |
| The whole BOM | An `SpdxDocument` (`<namespace>SPDXRef-DOCUMENT`) and a `software_Sbom` (`<namespace>SPDXRef-Sbom`, `rootElement` = `metadata.component`). The document `rootElement` is that one Sbom (the same shape as Yocto's SPDX 3. The maintainer's decision, `docs/development/open-questions.md` B21). |
| `metadata.timestamp` | `CreationInfo.created` |
| `metadata.authors[]` | A `Person` (`name`, and `email` as an `externalIdentifier`) in `createdBy`. An author with an email and no name is a `Person` without `name` (B65). |
| `metadata.manufacturer.name` (1.6, the organization that built the BOM) | An `Organization` in `createdBy`. The original JSON is also kept in an extension property. In the reverse direction, the first `Organization` in `createdBy` becomes `metadata.manufacturer`, and every later one is a loss. SPDX 2 `Creator: Organization:` was being dropped on the way to CycloneDX. |
| `metadata.tools.components[]` (and the 1.4 form `tools[]`) | A `Tool` in `createdUsing` (the name is `name-version`). If there is no author, a `SoftwareAgent` of the same name goes in `createdBy`. In the reverse direction, split `name-version` into `name` and `version` when the part after the last `-` is digits, or `v` plus digits. That is the SPDX 2 section 6.8 spelling. |
| `metadata.lifecycles[].phase` | `software_sbomType`. design to design, pre-build to source, build to build, post-build to analyzed, operations to deployed, discovery and decommission to an extension. A lifecycle that has the name `runtime` and no phase is runtime, in both directions (protobom). |
| `metadata.component` | A package (section 3). It is the Sbom `rootElement`. When it is absent, the top-level components and services become the Sbom `rootElement`, and that fact is kept as an extension mark on `SpdxDocument` (`bomsmith:cdx-roots`), so writing back does not create `metadata.component`. A BOM with neither components nor services has an empty Sbom. |
| `metadata.licenses` | `SpdxDocument.dataLicense`. When there is more than one entry, or an entry that is neither `license.id` nor `expression`, the original JSON is also kept in the extension property `bomsmith:cdx:metadata.licenses`. |
| `version`, `specVersion`, `metadata.supplier`, `manufacturer` (in addition to the row above), `manufacture`, `compositions` (the part not used in section 4), `formulation`, `declarations`, `definitions`, `signature`, and the document `properties` | Extension properties of `SpdxDocument`. |
| Document `externalReferences` | `externalRef` of `SpdxDocument`. |
| `services[]` | A `software_Package` (`name`, `software_packageVersion`, `description`, and `provider` as `suppliedBy`). `comment` says that it is a service, and the original JSON is kept in the extension property `bomsmith:cdx:service`. A nested `services` entry is also an element, marked by the extension property `bomsmith:cdx:nestedService`. This treatment differs from other tools. The reason is ADR 0004. |
| A missing `serialNumber`, and an empty array such as `components` | Recorded in an extension property as `null` or `[]`, and not filled in when writing back. |
| A missing `metadata.timestamp` | SPDX 3.0.1 requires `created`, so it is the time of the run, or the time in `SOURCE_DATE_EPOCH`. Writing back gives this time as `metadata.timestamp` (B57). |
| No author, no manufacturer, and no tool | `createdBy` is a `SoftwareAgent` with the name `bomsmith`, because SPDX 3.0.1 requires one. The extension property `bomsmith:cdx:metadata.authors` is `null`, so writing back does not write an author. |

## 3. Component

| CycloneDX | SPDX 3.0.1 |
| --- | --- |
| `type` is `file` | `software_File` (`software_fileKind` = `file`) |
| Any other `type` | `software_Package`. `software_primaryPurpose` keeps application, framework, library, container, platform, firmware, and device as they are. operating-system to operatingSystem, device-driver to deviceDriver, machine-learning-model to model, data to data, cryptographic-asset to other (plus an extension). |
| `bom-ref` | IRI `<namespace><percent-encoded bom-ref>`. If it is absent, `<namespace>bomsmith-<hash of the position>`. |
| `name`, `version`, and `description` | `name`, `software_packageVersion`, and `description`. When `purl` is npm or Composer and `group` is present, the name becomes `group/name` (`@babel/core`). That is how SPDX tools name them. A scanner that matches on the name cannot find `core`. Grype was missing 4 vulnerabilities. On write-back, drop the `group/` prefix. This is a judgment. `software_packageVersion` exists only on a package in SPDX 3, so a `version` whose `type` is `file` keeps the original JSON in the extension property `bomsmith:cdx:version`. |
| `supplier.name` | `suppliedBy` (an `Organization`). A blank name names no supplier. An email in the text becomes an `externalIdentifier` of the type `email`, by the rules for a file contributor of SPDX 2.3 (`docs/conversion-rules.md`, section 4), and the extension property `bomsmith:cdx-supplier-text` of the supplier keeps the original (B85). |
| `publisher` | `suppliedBy` (an `Agent`), when `supplier` has no name. An email is taken apart as for `supplier.name`, with the same extension property (B85). Otherwise the extension property `bomsmith:cdx:publisher`, because SPDX 3 allows one `suppliedBy` (B65). |
| `author` | `originatedBy` (an `Agent`) (B65) |
| `swid` | `externalIdentifier` of the type `swid` with the `tagId`. The original JSON is also kept in the extension property `bomsmith:cdx:swid` (B65). |
| `manufacturer.name` (1.6) and `authors[]` | `originatedBy` (an `Organization` or a `Person`) |
| `hashes[]` | `verifiedUsing` (a `Hash`). MD5 to md5, SHA-1 to sha1, SHA-256 to sha256, SHA-384, SHA-512, SHA3-256 to sha3_256, SHA3-384, SHA3-512, BLAKE2b-256 to blake2b256, BLAKE2b-384, BLAKE2b-512, BLAKE3 to blake3. |
| `licenses` whose `acknowledgement` is concluded | A `hasConcludedLicense` relationship |
| Other `licenses` | A `hasDeclaredLicense` relationship. `expression` is kept as it is. A list of `license.id` is joined with `AND`. `license.name` becomes a `CustomLicense` of `LicenseRef-<name>`. |
| When the license correspondence is not exact (several entries of the same kind, no `acknowledgement`, a `text` or a `url` or similar, or an empty array) | In addition to the relationship above, keep the original JSON in the extension property `bomsmith:cdx:licenses`. |
| `copyright` | `software_copyrightText`. An empty text is `NOASSERTION`, and `bomsmith:cdx:copyright` keeps the original (B55). |
| `purl` | `software_packageUrl`, and with `--repeat-purl` also `externalIdentifier` (`packageUrl`) (B98) (on a `file`, the extension property `bomsmith:cdx:purl`) |
| `cpe` | `externalIdentifier` (cpe23 when it starts with `cpe:2.3:`, cpe22 when it starts with `cpe:/`). In the reverse direction, when there are several CPEs, the first in document order becomes `cpe`. Yocto puts the CPE that matches NVD first, and a scanner reads only `cpe`. Choosing by dictionary order turned curl into `curl:curl`, and Grype's findings fell from 40 to 0. A second or later CPE 2.3 becomes the property `syft:cpe23` (the form Syft writes, and that Syft and Grype read as a CPE. On read, `syft:cpe23` is also a CPE). A second or later CPE 2.2 is a loss. |
| `omniborId[]` and `swhid[]` | `software_contentIdentifier` (gitoid and swhid) |
| `externalReferences[]` | `externalRef` from the table below. The first `website` also goes in `software_homePage`, and the first `distribution` also goes in `software_downloadLocation` (packages only). When there is a field other than `url`, `type`, and `comment` (for example `hashes`, or 1.7 `properties`), or when the type maps to the same SPDX 3 type as another type (for example `attestation`), the original JSON is also kept in the extension property `bomsmith:cdx:externalReferences`. |
| `mime-type` | `contentType`. SPDX 3 has this only on a file, so anything other than `file`, and a value that the pattern of the CycloneDX schema refuses, uses the extension property `bomsmith:cdx:mime-type`. |
| Nested `components[]` | A `contains` relationship from the parent |
| `properties[]` | An extension property, under the original name. In the reverse direction, an `externalRef` that names a type of Black Duck also becomes a property (B104) |
| `group`, `scope`, `pedigree`, `evidence`, `releaseNotes`, `modelCard`, `data`, `cryptoProperties`, `tags`, `modified`, `signature`, and a blank `publisher` or `author` | Extension property `bomsmith:cdx:<name>` |

External-reference types. vcs to vcs, issue-tracker to issueTracker, website to altWebPage, advisories to securityAdvisory, mailing-list to mailingList, social to socialMedia, chat to chat, documentation to documentation, support to support, source-distribution to sourceArtifact, distribution to altDownloadLocation, license to license, build-meta to buildMeta, build-system to buildSystem, release-notes to releaseNotes, threat-model to securityThreatModel, adversary-model to securityAdversaryModel, risk-assessment to riskAssessment, vulnerability-assertion to vulnerabilityDisclosureReport, exploitability-statement to vulnerabilityExploitabilityAssessment, pentest-report to securityPenTestReport, static-analysis-report to staticAnalysisReport, dynamic-analysis-report to dynamicAnalysisReport, runtime-analysis-report to runtimeAnalysisReport, component-analysis-report to componentAnalysisReport, certification-report to certificationReport, rfc-9116 to securityPolicy, and anything else to other (the original type is kept at the start of `comment` as `cdx:<type>`).

## 4. Dependencies, composition, vulnerabilities, and annotations

| CycloneDX | SPDX 3.0.1 |
| --- | --- |
| `ref` to `dependsOn[]` in `dependencies[]` | A `dependsOn` relationship (from `ref` to each `dependsOn`, with the targets listed in `to` of one relationship). |
| An empty `dependsOn` | `to` = `NoneElement`, `completeness` = `complete`. CycloneDX writes a component with no dependencies as empty. A missing key is read the same way, and marked by the extension property `bomsmith:cdx:dependency.dependsOn`. |
| `dependencies[].provides` | Extension property `bomsmith:cdx:dependency.provides` on the `ref` element. |
| A reference to a BOM-Link (`urn:cdx:<serialNumber>/<version>#<bom-ref>`) | Use that URN as an IRI as it is (the part after `#` is percent-encoded), and declare it as an external element in an `ExternalMap` (`externalSpdxId`) of `SpdxDocument.import`. Merging it with the BOM it points at turns it into that element (formats.md section 11). |
| A BOM with neither `metadata.component` nor components (CycloneDX VEX) | The `rootElement` of `software_Sbom` is the vulnerabilities. |
| `dependencies` and `aggregate` of `compositions[]` | `completeness` of that element's `dependsOn` relationship. complete to complete, incomplete and incomplete_* and partial to incomplete, unknown and not_specified to noAssertion. |
| `vulnerabilities[]` | A `security_Vulnerability` (`name` = `id`, `id` as an `externalIdentifier` (cve when it is a CVE, otherwise securityOther, and `source.url` is `identifierLocator`), `description`, `security_publishedTime`, and `security_modifiedTime`). The original JSON is also kept in an extension property, and writing uses it. `bom-ref` and `affects[].ref` are updated to the current name when summarization or BOM-Link resolution changed the element name, and a target that is not in the original JSON is added. The IRI is built from `bom-ref`, or from a hash of the contents when that is absent. `id` is not used, because entries with the same `id` can be listed once per analysis. |
| `affects[]` and `analysis.state` | exploitable becomes `security_VexAffectedVulnAssessmentRelationship` (`affects`, `security_actionStatement` = `analysis.detail`, or a string that lists `response` when detail is absent, or `CycloneDX analysis state: exploitable` when both are absent). not_affected and false_positive become `…VexNotAffected…` (`doesNotAffect`, `security_impactStatement` = `detail`. `analysis.justification` maps to `security_justificationType` by the table below. A value with no mapping is kept in `impactStatement` as `CycloneDX justification: <value>`. When both `detail` and `justification` are absent, the text is `CycloneDX analysis state: <value>`). resolved and resolved_with_pedigree become `…VexFixed…` (`fixedIn`). in_triage becomes `…VexUnderInvestigation…` (`underInvestigationFor`). No `analysis` becomes `hasAssociatedVulnerability` (from the element to the vulnerability). A member of `affects` whose `versions` is not empty, and whose versions all have the `status` `unaffected` or `unknown`, gives no `affects` and no `hasAssociatedVulnerability` relationship, because no version of it is affected. The original JSON keeps the member. |
| `annotations[]` | An `Annotation` (`subject` = each of `subjects`, `statement` = `text`, `annotationType` = `review` when a person or an organization with a name wrote a text whose first word is `reviewed` in any letter case and `other` otherwise (B58), and creation information from `timestamp` and `annotator`). When `annotator` cannot be expressed as a kind and a name (a contact, a component version, a service, and similar), the original JSON is also kept in the extension property `bomsmith:cdx:annotator`. |

VEX reasons (`analysis.justification` and `security_justificationType`).

| CycloneDX | SPDX 3.0.1 |
| --- | --- |
| `code_not_present` | `vulnerableCodeNotPresent` |
| `code_not_reachable` | `vulnerableCodeNotInExecutePath` |
| `protected_by_mitigating_control` | `inlineMitigationsAlreadyExist` |
| `requires_configuration`, `requires_dependency`, `requires_environment`, `protected_by_compiler`, `protected_at_runtime`, and `protected_at_perimeter` | No correspondence. Kept in `impactStatement`. |
| No correspondence (a loss) | `componentNotPresent` and `vulnerableCodeCannotBeControlledByAdversary` |

`componentNotPresent` is not mapped. CycloneDX expresses it by not listing the component in `affects`. This is a judgment.

## 5. SPDX 3.0.1 to CycloneDX 1.6

Follow the correspondence above in reverse. Also apply the following.

- `serialNumber` is the namespace when that namespace is a `urn:uuid:`. Otherwise it is a UUID built from a hash of the document IRI. It is deterministic. `version` is 1.
- `metadata.component` is the first `rootElement` of the `SpdxDocument`, or of the `Sbom` when there is no document. When the document root is an Sbom, that Sbom's `rootElement` is also a candidate (Yocto's SPDX 3).
- A vulnerability `id` is `name`, otherwise the identifier of an `externalIdentifier` (cve first). `analysis.detail` is the first of `security_impactStatement`, `security_actionStatement`, and `security_statusNotes` on the VEX relationship.
- Packages and files become components. When a `contains` child has only one parent, nest it. Otherwise lay the components out flat. A child of `metadata.component` (the root) is not nested. It is placed in the top-level `components`, and the property `bomsmith:cdx-contained-by` (the value is the root `bom-ref`) keeps the `contains`. Reading it back restores `contains`. Scanners do not read under `metadata.component`. OSV-Scanner found none of the packages syft had placed under a directory root (`docs/notes/scanners.md`). A BOM read from CycloneDX that already had components under `metadata.component` (cdxgen's Go workspace) keeps that mark (`bomsmith:cdx-nested-in-metadata`) and is nested as before.
- The `type` of a component is the one that the table of section 3 maps to the class and the `software_primaryPurpose`. It is `cryptographic-asset` only when the extension says so. Otherwise it is `application`, which the schema names for a component that has no more specific type. With `--assume-library`, a package that has a `software_packageUrl` and no purpose, and that is not the root, is a `library` (B102). A purpose that `application` does not keep, such as `archive` or `other`, is a loss.
- The type of an external reference is the one that the table of section 3 maps to it. `securityPolicy` is `rfc-9116` only when the path of the URL ends in `/security.txt`, and `other` for any other URL (protobom). An SPDX 3 type with no row is `other`. An SPDX 3 type that becomes `other` is a loss.
- When more than one CycloneDX value maps to an SPDX 3 value and no extension property keeps the original, the general one is written. `incomplete` is `incomplete`, `noAssertion` is `unknown`, `…VexNotAffected…` is `not_affected`, and `…VexFixed…` is `resolved`.
- The first of several values is the first in code point order, because the values of an SPDX 3 property have no order. The CPEs are the exception. Their first is the first in the input file, as the `cpe` row of section 3 says.
- An `email` of a creator or similar is written only when it has the shape of an email address (a local part, `@`, and a domain, with no whitespace, `<>`, or `,`). Any other value, such as one read from syft's `name (A <a@x>, B <b@y>)`, is appended to the name in parentheses, because it does not match the schema's `idn-email`.
- A `bom-ref` is the remainder of the IRI when the IRI is under the namespace, with percent-encoding reversed. Otherwise it is the IRI itself.
- A `dependsOn` relationship returns to `dependencies`, and `completeness` returns to `compositions`. A relationship to `NoneElement` is an empty `dependsOn`, and its `completeness` gives no `compositions` entry.
- A declared license and a concluded license are written in `licenses` with `acknowledgement` (an `expression` when there is one expression). When writing 1.7, a license and an expression can sit in one `licenses` array, so all of them are written. In 1.6 only one of the two forms is allowed, and the one that does not fit is a loss.
- An expression that points at only one private license of this document (`CustomLicense`, `LicenseRef-…`) is written as `license.name` (and `text`).
- A license structure (an ExpandedLicensing set and its operators) becomes one expression by the same rule as SPDX 2.3 (section 8 of `docs/development/mapping/spdx2-spdx3.md`). A `CustomLicense` or `CustomLicenseAddition` inside the expression becomes only a `LicenseRef-` or `AdditionRef-` identifier, so the text is a loss (`simplelicensing_licenseText`).
- A document `dataLicense` becomes `license.id` of `metadata.licenses` when it is a simple id, and `expression` otherwise.
- A CycloneDX property with no value (`value` may be omitted) also has no value in the extension property, and writing back does not write `value`.
- `metadata.timestamp` is written in UTC (`Z`). A form with an offset, such as `+00:00`, becomes `Z` for the same instant.
- A property with no place in CycloneDX, such as `summary`, `comment`, `software_sourceInfo`, `software_attributionText`, `releaseTime`, `builtTime`, `validUntilTime`, and `supportLevel`, is a loss (`spdx3-to-cdx/unsupported`). A value that is a nested node (for example a `DictionaryEntry` of `ai_hyperparameter`) is written as `key=… value=…`.
- A relationship other than `dependsOn`, `contains`, a license relationship, `describes`, and VEX is a loss. So is a lifecycle scope, an element with no correspondence (a build, and similar), a `verifiedUsing` that is not a hash such as `PackageVerificationCode`, and a second or later CPE 2.2. CPE 2.3 uses `syft:cpe23`, on the `cpe` row. annotate writes a property such as `bomsmith:spdx3:relationship` (listed by name and value).
- A `bomsmith:cdx:*` extension property is written back to the original field in preference to the value assembled from the hub, so that CycloneDX to SPDX 3 to CycloneDX keeps the original.
- Licenses. CycloneDX can hold either a list of licenses or one expression, not both. If the declared license (or the first license, when none is declared) is a License List identifier or a `CustomLicense`, use the list, and drop an expression that is not an identifier. Otherwise use that one expression, and drop the rest. Both drops are losses. `NOASSERTION` is not written. `NONE` is a loss.
- `url` of `externalReferences` percent-encodes whitespace and control characters, because CycloneDX `iri-reference` does not allow them. A Yocto `downloadLocation` can contain a URL with a space. Other characters are written as they were.
- `contentType` writes only `type/subtype` into `mime-type`. The CycloneDX form does not allow parameters, capital letters, or `*`. A parameter is a loss, and so is a value such as `image/*`.
- If an end of `dependsOn` is not an element that can be written (a component, a service, a BOM-Link, or an untyped reference under the namespace), that end is a loss. An example is a dependency that points at an external element.
- A `bom-ref` created on read (`bomsmith-` plus 16 hex digits) is not written when nothing else refers to it.
- Order is deterministic. Components, dependencies, and vulnerabilities are ordered by `bom-ref` (or by IRI). The original array order is not kept.

## 6. Points that the review decided

The maintainer approved the text above on 2026-12-26, and with it the points below. The cases that B40 lists were decided on the same day.

1. Several `license.id` values are joined with `AND`.
2. The document root is an Sbom (B21).
3. An extension entry for a field with no place in SPDX 3 has the prefix `bomsmith:cdx:`, and its value is a JSON string.
4. A VEX `actionStatement` with neither `detail` nor `response` is `CycloneDX analysis state: exploitable`.
5. A service is a `software_Package` (ADR 0004).
6. A document whose source was 1.7 is written back as 1.7.
7. A value in an extension entry is written back in preference to the value of the hub. When somebody edits the hub, the old value of the extension wins. The exception is an empty `bomsmith:cdx:copyright`: a `software_copyrightText` other than `NOASSERTION` wins over it (B55).
