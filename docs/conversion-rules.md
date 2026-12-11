# Conversion rules: SPDX 2.3 to SPDX 3.0.1

This page states what bomsmith writes when it converts an SPDX 2.3 document to SPDX 3.0.1 JSON-LD. The rules are exact. Given an input, you can predict every node, every identifier, and every entry of the loss report.

- The input is SPDX 2.3 JSON or tag-value. SPDX 2.2 documents are read the same way.
- The output is one SPDX 3.0.1 JSON-LD document and one loss report in JSON.
- The implementation is `formal/Bomsmith/Spdx2To3/`, in Lean 4. The commands `oracle rules` and `oracle tables` print the tables of this page from the implementation. `scripts/check_conversion_rules.py` fails when a table and the code differ.
- The rules follow `docs/mapping/spdx2-spdx3.md`. That mapping still needs review. 21 rules on this page fill gaps in it, and rows G1 to G21 of `docs/ambiguities.md` list them. Those rules can change after review.

## What is proved and what is checked

The conversion is a function `toSpdx3` from a parsed document to a list of RDF triples and a list of losses. Two theorems hold for every input, with no assumption about the document.

- `toSpdx3_sound`: every output triple comes from the fixed structure of section 2, or from the rule of one input field.
- `toSpdx3_complete`: every input field gives at least one triple, or a declared loss, or is in the list of section 9. No field is dropped silently.

The theorems cover the parsed document. Three steps are outside them, and tests check those steps instead: the readers that parse JSON and tag-value text, the writer that turns triples into JSON-LD text, and the part of the report in section 8 that lists input the readers did not read.

## 1. Identifiers

SPDX 3 names each element with an IRI. The conversion builds IRIs from the document namespace.

- The base is `documentNamespace` when it ends in `#` or `/`. Otherwise the base is `documentNamespace` followed by `#`.
- An element with `SPDXID` `SPDXRef-x` gets the IRI `<base>SPDXRef-x`. The document itself gets `<base>SPDXRef-DOCUMENT`.
- An extracted license `LicenseRef-x` gets `<base>LicenseRef-x`.
- A reference `DocumentRef-d:SPDXRef-x` gets `<base of d>SPDXRef-x`. The base of `d` is built by the same rule from the `spdxDocument` of the `externalDocumentRefs` entry named `DocumentRef-d`. When no entry has that name, the reference is unresolved, and section 7 gives the result.
- In a relationship, `NONE` is `https://spdx.org/rdf/3.0.1/terms/Core/NoneElement` and `NOASSERTION` is `https://spdx.org/rdf/3.0.1/terms/Core/NoAssertionElement`.

Some SPDX 3 elements have no SPDX 2.3 identifier. The conversion mints an IRI for each from a hash of its content, so the same input always gives the same IRI.

| Element | IRI | Hash input |
| --- | --- | --- |
| The Sbom | `<base>sbom` | none |
| Relationship | `<base>SPDXRef-Relationship-<16 hex>` | `from` IRI, SPDX 3 relationship type, lifecycle scope or the empty string, `to` IRI |
| License expression | `<base>SPDXRef-LicenseExpression-<16 hex>` | the expression string |
| Person, Organization, Tool, SoftwareAgent | `<base>SPDXRef-Actor-<kind>-<8 hex>` | name, email or the empty string |
| Annotation | `<base>SPDXRef-Annotation-<16 hex>` | subject IRI, date, type, annotator, comment |
| File made from `packageFileName` | `<base>SPDXRef-File-<16 hex>` | package `SPDXID`, file name |

The hash is FNV-1a, 64 bits. The offset basis is `0xcbf29ce484222325` and the prime is `0x100000001b3`. The input is the UTF-8 bytes of the fields in the order above, joined by the single byte `0x1F`. `<16 hex>` is the result as 16 lowercase hexadecimal digits. `<8 hex>` is the first 8 of those digits.

Two inputs that hash the same fields share one element. For example, `A DEPENDS_ON B` and `B DEPENDENCY_OF A` give one `dependsOn` relationship.

A hash, an external identifier, an external map, and a range are not elements. Each is a blank node. The JSON-LD output nests each one inside its owner.

## 2. Structure the conversion always writes

These nodes do not come from one field.

- One `SpdxDocument` at the document IRI.
- One `CreationInfo` blank node, `_:creationinfo`, with `specVersion` `3.0.1`. Every element points at it, except an `Annotation`, which section 6 describes.
- One `software_Sbom` at `<base>sbom`. The `rootElement` of the document is this Sbom.
- One `software_Package`, `software_File`, or `software_Snippet` for each package, file, and snippet, and one `expandedlicensing_CustomLicense` for each entry of `hasExtractedLicensingInfos`.
- The `element` list of the document holds the Sbom and every element the conversion writes, minted elements included. The Sbom has no `element` list.
- The `rootElement` list of the Sbom holds what the document describes: each member of `documentDescribes`, each element that the document `DESCRIBES`, and each element that is `DESCRIBED_BY` the document. The document itself is never a root. When that leaves no root, every package is a root, or every file when the document has no package.

## 3. Field rules

Each table lists every field the SPDX 2.3 model has. A field that is absent from the input writes nothing and declares nothing. The loss column names the patterns of section 8 without the prefix `spdx2-to-spdx3/`.

### Document

<!-- generated: fields document -->
| SPDX 2.3 field | SPDX 3.0.1 output | Losses |
| --- | --- | --- |
| `spdxVersion` | (none) |  |
| `SPDXID` | (none) |  |
| `documentNamespace` | (none) |  |
| `dataLicense` | dataLicense (a LicenseExpression) |  |
| `name` | name |  |
| `externalDocumentRefs` | import (ExternalMap), namespaceMap (NamespaceMap) | `unknown-value` |
| `comment` | comment |  |
| `documentDescribes` | describes relationship, Sbom rootElement | `unresolved-reference` |
| `annotations` | Annotation | `unknown-value`, `actor` |
| `revieweds` | Annotation (review) | `actor` |
<!-- /generated -->

### Creation information

<!-- generated: fields creationInfo -->
| SPDX 2.3 field | SPDX 3.0.1 output | Losses |
| --- | --- | --- |
| `creationInfo/created` | created |  |
| `creationInfo/creators` | createdBy, createdUsing | `actor` |
| `creationInfo/comment` | comment |  |
| `creationInfo/licenseListVersion` | licenseListVersion of every LicenseExpression | `unmapped-field` |
<!-- /generated -->

### Extracted license

<!-- generated: fields license -->
| SPDX 2.3 field | SPDX 3.0.1 output | Losses |
| --- | --- | --- |
| `licenseId` | (none) |  |
| `extractedText` | simplelicensing_licenseText |  |
| `name` | name |  |
| `comment` | comment |  |
| `seeAlsos` | expandedlicensing_seeAlso |  |
<!-- /generated -->

### Package

<!-- generated: fields package -->
| SPDX 2.3 field | SPDX 3.0.1 output | Losses |
| --- | --- | --- |
| `SPDXID` | (none) |  |
| `name` | name |  |
| `versionInfo` | software_packageVersion |  |
| `packageFileName` | software_File, hasDistributionArtifact relationship |  |
| `supplier` | suppliedBy | `no-assertion`, `actor` |
| `originator` | originatedBy | `no-assertion`, `actor` |
| `downloadLocation` | software_downloadLocation | `no-assertion` |
| `filesAnalyzed` | (none) | `files-analyzed` |
| `packageVerificationCode` | verifiedUsing (PackageVerificationCode) |  |
| `checksums` | verifiedUsing (Hash) | `unknown-value` |
| `homepage` | software_homePage | `no-assertion` |
| `sourceInfo` | software_sourceInfo |  |
| `licenseConcluded` | relationship hasConcludedLicense to a LicenseExpression |  |
| `licenseInfoFromFiles` | (none) | `license-info-from-files` |
| `licenseDeclared` | relationship hasDeclaredLicense to a LicenseExpression |  |
| `licenseComments` | (none) | `license-comments` |
| `copyrightText` | software_copyrightText |  |
| `summary` | summary |  |
| `description` | description |  |
| `comment` | comment |  |
| `externalRefs` | packageUrl, externalIdentifier, contentIdentifier, externalRef | `external-ref-type` |
| `attributionTexts` | software_attributionText |  |
| `primaryPackagePurpose` | software_primaryPurpose | `unknown-value` |
| `releaseDate` | releaseTime |  |
| `builtDate` | builtTime |  |
| `validUntilDate` | validUntilTime |  |
| `annotations` | Annotation | `unknown-value`, `actor` |
| `hasFiles` | contains relationship | `unresolved-reference` |
<!-- /generated -->

### File

<!-- generated: fields file -->
| SPDX 2.3 field | SPDX 3.0.1 output | Losses |
| --- | --- | --- |
| `SPDXID` | (none) |  |
| `fileName` | name, software_fileKind |  |
| `fileTypes` | software_primaryPurpose, software_additionalPurpose, contentType | `file-content-type`, `unknown-value` |
| `checksums` | verifiedUsing (Hash) | `unknown-value` |
| `licenseConcluded` | relationship hasConcludedLicense to a LicenseExpression |  |
| `licenseInfoInFiles` | relationship hasDeclaredLicense to a LicenseExpression | `no-assertion`, `license-info-joined` |
| `licenseComments` | (none) | `license-comments` |
| `copyrightText` | software_copyrightText |  |
| `comment` | comment |  |
| `noticeText` | (none) | `notice-text` |
| `fileContributors` | originatedBy (Person) |  |
| `attributionTexts` | software_attributionText |  |
| `annotations` | Annotation | `unknown-value`, `actor` |
| `fileDependencies` | (none) | `deprecated-field` |
<!-- /generated -->

### Snippet

<!-- generated: fields snippet -->
| SPDX 2.3 field | SPDX 3.0.1 output | Losses |
| --- | --- | --- |
| `SPDXID` | (none) |  |
| `snippetFromFile` | software_snippetFromFile, contains relationship | `unresolved-reference` |
| `ranges` | software_byteRange, software_lineRange | `snippet-range` |
| `licenseConcluded` | relationship hasConcludedLicense to a LicenseExpression |  |
| `licenseInfoInSnippets` | relationship hasDeclaredLicense to a LicenseExpression | `no-assertion`, `license-info-joined` |
| `licenseComments` | (none) | `license-comments` |
| `copyrightText` | software_copyrightText |  |
| `comment` | comment |  |
| `name` | name |  |
| `attributionTexts` | software_attributionText |  |
| `annotations` | Annotation | `unknown-value`, `actor` |
<!-- /generated -->

SPDX 3.0.1 allows one byte range and one line range for each snippet, and both count from 1. One entry of `ranges` gives a byte range from its two `offset` values and a line range from its two `lineNumber` values. An entry can hold both. The conversion writes the first byte range and the first line range. Each of these cases declares `snippet-range`.

- A later range of a kind that is already written is not written. The detail is `byte B-E` or `line B-E`.
- A range that starts or ends at 0 is not written. The detail has the same form.
- An entry with no complete pair of offsets and no complete pair of line numbers is not written. The detail is `no offset or line number`.
- A pointer of a written range whose `reference` is not the file of `snippetFromFile` is declared, and the range is still written. The detail is that reference. A pointer with no reference is not declared.

### Enumerated values

`primaryPackagePurpose` is matched after it is upper-cased and `_` is read as `-`, so `OPERATING_SYSTEM` and `OPERATING-SYSTEM` are the same value.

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

A `fileTypes` member is matched without regard to case. It becomes a purpose or a content type. The first purpose is `software_primaryPurpose`, and each later purpose is `software_additionalPurpose`. The first content type is `contentType`. Each later content type is the loss `file-content-type`, because SPDX 3.0.1 allows one.

<!-- generated: table file -->
| fileTypes member | Becomes | SPDX 3.0.1 |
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

A checksum `algorithm` is matched without regard to case. An algorithm outside the table keeps its value under the SPDX 3 algorithm `other`, with the loss `unknown-value`.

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

A package with a `packageFileName` gets a `software_File` named by it, joined to the package by a `hasDistributionArtifact` relationship. The package `checksums` then go to that file and not to the package.

### External references of a package

The `referenceType` selects the output. `referenceLocator` is the value, and `comment` is kept on the new node.

<!-- generated: table ref -->
| referenceType | referenceCategory | SPDX 3.0.1 | Type |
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

- A `purl` becomes `software_packageUrl` when it is the only `purl` of the package and it has no comment. Otherwise it becomes an `externalIdentifier` of type `packageUrl`.
- A type outside the table becomes an `externalRef` of type `other`, with the loss `external-ref-type`.
- A type inside the table whose `referenceCategory` is not the category shown also declares `external-ref-type`. The categories are compared after upper-casing, with `_` read as `-`.

## 4. Creation information and actors

An actor string has the form `Person: name (email)`, `Organization: name (email)`, or `Tool: name`.

- For a person or an organization, the text between the last `(` and a final `)` is the email when it holds an `@` and none of space, tab, `<`, `>`, `,`, `(`, and `)`. Empty parentheses mean no email. In every other case the parentheses are part of the name.
- An email becomes an `externalIdentifier` of type `email` on the actor.
- A string of any other form is the loss `actor`.

`creators` fills the `CreationInfo`. Each person and organization is an element in `createdBy`. Each tool is a `Tool` element in `createdUsing`. When the list names no person and no organization, each tool is also a `SoftwareAgent` of the same name in `createdBy`, because SPDX 3.0.1 requires an agent there.

`supplier` and `originator` accept a person or an organization. `NOASSERTION` is the loss `no-assertion`. A tool, or a string of another form, is the loss `actor`.

Each `fileContributors` member is a `Person` whose name is the whole string.

The conversion does not invent a creator or a creation date. An input with no `created` or no creators gives a `CreationInfo` that SPDX 3.0.1 validation rejects.

## 5. License expressions

A license field holds an SPDX license expression as a string. The conversion keeps the string and does not parse it into license elements.

- An expression becomes one `simplelicensing_LicenseExpression` element. The same string anywhere in the document is the same element.
- `licenseConcluded` and `licenseDeclared` become a `hasConcludedLicense` or `hasDeclaredLicense` relationship from the owner to that element.
- `NOASSERTION` and `NONE` are not expressions. The relationship points at `expandedlicensing_NoAssertionLicense` or `expandedlicensing_NoneLicense`.
- For each operand of the expression that starts with `LicenseRef-`, and each operand `DocumentRef-d:LicenseRef-x` whose document is declared, the element gets a `simplelicensing_customIdToUri` entry from the operand to its IRI.
- `licenseListVersion` is written on every license expression element. A value with one `.`, such as `3.21`, gets `.0` appended, because SPDX 3.0.1 requires three parts. A document with no license expression element has no place for the version, and section 9 gives the result.
- `dataLicense` becomes a license expression element, and the document points at it with `dataLicense`.

`licenseInfoInFiles` and `licenseInfoInSnippets` are lists, and SPDX 3 has one declared license. The conversion removes `NONE` and `NOASSERTION` from the list and joins the remaining members with ` AND `. When it joins two or more members, it first wraps a member that holds a space in parentheses.

- Two or more joined members declare `license-info-joined`. The member boundaries are not in the output.
- A keyword removed beside other members declares `no-assertion`.
- A list of only keywords points at `expandedlicensing_NoAssertionLicense` when it holds `NOASSERTION`, and at `expandedlicensing_NoneLicense` otherwise.

## 6. Relationships and annotations

`spdxElementId` is `from` and `relatedSpdxElement` is `to`. When the Swap column is `true`, the two ends change places. A row with a lifecycle scope gives a `LifecycleScopedRelationship` with that `scope`.

<!-- generated: table rel -->
| SPDX 2.3 | SPDX 3.0.1 | Swap | Lifecycle scope |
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
| `DYNAMIC_LINK` | `hasDynamicLink` | `true` | `-` |
| `EXAMPLE_OF` | `hasExample` | `true` | `-` |
| `EXPANDED_FROM_ARCHIVE` | `expandsTo` | `true` | `-` |
| `FILE_ADDED` | `hasAddedFile` | `true` | `-` |
| `FILE_DELETED` | `hasDeletedFile` | `true` | `-` |
| `FILE_MODIFIED` | `modifiedBy` | `false` | `-` |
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

The key `*` stands for one entry of `relationships`.

<!-- generated: fields relationship -->
| SPDX 2.3 field | SPDX 3.0.1 output | Losses |
| --- | --- | --- |
| `*` | Relationship or LifecycleScopedRelationship, by the relationship table | `relationship-type`, `unresolved-reference` |
<!-- /generated -->

- `relatedSpdxElement` `NONE` sets `completeness` to `complete`. `NOASSERTION` sets it to `noAssertion`.
- `comment` is kept.
- `PATCH_APPLIED` and `PATCH_FOR` give the same SPDX 3 relationship. `PATCH_APPLIED` therefore declares `relationship-type`.
- A type outside the table writes nothing and declares `relationship-type`.
- An end that is in another document adds an `ExternalMap` to the `import` list of the document. Its `externalSpdxId` is the IRI of that end, its `locationHint` is the `spdxDocument` of the other document, and its `verifiedUsing` is the checksum of the `externalDocumentRefs` entry.
- Each `externalDocumentRefs` entry itself adds an `ExternalMap` for the other document, with the same checksum, and a `NamespaceMap` from the `DocumentRef-` name to the base of the other document.
- A `describes` relationship from the document also adds its `to` to the roots of the Sbom.

Fields that name other elements become relationships of the same form: `hasFiles` and `snippetFromFile` give `contains`, `documentDescribes` gives `describes`, and `packageFileName` gives `hasDistributionArtifact`.

An annotation becomes an `Annotation` element. `comment` is `statement`. `annotationType` `REVIEW` is `review`, `OTHER` is `other`, and any other value is `other` with the loss `unknown-value`. Each annotation has its own `CreationInfo`, whose `created` is `annotationDate` and whose creator is `annotator`, by the rules of section 4. Annotations with the same date and annotator share one `CreationInfo`. An entry of `revieweds` becomes an annotation of type `review` on the document.

## 7. NOASSERTION, NONE, and absent fields

| Field | `NOASSERTION` | `NONE` | Absent |
| --- | --- | --- | --- |
| `downloadLocation`, `homepage` | Not written. Loss `no-assertion`. | Not written. Loss `no-assertion`. | Not written. |
| `supplier`, `originator` | Not written. Loss `no-assertion`. | Loss `actor`. | Not written. |
| `licenseConcluded`, `licenseDeclared`, `dataLicense` | `expandedlicensing_NoAssertionLicense` | `expandedlicensing_NoneLicense` | No relationship. |
| `licenseInfoInFiles`, `licenseInfoInSnippets` | Section 5. | Section 5. | No relationship. |
| `copyrightText` | Kept as the string. | Kept as the string. | Not written. |
| `relatedSpdxElement` | `NoAssertionElement`, `completeness` `noAssertion` | `NoneElement`, `completeness` `complete` | Not possible. |

The conversion never fills an absent field with `NOASSERTION`. SPDX 3.0.1 expresses "no assertion" by leaving the property out.

A reference `DocumentRef-d:…` cannot be resolved when no `externalDocumentRefs` entry is named `DocumentRef-d`. The conversion does not write the relationship, root, or property that would point at it, and declares the loss `unresolved-reference`.

## 8. The loss report

The report is a JSON object with two lists.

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

### Losses

A loss says that information in the input is not in the output, or is there in a form that does not convert back. Each loss has a pattern, the location of the field, and a `detail`.

The detail is the lost value as the input wrote it. Four patterns have their own form.

- A field that is dropped as a list gives its members joined by `, `.
- `external-ref-type` gives `referenceCategory`, a space, and `referenceType`.
- `snippet-range` gives one of the forms of section 3.
- `unmapped-field`, and a loss at an `input-path` location, give the value as compact JSON text with the keys of each object in alphabetical order. A string keeps its quotes.

<!-- generated: patterns -->
| Pattern | Meaning |
| --- | --- |
| `spdx2-to-spdx3/no-assertion` | A NONE or NOASSERTION keyword has no SPDX 3 property to sit in, so it is dropped. |
| `spdx2-to-spdx3/files-analyzed` | SPDX 3 has no property for filesAnalyzed, so the value false is dropped. |
| `spdx2-to-spdx3/license-info-from-files` | SPDX 3 has no property for licenseInfoFromFiles, so the list is dropped. |
| `spdx2-to-spdx3/license-comments` | SPDX 3 has no property for licenseComments, so the text is dropped. |
| `spdx2-to-spdx3/external-ref-type` | The external reference type is outside the mapping table, so it is written as a plain external reference of type other, or it is in the table under another category, so it is written by its type and only the category is dropped. |
| `spdx2-to-spdx3/file-content-type` | A file has more than one content type and SPDX 3 keeps only the first. |
| `spdx2-to-spdx3/notice-text` | SPDX 3 has no property for noticeText, so the text is dropped. |
| `spdx2-to-spdx3/deprecated-field` | A deprecated SPDX 2.3 field has no SPDX 3 counterpart, so it is dropped. |
| `spdx2-to-spdx3/relationship-type` | The relationship type is outside the mapping table, or SPDX 3 cannot tell it from another type (PATCH_APPLIED and PATCH_FOR). |
| `spdx2-to-spdx3/unresolved-reference` | A reference names no element of the document or of a listed external document, so what would point at it is dropped. |
| `spdx2-to-spdx3/unknown-value` | An enumerated value is outside the mapping table, so it is replaced by other or dropped. |
| `spdx2-to-spdx3/actor` | An actor string is not Person, Organization or Tool followed by a name, or is not allowed in this field, so it is dropped. |
| `spdx2-to-spdx3/license-info-joined` | Several license expressions of one file or snippet are joined into one expression with AND. |
| `spdx2-to-spdx3/snippet-range` | A snippet range has no SPDX 3 form, is a second range of its kind, or names another file, so it is dropped. |
| `spdx2-to-spdx3/unmapped-field` | No rule maps this field or its value has an unexpected type, so it is dropped. |
| `spdx2-to-spdx3/unread-input` | The reader did not read this part of the input, so it is not converted. |
<!-- /generated -->

A location has one of these forms.

| `kind` | Other keys | Meaning |
| --- | --- | --- |
| `document` | `field` | A field of the document. A field of `creationInfo` is written `creationInfo/<key>`. |
| `package`, `file`, `snippet` | `id`, `field` | A field of the element with that `SPDXID`. |
| `license` | `id`, `field` | A field of the extracted license with that `licenseId`. |
| `relationship` | `spdxElementId`, `relationshipType`, `relatedSpdxElement` | One relationship. |
| `input-path` | `path` | A JSON Pointer to a key of the JSON input that the reader did not read. |
| `input-line` | `line` | A line of the tag-value input that the reader did not read. |
| `input` | none | The tag-value input as a whole, for a reader message that names no line. |

The last three kinds come from the readers, before the conversion.

- A JSON key that the SPDX 2.3 model does not have is `unread-input` at its JSON Pointer. A key whose value is an empty array is not reported, because an empty array and an absent key mean the same.
- A tag-value line that the reader rejects is `unread-input` at its line. The detail is the message of the reader, then `: `, then the line.
- A tag-value line that the reader accepts but does not keep is `unread-input` at its line, with the line as detail. The conversion finds these lines by comparing the lines of the input with the lines of the document that was read. It compares each value as the reader parses it. A line that differs from the written form only in spelling, such as a `Relationship` line with two spaces, is not a loss. The common case is a repeated tag that can occur once. The reader keeps the last value of such a tag, and each earlier line is a loss, even when it holds the same value.
- The deprecated `artifactOfs` field, and the tag-value tags that start with `ArtifactOf`, are `deprecated-field` in place of `unread-input`.

The conversion returns losses and does not act on them. It applies no policy, such as failing on a pattern or keeping the lost value in an annotation.

### Synthesized nodes

`synthesized` lists every node of the output whose identifier does not come from an `SPDXID` or a `licenseId` of the input: minted elements, the Sbom, and each `CreationInfo`. `from` lists the input locations whose rules wrote the node, or `{"kind": "structure"}` for section 2. A node with several entries in `from` merges several input fields. For example, one `Organization` that is the supplier of two packages lists both `supplier` fields.

## 9. Fields that carry no information

These fields write nothing and declare nothing. This is the complete list.

<!-- generated: noinfo -->
| Location | Condition | Reason |
| --- | --- | --- |
| `document:SPDXID` | always | It is the local part of the document IRI. |
| `document:spdxVersion` | always | The output is SPDX 3.0.1 and says so in specVersion. |
| `document:documentNamespace` | always | It is the prefix of every IRI of the document. |
| `document:creationInfo/creators` | the value is the empty array | An empty list names no creator. |
| `package:SPDXID` | always | It is the local part of the element IRI. |
| `file:SPDXID` | always | It is the local part of the element IRI. |
| `snippet:SPDXID` | always | It is the local part of the element IRI. |
| `license:licenseId` | always | It is the local part of the license IRI. |
| `package:filesAnalyzed` | the value is true | true is the default (SPDX 2.3 clause 7.8). |
<!-- /generated -->

Any other field that would write nothing is declared as `unmapped-field`. That is how the conversion keeps the guarantee of `toSpdx3_complete`. On a well-formed input it happens in one case: `licenseListVersion` in a document for which the conversion writes no license expression element. Such a document has a `dataLicense` of `NONE` or `NOASSERTION` and no license field that holds an expression.

## 10. Limits

- The output is valid SPDX 3.0.1 when the input is valid SPDX 2.3. The conversion keeps a malformed date, an empty creator list, or a repeated `SPDXID` as it is, and the output is then invalid in the matching place.
- An annotation or a review with no annotator gives a `CreationInfo` with no `createdBy`, which SPDX 3.0.1 validation rejects. SPDX 2.3 requires the annotator.
- Among equal tag-value lines, the report declares the earlier ones as the lines the reader did not keep. When an annotation that the reader did not attach repeats lines of an attached annotation before it, the line numbers in the report are those of the attached annotation. The count and the text of the losses are correct.
- A tag-value `<text>` that is not closed runs to the end of the input. The report names the line where it opens, and every later line is part of that one loss.
- Two relationships with the same ends and type but different comments share one IRI and get both comments. SPDX 3.0.1 allows one comment.
- A reference `SPDXRef-x` that no element of the input has is written as `<base>SPDXRef-x` without a check. The output then points at a node that it does not describe.
- A reference to an element of another document has no type in this output. A validator that requires a type on every `to` reports it, although SPDX 3 permits the reference through the `ExternalMap`.
- The conversion to SPDX 2.3, and the proof that a round trip returns the declared part of the document, are later work.

## 11. From SPDX 3.0.1 to SPDX 2.3

### SpdxDocument

<!-- generated: back props SpdxDocument -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `name` | name |  |
| `comment` | comment |  |
| `creationInfo` | creationInfo | `unsupported-property` |
| `dataLicense` | dataLicense | `unsupported-property` |
| `rootElement` | documentDescribes |  |
| `element` | (none: the elements are written by their own rules) |  |
| `namespaceMap` | externalDocumentRefs/externalDocumentId | `unsupported-property` |
| `import` | externalDocumentRefs | `unsupported-property` |
<!-- /generated -->

### software_Sbom (root)

<!-- generated: back props software_Sbom (root) -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `rootElement` | documentDescribes |  |
| `element` | (none) |  |
| `name` | (none: the name of the document) | `unsupported-property` |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

### CreationInfo (document)

<!-- generated: back props CreationInfo (document) -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `created` | creationInfo/created |  |
| `createdBy` | creationInfo/creators | `unsupported-property` |
| `createdUsing` | creationInfo/creators | `unsupported-property` |
| `specVersion` | (none: 3.0.1) | `unsupported-property` |
| `comment` | creationInfo/comment |  |
<!-- /generated -->

### CreationInfo (annotation)

<!-- generated: back props CreationInfo (annotation) -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `created` | annotationDate |  |
| `createdBy` | annotator | `unsupported-property` |
| `createdUsing` | annotator | `unsupported-property` |
| `specVersion` | (none: 3.0.1) | `unsupported-property` |
<!-- /generated -->

### NamespaceMap

<!-- generated: back props NamespaceMap -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `prefix` | externalDocumentRefs/externalDocumentId |  |
| `namespace` | externalDocumentRefs/spdxDocument |  |
<!-- /generated -->

### ExternalMap

<!-- generated: back props ExternalMap -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `externalSpdxId` | externalDocumentRefs/spdxDocument |  |
| `locationHint` | externalDocumentRefs/spdxDocument | `unsupported-property` |
| `verifiedUsing` | externalDocumentRefs/checksum | `unsupported-property` |
<!-- /generated -->

### software_Package

<!-- generated: back props software_Package -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `name` | name |  |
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
| `software_packageUrl` | externalRefs (PACKAGE-MANAGER, purl) | `unsupported-property` |
| `externalIdentifier` | externalRefs | `unsupported-property` |
| `software_contentIdentifier` | externalRefs | `unsupported-property` |
| `externalRef` | externalRefs | `unsupported-property` |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

### software_File (written as a package)

<!-- generated: back props software_File (written as a package) -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `name` | name |  |
| `software_copyrightText` | copyrightText |  |
| `comment` | comment |  |
| `software_attributionText` | attributionTexts |  |
| `verifiedUsing` | checksums | `unsupported-property` |
| `software_fileKind` | primaryPackagePurpose |  |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

### software_File (distribution file of a package)

<!-- generated: back props software_File (distribution file of a package) -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `name` | packageFileName |  |
| `software_fileKind` | (none: file) |  |
| `verifiedUsing` | checksums | `unsupported-property` |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

### software_File

<!-- generated: back props software_File -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `name` | fileName |  |
| `software_primaryPurpose` | fileTypes | `unsupported-property` |
| `software_additionalPurpose` | fileTypes | `unsupported-property` |
| `contentType` | fileTypes | `unsupported-property` |
| `verifiedUsing` | checksums | `unsupported-property` |
| `software_copyrightText` | copyrightText |  |
| `comment` | comment |  |
| `software_attributionText` | attributionTexts |  |
| `originatedBy` | fileContributors | `unsupported-property` |
| `software_fileKind` | (none: file) | `unsupported-property` |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

### software_Snippet

<!-- generated: back props software_Snippet -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `name` | name |  |
| `software_snippetFromFile` | snippetFromFile | `unsupported-property` |
| `software_byteRange` | ranges | `unsupported-property` |
| `software_lineRange` | ranges | `unsupported-property` |
| `software_copyrightText` | copyrightText |  |
| `comment` | comment |  |
| `software_attributionText` | attributionTexts |  |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

### PositiveIntegerRange

<!-- generated: back props PositiveIntegerRange -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `beginIntegerRange` | ranges/startPointer |  |
| `endIntegerRange` | ranges/endPointer |  |
<!-- /generated -->

### Hash

<!-- generated: back props Hash -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `algorithm` | checksums/algorithm | `unsupported-property` |
| `hashValue` | checksums/checksumValue |  |
<!-- /generated -->

### PackageVerificationCode

<!-- generated: back props PackageVerificationCode -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `algorithm` | checksums/algorithm | `unsupported-property` |
| `hashValue` | checksums/checksumValue |  |
| `packageVerificationCodeExcludedFile` | packageVerificationCode/packageVerificationCodeExcludedFiles | `unsupported-property` |
<!-- /generated -->

### ExternalIdentifier

<!-- generated: back props ExternalIdentifier -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `externalIdentifierType` | externalRefs/referenceType |  |
| `identifier` | externalRefs/referenceLocator |  |
| `comment` | externalRefs/comment |  |
<!-- /generated -->

### ExternalRef

<!-- generated: back props ExternalRef -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `externalRefType` | externalRefs/referenceType |  |
| `locator` | externalRefs/referenceLocator |  |
| `comment` | externalRefs/comment |  |
<!-- /generated -->

### software_ContentIdentifier

<!-- generated: back props software_ContentIdentifier -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `software_contentIdentifierType` | externalRefs/referenceType |  |
| `software_contentIdentifierValue` | externalRefs/referenceLocator |  |
| `comment` | externalRefs/comment |  |
<!-- /generated -->

### Relationship

<!-- generated: back props Relationship -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `from` | spdxElementId, relatedSpdxElement | `unsupported-property` |
| `to` | relatedSpdxElement, spdxElementId |  |
| `relationshipType` | relationshipType | `unsupported-property` |
| `scope` | relationshipType | `unsupported-property` |
| `comment` | comment | `unsupported-property` |
| `completeness` | (none: NONE or NOASSERTION) | `unsupported-property` |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

### Relationship (field of its owner)

<!-- generated: back props Relationship (field of its owner) -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `from` | (the owner of the field) | `unsupported-property` |
| `to` | (the value of the field) |  |
| `relationshipType` | (the field) | `unsupported-property` |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

### Annotation

<!-- generated: back props Annotation -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `subject` | (the owner of the annotation) | `unsupported-property` |
| `annotationType` | annotationType | `unsupported-property` |
| `statement` | comment |  |
| `creationInfo` | annotationDate, annotator | `unsupported-property` |
<!-- /generated -->

### Person, Organization, Tool, SoftwareAgent

<!-- generated: back props Person, Organization, Tool, SoftwareAgent -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `name` | (the name in the string) |  |
| `externalIdentifier` | (the address in the string) | `unsupported-property` |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

### ExternalIdentifier (of an agent)

<!-- generated: back props ExternalIdentifier (of an agent) -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `externalIdentifierType` | (the type of the address) |  |
| `identifier` | (the address in the string) |  |
<!-- /generated -->

### simplelicensing_LicenseExpression

<!-- generated: back props simplelicensing_LicenseExpression -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `simplelicensing_licenseExpression` | the license expression |  |
| `simplelicensing_licenseListVersion` | creationInfo/licenseListVersion | `unsupported-property` |
| `simplelicensing_customIdToUri` | (none: the definition of the license) | `unsupported-property` |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

### DictionaryEntry

<!-- generated: back props DictionaryEntry -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `key` | (none: the definition of the license) |  |
| `value` | (none: the definition of the license) |  |
<!-- /generated -->

### expandedlicensing_ConjunctiveLicenseSet, expandedlicensing_DisjunctiveLicenseSet

<!-- generated: back props expandedlicensing_ConjunctiveLicenseSet, expandedlicensing_DisjunctiveLicenseSet -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `expandedlicensing_member` | the members of the expression |  |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

### expandedlicensing_OrLaterOperator

<!-- generated: back props expandedlicensing_OrLaterOperator -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `expandedlicensing_subjectLicense` | the license of the expression |  |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

### expandedlicensing_WithAdditionOperator

<!-- generated: back props expandedlicensing_WithAdditionOperator -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `expandedlicensing_subjectExtendableLicense` | the license of the expression |  |
| `expandedlicensing_subjectAddition` | the exception of the expression |  |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

### expandedlicensing_CustomLicense

<!-- generated: back props expandedlicensing_CustomLicense -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `simplelicensing_licenseText` | extractedText |  |
| `name` | name |  |
| `comment` | comment |  |
| `expandedlicensing_seeAlso` | seeAlsos |  |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

### Relationship types

<!-- generated: back rel -->
| SPDX 3.0.1 type | Lifecycle scope | SPDX 2.3 type | Swap |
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
| `hasDynamicLink` | `-` | `DYNAMIC_LINK` | `true` |
| `hasExample` | `-` | `EXAMPLE_OF` | `true` |
| `expandsTo` | `-` | `EXPANDED_FROM_ARCHIVE` | `true` |
| `hasAddedFile` | `-` | `FILE_ADDED` | `true` |
| `hasDeletedFile` | `-` | `FILE_DELETED` | `true` |
| `modifiedBy` | `-` | `FILE_MODIFIED` | `false` |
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

### Loss patterns

<!-- generated: back patterns -->
| Pattern | Meaning |
| --- | --- |
| `spdx3-to-spdx2/unsupported-element` | SPDX 2.3 cannot hold this element, or a relationship has such an element at one end, so it is not written. A file with no checksum that SPDX 2.3 can write is written as a package. |
| `spdx3-to-spdx2/unsupported-property` | SPDX 2.3 has no field for this property or for this value, or the field holds one value and the node has more, so the value is not written. |
| `spdx3-to-spdx2/relationship-type` | SPDX 2.3 has no relationship type for this SPDX 3 type and direction, so the relationship is not written. |
| `spdx3-to-spdx2/element-id` | The IRI is outside the document namespace, or its local part is not an SPDX 2.3 identifier, so the element gets an identifier made from a hash of the IRI. |
| `spdx3-to-spdx2/external-document-checksum` | The input gives no checksum that SPDX 2.3 can write for another document, so the reference is written without the checksum that SPDX 2.3 requires. |
| `spdx3-to-spdx2/invalid-output` | The conversion removed or replaced a part of its own output that would make the document invalid. This is a defect of the conversion. |
<!-- /generated -->
