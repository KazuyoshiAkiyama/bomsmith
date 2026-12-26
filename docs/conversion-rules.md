# Conversion rules: SPDX 2.3 to SPDX 3.0.1

This page states what bomsmith writes when it converts an SPDX 2.3 document to SPDX 3.0.1 JSON-LD. The rules are exact. Given an input, you can predict every node, every identifier, and every entry of the report. Sections 1 to 10 state that conversion. Section 11 states the conversion from SPDX 3.0.1 to SPDX 2.3. Section 12 defines the words that this project uses in a sense of its own.

- The input is SPDX 2.3 JSON or tag-value. SPDX 2.2 documents are read the same way.
- The output is one SPDX 3.0.1 JSON-LD document and one report in JSON.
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

Some SPDX 3 elements have no SPDX 2.3 identifier. The conversion generates an IRI for each from a hash of its content, so the same input always gives the same IRI.

| Element | IRI | Hash input |
| --- | --- | --- |
| The Sbom | `<base>sbom` | none |
| Relationship | `<base>SPDXRef-Relationship-<16 hex>` | `from` IRI, SPDX 3 relationship type, lifecycle scope or the empty string, `to` IRI |
| License expression | `<base>SPDXRef-LicenseExpression-<16 hex>` | the expression string |
| Person, Organization, Tool, SoftwareAgent | `<base>SPDXRef-Actor-<kind>-<8 hex>` | name, email or the empty string |
| Annotation | `<base>SPDXRef-Annotation-<16 hex>` | subject IRI, date, type, annotator, comment |
| Annotation of `licenseInfoFromFiles` | `<base>SPDXRef-Annotation-<16 hex>` | package IRI, statement |
| File made from `packageFileName` | `<base>SPDXRef-File-<16 hex>` | package `SPDXID`, file name |

The hash is FNV-1a, 64 bits. The offset basis is `0xcbf29ce484222325` and the prime is `0x100000001b3`. The input is the UTF-8 bytes of the fields in the order above, joined by the single byte `0x1F`. `<16 hex>` is the result as 16 lowercase hexadecimal digits. `<8 hex>` is the first 8 of those digits.

An actor IRI collides when two actors of one kind have the same `<8 hex>`, or when an `SPDXID` or a reference of the input is that IRI. Then each actor of that IRI adds `-1`, `-2`, and so on, in the order of name and then email. The numbering skips a number whose IRI is an identifier of the input. An actor IRI that does not collide has no suffix.

Two inputs that hash the same fields share one element. For example, `A DEPENDS_ON B` and `B DEPENDENCY_OF A` give one `dependsOn` relationship.

A hash, an external identifier, an external map, and a range are not elements. Each is a blank node. The JSON-LD output nests each one inside its owner.

## 2. Structure the conversion always writes

These nodes do not come from one field.

- One `SpdxDocument` at the document IRI.
- One `CreationInfo` blank node, `_:creationinfo`, with `specVersion` `3.0.1`. Every element points at it, except an `Annotation`, which section 6 describes.
- One `software_Sbom` at `<base>sbom`. The `rootElement` of the document is this Sbom.
- One `software_Package`, `software_File`, or `software_Snippet` for each package, file, and snippet, and one `expandedlicensing_CustomLicense` for each entry of `hasExtractedLicensingInfos`.
- The `element` list of the document holds the Sbom and every element the conversion writes, generated elements included. The Sbom has no `element` list.
- The `rootElement` list of the Sbom holds what the document describes: each member of `documentDescribes`, each element that the document `DESCRIBES`, and each element that is `DESCRIBED_BY` the document. The document itself is never a root. When that leaves no root, every package is a root, or every file when the document has no package.

## 3. Field rules

Each table lists every field the SPDX 2.3 model has. A field that is absent from the input writes nothing and declares nothing. The loss column names the patterns of section 8 without the prefix `spdx2-to-spdx3/`.

### Document

<!-- generated: fields document -->
| SPDX 2.3 field | SPDX 3.0.1 output | Losses |
| --- | --- | --- |
| `spdxVersion` | (none) | `unknown-value` |
| `SPDXID` | (none) |  |
| `documentNamespace` | (none) | `spelling` |
| `dataLicense` | dataLicense (a LicenseExpression) |  |
| `name` | name |  |
| `externalDocumentRefs` | import (ExternalMap), namespaceMap (NamespaceMap) | `spelling`, `unknown-value` |
| `comment` | comment |  |
| `documentDescribes` | describes relationship, Sbom rootElement | `unresolved-reference`, `relationship-source`, `spelling` |
| `annotations` | Annotation | `spelling`, `unknown-value`, `actor` |
| `revieweds` | Annotation (review) | `actor` |
<!-- /generated -->

### Creation information

<!-- generated: fields creationInfo -->
| SPDX 2.3 field | SPDX 3.0.1 output | Losses |
| --- | --- | --- |
| `creationInfo/created` | created |  |
| `creationInfo/creators` | createdBy, createdUsing | `spelling`, `actor` |
| `creationInfo/comment` | comment |  |
| `creationInfo/licenseListVersion` | licenseListVersion of every LicenseExpression | `spelling`, `unmapped-field` |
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
| `supplier` | suppliedBy | `spelling`, `no-assertion`, `actor` |
| `originator` | originatedBy | `spelling`, `no-assertion`, `actor` |
| `downloadLocation` | software_downloadLocation | `no-assertion` |
| `filesAnalyzed` | (none) | `files-analyzed` |
| `packageVerificationCode` | verifiedUsing (PackageVerificationCode) |  |
| `checksums` | verifiedUsing (Hash) | `spelling`, `unknown-value` |
| `homepage` | software_homePage | `no-assertion` |
| `sourceInfo` | software_sourceInfo |  |
| `licenseConcluded` | relationship hasConcludedLicense to a LicenseExpression |  |
| `licenseInfoFromFiles` | Annotation (other) | `license-info-from-files` |
| `licenseDeclared` | relationship hasDeclaredLicense to a LicenseExpression |  |
| `licenseComments` | (none) | `license-comments` |
| `copyrightText` | software_copyrightText |  |
| `summary` | summary |  |
| `description` | description |  |
| `comment` | comment |  |
| `externalRefs` | packageUrl, externalIdentifier, contentIdentifier, externalRef | `spelling`, `external-ref-type` |
| `attributionTexts` | software_attributionText |  |
| `primaryPackagePurpose` | software_primaryPurpose | `spelling`, `unknown-value` |
| `releaseDate` | releaseTime |  |
| `builtDate` | builtTime |  |
| `validUntilDate` | validUntilTime |  |
| `annotations` | Annotation | `spelling`, `unknown-value`, `actor` |
| `hasFiles` | contains relationship | `unresolved-reference`, `relationship-source`, `spelling` |
<!-- /generated -->

### File

<!-- generated: fields file -->
| SPDX 2.3 field | SPDX 3.0.1 output | Losses |
| --- | --- | --- |
| `SPDXID` | (none) |  |
| `fileName` | name, software_fileKind |  |
| `fileTypes` | software_primaryPurpose, software_additionalPurpose, contentType | `spelling`, `file-content-type`, `unknown-value` |
| `checksums` | verifiedUsing (Hash) | `spelling`, `unknown-value` |
| `licenseConcluded` | relationship hasConcludedLicense to a LicenseExpression |  |
| `licenseInfoInFiles` | relationship hasDeclaredLicense to a LicenseExpression | `no-assertion`, `license-info-joined` |
| `licenseComments` | (none) | `license-comments` |
| `copyrightText` | software_copyrightText |  |
| `comment` | comment |  |
| `noticeText` | (none) | `notice-text` |
| `fileContributors` | originatedBy (Person) |  |
| `attributionTexts` | software_attributionText |  |
| `annotations` | Annotation | `spelling`, `unknown-value`, `actor` |
| `fileDependencies` | (none) | `deprecated-field` |
<!-- /generated -->

### Snippet

<!-- generated: fields snippet -->
| SPDX 2.3 field | SPDX 3.0.1 output | Losses |
| --- | --- | --- |
| `SPDXID` | (none) |  |
| `snippetFromFile` | software_snippetFromFile, contains relationship | `unresolved-reference`, `snippet-range` |
| `ranges` | software_byteRange, software_lineRange | `snippet-range` |
| `licenseConcluded` | relationship hasConcludedLicense to a LicenseExpression |  |
| `licenseInfoInSnippets` | relationship hasDeclaredLicense to a LicenseExpression | `no-assertion`, `license-info-joined` |
| `licenseComments` | (none) | `license-comments` |
| `copyrightText` | software_copyrightText |  |
| `comment` | comment |  |
| `name` | name |  |
| `attributionTexts` | software_attributionText |  |
| `annotations` | Annotation | `spelling`, `unknown-value`, `actor` |
<!-- /generated -->

SPDX 3.0.1 allows one byte range and one line range for each snippet, and both count from 1. One entry of `ranges` gives a byte range from its two `offset` values and a line range from its two `lineNumber` values. An entry can hold both. The conversion writes the first byte range and the first line range. Each of these cases declares `snippet-range`.

- A later range of a kind that is already written is not written. The detail is `byte B-E` or `line B-E`. A later range equal to the written one is not declared, because the comparison ignores repetition.
- A range that starts or ends at 0 is not written. The detail has the same form.
- An entry with no complete pair of offsets and no complete pair of line numbers is not written. The detail is `no offset or line number`.
- A pointer of a written range whose `reference` is not the file of `snippetFromFile`, or is a `DocumentRef-` name for a file of the document itself, is declared, and the range is still written. The detail is that reference. The conversion to SPDX 2.3 writes the `SPDXID` of the file.
- The conversion to SPDX 2.3 writes each written range as an entry of its own, with `reference` on both pointers and only the numbers of its kind (section 11). An entry that would come back in another form is declared when no case above declares it. Examples are an entry with both pairs, a pointer with no `reference`, and a `lineNumber` on one pointer of a byte range. The detail is `the conversion to SPDX 2.3 writes the range in another form`.
- A snippet whose `snippetFromFile` names a file of an external document, such as `DocumentRef-x:SPDXRef-far`, is declared at `snippetFromFile`, because the conversion to SPDX 2.3 writes no such snippet (row G33 of `docs/ambiguities.md`). The detail is the value of `snippetFromFile`.
- A snippet with no entry in `ranges` is declared at `ranges`, because the conversion to SPDX 2.3 writes no snippet without a range. The detail is `no range`.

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

The `referenceType` selects the output. `referenceLocator` is the value, and `comment` is kept on the new node. The label of the node comes from the package, the SPDX 3 type, and the locator, and from the comment when the reference has one. So two references that differ only in the comment give two nodes.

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

`creators` fills the `CreationInfo`. Each person and organization is an element in `createdBy`. Each tool is a `Tool` element in `createdUsing`. When the list names no person and no organization, each tool is also a `SoftwareAgent` of the same name in `createdBy`, because SPDX 3.0.1 requires an `Agent` there.

`supplier` and `originator` accept a person or an organization. `NOASSERTION` is the loss `no-assertion`. A tool, or a string of another form, is the loss `actor`.

Each `fileContributors` member is a `Person`. SPDX 2.3 gives the field no form. The conversion reads a name and an email only out of a string `<name> (<email>)` that meets each of these conditions.

- The string ends in `)`, and one space stands before the last `(`.
- The text before that space, which is the name, is not empty.
- The text in the last parentheses holds an `@` and none of space, tab, `<`, `>`, `,`, `(`, and `)`. This text is the email.

Every other string is the name as a whole. The following table shows an example of each case.

| Member | Name | Email |
| --- | --- | --- |
| `Bob (b@e.example)` | `Bob` | `b@e.example` |
| `Bob (Example Corp) (b@e.example)` | `Bob (Example Corp)` | `b@e.example` |
| `Bob (Example Corp)` | `Bob (Example Corp)` | none |
| `Bob <b@e.example>` | `Bob <b@e.example>` | none |
| `Bob ()` | `Bob ()` | none |

The conversion to SPDX 2.3 joins the name and the email again. `contributorText_splitContributor` in `formal/Bomsmith/Proofs/Contributor.lean` proves that the joined string is the string that was split. This reading is the choice of bomsmith (row G25 of `docs/ambiguities.md`).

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
- A keyword removed beside other members declares `no-assertion`. So does a list with both `NONE` and `NOASSERTION`, because the output keeps only `NOASSERTION`.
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
| `*` | Relationship or LifecycleScopedRelationship, by the relationship table | `relationship-type`, `unresolved-reference`, `relationship-source` |
<!-- /generated -->

- `relatedSpdxElement` `NONE` sets `completeness` to `complete`. `NOASSERTION` sets it to `noAssertion`.
- `comment` is kept.
- `PATCH_APPLIED` and `PATCH_FOR` give the same SPDX 3 relationship. `PATCH_APPLIED` therefore declares `relationship-type`.
- A type outside the table writes nothing and declares `relationship-type`.
- An end that is in an external document adds an `ExternalMap` to the `import` list of the document. Its `externalSpdxId` is the IRI of that end, its `locationHint` is the `spdxDocument` of the external document, and its `verifiedUsing` is the checksum of the `externalDocumentRefs` entry.
- Each `externalDocumentRefs` entry itself adds an `ExternalMap` for the external document, with the same checksum, and a `NamespaceMap` from the `DocumentRef-` name to the base of the external document.
- A `describes` relationship from the document also adds its `to` to the roots of the Sbom.
- An end can have more than one name in the document. Two entries of `externalDocumentRefs` can hold one namespace, or an entry can hold the namespace of the document itself. The relationship then also retreats the entry, as the next subsection states.

### Retreated entries

The conversion keeps the entries of `relationships` that give a relationship node when the conversion to SPDX 2.3 cannot write those entries from the node alone. That is the case in two ways.

- The name of an end is ambiguous. SPDX 3 has one IRI for an element, so an IRI does not say which of two names an entry used. The name of an end is ambiguous when two or more of the bases of section 1 (the base of the document and the base of each `externalDocumentRefs` entry) equal the base of that end. A base that is only the start of another base does not make a name ambiguous.
- The entries that give the node are not the entries that section 11 writes for it. Section 11 chooses one row of the relationship table and one order of the ends, and writes one entry for each comment of the node, or one entry with no comment. So an entry with another row or order, such as `CONTAINED_BY`, `DEPENDENCY_OF`, or `PATCH_APPLIED`, is kept. Entries with a comment and entries with none that give one node are kept too. So is a `CONTAINS` entry with no comment from the file of a snippet to the snippet: section 11 reads its node as `snippetFromFile` and writes no relationship for it.

- The relationship has an `extension`, a `CdxPropertiesExtension` of the Extension profile.
- Each entry of `relationships` that gives the node is one `CdxPropertyEntry` in its `cdxProperty`. The JSON-LD file writes `extension_cdxProperty` as an array also when it holds one entry. The `cdxPropName` is `bomsmith:spdx2:relationship`. The `cdxPropValue` is the compact JSON text of the whole entry.
- Keeping an entry adds no loss to the report, because the conversion to SPDX 2.3 can return the entry. Section 11 states when it does. A loss that the rules above declare for the entry stays, such as `relationship-type` for `PATCH_APPLIED`.

### Fields and annotations

Fields that name other elements become relationships of the same form: `hasFiles` and `snippetFromFile` give `contains`, `documentDescribes` gives `describes`, and `packageFileName` gives `hasDistributionArtifact`.

The output does not say whether a `describes` or a `contains` relationship came from a field or from an entry of `relationships`, because the conversion writes the same relationship for both. These nodes keep no retreated entries. The report declares `relationship-source` where the conversion to SPDX 2.3 writes something that the input did not have (section 11).

- A member of `documentDescribes` with no entry that gives the same `describes` relationship from the document has the loss at `documentDescribes`, with the member as the detail. The conversion to SPDX 2.3 adds a `DESCRIBES` relationship for it.
- An entry that gives a `describes` relationship from the document to an element with no member in `documentDescribes` has the loss at `documentDescribes`, with that element as the detail. The conversion to SPDX 2.3 adds the member. An entry whose other end is the document, `NONE`, or `NOASSERTION` has no such loss, because the conversion to SPDX 2.3 adds no member for it.
- A member of `documentDescribes` that the conversion to SPDX 2.3 writes with another name is `spelling` at `documentDescribes`, with the member as the detail. When two `DocumentRef-` names stand for one namespace, that conversion writes the first name in code point order. When the namespace is the one of the document itself, a member that names an element of the document comes back as the `SPDXID` of the element.
- Each member of `hasFiles` has the loss at `hasFiles`, with the member as the detail. The conversion to SPDX 2.3 never writes `hasFiles`.
- A member of `hasFiles` whose relationship comes back with another name is also `spelling` at `hasFiles`, with the member as the detail. The names follow the rule for `documentDescribes`. The loss is there even when an entry of `relationships` keeps the name of the member.

An annotation becomes an `Annotation` element. `comment` is `statement`. `annotationType` `REVIEW` is `review`, `OTHER` is `other`, and any other value is `other` with the loss `unknown-value`. Each annotation has its own `CreationInfo`, whose `created` is `annotationDate` and whose creator is `annotator`, by the rules of section 4. Annotations with the same date and annotator share one `CreationInfo`. An entry of `revieweds` becomes an annotation of type `review` on the document. The annotation keeps the entry in a `CdxPropertiesExtension`, under the name `bomsmith:spdx2:reviewed`, in the form of the subsection "Retreated entries". When an annotation of the document gives the same node, because it has the type `REVIEW` and the same date, annotator, and comment, the node keeps that annotation too, under the name `bomsmith:spdx2:annotation`. Section 11 states when the conversion to SPDX 2.3 returns the entries.

The `licenseInfoFromFiles` of a package becomes one `Annotation` of type `other` on the package, in the form that the SPDX guide from 2.3 to 3.0 recommends (B35 of `docs/open-questions.md`). The `statement` is `SPDX 2.X LicenseInfoInFiles: ` and the members in their order, joined by `, `. The annotation has the `CreationInfo` of the document, because no annotator wrote it. A list with a member that is empty, that holds `, `, or that has a `DocumentRef-` name that `externalDocumentRefs` does not give a namespace is not written. It has the loss `license-info-from-files`, because the conversion to SPDX 2.3 would not read the same list.

## 7. NOASSERTION, NONE, and absent fields

| Field | `NOASSERTION` | `NONE` | Absent |
| --- | --- | --- | --- |
| `downloadLocation`, `homepage` | Not written. Loss `no-assertion`. | Not written. Loss `no-assertion`. | Not written. |
| `supplier`, `originator` | Not written. Loss `no-assertion`. | Loss `actor`. | Not written. |
| `licenseConcluded`, `licenseDeclared`, `dataLicense` | `expandedlicensing_NoAssertionLicense` | `expandedlicensing_NoneLicense` | No relationship. |
| `licenseInfoInFiles`, `licenseInfoInSnippets` | Section 5. | Section 5. | No relationship. |
| `copyrightText` | Kept as the string. | Kept as the string. | Not written. |
| `relatedSpdxElement` | `NoAssertionElement`, `completeness` `noAssertion` | `NoneElement`, `completeness` `complete` | Not possible. |

A `homepage` or a `downloadLocation` that is empty or has no URI scheme is written as it is, as the official converters of SPDX write it (B35 of `docs/open-questions.md`). The conversion to SPDX 2.3 cannot write such a value and declares `unsupported-property`. The report of the first conversion declares nothing (B29).

The conversion never fills an absent field with `NOASSERTION`. SPDX 3.0.1 expresses "no assertion" by leaving the property out.

A reference `DocumentRef-d:…` cannot be resolved when no `externalDocumentRefs` entry is named `DocumentRef-d`. The conversion does not write the relationship, root, or property that would point at it, and declares the loss `unresolved-reference`.

## 8. The report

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
| `spdx2-to-spdx3/no-assertion` | A NONE or NOASSERTION keyword has no SPDX 3 property to hold it, so it is dropped. |
| `spdx2-to-spdx3/files-analyzed` | SPDX 3 has no property for filesAnalyzed, so the value false is dropped. |
| `spdx2-to-spdx3/license-info-from-files` | A member of licenseInfoFromFiles is empty, holds the separator of the list, or names a DocumentRef- that the document does not list with a namespace, so the list would not come back from its annotation and is dropped. |
| `spdx2-to-spdx3/license-comments` | SPDX 3 has no property for licenseComments, so the text is dropped. |
| `spdx2-to-spdx3/external-ref-type` | The external reference type is outside the mapping table, so it is written as a plain external reference of type other, or it is in the table under another category, so it is written by its type and only the category is dropped. |
| `spdx2-to-spdx3/file-content-type` | A file has more than one content type and SPDX 3 keeps only the first. |
| `spdx2-to-spdx3/notice-text` | SPDX 3 has no property for noticeText, so the text is dropped. |
| `spdx2-to-spdx3/deprecated-field` | A deprecated SPDX 2.3 field has no SPDX 3 counterpart, so it is dropped. |
| `spdx2-to-spdx3/relationship-type` | The relationship type is outside the mapping table, or SPDX 3 cannot tell it from another type (PATCH_APPLIED and PATCH_FOR). |
| `spdx2-to-spdx3/relationship-source` | The conversion gives one relationship for a documentDescribes or hasFiles member and for a relationship entry, so the conversion to SPDX 2.3 adds a DESCRIBES relationship or a documentDescribes member that the input did not have, or drops hasFiles. |
| `spdx2-to-spdx3/spelling` | The conversion to SPDX 2.3 writes the value in the spelling that SPDX 2.3 gives it, so the original spelling, which is the detail, does not come back. |
| `spdx2-to-spdx3/unresolved-reference` | A reference names no element of the document or of a listed external document, so what would point at it is dropped. |
| `spdx2-to-spdx3/unknown-value` | An enumerated value is outside the mapping table, so it is replaced by other or dropped. |
| `spdx2-to-spdx3/actor` | An actor string is not Person, Organization or Tool followed by a name, or is not allowed in this field, so it is dropped. |
| `spdx2-to-spdx3/license-info-joined` | Several license expressions of one file or snippet are joined into one expression with AND. |
| `spdx2-to-spdx3/snippet-range` | A snippet range has no SPDX 3 form, is a second range of its kind, names another file, or has a form that the conversion to SPDX 2.3 writes in another way, or a snippet is of a file of an external document, so the range or the snippet is dropped or rewritten. |
| `spdx2-to-spdx3/unmapped-field` | No rule maps this field or its value has an unexpected type, so it is dropped. |
| `spdx2-to-spdx3/unread-input` | The reader did not read this part of the input, so it is not converted. |
| `spdx2-to-spdx3/lone-surrogate` | The input has a Unicode escape from \ud800 to \udfff that is not part of a pair, which is no character, so U+FFFD takes its place. The original value shows the escape as text. |
| `spdx2-to-spdx3/repeated-identifier` | The input gives one identifier to more than one element, or one namespace to more than one external document reference, so the output has one node for them and does not say which value came from which one. |
<!-- /generated -->

A location has one of these forms.

| `kind` | Other keys | Meaning |
| --- | --- | --- |
| `document` | `field` | A field of the document. A field of `creationInfo` is written `creationInfo/<key>`. |
| `package`, `file`, `snippet` | `id`, `field` | A field of the element with that `SPDXID`. |
| `license` | `id`, `field` | A field of the extracted license with that `licenseId`. |
| `relationship` | `spdxElementId`, `relationshipType`, `relatedSpdxElement` | One relationship. |
| `input-path` | `path` | A JSON Pointer to a part of the JSON input that the reader did not read, that holds a lone surrogate, or that repeats an identifier. For a tag-value input, the pointer is one in the document as SPDX 2.3 JSON holds it. |
| `input-line` | `line` | A line of the tag-value input that the reader did not read. |
| `input` | none | The tag-value input as a whole, for a reader message that names no line. |

The last three kinds of location describe the input before the conversion.

- A JSON key that the SPDX 2.3 model does not have is `unread-input` at its JSON Pointer. A key whose value is an empty array is not reported, because an empty array and an absent key mean the same.
- A tag-value line that the reader rejects is `unread-input` at its line. The detail is the message of the reader, then `: `, then the line.
- A tag-value line that the reader accepts but does not keep is `unread-input` at its line, with the line as detail. The conversion finds these lines by comparing the lines of the input with the lines of the document that was read. It compares each value as the reader parses it. A line that differs from the written form only in spelling, such as a `Relationship` line with two spaces, is not a loss. The common case is a repeated tag that can occur once. The reader keeps the last value of such a tag, and each earlier line is a loss, even when it holds the same value.
- The detail of a value in `<text>` has each line of the value.
- Text after `</text>` on the same line is `unread-input` at that line.
- SPDX 2.3 gives each element an `SPDXID` of its own. When packages, files, snippets, or extracted licenses share one identifier, or one of them has the identifier of the document, the output has one node for them with the values of all. Each element after the first one is `repeated-identifier` at its JSON Pointer, and `original` in the loss list file is the whole element as the reader read it. A part that the reader did not read is a loss of its own. An element is no loss when the reader read the same values for it as for the first one.
- Two entries of `externalDocumentRefs` can have the same namespace, with one name or with two. When one entry has a `checksum`, each such entry with no `checksum` is `repeated-identifier` too, because the output does not say that the input had it.
- A lone surrogate is a Unicode escape from `\ud800` to `\udfff` that is not part of a pair. A JSON string or key that holds one is `lone-surrogate` at its JSON Pointer. Such an escape names no character, and the output has U+FFFD in its place. In the pointer, in the detail, and in `original`, each lone surrogate is text: a backslash, `u`, and the four digits. A key with a lone surrogate is one loss with its whole value. When two keys of an object in that value are equal in this form, `original` holds one of them, and another loss of the same part holds both. The `action` is `dropped`, because the output does not hold the escape, and the entry is not restorable.
- A tag-value line that starts with `#` is a comment of the file and not a field of the document, so it is not reported.
- The deprecated `artifactOfs` field, and the tag-value tags that start with `ArtifactOf`, are `deprecated-field` in place of `unread-input`.

The conversion returns losses and does not act on them. It applies no policy, such as failing on a pattern or keeping the lost value in an annotation. The option `--fail-on-loss` of the command, in the next section, is the one exception: it changes the exit code.

### The loss list file

`oracle convert json` and `oracle convert spdx3` write the loss list file when you give `--loss-list FILE`. The file lists the losses of the report in a form for a person and for a program.

```sh
oracle convert json CONTEXT INPUT.spdx.json OUTPUT.spdx3.json REPORT.json --loss-list losses.json
```

```json
{
  "version": 3,
  "tool": "bomsmith",
  "toolVersion": "0.0.1",
  "from": {
    "format": "SPDX",
    "version": "2.3",
    "serialization": "JSON"
  },
  "to": {
    "format": "SPDX",
    "version": "3.0.1",
    "serialization": "JSON-LD"
  },
  "input": {
    "documentId": "https://example.org/d",
    "sha256": "<64 hexadecimal digits>"
  },
  "output": {
    "documentId": "https://example.org/d#SPDXRef-DOCUMENT",
    "sha256": "<64 hexadecimal digits>"
  },
  "summary": {
    "total": 1,
    "byKind": {
      "spelling": 1
    }
  },
  "losses": [
    {
      "kind": "spelling",
      "action": "rewritten",
      "count": 1,
      "location": {
        "elementId": "https://example.org/d#SPDXRef-p",
        "field": "supplier"
      },
      "original": "Person: A ()",
      "converted": [
        {
          "spdxId": "https://example.org/d#SPDXRef-p",
          "suppliedBy": "https://example.org/d#SPDXRef-Actor-Person-<8 hexadecimal digits>"
        }
      ],
      "restorable": true,
      "detail": "The conversion to SPDX 2.3 writes the value in the spelling that SPDX 2.3 gives it, so the original spelling, which is the detail, does not come back."
    }
  ]
}
```

- The command writes the file also when there is no loss. `losses` is then `[]` and `total` is `0`.
- The text is JSON in UTF-8, with an indent of two spaces and a final line break. It holds no time. The same input gives the same bytes.
- `toolVersion` is the `version` of `formal/lakefile.toml`.
- `from` and `to` name the formats. For `oracle convert json` they are SPDX 2.3 JSON and SPDX 3.0.1 JSON-LD, and for `oracle convert spdx3` the reverse. For `oracle convert tv`, the `serialization` of `from` is `tag-value`.
- `input` and `output` bind the file to the two documents. `sha256` is the SHA-256 (FIPS 180-4) of the bytes of the input file and of the written output file. `documentId` is the `documentNamespace` of an SPDX 2.3 document, and the IRI of the `SpdxDocument` of an SPDX 3 document.
- The direction `spdx2-to-spdx3` is the conversion from SPDX 2.3 to SPDX 3.0.1, and `spdx3-to-spdx2` is the reverse.
- `schema/loss-list.schema.json` is the JSON Schema of the file. `oracle loss-list-schema` prints it. It lists each `kind` with its meaning and the actions it can take. A new kind is a compatible change. A change of the meaning of a kind or of a member raises `version`.
- `kind` is the pattern of the loss without its first part. The kinds are the patterns of the table of the section Losses above for `spdx2-to-spdx3`, and of the section Loss patterns of section 11 for `spdx3-to-spdx2`, with the kind `synthesized`. `relationship-type` is a kind of both directions.
- `action` says what the conversion did. `dropped`: the output holds nothing for the location, and the entry has no `converted`. `rewritten`: the output holds the value in another form, in `converted`. `merged`: the output holds one value for several inputs, as `license-info-joined` and `relationship-source` do. `synthesized`: the output holds a value that the input did not give, in `converted`.
- `count` is the number of losses that the entry stands for. Losses that are equal in every other member are one entry, at the place of the first of them. Losses that differ in any member, such as two lost relationships of one element, stay separate entries.
- `location` names the place. `elementId` is the IRI of the element in the output. `field` is the field of the input, such as `supplier` or `creationInfo/creators`, and `relationships` for a relationship. For a JSON part that the reader did not read, `field` is a JSON pointer. When the part is in an element of `packages`, `files`, `snippets`, `hasExtractedLicensingInfos`, or `relationships`, `elementId` is the IRI of that element and the pointer starts at the element, for example `/packageExtra`. Otherwise, or when a relationship is not in the output, `elementId` is the `documentNamespace` of the input and the pointer starts at the document. For a line of tag-value, `elementId` is the `documentNamespace` and `field` is `line` and the number.
- `original` is the whole value of the field in the input, as JSON: the whole list of `checksums`, and the whole object of a relationship. It is `null` when the input has no such field and for a loss of the whole input. For a line of tag-value, it is the text of the line.
- `converted` is what the rule of the field wrote in the output. It holds each node of the SPDX 3 JSON-LD `@graph` that holds a triple of the rule. Each node keeps the members that the rule wrote, with the values that the output gives them, so each node of `converted` is part of the node of the output with the same identifier. The member `element` holds only the elements that the rule added, because the list of the output names every element of the document.
- `restorable` is `false` when the conversion knows that the restore mode cannot put `original` back. An entry with `true` can still be refused, for example when the output was changed or when the conversion to SPDX 2.3 does not write the element, and the report of the restore gives the reason. It is `false` for a line of tag-value, for a JSON pointer that leads through a list, because the number of a list member in the input does not name a member of the output, for a part of an element whose IRI another part of the input also has, for a field whose value differs from the value of the first element with the same `SPDXID`, for a loss of the whole input, and for an entry that is `merged` or `rewritten` and has no `converted`.
- `detail` is the meaning of the kind from those tables.
- In the direction `spdx3-to-spdx2`, `elementId` is the `SPDXID` that the output gives the node, or the IRI of the node when the output does not hold it. `field` is the property of the input, as the context names it, for `unsupported-property`, and empty for a loss of a whole node. For `unsupported-property`, `original` is the JSON-LD nodes of the property and of the parts under it. A part is a blank node, or a node with an IRI and no `creationInfo`, such as an `ExternalRef` that has an IRI. For `unsupported-element` and `relationship-type`, `original` is the JSON-LD nodes of the node and of its parts. A blank node that no node with an IRI reaches has no identifier in the output, so its loss is located at the document, and `original` holds the blank node. For `generated-identifier`, `original` is the IRI, `converted` is the `SPDXID`, and `action` is `rewritten`. For `node-iri`, `original` is the IRI. For `unread-input`, `original` is the unread part of the input. Other kinds have no `original`. `restorable` is true when the entry has `original`, except in these cases: a `node-iri` of a node other than the `SpdxDocument`, a `generated-identifier` that names an end of a relationship, the property `element`, a property of a node that comes back under another IRI, a property of a blank node that no node with an IRI reaches, and `unread-input`. When a lost blank node holds another one, only the entry of the holder is restorable, because its `original` holds both. The detail of the report follows `Detail: `.
- In the direction `spdx3-to-spdx2`, each entry of `synthesized` in the report is an entry of the kind `synthesized` with the `action` `synthesized`. `location` is the element and the field of the output, `original` is `null`, `converted` is the value that the output holds at that field, and `restorable` is true except for the fields `checksums`, `externalDocumentRefs`, and `documentNamespace`. The reason follows the meaning of the kind.
- The entries follow the input. In the direction `spdx2-to-spdx3`, that is the order in which the conversion reads the input: the fields of the document, the creation information, the extracted licenses, the packages, the files, the snippets, and the relationships, each list in its order in the input, then the parts that the reader did not read. JSON gives no order to the members of an object, so the fields of one element come in the order of the field tables of section 3. In the direction `spdx3-to-spdx2`, that is the order in which the nodes first occur in the input. A location is an `elementId` and a `field`. The entries at one location are sorted by `kind`, and the entries of one kind keep the order of the input. In the direction `spdx2-to-spdx3`, equal parts of the input give one entry, and its `count` is their number. In the direction `spdx3-to-spdx2`, blank nodes with one content are one value, so they give one loss.

`version` is 3, and `oracle restore` reads version 3 only. Versions 1 and 2 were in use until 2026-12-25.

Version 3 made these changes:

- Each entry has a `count`, and equal losses are one entry. In version 2 each loss was an entry, so a document with 800 members of `documentDescribes` could repeat one list of 800 members 800 times. `total` and `byKind` keep their meaning.
- Each loss of an element holds the `original`, the `converted`, and the `action` of that element. In version 2, when two elements had one `SPDXID`, the losses of the second one held the values of the first. The output has one node for both elements, so a restore puts back the values of the first one, and the losses with other values are not restorable.

Version 2 made these changes:

- `converted` holds only the members of `element` that the rule added. In version 1 each entry repeated the whole list.
- An unread part of an element is located at the element, with a pointer that starts there. In version 1 the pointer started at the document, such as `/packages/0/packageExtra`, and the entry was not restorable.
- The kind `node-iri` is new.
- One kind and one action have new names. Section 12 lists each renamed name.

Without `--loss-list`, the command writes no such file. When there is a loss, it prints one line on standard error, such as `bomsmith: spdx2-to-spdx3: 3 losses (no-assertion 1, spelling 2)`.

`summary.total`, the line on standard error, and `--fail-on-loss` count the losses whose `action` is not `synthesized`. `byKind` counts every loss. An entry counts as many times as its `count` says. `withCounts_order_perm` in `formal/Bomsmith/Proofs/LossFile.lean` proves that the entries with their counts are the losses that the conversion gives to the writer of the file, with none added and none left out. The JSON text of the file is not part of the proof.

`--fail-on-loss` makes the command exit with 3 when there is such a loss and no other condition of a non-zero exit code holds. Without it, a loss does not change the exit code.

### The restore mode

`oracle restore` takes the output of a conversion and its loss list file, and writes a part of the input back.

```sh
oracle restore CONTEXT OUTPUT LOSSES.json RESTORED.json REPORT.json
```

The restore is not a lossless conversion, and no result is guaranteed to equal the input. The command reads `from` and `to` in the loss list file to find the direction. It converts the output back, and then puts the `original` of each entry in the place of the converted value.

For a conversion from SPDX 2.3 to SPDX 3.0.1:

- An entry is applied when `restorable` is true, the output still holds `converted`, and the conversion to SPDX 2.3 writes the element. The output holds `converted` when each member of each node of `converted` has the same value in the node of the output with the same identifier. The `element` list of the document can hold more. When the output was changed, a node that `converted` holds with its `type` must also have no other member.
- An `original` takes the whole field. For a relationship, it takes the place of the relationship that the conversion to SPDX 2.3 writes for the node of the entry. A lost relationship is added.
- The conversion to SPDX 2.3 writes no file without a checksum and no snippet without a range. When the loss list file holds that field, the restore writes the element with the `original` of the field.
- SPDX 2.3 has fields that the conversion to SPDX 2.3 fills when the output has no value, such as `filesAnalyzed`. When the output is the file that the loss list file names, and no entry names the field, the input did not have it, and the restore leaves it out. A field that an SPDX 2.3 reader requires stays.
- The restored document is SPDX 2.3 JSON, also when the input was tag-value.

For a conversion from SPDX 3.0.1 to SPDX 2.3:

- The restore converts the output to SPDX 3 and adds the nodes of `original` of each entry. The values of `original` replace the values that the conversion wrote for the same property.
- A `generated-identifier` entry gives the element its first IRI again.
- A `synthesized` entry removes the value, when the output still holds `converted`. The entries for `checksums` and `externalDocumentRefs` are not applied, because the field can also hold values of the input. The entry for `documentNamespace` is not applied, because the file does not hold the namespace of the input.
- SPDX 2.3 keeps no identifier for an actor, an annotation, a relationship, or a license expression. When such a node is written, its first IRI is a `node-iri` entry, which is not applied. The restored document gives these nodes the IRIs of sections 2 to 7. An entry for one property of such a node is not applied, because no node of the restored document has its IRI. An `original` can name such a node by its first IRI, and the restored document then does not hold that node.
- An entry for `element` is not applied for the same reason.
- A relationship with several ends in `to` can be written for some of them only. The restored document then holds the whole relationship of the entry, and also the relationship that the conversion wrote for the other ends.
- When the conversion gives a node the IRI of a node that an entry puts back, the converted node gets a suffix, `-2` or the next free number.
- When the output was changed, an entry is applied only when the output holds the element of the entry under the same identifier, the output has no value for the property, and `original` holds one value that is not a nested node. With more values, the file does not say which of them the output held, and a value that a person removed would come back.

When the SHA-256 of the output is not `output.sha256`, the command prints a warning. It then applies only the entries that still match by the identifier of the element. An entry with no `converted` is not applied where the output holds a value of its own, and a lost relationship is not added when the output does not hold one of its ends.

`REPORT.json` holds these members:

- `outputMatches` says whether the SHA-256 is the same.
- `applied` is the number of losses that are applied. An entry is applied once or not at all, and it counts as many times as its `count` says.
- `notApplied` lists each other entry with its `kind`, `elementId`, `field`, `count`, and the `reason`.
- For a conversion from SPDX 2.3, `synthesized` and `losses` are the lists of the conversion to SPDX 2.3 (section 11), without the values that an entry replaced.

The command exits with 2 when a file does not read or cannot be written, and with 1 when the restored document does not read as SPDX 2.3. An entry that is not applied does not change the exit code.

`formal/Bomsmith/Proofs/Restore.lean` proves that each entry has one outcome in the report, that an entry with a reason changes nothing, that a field holds the value that the restore puts there, and that the restored SPDX 3 document holds each value of an applied entry that has no blank node, when the entry also holds the type of the node. That the restored document equals the input is not proved. `oracle restore-fuzz CONTEXT N SEED` checks it on random SPDX 2.3 documents, with the comparison of section 11. `oracle restore-fuzz CONTEXT spdx3 N SEED` converts random SPDX 3 documents to SPDX 2.3, restores them, and converts them again. It checks that the second SPDX 2.3 document is the same, except for a generated document name, and that no loss of an applied entry is missing.

### Synthesized nodes

`synthesized` lists every node of the output whose identifier does not come from an `SPDXID` or a `licenseId` of the input: generated elements, the Sbom, and each `CreationInfo`. `from` lists the input locations whose rules wrote the node, or `{"kind": "structure"}` for section 2. A node with several entries in `from` merges several input fields. For example, one `Organization` that is the supplier of two packages lists both `supplier` fields.

## 9. Fields that carry no information

These fields write nothing and declare nothing. This is the complete list.

<!-- generated: noinfo -->
| Location | Condition | Reason |
| --- | --- | --- |
| `document:SPDXID` | always | It is the local part of the document IRI. |
| `document:spdxVersion` | the value is SPDX-2.3 or empty | The output is SPDX 3.0.1 and says so in specVersion. An empty value names no version. |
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

- The output is valid SPDX 3.0.1 when the input is valid SPDX 2.3. The conversion keeps a malformed date, an empty creator list, or a repeated `SPDXID` as it is, and the output is then invalid in the matching place. A repeated `SPDXID` is also the loss `repeated-identifier` (section 7).
- An annotation or a review with no annotator gives a `CreationInfo` with no `createdBy`, which SPDX 3.0.1 validation rejects. SPDX 2.3 requires the annotator.
- Among equal tag-value lines, the report declares the earlier ones as the lines the reader did not keep. When an annotation that the reader did not attach repeats lines of an attached annotation before it, the line numbers in the report are those of the attached annotation. The count and the text of the losses are correct.
- A tag-value `<text>` that is not closed runs to the end of the input. The report names the line where it opens, and every later line is part of that one loss.
- Two relationships with the same ends and type but different comments share one IRI and get both comments. SPDX 3.0.1 allows one comment.
- A reference `SPDXRef-x` that no element of the input has is written as `<base>SPDXRef-x` without a check. The output then points at a node that it does not describe.
- A reference to an external element has no type in this output. A validator that requires a type on every `to` reports it, although SPDX 3 permits the reference through the `ExternalMap`.
- The proof that a round trip returns the declared part of the document is later work. Section 11 states the conversion to SPDX 2.3 and what a round trip changes.

## 11. From SPDX 3.0.1 to SPDX 2.3

This section states what bomsmith writes when it converts an SPDX 3.0.1 JSON-LD document to SPDX 2.3. Where SPDX 2.3 has a field for a value, the rules read back what sections 1 to 7 write. Where SPDX 2.3 has no field for a value, the conversion declares a loss.

- The input is one SPDX 3.0.1 JSON-LD document. It can hold nodes of any profile.
- The output is one SPDX 2.3 JSON document and one report in JSON. On request, the command also writes the document as tag-value.
- The implementation is `formal/Bomsmith/Spdx3To2/`, in Lean 4. The command `oracle rules-to-spdx2` prints the tables of this section from the implementation. `scripts/check_conversion_rules.py` fails when a table and the code differ.
- The rules follow sections 6 to 8 and 10 of `docs/mapping/spdx2-spdx3.md`. Where the mapping gives no rule, this section states a chosen interpretation. The 27 rows G22 to G48 of `docs/ambiguities.md` record these interpretations, and each can change after review.
- Code point order compares IRIs and the lexical forms of literals character by character, by code point. Before the conversion reads the graph, it gives each blank node a label made from the properties and values of the node and from the nodes and properties that point at it. In code point order, a blank node counts by that label, so no output depends on the labels of the input (row G41 of `docs/ambiguities.md`).
- A clause number names a clause of the SPDX 2.3 specification (https://github.com/spdx/spdx-spec, tag `v2.3`). A class or a property is a term of the SPDX 3.0.1 model (`spec-sources/spdx-model.ttl`, https://spdx.org/rdf/3.0.1/terms/), written as the SPDX 3.0.1 JSON-LD context names it.

The conversion follows two rules for every value.

- A value of the input that is not in the output has a loss in the report, at the node that holds the value. The subsection on the report gives the node for a value of a blank node.
- A value of the output that is not a copy of a value of the input has an entry in the `synthesized` list of the report.

The subsection on limits names the known exceptions to these rules.

### What is proved and what is checked

The conversion is the function `toSpdx2` from an RDF graph to a document and a list of losses. It gives no result only when a subject of the graph is a literal. Two theorems hold for every input.

- `toSpdx2_valid`: the document satisfies `Valid2` of `formal/Bomsmith/Spdx3To2/Types.lean`. The document and each element have the fields that SPDX 2.3 requires. Every reference in the document names an element of the document or of a listed external document. Every `LicenseRef-` and `DocumentRef-` that a license expression uses is defined. No identifier repeats.
- `toSpdx2_respects_equiv`: two graphs that hold the same triples give the same document, up to the order of array members. The order of the triples does not matter.

No theorem says that the report is complete, and no theorem covers a round trip. `scripts/check_to_spdx2.sh` runs checks R5 to R15 of `docs/p1/e4-contract.md` instead. R12 checks on a fixture that each literal of the input is in the output, or in a loss at its node that names its property. R14 checks that the bytes of the document, the report, and the tag-value text do not depend on the order of the triples or on the labels of blank nodes. R7 and R8 check round trips from SPDX 2.3.

The proof of `toSpdx2_valid` rests on a last step, the validity step `makeValid` of `formal/Bomsmith/Spdx3To2/MakeValid.lean`. The validity step fills each required field that is absent or empty, and it removes each part that would break `Valid2`. The conversion compares the document before and after the validity step. It lists each filled field in `synthesized`, with the reason `SPDX 2.3 requires this field, and the node has no value for it.` It declares each value that the validity step removed or replaced as the loss `invalid-output` at the document node. The detail is the location of the field as JSON text, `: `, and the change. The validity step fills these values.

| Field | Value the validity step writes |
| --- | --- |
| `creationInfo/created` | `1970-01-01T00:00:00Z` |
| `creationInfo/creators` | `Tool: bomsmith-0.0.1` |
| `name` of the document | `document` |
| `documentNamespace` | `https://spdx.org/spdxdocs/bomsmith-document` |
| `name` of a package, `fileName` of a file | `NOASSERTION` |
| `downloadLocation` of a package | `NOASSERTION` |
| `extractedText` of an extracted license | `NOASSERTION` |
| `hasExtractedLicensingInfos` | One entry with the `extractedText` `NOASSERTION` for each `LicenseRef-` that a license expression uses and no custom license defines |

The rules of this section leave the validity step nothing to remove. Check R13 converts 20,000 random graphs and fails when the report of one holds `invalid-output`. No known input gives `invalid-output`. Section 14 of `docs/p1/e4-contract.md` lists the inputs that reached the validity step although R13 passed.

### The command

`oracle convert spdx3` runs the conversion.

```sh
oracle convert spdx3 CONTEXT INPUT.spdx3.json OUTPUT.spdx.json REPORT.json [--tv FILE] [--verify] [--loss-list FILE] [--fail-on-loss]
```

- `CONTEXT` is the SPDX 3.0.1 JSON-LD context file, such as `spec-sources/spdx-context.jsonld`. The reader uses this file and does not fetch the `@context` that the input names.
- The reader of `formal/Bomsmith/Spdx3/JsonLd.lean` names each node object with no `@id` `_:g0`, `_:g1`, and so on. It skips each label that the input holds, which is any string of the input that starts with `_:`. So two node objects never become one node because of a label of the input.
- The command writes the document to `OUTPUT.spdx.json` and the report to `REPORT.json`. It creates a directory of either path that does not exist.
- With `--tv FILE`, the command also writes the document as tag-value to `FILE`. When tag-value cannot hold the document, the command writes no file at `FILE` and removes a file that is already there. It then prints `FILE: the document cannot be written as tag-value` on standard error. A license expression that holds a line break and `</text>` is one such case.
- With `--verify`, the command reads the written JSON text back and compares it with the document. When tag-value can hold the document, the command also reads the tag-value text back. The command prints each difference on standard error.
- `--loss-list FILE` and `--fail-on-loss` work as section 8 says.
- The command prints one line on standard output. The line holds `valid2=`, `tvOk=`, `losses=`, and `synthesized=`, each with its value, separated by tabs. `valid2` is always `true`, because of `toSpdx2_valid`. `tvOk` says whether tag-value can hold the document. `losses` and `synthesized` count the entries of the report.

| Exit code | Condition |
| --- | --- |
| 0 | The command wrote the document and the report, and no condition of exit code 1 holds. |
| 3 | `--fail-on-loss` is given, the report holds a loss, and no condition of exit code 1 holds. The command has written the document, the report, and the loss list file. |
| 1 | `--tv` is given and tag-value cannot hold the document, or `--verify` finds a difference. The command has written the document and the report. |
| 1 | A subject of the input graph is a literal, or the context file cannot be read. The command writes nothing. |
| 2 | The arguments do not match the usage, the input file cannot be read, the input is over a limit of section 13, or the JSON-LD reader rejects the input. The command writes nothing. |

### The document

The document node is the `SpdxDocument` whose subject comes first in code point order. When the input has no `SpdxDocument`, the first `software_Sbom` in the same order is the substitute for it, and its class is `unsupported-property` with the detail `type software_Sbom`. Every other `SpdxDocument` is `unsupported-element`.

The base is the part of the document IRI up to and including its last `#`. When the IRI holds no `#`, the base is the part up to and including the `/` before its last `/SPDXRef-`. When the document IRI gives no base, the base is the one that the most subject IRIs of the graph give by the same rule, and the first in code point order on a tie. When no subject IRI gives a base, the base is `https://spdx.org/spdxdocs/bomsmith-<hex>#`, where `<hex>` is a hash of the triples of the input that does not depend on the labels of blank nodes.

The fields of the document have these values.

- `spdxVersion` is `SPDX-2.3`. The report always lists it in `synthesized`.
- `dataLicense` is `CC0-1.0`. The report lists it in `synthesized`, unless the `dataLicense` of the input is a `simplelicensing_LicenseExpression` whose expression is `CC0-1.0`. Any other `dataLicense` is `unsupported-property`.
- `SPDXID` is `SPDXRef-DOCUMENT`. The report lists it in `synthesized`, unless the IRI of the document node is the base followed by `SPDXRef-DOCUMENT`.
- `documentNamespace` is the base without a final `#`. When the base does not come from the document IRI, the report lists `documentNamespace` in `synthesized`.
- `name` is the `name` of the document node. A `name` that is `""` or `NOASSERTION` is `unsupported-property`, with the detail `name <value>`, and the document is then read as one with no name (row G40 of `docs/ambiguities.md`).
- Without a name, `name` is the `name` of the first root of the document in code point order, and without that, the last path segment of `documentNamespace`. The report lists either value in `synthesized`. A root name or a segment that is `""` or `NOASSERTION` gives no value. When neither gives a value, the validity step writes `document`.
- `comment` is the `comment` of the document node.
- `creationInfo/created` is the `created` of the `CreationInfo` of the document node. Of two `CreationInfo` nodes, the conversion reads the first in code point order. The other is `unsupported-property` at the document node, as any other `creationInfo` of an element is. Without such a `created`, it is the first `created` in code point order among all `CreationInfo` nodes of the input, and the report lists it in `synthesized`. When no `CreationInfo` has a `created`, the validity step writes `1970-01-01T00:00:00Z`.
- `creationInfo/creators` holds the string of each actor in `createdBy` and `createdUsing`, by the rules of the subsection on actors. An actor that has no string is `unsupported-property` at the document node, with the detail `createdBy <IRI>` or `createdUsing <IRI>`. When no creator has a string, the validity step writes `Tool: bomsmith-0.0.1`.
- `creationInfo/comment` is the `comment` of the `CreationInfo`. A `specVersion` other than `3.0.1` is `unsupported-property`.
- `creationInfo/licenseListVersion` comes from the `simplelicensing_licenseListVersion` of the license expressions that a written field uses. A value `a.b.0` is written `a.b`. When the expressions hold different values, the first value in code point order is written. Each expression whose value differs from the written one in more than a final `.0` is `unsupported-property` at that expression (row G22 of `docs/ambiguities.md`).
- `documentDescribes` holds the roots of the document. A root is a member of the `rootElement` of the document node. A root that is a `software_Sbom`, a `Bom`, a `Bundle`, or an `ElementCollection` stands for the members of its own `rootElement`. A member is a root that is written or that is an external element. The document itself, `NoneElement`, and `NoAssertionElement` are never members. The report lists in `synthesized` each member that no `describes` relationship from the document names.
- When no root is a member, `documentDescribes` holds each written package and file that is not the `relatedSpdxElement` of a `CONTAINS` relationship of the output. The report lists each of these members in `synthesized`.
- A member of the `rootElement` of the document node or of its root Sbom that the output does not hold is `unsupported-property` at that node, with the detail `rootElement <IRI>`, or `rootElement` and the short text of a blank node (row G44 of `docs/ambiguities.md`). Examples are an IRI that is the subject of no triple, a `Person` that a creator string names, a written annotation, and a written relationship.
- The output holds the document, the root Sbom, each member of `documentDescribes`, and each element that a written `DESCRIBES` relationship from the document names. So a root `NoneElement` is no loss when the output holds `SPDXRef-DOCUMENT DESCRIBES NONE`, and is a loss otherwise.
- A root gets no such loss when it has an `unsupported-element` loss of its own that says that no part of the node is written. A node that no rule reads has such a loss, such as a `Bundle` or a blank package. So do a snippet and an annotation that are not written, a license relationship with no `to`, and a relationship that gives no SPDX 2.3 relationship because of `unsupported-element` losses. Any other loss of the root does not replace the loss of the row. Examples are `unsupported-element` for one `to` of a relationship that is still written, and `relationship-type`.
- A blank node follows the same rule. A blank `Person` that a creator string names has the loss `rootElement Person`, and a blank package has only the loss of the subsection on which nodes are written.
- A member of the `element` of the document node or of its root Sbom that is the subject of no triple is `unsupported-property` at that node, with the detail `element <IRI>` (row G45 of `docs/ambiguities.md`). An external element is no exception, also when a written relationship names it as `DocumentRef-d:SPDXRef-x`. A member that a node holds is written or declared by the rules of its node.
- A blank node that is the subject of no triple has an empty short text, so its detail is `rootElement ` or `element `, with a final space.
- `externalDocumentRefs` holds the external documents, as the subsection on external documents states.
- `annotations` holds the annotations of the document, as the subsection on annotations states.
- `hasExtractedLicensingInfos` holds one entry for each `expandedlicensing_CustomLicense` with an IRI, whether a field uses it or not.
- `revieweds` is written only from retreated entries (subsection "Retreated entries of an annotation" below). An annotation of type `review` is otherwise written as an annotation of type `REVIEW`.

The `software_Sbom` that comes first in code point order among the members of the `rootElement` of the document node is part of the document. A relationship end or an annotation subject that names this Sbom is written `SPDXRef-DOCUMENT`. Its `name` is `unsupported-property`, unless the output holds that value as the `name` of the document. Its `rootElement` and `element` follow the rules of the document node above. Every property with no row in its table, such as `software_sbomType`, is `unsupported-property`. Every other collection is `unsupported-element`.

#### SpdxDocument

<!-- generated: back props SpdxDocument -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `name` | name | `unsupported-property` |
| `comment` | comment |  |
| `creationInfo` | creationInfo | `unsupported-property` |
| `dataLicense` | dataLicense | `unsupported-property` |
| `rootElement` | documentDescribes | `unsupported-property` |
| `element` | (none: the elements are written by their own rules) | `unsupported-property` |
| `namespaceMap` | externalDocumentRefs/externalDocumentId | `unsupported-property` |
| `import` | externalDocumentRefs | `unsupported-property` |
<!-- /generated -->

#### software_Sbom (root)

<!-- generated: back props software_Sbom (root) -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `rootElement` | documentDescribes | `unsupported-property` |
| `element` | (none) | `unsupported-property` |
| `name` | (none: the name of the document) | `unsupported-property` |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

#### CreationInfo (document)

<!-- generated: back props CreationInfo (document) -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `created` | creationInfo/created |  |
| `createdBy` | creationInfo/creators | `unsupported-property` |
| `createdUsing` | creationInfo/creators | `unsupported-property` |
| `specVersion` | (none: 3.0.1) | `unsupported-property` |
| `comment` | creationInfo/comment |  |
<!-- /generated -->

### Identifiers

Each IRI of a node of the input either comes back or has a loss. An IRI comes back when the conversion of the output to SPDX 3 gives a node with that IRI. An IRI that does not is in the loss `unsupported-element` or `relationship-type` of a node that is not written, in the loss `generated-identifier` of an element, and otherwise in a loss `node-iri` at the node, with the classes of the node as the detail. A loss about one property, one end, or a blank node under the node does not count. SPDX 2.3 keeps no identifier for an actor, an annotation, a relationship, or a license expression, so such a node has the loss `node-iri` unless its IRI is the one that sections 2 to 7 generate. The theorem `convert_declares_iris` in `formal/Bomsmith/Proofs/Spdx3To2.lean` states this rule.

A written element gets its `SPDXID` from its IRI.

- An element whose IRI is the base followed by `SPDXRef-` and one or more ASCII letters, digits, `.`, and `-` gets that local part. The local part `SPDXRef-DOCUMENT` is the exception (row G32 of `docs/ambiguities.md`).
- An `expandedlicensing_CustomLicense` whose IRI is the base followed by `LicenseRef-` and the same characters gets that local part as `licenseId`.
- Every other element gets `SPDXRef-<16 hex>`, and every other custom license gets `LicenseRef-<16 hex>`. `<16 hex>` is the hash of section 1 over the IRI. The report holds the loss `generated-identifier` at the node, with the new identifier as the detail.
- When another element already holds that `SPDXRef-` identifier, `<16 hex>` is the hash of section 1 over two fields, the IRI and a counter in decimal. The counter is the first number from 1 up that gives an identifier that no element holds (row G42 of `docs/ambiguities.md`). The same rule applies to a `LicenseRef-` identifier and the other custom licenses.
- A generated `LicenseRef-` identifier is also none of the `LicenseRef-` operands of the input, and the counter skips them too. An operand of a license expression is a word of its text, where a parenthesis counts as a space. The `LicenseRef-` operands of the input are the operands of the values of `simplelicensing_licenseExpression` that start with `LicenseRef-`. Every such value of the input counts, also on a node that is not written. An operand such as `DocumentRef-d:LicenseRef-x` names a license of an external document and does not count. So a generated identifier never takes the place of an operand. An operand that is not the identifier of a custom license by the second rule keeps its entry with the text `NOASSERTION`, by the subsection on licenses.

The elements of the first two rules get their identifiers first. The other elements then get theirs in the code point order of their IRIs. No two elements get one identifier.

An external element gets a reference of the form `DocumentRef-d:SPDXRef-x`. The subsection on external documents gives the rule.

### Which nodes are written

- Each written node has one class that SPDX 2.3 says. Every other class of it is `unsupported-property`, with the detail `type <class>`. This holds for `ai_AIPackage` and `dataset_DatasetPackage`, for a `LifecycleScopedRelationship` whose relationships in the output hold no scope, for a `SoftwareAgent` with no IRI, and for a `SoftwareAgent` with the IRI that section 1 gives a `Tool`.
- A `software_Package`, an `ai_AIPackage`, and a `dataset_DatasetPackage` are packages. The properties of the AI and Dataset profiles have no row, so each of their values is `unsupported-property`.
- A `software_File` is a file when it has a `Hash` that SPDX 2.3 can write. The algorithm of such a hash is in the hash table of section 3.
- A `software_File` with no such hash, such as a directory, is not written, because SPDX 2.3 requires a checksum on a file (clause 8.4). It is `unsupported-element` with the detail `no checksum`. A relationship with such a file at one end follows the rule for an end that cannot be written, and a license relationship from it is `relationship-type`.
- A `software_File` that the conversion to SPDX 3 made from `packageFileName` is written back into its package, as the subsection on packages states.
- A `software_Snippet` is a snippet when its `software_snippetFromFile` is written as a file and it has a byte range or a line range with two numbers. A range is a node of the class `PositiveIntegerRange`. Otherwise the snippet is `unsupported-element`, with the detail `no software_snippetFromFile`, `no software_byteRange`, or one loss with each detail (row G33 of `docs/ambiguities.md`). A number is a literal of one or more ASCII digits, such as `0` or `007`. The literals `+5`, `1_0`, and `-1` are not numbers (row G43).
- An element whose subject is a blank node is not written, because it has no IRI to make an identifier from. It is `unsupported-element` (row G37 of `docs/ambiguities.md`).
- Every other node that no rule reads is `unsupported-element`. The detail is the classes of the node, joined by `,`. A blank node with no class has its short text of the subsection on the report as the detail. Examples are a vulnerability, a build, a VEX relationship, a license node that no written field uses, an actor that no written string names, and a `CreationInfo` that no node uses. When no node with an IRI reaches a blank node that no rule reads, the loss is located at the document node.

A property with no row in the table of its node is `unsupported-property`, once for each value. The same holds for a value that the row does not accept. The subsections below name those values. A field that holds one value takes the first value in code point order, and each other value is `unsupported-property`.

A property that takes a child node reads a value only when the value is a node of the class of the child (row G48 of `docs/ambiguities.md`).

| Property | Class of the child |
| --- | --- |
| `creationInfo` | `CreationInfo` |
| `verifiedUsing` | `Hash`, and `PackageVerificationCode` for the code of a package |
| `externalIdentifier` | `ExternalIdentifier` |
| `software_contentIdentifier` | `software_ContentIdentifier` |
| `externalRef` | `ExternalRef` |
| `namespaceMap` | `NamespaceMap` |
| `import` | `ExternalMap` |
| `simplelicensing_customIdToUri` | `DictionaryEntry` |
| `software_byteRange`, `software_lineRange` | `PositiveIntegerRange` |

- Any other value is `unsupported-property` at the node that holds the property. A node with no type is such a value. The detail is the property and the value, by the subsection on the report, such as `externalRef cpe23 x` for a blank `ExternalIdentifier` of the type `cpe23` and the identifier `x`, or `creationInfo <IRI>` for a `Person`.
- The node of the value is not read as a child, and it keeps its own rule and its own losses. A blank node is then a node that no rule reads, such as the `ExternalIdentifier` above, which is `unsupported-element` with the detail `externalRef/ExternalIdentifier`. A node with an IRI follows the rule of its class, so the `Person` above is `unsupported-element` when no written string names it.
- A node with no type in `externalIdentifier`, `externalRef`, `software_contentIdentifier`, `import`, `namespaceMap`, or a range of a snippet is not written. Before commit `b728c96`, the conversion read such a node as a child and wrote it.
- A snippet that is not written declares this `unsupported-property` loss for such a value of a range. The blank node of the value then has no `unsupported-element` loss of its own. The subsection on snippets gives the rule.

Each table below gives the SPDX 2.3 field of each property of one kind of node. The `Losses` column names a loss pattern, without the prefix `spdx3-to-spdx2/`, that the row declares for a value it does not take. The column is not a complete list, and the prose beside the table gives the full rule. A row with an empty cell still gives `unsupported-property` for each value after the first of a field that holds one value, and for a value that is not a literal where the field takes text.

Each element has a `creationInfo`. When it is the `CreationInfo` of the document node, or a `CreationInfo` with the same properties and values, the conversion declares nothing. Any other `creationInfo` is `unsupported-property` at the element, with the detail `creationInfo <created> <agents>`. When the input has no document node, every `creationInfo` of an element is such a loss.

### Packages

A text field of a package is a copy of its property: `name`, `versionInfo`, `sourceInfo`, `copyrightText`, `summary`, `description`, `comment`, `releaseDate`, `builtDate`, and `validUntilDate`. `attributionTexts` holds every value of `software_attributionText`. A text rule takes a literal only. A value that is an IRI or a blank node is `unsupported-property` (row G36 of `docs/ambiguities.md`). A `name` that is `""` is `unsupported-property` too, and the validity step then writes `NOASSERTION`, as for a package with no name (row G40). These rules apply to the other fields.

- `filesAnalyzed` is `false` when the package has no `packageVerificationCode`, no `licenseInfoFromFiles`, and no `CONTAINS` relationship of the output goes from the package to a written file. The report lists the value in `synthesized`. Otherwise the field is absent, and SPDX 2.3 reads it as `true` (clause 7.8).
- `supplier` and `originator` take the string of a `Person` or an `Organization`, by the rules of the subsection on actors. Any other actor, and an actor that has no string, is `unsupported-property`.
- `downloadLocation` and `homepage` take a value that starts with a URI scheme, such as `https:` or `git+ssh:`, and the values `NONE` and `NOASSERTION`. Any other value is `unsupported-property`. When the package has no `downloadLocation`, the validity step writes `NOASSERTION`.
- `primaryPackagePurpose` is the purpose table of section 3 read in reverse. A purpose with no row, such as `model`, is `unsupported-property`. `software_additionalPurpose` has no row.
- `checksums` holds the algorithm and the value of each `Hash` whose algorithm is in the hash table of section 3. The value is written in lowercase. When that changes the value, the report lists `checksums` of the package in `synthesized`, with the lowercase value and no algorithm as the `value`. The spelling of the input is `unsupported-property`, with the detail `verifiedUsing <algorithm>:<value>`. A hash with another algorithm or with no value is `unsupported-property`, with the detail `verifiedUsing <algorithm>:<value>`. A second algorithm or a second value of one `Hash` is `unsupported-property` too.
- `packageVerificationCode` takes a `PackageVerificationCode` with the algorithm `sha1`, with its value as it is and its excluded files. A code with another algorithm is `unsupported-property`. Of several codes, the first in code point order of the value is written, and each other code is `unsupported-property`.
- `licenseConcluded` and `licenseDeclared` come from license relationships, as the subsection on licenses states.
- `licenseInfoFromFiles` comes from an annotation, as the subsection on annotations states.
- `licenseComments` and `hasFiles` are never written. A `contains` relationship stays a `CONTAINS` relationship.

#### software_Package

<!-- generated: back props software_Package -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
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
| `software_packageUrl` | externalRefs (PACKAGE-MANAGER, purl) | `unsupported-property` |
| `externalIdentifier` | externalRefs | `unsupported-property` |
| `software_contentIdentifier` | externalRefs | `unsupported-property` |
| `externalRef` | externalRefs | `unsupported-property` |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

#### Hash

<!-- generated: back props Hash -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `algorithm` | checksums/algorithm | `unsupported-property` |
| `hashValue` | checksums/checksumValue |  |
<!-- /generated -->

#### PackageVerificationCode

<!-- generated: back props PackageVerificationCode -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `algorithm` | checksums/algorithm | `unsupported-property` |
| `hashValue` | checksums/checksumValue |  |
| `packageVerificationCodeExcludedFile` | packageVerificationCode/packageVerificationCodeExcludedFiles | `unsupported-property` |
<!-- /generated -->

#### External references

`externalRefs` holds the external references of a package.

- `software_packageUrl` is a reference of the category `PACKAGE-MANAGER` and the type `purl`.
- An `externalIdentifier`, an `externalRef`, and a `software_contentIdentifier` are references by the reference table of section 3, read in reverse. The type of the SPDX 3 node selects the row.
- An `externalRef` of the type `other` is a reference of the category `OTHER` and the type `other`. The conversion to SPDX 3 reads it back as the same node.
- An `externalIdentifier`, an `externalRef`, or a `software_contentIdentifier` of any other type with no row is not written and is `unsupported-property` (row G23 of `docs/ambiguities.md`). SPDX 2.3 has no name for such a type, for example `cve` or `vcs`.
- The node gives one reference for each pair of a value and a comment, or one reference for each value when the node has no comment. The value is the `identifier`, each `locator`, or the `software_contentIdentifierValue`. So a node with one value and two comments gives two references. Section 3 writes no such node, because it gives each comment its own node.
- A value that is empty or holds white space is `unsupported-property`, with the detail `<property> <type> <value>`. A node with no type or no value is `unsupported-property`.

`ExternalIdentifier` has these rules.

<!-- generated: back props ExternalIdentifier -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `externalIdentifierType` | externalRefs/referenceType |  |
| `identifier` | externalRefs/referenceLocator |  |
| `comment` | externalRefs/comment |  |
<!-- /generated -->

`ExternalRef` has these rules.

<!-- generated: back props ExternalRef -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `externalRefType` | externalRefs/referenceType |  |
| `locator` | externalRefs/referenceLocator |  |
| `comment` | externalRefs/comment |  |
<!-- /generated -->

`software_ContentIdentifier` has these rules.

<!-- generated: back props software_ContentIdentifier -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `software_contentIdentifierType` | externalRefs/referenceType |  |
| `software_contentIdentifierValue` | externalRefs/referenceLocator |  |
| `comment` | externalRefs/comment |  |
<!-- /generated -->

#### software_File (distribution file of a package)

Section 3 writes `packageFileName` as a file and joins the package to it by a `hasDistributionArtifact` relationship. The conversion takes that file back into the `packageFileName` and the `checksums` of the package when all of these hold (row G24 of `docs/ambiguities.md`).

- The relationship has one `from`, one `to`, the one type `hasDistributionArtifact`, and no other property except `creationInfo`.
- The `from` is written as a package, and it has no `Hash` of its own.
- The only class of the file is `software_File`. The file has one `name`, and no other property except `creationInfo`, `verifiedUsing`, and the `software_fileKind` `file`.
- Each `Hash` of the file has one `algorithm`, one `hashValue`, and no other property.
- The IRI of the file is the base followed by `SPDXRef-File-<16 hex>`, the hash of section 1 over the `SPDXID` of the package and the file name.
- No triple names the file, except the `to` of the relationship and the `element` lists of collections.

The file and the relationship are then not written, and the conversion declares no loss for them. A hash value of the file that is not in lowercase follows the rule for `checksums` of a package. A hash of the file that SPDX 2.3 cannot write is `unsupported-property` at the package, with the detail `verifiedUsing <algorithm>:<value>`. Any other file follows the rules for a file, and the relationship is written as `DISTRIBUTION_ARTIFACT` when the file is written.

<!-- generated: back props software_File (distribution file of a package) -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `name` | packageFileName |  |
| `software_fileKind` | (none: file) |  |
| `verifiedUsing` | checksums | `unsupported-property` |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

### Files

A file has these fields.

- `fileName` is the `name` of the file. A `name` that is `""` follows the rule for the `name` of a package.
- `fileTypes` holds the values of `software_primaryPurpose`, `software_additionalPurpose`, and `contentType`, by the file type table of section 3 read in reverse. A value with no row, such as the purpose `library` or the content type `application/json`, is `unsupported-property`.
- `checksums` follows the rule for a package.
- `copyrightText`, `comment`, and `attributionTexts` follow the text rules of a package.
- `fileContributors` holds the name of each actor in `originatedBy`, followed by ` (<email>)` when the actor has an email. An actor that is not a `Person` is also `unsupported-property`, because the field does not keep the kind of actor (row G25 of `docs/ambiguities.md`). An actor with no `name` is `unsupported-property`.
- Section 4 reads the same name and email out of that string, except in two cases. An actor with no email can have a name such as `Bob (b@e.example)`, and an actor with an email can have an empty name. In both cases the `name` of the actor is `unsupported-property`. `contributorMisread_iff` in `formal/Bomsmith/Proofs/Contributor.lean` proves that there is no other case, and `emailOf_isEmail` proves that the email always has the form of section 4.
- A `software_fileKind` of `file` declares nothing. Any other kind is `unsupported-property`.
- `licenseConcluded` and `licenseInfoInFiles` come from license relationships, as the subsection on licenses states.
- `licenseComments`, `noticeText`, and `fileDependencies` are never written.

#### software_File

<!-- generated: back props software_File -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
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
| `software_fileKind` | (none: file) | `unsupported-property` |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

### Snippets

A snippet has these fields.

- `snippetFromFile` is the `SPDXID` of the file of `software_snippetFromFile`.
- `ranges` holds one range for each `software_byteRange`, then one range for each `software_lineRange`. Two ranges of one kind are in the code point order of their blank nodes, which is not the order of their numbers. For example, a byte range from 10 to 30 comes before a byte range from 9 to 20. Both pointers of a range hold `reference`, the `SPDXID` of the file. A byte range gives `offset` values, and a line range gives `lineNumber` values. A range without two numbers is `unsupported-property`, with the detail `<property> <begin>-<end>`. A value of `beginIntegerRange` or `endIntegerRange` that is not a number is also `unsupported-property`, with the detail `<property>/<number property> <value>`, such as `software_byteRange/beginIntegerRange +5` or `software_byteRange/beginIntegerRange https://ex.org/5`.
- A value of `software_byteRange` or `software_lineRange` that is not a `PositiveIntegerRange` node, such as a node with no type, is not a range. In a written snippet it is `unsupported-property` by the rule for a child node in the subsection on which nodes are written.
- A snippet that is not written declares the losses of the two items above for each value of `software_byteRange` or `software_lineRange` that gives no range (section 19 of `docs/p1/e4-contract.md`). Such a value is a range without two numbers, or a value that is not a `PositiveIntegerRange` node. A blank node of such a value has no `unsupported-element` loss of its own there, because the loss of the snippet says that no part of the snippet is written. For the same reason, a range with two numbers has no loss there. A further value of its `beginIntegerRange` or of its `endIntegerRange`, and any other property of the range, such as a `comment`, is then in no loss of its own, although a written snippet declares each.
- `name`, `copyrightText`, `comment`, and `attributionTexts` follow the text rules of a package. A `name` that is `""` is written as it is, because invariant I7 of `docs/mapping/spdx2-spdx3.md` requires no name of a snippet.
- `licenseConcluded` and `licenseInfoInSnippets` come from license relationships, as the subsection on licenses states.

A `contains` relationship from the file to the snippet is not written when it has one `from`, one `to`, and no other property except `creationInfo`. The `snippetFromFile` of the snippet already says it.

#### software_Snippet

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

#### PositiveIntegerRange

<!-- generated: back props PositiveIntegerRange -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `beginIntegerRange` | ranges/startPointer |  |
| `endIntegerRange` | ranges/endPointer |  |
<!-- /generated -->

### Relationships

A field of its owner takes three kinds of relationship node. A `hasConcludedLicense` or `hasDeclaredLicense` relationship from a written element gives a license field, as the subsection on licenses states. The `hasDistributionArtifact` relationship of a distribution file that a package takes back gives `packageFileName`. A `contains` relationship from a file to its snippet repeats `snippetFromFile`. The table "Relationship (field of its owner)" gives the rules for these nodes.

Each other `Relationship` and `LifecycleScopedRelationship` is written as SPDX 2.3 relationships, one for each `to` and each `comment`.

- The table "Relationship types" gives the SPDX 2.3 type for each SPDX 3 type and lifecycle scope. `spdxElementId` is `from` and `relatedSpdxElement` is `to`. When the Swap column is `true`, the two ends change places.
- When two rows give one SPDX 3 type and scope, the table holds the row that keeps `from` as `spdxElementId`. The row that swaps the ends is used when the other row would put `NONE` or `NOASSERTION` in `spdxElementId` (row G30 of `docs/ambiguities.md`). For example, `A dependsOn B` gives `A DEPENDS_ON B`, and `NoAssertionElement dependsOn B` gives `B DEPENDENCY_OF NOASSERTION`. These rules never write `PATCH_APPLIED`. A retreated entry (subsection "Retreated entries" below) can.
- A type and scope with no row is `relationship-type`, with the detail `<type>` or `<type> <scope>`, and nothing is written. The same holds when every row of the type would put `NONE` or `NOASSERTION` in `spdxElementId`.
- When the type has a row without a scope and no row with the scope of the relationship, the row without a scope is written. The scope is `unsupported-property`, with the detail `scope <IRI>` (row G26 of `docs/ambiguities.md`).
- An end is written as `SPDXRef-DOCUMENT` for the document node and its root Sbom, as the `SPDXID` of a written element, as `NONE` for `NoneElement`, as `NOASSERTION` for `NoAssertionElement`, and as `DocumentRef-d:SPDXRef-x` for an external element.
- Any other end cannot be written. Such an end is a node with a class that is not written, a blank node (row G37 of `docs/ambiguities.md`), or an IRI that no node and no external document holds. A `to` that cannot be written is `unsupported-element` at the relationship, with the detail `to <IRI>`, or `to` and the short text of a blank node, and the other `to` values are still written. A `from` that cannot be written gives one loss `unsupported-element`, with the detail `from <IRI>`, followed by ` (<n> targets)` when the relationship has two or more `to` values. Nothing is written.
- A relationship with no `from`, no `to`, or no `relationshipType` is `unsupported-element`, with the detail `no from`, `no to`, or `no relationshipType`.
- `completeness` `complete` declares nothing when every relationship that the node gives goes to `NONE`. `completeness` `noAssertion` declares nothing when every relationship that the node gives goes to `NOASSERTION`. Any other `completeness` is `unsupported-property`.
- A relationship node that gives no relationship declares only the losses above. Its other properties give no loss of their own.

A `describes` relationship from the document is written as a `DESCRIBES` relationship. It adds no member to `documentDescribes`. Only a root does.

#### Retreated entries

A relationship can hold the entries of the SPDX 2.3 document that it was made from, as the subsection "Retreated entries" of section 6 states. The conversion writes those entries when the node still says what they say. All of these conditions hold then.

- At least one `cdxPropValue` with the name `bomsmith:spdx2:relationship` is the text that section 6 writes for a relationship. Each such value is an entry. A value in any other form, such as one with a member added, is no entry and is `unsupported-property`.
- The rules of section 6, applied to the entries with the `DocumentRef-` names of the output, give one node with the `from`, `to`, `relationshipType`, `scope`, `completeness`, and `comment` of the node, with no value more and no value less.
- Each end of an entry is the reference that the rules above write for that end. Only the `DocumentRef-` name can differ.

Otherwise somebody edited the node or the names of the documents. The rules above then write the relationship, and each retreated entry is `unsupported-property` at the relationship, with the detail `extension/extension_cdxProperty bomsmith:spdx2:relationship <entry>`. A `CdxPropertyEntry` with another name is `unsupported-property` in both cases, in the same form. A relationship node that gives no relationship has only the losses of the subsection on relationships, and those cover its retreated entries.

`documentDescribes` and `filesAnalyzed` do not depend on the spelling of a retreated entry.

#### Relationship

<!-- generated: back props Relationship -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `from` | spdxElementId, relatedSpdxElement | `unsupported-property` |
| `to` | relatedSpdxElement, spdxElementId |  |
| `relationshipType` | relationshipType | `unsupported-property` |
| `scope` | relationshipType | `unsupported-property` |
| `comment` | comment | `unsupported-property` |
| `completeness` | (none: NONE or NOASSERTION) | `unsupported-property` |
| `extension` | (the retreated entry) | `unsupported-property` |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

#### CdxPropertiesExtension of a relationship or an annotation

<!-- generated: back props CdxPropertiesExtension (of a relationship or an annotation) -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `extension_cdxProperty` | (the retreated entries) | `unsupported-property` |
<!-- /generated -->

<!-- generated: back props CdxPropertyEntry -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `extension_cdxPropName` | (the kind of the entry) |  |
| `extension_cdxPropValue` | (the retreated entry) |  |
<!-- /generated -->

#### Relationship types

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

#### Relationship (field of its owner)

<!-- generated: back props Relationship (field of its owner) -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `from` | (the owner of the field) | `unsupported-property` |
| `to` | (the value of the field) |  |
| `relationshipType` | (the field) | `unsupported-property` |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

### Licenses

A `hasConcludedLicense` or `hasDeclaredLicense` relationship from a written package, file, or snippet gives a field of that element. Each `to` gives the string of its license node.

| License node | String |
| --- | --- |
| `NoAssertionLicense`, `NoneLicense` | `NOASSERTION`, `NONE` |
| `simplelicensing_LicenseExpression` | The value of `simplelicensing_licenseExpression` |
| `expandedlicensing_ListedLicense`, `expandedlicensing_ListedLicenseException` | `<id>`, for the IRI `https://spdx.org/licenses/<id>` or `http://spdx.org/licenses/<id>` (row G35 of `docs/ambiguities.md`) |
| `expandedlicensing_CustomLicense` | Its `licenseId`, by the subsection on identifiers |
| `expandedlicensing_ConjunctiveLicenseSet`, `expandedlicensing_DisjunctiveLicenseSet` | The strings of the members in code point order, joined by ` AND ` or ` OR ` |
| `expandedlicensing_OrLaterOperator` | The string of `expandedlicensing_subjectLicense`, followed by `+` |
| `expandedlicensing_WithAdditionOperator` | The string of `expandedlicensing_subjectExtendableLicense`, ` WITH `, and the string of `expandedlicensing_subjectAddition` |

In a set with two or more different strings, a member string that holds white space is put in parentheses. A license node has no string in these cases.

- `NoAssertionLicense` or `NoneLicense` is a part of a set or an operator.
- A `simplelicensing_LicenseExpression` has no value, two values, an empty value, or a value of white space only.
- The `<id>` of a listed license or exception is empty, or holds a character other than an ASCII letter, a digit, `.`, `-`, and `+`.
- A custom license has a blank node as its subject.
- A set has no member. An operator has no subject, two subjects, or a subject whose string holds white space.
- The addition of a `WithAdditionOperator` is not an `expandedlicensing_ListedLicenseException`. A `CustomLicenseAddition` is such an addition.
- A part has no string, or a structure holds itself.
- An operand of the string starts with `DocumentRef-` and does not start with `DocumentRef-d:` for a listed external document `DocumentRef-d`. The subsection on identifiers defines an operand.

A `to` whose node has no string gives no value. It is `unsupported-property` at the relationship, with the detail `to <IRI>`. Each node of the structure that no written field uses is `unsupported-element`.

- `licenseConcluded` and `licenseDeclared` of a package, and `licenseConcluded` of a file or a snippet, hold one value. With several values, the first string in code point order is written, and each other `to` is `unsupported-property` at its relationship (row G31 of `docs/ambiguities.md`).
- `licenseInfoInFiles` and `licenseInfoInSnippets` hold the string of every `to` of `hasDeclaredLicense`.
- A license relationship with no `to` is `unsupported-element`, with the detail `no to`. A `comment`, or any other property with no row, is `unsupported-property` at the relationship.
- A license relationship from a node that is not written is a relationship like any other. The relationship table has no row for it, so it is `relationship-type`.
- An entry of `simplelicensing_customIdToUri` declares nothing when it maps `LicenseRef-x` to the base followed by `LicenseRef-x`, or maps `DocumentRef-d:LicenseRef-x` to an IRI under the namespace of the external document `DocumentRef-d`. SPDX 2.3 keeps that mapping in the definition of the license. The expression must use the license, and the IRI must end in the same `LicenseRef-x`. Any other entry is `unsupported-property`.
- Each `expandedlicensing_CustomLicense` with an IRI is one entry of `hasExtractedLicensingInfos`. When it has no `simplelicensing_licenseText`, the validity step writes the `extractedText` `NOASSERTION`.
- A `LicenseRef-` that a written expression uses and that no custom license defines gets an entry with that `licenseId` and the `extractedText` `NOASSERTION`. The validity step writes it, and the report lists it in `synthesized`.
- SPDX 2.3 names a listed license or exception by its `<id>` only. Each property of the node except its type and its `creationInfo` is `unsupported-property` at the license node, once for each value, with the detail `<property> <value>`, such as `name MIT License` (row G39 of `docs/ambiguities.md`).

#### simplelicensing_LicenseExpression

<!-- generated: back props simplelicensing_LicenseExpression -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `simplelicensing_licenseExpression` | the license expression |  |
| `simplelicensing_licenseListVersion` | creationInfo/licenseListVersion | `unsupported-property` |
| `simplelicensing_customIdToUri` | (none: the definition of the license) | `unsupported-property` |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

#### DictionaryEntry

<!-- generated: back props DictionaryEntry -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `key` | (none: the definition of the license) |  |
| `value` | (none: the definition of the license) |  |
<!-- /generated -->

#### expandedlicensing_ConjunctiveLicenseSet, expandedlicensing_DisjunctiveLicenseSet

<!-- generated: back props expandedlicensing_ConjunctiveLicenseSet, expandedlicensing_DisjunctiveLicenseSet -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `expandedlicensing_member` | the members of the expression |  |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

#### expandedlicensing_OrLaterOperator

<!-- generated: back props expandedlicensing_OrLaterOperator -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `expandedlicensing_subjectLicense` | the license of the expression |  |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

#### expandedlicensing_WithAdditionOperator

<!-- generated: back props expandedlicensing_WithAdditionOperator -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `expandedlicensing_subjectExtendableLicense` | the license of the expression |  |
| `expandedlicensing_subjectAddition` | the exception of the expression |  |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

#### expandedlicensing_CustomLicense

<!-- generated: back props expandedlicensing_CustomLicense -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `simplelicensing_licenseText` | extractedText |  |
| `name` | name |  |
| `comment` | comment |  |
| `expandedlicensing_seeAlso` | seeAlsos |  |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

### Actors

SPDX 2.3 writes an actor as a string. `creators`, `supplier`, `originator`, and `annotator` hold such strings.

| Class | String |
| --- | --- |
| `Person` | `Person: <name> (<email>)` |
| `Organization` | `Organization: <name> (<email>)` |
| `Tool`, `SoftwareAgent` | `Tool: <name>` |

- The name is the `name` of the actor.
- The email is the first address in code point order among the `externalIdentifier` nodes of the type `email` that section 4 reads as an address. An address holds an `@` and none of space, tab, `<`, `>`, `,`, `(`, and `)`.
- Without an email, the string ends after the name. When section 4 would read the end of the name as an email or as empty parentheses, the conversion appends ` ()`. For example, a person named `Bob (bob@x.example)` with no email is `Person: Bob (bob@x.example) ()`.
- The first `externalIdentifierType` and the first `identifier` of a node in code point order decide its type and its address. The node can have more values. Each other `identifier` and each other `externalIdentifierType` is `unsupported-property`.
- A `Tool` or a `SoftwareAgent` has no email in its string. Its email is `unsupported-property`, unless a `fileContributors` string of a file holds it. Any other `externalIdentifier` of an actor is `unsupported-property` too.
- An actor of the plain class `Agent`, and an actor with no `name`, has no string (row G27 of `docs/ambiguities.md`). The property that names it is `unsupported-property` at the node that holds the property, with the detail `<property> <IRI>`.
- `supplier` and `originator` take a `Person` or an `Organization` only. Of several actors, the first string in code point order is written.
- An actor that no written string holds is `unsupported-element`.

#### Person, Organization, Tool, SoftwareAgent

<!-- generated: back props Person, Organization, Tool, SoftwareAgent -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `name` | (the name in the string) |  |
| `externalIdentifier` | (the address in the string) | `unsupported-property` |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

#### ExternalIdentifier (of an actor)

<!-- generated: back props ExternalIdentifier (of an actor) -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `externalIdentifierType` | (the type of the address) | `unsupported-property` |
| `identifier` | (the address in the string) | `unsupported-property` |
<!-- /generated -->

### External documents

Each namespace of an external document gives one entry of `externalDocumentRefs` for each name of the namespace. The document node names external documents in two properties.

- Each `ExternalMap` in `import` has a namespace. It is the part of the first `externalSpdxId` in code point order before `SPDXRef-` when that part ends in `#` or `/`, and the `locationHint` otherwise. A map with neither is `unsupported-property` at the document node, with the detail `import` and the first `externalSpdxId`. Each `externalSpdxId` after the first is `unsupported-property` at the document node, with the detail `import/externalSpdxId <IRI>`, also in a map with no namespace (row G47 of `docs/ambiguities.md`). So is a member of `import` that is the subject of no triple, with the detail `import <IRI>`, or `import ` for a blank node (row G45 of `docs/ambiguities.md`).
- A `NamespaceMap` in `namespaceMap` is read by its first `prefix` and its first `namespace` in code point order. When that `prefix` starts with `DocumentRef-` and that `namespace` is neither empty nor `#`, the map names the external document of that namespace. Any other `NamespaceMap` is `unsupported-property`, with the detail `namespaceMap` and the short text of the map.
- Each `prefix` and each `namespace` after the first is `unsupported-property` at the document node, with the detail `namespaceMap/prefix <value>` or `namespaceMap/namespace <value>`, also when the whole map is a loss (row G47).

Two namespaces that differ only in a final `#` are one namespace. An entry has these fields.

- `spdxDocument` is the namespace without a final `#`.
- `externalDocumentId` is the `prefix` of a `NamespaceMap` of the namespace. A namespace that two maps give two prefixes gives two entries.
- No two entries share an `externalDocumentId` (row G46 of `docs/ambiguities.md`). When two namespaces hold one prefix, the first namespace in code point order keeps it. Code point order compares the namespaces without a final `#`. The prefix that the other namespace does not keep is `unsupported-property` at the document node, with the detail `namespaceMap <prefix> <namespace>`. The namespace in the detail is the one that the input writes.
- A namespace that keeps no prefix gets `DocumentRef-<16 hex>`, the hash of section 1 over the namespace as the input writes it. When that name is already a prefix or another generated name, `<16 hex>` is the hash over the namespace and a counter, by the rule for an element identifier (row G42). The namespaces get their generated names in code point order.
- A generated name is also none of the `DocumentRef-` names that the license expressions of the input use, and the counter skips them too (row G46). Such a name is the part before the first `:` of an operand that starts with `DocumentRef-`, or the whole operand when it holds no `:`. The subsection on identifiers defines an operand. Every value of `simplelicensing_licenseExpression` of the input counts, also one that no written field uses. So an expression that names a document by a name that the input does not give keeps the losses of the subsection on licenses. A prefix is not affected. An expression that uses a `namespaceMap` prefix names the document of that prefix.
- The report lists each generated name in `synthesized`. The reason is `No namespaceMap prefix of this namespace starts with DocumentRef-, so the name is generated from a hash.` When the namespace has a prefix that another namespace keeps, the reason is `Another namespace keeps each namespaceMap prefix of this namespace, so the name is generated from a hash.`
- `checksum` comes from the hashes that SPDX 2.3 can write on the maps whose `externalSpdxId` ends in `SPDXRef-DOCUMENT`. The first in code point order of `<ALGORITHM>:<value>` is written. When those maps hold no such hash, the checksum is the first hash in the same order that every other map of the namespace holds. The value is written in lowercase. When that changes the value, the report lists `externalDocumentRefs` in `synthesized`, with the lowercase value and no algorithm as the `value`. The spelling of the input is `unsupported-property`, with the detail `import/verifiedUsing <algorithm>:<value>`.
- Without a checksum, the entry has none, and the loss is `external-document-checksum` at the document node, with the detail `<externalDocumentId> <spdxDocument>` (row G28 of `docs/ambiguities.md`). SPDX 2.3 requires the checksum (clause 6.6), so this entry is not valid SPDX 2.3.
- Each other hash of a map is `unsupported-property` at the document node, with the detail `import/verifiedUsing <algorithm>:<value>`.
- A `locationHint` that differs from the namespace in more than a final `#` is `unsupported-property`, with the detail `import/locationHint <value>` (row G34 of `docs/ambiguities.md`).

A reference to an external element is `DocumentRef-d:<local part>`. The element belongs to the external document whose namespace is the longest prefix of its IRI. An IRI that starts with no namespace and is the `externalSpdxId` of a map belongs to the document of that map. `DocumentRef-d` is the first name of that document in code point order. Only an IRI with no class in the input can be an external element.

The elements of one external document get their local parts by the rules of the subsection on identifiers, with the namespace of that document as the base (row G42 of `docs/ambiguities.md`). No two elements of one document get one local part.

- `SPDXRef-DOCUMENT` stays.
- An IRI that is the namespace followed by `SPDXRef-` and one or more ASCII letters, digits, `.`, and `-` keeps that local part.
- Every other element gets `SPDXRef-<16 hex>`, the hash of section 1 over the IRI. When another element of the same document already holds that local part, the hash is over the IRI and a counter. These elements get their local parts in the code point order of their IRIs.

The elements of a document are the IRIs of the input that no node with a class holds: each subject, each value of a property other than the class, and each `externalSpdxId` of a map. So an element that no relationship names can hold a local part, and another element then gets a counter.

Each relationship that names an element with a generated local part has the loss `generated-identifier`, with the local part as the detail. A member of `documentDescribes` with a generated local part has no loss of its own. The report lists that member in `synthesized` when no `describes` relationship names it.

#### NamespaceMap

<!-- generated: back props NamespaceMap -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `prefix` | externalDocumentRefs/externalDocumentId | `unsupported-property` |
| `namespace` | externalDocumentRefs/spdxDocument | `unsupported-property` |
<!-- /generated -->

#### ExternalMap

<!-- generated: back props ExternalMap -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `externalSpdxId` | externalDocumentRefs/spdxDocument | `unsupported-property` |
| `locationHint` | externalDocumentRefs/spdxDocument | `unsupported-property` |
| `verifiedUsing` | externalDocumentRefs/checksum | `unsupported-property` |
<!-- /generated -->

### Annotations

An `Annotation` whose `subject` is the document node, its root Sbom, or a written element is one entry of the `annotations` of that owner.

- `annotationType` is `REVIEW` for `review` and `OTHER` for `other`.
- `comment` is the `statement`.
- `annotationDate` is the `created` of the `CreationInfo` of the annotation. Of two `CreationInfo` nodes, the annotation reads the first in code point order, as the document does.
- `annotator` is the first string in code point order among the actors in `createdBy` and `createdUsing` of that `CreationInfo`. Each other actor is `unsupported-property` at the annotation, with the detail `createdBy <IRI>` or `createdUsing <IRI>`.

An annotation that SPDX 2.3 cannot hold is not written. The loss is `unsupported-element` at the annotation, once for each missing part, and the annotation declares no other loss. Each detail names a missing part.

- `no subject`, or `subject <IRI>` for a subject that is not the document node, its root Sbom, or a written element.
- `no created`.
- `no createdBy` when the `CreationInfo` names no actor. When it names actors and none has a string, one detail `createdBy <IRI>` or `createdUsing <IRI>` for each actor.
- `no annotationType` when the type is absent, or is not `review` or `other`.
- `no statement`, because SPDX 2.3 requires the `comment` (row G29 of `docs/ambiguities.md`).

#### License information of a package

An annotation gives `licenseInfoFromFiles` of a package, and no entry of `annotations`, when all of these conditions hold.

- It has one `subject`, which is a written `software_Package`, the one `annotationType` `other`, and one `statement`.
- Its one `creationInfo` is the node that the document has. An annotation of an SPDX 2.3 document gets a `CreationInfo` of its own (section 6), so it stays an annotation even with the same text.
- The `statement` is `SPDX 2.X LicenseInfoInFiles: ` and a list with the separator `, ` and no empty member.
- Each `DocumentRef-` name in the list is the name of an entry of `externalDocumentRefs`. SPDX 2.3 cannot hold another name.

The members of several such annotations of one package are written one after the other.

#### Retreated entries of an annotation

An annotation can hold the entries of the SPDX 2.3 document that it was made from, as the subsection "Fields and annotations" of section 6 states. The conversion writes those entries, and not the annotation, when the node still says what each entry says. All of these conditions hold then.

- At least one `cdxPropValue` with the name `bomsmith:spdx2:reviewed` or `bomsmith:spdx2:annotation` is the text that section 6 writes for an entry of `revieweds` or of the `annotations` of the document. A value in any other form is no entry and is `unsupported-property`.
- The `subject` is the document node.
- For each entry, the `annotationType` is `review` and the entry has the type `REVIEW`, and the `created` is the date of the entry.
- The `statement` is the comment of the entries. An entry of `revieweds` with no comment gives no comment, so a node whose entries have no comment needs no `statement`.
- The actors of the `CreationInfo` are the reviewer or the annotator of each entry, read as section 4 reads an actor, or no actor when the entry has none or has one that section 4 cannot read. Two actors with one string, such as the `SoftwareAgent` and the `Tool` that section 4 writes for a `Tool:` actor, count once.

Then each entry of `revieweds` is an entry of `revieweds`, and each other entry is an annotation of the document. Otherwise the rules above write the annotation, and each retreated entry is `unsupported-property` at the annotation, with the detail `extension/extension_cdxProperty <name> <entry>`. An annotation that SPDX 2.3 cannot hold has only the losses above, and those cover its retreated entries.

#### Annotation

<!-- generated: back props Annotation -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `subject` | (the owner of the annotation) | `unsupported-property` |
| `annotationType` | annotationType | `unsupported-property` |
| `statement` | comment |  |
| `creationInfo` | annotationDate, annotator | `unsupported-property` |
| `extension` | (the retreated entry) | `unsupported-property` |
<!-- /generated -->

#### Annotation (license information of a package)

<!-- generated: back props Annotation (license information of a package) -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `subject` | (the package) |  |
| `annotationType` | (none: other) |  |
| `statement` | licenseInfoFromFiles |  |
| `creationInfo` | (none: the creation information of the document) | `unsupported-property` |
<!-- /generated -->

#### CreationInfo (annotation)

<!-- generated: back props CreationInfo (annotation) -->
| SPDX 3.0.1 property | SPDX 2.3 field | Losses |
| --- | --- | --- |
| `created` | annotationDate |  |
| `createdBy` | annotator | `unsupported-property` |
| `createdUsing` | annotator | `unsupported-property` |
| `specVersion` | (none: 3.0.1) | `unsupported-property` |
<!-- /generated -->

### The report

The report is a JSON object with two lists. This example comes from the conversion of `tests/convert/rich.spdx3.json`.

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

A loss is located at a node of the input, by its IRI. A loss about a value of a blank node is located at the nearest node with an IRI that reaches the blank node through blank nodes. Of two such nodes at the same distance, the loss is at the one with the smaller IRI (row G38 of `docs/ambiguities.md`). Its detail starts with the properties that lead to the blank node, each followed by `/`, as in `import/locationHint`. A loss about a blank node that no node with an IRI reaches is located at the document node.

The report names each loss and its place, and the detail need not hold the whole value. The loss list file holds the lost value in `original`, for each kind that section 8 gives an `original` (B36 of `docs/open-questions.md`).

The detail of `unsupported-property` is the term of the property, a space, and the value. A literal is its text, and an IRI is itself. A blank node is a short text, and never its label.

| Blank node | Short text |
| --- | --- |
| `Hash`, `PackageVerificationCode` | `<algorithm>:<hashValue>` |
| `ExternalIdentifier` | `<externalIdentifierType> <identifier>` |
| `ExternalRef` | `<externalRefType>`, followed by each `locator` after a space |
| `software_ContentIdentifier` | `<software_contentIdentifierType> <software_contentIdentifierValue>` |
| `ExternalMap` | `<externalSpdxId>` |
| `NamespaceMap` | `<prefix> <namespace>` |
| `DictionaryEntry` | `<key> <value>` |
| `CdxPropertyEntry` | `<cdxPropName> <cdxPropValue>` |
| `PositiveIntegerRange` | `<beginIntegerRange>-<endIntegerRange>` |
| `CreationInfo` | `<created>`, followed by each IRI of `createdBy` and `createdUsing` in code point order, each after a space |
| A node with no class | The values of its properties in code point order, joined by a space |
| Any other node | Its classes, joined by `,` |

An algorithm or a type is its local name, such as `sha1` or `cpe23`. The detail of the other patterns is the one that the subsections above name.

A synthesized entry is located at a field of the output, in the form of the locations of section 8. It holds the `value` that the conversion wrote and the `reason`. A value that is a list is written as JSON text, as in `["Tool: bomsmith-0.0.1"]`.

Both lists are sorted by the compact JSON text of their entries, and no entry occurs twice. The conversion returns the report and does not act on it.

#### Loss patterns

<!-- generated: back patterns -->
| Pattern | Meaning |
| --- | --- |
| `spdx3-to-spdx2/unsupported-element` | SPDX 2.3 cannot hold this element, or a relationship has such an element at one end, so it is not written. |
| `spdx3-to-spdx2/unsupported-property` | SPDX 2.3 has no field for this property or for this value, or the field holds one value and the node has more, so the value is not written. |
| `spdx3-to-spdx2/relationship-type` | SPDX 2.3 has no relationship type for this SPDX 3 type and direction, so the relationship is not written. |
| `spdx3-to-spdx2/generated-identifier` | The IRI is outside the document namespace, or its local part is not an SPDX 2.3 identifier, so the element gets an identifier generated from a hash of the IRI. |
| `spdx3-to-spdx2/node-iri` | SPDX 2.3 keeps no identifier for this node, or gives the document another one, so the IRI is not written. |
| `spdx3-to-spdx2/external-document-checksum` | The input gives no checksum that SPDX 2.3 can write for an external document, so the reference is written without the checksum that SPDX 2.3 requires. |
| `spdx3-to-spdx2/unread-input` | The JSON-LD reader does not read this part of the input, so nothing is converted. |
| `spdx3-to-spdx2/lone-surrogate` | The input has a Unicode escape from \ud800 to \udfff that is not part of a pair, which is no character, so U+FFFD takes its place. The original value shows the escape as text. |
| `spdx3-to-spdx2/invalid-output` | The conversion removed or replaced a part of its own output that would make the document invalid. This is a defect of the conversion. |
<!-- /generated -->

### What a round trip changes

A conversion of an SPDX 2.3 document to SPDX 3.0.1 and back gives the document again, with four kinds of exception: the fields with a loss in either report, the fields of section 9, the values in the `synthesized` list of the report of the conversion to SPDX 2.3, and the nine rewrites below. In each rewrite, the conversion to SPDX 3 gives one output for two inputs and declares no loss, so the conversion to SPDX 2.3 returns one of the two. Section 4 of `docs/p1/e4-contract.md` lists the rewrites as equivalences. Checks R7 and R8 compare the two documents after the rewrites. For a relationship, a loss in the first report at a relationship with the same two ends, in either order, counts as its loss. So a relationship with no comment can come back with a comment, when the input holds that comment at a relationship with the same two ends and the first report holds a loss there. Sections 15 and 16 of `docs/p1/e4-contract.md` state the rule.

When the report of the conversion to SPDX 2.3 holds `unsupported-element` at an element and the result does not hold that element, the checks leave out the fields of the element, and the relationships and the members of `documentDescribes` and `hasFiles` that name it. The result holds the element when it holds an element of the same kind with the same identifier. When the result holds the element, the checks compare its fields. The checks always compare the document.

1. A member of `documentDescribes` comes back as a member and also as a `DESCRIBES` relationship from the document. A `DESCRIBES` relationship from the document comes back the same way.
2. A member of the `hasFiles` of a package comes back as a `CONTAINS` relationship from the package.
3. `CONTAINED_BY`, `DEPENDENCY_OF`, `DESCRIBED_BY`, `GENERATED_FROM`, and `PREREQUISITE_FOR` come back as `CONTAINS`, `DEPENDS_ON`, `DESCRIBES`, `GENERATES`, and `HAS_PREREQUISITE`, with the ends swapped.
4. An entry of `revieweds` comes back as an annotation of the document with the type `REVIEW`. The reviewer is the annotator, the review date is the date, and the comment is the same. A loss covers a member of the rewritten `revieweds` only at the field that the member comes from: `revieweds` for an entry of `revieweds`, and `annotations` for an annotation of type `REVIEW`. A review that the document holds in both fields needs a loss at both.
5. A `CONTAINS` relationship with no comment, from the file of the `snippetFromFile` of a snippet to that snippet, does not come back.
6. A range whose pointers hold both an `offset` and a `lineNumber` comes back as two ranges, one with the offsets and one with the line numbers.
7. Of two relationships that differ only in that one has a comment, only the one with the comment comes back.
8. A value comes back in one spelling. `fileTypes`, `primaryPackagePurpose`, and `referenceCategory` are in upper case, and `primaryPackagePurpose` and `referenceCategory` use `-` and not `_`. `licenseListVersion` has no final `.0`. A `Person` or an `Organization` has no final empty `()` when the text before it does not end in `)`. `documentNamespace` and `spdxDocument` have no final `#`. A `checksumValue` is in lowercase.
9. A range pointer with no `reference` comes back with the `reference` that names the file of `snippetFromFile`.

A relationship that keeps its retreated entries (section 6) comes back as those entries, so rewrites 3 and 7 do not change it. An entry of `revieweds` that its annotation keeps comes back as itself, so rewrite 4 does not change it.

Rewrites 1 to 3 can give one relationship for two fields of the input, such as a member of `documentDescribes` beside the `DESCRIBES` relationship from the document. A loss of the conversion to SPDX 3 covers that relationship only when the report holds a loss at each of the two fields.

The approved statement `norm23_losses` requires a loss at each field of these rewrites. `docs/open-questions.md` B28 records the difference for review. B29 lists round trips that checks R7 and R8 do not cover. B31 lists two wrong results that the comparison of R7 and R8 still accepts, because a loss names a field and not one member of it.

### Limits

- The conversion copies a malformed value as it is: a license expression with a line break, a hash value that is not hexadecimal, or a `created` that is not a date. `Valid2` and the SPDX 2.3 JSON Schema accept the output. Section 10 states the same limit for the conversion to SPDX 3.
- The JSON-LD reader of `formal/Bomsmith/Spdx3/JsonLd.lean` reads a value object, `{"@value": …}` with or without `@language`, as a blank node. The conversion then sees no literal. The property is `unsupported-property`, and the blank node is `unsupported-element` (row G36 of `docs/ambiguities.md`).
- The JSON-LD reader reads the members of `@graph`. Everything else is `unread-input` at the document, with the JSON Pointer and the value as detail: a key beside `@graph`, a `@context` other than `https://spdx.org/rdf/3.0.1/spdx-context.jsonld`, a term that `@context` defines in the file, a second identifier of a node, a node that has only an identifier that nothing else names, and a member of `type` that is not a string. A key whose value is an empty array is not reported.
- A string or a key with a lone surrogate is `lone-surrogate` at the document, as in section 7.
- The JSON-LD reader rejects a property value that is a number with more than 100,000 decimal places, which an exponent can give (B39 of `docs/open-questions.md`).
- Some inputs differ only in form, and they give one output and one report. The conversion declares nothing for them, because the maintainer decided that such inputs say the same thing (B36 of `docs/open-questions.md`). The conversion does not tell apart:
  - Values of a property that differ in order or are repeated.
  - A number and the string of the same digits, and a range `007` and `7`.
  - A `Tool` in `createdBy` and a `Tool` in `createdUsing`.
  - A package URL in `externalIdentifier` and a package URL in `software_packageUrl`.
  - A missing `completeness` and the value `complete`, when each written relationship goes to `NONE`.
  - A relationship end or an annotation subject that names the root Sbom, and one that names the document.
  - A root element that the document names, and one that the root Sbom names.
  - Root Sboms with different members in `element`.
  - A missing `software_fileKind` and the value `file`.
- A snippet with two byte ranges is written with both, although clause 9.3 allows one byte range. Section 3 writes each SPDX 2.3 range as one value, so the round trip needs every range.
- A snippet with only a line range is written with no byte range, which clause 9.3 requires (row G33 of `docs/ambiguities.md`).
- `Spdx2.context` of the document-level conversion (`Spdx2.project`) generates a namespace from a hash that depends on the labels of blank nodes. The conversion does not use that value.
- A document whose IRI is `#SPDXRef-DOCUMENT` has the base `#` and an empty namespace. The validity step then writes the namespace `https://spdx.org/spdxdocs/bomsmith-document`, and the report lists it in `synthesized`. Each element whose IRI does not start with `#` gets a generated identifier. The rule for the namespace is D2 of the document-level conversion (`Spdx2.project`), and B30 of `docs/open-questions.md` records the case.
- Two blank nodes with equal content and equal owners get labels that differ by a counter in input order. Check R14 and the tests of `scripts/test_convert_to_spdx2.py` found no output that depends on the counter. No proof says that none exists (row G41 of `docs/ambiguities.md`, and B30 of `docs/open-questions.md`).
- A `licenseListVersion` `a.b.0` is written `a.b` with no entry in `synthesized`, because section 4 of `docs/p1/e4-contract.md` treats both spellings as one value.
- SPDX 2.3 lists an external document and no element of it. An `externalSpdxId` that the output does not give back is `unsupported-property` at the document, with the detail `import/externalSpdxId <IRI>`, unless another loss of the `import` list names it.
- An `ExternalMap` with no namespace has one loss for the whole map, with the detail `import` and the first `externalSpdxId`, and one loss for each other `externalSpdxId`. A `locationHint` that gives no namespace, a `definingArtifact`, and a `comment` of that map are in no loss of their own. The loss list file holds them in the `original` of the loss for the map. A map with a namespace declares each of them. A hash of that map is `unsupported-element` (row G47 of `docs/ambiguities.md`).
- A range with two numbers of a snippet that is not written has no loss. A further value of its `beginIntegerRange` or of its `endIntegerRange`, and any other property of the range, is then in no loss of its own, although a written snippet declares each (section 19 of `docs/p1/e4-contract.md`). The loss list file holds them in the `original` of the loss for the snippet.

## 12. Terms

This section defines the words that bomsmith uses in a sense of its own. It is for a reader of these documents, of the code, and of the files that bomsmith writes. A word that SPDX, RDF, SHACL, or Lean defines keeps that meaning and is not listed here.

The column "Not" lists names that the project used before for the same thing. `scripts/check_sources.py` reads that column and fails when one of them comes back. The check reads Lean, Python, Rust, shell, and Markdown files. It skips records of the past and files copied from elsewhere (`TERM_EXEMPT` in the script). A replaced name that is also ordinary English, such as "guard" or "original entry", is not in the column.

### Conversion

| Term | Meaning | Not |
| --- | --- | --- |
| conversion to SPDX 3 | The conversion from SPDX 2.3 to SPDX 3.0.1 (sections 1 to 10). | |
| conversion to SPDX 2.3 | The conversion from SPDX 3.0.1 to SPDX 2.3 (section 11), whether or not the input was SPDX 2.3 before. | conversion back; way back; return trip; rules-back; back-fuzz; back-orders; losses-back; back-loss |
| round trip | A conversion to SPDX 3 and then a conversion to SPDX 2.3, unless the text names another order. | |
| conversion rule | What the conversion does with one field or one property. | |
| external document | Another document that this document refers to: by `externalDocumentRefs` in SPDX 2.3, by `import` or `namespaceMap` in SPDX 3. | |
| external element | An element of an external document. | element of another document; elements of another document |
| retreat, retreated entry | To retreat a value is to keep its original form in an extension of the SPDX 3 output, so that the conversion to SPDX 2.3 returns it unchanged when nobody edited the node. A retreated entry is the JSON text of one entry of `relationships`, `revieweds`, or `annotations` that is kept in this way (section 6). | kept entry; kept entries |
| ambiguous name | The name of an end when the SPDX 2.3 document has more than one name for that element, for example two `DocumentRef-` names of one namespace. | |
| actor | A person, an organization, or a tool, both as the SPDX 2.3 string and as the SPDX 3 element. In SPDX 3, a `Tool` is not an `Agent`. | |
| end | One side of a relationship: `from` or `to` in SPDX 3, `spdxElementId` or `relatedSpdxElement` in SPDX 2.3. To swap the ends is to exchange the two sides. | |
| owner | The element that holds a field, or that reaches a blank node. | |
| base | The text before the local part of an IRI, with its final `#` or `/` (section 1). | |
| root Sbom | The `software_Sbom` in `rootElement` of the document. | |
| substitute document | The first `software_Sbom`, used as the document when the graph has no `SpdxDocument`. | stand-in |
| distribution file | The `software_File` that `packageFileName` gives, joined to its package by `hasDistributionArtifact`. | |
| generated identifier | An identifier or a name that the conversion computes from a hash, because the input gives none that fits. | made-up; mint; mints; minted; hash id |
| validity step | The last step of the conversion to SPDX 2.3, `makeValid`. It fills required fields and removes what would break `Valid2`. | sealDoc; seal-repairs |
| structural triple | A triple of the SPDX 3 output that comes from no single field (section 2). | |
| code point order | The order of strings by their Unicode code points. Blank nodes are ordered by their content. | text order |
| short text | The printed form of a blank node in a `detail` (section 11). | |

### Losses and reports

| Term | Meaning | Not |
| --- | --- | --- |
| loss | Information of the input that the output does not hold, or holds in a form that does not return in a round trip. | |
| declared loss | A loss that the report lists. An undeclared loss is a defect. | |
| loss kind, loss pattern | The category of a loss. The loss list file gives the kind, such as `spelling`. The report gives the pattern, which is the kind with the direction in front, such as `spdx2-to-spdx3/spelling`. | |
| report | The file `REPORT.json` of `oracle convert`, with `losses` and `synthesized` (section 8). | loss report |
| loss list file | The file of `--loss-list` (section 8). It holds the original values, so that `oracle restore` can use it. | loss file; loss files; loss-schema |
| restore | To rebuild the input from the output and the loss list file with `oracle restore`. A value that returns without the loss list file is not restored: the round trip preserves it. | |
| synthesized | Said of a value or a node of the output that has no value or identifier of its own in the input. The loss list file of a conversion to SPDX 2.3 lists such a value with the kind and the action `synthesized`. | defaulted |
| spelling | One of several written forms of the same value, for example in another letter case. | |
| no information | Said of a field that the rest of the output implies. It gives no output and no loss (section 9). | |

### Proofs and checks

| Term | Meaning | Not |
| --- | --- | --- |
| `oracle` | The executable of the Lean project. It holds the conversions and the developer commands. | |
| `Valid2` | The invariants I1 to I5 and I7, which each SPDX 2.3 output satisfies (`toSpdx2_valid`). It is not a check of the SPDX 2.3 JSON schema. | |
| `tvOk`, `tvNorm` | The condition under which a tag-value round trip of `d` returns exactly `tvNorm d`, and that document (`docs/p1/stage1.md` section 5). | |
| approved statement | A Lean statement whose text the maintainer accepted. `scripts/check_approved_statements.py` compares it with that text. | |
| contract | The list of checks that a conversion must pass: `docs/p1/e3-contract.md` and `docs/p1/e4-contract.md`. | |
| seeded defect | A defect put in on purpose, to see that a check fails. | planted failure; planted defect |
| marker | A unique value in a test input that must reach the output or the report. | |
| waiver | A validation result that a check accepts, with a written reason. | |

### Labels

| Label | Meaning | Defined in |
| --- | --- | --- |
| B1 and up | An open question or a decision | `docs/open-questions.md` |
| C1 to C14 | A check of the conversion to SPDX 3 | `docs/p1/e3-contract.md` section 2 |
| D1 to D11 | A rule for the document level | `docs/mapping/spdx2-spdx3.md` section 10.1 |
| E0 to E9 | A work item. E3 is the conversion to SPDX 3, and E4 is the conversion to SPDX 2.3 | `docs/p1/stage1.md` |
| G1 and up | A gap in the mapping | `docs/ambiguities.md` |
| R1 to R16 | A check of the conversion to SPDX 2.3 | `docs/p1/e4-contract.md` section 2 |
| I1 to I7 | An invariant of the SPDX 2.3 output. I6 is about the losses and is not a part of `Valid2` | `docs/mapping/spdx2-spdx3.md` section 10.2 |
| T1 to T4, T6 | A theorem statement | `docs/p1/stage1.md` section 6 |

### Renamed commands, files, and values

These names changed on 2026-12-25. The old names no longer work.

| Old name | New name |
| --- | --- |
| `--loss-report` | `--loss-list` |
| `schema/loss-report.schema.json` | `schema/loss-list.schema.json` |
| `oracle loss-schema` | `oracle loss-list-schema` |
| `oracle rules-back` | `oracle rules-to-spdx2` |
| `oracle back-fuzz`, `oracle back-orders` | `oracle to-spdx2-fuzz`, `oracle to-spdx2-orders` |
| `oracle roundtrip --allow-back-loss` | `oracle roundtrip --allow-loss-to-spdx2` |
| the modes `r7` and `r8` of `oracle compare-docs` | `strict` and `allowed-losses` |
| the printed counters `losses-back`, `synthesized-back`, `with-back-loss`, and `seal-repairs` | `losses-to-spdx2`, `synthesized-to-spdx2`, `with-loss-to-spdx2`, and `validity-changes` |
| the side `back-loss` that `oracle roundtrip` and `oracle compare-docs` print | `loss-to-spdx2` |
| the loss kind `element-id` | `generated-identifier` |
| the loss list action `defaulted` | `synthesized` |
| `back.spdx.json` and `back.report.json` in `examples/` | `roundtrip.spdx.json` and `roundtrip.report.json` |
| `scripts/check_back.sh` and `scripts/check_back.py` | `scripts/check_to_spdx2.sh` and `scripts/check_to_spdx2.py` |

## 13. Input limits

`oracle convert` and `oracle restore` refuse an SBOM that is over one of these limits, with exit code 2 and no output. The message names the limit and the place. The place is a JSON Pointer, the offset of a byte, the number of a line, or the whole document. An input of exactly the limit is accepted. The maintainer chose the limits as a generous estimate of what an SBOM can hold (B39 of `docs/open-questions.md`).

| What | Limit |
| --- | --- |
| Objects and arrays inside each other, with the outermost one | 64 levels |
| A string, in UTF-8 after its escapes are read | 4,194,304 bytes |
| A value of a tag-value input that the reader does not read in full, with its tag and all its lines | 4,194,304 bytes. A carriage return at the end of a line counts. |
| An identifier, which is the value of `spdxId`, `@id`, `SPDXID`, `documentNamespace`, `bom-ref`, or `serialNumber` | 32,768 bytes |
| A property name | 1,024 bytes |
| A number, as the input writes it, also in a snippet range of a tag-value input | 64 characters |
| The properties of one object | 256 |
| The items of a list that is the value of `type` or of `@type`, in each object | 100 |
| The different property names of a document | 4,096 |
| The members of `@graph`, or of `packages`, `files`, and `snippets` together, or of the top-level `components`, `services`, and `vulnerabilities` together | 8,388,608 |

The length of any other list and the size of the file have no limit. For a tag-value input, the other limits apply to the document as SPDX 2.3 JSON holds it, so an offset is one in that JSON text. A comment line, which starts with `#`, and white space that the reader drops have no limit. The loss list file that `oracle restore` reads has no limits. The files that the commands write are not checked. `oracle restore` writes the types and the properties of one element in one object, so an input that spreads them over several lists or objects can give a file over a limit.

The context file of SPDX 3.0.1 defines more than 256 terms. An input whose `@context` is an object with all of them is therefore refused. SPDX 3.0.1 does not allow such an input, because `@context` refers to the context file by its URL (<https://spdx.github.io/spdx-spec/v3.0.1/serializations/>, "JSON-LD context file").
