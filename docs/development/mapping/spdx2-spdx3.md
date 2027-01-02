# Mapping between SPDX 2.3 and SPDX 3.0.1

- Status: needs review (open-questions B12). It is implemented as a draft, before a person has checked it.
- Sources. The appendix *Differences from previous editions* of SPDX "Using SPDX" (A.1 Differences between V3.0 and V2.3, `docs/diffs-from-previous-editions.md` in https://github.com/spdx/using, commit `10e4b14`, Community-Spec-1.0, with two relationship rows of section 6 from commit `80eba34d`), the SPDX 2.3 specification and JSON Schema (https://github.com/spdx/spdx-spec tag `v2.3`), and the official SPDX 3.0.1 model (`spdx-model.ttl`).
- The "Basis" column of a table. Migration means a correspondence written in that appendix. Judgment means the appendix does not describe it and bomsmith decided the correspondence. Judgments are the focus of the review.
- Information with no correspondence is treated as a loss pattern (`crates/bomsmith-resolve/src/catalog.rs`). A policy chooses annotate (keep it as an annotation), drop, or fail (spec section 6).

## 1. Identifiers and the document

| SPDX 2.3 | SPDX 3.0.1 | Basis |
| --- | --- | --- |
| An element's `SPDXID` (`SPDXRef-x`) | IRI `<documentNamespace>#SPDXRef-x`. When the namespace already ends in `#` or `/`, do not add another `#`. | Migration (namespace plus `#`) |
| `DocumentRef-d:SPDXRef-x` | IRI `<documentNamespace of the target>#SPDXRef-x`. The target is looked up in `externalDocumentRefs`. | Migration |
| An entry of `relationships` that the SPDX 3 relationship cannot give back, such as one whose end has a second `DocumentRef-` name | The entry is kept as JSON text in a `CdxPropertiesExtension` of the relationship. The conversion to SPDX 2.3 writes it when the relationship is not edited (G49 of `docs/development/ambiguities.md`). An entry of `revieweds` is kept too, in its annotation (G49). | Judgment (approved on 2026-12-22) |
| The document (`SPDXRef-DOCUMENT`) | An `SpdxDocument` (an IRI by the same rule). `name` and `comment` are kept as they are. | Migration |
| `documentDescribes`, and a `DESCRIBES` relationship | A `describes` relationship (from the `SpdxDocument`) and the `rootElement` of a `software_Sbom` (`<namespace>sbom`). The document `rootElement` is that one Sbom (the same shape as Yocto's SPDX 3. sbom-cve-check reads only this shape. The maintainer's decision, `docs/development/open-questions.md` B21). Only the document holds the element list (`element`). Yocto does the same. Giving the list to the Sbom as well doubles it, and on AGL's SPDX 2.2 the output grew by about 150 MB. When nothing is `DESCRIBES` (SPDX 2.3 section 11.1 allows the omission when there is one package), the package is the root, or a file when there is no package. A document that `DESCRIBES` itself does not become the root (warning `spdx2/describes-document`). | Judgment |
| `externalDocumentRefs[]` | An `ExternalMap` in `SpdxDocument.import` (`externalSpdxId` is the IRI of the referenced document, `verifiedUsing` is a `Hash`). An `ExternalMap` is also created for each referenced external element, and `locationHint` holds the namespace of the referenced document. The `DocumentRef-` name is kept in `SpdxDocument.namespaceMap` (`prefix` is the name, `namespace` is the target namespace plus `#`), so that a license expression `DocumentRef-x:LicenseRef-y` writes back under the same name. | Migration. `externalSpdxId` is a full IRI, not the short prefixed form. The appendix's `definingArtifact` has range `Artifact` and cannot point at an `SpdxDocument` (official-model validation fails), so `locationHint` stands in for it. That substitution is a judgment. |
| `dataLicense` | `SpdxDocument.dataLicense` (a `LicenseExpression` element) | Judgment |
| `spdxVersion` | The output `CreationInfo.specVersion` is `3.0.1`. | Migration (the version is the 3.0 line) |

## 2. Creation information

| SPDX 2.3 | SPDX 3.0.1 | Basis |
| --- | --- | --- |
| `creationInfo` | One `CreationInfo` per document (a blank node). Every element points at it. | Judgment |
| `created` | `created` | Migration |
| `creators` of the form `Person: name (email)` | A `Person` element in `createdBy`. The email is an `externalIdentifier` of type `email`. When the text has another form and holds exactly one email, that email is taken out of it (B56), so npm's `name <email> (URL)` gives the name `name (URL)`. A text with several emails, such as syft's `name (A <a@x>, B <b@y>)`, is the name as a whole. On write, when there is no email and reading the name back would find one or drop empty parentheses, append ` ()`. | Migration and judgment |
| `creators` of the form `Organization: …` | An `Organization` element in `createdBy`. | Migration |
| `creators` of the form `Tool: …` | A `Tool` element in `createdUsing`. If there is no `Person` and no `Organization`, a `SoftwareAgent` of the same name goes in `createdBy`. | Migration |
| `creationInfo.comment` | `CreationInfo.comment` | Judgment |
| `licenseListVersion` (`3.x`) | `licenseListVersion` of the `LicenseExpression` that was created. A patch version `.0` is filled in. | Migration (filling in the patch version) |

The IRI of a person (`Person` and the other actor types) is `<namespace>#SPDXRef-Actor-<kind>-<8 hex digits of a hash of the name and email>`. This is a judgment. Only an IRI that collides gets the suffix `-1`, `-2`, and so on. An IRI collides when two actors of one kind get it, or when an identifier of the input is that IRI. The rule is G2 of `docs/development/ambiguities.md`.

## 3. Package

| SPDX 2.3 | SPDX 3.0.1 | Basis |
| --- | --- | --- |
| `name` | `name` | Migration |
| `versionInfo` | `software_packageVersion` | Migration |
| `packageFileName` (plus `checksums`) | A `software_File` (the name is the file name, `verifiedUsing` is the checksum) and a `hasDistributionArtifact` relationship. | Migration |
| `checksums` with no `packageFileName` | `verifiedUsing` of the package (a `Hash`) | Judgment |
| `supplier` / `originator` | `suppliedBy` / `originatedBy` (a `Person` or an `Organization`) | Migration |
| `downloadLocation` | `software_downloadLocation`. `NONE` and `NOASSERTION` are omitted (loss `spdx2-to-spdx3/no-assertion`). An empty value is omitted (loss `spdx2-to-spdx3/empty-value`, B55). | Judgment |
| `homepage` | `software_homePage`. `NONE`, `NOASSERTION`, and an empty value are omitted (the same losses). | Migration for the name, judgment for the keywords |
| `filesAnalyzed` | None (loss `spdx2-to-spdx3/files-analyzed`. It occurs only when the value is `false`). | Migration (removed) |
| `packageVerificationCode` | A `PackageVerificationCode` in `verifiedUsing` (`sha1`, and the excluded files) | Judgment |
| `sourceInfo` | `software_sourceInfo` | Judgment |
| `licenseConcluded` / `licenseDeclared` | A `hasConcludedLicense` or `hasDeclaredLicense` relationship to a `simplelicensing_LicenseExpression` element. `NOASSERTION` and `NONE` are `expandedlicensing_NoAssertionLicense` and `expandedlicensing_NoneLicense`. An empty value is `expandedlicensing_NoAssertionLicense` (loss `spdx2-to-spdx3/empty-value`, B55). | Judgment |
| `licenseInfoFromFiles` | An `Annotation` of type `other` on the package, with the statement `SPDX 2.X LicenseInfoInFiles: <expression1>, <expression2>` that the SPDX guide from 2.3 to 3.0 recommends. The annotation has the creation information of the document, and 3 to 2.3 reads it back. A list that 3 to 2.3 would not read back is not written and is a loss (`spdx2-to-spdx3/license-info-from-files`). Decided 2026-12-25, with the maintainer's approval. | Migration |
| `licenseComments` | None (loss `spdx2-to-spdx3/license-comments`) | Judgment |
| `copyrightText` | `software_copyrightText` (`NONE` and `NOASSERTION` are kept as they are). An empty value is `NOASSERTION` (loss `spdx2-to-spdx3/empty-value`, B55) | Judgment |
| `summary`, `description`, and `comment` | `summary`, `description`, and `comment` | Judgment |
| `attributionTexts` | `software_attributionText` | Judgment |
| `primaryPackagePurpose` | `software_primaryPurpose` (the list below) | Migration |
| `releaseDate`, `builtDate`, and `validUntilDate` | `releaseTime`, `builtTime`, and `validUntilTime` | Migration |
| `externalRefs` | Section 4 | Migration |
| `annotations` | Section 7 | Migration |
| `hasFiles` (2.2 and earlier) | A `contains` relationship | Judgment |
| A file that follows a package in tag-value | A `contains` relationship from that package (SPDX 2.3 section 5.2.3, "a file is considered to belong to the package information that precedes it") | Migration |

`primaryPackagePurpose`. `APPLICATION` to `application`, `FRAMEWORK` to `framework`, `LIBRARY` to `library`, `CONTAINER` to `container`, `OPERATING-SYSTEM` (and `OPERATING_SYSTEM` is also read) to `operatingSystem`, `DEVICE` to `device`, `FIRMWARE` to `firmware`, `SOURCE` to `source`, `ARCHIVE` to `archive`, `FILE` to `file`, `INSTALL` to `install`, `OTHER` to `other`. `OPERATING-SYSTEM` is the spelling of the 2.3 prose (section 7.24), of the 2.3.1 JSON Schema, and of tools-golang (used by Syft and Trivy), and writing uses it. `OPERATING_SYSTEM` from the 2.3 JSON Schema is also read. A check against the shipped 2.3 schema accepts both (`docs/development/open-questions.md` B20).

## 4. External reference

| SPDX 2.3 `referenceType` | SPDX 3.0.1 | Basis |
| --- | --- | --- |
| `purl` (exactly one, with no comment) | `software_packageUrl`, and with `--repeat-purl` also `externalIdentifier` (`packageUrl`) (B98) | Migration |
| `purl` (any other case) | `externalIdentifier` (`packageUrl`) | Migration |
| `cpe22Type`, `cpe23Type`, and `swid` | `externalIdentifier` (`cpe22`, `cpe23`, and `swid`) | Migration |
| `gitoid` and `swh` | `software_contentIdentifier` (`gitoid` and `swhid`) | Migration |
| `advisory`, `fix`, and `url` | `externalRef` (`securityAdvisory`, `securityFix`, and `securityOther`) | Migration for url, and a judgment |
| `maven-central`, `npm`, `nuget`, and `bower` | `externalRef` (`mavenCentral`, `npm`, `nuget`, and `bower`) | Judgment |
| Anything else (the `OTHER` category, and similar) | `externalRef` (`other`), with the type in the first line of `comment` and the comment of the reference after it (B104). A category other than `OTHER` is the loss `spdx2-to-spdx3/external-ref-type` | Judgment |

`referenceLocator` is `locator` (an external identifier uses `identifier`). `comment` is `comment`.

## 5. File and snippet

| SPDX 2.3 | SPDX 3.0.1 | Basis |
| --- | --- | --- |
| `fileName` | `name`, and `software_fileKind` is `file` | Migration |
| `checksums` | `verifiedUsing` | Migration |
| `fileTypes` | Purpose is `software_primaryPurpose` (a second and later value is `software_additionalPurpose`). Content is `contentType` (the list below. More than one content type is the loss `spdx2-to-spdx3/file-content-type`). | Migration (the table) |
| `licenseConcluded` | A `hasConcludedLicense` relationship | Judgment |
| `licenseInfoInFiles` | A `hasDeclaredLicense` relationship (the expressions are joined with `AND`) | Judgment |
| `fileContributors` | A `Person` in `originatedBy` | Migration |
| `noticeText` | None (loss `spdx2-to-spdx3/notice-text`) | Judgment |
| `artifactOfs` and `fileDependencies` | None (loss `spdx2-to-spdx3/deprecated-field`) | Judgment |
| Snippet `snippetFromFile` | `software_snippetFromFile`, and a `contains` relationship from the file | Migration |
| Snippet `ranges` (`offset` or `lineNumber`) | `software_byteRange` or `software_lineRange` (a `PositiveIntegerRange`) | Migration |
| Snippet `licenseInfoInSnippets` | A `hasDeclaredLicense` relationship | Judgment |

`fileTypes`. `ARCHIVE` to purpose `archive`, `BINARY` to content `application/octet-stream`, `SOURCE` to purpose `source`, `TEXT` to content `text/plain`, `APPLICATION` to purpose `application`, `AUDIO` to `audio/*`, `IMAGE` to `image/*`, `VIDEO` to `video/*`, `DOCUMENTATION` to purpose `documentation`, `SPDX` to content `text/spdx`, `OTHER` to purpose `other`.

`algorithm` of `checksums` (sections 7.10 and 8.4) to `algorithm` of `Hash`. Added on 2026-12-03 from `HASHES` in 0.1 `crates/bomsmith-fmt-spdx2/src/maps.rs`, with the maintainer's approval.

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

On read, case is not distinguished. SPDX 3 `sha3_224`, `crystalsDilithium`, `crystalsKyber`, `falcon`, and `other` are not in SPDX 2.3. On 3 to 2.3, that checksum is a loss.

## 6. Relationship

`spdxElementId` is `from`, and `relatedSpdxElement` is `to`. When the Swap column is Y, `from` and `to` are swapped. When the Lifecycle column has a value, it becomes `scope` of a `LifecycleScopedRelationship`. A relationship IRI is `<namespace>#SPDXRef-Relationship-<16 hex digits of a hash of from, the type, the scope, to, and the comment if there is one>`. This is a judgment. `comment` is kept as it is.

When `relatedSpdxElement` is `NONE`, `to` is `NoneElement` and `completeness` is `complete`. When it is `NOASSERTION`, `to` is `NoAssertionElement` and `completeness` is `noAssertion`. This is migration.

| SPDX 2.3 | SPDX 3.0.1 | Swap | Lifecycle |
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
| DYNAMIC_LINK | hasDynamicLink | | |
| EXAMPLE_OF | hasExample | Y | |
| EXPANDED_FROM_ARCHIVE | expandsTo | Y | |
| FILE_ADDED | hasAddedFile | Y | |
| FILE_DELETED | hasDeletedFile | Y | |
| FILE_MODIFIED | modifiedBy | Y | |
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

`PATCH_APPLIED` becomes the same `patchedBy` (a swap) as `PATCH_FOR`, and SPDX 3 cannot tell them apart (3 to 2.3 returns `PATCH_FOR`, except for a retreated entry, G49 of `docs/development/ambiguities.md`). Therefore 2.3 to 3 treats `PATCH_APPLIED` as a loss (`spdx2-to-spdx3/relationship-type`. annotate keeps the original type in an annotation). Decided 2026-12-03, with the maintainer's approval.

The conversion to SPDX 2.3 writes `dependsOn` with a scope as `DEPENDS_ON`, unless `--keep-dependency-scope` is given (B106).

A row that the appendix marks "various lifecycle scope" gets no scope (judgment). DYNAMIC_LINK's "build, runtime" also gets no scope (judgment).

The Swap column of DYNAMIC_LINK and FILE_MODIFIED follows the corrected appendix (commit `80eba34d` of https://github.com/spdx/using, 2026-11-17). The appendix at commit `10e4b14` had both of them the other way round. B92 of `docs/development/open-questions.md` has the decision.

## 7. Annotation and license

| SPDX 2.3 | SPDX 3.0.1 | Basis |
| --- | --- | --- |
| An element's `annotations[]`, and the document's `annotations[]` | An `Annotation` element (`subject` is the element, `statement` is `comment`, `annotationType` is `review` or `other`). Creation information is generated for each annotation. `createdBy` is `annotator`, and `created` is `annotationDate`. | Migration |
| `revieweds[]` (deprecated) | An `Annotation` whose `annotationType` is `review` (`subject` is the document) | Judgment |
| `hasExtractedLicensingInfos[]` | `expandedlicensing_CustomLicense` (IRI `<namespace>#LicenseRef-x`, `name`, `comment`, `simplelicensing_licenseText`, `expandedlicensing_seeAlso`). A `LicenseRef-x` used from an expression is joined by `simplelicensing_customIdToUri`. | Migration (CustomLicense) and judgment (how they are joined) |
| A license expression | One `simplelicensing_LicenseExpression` per expression (IRI `<namespace>#SPDXRef-LicenseExpression-<16 hex digits of a hash of the expression>`). The string is kept as it is. | Judgment |

## 8. SPDX 3.0.1 to SPDX 2.3

Follow the correspondence above in reverse. Also decide the following. All of them are judgments.

- Write one SPDX 2.3 document. The namespace is the IRI of the first `SpdxDocument` with `#…` removed. When there is no such IRI, infer the namespace from element IRIs. When that also fails, use `https://spdx.org/spdxdocs/bomsmith-<content hash>`.
- An element outside the namespace gets the identifier `SPDXRef-` plus a hash of the IRI (loss: `spdx3-to-spdx2/generated-identifier`). An IRI under the namespace of an external document (`ExternalMap`) is referenced as `DocumentRef-…:SPDXRef-…`. That form is not used for an element written in this document as a package, a file, or a snippet, so that when several documents are merged into one, `SPDXID` does not gain a `DocumentRef-` prefix.
- `externalDocumentRefs` is built from the document's `import` (`ExternalMap`). The namespace of an external document is the part before `externalSpdxId` when that value is `…/SPDXRef-DOCUMENT`, the part before `<namespace>#SPDXRef-…` or `<namespace>/SPDXRef-…` when the IRI has that shape, and otherwise `locationHint`. The `DocumentRef-` name is the `namespaceMap` prefix for that namespace when one exists, and otherwise a hash of the namespace. The checksum, required by 2.3 section 6.6, is the checksum on the document's `ExternalMap`. When that is absent, and every `ExternalMap` of the elements of that document carries the same checksum, use that checksum (a document converted from SPDX 2 copies the document checksum onto each element's `ExternalMap`. Judgment). An external element whose IRI is not an SPDX 2 identifier (`urn:uuid:…`) is referenced as `DocumentRef-…:SPDXRef-<hash of the IRI>` (loss: `spdx3-to-spdx2/generated-identifier`).
- The targets of the `DESCRIBES` relationships from the document are the document's `rootElement`. `documentDescribes` is never written (B103). When that root is a collection such as `software_Sbom`, use that collection's `rootElement` (Yocto's SPDX 3 and bomsmith's conversion make the document root an Sbom, and make the Sbom root the image or the subject). The Sbom that is the document root is treated as the SPDX 2 document itself and is not an element loss (`software_sbomType`, and an Sbom name that differs from the document, are property losses). A root that SPDX 2.3 cannot write (for example a build in Zephyr's SPDX 3) is left out, because it would make a `DESCRIBES` with no referent.
- When there is no root (for example CycloneDX has no `metadata.component`), every package and file that is not contained in another element gets a `DESCRIBES` relationship (2.3 section 11.1. When there are two or more packages, `DESCRIBES` is required).
- When the document has no `name`, use the name of the first root (for example CycloneDX `metadata.component`). When that is also absent, use the last segment of the namespace (for example the UUID in `urn:uuid:`). Some tag-value readers cannot read `DocumentName: NOASSERTION` (spdx-tools 0.8.5).
- `dataLicense` is always `CC0-1.0` (2.3 section 6.2). When the SPDX 3 `dataLicense` is something else (for example CycloneDX `metadata.licenses`), it is a loss (`spdx3-to-spdx2/unsupported-property`).
- License structure (ExpandedLicensing `ConjunctiveLicenseSet`, `DisjunctiveLicenseSet`, `OrLaterOperator`, and `WithAdditionOperator`) becomes one expression (`AND`, `OR`, `+`, and `WITH`. Members of a set have no order in RDF, so they are sorted by the written string. A compound member is wrapped in parentheses). A structure element written into the expression, and a License List `ListedLicense` or `ListedLicenseException` element (the text is the License List text), are not losses. A `CustomLicense` is written with a `LicenseRef-` identifier, and the definition is written in `hasExtractedLicensingInfos`. `CustomLicenseAddition` (`AdditionRef-`) does not exist in 2.3, so a structure that contains one is a loss (`spdx3-to-spdx2/unsupported-property`). The same applies when `NONE` or `NOASSERTION` sits inside a set (they cannot be written inside an expression).
- When a `LicenseRef-` used in an expression has no definition (`CustomLicense`), add a `hasExtractedLicensingInfos` entry whose `extractedText` is `NOASSERTION` (section 10.1 requires a definition. The text is not in the source data).
- An external-reference locator that is empty, or that contains whitespace (a space in a URL becomes `%20`), is not written and is a loss (`spdx3-to-spdx2/unsupported-property`, section 7.21. These come from a CycloneDX external reference that has no URL. An empty locator breaks tag-value readers: Syft and Trivy could not read it).
- `downloadLocation` and `homepage` write only a URL (one that has a scheme), `NONE`, or `NOASSERTION`. Anything else is a loss (`downloadLocation` is written as `NOASSERTION`).
- Checksum hexadecimal is written in lowercase (section 7.10). A file with no SHA1 is still written as a file (this does not match 2.3 section 8.4. open-questions B19).
- A package's `filesAnalyzed` is `false` only when the package contains no file (no file at the end of `contains`), has no `licenseInfoFromFiles`, and has no `packageVerificationCode` (2.3 section 7.8 says that false means the package contains no files, and section 7.9 omits the verification code when the value is false).
- In tag-value, a file contained in no package is written before the first package, and a file contained in a package is written immediately after that package (2.3 section 5.2.3. A file is taken to belong to the package information that precedes it. A file contained in several packages is written after the first of those packages, and the others are expressed as relationships).
- A file that has none of the hashes SPDX 2.3 can write in `checksums` (a directory, a file that has only a content identifier, and similar) is not written, because SPDX 2.3 requires a checksum on a file (loss: `spdx3-to-spdx2/unsupported-element`). Decided 2026-12-22, with the maintainer's approval. Before, it was written as a package with the purpose `FILE` or `OTHER`.
- A relationship whose end is an element SPDX 2.3 cannot write (a build, a vulnerability, an agent, and similar: an element whose type is other than a package, a file, a snippet, this document, or `NONE`/`NOASSERTION`) is not written, because it would be a relationship with no referent (loss: `spdx3-to-spdx2/unsupported-element`). A relationship to an untyped element (an external element, and similar) is written as before. A relationship whose source cannot be written and that has several targets (for example a build's `hasInput`) is one loss per relationship, not one loss per target (the detail is the number of targets).
- In SPDX 2.3, `NoAssertionElement` and `NoneElement` can be written only as `relatedSpdxElement`. A relationship that places one of them on the `spdxElementId` side (for example `NoAssertionElement generates X`, read from `X GENERATED_FROM NOASSERTION`) is written with the reversed type.
- `Person`, `Organization`, `Tool`, and `SoftwareAgent` are not written as elements. They become `creators`, `supplier`, and `originator` strings.
- When `hasDistributionArtifact` joins exactly one file, and that file has only a name and hashes, the file returns to `packageFileName` and `checksums`.
- `software_packageUrl` returns to `externalRefs` (`PACKAGE-MANAGER` / `purl`).
- An element with no correspondence (a vulnerability, VEX, a build, information specific to AI or to a dataset, and similar) and a property with no correspondence are losses (`spdx3-to-spdx2/unsupported-element` and `unsupported-property`). When annotate is chosen, they are written as an annotation on the document or on the element (`annotationType` is `OTHER`, and the annotator is `Tool: bomsmith`).
- A relationship type that SPDX 2.3 does not have is a loss (`spdx3-to-spdx2/relationship-type`). annotate uses `OTHER` plus a comment.
- A relationship with several `to` values is split into one relationship per `to`.
- When a field that SPDX 2.3 requires is missing, write `NOASSERTION` (`downloadLocation`. The document `dataLicense` stays `CC0-1.0`).

## 9. Open points (to decide in review)

1. Whether to treat `licenseInfoInFiles` as a declared license (current choice: treat it as one).
2. Whether a license expression becomes a `simplelicensing_LicenseExpression`, or is expanded into `expandedlicensing` structure (current choice: the former).
3. How to write the SoftwareAgent that fills in a creator when the only creator is a `Tool`.
4. ~~How to write a relationship to an untyped element outside the document.~~ Decided: do not write it. It is a loss (open-questions B25, section 10.1 D10).

## 10. Document-level correspondence and invariants, SPDX 3.0.1 to SPDX 2.3 (draft)

- Status: needs review (part of B12). A draft made as work item W1 of Lean formalization P0.
- Place in the document. It reorganizes the document-level decisions among the bullets of section 8 into a table (10.1) and invariants (10.2). Section 8 stays in force beside this section. When the two disagree, record the disagreement and correct both. Taking one text as correct and leaving the other is not the correction.
- Document-level means a decision required for the written SPDX 2.3 to hold as one document: what counts as the document, what it describes, which identifiers can be referenced, and how to declare what is not written. Per-element property correspondence (sections 3 to 7) is not included.
- Sources. The SPDX 2.3 specification (https://github.com/spdx/spdx-spec tag `v2.3`, commit `aadf3b0`), chapter 6 (document creation information), 7.1, 7.2, 7.7 to 7.9, 8.1, 8.2, 8.4, 9.1 to 9.3, 10.1, and 11.1. The official SPDX 3.0.1 model (`spdx-model.ttl`).
- Implementation. `build` in `crates/bomsmith-fmt-spdx2/src/from_hub.rs`. The Implementation column shows the matching place in the implementation as of 2026-12-02 (`e1cfdd8`).

### 10.1 Correspondence

| # | Decision | From SPDX 3.0.1 | To SPDX 2.3 | Source | Basis | Implementation |
| --- | --- | --- | --- | --- | --- | --- |
| D1 | What counts as the document | The first `SpdxDocument` in IRI order. When there is none, the first `software_Sbom` is the substitute document. | One document, `SPDXRef-DOCUMENT` | 6.3 | Judgment | `doc`, `stand_in` |
| D2 | Namespace | Up through `#` in the document IRI, or through the `/` that precedes `/SPDXRef-`. When there is no document, the shared prefix that is most common among element IRIs. When that is also absent, `https://spdx.org/spdxdocs/bomsmith-<hash of the element IRIs>`. | `documentNamespace` | 6.5 | Judgment | `ns_base` |
| D3 | Document name | The document `name`. When it is absent, the root `name` (when the root is an Sbom, that Sbom's root `name`). When that is also absent, the last segment of the namespace. A substitute document uses its own `name`, or the root `name` when it has none. | `name` | 6.4 | Judgment | `header.name` |
| D4 | Creation time and creators | `created`, `createdBy`, and `createdUsing` from the `creationInfo` of the document (or of the substitute document). When `created` is absent, the earliest `created` among every `CreationInfo`. When that is also absent, `1970-01-01T00:00:00Z` (a warning on read. Example: `cdx/missing-timestamp`). When there is no creator, `Tool: bomsmith-<version>`. | `creationInfo.created` and `creators` | 6.8 and 6.9 | Judgment | `header.creation_info` |
| D5 | Data license | Always `CC0-1.0`. Any other `dataLicense` is a loss (`unsupported-property`). | `dataLicense` | 6.2 | Migration | `header.data_license` |
| D6 | External documents | Group the document `import` (`ExternalMap`) by namespace. The name is the `namespaceMap` prefix, or `DocumentRef-<hash of the namespace>` when there is no prefix. The checksum is the one on the document `ExternalMap`, or the one checksum shared by the element `ExternalMap` entries when the document has none. | `externalDocumentRefs` | 6.6 | Migration and judgment | `ext`, `prefixes` |
| D7 | Elements written in this document | An element whose type is `software_Package` (including `ai_AIPackage` and `dataset_DatasetPackage`), `software_File`, or `software_Snippet`. A file that has no hash SPDX 2.3 can write is not written (loss `unsupported-element`). | `packages`, `files`, and `snippets` | 7, 8, and 9 | Judgment | `written_here`, `file_as_package` |
| D8 | Element identifier | `SPDXRef-` and `LicenseRef-` under the namespace stay as they are. An identifier under the namespace of an external document is `DocumentRef-x:SPDXRef-…` (not used for an element that D7 writes in this document). Anything else is `SPDXRef-<hash of the IRI>` (loss `generated-identifier`). | `SPDXID` and references | 7.2, 8.2, and 9.1 | Judgment | `Builder::id` |
| D9 | describes | `rootElement` of the document (or of the substitute document). When the root is `software_Sbom`, `Bom`, `Bundle`, or `ElementCollection`, use that object's `rootElement`. Drop a root that is not written in this document and is not a `DocumentRef-`. When the result is empty, use every package and file that is not the object of `CONTAINS`. | `DESCRIBES` relationship from the document | 11.1 | Judgment | `root_ids`, `document_describes` |
| D10 | A relationship whose end cannot be written | Do not write a relationship, and record a loss (`unsupported-element`), when an end is an element that has a type and does not match D7 (a build, a vulnerability, an agent, and similar), or an untyped element that SPDX 2.3 cannot name (one that is none of `NONE`, `NOASSERTION`, or an external element. B25). When the source cannot be written and there are two or more targets, record one loss per relationship. Otherwise record one loss per target. | (not written) | 11.1 | Judgment | `held`, `resolvable`, `dropped` |
| D11 | An element that cannot be written | An element whose type matches none of D7, a creator string, or a license expression is a loss (`unsupported-element`). The Sbom that is the document root, and the Sbom that is the substitute document for a missing `SpdxDocument` (D1), are not losses (the substitute document is the maintainer's decision of 2026-12-03. 0.1 treated the substitute document as a loss. `software_sbomType`, and an Sbom name that differs from the document, are property losses). | (not written. annotate would write an annotation) | none | Judgment (B21) | `mapped_types` |

### 10.2 Invariants

Conditions that the written SPDX 2.3 document and the declared list of losses should always meet. In Lean P0, I2, I3, and I6 are proofs, and the rest are predicates checked by a differential test (W7).

| ID | Invariant | Decisions involved | Source | Fix where it was broken | P0 treatment |
| --- | --- | --- | --- | --- | --- |
| I1 Required fields | `spdxVersion`, `dataLicense` (`CC0-1.0`), `SPDXID` (`SPDXRef-DOCUMENT`), `name` (not `NOASSERTION`), `documentNamespace`, `creationInfo.created`, and `creators` (one or more) are present | D1 to D5 | 6.1 to 6.5, 6.8, and 6.9 | `bca9ae2` (an input that was only an Sbom had no `created`) | Predicate |
| I2 Closure of describes | Each target of a `DESCRIBES` relationship from the document is an element written in this document, or a `DocumentRef-x:…` defined in `externalDocumentRefs` | D7 to D9 | 11.1 | `acc79da` (it pointed at an Sbom that is not written), `4a5f7d5` (a root that cannot be written) | Proof |
| I3 Closure of relationship ends | For each relationship, `spdxElementId` is a written element, `SPDXRef-DOCUMENT`, or a defined `DocumentRef-x:…`. `relatedSpdxElement` may also be `NONE` or `NOASSERTION` | D6 to D8, and D10 | 11.1 | `acc79da` (about 24,000 relationships with no referent) | Proof |
| I4 Defined reference names | Every `DocumentRef-x` that appears in the document, including inside a license expression, is defined in `externalDocumentRefs`, and each definition has a namespace and a checksum. Every `LicenseRef-` that is not on the SPDX License List is defined in `hasExtractedLicensingInfos` | D6 | 6.6 and 10.1 | `531e4a4` (a name had become a hash) | Predicate |
| I5 Unique identifiers | The `SPDXID` values of packages, files, and snippets, and the `licenseId` values of `hasExtractedLicensingInfos`, do not repeat inside the document | D8 | 7.2, 8.2, 9.1, and 10.1 | `139aa44` | Predicate |
| I6 Complete losses | Every input element that was not written, and every relationship end that was not written, is declared as a loss. The grain follows D10 (a relationship whose source cannot be written is one loss per relationship) | D10 and D11 | spec section 6 (the loss policy) | `acc79da` and `087d6ae` (one loss per target made the output 505 MB) | Proof |
| I7 Required fields of an element | A package has `name`, `SPDXID`, and `downloadLocation`, and it has no verification code when `filesAnalyzed` is `false`. A file has `fileName`, `SPDXID`, and a SHA1 checksum. A snippet has `SPDXID`, `snippetFromFile`, and a range | D7 | 7.1, 7.2, 7.7 to 7.9, 8.1, 8.2, 8.4, and 9.1 to 9.3 | `167175d` (a file with no checksum) | Predicate. Until B19 is decided, a file whose only hashes are other than SHA1 is an exception |

I4 widens the Doc P0 proposal, which covered only DocumentRef, to include definitions of `LicenseRef-` (section 10.1). Both are the same shape of condition: a name that is used is defined.

### 10.3 Check as of 2026-12-02

- The 12 inputs in `tests/data` (SPDX 2.2 and 3.0.1, CycloneDX, OpenVEX, and CSAF, including one input that merges two Yocto documents) were converted to SPDX 2.3, and I1 to I5 and I7 were checked on the output. There was no violation. The check script was working material and was not put in the repository (rebuild it as a predicate in P0 W7).
- One violation was found and fixed on the same day (I3, B25). It happens when an untyped element is outside the document and `import` has no `ExternalMap` for it. A relationship to that element is written with the referent `SPDXRef-<hash of the IRI>`, but no element of that identifier is written. The loss `generated-identifier` is declared, so I6 holds. The cause is the "end that can be written" test in D10, which treats an untyped element as writable (`types.is_empty()` in `held`). The input that reproduces it, and the fix that was chosen, are open-questions B25. After the fix, that input and the 12 files in `tests/data` have no violation of I1 to I5 or of I7.
