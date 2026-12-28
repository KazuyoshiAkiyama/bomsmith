# P1 E5: verification contract for the conversion between CycloneDX and SPDX 3.0.1

The Lean files, the commands of `oracle`, and the scripts for them that this document names are on the branch `lean-model`. `main` has the Rust implementation ([rust-implementation.md](../rust-implementation.md)).

- Scope: work item E5 of `docs/development/p1/stage1.md`. The first direction reads CycloneDX JSON with the reader of E2, and writes SPDX 3.0.1 JSON-LD and a report.
- Mapping source: `docs/development/mapping/spdx3-cdx16.md`, which the maintainer approved on 2026-12-26.
- Theorem statements: section 3. The maintainer approved the statements of stages 1 and 2 on 2026-12-26, and `vulnerabilities_cover` and `vulnerabilities_kept` of stage 3 on the same day. J8 of B43 in `docs/development/open-questions.md` adopts `affects_written` and `affects_silent`.

## 1. Shape of the conversion

The conversion works on the JSON objects of the input. The typed reader first refuses a document that is not CycloneDX. A key that the model does not hold, such as `isExternal` of 1.7, then goes through the same rules as any other key.

`formal/Bomsmith/CdxToSpdx3/Input.lean` lists the objects that become elements and gives each its IRI. An item is one key of the document, of `metadata`, or of a component. `Rules.lean` has one rule for each key. The rules for `services` and `vulnerabilities` make each entry an element, and these entries are not items. A rule returns triples and says whether they are exact. When they are not exact, or when no rule exists, the conversion also writes the JSON value to the extension of the element.

The only loss in this direction is a Unicode escape that is no character (`cdx-to-spdx3/lone-surrogate`). The order of a list and the repetition of equal items are differences of form and not losses (B36 of `docs/development/open-questions.md`).

The design that was not chosen has the shape of the conversion from SPDX 2.3: rules on the typed document, and a declared loss for a field with no rule. It would need a second path for the keys that the model does not hold.

### From SPDX 3 to CycloneDX

`formal/Bomsmith/Spdx3ToCdx/Read.lean` gives each component of the output its place and its `bom-ref`, and `Rules.lean` writes the fields. A rule declares no loss. `Convert.lean` finds the losses as follows.

1. It converts the written CycloneDX document back to SPDX 3 with the rules of the first direction, under the namespace that the written `serialNumber` gives.
2. It gives each element of the input the IRI that the reverse conversion gives it, and each blank node a name made of its content.
3. Every triple of the input that the reverse conversion does not give is a loss (`spdx3-to-cdx/unsupported`).

A rule that forgets a property, or that writes a wrong value, therefore gives a declared loss. An element that the output holds under another IRI is the loss `spdx3-to-cdx/node-iri`, and its `detail` is the other IRI. When the namespace changes, one such loss names the two namespaces, and an element whose IRI changes in the namespace only has no loss of its own.

The design that was not chosen is the one of `formal/Bomsmith/Spdx3To2`, where each rule declares its own losses. A wrong rule there can drop a value and declare nothing, and only a test finds it.

## 2. Stages

| Stage | Content | State |
| --- | --- | --- |
| 1 | The document, `metadata`, and the components. Each other top-level key is kept as JSON in the extension of the `SpdxDocument`. | Done |
| 2 | `dependencies`, `compositions`, `services`, and `annotations` | Done |
| 3 | `vulnerabilities` | Done |
| 4a | SPDX 3 to CycloneDX, with its losses: the document, `metadata`, and the components | Done |
| 4b | The same direction: the relationships and the licenses | Done |
| 4c | The same direction: the services, the vulnerabilities, and the annotations | Done |
| 5a | The loss list and the restoration in both directions, as `docs/loss-list.md` specifies them | Done |
| 5b | The comparison with the route through SPDX 2.3, in section 14 of `docs/conversion-rules.md` | Done |

A stage changes the output for the keys that it adds.

## 3. Theorems

`formal/Bomsmith/Proofs/CdxToSpdx3.lean` proves these statements.

| Theorem | Statement |
| --- | --- |
| `toSpdx3_sound` | Every triple of the output belongs to the structure, or to the rule for one item of the input. |
| `toSpdx3_complete` | For every item, one of three cases holds. An IRI or other items hold the value. The rule says that its triples are exact, it wrote at least one, and all of them are in the output. The JSON value is in an extension of the output. |
| `items_cover` | Every key of the document, of `metadata`, and of each component in the list of the conversion is an item. |
| `components_cover` | That list holds every component of the input: the one of `metadata`, the top-level ones, and all below them. The premise is that each of them reads as a tree of components. |
| `heldElsewhere_cases` | The first case of `toSpdx3_complete` covers four keys: `bomFormat` with the value `CycloneDX`, a `serialNumber` that is `urn:uuid:` and a UUID and is the namespace, an object with at least one key under `metadata`, and a `bom-ref` that is in the IRI of its component. |

Stage 2 adds these statements.

| Theorem | Statement |
| --- | --- |
| `services_cover` | The list of services in the conversion holds every service of the input: the top-level ones, and all below them. The premise is that each top-level service reads as a tree of services. |
| `services_kept` | Every service in that list is a `software_Package` of the output. The extension of each top-level one holds its JSON. |
| `dependencies_written` | When `ref` and a member of its `dependsOn` both name an element or a BOM-Link, the output has a `dependsOn` relationship from the first to the second. |
| `annotations_written` | When a subject of an annotation names an element or a BOM-Link, the output has an `Annotation` with that subject and that text. |

Stage 3 adds these statements.

| Theorem | Statement |
| --- | --- |
| `vulnerabilities_cover` | The list of vulnerabilities in the conversion holds every object in the `vulnerabilities` of the input. |
| `vulnerabilities_kept` | Every vulnerability in that list is a `security_Vulnerability` of the output, and its extension holds its JSON. |
| `affects_written` | When the `ref` of a member of `affects` names an element or a BOM-Link, the output has a relationship between the vulnerability and that target. With a known `analysis.state`, the relationship has the VEX class and the type of that state, from the vulnerability. Otherwise it is a `hasAssociatedVulnerability` from the target. The premises are that the vulnerability reads, and that the member states a relationship. A member states none when the `state` is `exploitable` or not known, its `versions` is not empty, and each of them has the `status` `unaffected` or `unknown`. |
| `affects_silent` | When the `state` is `exploitable` or not known, and every member of `affects` has a `versions` that is not empty and whose `status` values are all `unaffected` or `unknown`, `affects` gives no triple. |

Stage 4a adds these statements for the conversion from SPDX 3 to CycloneDX, in `formal/Bomsmith/Proofs/Spdx3ToCdx.lean`. J16 of B43 in `docs/development/open-questions.md` adopts them.

| Theorem | Statement |
| --- | --- |
| `losses_complete` | Every triple of the input is in one of three cases. The triple is a declared loss. The reverse conversion gives the triple, up to the names of step 2 of section 1. The triple makes an element a member or a root of the document or of the Sbom, and the reverse conversion has that element. The theorem is about the triples and not about the text of the report. |
| `losses_sound` | Every declared loss is a triple of the input that the reverse conversion does not give. |

These points have no proof.

- Triples that a rule calls exact give the value back, except for the order and the repetition of items. The restoration of stage 5 will need this proof. Until then, K4 tests it.
- The name, the identifier, the times, and the VEX statement of a vulnerability, and the external map of a target, are those of the mapping. K3 tests this. K4 does not, because it takes a vulnerability from its JSON.
- The number of equal components, and the links between a component and its children, are those of the input. K4 tests this.
- The typed reader accepts a document only when the premise of `components_cover` holds.
- Two different nodes never get one IRI or one blank node. The conversion names a node by a 64-bit hash (FNV-1a) of its content, so two contents with one hash would merge.

- The names of step 2 say which elements of the input and of the reverse conversion are the same one. `losses_complete` holds for these names and does not say that they are the right ones. K6 tests the names. Two blank nodes are compared to a depth of eight.
- The loss `spdx3-to-cdx/node-iri` is complete. K7 tests this.

## 4. Checks

`scripts/test_convert_cdx.py` runs K2 to K5, and `scripts/test_convert_to_cdx.py` runs K6 and K7. `scripts/check_to_spdx2.sh` runs both.

| ID | What it checks | Pass condition |
| --- | --- | --- |
| K1 | The theorems of section 3 | `lake build --wfail` and `lake test` exit 0. |
| K2 | The written text | The JSON-LD reader gets the converted triples back (`--verify`). |
| K3 | The rules that fill in a value, name an element, or choose between forms | Each test compares the output with values written by hand. |
| K4 | No value is lost | A program in Python rebuilds the CycloneDX document from the output alone. For 300 random documents, the result equals the input, except for the order of a list that the mapping does not keep, and for equal items in such a list. Two equal components stay two. |
| K5 | Input that is refused | The exit code is 2, and nothing is written. |
| K6 | CycloneDX to SPDX 3 to CycloneDX | 300 random documents come back with no loss. A document in which two objects have one `bom-ref` comes back too, but the losses can name the IRIs that the two exchange. |
| K7 | The rules and the losses of the conversion to CycloneDX | Each test compares the output and the losses with values written by hand. |

On 2026-12-26, two checks also ran outside the repository. The 66 official samples of `docs/development/p1/stage1.md` section 7 all came back by K4. `xtask validate-spdx3` found 0 violations in the outputs of these samples and of 300 random documents.

## 5. Choices that the mapping leaves to the code

- When two components have one `bom-ref`, the first has the IRI of the mapping. Each later one gets the IRI of a component with no `bom-ref`, and the extension keeps its `bom-ref`. The same holds for a `bom-ref` that starts with `bomsmith-`, `SPDXRef-`, or `LicenseRef-`, because the conversion gives such names to its own elements. When entries of different kinds share a `bom-ref`, a component comes before a service, and a service before a vulnerability. A reference names the first of them.
- A license name with a character that a `LicenseRef-` does not allow, a name that starts with `bomsmith-`, or a license with a text gets the name `LicenseRef-bomsmith-<hash>`. The `CustomLicense` holds the name and the text.
- A list of `properties` in which a name starts with `bomsmith:` is kept as JSON. Otherwise the conversion to CycloneDX would take such a property for its own.
- A `serialNumber` that is not `urn:uuid:` and a UUID gives no namespace. The extension keeps it.
- bomsmith reads a string of at most 4,194,304 bytes (section 13 of `docs/conversion-rules.md`), and a value that the extension keeps is one JSON string. A document with a larger `dependencies` or `evidence`, or with one larger vulnerability, therefore gives an output that bomsmith does not read back. The conversion splits `dependencies` into relationships, except when the extension keeps the whole list.
- The IRI of a component has at most 32,768 bytes. A longer `bom-ref` is treated like a reserved name.
- SPDX 3 does not keep the order of external identifiers. A `syft:cpe23` property marks each CPE that is not the `cpe` of the component. When `cpe` has the value of such a property, the extension keeps `cpe` too.
- A manufacturer counts as an author, so a tool is in `createdBy` only when neither has a name.
- A `timestamp` is treated as missing when it is not an RFC 3339 time, or when its year in UTC is outside 1 to 9999. The extension keeps it. The second 60 is accepted at any minute and becomes 59. A time with an offset, a fraction of a second, or a leap second becomes whole seconds in UTC, and the extension keeps the original.
- A top-level key that starts with `metadata.` is refused, because the output gives such names to the keys of `metadata`.
- A reference names an element when a component, a service, or a vulnerability has that `bom-ref`. A reference with the form of `bomLinkElementType` in the CycloneDX 1.6 schema, and an IRI of at most 32,768 bytes, is a BOM-Link. Its IRI is the URN, and a character that an IRI does not allow is percent-encoded.
- The conversion writes no relationship to any other reference, because SPDX 3 requires an element at both ends. The extension of the `SpdxDocument` then keeps the whole `dependencies` or `annotations`. For a member of `affects`, the JSON of the vulnerability keeps it. A relationship that lost a target in this way has no `completeness`.
- `compositions` always stays in the extension, because several values of `aggregate` have one `completeness`. When several entries list one `bom-ref`, the first one with a known `aggregate` gives the `completeness`.
- An empty `dependsOn` has the `completeness` of `compositions`, and `complete` when `compositions` does not list the `ref`.
- When two entries of `dependencies` have one `ref`, or two spellings of one BOM-Link, the extension keeps the whole `dependencies`. Each entry is then a part of the dependencies, so its relationship has no `completeness`, and an empty entry gives no relationship.
- A BOM-Link to the converted BOM itself is an external element like any other BOM-Link, as the mapping says. Nothing connects it to the element of this output.
- The `comment` of a service is `This package is a CycloneDX service.` The JSON of a top-level service holds the services below it, so a nested service has the mark `bomsmith:cdx:nestedService` in place of its JSON. The value of the mark is `true`. No relationship says that one service holds another.
- SPDX 3 allows one `subject` for each `Annotation`, so an annotation becomes one `Annotation` for each subject. Each one holds the text, so the size of the output grows with the number of subjects times the size of the text. When two annotations have the same annotator, time, and text, the extension keeps the whole `annotations`. It does the same for an annotation with a `bom-ref` or a `signature`, with no subject, or with a time that is not whole seconds in UTC.
- An annotator that is a component or a service becomes a `SoftwareAgent` with its name. An annotator with no name, or with more than one of the four kinds, becomes the `SoftwareAgent` `bomsmith`. The extension of the `Annotation` keeps the annotator in both cases.
- The keys `service` and `nestedService` of a component, and each key that starts with `dependency.`, are refused, because the output gives these names to other values.
- The IRI of a vulnerability without a usable `bom-ref` holds a hash of its JSON, so two equal entries become one element.
- An `id` is a CVE when it is `CVE-`, four digits, a hyphen, and at least four digits. An empty `id` gives no external identifier.
- When `detail` is present and `justification` has no mapping, `security_impactStatement` holds both, on two lines. An empty `detail` counts as absent.
- An `analysis` without a known `state` counts as no `analysis`.
- A version with no `status` counts as `affected`, which is the default of the CycloneDX 1.6 schema. An empty `versions` has no effect. When some of the versions are affected, the relationship names the whole component, and only the JSON of the vulnerability says which versions.
- A vulnerability is an `element` of the `software_Sbom`. It is a `rootElement` only when the BOM has no component and no service.

These choices are about the conversion to CycloneDX.

- CycloneDX requires a `name`. A component with no name gets its IRI as the name.
- The version of a tool starts with a digit, or with `v` and a digit.
- A supplier or a manufacturer that is not an `Organization`, and every one after the first, is a loss.
- When `software_homePage` or `software_downloadLocation` is not among the `externalRef` values, the conversion writes it as a `website` or `distribution` reference. It writes that reference first.
- An extension value that is not JSON, or that would make the component or the document unreadable, has no effect. It is a loss. A value for `component`, `components`, `services`, or `vulnerabilities` has no effect either when the conversion wrote that key.
- An empty list in the extension does not remove a value of the graph.
- An IRI of the form `<namespace>bomsmith-<16 hexadecimal digits>` is a name that bomsmith made. When it changes to another name of that form, there is no loss.
- `rfc-9116` with a URL that does not end in `/security.txt` becomes `securityPolicy`, and the mapping writes that as `other`. The conversion from CycloneDX therefore keeps the original references as JSON.
- The report writes a blank node with one holder as its properties, inside its holder, down to 64 levels. A blank node with several holders is written as its label, and its lost properties are rows of their own. The same holds for a blank node in a ring. Written inside each holder, its content could grow with a power of the depth. The creation information that an element shares with the document has a short text in its place.
- Without a UUID in `serialNumber`, the conversion from CycloneDX makes the namespace from the name of the file. A changed file name is no loss.
- A value that breaks a pattern of the CycloneDX schema, such as a hash that is too short, is written as it is.
- The comparison is one of text. An extension value with other white space than bomsmith writes is a declared loss, although the output holds the value.
- The mark `bomsmith:cdx-roots` says that CycloneDX has no `metadata.component`. It wins over `rootElement`. When a tool changed `rootElement` and left the mark, the output names no root, and the report does not say so.
- Two components with equal content and no `bom-ref` give two equal members of `components`, which the CycloneDX schema refuses. Stage 4b nests the components, so this then needs two equal siblings.
- A `contains` relationship nests the child in its parent. A component stays at the top level when two components contain it, when it contains itself through others, or when it would be more than 24 levels deep. Its `contains` is then a loss.
- Each component with the mark `bomsmith:cdx-contained-by` gives one `contains` relationship from the root. The mark counts only on a component of the top level, and only when its value is the `bom-ref` of `metadata.component`.
- The `dependsOn` relationships from one element become one entry of `dependencies`. The entry of `compositions` is written only when all of them have the same `completeness` and the output holds every end.
- An end of a relationship is written when it is a component or a BOM-Link. An element that the document only names by an IRI is a loss.
- One declared license, or the first concluded license when no license is declared, decides between the list and the expression. The licenses are taken in the order of their IRIs.
- A single identifier that does not start with `LicenseRef-` is written as `license.id`. The code does not check that the SPDX License List has it.
- `NoAssertionLicense` and `NoneLicense` are not written, and both are losses.
- An SPDX 3 document has an IRI for each relationship and each license, and CycloneDX has no place for it. The loss `spdx3-to-cdx/node-iri` names it, except when bomsmith made both the old name and the new one.
- A relationship with a scope, a start, or an end says nothing about all dependencies of the element, so its group gets no entry of `compositions`.
- An identifier that ends in `+` is written as an `expression`, because the CycloneDX schema does not list `Apache-2.0+` as an id. `NONE` and `NOASSERTION` in an expression are not written.
- The text of a `LicenseRef-` comes from `customIdToUri` only when the key is the whole expression.
- The licenses of a list have one `hasDeclaredLicense` or `hasConcludedLicense` in the reverse conversion, joined with `AND`. The report therefore names the relationship to each single license as a loss, although the output has the identifier.
- A service and a vulnerability that came from CycloneDX are written from the JSON that the extension keeps. The relationships decide `affects`. A target that the JSON does not name is added when its statement has the `state` of the JSON. An entry of the JSON that names an element of the output is left out when no statement names that element. An entry that names no element of the output stays as it is, so the old name of a renamed element stays too.
- A vulnerability with no such JSON gives one entry for each different statement about it. Only the first entry has the `bom-ref` and the description, and the relationships of the others are losses, because the reverse conversion makes another element of each entry.
- The class of a VEX relationship decides the `state`. `detail` is the first of `security_impactStatement`, `security_actionStatement`, and `security_statusNotes`.
- The annotations with the same annotator, time, and text become one entry with several `subjects`. An annotation about the document or about an element that has no `bom-ref` is a loss.
- The IRI of a service inside another service holds a hash of the JSON of the top-level service and of its place in it. SPDX 3 does not keep the order of the services, so a number would name another one after the conversion.
- An extension value past a limit of section 13 of `docs/conversion-rules.md` has no effect. When `oracle` does not read the finished CycloneDX document, it converts the input again without every extension value of bomsmith, and each of them is a loss.
- When two elements of the input become one element of the output, each name that changes is a `spdx3-to-cdx/node-iri` loss. The exception is a relationship.
- A VEX statement whose targets are all outside the document is a loss. Without `affects`, the entry would speak about the whole document.
- A dependency on `NoneElement` with a scope, a start, or an end is a loss, because `dependsOn: []` says that there is no dependency in any scope.
- The generated names of `Tool` and vulnerability elements are not in the output, so two such elements with equal content give two equal members of a list.
- The output does not name the agent `bomsmith-<version>` as the creator of a document, because the reverse conversion adds that agent.
