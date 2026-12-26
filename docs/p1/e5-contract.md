# P1 E5: verification contract for the conversion between CycloneDX and SPDX 3.0.1

- Scope: work item E5 of `docs/p1/stage1.md`. The first direction reads CycloneDX JSON with the reader of E2, and writes SPDX 3.0.1 JSON-LD and a report.
- Mapping source: `docs/mapping/spdx3-cdx16.md`, which the maintainer approved on 2026-12-26.
- Theorem statements: section 3. The maintainer approved the statements of stages 1 and 2 on 2026-12-26, and `vulnerabilities_cover` and `vulnerabilities_kept` of stage 3 on the same day. The maintainer has not reviewed `affects_written` and `affects_silent` yet. The first has a new premise, and the second is new.

## 1. Shape of the conversion

The conversion works on the JSON objects of the input. The typed reader first refuses a document that is not CycloneDX. A key that the model does not hold, such as `isExternal` of 1.7, then goes through the same rules as any other key.

`formal/Bomsmith/CdxToSpdx3/Input.lean` lists the objects that become elements and gives each its IRI. An item is one key of the document, of `metadata`, or of a component. `Rules.lean` has one rule for each key. The rules for `services` and `vulnerabilities` make each entry an element, and these entries are not items. A rule returns triples and says whether they are exact. When they are not exact, or when no rule exists, the conversion also writes the JSON value to the extension of the element.

The only loss in this direction is a Unicode escape that is no character (`cdx-to-spdx3/lone-surrogate`). The order of a list and the repetition of equal items are differences of form and not losses (B36 of `docs/open-questions.md`).

The design that was not chosen has the shape of the conversion from SPDX 2.3: rules on the typed document, and a declared loss for a field with no rule. It would need a second path for the keys that the model does not hold.

## 2. Stages

| Stage | Content | State |
| --- | --- | --- |
| 1 | The document, `metadata`, and the components. Each other top-level key is kept as JSON in the extension of the `SpdxDocument`. | Done |
| 2 | `dependencies`, `compositions`, `services`, and `annotations` | Done |
| 3 | `vulnerabilities` | Done |
| 4 | SPDX 3 to CycloneDX, with its losses | Not started |
| 5 | The loss list, the restoration, and the comparison with the route through SPDX 2.3 | Not started |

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

These points have no proof.

- Triples that a rule calls exact give the value back, except for the order and the repetition of items. The restoration of stage 5 will need this proof. Until then, K4 tests it.
- The name, the identifier, the times, and the VEX statement of a vulnerability, and the external map of a target, are those of the mapping. K3 tests this. K4 does not, because it takes a vulnerability from its JSON.
- The number of equal components, and the links between a component and its children, are those of the input. K4 tests this.
- The typed reader accepts a document only when the premise of `components_cover` holds.
- Two different nodes never get one IRI or one blank node. The conversion names a node by a 64-bit hash (FNV-1a) of its content, so two contents with one hash would merge.

## 4. Checks

`scripts/test_convert_cdx.py` runs K2 to K5, and `scripts/check_to_spdx2.sh` runs the script.

| ID | What it checks | Pass condition |
| --- | --- | --- |
| K1 | The theorems of section 3 | `lake build --wfail` and `lake test` exit 0. |
| K2 | The written text | The JSON-LD reader gets the converted triples back (`--verify`). |
| K3 | The rules that fill in a value, name an element, or choose between forms | Each test compares the output with values written by hand. |
| K4 | No value is lost | A program in Python rebuilds the CycloneDX document from the output alone. For 300 random documents, the result equals the input, except for the order of a list that the mapping does not keep, and for equal items in such a list. Two equal components stay two. |
| K5 | Input that is refused | The exit code is 2, and nothing is written. |

On 2026-12-26, two checks also ran outside the repository. The 66 official samples of `docs/p1/stage1.md` section 7 all came back by K4. `xtask validate-spdx3` found 0 violations in the outputs of these samples and of 300 random documents.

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
- An annotator that is a component or a service becomes a `SoftwareAgent` with its name. An annotator with no name, or with more than one of the four kinds, becomes the `SoftwareAgent` `bomsmith-0.0.1`. The extension of the `Annotation` keeps the annotator in both cases.
- The keys `service` and `nestedService` of a component, and each key that starts with `dependency.`, are refused, because the output gives these names to other values.
- The IRI of a vulnerability without a usable `bom-ref` holds a hash of its JSON, so two equal entries become one element.
- An `id` is a CVE when it is `CVE-`, four digits, a hyphen, and at least four digits. An empty `id` gives no external identifier.
- When `detail` is present and `justification` has no mapping, `security_impactStatement` holds both, on two lines. An empty `detail` counts as absent.
- An `analysis` without a known `state` counts as no `analysis`.
- A version with no `status` counts as `affected`, which is the default of the CycloneDX 1.6 schema. An empty `versions` has no effect. When some of the versions are affected, the relationship names the whole component, and only the JSON of the vulnerability says which versions.
- A vulnerability is an `element` of the `software_Sbom`. It is a `rootElement` only when the BOM has no component and no service.
