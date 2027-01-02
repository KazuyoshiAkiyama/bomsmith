# Loss list and restoration

[Japanese](ja/loss-list.md)

A loss list is a JSON file that `bomsmith convert` writes next to its output. It holds each value of the input that the output cannot give back, with the place of the value. `bomsmith restore` reads the output and the loss list, and gives the input back.

SPDX 2.3, SPDX 3.0.1, and CycloneDX 1.6 have different data models, so some values have no place in the other format. The conversion does not force a value into a place with another meaning. It declares the value as a loss, and the loss list keeps it.

This document specifies version 5 of the file for each program that writes or reads one. The conversion rules are in [conversion-rules.md](conversion-rules.md).

## Commands

```sh
bomsmith convert (json|tv|spdx3|cdx|spdx3-to-cdx) CONTEXT INPUT OUTPUT REPORT.json --loss-list LOSSES.json [--fail-on-loss]
bomsmith restore CONTEXT OUTPUT LOSSES.json RESTORED.json REPORT.json
```

`CONTEXT` is the SPDX 3.0.1 JSON-LD context file, such as `spec-sources/spdx-context.jsonld`.

- Without `--loss-list`, `bomsmith convert` writes no such file. When a rule declares a loss, one line on standard error says so. The conversion does not make the comparison of this document, because that takes longer than the conversion itself.
- With `--fail-on-loss` and without `--loss-list`, the line gives the number of losses, such as `bomsmith: spdx2-to-spdx3: 3 losses (no-assertion 1, spelling 2)`.
- With `--fail-on-loss`, `bomsmith convert` exits with 3 when `summary.total` is not 0 and no other condition of a non-zero exit code holds. Without it, a loss does not change the exit code.
- `bomsmith restore` finds the direction in the loss list.
- `bomsmith restore` exits with 2 and writes nothing when a file does not read, when a file is over a limit, or when the version of the loss list is not 5. Otherwise it exits with 0.
- `bomsmith convert` makes the loss list before it writes the first file. When it cannot make the list, it exits with 2 and writes nothing.
- Both commands exit with 2 when they cannot write a file. Files that they wrote before stay.

## The guarantee

`givesInputBack` is `true` when the output and the loss list give the input back. For an output that nobody changed, the restored document then equals the input. Only these differences are possible:

- the order of the members of an array, and a repeated member;
- the order of the keys of an object;
- the form of a number, such as `5.0` for `5`;
- an array with one member for the member alone, or the member alone for the array, in an SPDX 3 document;
- the name of a key or of a value for the same IRI, such as `@id` for `spdxId`, in an SPDX 3 document;
- a node object with no key but its identifier, in an SPDX 3 document;
- in an SPDX document, a key whose value is an empty array;
- in an SPDX 3 document, the label of a blank node, whether a node is nested or stands in `@graph`, and whether several places share a blank node or have equal ones;
- in an SPDX 3 document, the JSON type of a value that the reader changes, such as `true` for the string `"true"` in `name`.

For tag-value input, the restored document is the SPDX 2.3 JSON of the same document.

Before the conversion writes the loss list, it reads its own loss list, restores the document from it, and compares the result with the input. `givesInputBack` is the result of this comparison. For an SPDX 3 input, the conversion also reads the written form of the input again and compares the two graphs without the datatypes.

`givesInputBack` is `false` in these cases:

- `unread` has an entry, because the conversion did not read that part of the input.
- An SPDX 3 input has a ring of blank nodes. The labels of the section SPDX 3 documents do not always tell such nodes apart. No SBOM needs them.
- The reader refuses the written form of an SPDX 3 input. An example is an element whose properties are over a limit when one object holds all of them.
- An SPDX 3 input has a text at a place where the written form has a link. An example is a text under the full IRI of `suppliedBy`.

`input.contentSha256` lets `bomsmith restore` make the comparison again. The command computes the digest of the restored document, so its own `givesInputBack` holds also when someone changed the loss list.

When someone changed the output, `bomsmith restore` guarantees nothing. The section Restoration says what it does then.

## Directions

| `from` | `to` | Name in messages |
| --- | --- | --- |
| SPDX 2.3, JSON or tag-value | SPDX 3.0.1 | `spdx2-to-spdx3` |
| SPDX 3.0.1 | SPDX 2.3 | `spdx3-to-spdx2` |
| CycloneDX 1.6 | SPDX 3.0.1 | `cyclonedx-to-spdx3` |
| SPDX 3.0.1 | CycloneDX 1.6 | `spdx3-to-cyclonedx` |

The reverse conversion is the conversion in the other direction. The reconverted document is its result. The conversion and the restoration both compute it from the text of the output, so they see the same document.

A conversion through a third format has one loss list for each step. The `output.sha256` of a step is the `input.sha256` of the next one. To restore the first input, run `bomsmith restore` for the last step first, and use its result as the output of the step before. A step after the first restoration gets a document with the content that its loss list names, but the bytes can differ. When they do, `bomsmith restore` prints a warning and treats the document as a changed one.

## The file

The example is the loss list of an SPDX 2.3 document whose package has the `primaryPackagePurpose` `library`. The reverse conversion writes `LIBRARY`, as SPDX 2.3 defines it.

```json
{
  "version": 5,
  "tool": "bomsmith",
  "toolVersion": "0.2.1",
  "from": {
    "version": "2.3",
    "format": "SPDX",
    "serialization": "JSON"
  },
  "to": {
    "version": "3.0.1",
    "format": "SPDX",
    "serialization": "JSON-LD"
  },
  "input": {
    "documentId": "https://example.org/d",
    "sha256": "<64 hexadecimal digits>",
    "contentSha256": "<64 hexadecimal digits>"
  },
  "output": {
    "documentId": "https://example.org/d#SPDXRef-DOCUMENT",
    "sha256": "<64 hexadecimal digits>"
  },
  "givesInputBack": true,
  "summary": {
    "total": 1,
    "byKind": {
      "spelling": 1
    }
  },
  "renamed": [],
  "convertedOnly": [],
  "losses": [
    {
      "kind": "spelling",
      "action": "rewritten",
      "location": {
        "element": "SPDXRef-p",
        "field": "/primaryPackagePurpose"
      },
      "original": "library",
      "converted": "LIBRARY",
      "detail": "<the meaning of the kind>"
    },
    {
      "kind": "synthesized",
      "action": "synthesized",
      "location": {
        "element": "",
        "field": "/relationships/-"
      },
      "converted": {
        "relatedSpdxElement": "SPDXRef-p",
        "relationshipType": "DESCRIBES",
        "spdxElementId": "SPDXRef-DOCUMENT"
      },
      "detail": "<the meaning of the kind>"
    }
  ],
  "unread": []
}
```

The file is JSON in UTF-8, with an indent of two spaces and a final line break. It holds no time of its own, so the same input and the same output give the same bytes. `schema/loss-list.schema.json` is its JSON Schema, and `bomsmith loss-list-schema` prints it.

| Member | Content |
| --- | --- |
| `version` | `5`. A change of the meaning of a kind or of a member raises it. A new kind does not. |
| `tool`, `toolVersion` | `bomsmith` and the `version` in the `Cargo.toml` of the repository. |
| `from`, `to` | The `format`, its `version`, and the `serialization`: `JSON`, `JSON-LD`, or `tag-value`. |
| `input`, `output` | `sha256` is the SHA-256 (FIPS 180-4) of the bytes of the file. `documentId` is the `documentNamespace` of an SPDX 2.3 document, the IRI of the `SpdxDocument` of an SPDX 3 document, or the `serialNumber` of a CycloneDX document. It is empty when the document has none. |
| `input.contentSha256` | The digest of the content of the input. See the section Canonical text. It is absent when `givesInputBack` cannot be `true`. |
| `givesInputBack` | See the section The guarantee. |
| `summary` | `byKind` counts the entries of `losses` that have an original value, and the entries of `unread`, by their kind. `total` is their number without the kind `other-form`. |
| `renamed` | The nodes of an SPDX 3 input that have another identifier after the reverse conversion, each with `original` and `converted`. |
| `convertedOnly` | The identifiers of the reconverted document that the input does not have, or has more than once. |
| `losses` | The entries. See the section Entries. |
| `unread` | The parts of the input that the conversion does not read. |

An entry of `unread` has a `kind`, a `location`, the `original`, and a `detail`. The `location` is a JSON Pointer (RFC 6901) from the top of the input, or `line` and a number for tag-value. The restoration does not use these entries. A person can.

## Canonical text

The canonical text of a JSON value is one text for all JSON files that say the same. The digests of this document are SHA-256 over its bytes in UTF-8.

| Value | Canonical text |
| --- | --- |
| text | The escapes are `\"`, `\\`, `\b`, `\f`, `\n`, `\r`, and `\t`. Each other character below U+0020 is `\u` and four lowercase hexadecimal digits. Every other character stands as it is. |
| number | A decimal number with no exponent, no `+`, no zero at the end of the fraction, and no fraction of zero. For example, `1e2` is `100`, `1.50` is `1.5`, and `-0` is `0`. |
| array | The canonical texts of the members in the order of their code points, each text once |
| object | The keys in the order of their code points, each with the canonical text of its value |

There is no white space between the parts. For example, the canonical text of `{"b": [2, 1.0, 2], "a": null}` is `{"a":null,"b":[1,2]}`.

`input.contentSha256` is the digest of the content of the input. The content is this document:

| Input | Content |
| --- | --- |
| SPDX 2.3 JSON | the JSON document, without each key whose value is an empty array |
| SPDX 2.3 tag-value | the same for the SPDX 2.3 JSON of the document |
| SPDX 3.0.1 | the written form of the section SPDX 3 documents |
| CycloneDX 1.6 | the JSON document |

## Facts

The loss list compares two documents, the input and the reconverted one, as two sets of facts. A fact is a value at a place.

An object with an identifier is an element. The identifier is the value of one of these keys.

| Format | Keys |
| --- | --- |
| SPDX 2.3 | `SPDXID`, `licenseId` |
| SPDX 3.0.1 | `spdxId`, `@id` |
| CycloneDX 1.6 | `bom-ref` |

The first of these keys whose value is a text counts, and an empty text names no element. An identifier that a document has more than once does not name one object, so an object with such an identifier is not an element. The same holds for an identifier that only one of the two documents has. The rest of the document is the element with the empty name.

A place is an element, a path of keys from that element, and a mark that tells a member of an array from the value of a key. The facts of a document are these:

- a value that is not an object or an array is one fact at its place, and so is an empty object or an empty array;
- an object is taken apart, and each of its keys adds a step to the path;
- a member of an array that is not an element is one fact as a whole, and everything inside it is part of the fact;
- an element is one fact that names it, at the place that holds it, and its keys start at the element. Its identifier is one of these keys.

In an SPDX document, a key whose value is an empty array gives no fact.

Two facts are equal when their places are equal and they name the same element, or when their places and the canonical texts of their values are equal.

A member of an array has no number. Two arrays with the same members give the same facts, in any order.

An SPDX 2.3 list such as `packages` is a list of elements, so a lost `supplier` is a fact of its package, and the number of the package in the list does not matter.

## Entries

An entry is one difference between the two sets of facts.

| Member | Content |
| --- | --- |
| `kind` | Why the values differ. See the section Kinds. |
| `action` | `dropped` when only the input has a value at the place. `rewritten` when both documents have a value there, and the values differ. `synthesized` when only the reconverted document has one. |
| `location` | `element` is the identifier of the element, or empty for the document. `field` is a JSON Pointer from the element. |
| `original`, `converted` | The value of the input and of the reconverted document. |
| `originalElement`, `convertedElement` | In place of `original` or `converted`, the identifier of the element that the document has there. |
| `detail` | The meaning of the kind, for a person. For a loss to SPDX 2.3, the text after `Detail:` is the detail of the report. For creators that an annotation loses, it is the first one. |

The `field` ends with `/-` for a member of an array. RFC 6901 uses `-` for the member after the last one, and RFC 6902 adds a member there. A key with the name `-` at the end of a path is written `~2`, which RFC 6901 does not use.

For a member of an array, a value that changed is two entries: the lost member is `dropped`, and the new one is `synthesized`. The file does not say that they belong together, because the array has no place that both of them share.

An entry holds one lost value, never the whole list around it. The size of the file grows with the size of the differences. In an SPDX 3 document, a copied blank node counts at each place that holds it, with at most 16 nodes and about 16 KiB of text for each place.

## SPDX 3 documents

An SPDX 3 document is a graph, and one graph has many JSON-LD texts. The comparison therefore uses one written form for both documents.

1. The nodes get the identifiers of the input. SPDX 2.3 and CycloneDX do not keep each IRI, so an element can have another IRI after the reverse conversion. `renamed` lists each such pair, and a program that restores a document needs only this list. When two pairs have the same `converted`, the last one applies. The conversion knows the pairs that its rules made. For the other nodes, it pairs two nodes with the same content. The output can also hold another node that already has the name `original` of a pair. A second pair then gives that node a free name, so that the two nodes do not become one.
2. Each blank node gets a label from its content. Two blank nodes with equal content become one.
3. The pairs of `renamed` whose identifiers start with `_:` apply to these labels. They name `CreationInfo` nodes. In this step and in step 1, all pairs apply at the same time.
4. A small blank node is written at each place that holds it. Its number of places then makes no difference.
5. The triples become JSON.

### The triples

The reader takes the members of `@graph` of a document and uses the context file of SPDX 3.0.1. `spdxId` or `@id` names a node object, and `type` or `@type` gives its classes. A node object gives one triple for each class, and one for each member of each property. The context file says whether a text is an IRI, a name of the vocabulary, or a literal.

The reader differs from [JSON-LD 1.1](https://www.w3.org/TR/2020/REC-json-ld11-20200716/) in these cases:

| Input | The reader | JSON-LD 1.1 |
| --- | --- | --- |
| A key that is not in the context and is no IRI | A triple with the key as its predicate | No triple |
| A name of the vocabulary under `spdxId`, such as `Agent` | The IRI of that name | An IRI relative to the base |
| Any other relative IRI under `spdxId` | The text as it is | An IRI relative to the base |
| A number with a fraction, or from 10^21 on, with no datatype in the context | `xsd:decimal`, or `xsd:integer` when it is whole | `xsd:double` |
| `null`, or a list in a list, as the value of a property | Refuses the document | Drops the `null`, or flattens the list |
| A value of `type` that is no text | No triple | Drops a `null`, and refuses other values |
| `@value`, `@set`, and the other keywords inside a node object, a context inside the document, and a compact IRI | Ordinary properties and texts | Their own meaning |

The datatype of a value is part of the label of a blank node. These rules give the datatype:

- The `@type` of the property in the context file is the datatype, except for `@id` and `@vocab`.
- With no such datatype, a text is `xsd:string`, a boolean is `xsd:boolean`, a number with a fraction is `xsd:decimal`, and any other number is `xsd:integer`. For example, `5.0` is the integer `5`.
- The text of a number is its canonical text.

### The label of a blank node

A label is `b` and the first 32 hexadecimal digits of a digest. The digest is over the canonical text of an array with one object for each triple of the node. The object has `property` with the IRI of the predicate, and these members for the value:

| Value | Members |
| --- | --- |
| IRI | `iri` |
| literal | `text`, and `datatype` with its IRI |
| blank node | `label` with the label of that node |

A node gets its label when each blank node among its values has one. A blank node with no triple of its own has an empty array. This order gives no label to a node of a ring, and none to a node from which a path leads to a ring. These nodes start with the label `b`. Their labels are then computed 65 times, each time from the labels of the time before.

### A copied blank node

The size of a blank node is 1, plus 1 for each full 1,024 bytes in all its IRIs and literals together, plus the sizes of the blank nodes among its values. The type of the node is one of these IRIs, and the predicates are not.

A `CreationInfo` has no size and counts as nothing in the size of another node. The same holds for a node with no triple of its own, and for a node that is the type of a node.

A node with a size of at most 16 is copied to each place that holds it. A node has no size, and is not copied, when its size is over 16 or when it has a value with no size that is not of these three kinds. For this reason, a ring has no size when none of its nodes is of these kinds.

### The JSON form

`@context` is `https://spdx.org/rdf/3.0.1/spdx-context.jsonld`. `@graph` has one object for each node with an IRI that has a triple, and for each blank node that no other object holds.

A node with an IRI has it in `spdxId`, or in `@id` when one of its classes is in the list of classes below. A blank node in `@graph` has `_:` and its label in `@id`.

A blank node that is the value of exactly one triple is an object at that place, with no `@id`. The triples are counted after the copies of the section before. However, a node that is the type of a node stays in `@graph`, and so does each node that no path from a node in `@graph` reaches. The members of a ring that nothing outside holds are an example.

A deep blank node also stays in `@graph`, because `bomsmith` reads at most 64 levels of objects and arrays. The levels of a blank node are 1 more than the most levels of a blank node that is an object inside it, or 1 when it has no such object. A blank node with 30 levels stays in `@graph`, and it does not count for the node that holds it. A chain of any length is therefore written in pieces of 30 nodes.

`type` holds the class. A class or a property has its name in the SPDX 3.0.1 context file, and its IRI when the file has no name for it. When the file has several names, the first in the order of code points counts.

A property with one value holds the value, and a property with more values holds an array. The properties in the list below hold an array also for one value. For example, `to` of a relationship to one package is an array with one member.

The value depends on the `@type` of the property in the context file.

| Value | `@type` | JSON |
| --- | --- | --- |
| IRI | `@vocab` with a vocabulary of its own | The IRI without the IRI of the vocabulary, when the rest is not empty, has no `:`, and is no name in the context file. Otherwise as in the next row. |
| IRI | `@id`, or `@vocab` with no vocabulary of its own | the name in the context file, or the IRI |
| IRI | any other, or none | an object with the IRI in `spdxId` |
| blank node that is no object here | `@id` or `@vocab` | `_:` and the label |
| blank node that is no object here | any other, or none | an object with `_:` and the label in `@id` |
| `xsd:integer`, `xsd:nonNegativeInteger`, `xsd:positiveInteger` | any | a number, when the canonical text of the number is the text of the literal |
| `xsd:boolean` | any | `true` or `false`, when the literal is one of these texts |
| `xsd:decimal` | none, `@id`, or `@vocab` | a number, when its canonical text has a fraction and is the text of the literal |
| any other literal | any | a text |

These properties always hold an array:

<!-- array properties -->
```text
ai_domain ai_finetuningEnergyConsumption ai_hyperparameter ai_inferenceEnergyConsumption ai_metric
ai_metricDecisionThreshold ai_modelDataPreprocessing ai_modelExplainability ai_standardCompliance
ai_trainingEnergyConsumption ai_typeOfModel build_configSourceDigest build_configSourceEntrypoint
build_configSourceUri build_environment build_parameter createdBy createdUsing
dataset_anonymizationMethodUsed dataset_dataPreprocessing dataset_datasetType dataset_knownBias
dataset_sensor element expandedlicensing_member expandedlicensing_seeAlso extension
extension_cdxProperty externalIdentifier externalRef identifierLocator import locator namespaceMap
originatedBy packageVerificationCodeExcludedFile profileConformance rootElement
simplelicensing_customIdToUri software_additionalPurpose software_attributionText
software_contentIdentifier software_sbomType standardName supportLevel to verifiedUsing
```

These classes have no `spdxId`, and a node of such a class has its IRI in `@id`:

<!-- classes with @id -->
```text
CreationInfo DictionaryEntry ExternalIdentifier ExternalMap ExternalRef Hash IntegrityMethod
NamespaceMap PackageVerificationCode PositiveIntegerRange ai_EnergyConsumption
ai_EnergyConsumptionDescription extension_CdxPropertiesExtension extension_CdxPropertyEntry
software_ContentIdentifier
```

### Lost elements

An element of the input that no element of the reconverted document matches is lost as a whole. Its entry is at `/@graph/-` of the document, and `original` is the whole element.

## Restoration

The restoration takes these steps:

1. Convert the output back. This step reads what the conversion reads, and it also accepts a CycloneDX output that `bomsmith convert` refuses because a required key is missing. Give the nodes the identifiers of `renamed`.
2. Take the document apart into its facts. An object with an identifier of `convertedOnly` is not an element.
3. Remove the fact of each `converted` or `convertedElement`.
4. Add the fact of each `original` or `originalElement`.
5. Write the document from the facts. When an SPDX 3 document has no facts for `@graph`, write an empty array there.

`REPORT.json` has these members:

- `outputMatches` says whether the SHA-256 of the output is `output.sha256`.
- `givesInputBack` is `true` when the content of the restored document has the digest `input.contentSha256`. For SPDX 3, the content is the written form, and `RESTORED.json` has each shared node once instead.
- `applied` is the number of entries that the restoration applied.
- `notApplied` lists the other entries.
- `lostEdits` lists the differences between a changed output and a new conversion of the restored document. [Lost edits](#lost-edits) describes its entries.

### A changed output

When the SHA-256 differs, the command prints a warning. A change of the person takes precedence over the loss list. For this purpose, the entries of one place that are for members of an array and have the same `type` are a group. When the document no longer has the `converted` value of one of them, no entry of the group is applied. The person changed one member, and the file does not say which `original` belongs to it. Members with no `type` are members of the same `type`.

A `LifecycleScopedRelationship` counts as the same `type` as a `Relationship`. For example, when you remove one relationship from an SPDX 2.3 output, no scope of a dependency comes back. To keep the scopes in an output that you edit, convert with `--keep-dependency-scope`.

Each other entry is applied only when one of these cases holds:

- The entry has a converted value, and the document still has that value at the place.
- The entry has no converted value, the document still has the element, the place is free, and the `original` does not have the identifier of an element of the document. An `original` with such an identifier is an element that the person added again.

A member of `documentDescribes` or `hasFiles` has one more condition. The document still has the relationship that the member became, `DESCRIBES` from the document or `CONTAINS` from the package, to an element with the same name. `DESCRIBED_BY` and `CONTAINED_BY` in the other direction count too. Names are compared without `DocumentRef-x:`.

The condition does not apply to an entry of the kind `unresolved-reference`, because that member never became a relationship.

A place is free under these conditions, which leave out the facts of the `converted` values of all applied entries:

- The place of a key is free when the document has no fact there, at a member of an array there, or at a longer path.
- The place of a member of an array is free when every fact there is a member of an array, and no fact has a longer path.

`notApplied` lists each other entry, and each entry whose value the restored document does not hold.

The command looks at each entry alone. When one change of the output concerns two entries, one of them can still be applied. An example is an output of SPDX 2.3 whose `fileTypes` lost a member: the primary purpose of the file comes back, and `notApplied` lists the additional purpose.

A warning for a person who removed a value: a value that the conversion had already lost comes back, because the output never showed it.

### Lost edits

When the SHA-256 differs, the command converts the restored document again and compares the result with the changed output. It takes both documents apart into their facts, as for a loss list. `lostEdits` has each difference, and the command prints a warning with their number. Each entry has these members:

- `location` has the same form as in an entry of the loss list.
- `value` is the value in the changed output. It is absent when the changed output has no value there. An example is a value that you removed and the loss list brought back.
- `restored` is the value that the restored document gives there. It is absent when the restored document gives no value.

For an SPDX 3 output, `lostEdits` also has each changed identifier of an element that did not come back, and each key that is not in the SPDX 3 context. For every output, it has each text with half of a surrogate pair.

The loss list does not say which options the conversion had. The command therefore tries each option that changes an output, and uses the result with the fewest differences. A derived identifier can belong to another element after the restoration, so the command also pairs such elements by their content.

The list leaves out the following:

- A difference of the kind `other-form`.
- The members of `element` of a document or an SBOM.
- The change of an identifier that ends with a hyphen and 8 or 16 hexadecimal digits, when the restored one differs only in these digits. The conversion derives such identifiers from other values.
- The `serialNumber` or `documentNamespace` that the conversion derived from the content.
- The `externalIdentifier` that `--repeat-purl` writes, when its presence is the only difference.
- The `created` of an SPDX 3 output, when the CycloneDX input has a `timestamp` that the conversion cannot use. The loss list does not have the time of the conversion.

The list can have more than your edit in these cases:

- The conversion derived a value from the value that you changed. An example is an `externalIdentifier` with the old Package URL.
- The conversion treats the first member of an array differently from the others. Examples are `fileTypes` and several CPE names of one package. The restoration does not keep the order of an array.
- Several components of a CycloneDX input have the same name and no `bom-ref`.
- The changed SPDX 2.3 output has both `DEPENDS_ON` and a type with a scope, such as `RUNTIME_DEPENDENCY_OF`. One conversion writes only one of these forms for the dependencies with a scope.

When the restored document cannot be converted again, `lostEdits` is `null`, and a warning gives the reason.

## Kinds

`schema/loss-list.schema.json` lists every kind with its meaning.

- For `spdx2-to-spdx3`, the kinds are the patterns of section 8 of the conversion rules, without their first part.
- For `spdx3-to-spdx2`, they are the loss patterns of section 11.
- For `spdx3-to-cyclonedx`, they are `unsupported`, `node-iri`, `unread-input`, and `lone-surrogate`.
- `cyclonedx-to-spdx3` keeps each part of the input that it reads, so its only kind of its own is `lone-surrogate`.

The other kinds occur in every direction.

- `synthesized` is a value that the input does not have. The conversion adds it because the format requires it, or the reverse conversion adds it.
- `other-form` is a value that is no loss, and that the reverse conversion writes in another place or in another form. An example is a package that the `SpdxDocument` names as its root. After the reverse conversion, a `software_Sbom` between them names it. Another example is `Person: Bob <b@e.example>`, which comes back as `Person: Bob (b@e.example)` with the same name and email. The value is in the file so that the restoration can put it back. `total` and `--fail-on-loss` do not count it.
- `other-value` is a value that no rule declares as a loss, and for which the reverse conversion writes another value. An example is `software_primaryPurpose` of a file with an additional purpose, because `fileTypes` of SPDX 2.3 does not say which one is primary. This kind counts as a loss. `dataLicense` of SPDX 2.3 and `specVersion` of CycloneDX are `other-form` in this case, because the output holds them.
- `not-returned` is a value that no rule declares as a loss, and of which the reverse conversion writes no text. For the value of a key, a text that both documents have at the same place does not count as one that the reverse conversion writes. An example is a `homepage` with no URI scheme, such as `www.example.org`. The SPDX 3 output holds it, and the conversion to SPDX 2.3 does not write it. This kind counts as a loss.

The entries come from the comparison, and the rules only explain them. A rule that forgets to declare a loss therefore gives an entry of one of these kinds, and never a missing entry.

## Another program

A program that restores a document needs the reverse conversion of the [conversion rules](conversion-rules.md) and the sections Canonical text, Facts, Entries, SPDX 3 documents, and Restoration of this document. `scripts/test_loss_list_spec.py` is such a program in Python, apart from the reverse conversion, for which it calls `bomsmith`. It uses no other code of bomsmith, and it compares its results with those of `bomsmith restore`.

## Limits

A loss list holds values of the input with more structure around them. Its limits are therefore the ones of section 13 of the conversion rules, with 192 levels and 8,192 different property names. The length of a string or an identifier has no limit, because a conversion can join several strings of the input into one.

`bomsmith restore` refuses a loss list that puts one element in two places.

For an input that is at a limit of section 13, `bomsmith convert` can end with exit code 0 and write a loss list from which `bomsmith restore` gives no usable document. These cases are known, and no SBOM is known to have them:

- A decimal number of 64 characters. The canonical text of such a number can be longer, and `bomsmith restore` then refuses the loss list.
- An SPDX 3 input whose elements have more properties, types, or property names than an input may have, once each element is one object. The identifier that a loss list gives to an object with none counts as a property. `givesInputBack` is `false`, and `bomsmith restore` refuses the loss list or the restored document.
- An object of SPDX 3 with 256 properties and no identifier that occurs in two elements. `givesInputBack` is `true`, but the restored document writes the object once, with an `@id`. `bomsmith convert` then refuses the document for its 257 properties.

When someone changes a value of a loss list, `bomsmith restore` can write an SPDX 2.3 document that is over a limit of section 13. `bomsmith convert` then refuses that document.

## Versions

This document is about version 5. `bomsmith restore` reads version 5 only.
