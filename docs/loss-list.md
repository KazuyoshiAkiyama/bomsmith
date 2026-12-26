# Loss list and restoration

A loss list is a JSON file that `oracle convert` writes next to its output. It holds each value of the input that the output cannot give back, with the place of the value. `oracle restore` reads the output and the loss list, and gives the input back.

SPDX 2.3, SPDX 3.0.1, and CycloneDX 1.6 have different data models, so some values have no place in the other format. The conversion does not force a value into a place with another meaning. It declares the value as a loss, and the loss list keeps it.

This document specifies version 4 of the file for each program that writes or reads one. The conversion rules are in [conversion-rules.md](conversion-rules.md). The decisions behind this document are B42 and B43 of [open-questions.md](open-questions.md).

## Commands

```sh
oracle convert (json|tv|spdx3|cdx|spdx3-to-cdx) CONTEXT INPUT OUTPUT REPORT.json --loss-list LOSSES.json [--fail-on-loss]
oracle restore CONTEXT OUTPUT LOSSES.json RESTORED.json REPORT.json
```

`CONTEXT` is the SPDX 3.0.1 JSON-LD context file, such as `spec-sources/spdx-context.jsonld`.

- Without `--loss-list`, `oracle convert` writes no such file. When a rule declares a loss, one line on standard error says so. The conversion does not make the comparison of this document, because that takes longer than the conversion itself.
- With `--fail-on-loss` and without `--loss-list`, the line gives the number of losses, such as `bomsmith: spdx2-to-spdx3: 3 losses (no-assertion 1, spelling 2)`.
- With `--fail-on-loss`, `oracle convert` exits with 3 when `summary.total` is not 0 and no other condition of a non-zero exit code holds. Without it, a loss does not change the exit code.
- `oracle restore` finds the direction in the loss list.
- `oracle restore` exits with 2 and writes nothing when a file does not read, when a file is over a limit, or when the version of the loss list is not 4. Otherwise it exits with 0.
- Both commands exit with 2 when they cannot write a file. Files that they wrote before stay.

## The guarantee

`givesInputBack` is `true` when the output and the loss list give the input back. For an output that nobody changed, the restored document then equals the input. Only these differences are possible:

- the order of the members of an array, and a repeated member;
- the order of the keys of an object;
- the form of a number, such as `5.0` for `5`;
- in an SPDX document, a key whose value is an empty array;
- in an SPDX 3 document, the label of a blank node, and whether a blank node is nested or stands in `@graph`;
- in an SPDX 3 document, the JSON type of a value that the reader changes, such as `true` for the string `"true"` in `name`.

For tag-value input, the restored document is the SPDX 2.3 JSON of the same document.

A proof covers the entries. The theorem `apply_entries` in `formal/Bomsmith/LossList/Entry.lean` says that the entries, applied to the reconverted document, give exactly the facts of the input. The section Facts defines a fact.

A comparison in each conversion covers the rest. The proof does not cover the step from the facts to the JSON text and back. Before the conversion writes the loss list, it therefore reads its own loss list, restores the document from it, and compares the result with the input. `givesInputBack` is the result of this comparison.

`givesInputBack` is `false` in these cases:

- `unread` has an entry, because the conversion did not read that part of the input.
- An SPDX 3 input has a ring of blank nodes, or a chain of more than 64 of them. The labels of the section SPDX 3 documents do not tell such nodes apart. No SBOM needs them.

`input.contentSha256` lets `oracle restore` make the comparison again. The command computes the same digest for the restored document, so its own `givesInputBack` holds also when someone changed the loss list.

When someone changed the output, `oracle restore` guarantees nothing. The section Restoration says what it does then.

## Directions

| `from` | `to` | Name in messages |
| --- | --- | --- |
| SPDX 2.3, JSON or tag-value | SPDX 3.0.1 | `spdx2-to-spdx3` |
| SPDX 3.0.1 | SPDX 2.3 | `spdx3-to-spdx2` |
| CycloneDX 1.6 | SPDX 3.0.1 | `cyclonedx-to-spdx3` |
| SPDX 3.0.1 | CycloneDX 1.6 | `spdx3-to-cyclonedx` |

The reverse conversion is the conversion in the other direction. The reconverted document is its result. The conversion and the restoration both compute it from the text of the output, so they see the same document.

A conversion through a third format has one loss list for each step. The `output.sha256` of a step is the `input.sha256` of the next one. To restore the first input, run `oracle restore` for the last step first, and use its result as the output of the step before. A step after the first restoration does not get the bytes that its loss list names, so `oracle restore` prints a warning and treats the document as a changed one.

## The file

The example is the loss list of an SPDX 2.3 document whose package has the supplier `Person: A ()`. SPDX 3 holds the name `A`, and the reverse conversion writes it without the empty parentheses.

```json
{
  "version": 4,
  "tool": "bomsmith",
  "toolVersion": "0.0.1",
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
        "field": "/supplier"
      },
      "original": "Person: A ()",
      "converted": "Person: A",
      "detail": "<the meaning of the kind>"
    },
    {
      "kind": "synthesized",
      "action": "synthesized",
      "location": {
        "element": "",
        "field": "/documentDescribes/-"
      },
      "converted": "SPDXRef-p",
      "detail": "<the meaning of the kind>"
    }
  ],
  "unread": []
}
```

The file is JSON in UTF-8, with an indent of two spaces and a final line break. It holds no time, so the same input gives the same bytes. `schema/loss-list.schema.json` is its JSON Schema, and `oracle loss-list-schema` prints it.

| Member | Content |
| --- | --- |
| `version` | `4`. A change of the meaning of a kind or of a member raises it. A new kind does not. |
| `tool`, `toolVersion` | `bomsmith` and the `version` of `formal/lakefile.toml`. |
| `from`, `to` | The `format`, its `version`, and the `serialization`: `JSON`, `JSON-LD`, or `tag-value`. |
| `input`, `output` | `sha256` is the SHA-256 (FIPS 180-4) of the bytes of the file. `documentId` is the `documentNamespace` of an SPDX 2.3 document, the IRI of the `SpdxDocument` of an SPDX 3 document, or the `serialNumber` of a CycloneDX document. It is empty when the document has none. |
| `input.contentSha256` | The SHA-256 of the content of the input as the section The guarantee compares it. It is absent when `givesInputBack` cannot be `true`. |
| `givesInputBack` | See the section The guarantee. |
| `summary` | `byKind` counts the entries of `losses` that have an original value, and the entries of `unread`, by their kind. `total` is their number without the kind `other-form`. |
| `renamed` | The nodes of an SPDX 3 input that have another identifier after the reverse conversion, each with `original` and `converted`. |
| `convertedOnly` | The identifiers of the reconverted document that the input does not have, or has more than once. |
| `losses` | The entries. See the section Entries. |
| `unread` | The parts of the input that the conversion does not read. |

An entry of `unread` has a `kind`, a `location`, the `original`, and a `detail`. The `location` is a JSON Pointer (RFC 6901) from the top of the input, or `line` and a number for tag-value. The restoration does not use these entries. A person can.

## Facts

The loss list compares two documents, the input and the reconverted one, as two sets of facts. A fact is a value at a place.

An object with an identifier is an element. The identifier is the value of one of these keys.

| Format | Keys |
| --- | --- |
| SPDX 2.3 | `SPDXID`, `licenseId` |
| SPDX 3.0.1 | `spdxId`, `@id` |
| CycloneDX 1.6 | `bom-ref` |

An identifier that a document has more than once does not name one object, so an object with such an identifier is not an element. The same holds for an identifier that only one of the two documents has. The rest of the document is the element with the empty name.

A place is an element, a path of keys from that element, and a mark that tells a member of an array from the value of a key. The facts of a document are these:

- a value that is not an object, an array, or an element is one fact at its place;
- an object is taken apart, and each of its keys adds a step to the path;
- a member of an array is one fact as a whole, and an array inside it is part of it;
- an element is one fact that names it, at the place that holds it, and its keys start at the element.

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
| `detail` | The meaning of the kind, for a person. For a loss to SPDX 2.3, the text after `Detail:` is the detail of the report. |

The `field` ends with `/-` for a member of an array. RFC 6901 uses `-` for the member after the last one, and RFC 6902 adds a member there. A key with the name `-` at the end of a path is written `~2`, which RFC 6901 does not use.

For a member of an array, a value that changed is two entries: the lost member is `dropped`, and the new one is `synthesized`. The file does not say that they belong together, because the array has no place that both of them share.

An entry holds one lost value, never the whole list around it. The size of the file grows with the size of the differences.

## SPDX 3 documents

An SPDX 3 document is a graph, and one graph has many JSON-LD texts. The comparison therefore uses one written form for both documents.

1. The nodes get the identifiers of the input. SPDX 2.3 and CycloneDX do not keep each IRI, so an element can have another IRI after the reverse conversion. `renamed` lists each such pair. The conversion knows the pairs that its rules made. For the other nodes, it pairs two nodes with the same content.
2. A blank node gets a label from its content, so two blank nodes with equal content become one. The label starts with `_:b` and holds a hash of 64 bits. The hash is not cryptographic, so a person can construct two nodes with one label.
3. A blank node with at most 16 nodes in it is written at each place that holds it. Its number of places then makes no difference. Each full 1,024 bytes of texts and IRIs in it count as one more node. A larger blank node, a ring of blank nodes, and a `CreationInfo` are written once in `@graph` under their label.

An element of the input that no element of the reconverted document matches is lost as a whole. Its entry is at `/@graph/-` of the document, and `original` is the whole element.

## Restoration

The restoration takes these steps:

1. Convert the output back, and give the nodes the identifiers of `renamed`.
2. Take the document apart into its facts. An object with an identifier of `convertedOnly` is not an element.
3. Remove the fact of each `converted` or `convertedElement`.
4. Add the fact of each `original` or `originalElement`.
5. Write the document from the facts.

`REPORT.json` has these members:

- `outputMatches` says whether the SHA-256 of the output is `output.sha256`.
- `givesInputBack` is `true` when the restored document has the digest `input.contentSha256`.
- `applied` is the number of entries that the restoration applied.
- `notApplied` lists the other entries.

### A changed output

When the SHA-256 differs, the command prints a warning. The change of the person wins over the loss list. An entry is applied only when one of these cases holds:

- The entry has a converted value, and the document still has that value at the place.
- The entry has no converted value, the document still has the element, and the place holds no value or is a member of an array. For a member of an array, no `synthesized` entry of the same place and the same `type` may be left out, because the person then changed the form in which the output showed the value.

`notApplied` lists each other entry, and each entry whose value the restored document does not hold.

The command looks at each entry alone. When one change of the output concerns two entries, one of them can still be applied. An example is an output of SPDX 2.3 whose `fileTypes` lost a member: the primary purpose of the file comes back, and `notApplied` lists the additional purpose.

A warning for a person who removed a value: a value that the conversion had already lost comes back, because the output never showed it.

## Kinds

`schema/loss-list.schema.json` lists every kind with its meaning.

- For `spdx2-to-spdx3`, the kinds are the patterns of section 8 of the conversion rules, without their first part.
- For `spdx3-to-spdx2`, they are the loss patterns of section 11.
- For `spdx3-to-cyclonedx`, they are `unsupported`, `node-iri`, `unread-input`, and `lone-surrogate`.
- `cyclonedx-to-spdx3` keeps each part of the input that it reads, so its only kind of its own is `lone-surrogate`.

The other kinds occur in every direction.

- `synthesized` is a value that the input does not have. The conversion adds it because the format requires it, or the reverse conversion adds it.
- `other-form` is a value that no rule declares as a loss, and that the reverse conversion writes in another place or in another form. An example is a package that the `SpdxDocument` names as its root. After the reverse conversion, a `software_Sbom` between them names it. The value is in the file so that the restoration can put it back. `total` and `--fail-on-loss` do not count it.
- `other-value` is a value that no rule declares as a loss, and for which the reverse conversion writes another value. An example is `software_primaryPurpose` of a file with an additional purpose, because `fileTypes` of SPDX 2.3 does not say which one is primary. This kind counts as a loss. `dataLicense` of SPDX 2.3 and `specVersion` of CycloneDX are `other-form` in this case, because the output holds them.
- `not-returned` is a value that no rule declares as a loss, and of which the reverse conversion writes no text. An example is a `homepage` with no URI scheme, such as `www.example.org`. The SPDX 3 output holds it, and the conversion to SPDX 2.3 does not write it. This kind counts as a loss.

The entries come from the comparison, and the rules only explain them. A rule that forgets to declare a loss therefore gives an entry of one of these kinds, and never a missing entry.

## Limits

A loss list holds values of the input with more structure around them. Its limits are therefore the ones of section 13 of the conversion rules with 192 levels, strings of 8 MiB, and 8,192 different property names.

`oracle restore` refuses a loss list that puts one element in two places.

## Versions

Version 4 replaces version 3, and `oracle restore` reads version 4 only. The changes are these:

- An entry holds one lost value. In version 3, it held the whole field and each node that a rule wrote.
- The place is the element of the input. In the direction `spdx2-to-spdx3`, version 3 named the element of the output.
- `givesInputBack`, `input.contentSha256`, `renamed`, `convertedOnly`, and `unread` are new.
- `restorable` and `count` are gone, and so is the action `merged`.
- The file also covers the two directions of CycloneDX.
- `--loss-list` also works for `oracle convert cdx` and `oracle convert spdx3-to-cdx`.
