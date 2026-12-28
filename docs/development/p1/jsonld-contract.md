# Contract for the JSON-LD reader

The Lean files, the commands of `oracle`, and the scripts for them that this document names are on the branch `lean-model`. `main` has the Rust implementation ([rust-implementation.md](../rust-implementation.md)).

`readValue` in `formal/Bomsmith/Spdx3/JsonLd.lean` turns an SPDX 3.0.1 JSON-LD document into triples. This document says which part of JSON-LD the reader covers, and what the proof in `formal/Bomsmith/Proofs/JsonLd.lean` states. The sources are the SPDX 3.0.1 serialization (https://spdx.github.io/spdx-spec/v3.0.1/serializations/) and JSON-LD 1.1 (https://www.w3.org/TR/2020/REC-json-ld11-20200716/).

## What the reader covers

The document has one `@graph`, and its context is `spec-sources/spdx-context.jsonld`. `spdxId` or `@id` names a node object, and `type` or `@type` gives its classes. The value of a property is one member or a list of members. A member is a node object, a text, a number, or a boolean. The context says whether a text is an IRI, a name of a vocabulary, or a literal with a datatype.

The reader differs from JSON-LD 1.1 in the following cases (J47 of B43 in `docs/development/open-questions.md`).

| Input | The reader | JSON-LD 1.1 |
| --- | --- | --- |
| A key that is not in the context and is no IRI | A triple with the key as its predicate | No triple |
| A name of the vocabulary under `spdxId`, such as `Agent` | The IRI of that name | An IRI relative to the base |
| Any other relative IRI under `spdxId` | The text as it is | An IRI relative to the base |
| A number with a fraction, or from 10^21 on, with no datatype in the context | `xsd:decimal`, or `xsd:integer` when it is whole | `xsd:double` |
| `null`, or a list in a list, as the value of a property | Refuses the document | Drops the `null`, or flattens the list |
| A value of `type` that is no text | Nothing, so `oracle check` does not find the class of the element | Drops a `null`, and refuses other values |
| `@value`, `@set`, and the other keywords inside a node object, a context inside the document, and a compact IRI | Ordinary properties and texts | Their own meaning |

Section 11 of `docs/conversion-rules.md` says which loss a conversion declares for such input.

## The definition

A place is the path to a node object from `@graph` down. Each step has the index of a field and the index of a member of its value. `InGraph` says which node object is at a place. `States` says which triples one node object states: one for each class, and one for each member of each property. Neither definition describes an algorithm.

## The theorem

`readValue_correct` states the following facts about each document that the reader accepts.

- A triple is in the result exactly when a node object of the document states it.
- Each node object with no identifier has a blank node of its own.
- The label of such a blank node is not a label in the document.

## What has no proof

The theorem uses the functions `idOf`, `isId`, `isType`, `nodeRef`, `termOf`, and `scalar` of the reader as definitions. They say how one key or one value becomes a term, so a mistake in them is not visible to the proof. Only tests and the comparison with rdflib cover them.

The theorem says nothing about which documents the reader accepts. The reader refuses a document with no `@graph`, a `@graph` that is not a list of objects, and a value that has no term, such as `null`. `scripts/test_spdx3_reader.py` tests the last case.

Only tests cover the parser of Lean, `ofLeanWith`, which converts its result, and `loadContext`, which reads the context.
