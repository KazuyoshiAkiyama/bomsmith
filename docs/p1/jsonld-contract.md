# Contract for the JSON-LD reader

`readValue` in `formal/Bomsmith/Spdx3/JsonLd.lean` turns an SPDX 3.0.1 JSON-LD document into triples. This document says which part of JSON-LD the reader covers, and what the proof in `formal/Bomsmith/Proofs/JsonLd.lean` states. The sources are the SPDX 3.0.1 serialization (https://spdx.github.io/spdx-spec/v3.0.1/serializations/) and JSON-LD 1.1 (https://www.w3.org/TR/2020/REC-json-ld11-20200716/).

## What the reader covers

The document has one `@graph`, and its context is `spec-sources/spdx-context.jsonld`. `spdxId` or `@id` names a node object, and `type` or `@type` gives its classes. The value of a property is one member or a list of members. A member is a node object, a text, a number, or a boolean. The context says whether a text is an IRI, a name of a vocabulary, or a literal with a datatype.

The reader does not cover compact IRIs, `@language`, and a context inside the document. `unread` finds what the reader passes over, and the loss list names it.

## The definition

A place is the path to a node object from `@graph` down. Each step has the index of a field and the index of a member of its value. `InGraph` says which node object is at a place. `States` says which triples one node object states: one for each class, and one for each member of each property. Neither definition describes an algorithm.

## The theorem

`readValue_correct` states the following facts about each document that the reader accepts.

- A triple is in the result exactly when a node object of the document states it.
- Each node object with no identifier has a blank node of its own.
- The label of such a blank node is not a label in the document.

## What has no proof

Only tests cover three parts. The parser of Lean reads the JSON text, and `ofLeanWith` converts its result. `loadContext` reads the context. The reader also refuses a document with a value that has no term, such as `null`, and `scripts/test_spdx3_reader.py` tests the refusal.
