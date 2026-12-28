# Contract for the check of rule packs

`bomsmith check` applies SHACL rule packs to an SPDX 3 document. This document says which rules the program covers, what a result is, and which theorems hold for the Lean model. The paths under `formal/` are on the branch `lean-model`. The judgments behind it are J36 to J42 and J44 to J46 of B43 in `docs/development/open-questions.md`.

## The command

```sh
bomsmith check CONTEXT IN.spdx3.json REPORT.json [--pack ID]...
```

With no `--pack`, the command runs `spdx-3.0.1` and `core`. The other packs are `ntia`, `cisa`, `cisa-vex`, and `bsi-tr-03183-2`. The report has the results of each pack. The exit code is 0 with no violation, 1 with a violation, and 2 when the command cannot read the input or its arguments.

## The rules

`cargo run -p xtask -- gen-rust` reads `spec-sources/spdx-model.ttl` and `spec-sources/packs`, and writes the shapes as Rust data to `crates/bomsmith-check/src/generated.rs`. The generator stops with an error at a part of SHACL or SPARQL that the program does not have. It also stops at a shape that has a target of another kind, and at a shape that no target and no other shape names. A class of the SPDX model with constraints is a rule even when it is no `sh:NodeShape` (J44). The types in `formal/Bomsmith/Shacl/Syntax.lean` and `formal/Bomsmith/Sparql/Syntax.lean` are the list of what the model has.

A regular expression becomes a value of `Regex`, and each one must match the whole text.

## The data

`world` builds the data graph from the document. It adds the following triples to those of the document:

- the types of the individuals of the SPDX 3 model, such as `NoneElement`
- one derived edge from each `from` to each `to` of a relationship (B16)

A target selects only a node that the document describes, or that a triple of the document names with the predicate of `sh:targetSubjectsOf` or `sh:targetObjectsOf`.

A result of `sh:class` is dropped when an `ExternalMap` of the document declares its value and the document gives the value no type (B18, J46).

The command refuses a document whose relationships have more than 8,388,608 pairs of `from` and `to` (J45).

## The definitions

`Pattern.Solution` in `formal/Bomsmith/Sparql/Semantics.lean` says what a solution of a query is, and `Reported` in `formal/Bomsmith/Shacl/Semantics.lean` says what a result is. Both are definitions with no algorithm. They follow SPARQL 1.1 section 18 and SHACL sections 2 to 6, except for J36, J37, J42, and J44. `Expr.eval` covers the functions that the packs use. It compares two times only in the form of J42, and a number of the type `xsd:double` or `xsd:float` is an error.

`sh:value` of a result of a query is the value of `?value`. A node shape with no `?value` reports the focus node (SHACL section 5.3.2).

## The theorems

| Theorem | Statement |
| --- | --- |
| `Sparql.eval_iff` | The evaluation of a query gives exactly its solutions. |
| `Regex.accepts_iff` | The matcher accepts exactly the texts of the regular expression. |
| `Shacl.report_iff` | The check gives exactly the results that `Reported` defines. |
| `Shacl.check_iff` | A pack gives exactly these results, without those of B18. |
| `Shacl.mem_relationEdges` | The derived edges are exactly those of B16. |
| `LicenseExpression.valid_iff` | `license.valid` accepts exactly the token lists of the SPDX grammar. |
| `LicenseExpression.problem_iff` | `license.problem` is empty exactly for a valid expression. |

## What has no proof

- The generator has no proof. A comparison with pyshacl covers it.
- `tokens` splits the text of a license expression, and only tests cover it.
- The host functions for Package URL, CPE, semantic versions, and hashes are definitions. Their patterns come from the sources that `formal/Bomsmith/Shacl/Host.lean` names.

## A known limit

The time for one rule can grow with the square of the values that one element has. The rule for `profileConformance` lite compares each two licenses of a package. A package with 4,000 concluded licenses takes 0.1 s, because `bomsmith` stops at the first pair. Such a document is invalid.
