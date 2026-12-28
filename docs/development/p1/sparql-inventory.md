# Inventory of SPARQL use (preparation for P1 stage 2, I1 and I3)

The Lean files, the commands of `oracle`, and the scripts for them that this document names are on the branch `lean-model`. `main` has the Rust implementation ([rust-implementation.md](../rust-implementation.md)).

- Date: 2026-12-03.
- Scope: the Turtle under `spec-sources/packs/` (the packs copied from 0.1) and `spec-sources/spdx-model.ttl` (SPDX 3.0.1).
- How it was built. `python3 -I scripts/sparql_inventory.py --markdown` (rdflib 7.6.0). The same features were counted with spargebra 0.4.8 (`cargo run -p xtask -- sparql-features`) and compared with `--compare`. All 33 queries agree (0 disagreements). As a check of the comparison, changing one count on one side is reported as a disagreement.
- Specifications consulted.
  - SHACL 1.0 (W3C Recommendation, 2017-07-20), https://www.w3.org/TR/2017/REC-shacl-20170720/ . Section 5 (SPARQL-based constraints), section 6 (constraint components), Appendix A (pre-binding).
  - SPARQL 1.1 Query Language (W3C Recommendation, 2013-03-21), https://www.w3.org/TR/2013/REC-sparql11-query-20130321/ . Section 18 (algebra), section 18.6 (evaluation of EXISTS).

## 1. Conclusions

1. The official model (`spdx-model.ttl` 3.0.1) uses no SPARQL at all. The shapes are SHACL Core only. SPARQL constraints exist only in the packs that were copied over.
2. The packs contain 33 queries (28 SELECT, 5 ASK). Of those, 27 are `sh:sparql` constraints and 6 are constraint-component validators (5 ASK `sh:validator`, 1 SELECT `sh:propertyValidator`).
3. The algebra operators in use are few: BGP, Filter, Join, Union, Extend (BIND), Project, Distinct, and EXISTS or NOT EXISTS. Before the rewrite there was 1 Values. There is no OPTIONAL (LeftJoin), MINUS, aggregate, subquery, SERVICE, GRAPH, ORDER BY, or LIMIT.
4. One query contradicted Appendix A. `DocumentHasStatement` in `cisa-vex.ttl` used `VALUES` inside a query where `$this` is pre-bound. Appendix A forbids `VALUES` in a query that uses pre-binding, and it says a processor must report a failure on a shapes graph that violates this (MUST). The pack was rewritten by the decision of 2026-12-03 (section 7). All 33 queries now conform to Appendix A.
5. Almost no query has a shape that hits the EXISTS evaluation problems (section 4). An EXISTS whose body contains BIND, VALUES, or UNION shares only variables that are outer and pre-bound. The 19 queries that share an outer variable have a body of only BGP and FILTER. The substitution case when an outer variable is bound to a blank node remains (problem 3 in section 4).

## 2. Totals

| Group | Contents |
| --- | --- |
| Operators (number of occurrences) | BGP 69, Filter 50, Extend 35, Project 33, NOT EXISTS 29, Union 20, Join 4, EXISTS 4, Distinct 2. Before the rewrite in section 7: Filter 49, Join 5, Values 1. |
| Built-in functions (number of queries that use them) | STR 18, ISLITERAL 6, REGEX 4, STRAFTER 3, IF 3, STRSTARTS 2, CONTAINS 1, IRI 1, STRDT 1, ISIRI 1 |
| Operators, same count | `!` 16, `&&` 15, `IN` 6, `=` 4, `\|\|` 4, `>` 2. `!=` and `NOT IN` were counted as `!` plus `=` or `IN`, to match spargebra's representation. |
| Host functions, same count | `purl.valid` 2, `cpe.valid` 2, `hash.digits` 2, `hash.valid` 2, `license.valid` 1, `license.problem` 1, `license.within` 1, `semver.valid` 1, `set.contains` 1 (a reference to a pack set, `[host]` in `bsi/pack.toml`) |
| Property paths, same count | sequence `/` 5, alternative `\|` 2, `$PATH` 1. There is no inverse, no closure (`*`, `+`, `?`), and no negation. |
| Pre-binding, same count | `$this` 28, `$value` 5, `$PATH` 1, and parameters (`$purl`, `$cpe`, `$licenseExpression` twice, `$semver`, `$licensesWithin`) |

- A sequence path becomes a join of triple patterns by the translation in SPARQL 1.1 section 18.2.2.4, except inside a closure. spargebra returns the algebra after that translation, so sequences were counted only on the rdflib syntax side. There is no sequence inside a closure.
- By SHACL 1.0 section 6.3, `$PATH` is replaced, in predicate position, by the SPARQL syntax of the path. The inventory parsed it after substituting a placeholder IRI.

## 3. The fragment to define in Lean for stage 2 (a proposal for I2)

The inventory says the following is enough for the semantics.

- Algebra: BGP (a path is an IRI or an alternative, and a sequence is translated to a BGP), Join, Filter, Union, Extend, Project, Distinct, ASK, and EXISTS or NOT EXISTS.
- Expressions: variables, IRIs, literals, `!`, `&&`, `||`, `=`, `>`, `IN`, IF, and the 10 built-in functions above. Include the treatment of errors (the three-valued logic of SPARQL 1.1 section 17.2).
- The 9 host functions. Define them as built-in functions with proofs (I5). `set.contains` is a reference to a set in the pack configuration. The other 8 are syntax checks.
- VALUES is not needed. The rewrite in section 7 removed it. REGEX needs the semantics of a regular expression (the XPath-function regular expressions, section 17.4.3.14). The regular expressions that are used are 4 fixed strings, so consider defining only those first.

## 4. EXISTS and pre-binding (I3)

- SHACL 1.0 Appendix A defines pre-binding not as substitution, but as a rewrite. At each occurrence of a BGP, a path, or `Graph(variable, …)`, it joins with a table that holds only the pre-binding row. Because of that, `$this` being a blank node does not cause the problem of a blank node behaving like a variable.
- The body of EXISTS, on the other hand, is evaluated by the substitution (`substitute`) of SPARQL 1.1 section 18.6. That definition has known problems (the summary by P. F. Patel-Schneider, https://lists.w3.org/Archives/Public/public-sparql-exists/2016Jul/0014.html ).
  1. Evaluation is undefined when the body is only a subquery or only VALUES.
  2. A variable bound by an outer BIND is substituted into the projection of a subquery in the body.
  3. When an outer variable is bound to a blank node, the substituted blank node behaves like a variable inside a BGP of the body.
  4. When the body has MINUS, substitution makes the domains disjoint, and the result changes.
  5. With BIND and a subquery, a variable that is not joined to the outside is substituted.
- Breakdown of the 33 EXISTS bodies in the packs.

| Variables shared with the outside (excluding pre-binding) | Operators in the body | Count |
| --- | --- | --- |
| none | BGP only, or a body that also has FILTER, UNION, JOIN, or EXTEND | 13 |
| none | contains VALUES (`DocumentHasStatement`, rewritten to FILTER in section 7) | 1 |
| `?value` | BGP only | 10 |
| `?value` | BGP and FILTER | 2 |
| `?target` | BGP only | 6 |
| `?product` | BGP only | 1 |

- Problems 1, 2, 4, and 5 need a subquery, VALUES, BIND, or MINUS. Bodies that share a variable have none of these. Problem 1 relates only to the one VALUES query. It likely does not apply, because the body is not VALUES alone. This is a guess. The body is a join of VALUES and a BGP, which is not the "VALUES alone" of problem 1.
- Problem 3 remains. If `?value`, `?target`, or `?product` is bound to a blank node, substitution turns it into a blank node in the body's BGP, and that blank node can match any term. In SPDX 3 JSON-LD, `CreationInfo` and similar nodes are blank nodes, so this can happen. This is a guess. Whether the variables of the 19 queries are bound to a blank node needs a check per query. In stage 2, consider a Lean definition that treats a substituted blank node as a constant, and check the difference from the behavior of the implementation (oxigraph, which 0.1 uses). If that does not settle it, record it in the ambiguity ledger as an ambiguity of SHACL and SPARQL, not of SPDX 3.

## 5. Decisions (2026-12-03)

1. How the specification is read. Decision 1 of P1 says "the official SHACL-SPARQL constraints", and those do not exist. What is treated as the specification is "the SHACL-SPARQL constraints in the packs copied from 0.1". The maintainer approved this. The decision list in the Claude Doc was updated to match.
2. The one VALUES query. Rewrite the pack query to `FILTER (?c IN (…))` (section 7).

## 6. Per-query list

What the columns mean. Operation is an algebra operator and its number of occurrences (`×n`). Function is a built-in function or a host function (`fn:`). Path is a property-path operator. Pre-bound is a pre-bound variable the query uses. Appendix A is conformance to the Appendix A restrictions. The table is the output of `python3 -I scripts/sparql_inventory.py --markdown`, with the operator column omitted.

| File | Owner | Role | Form | Operation | Function | Path | Pre-bound | Appendix A |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| bsi/shapes/bsi.ttl | urn:bomsmith:pack:bsi-tr-03183-2:Hash | constraint | SELECT | bgp, filter×2, not-exists, project | STR, STRAFTER, fn:set.contains | — | $this | conforms |
| bsi/shapes/bsi.ttl | urn:bomsmith:pack:bsi-tr-03183-2:ArchiveProperty | constraint | SELECT | bgp×2, filter, not-exists, project, union |  | alt, seq | $this | conforms |
| bsi/shapes/bsi.ttl | urn:bomsmith:pack:bsi-tr-03183-2:StructuredProperty | constraint | SELECT | bgp, filter, not-exists, project |  | seq | $this | conforms |
| bsi/shapes/bsi.ttl | urn:bomsmith:pack:bsi-tr-03183-2:SbomCreator | constraint | SELECT | bgp×3, filter, join, not-exists, project, union |  | seq | $this | conforms |
| bsi/shapes/bsi.ttl | urn:bomsmith:pack:bsi-tr-03183-2:DependenciesWithCompleteness | constraint | SELECT | bgp, filter, not-exists, project |  | — | $this | conforms |
| bsi/shapes/bsi.ttl | urn:bomsmith:pack:bsi-tr-03183-2:ExecutableProperty | constraint | SELECT | bgp×2, filter, not-exists, project, union |  | alt, seq | $this | conforms |
| bsi/shapes/bsi.ttl | urn:bomsmith:pack:bsi-tr-03183-2:Filename | constraint | SELECT | bgp×2, filter×2, not-exists, project, union |  | seq | $this | conforms |
| cisa-vex/shapes/cisa-vex.ttl | urn:bomsmith:pack:cisa-vex:Supplier | constraint | SELECT | bgp×3, filter, not-exists×2, project |  | — | $this | conforms |
| cisa-vex/shapes/cisa-vex.ttl | urn:bomsmith:pack:cisa-vex:DocumentHasStatement | constraint | SELECT | bgp, filter×2, not-exists, project |  | — | $this | conforms |
| cisa/shapes/cisa.ttl | urn:bomsmith:pack:cisa:SbomGenerationContext | constraint | SELECT | bgp, filter, not-exists, project |  | — | $this | conforms |
| cisa/shapes/cisa.ttl | urn:bomsmith:pack:cisa:ComponentDependencyRelationship | constraint | SELECT | bgp×2, filter×2, not-exists, project, union |  | — | $this | conforms |
| core/shapes/core.ttl | urn:bomsmith:pack:core:LitePackage | constraint | SELECT | bgp×20, exists×2, extend×9, filter×11, join, not-exists×8, project, union×8 |  | — | $this | conforms |
| core/shapes/core.ttl | urn:bomsmith:pack:core:CustomIdToUri | constraint | SELECT | bgp×10, exists×2, extend×7, filter×4, join, not-exists×4, project, union×3 | CONTAINS, IRI, REGEX, STR | — | $this | conforms |
| core/shapes/core.ttl | urn:bomsmith:pack:core:CollectionWithoutDocuments | constraint | SELECT | bgp×2, project, union |  | — | $this | conforms |
| core/shapes/core.ttl | urn:bomsmith:pack:core:ExternalIdentifierPurlSyntax | constraint | SELECT | bgp, extend, filter, project | STR, fn:purl.valid | — | $this | conforms |
| core/shapes/core.ttl | urn:bomsmith:pack:core:DeclaredInExternalMap | constraint | SELECT | bgp, extend×3, filter, join, not-exists, project, union×2 | STR, STRDT | — | $this | conforms |
| core/shapes/core.ttl | urn:bomsmith:pack:core:LiteSbom | constraint | SELECT | bgp×2, filter, not-exists, project |  | — | $this | conforms |
| core/shapes/core.ttl | urn:bomsmith:pack:core:ExternalIdentifierEmail | constraint | SELECT | bgp, extend, filter, project | REGEX, STR | — | $this | conforms |
| core/shapes/core.ttl | urn:bomsmith:pack:core:LiteDocument | constraint | SELECT | bgp×2, filter, not-exists, project |  | — | $this | conforms |
| core/shapes/core.ttl | urn:bomsmith:pack:core:ContentIdentifierFormat | constraint | SELECT | bgp, extend×3, filter, project | IF, REGEX, STR | — | $this | conforms |
| core/shapes/core.ttl | urn:bomsmith:pack:core:LiteAgent | constraint | SELECT | bgp×2, distinct, filter, not-exists, project | ISIRI, STR, STRSTARTS | — | $this | conforms |
| core/shapes/core.ttl | urn:bomsmith:pack:core:HashValueLengthImport | constraint | SELECT | bgp, extend×3, filter, project | STR, STRAFTER, fn:hash.digits, fn:hash.valid | — | $this | conforms |
| core/shapes/core.ttl | urn:bomsmith:pack:core:LiteSpecVersion | constraint | SELECT | bgp, distinct, filter, project | STR, STRSTARTS | — | $this | conforms |
| core/shapes/core.ttl | urn:bomsmith:pack:core:ExternalIdentifierCpeSyntax | constraint | SELECT | bgp, extend, filter, project | STR, fn:cpe.valid | — | $this | conforms |
| core/shapes/core.ttl | urn:bomsmith:pack:core:ExternalIdentifierFormat | constraint | SELECT | bgp, extend×3, filter, project | IF, REGEX, STR | — | $this | conforms |
| core/shapes/core.ttl | urn:bomsmith:pack:core:HashValueLength | constraint | SELECT | bgp, extend×3, filter, project | STR, STRAFTER, fn:hash.digits, fn:hash.valid | — | $this | conforms |
| lib/components.ttl | bsm:SemverConstraintComponent | validator | ASK | filter, project | ISLITERAL, STR, fn:semver.valid | — | $semver, $value | conforms |
| lib/components.ttl | bsm:LicenseExpressionConstraintComponent | validator | ASK | filter, project | ISLITERAL, STR, fn:license.valid | — | $licenseExpression, $value | conforms |
| lib/components.ttl | bsm:PurlConstraintComponent | validator | ASK | filter, project | ISLITERAL, STR, fn:purl.valid | — | $purl, $value | conforms |
| lib/components.ttl | bsm:LicenseExpressionConstraintComponent | property-validator | SELECT | bgp, extend, filter, project | IF, ISLITERAL, STR, fn:license.problem | $PATH | $PATH, $licenseExpression, $this | conforms |
| lib/components.ttl | bsm:LicensesWithinConstraintComponent | validator | ASK | filter, project | ISLITERAL, STR, fn:license.within | — | $licensesWithin, $value | conforms |
| lib/components.ttl | bsm:CpeConstraintComponent | validator | ASK | filter, project | ISLITERAL, STR, fn:cpe.valid | — | $cpe, $value | conforms |
| ntia/shapes/ntia.ttl | urn:bomsmith:pack:ntia:DependencyRelationship | constraint | SELECT | bgp×2, filter×2, not-exists, project, union |  | — | $this | conforms |


## 7. Record of the pack rewrite

| Date | File | Shape | Change | Reason |
| --- | --- | --- | --- | --- |
| 2026-12-03 | `spec-sources/packs/cisa-vex/shapes/cisa-vex.ttl` | `DocumentHasStatement` | The `VALUES ?c { 4 classes } ?s a ?c .` inside the `NOT EXISTS` body became `?s a ?c . FILTER (?c IN (4 classes))`. | SHACL 1.0 Appendix A forbids VALUES in a query that uses pre-binding. The maintainer's decision (section 5). |

- Check that the meaning did not change. A join of VALUES and a BGP keeps only those BGP solutions whose `?c` is one of the four classes. `IN` compares IRIs by RDF term equality (SPARQL 1.1 section 17.4.1.9), so it keeps the same solutions. An evaluation with rdflib's SPARQL also agreed before and after the rewrite, on the combinations of the 4 VEX classes and 2 other classes (0 to 2 classes, 22 graphs).
- The 0.1 packs (`packs/` of `bomsmith-0.1`) are frozen and were not rewritten. When a differential test compares with 0.1, the shape of this one query differs. The result is the same.
