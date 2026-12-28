# Write a rule pack

[Japanese](ja/custom-packs.md)

This guide shows how to add the rules of your organization to bomsmith, so that `bomsmith check --pack ID` applies them. The rules are SHACL shapes in Turtle files. bomsmith compiles the packs into the program, so you build your own copy of bomsmith from the repository. You do not write Rust.

You need a Rust toolchain and a clone of the repository. You also need to know the SPDX 3.0.1 classes and properties that your rules are about. bomsmith converts SPDX 2.3 and CycloneDX to SPDX 3.0.1 before it applies a pack, so you write each rule once, for SPDX 3.0.1.

## Create the pack

The example pack `acme` has three rules. Each package names its supplier, uses only licenses from a list, and has hashes of allowed algorithms.

Make the directory `spec-sources/packs/acme/` with the three files below. The name of the directory has lowercase letters, digits, and `-`.

### `pack.toml`

```toml
[pack]
id = "acme"
version = "1.0.0"
title = "SBOM rules of Acme"
```

`id` is the name for `--pack`. bomsmith reads only this line of the file, so `version` and `title` are for your readers. Two packs cannot have the same `id`.

### `shapes/acme.ttl`

```turtle
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix core: <https://spdx.org/rdf/3.0.1/terms/Core/> .
@prefix software: <https://spdx.org/rdf/3.0.1/terms/Software/> .
@prefix licensing: <https://spdx.org/rdf/3.0.1/terms/SimpleLicensing/> .
@prefix bsm: <urn:bomsmith:sh:> .
@prefix acme: <urn:acme:sbom:> .

acme:Supplier a sh:NodeShape ;
  rdfs:label "Supplier" ;
  sh:targetClass software:Package ;
  sh:property [
    sh:path core:suppliedBy ;
    sh:qualifiedValueShape bsm:StatedAgent ; sh:qualifiedMinCount 1 ;
    sh:message "the package has no supplier"@en ] .

acme:License a sh:NodeShape ;
  rdfs:label "Allowed licenses" ;
  sh:targetClass licensing:LicenseExpression ;
  sh:property [
    sh:path licensing:licenseExpression ;
    sh:severity sh:Warning ;
    bsm:licensesWithin "Apache-2.0 BSD-3-Clause CC0-1.0 MIT" ] .

acme:HashAlgorithm a sh:NodeShape ;
  rdfs:label "Allowed hash algorithms" ;
  sh:targetClass software:Package ;
  sh:sparql [
    sh:message "the hash has an algorithm that is not allowed"@en ;
    sh:select """
      SELECT $this ?value WHERE {
        $this <https://spdx.org/rdf/3.0.1/terms/Core/verifiedUsing> ?hash .
        ?hash <https://spdx.org/rdf/3.0.1/terms/Core/algorithm> ?value .
        FILTER (!<urn:bomsmith:fn:set.contains>("hash-algorithms", STRAFTER(STR(?value), "/HashAlgorithm/")))
      }""" ] .
```

The file can have any name that ends in `.ttl`, and a pack can have several files. The IRI of each shape, such as `urn:acme:sbom:Supplier`, is the name of the rule in the report. Choose a prefix that belongs to your organization, and keep the IRI when you change the rule.

The license list has `CC0-1.0`, because the license of the SBOM document itself is also a license expression.

### `sets/hash-algorithms.txt`

```text
# One member on each line.
sha256
sha384
sha512
```

A set is a list that a rule reads with `set.contains`. The name of the set is the name of the file without `.txt`. Blank lines and lines that start with `#` do not count. A pack without a set needs no `sets/` directory.

## Build and run

1. Compile the packs into the program. The first command stops with the name of the pack and the cause when a file has a mistake.

	```sh
	cargo run -p xtask -- gen-rust
	cargo build --release
	```

2. Check a document.

	```sh
	target/release/bomsmith check json spec-sources/spdx-context.jsonld \
		examples/full/input.spdx.json report.json --pack acme
	```

3. Test each rule with two small documents, one that satisfies the rule and one that breaks it. A rule that finds nothing can also mean that it selects no element.

The command exits with 1 when a rule finds a violation. A result with the severity `sh:Warning` or `sh:Info` does not change the exit code. Give `--pack` more than once to apply your pack beside another one, such as `--pack ntia --pack acme`.

## Write a rule

A rule is a named `sh:NodeShape` with at least one target. The target selects the elements, and the constraints say what holds for each of them.

| Target | Selected elements |
| --- | --- |
| `sh:targetClass` | The elements of the class and of its subclasses |
| `sh:targetSubjectsOf` | The elements that have the property |
| `sh:targetObjectsOf` | The values of the property |

The class or the property must be one of SPDX 3.0.1. `gen-rust` stops when a rule uses a name that does not exist, so a typing mistake does not become a rule that never applies. It also stops at a rule without a target, a shape that uses itself, and a severity or a message in a place where SHACL ignores it. It cannot find every mistake, such as a query that compares an IRI with a text, so test each rule with an SBOM that breaks it.

You can use these parts of SHACL. `gen-rust` stops at any other part.

| Purpose | Parts |
| --- | --- |
| Values | `sh:class`, `sh:datatype`, `sh:nodeKind`, `sh:in`, `sh:hasValue`, `sh:pattern`, `sh:minInclusive`, `sh:maxInclusive`, `sh:lessThanOrEquals` |
| Number of values | `sh:minCount`, `sh:maxCount`, `sh:qualifiedValueShape` with `sh:qualifiedMinCount` |
| Combination | `sh:property`, `sh:not`, `sh:and`, `sh:or` |
| Query | `sh:sparql` with `sh:select` |
| Report | `sh:message`, `sh:severity` with `sh:Violation`, `sh:Warning`, or `sh:Info` |

- `sh:path` is a property, or a list of properties that follow each other, such as `( core:creationInfo core:createdBy )`.
- Put `sh:severity` and `sh:message` in the same brackets as the constraint. For a query, `sh:message` goes in the brackets of `sh:sparql`, and `sh:severity` goes beside `sh:sparql`. Without `sh:severity`, a result is a violation. A rule can have one message, in one language.
- A `sh:pattern` starts with `^` and ends with `$`.
- `sh:nodeKind` is `sh:IRI`, `sh:Literal`, or `sh:BlankNodeOrIRI`.
- A time in `sh:minInclusive` or `sh:maxInclusive` has the form `"2026-01-01T00:00:00Z"^^xsd:dateTimeStamp`.
- `sh:minCount 1` accepts an empty text and `NOASSERTION`. Use `sh:qualifiedValueShape` with one of the shapes of the next section when the value must say something.

## Use the shared parts

`spec-sources/packs/lib/components.ttl` belongs to every pack.

| Shape for `sh:qualifiedValueShape` | A value counts when |
| --- | --- |
| `bsm:Stated` | it is a text other than an empty text and `NOASSERTION` |
| `bsm:StatedAgent` | the person, the organization, or the tool has a name or an identifier |
| `bsm:StatedLicense` | the license expression names a license, or says `NONE` |
| `bsm:StatedHash` | the hash has a value |

| Constraint | Meaning |
| --- | --- |
| `bsm:licenseExpression true` | Each value is a valid SPDX license expression |
| `bsm:licensesWithin "MIT Apache-2.0"` | Each license of the expression is in the list |
| `bsm:purl true` | Each value is a valid Package URL |
| `bsm:cpe true` | Each value is a valid CPE name |
| `bsm:semver true` | Each value is a Semantic Versioning 2.0.0 version |

## Write a query

Use `sh:sparql` when a rule needs more than one element. The query returns one row for each result. `$this` is the selected element, and `?value` is the value that the report shows.

- Write full IRIs in the query. The prefixes of the Turtle file do not apply in it.
- For each relationship, the check adds a direct link from `from` to each `to`. Its name is `urn:bomsmith:rel:` and the relationship type. For example, `$this <urn:bomsmith:rel:dependsOn> ?other` finds the dependencies of a package.
- The functions are `STR`, `IRI`, `ISIRI`, `ISLITERAL`, `CONTAINS`, `STRSTARTS`, `STRAFTER`, `STRDT`, `REGEX` without flags, and `IF`. The host function `<urn:bomsmith:fn:set.contains>` takes the name of a set of the pack and a text.
- A pattern of `REGEX` is a text in quotes that starts with `^` and ends with `$`.
- Write a backslash of a regular expression as `\\\\`, because Turtle and SPARQL each read it once.

This rule finds a package that depends on itself.

```turtle
acme:SelfDependency a sh:NodeShape ;
  sh:targetClass software:Package ;
  sh:sparql [
    sh:message "the package depends on itself"@en ;
    sh:select "SELECT $this WHERE { $this <urn:bomsmith:rel:dependsOn> $this }" ] .
```

## Correct a mistake

| Message of `gen-rust` | Cause |
| --- | --- |
| `… is no class of SPDX 3.0.1`, `… is no property of SPDX 3.0.1` | The name has a typing mistake, or its prefix is of another profile |
| `the shape … does not exist` | The name of a shared shape or of a shape of the pack has a typing mistake |
| `unknown key sh:…` | The rule uses a part of SHACL that bomsmith does not have |
| `… selects no element` | The shape has no target, and no other shape uses it |
| `… not anchored at both ends` | A pattern has no `^` or no `$` |
| `no constraint in …` | The shape has a path or a message, and nothing that a value must satisfy |
| `… is no .ttl file`, `… is not in shapes/` | A file has another extension or is in another directory, so it would have no effect |
| `unknown function …` | The query uses a function that is not in the list above |

## Keep the pack

Keep the pack directory in a repository of your organization, and copy it into the clone of bomsmith before you build. When you update bomsmith, run `gen-rust` again. Do not commit the generated file `crates/bomsmith-check/src/generated.rs` to your pack.

The packs of the repository in `spec-sources/packs/` are larger examples. To change a rule of one of them, copy its directory, and give the copy another directory name, another `id`, and another prefix for its rules. `gen-rust` stops when two packs have a rule with the same IRI.
