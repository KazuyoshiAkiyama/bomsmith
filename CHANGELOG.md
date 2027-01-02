# Changelog

[Japanese](CHANGELOG.ja.md)

This file lists the changes in each version of bomsmith that a user can notice.

## Unreleased

### Added

- `check` has the packs `blackduck`, `mend`, `gitlab`, `checkmarx`, and `snyk`. They find the components that the product skips according to its public documentation.
- `convert` has the option `--repeat-purl` for SPDX 3.0.1 output. It writes each `software_packageUrl` also as an `externalIdentifier`.
- `convert spdx3-to-cdx` has the option `--assume-library`. It writes the type `library` instead of `application` for a package that has a Package URL and no purpose.
- `convert spdx3-to-cdx` reports no loss for an `externalIdentifier` that only repeats the `software_packageUrl` of its package.
- A rule pack can call `purl.type`, which gives the type of a Package URL in lowercase.

### Changed

- `convert spdx3` writes a `dependsOn` relationship with a scope as `DEPENDS_ON`, from the package to its dependency. Before, it wrote the reversed type of the scope, such as `RUNTIME_DEPENDENCY_OF`. The scope is now a loss, so `--fail-on-loss` exits with 3, and `restore` gives it back. The option `--keep-dependency-scope` writes the type of the scope. Without the option, a dependency with a scope on `NONE` or `NOASSERTION` is no longer left out.
- The conversion to SPDX 2.3 names what the document describes only with `DESCRIBES` relationships. Before, the JSON output used `documentDescribes`, which SPDX 2.3.1 deprecates. An SPDX 2.3 document with only `DESCRIBES` relationships now comes back without an added field. For a document that has `documentDescribes`, each member is a loss (`relationship-source`), and `restore` gives the field back.
- A conversion keeps the type of an SPDX 2.3 external reference that SPDX 3 does not name, such as `BlackDuck-Component`. The type is in the comment of the `externalRef`, and the conversion to SPDX 2.3 reads it there. Before, the type became `other`. A comment of one word on an `externalRef` of the type `other` now also becomes the type in SPDX 2.3.
- `convert spdx3-to-cdx` also writes the identifiers of Black Duck as the properties that Black Duck reads according to its documentation.
- Use `restore` with the version of bomsmith that wrote the loss list. A loss list of 0.2.1 or earlier does not have `documentDescribes`, so this version cannot give the field back from it. `givesInputBack` is then `false`.
- `restore` prints a `warning:` line when a value of an edited output does not come back, such as `supportLevel` toward SPDX 2.3. `lostEdits` in the report lists these values. Before, such an edit disappeared without a message.
- `restore` no longer gives back a member of `hasFiles` when you removed the file or its relationship from the output.
- `merge` joins each component of one input with one of another input when both have the same Package URL and version, also when an input has the package several times. Before, such components stayed apart. Different values on them are a disagreement.
- When `merge` joins two components and one Package URL only has more qualifiers, such as `distro`, the output has this one. Before, this was a disagreement.
- `merge` no longer reports two notations of one value as a disagreement: an epoch in the version or in `epoch`, `distro` with or without the name of the distribution, and CycloneDX `licenses` in another order. When only one input has more details of a license or a supplier, the output has these details.
- The conversion of CycloneDX to SPDX 3 reads the email in `publisher` and `supplier.name`, such as `Ann <ann@example.org>`, as an external identifier of the supplier. Before, it stayed in the name.
- `merge` treats `NoAssertionElement` and the value `noAssertion` as unknown, like `NOASSERTION`. A known value of another input replaces them. Before, this was a disagreement. Two unknown suppliers no longer make two components one.
- `merge` compares several license relationships of one component by their content. Before, it compared them by position, so the same licenses in another order were a disagreement.
- `merge` leaves out a relationship whose two ends become one component, prints a `warning:` line, and lists it in `joinedEnds` of the report. Before, the output had a relationship from the component to itself.
- `merge` removes an annotation on a relationship that it left out, also when the annotation is in another input. Before, the annotation referred to an element that the output did not have.
- `merge` joins two components with one SPDX 3 IRI and one name when only one input has the version. Before, it exited with 2.
- `merge` prints an `info:` line when several components of the output have one name and version. `repeated` in the report lists them.
- `merge` no longer joins two files with one name and one hash when different components contain them, and no longer joins two snippets of different files. Before, `./LICENSE` of two packages became one file, and the copyright text of one package also applied to the other.
- `merge` prints an `info:` line when the output has a file or a vulnerability more than once. `repeatedFiles` and `repeatedVulnerabilities` in the report list them.
- `merge` no longer writes that a component has no dependencies when another input has some. A complete list that lacks a dependency of another input is no longer marked as complete. An `info:` line counts these components, and `dependencies` in the report lists them. Before, the output had both statements.
- `merge` writes each `dependsOn` target of a component once for each scope. Before, two relationships could have the same target.
- `merge` joins two builds with different IRIs only when their inputs and outputs are equal too. Before, builds of different products became one when they had the same type and parameters, and the output stated that each product came from the sources of both.
- When only a later input has a license for a component, `merge` keeps the author and the date of this license. Before, the output stated it in the name of the author of the earlier input, which had `NOASSERTION`.
- The conversion between SPDX 2.3 and SPDX 3 corrects the direction of two relationship types. `A DYNAMIC_LINK B` is now `A hasDynamicLink B`, and `A FILE_MODIFIED B` is now `B modifiedBy A`. Before, both had the opposite direction, as in an earlier version of the SPDX migration table. SPDX 3 files that an earlier version of bomsmith converted from SPDX 2.3 keep the wrong direction, so convert the SPDX 2.3 files again.
- When two inputs of `merge` have other checksums for one distribution file of a package, such as `packageFileName` of SPDX 2.3, the output has the file of the newer SBOM, and a `warning:` line names both. `replaced` in the report lists them. With equal or absent dates, the later input on the command line decides. Before, the output had both files without a message.
- The newer SBOM also decides in `merge` when two inputs have different values of `supportLevel`, or of one key in `ai_metric` or `ai_hyperparameter`. Before, the output had both values without a message. `noAssertion` in `supportLevel` gives way to another value.
- `diff` and `drift` read `packageFileName` of SPDX 2.3 and its checksums as values of the package, with the name `fileName`. An update of such a package is one change. Before, the file was a second component.
- `diff`, `drift`, and `merge` show a license without an identifier by its name in the input, such as `"BSD-like"`. Before, they showed an identifier that bomsmith had made, such as `LicenseRef-bomsmith-7dcd871a75fd34d2`.
- `slice` treats every relationship type of SPDX 3.0.1 as [a table](docs/slicing.md#what-slice-does-with-each-type) specifies:
  - It selects documents, examples, and evidence, but not what they contain.
  - It follows `testedOn`, `hasHost`, and, between elements that are not builds, `ancestorOf` and `descendantOf` only when `--type` names them.
  - It goes from a build to its child builds. Before, it went from the child to the parent.
  - It goes from a distributed file, such as an RPM, to the package in it.
  - It keeps a statement with `NoneElement` or `NoAssertionElement` with every option, and does not go through these elements. Before, `--drop-references` removed it.
  - With `--scope`, a type such as `hasTest` or `usesTool` no longer counts as `runtime` when the input has no scope.
- `merge` no longer writes what only some inputs say about themselves as a whole, such as `software_sbomType` or a review of the document, as a statement about the merged SBOM. An annotation on the new `software_Sbom` has it, with the name and the date of the input. This annotation also has the comments of the input documents, which the output did not keep before.
- The usage of `merge` names its inputs `OLD NEW...`. `merge` expects them from the oldest to the newest.
- The report of `slice` has `relationshipsLeftOut`, the number of relationships of the selected components that are not in the output, by type. `componentsRead` and `componentsWritten` now count packages, files, snippets, and builds separately.
- `slice` takes the snippets of a file together with the file.
- `slice --scope runtime` goes through a build to the inputs with the purpose `install` or `archive`, such as the packages of a Yocto image. Before, it stopped at the image.
- `slice --scope` reads the marks of CycloneDX components. With `--scope runtime`, it leaves out components with `scope: excluded` and development dependencies of npm.
- `slice` prints an `info:` line when the input does not state the parts of a named component, when an input of a build has no purpose, or when a component in the output depends on one with a development mark. The report has `rootsWithoutParts`, `componentsNotReached`, `buildInputsWithoutPurpose`, and `developmentInUse`.

### Fixed

- The output of `slice` could name a component that uses the selected ones, when a relationship such as `other` led to another file, or when a relationship was about another relationship. In one case, the output was not valid SPDX 3.
- `slice` no longer attaches an annotation of the input document to the new document, repeats an `ExternalMap`, or calls an output with every component a part. With `--up`, the root of an SBOM of the class `Bom` stays the root.
- After `slice` and `convert spdx3-to-cdx`, each `affects` of a vulnerability names a component that the file has.
- `bomsmith --help` and `bomsmith --version` print to standard output and exit with 0. In 0.2.0, they printed the usage to standard error and exited with 2.
- When you remove or change a relationship with a scope in an SPDX 2.3 output, `restore` no longer brings the old one back or writes the others twice.

## Version 0.2.1

### Security

- `serde_json` is updated from 1.0.154 to 1.0.157. The update fixes RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659.

## Version 0.2.0

### Added

- `bomsmith vex` handles VEX documents in OpenVEX 0.2, CSAF 2.0, and SPDX 3.0.1. The [usage guide](/docs/usage.md#read-a-vex-document) describes its commands:
  - `vex validate` checks a document against the official JSON Schema of its format.
  - `vex to-spdx3` converts an OpenVEX or CSAF document to SPDX 3.0.1.
  - `vex extract` writes the VEX statements of an SBOM as OpenVEX or CSAF. It can also write the SBOM without its security elements.
  - `vex merge` makes one document of several, and a policy decides between authors who disagree.
  - `vex diff` lists the claims that differ between two documents.
  - `vex drift` compares claims with the SBOM of today and the results of scanners, and fails on a violation.
- The policy of `merge` accepts the field `vexStatus`, which chooses the input whose VEX statements the output has.

### Changed

- `slice` reads only SPDX 3.0.1. For SPDX 2.3 or CycloneDX, run `bomsmith convert` first and slice its output.
- `merge` stops when two inputs give one vulnerability different VEX statuses in the same product. In 0.1.0, the output had both statuses and no warning. To choose an input, set `vexStatus` in the policy. An entry with the field `*` also decides VEX statuses.
- `merge` exits with 2 when two inputs use one IRI for VEX statements of different authors. In 0.1.0, the output had only one of the two statements and no warning.
- `merge` accepts a document that has only VEX statements. Its statements join the components of the SBOMs, and a warning names each component that no SBOM has.
- The report of `merge` has the new list `onlyInVex`. In `leftOut`, `annotation of a license` is now `annotation of a relationship`.
- `slice` refuses a `--namespace` that is not an IRI.

### Fixed

- `slice` could turn a VEX statement about a part of a product into a statement about the whole product. It now keeps the identifier of the part. With `--drop-references`, it leaves the statement out and counts it in the report.
- `slice` could write the name of a component that is not in the output, in the `tools` of a vulnerability.
- `merge` could write a relationship to a license relationship that the policy had removed, so the output was not valid.

## Version 0.1.0

The first release. The [release notes](https://github.com/KazuyoshiAkiyama/bomsmith/releases/tag/v0.1.0) describe it.
