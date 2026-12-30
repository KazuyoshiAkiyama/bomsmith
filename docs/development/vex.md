# The `vex` commands

This document has the arguments and the rules of the commands under `bomsmith vex`. Section 9.1 of [spec.md](spec.md) has the requirements, the files [spdx3-openvex.md](mapping/spdx3-openvex.md) and [spdx3-csaf.md](mapping/spdx3-csaf.md) have the mappings, and B78 of [open-questions.md](open-questions.md) has the decisions. Version 0.1.0 has none of these commands.

## Commands

```sh
bomsmith vex validate CONTEXT INPUT REPORT [--sarif FILE]
bomsmith vex to-spdx3 CONTEXT INPUT OUTPUT REPORT
bomsmith vex extract CONTEXT SBOM REPORT [--openvex FILE] [--csaf FILE [CSAF OPTIONS]] [--sbom FILE]
bomsmith vex merge CONTEXT OUTPUT REPORT --to (openvex|csaf|spdx3) [--policy FILE] [CSAF OPTIONS] INPUT INPUT...
bomsmith vex diff CONTEXT OLD NEW REPORT
bomsmith vex drift CONTEXT VEX SBOM REPORT [--approved SBOM] [--detected FILE]... [--policy FILE] [--sarif FILE]
```

The exit codes are those of the other commands: 0 for success, 1 for a finding that stops a build, and 2 for an error. "CSAF OPTIONS" are the options of section 1 of the CSAF mapping, with `--previous`.

## The format of an input

| Content | Format |
| --- | --- |
| `@context` starts with `https://openvex.dev/ns`, and `statements` is an array | OpenVEX |
| `document` has a `category` and a `csaf_version` | CSAF |
| `bomFormat` is `CycloneDX` | CycloneDX |
| `@context` is the one of SPDX 3 | SPDX 3 |

A file that fits none of the rows, or more than one, is an error.

A CSAF document whose `category` is not `csaf_vex`, such as `csaf_security_advisory`, has no statements for bomsmith. The command warns with the category, says that it ignores the file, and goes on with the other files.

## Claims

A claim is what one author says about one vulnerability in one product. It has the identifiers of the vulnerability, the product, an optional part of the product, the status, the reason, the texts, the author, and the time. `merge`, `diff`, and `drift` read the claims from the SPDX 3 graph, so they do not depend on the format of the input.

- **Product.** Two products are the same by the rules of B70, which `bomsmith merge` uses too.
- **Vulnerability.** Two vulnerabilities are the same by the rules of B77, which `bomsmith merge` uses too. The CVE identifier decides, and an alias decides only for a vulnerability without one.
- **Time.** The time of a claim is `security_modifiedTime`, or else `security_publishedTime`, or else the time of the document.
- **Withdrawn.** A claim with `security_withdrawnTime` does not count.

## Reading CSAF
[mapping/spdx3-csaf.md](mapping/spdx3-csaf.md) has the mapping. These points are details of the implementation.

- `bomsmith:csaf:relationship` on the part has the whole entry of `relationships` as JSON, so a writer has its category, its name, and both products.
- A relationship whose product is a relationship itself is an error, because SPDX 3 has no place for a part of a part.
- A second entry of `vulnerabilities` with the same name gets the suffix `-<n>` in its IRI, where `n` is its place in the file. The suffix is added again when that IRI is taken too.
- For a branch below a branch of the same category, the product has the inner name, and `bomsmith:csaf:branch:<category>` has the outer one.
- The reader reports a CVSS field that the vector does not have, the date of an impact threat when a later one is for the same product, and a score that names no product.
- A product id is local to its document. `bomsmith merge` and `vex merge` therefore use the first id of a component and do not call a different id a conflict. The kept relationships of every input stay.
- When an ignored document leaves no statement to read, the command writes nothing and exits with 2.

## Writing CSAF
Both writers share `source.rs`, which reads the graph and records what the output lacks. `csaf/request.rs` has the values of the options, `csaf/tree.rs` the products, and `csaf/write.rs` the rest. The library returns the absent values as questions. `bomsmith/src/csaf_request.rs` asks them or lists them, and checks the output against the schema.

The mapping leaves these points open, and the implementation decides them.

- A claim that another one replaces is a loss. Statements that still contradict each other are an error.
- A product gets the id that it had in CSAF, or the next free `CSAFPID-<number>`. Elements that `merge` treats as one component are one product, and each of their former ids stands for it. The report lists the ids that are no longer in the output.
- A kept remediation is written again when its line is still in the action statement of a product. The other lines become remediations of their own.
- Product groups are written as the products in them.
- The kept product ids count only in a graph of one CSAF document. After a merge, one id can mean two products. A kept threat is then a loss, and so is each kept remediation with a field that the action statement does not have, such as `url`.
- A graph of a CSAF document has that document as its previous version, unless `--previous` names another one.
- After a version with a dot, such as `1.2.3`, the next one is `2.0.0`.
- A CVSS rating that only the extension of a CycloneDX vulnerability has is a loss.

## `vex extract`

The VEX statements go to the files of `--openvex` and `--csaf`. At least one of the two is required.

`--sbom` writes the SBOM without its security elements. These are the vulnerabilities, every assessment, such as VEX, CVSS, EPSS, and SSVC, and the relationships that name a vulnerability. The `security` profile goes away with them. An external reference of a package, such as the address of its security advisories, is a fact about the package and stays.

OpenVEX has no place for a CVSS score, and neither format has one for EPSS or SSVC. Such a value is then in no output, so the report counts and lists it. The input file is never changed.

## `vex merge`

The output has only the claim that counts for each vulnerability and product. The report lists every claim that lost, with the reason.

1. When claims of one author disagree, the newest one counts. When their times are equal, the policy decides.
2. When claims of several authors disagree, the policy decides. Without an entry that fits, the command fails and lists the claims.

```toml
authors = ["security@example.com", "Upstream *"]

[[exception]]
vulnerability = "CVE-2026-0001"
product = "pkg:npm/a@1.0"
author = "Upstream *"
reason = "The upstream project tested this version"
```

The first author in `authors` wins over the ones after it. An `exception` wins over `authors` and needs a `reason`. A `*` at the end stands for any rest.

`bomsmith merge` stays another command, because its inputs are SBOMs. For a document that `vex to-spdx3` made, it changes in the following way.

- The document has no `software_Sbom`, so its profiles do not count for the profiles of the merged SBOM. Otherwise the merged SBOM would conform only to `core`.
- A product that no other input has becomes a component of the merged SBOM, with a warning that names it. Its `CreationInfo` still says that it comes from a VEX document.

## `vex diff`

`vex diff` lists the claims that were added and removed, and the claims whose status, reason, texts, or action changed. It only counts claims in which nothing but a time or a version changed.

## `vex drift`

| Finding | Meaning | Needs | Severity |
| --- | --- | --- | --- |
| `version-changed` | The SBOM has the product only in another version. | | Violation |
| `fixed-but-detected` | The claim is `fixed`, but a scanner still finds the vulnerability in this version. | `--detected` | Violation |
| `basis-changed` | The claim is `not_affected`, but the product, the part, or one of their dependencies changed after the approval. | `--approved` | Violation |
| `conflict` | Two claims disagree, and the policy does not decide. | | Violation |
| `product-gone` | The SBOM does not have the product. | | Warning |
| `undecided` | A scanner finds a vulnerability without a claim. | `--detected` | Warning |

A claim about a Package URL without a version is for every version, so `version-changed` does not apply to it. Of the qualifiers of a Package URL, only `arch`, `classifier`, `os`, `platform`, and `type` tell two packages apart, and `epoch` is a part of the version. Others, such as `distro` and `tag`, change with an update or with the tool. When an option is absent, the report names the checks that did not run.

`basis-changed` follows the relationships from the product, and from the part, to every dependency in the approved SBOM and in the SBOM of today. A dependency that was added or removed, or that has another version or hash, is a change. It follows only these relationships: `contains`, `dependsOn`, `hasDynamicLink`, `hasStaticLink`, `hasOptionalComponent`, `hasOptionalDependency`, `hasPrerequisite`, and `hasProvidedDependency`. Tools, tests, and documentation do not count.

There is one finding for each claim, and it lists the changes. A part that the SBOM no longer has is a change too. Files count only when both SBOMs have files.

`--detected` reads CycloneDX, SPDX 3, OpenVEX, and CSAF. Trivy writes the first two with `--scanners vuln`, and Trowl writes OpenVEX. Of the statements of one author about one product, the newest counts. A CycloneDX scan can name a component of the SBOM with a BOM-Link. A vulnerability for which the scan names no component is `undecided`. When a claim names an IRI that the VEX document does not describe, the SBOM of today or the approved one tells which component it is.

## Not decided

A CSAF document of another category is ignored, so a command can end up with no statement at all. The maintainer has to decide what the command does then. `vex to-spdx3` with one such file is the plain case.

Some questions about `vex merge` are open. The code has the first option of each until the maintainer decides.

| Case | What the code does | Another option |
| --- | --- | --- |
| Several authors agree on the status, and only one claim can be in the output | The newest claim counts, with its justification and text. The report lists the others. | The claim of the author that the policy prefers counts. |
| One author has two claims with the same time and different statuses. A policy entry chooses only between authors. | The command fails and lists the claims. | A policy key chooses an input. |
| One author has two claims with the same time and the same status, but different reasons | The claim of the last input counts, and the report lists the other. | The command fails, as for different statuses. |
| One input has a statement, and another input has the same statement with `security_withdrawnTime` | The statement without that time counts, and the report lists the withdrawn one. | The withdrawal removes the statement with the same IRI from every input. |
| The times of two OpenVEX statements differ only in the fraction of a second | The mapping normalizes a time to the second, so the times are equal. | An extension property keeps the fraction, which changes the mapping. |
| Ignoring the CSAF documents of another category leaves no statement | The command writes nothing and exits with 2. | The command writes an output without statements and exits with 0. |
| CSAF lists one product in `known_affected` and `recommended` | The mapping reads `recommended` as `fixed`, so the statements contradict each other. | `recommended` is not a status, and the report lists it. |
| A document that `vex to-spdx3` made from CSAF is written as CSAF again without `--previous` | It is the next version of that CSAF document. | It is a new document, and the command asks for every value. |
| Two CSAF inputs have tracking identifiers that give the same file name, so their elements have the same IRIs | `vex merge` fails. | The namespace of a CSAF input also has a hash of its tracking identifier. |
| A CSAF input of `vex merge --to csaf` has CVSS scores | The output has only statements, and the report lists the scores. | The output keeps the scores of the products in it. |
