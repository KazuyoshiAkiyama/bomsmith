# How merge combines SBOMs

[Japanese](ja/merging.md)

`bomsmith merge` makes one SPDX 3.0.1 SBOM from several. This document specifies which components it takes as the same, which value the output has when the inputs differ, and how it combines relationships. [Merge SBOMs](usage.md#merge-sboms) describes the command line, the policy file, and the report.

## Which components are the same

`merge` reads the inputs in the order of the command line, and adds each one to the result of the inputs before it. A component of the new input joins at most one component of that result.

### Order of the rules

The rules apply in this order. A component that a rule pairs is not available to the next rules.

| Rule | Equal in both inputs | Not equal |
| --- | --- | --- |
| 1 | Package URL and version | `pkg:npm/log@1.0` and `pkg:npm/log@2.0` |
| 2 | SPDX 3 IRI, name, and version. A version in only one input counts as equal. | One IRI with two versions. `merge` then exits with 2. |
| 3 | Hash and name | Only a weak hash is equal, such as MD5, MD4, or SHA-1 |
| 4 | Name, version, and supplier | One input has no supplier, or an unknown one |

Rule 1 compares the whole Package URL, with qualifiers such as `arch`. Two components with different qualifiers can still pair by a later rule. Rule 3 has one more condition for [files and snippets](#files-and-snippets).

In this example, both inputs have `openssl 3.0.11` with the same Package URL. The boxes with a thick line are the root elements. A dashed box is not in the document.

**Input 1**

![Input 1](assets/figures/merge-components-first.svg)

The first input has `shop 1.0`, which depends on `log 1.0` and `openssl 3.0.11`.

**Input 2**

![Input 2](assets/figures/merge-components-second.svg)

The second input has `admin 2.0`, which depends on `openssl 3.0.11` and `log 2.0`.

**Output**

![Output](assets/figures/merge-components-output.svg)

The output has `openssl 3.0.11` once, with the relationships of both inputs. `log 1.0` and `log 2.0` stay two components.

A name without a version is not enough. `merge` can therefore write one component twice when an input says little about it.

### Several packages in one input

An input can have one package several times, for example once for each place where it is installed. Each of these components joins one component of the other input. `merge` does not join the components of one input with each other.

### Files and snippets

Two packages can contain the same file, such as `./LICENSE`, and state different copyright texts for it. `merge` therefore joins two files by hash and name only when a component that contains them is the same in both inputs. The relationships `contains` and `hasDistributionArtifact` state what contains a file. An input can leave out these relationships. `merge` then joins two equal files when each input has only one that is not paired yet.

All files in this table have the name `./LICENSE` and the same SHA-256.

| File in input 1 | File in input 2 | Output |
| --- | --- | --- |
| In `a 1` | In `a 1` | One file |
| In `a 1` | In `b 1` | Two files |
| In `a 1` | In no component | One file |
| In `a 1`, and another one in `b 1` | In no component | Three files |
| In no component | In no component | One file |

When an input has one package several times, `merge` can pair two copies that contain different files. Equal files in the other copies then stay apart, and the report lists only the packages.

A snippet needs the same file in `software_snippetFromFile`. Two files with one SPDX 3 IRI pair by rule 2, without this condition.

A file can still be in the output twice, for example when the inputs have only its SHA-1. `repeatedFiles` in the report lists the files with one name and one hash in one component. When one of these files is in no component, one entry with the component `null` counts all of them.

### Order of the inputs

Name the inputs from the oldest to the newest: `OLD NEW...`. `merge` expects each input to be newer than the ones before it. The order has these effects:

- It can change which components pair.
- When two inputs have the same value, the output has it in the form of the older input.
- `use = "first"` in a policy means the older input, and `use = "last"` the newer one.

`merge` does not check the order. Where a rule on this page names the newer SBOM, the dates in the SBOMs decide, also when the order says something else. The order decides when the dates do not. For SBOMs of the same age, such as those of two tools, put the one that says the most about its components first.

## How values combine

A joined component has the values of both inputs. For a field that can have several values, such as a hash, the output has all of them except an unknown value beside a known one. For a field that can have only one, `merge` compares the two values.

### Unknown values

An unknown value says that the author of the SBOM does not state the value. `merge` treats `NOASSERTION`, the element `NoAssertionElement`, and the value `noAssertion` of a field such as `ai_autonomyType` as unknown. `NONE` and `NoneElement` are known values, because they say that there is none.

### Cases of a field with one value

| Input 1 | Input 2 | Output |
| --- | --- | --- |
| A value | No value, or an unknown value | The value |
| A value | The same value | The value |
| A value | The same value with more details | The value with more details |
| A value | Another value | A disagreement. Without a policy, the command writes no output and exits with 1. |

SPDX 3 states a license in a relationship that has its own author and date. When input 1 has the license `NOASSERTION` and input 2 has a license, the output has the relationship of input 2, so the license keeps its author. `merge` removes the relationship of input 1, and the annotations and relationships about it. In the report, `leftOut` then has `annotation of a relationship` or `relationship of a relationship`.

### One value in two notations

Some tools write one value in different ways, or only one of them adds details. `merge` does not count these differences as a disagreement when a rule has paired the components:

| Field | Input 1 | Input 2 | Output |
| --- | --- | --- | --- |
| `purl`, qualifiers | `pkg:deb/debian/a@1` | `pkg:deb/debian/a@1?arch=amd64` | Input 2 |
| `purl`, epoch | `pkg:deb/debian/a@1:2.5` | `pkg:deb/debian/a@2.5?epoch=1` | Input 1 |
| `purl`, distribution | `distro=debian-12` | `distro=12` | Input 1 |
| `cyclonedx.licenses`, details | `{"id": "MIT"}` | `{"id": "MIT", "url": "https://opensource.org/licenses/MIT"}` | Input 2 |
| `cyclonedx.licenses`, order | `GPL-2.0-only`, `MIT` | `MIT`, `GPL-2.0-only` | Input 1 |
| `supplier` | `Example` | `Organization: Example (info@example.org)` | Input 2 |

Two license lists that each have a field that the other one lacks are a disagreement. A `resolve` entry for the field can choose another value.

### Checksums of a distribution file

A package can have a distribution file, such as `a-1.tgz`, in a relationship `hasDistributionArtifact`. The conversion of SPDX 2.3 makes one from `packageFileName` and the checksums of the package. When two inputs have a file with the same name for one package, but other checksums, `merge` takes the file of the newer SBOM and prints a `warning:` line.

The date is `created` in the creation information of the file. For SPDX 2.3, this is `created` of the document. It says when the SBOM was made, and not when the file was built, so check each warning.

| Input 1 | Input 2 | Output |
| --- | --- | --- |
| `a-1.tgz`, SHA-256 `1111...`, created 2026-01-01 | `a-1.tgz`, SHA-256 `2222...`, created 2026-03-01 | The file of input 2, and a warning |
| `a-1.tgz`, SHA-256 `1111...`, created 2026-03-01 | `a-1.tgz`, SHA-256 `2222...`, created 2026-01-01 | The file of input 1, and a warning |
| `a-1.tgz`, SHA-256 `1111...`, created 2026-01-01 | `a-1.tgz`, SHA-256 `2222...`, created 2026-01-01 | The file of input 2, and a warning that the order decided |
| `a-1.tgz`, SHA-256 `1111...` | `a-1.whl`, SHA-256 `2222...` | Both files |

With more than two inputs, the newest SBOM that has a file decides. When two dates are equal, the later input on the command line counts as the newer one. When one of the dates is absent or not valid, only the order decides.

`merge` compares only checksums of the same algorithm. When two files have no algorithm in common, both stay. One input can also have several files with one name for a package. These are not compared with each other.

The older file leaves the output together with its other checksums, licenses, snippets, and annotations, because they describe other content. It stays when another relationship refers to it, such as one from a second package. `replaced` in the report lists the checksums and dates of both files, and `decidedBy` is `created` or `order`. A `resolve` entry for `hashes` decides before the date does.

This rule does not apply to checksums of the package itself. When these differ, `merge` reports a disagreement on `hashes`.

### Support levels and AI values

The support level of a component changes over time. The newer SBOM therefore also decides, with a `warning:` line, when two inputs have different values in these fields:

| Field of SPDX 3 | What `merge` compares | Name in a policy |
| --- | --- | --- |
| `supportLevel` | The values, such as `support` and `endOfSupport` | `supportLevel` |
| `ai_metric` | The values of one key, such as `accuracy` | `metric` |
| `ai_hyperparameter` | The values of one key, such as `learningRate` | `hyperparameter` |

The date is `created` in the creation information of the component. When the dates are equal, or one is absent, the later input on the command line decides. An input can have several values itself, such as `support` and `deployed`. The output then has exactly the values of the newest input that has the field. `noAssertion` in `supportLevel` counts as no value when another input has a support level.

## How relationships combine

The output has the relationships of all inputs. The ends of a relationship move to the joined components. When two inputs have a relationship with the same content, the output has it once.

Two elements of one relationship can become one component. For example, input 2 says that its `c 1` is a descendant of the `c 1` in input 1, and both have the same Package URL. The output then does not have this relationship. A `warning:` line names it, and `joinedEnds` in the report lists it.

Other targets of the relationship stay. An annotation on a relationship that leaves the output leaves it too, and `leftOut` has `annotation of a relationship`. A relationship that goes from an element to itself in an input stays too.

### Licenses

A component can have several relationships of the type `hasDeclaredLicense` or `hasConcludedLicense`. When both inputs have the same licenses, `merge` looks for the partner of each relationship by these rules, in this order.

1. The relationship with the same IRI
2. The relationship with the same content
3. A relationship with the same license, first one whose other content does not disagree

The order of the relationships in the inputs therefore does not matter. When input 2 states a license more often than input 1, the output has the additional relationship too, unless an equal one exists. Two relationships that pair by rule 3 and have different comments are a disagreement.

### Dependencies

Two tools can state different dependencies for one component. `merge` keeps every dependency and removes the statements that contradict it. This applies to relationships of the type `dependsOn` without a start or end time.

| Input 1 | Input 2 | Output |
| --- | --- | --- |
| No dependencies (`NoneElement`) | `b` | `b` |
| `b` and `c`, `completeness` is `complete` | `b` and `d` | `b` and `c`, `completeness` is `noAssertion`, and `d` |
| `b` and `c`, `completeness` is `complete` | `b` | `b` and `c`, `completeness` is `complete` |
| `b` and `c` | `b` and `d` | `b` and `c` in one relationship, and `d` in another one |
| `b`, `scope` is `test` | `b`, `scope` is `build` | Both relationships |
| No dependencies, `scope` is `runtime` | `b`, `scope` is `test` | Both relationships |

A statement without a scope can contradict a statement with any scope. A repeated dependency stays in a relationship that has more content, such as a comment, or that another element refers to. When `merge` removes a statement of no dependencies, its comment and the annotations and relationships about it go with it.

In this example, the first input says that `httpretty 0.2.0` has no dependencies. `NoneElement` is the element that SPDX 3 uses for this statement.

**Input 1**

![Input 1](assets/figures/merge-dependencies-first.svg)

The first input says that `httpretty 0.2.0` has no dependencies.

**Input 2**

![Input 2](assets/figures/merge-dependencies-second.svg)

The second input says that `httpretty 0.2.0` depends on `x/tools 0.53.0`.

**Output**

![Output](assets/figures/merge-dependencies-output.svg)

The output has the dependency, and not the statement that there is none.

`merge` cannot know which input is right. It keeps the dependency, because a dependency that is missing can hide a vulnerability. An `info:` line counts the components and names up to three, and `dependencies` in the report lists all of them. The rule also corrects a single input that contradicts itself. The value of `statement` is `none` or `complete`, for the statement that the output does not have.

### Builds

A `build_Build` element of SPDX 3 connects the inputs of a build with its outputs. Some tools write only the type of the build, so the builds of two products can look equal. `merge` therefore joins two builds only in these cases:

- Both have the same IRI.
- All their properties except the creation information are equal, and so are all the targets of their `hasInput` and `hasOutput` relationships. At least one target must be known.

All builds in this table have the same `build_buildType` and different IRIs.

| Build in input 1 | Build in input 2 | Output |
| --- | --- | --- |
| `source-a` to `product-a` | `source-a` to `product-a` | One build |
| `source-a` to `product-a` | `source-b` to `product-b` | Two builds |
| `source-a` to `product-a` | `source-a` and `source-b` to `product-a` | Two builds |
| No inputs and no outputs | No inputs and no outputs | Two builds |

Two targets are equal when `merge` has joined them, or when they have one IRI. An SBOM can refer to a target in another file. Name the file with the target before the file with the build, so that `merge` can compare the target.

## What an input says about itself

The output has one new `software_Sbom`, and bomsmith is its creator. It replaces the `software_Sbom` elements that the document of an input has as its roots. An input can have statements about itself as a whole, such as "every license in this document is checked". They are not true of an output that has more content. `merge` therefore keeps such a statement on the new document or its `software_Sbom` only when every input SBOM makes it.

Every other statement moves to an annotation on the new `software_Sbom`. bomsmith writes one for each input, with the name, the identifier, and the date of the input. Each line has one statement, with all its properties as JSON. This is the annotation for an SBOM of the type `source` with a review:

```text
The input "shop" (https://example.org/shop#doc, created 2026-01-01T00:00:00Z) states this about itself, and not about the merged document:
- annotation: {"annotationType":"review","creationInfo":{"created":"2026-01-02T00:00:00Z","createdBy":"Ann"},"spdxId":"https://example.org/shop#note","statement":"Every license in this document is checked","subject":"the input"}
- sbomType: "source"
```

| Statement of an input | On the output when every input SBOM makes it |
| --- | --- |
| `software_sbomType`, each type on its own | Yes |
| `externalIdentifier` and `externalRef` of the document or the `software_Sbom` | Yes |
| `comment`, `description`, and `summary` of the document or the `software_Sbom`, and `name` of the `software_Sbom` | Yes |
| An annotation on the document or the `software_Sbom` | Yes, when author, date, and text are equal |
| A relationship from or to the document or the `software_Sbom`, except `describes` and `contains` | Yes |
| The comment of the creation information | No, always in the annotation |

An annotation on a quoted statement, and a relationship from or only to it, move to the annotation too. When another relationship also refers to a quoted statement, it loses this reference, and `leftOut` in the report has `reference to a quoted statement`. A `software_Sbom` that is not a root of its document stays as it is, because it describes only a part of the input.

A VEX document among the inputs does not count as an input SBOM here. When all inputs are VEX documents, this section does not apply. CycloneDX has no annotation on a whole SBOM, so a conversion of the output to CycloneDX reports the annotation as a loss. SPDX 2.3 keeps it.

## How to read the result

`merge` prints what needs attention before the counts.

### Lines of the output

| Line | Meaning | Exit code |
| --- | --- | --- |
| `! openssl 3.0.11: supplier: ...` | A disagreement that no policy entry decides | 1 |
| `warning: a 1: hashes: a-1.tgz sha256:2222... of 2026-03-01T00:00:00Z replaces ...` | Two inputs have other checksums for one distribution file, or other values of a field that changes over time. The output has those of the newer SBOM. `replaced` in the report lists both. | 0 |
| `warning: a 1: supportLevel: endOfSupport replaces support, because the dates do not decide and its input is the later one (new.json)` | The same, but the dates are equal, or one is absent. The output has the value of the later input. Check that the inputs are in the order `OLD NEW...`. | 0 |
| `warning: c 1: descendantOf: the output does not have this relationship, because its two ends are now one component` | `merge` joined the two components of a relationship. [How relationships combine](#how-relationships-combine) has an example. | 0 |
| `warning: only a VEX document has ...` | A VEX document has a statement about a component that no SBOM has | 0 |
| `info: shop.json: an annotation has its statements about itself that not every input makes: sbomType` | [What an input says about itself](#what-an-input-says-about-itself) describes the annotation. `inAnnotation` in the report lists the statements. | 0 |
| `info: 2 names and versions are on several components: ...` | The output can have one component twice. `repeated` in the report lists them. | 0 |
| `info: 2 files are in the output more than once: ./LICENSE in a 1 (2), ...` | [Files and snippets](#files-and-snippets) gives the reasons. `repeatedFiles` in the report lists them. | 0 |
| `info: 2 vulnerabilities are in the output more than once: CVE-2026-0001 (2), ...` | The inputs describe one vulnerability differently, for example with another text. `repeatedVulnerabilities` in the report lists them. | 0 |
| `info: 2 components have a statement of no dependencies and also dependencies: ...` | The output has the dependencies | 0 |
| `info: 2 components have a complete list of dependencies that lacks another stated one: ...` | The list is no longer marked as complete | 0 |
| `...: https://e.org/1#a is another element in an input before it` | One IRI names two elements. Change the namespace of one input. | 2 |

### Example with real SBOMs

This example merges two SBOMs of GitHub CLI 2.96.0, one of cdxgen and one of Syft, with a policy in which the first input decides. cdxgen says for 43 Go modules that they have no dependencies, and Syft has dependencies for them. The output has the dependencies of Syft for all 43 modules.
