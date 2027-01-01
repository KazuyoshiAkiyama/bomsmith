# How slice selects components

[Japanese](ja/slicing.md)

`bomsmith slice` selects components by following the relationships of an SPDX 3.0.1 SBOM from the components that you name with `--root`. This page specifies which relationships it follows, in which direction, and where it stops. The command line and the output are in [Take a part of an SBOM](usage.md#take-a-part-of-an-sbom).

## How slice follows relationships

These rules apply with every option. `--up` reverses the direction. `--type`, `--scope`, and `--depth` limit which relationships are followed.

### Order of the steps

1. `slice` finds the components that match `--root`. They are always in the output.
2. From each of them, it follows every relationship that the options allow, and it selects the components at the other end.
3. It repeats step 2 from the components that it selected, until no new component is found. With `--depth N`, it stops after `N` relationships.
4. It adds the data about the selected components, such as their licenses, creators, annotations, and VEX statements, and the file of a selected snippet. It follows no relationship from what it adds here.

A component that several paths reach is in the output once. `slice` visits each component once, so it also ends when the relationships form a cycle.

### What slice does with each type

A relationship of SPDX 3 goes from the element in `from` to the elements in `to`. Which end is the part depends on the type. `slice` goes from the whole to the part, and `--up` goes from the part to the whole. This table has every relationship type of SPDX 3.0.1.

| What `slice` does | Types |
| --- | --- |
| Selects `to` and continues from it | `contains`, `dependsOn`, `expandsTo`, `hasAddedFile`, `hasDataFile`, `hasDynamicLink`, `hasInput`, `hasOptionalComponent`, `hasOptionalDependency`, `hasPrerequisite`, `hasProvidedDependency`, `hasStaticLink`, `hasTest`, `hasTestCase`, `patchedBy`, `trainedOn`, `usesTool` |
| Selects `from` and continues from it | `copiedTo`, `generates`, `hasOutput`, `packagedBy` |
| Selects `to` and stops there | `hasDependencyManifest`, `hasDocumentation`, `hasEvidence`, `hasExample`, `hasMetadata`, `hasRequirement`, `hasSpecification` |
| From `from`, selects `to` and stops there. From `to`, selects `from` and continues. | `hasDistributionArtifact` |
| Follows it only when `--type` names it | `hasHost`, `testedOn` |
| Depends on the elements, see below | `ancestorOf`, `descendantOf` |
| Does not follow it | `affects`, `amendedBy`, `availableFrom`, `configures`, `coordinatedBy`, `delegatedTo`, `describes`, `doesNotAffect`, `exploitCreatedBy`, `fixedBy`, `fixedIn`, `foundBy`, `hasAssessmentFor`, `hasAssociatedVulnerability`, `hasConcludedLicense`, `hasDeclaredLicense`, `hasDeletedFile`, `hasVariant`, `invokedBy`, `modifiedBy`, `other`, `publishedBy`, `reportedBy`, `republishedBy`, `serializedInArtifact`, `underInvestigationFor` |

- `hasOutput` goes from a build to its product. `slice` therefore goes from the product to the build, and from there along `hasInput` to the inputs of the build.
- A document, an example, or evidence tells something about a component. What it contains is not a part of the component, so `slice` stops there.
- `hasDistributionArtifact` names the file that a package comes in, such as an RPM. When you name the file with `--root`, you get the package and its parts. When you name the package, you get the file, but not the other packages in it.
- `testedOn` and `hasHost` lead to another product, such as the system on which a test or a build ran.
- Between builds, `ancestorOf` goes from a build to its child builds. `slice` selects the child builds of a build, and not the parent of a child. Between other elements, both types lead to another version of a product, so `slice` follows them only when `--type` names them. It then goes from the descendant to the ancestor.

With `--type`, `slice` follows only the named types. A type that it does not follow is an error.

`NoneElement` and `NoAssertionElement` are not components. They state that there is nothing, or that the author does not know. `slice` does not go through them, and it keeps the statement with every option.

## What the scope option changes

`--scope` limits the output to the phases that you name, such as what a product needs to run.

### Scopes

The scope of a relationship says in which phase the relationship applies, such as the build or the tests of a product. It is `build`, `design`, `development`, `other`, `runtime`, or `test`. The scope belongs to the relationship and not to the component, so one component can be a `test` dependency of one product and a `runtime` dependency of another.

Without `--scope`, `slice` follows relationships of every scope. With `--scope`, it reads the scope as follows.

| Scope of the relationship | `--scope runtime` | `--scope runtime --scope test` |
| --- | --- | --- |
| `runtime` | Followed | Followed |
| `test` | Not followed | Followed |
| `build` | Followed only [through a build](#builds) | Followed only [through a build](#builds) |
| `design`, `development`, `other` | Not followed | Not followed |
| No scope | Followed, except for the types in the next table | Followed, except for the types in the next table |

`slice` follows a relationship without a scope because the input does not say that it applies to another phase. Most SBOMs in SPDX 2.3 and CycloneDX have such dependencies only. The name of some types already tells the phase. Without a scope, `slice` reads them as follows. SPDX 3 does not define this, so a scope in the input always comes first.

| Type without a scope | Read as |
| --- | --- |
| `hasTest`, `hasTestCase`, `testedOn` | `test` |
| `generates`, `hasHost`, `hasInput`, `hasOutput` | `build` |
| `usesTool` | Every scope except `runtime` |

### Builds

In an SBOM of a build system such as Yocto, an image and its packages are often connected only through builds. Both `hasInput` and `hasOutput` of a build have the scope `build`, because they say what happened during the build. The packages that the build installs into the image are nevertheless there at runtime.

With `--scope runtime`, `slice` therefore looks at the `software_primaryPurpose` of each input that a relationship with the scope `build` gives to a build.

| Purpose of the input | What `slice` does |
| --- | --- |
| `install` or `archive` | Selects the input and the build |
| Another purpose, such as `source` or `patch` | Does not select the input |
| No purpose | Does not select the input, and counts it in an `info:` line |

When a build has no input with the purpose `install` or `archive`, `slice` does not select the build. With `--scope runtime --scope build`, it follows every input, as it does without `--scope`.

In this example, the image is built from an archive, and the archive from a package that is built from source. A blue box is selected, a dashed box is not, and the box with the thick line is the one in `--root`. The second line of a box is its purpose, or `Build` for a build. The scope of each relationship is in parentheses.

**`--root image`**

![--root image](assets/figures/slice-build-all.svg)

Without `--scope`, `slice` follows every relationship and selects all eight elements.

**`--root image --scope runtime`**

![--root image --scope runtime](assets/figures/slice-build-runtime.svg)

With `--scope runtime`, `slice` goes through `make-image` and `make-rootfs`. It leaves out `make-tool`, because its only input is a source.

**`--root lib --up --scope runtime`**

![--root lib --up --scope runtime](assets/figures/slice-build-up.svg)

With `--up`, `slice` goes against the direction of the parts, from `lib` to `image`, through the same builds.

SPDX 3 does not define that an input with the purpose `install` or `archive` is inside the product. This is a rule of bomsmith. When a tool writes the purpose `archive` for source archives, the output also has them.

### Marks on a component

CycloneDX has no scope on a dependency. It has marks on the component instead, and `bomsmith convert cdx` keeps them. With `--scope`, `slice` reads these marks.

| Mark in CycloneDX | With `--scope runtime` |
| --- | --- |
| Property `cdx:npm:package:development` with the value `true` | Not selected. `--scope development` selects it. |
| `scope` is `excluded`, without the property above | Not selected. Any scope other than `runtime` selects it. |
| `scope` is `required` or `optional`, or there is no mark | Selected |

In this example, `app` depends on four components, and `linter` depends on `lint-rules`. The second line of a box is the mark.

**`--root app`**

![--root app](assets/figures/slice-marks-all.svg)

Without `--scope`, `slice` does not read the marks and selects every component.

**`--root app --scope runtime`**

![--root app --scope runtime](assets/figures/slice-marks-runtime.svg)

With `--scope runtime`, `slice` leaves out `linter` and `test-kit`. It does not reach `lint-rules`, which has no mark.

**`--root app --scope runtime --scope test`**

![--root app --scope runtime --scope test](assets/figures/slice-marks-test.svg)

With `--scope test` in addition, `slice` selects `test-kit`, but not `linter`, which has the mark of a development dependency.

`slice` does not go on from a component that it does not select, so the dependencies of a development tool are left out with it, unless another path reaches them. A component that you name with `--root` is selected whatever its marks are.

A mark and a dependency can contradict each other. A generator can mark a component as a development dependency although a component of the product depends on it. `slice` follows the mark, and names the component in an `info:` line.

## How to read the result

The output can be smaller than you expect, because an SBOM does not always state every relationship.

### Where slice stops

`slice` prints an `info:` line on standard output when it may have stopped earlier than you expect. These lines do not change the exit code. The report has the same information for a program.

| Reason | Text of the line | Member of the report |
| --- | --- | --- |
| A named component has no relationship to a part or a dependency, or only to `NoAssertionElement`. Types at which `slice` stops, such as `hasDocumentation`, do not count. | `the input does not state the parts or dependencies of …` | `rootsWithoutParts`, `componentsNotReached` |
| An input of a build has no purpose | `--scope runtime left out inputs of builds that have no primary purpose: …` | `buildInputsWithoutPurpose` |
| A component has the development mark, and a selected component that is not a root of the input depends on it | `--scope left out components that have the mark of a development dependency, but that a component in the output depends on: …` | `developmentInUse` |

In SPDX 3, a relationship can have a `startTime` and an `endTime`. `slice` does not read them, so it also follows a relationship that has ended.

`componentsNotReached` is the number of components that no root element of the input reaches, whatever the options are. `slice` does not add such a component to the output, because the input does not say which product it belongs to.

For the first reason, make the SBOM with a generator or a format that states the dependencies. For the second and the third, run `slice` without `--scope` and compare the two outputs, for example with [`bomsmith diff`](usage.md#compare-two-sboms).

`slice` also stops at a component that is not in the input. When `slice` followed the relationship to it, the output keeps its identifier, and `--drop-references` removes it.

### What the output leaves out

The output never names a component that uses the selected ones, because the customer of one product must not learn about another. `slice` therefore leaves out a relationship when the component at its other end is not in the output, except for a part that an option cut off. Some of these relationships can still tell you something, such as a VEX statement about the selected library inside another product. The report counts them by type in `relationshipsLeftOut`.

This example is the report for `app`, selected with `--root`. It has a configuration file, and two products contain it.

```json
"relationshipsLeftOut": { "configures": 1, "contains": 2 }
```

The snippets of a file are parts of it, although no relationship says so. They stay with the file, except where `slice` stops at the file, such as at a file of documentation. A statement about the whole input, such as an annotation of its document, does not apply to a part. `leftOut` then has `annotation of the document`. Kinds of CycloneDX data that name components with a `bom-ref`, such as `cyclonedx.compositions`, are also there.

`componentsRead` and `componentsWritten` count packages, files, snippets, and builds separately. When the output has every component that the input names, also those of other files, the new document has no comment that it is a part of a larger SBOM.

### A slice of a merged SBOM

[`merge`](merging.md) joins a component that several inputs have, and the joined component has the relationships of every input. A slice of the output therefore also has the parts, the creators, and the VEX statements that only another input states for a shared component. For example, input 1 states that `shop` depends on `openssl`, and input 2 states that `openssl` depends on `zlib`. A slice of `shop` from the merged SBOM has `zlib`, and a slice of input 1 does not.

To get only what one input states, use `slice` on this input before you merge.

### Examples with real SBOMs

The table has the number of packages in the output of `slice` for the root element of each SBOM. For the images of Yocto, the root is the `ext4` file system.

| SBOM | Packages in the input | Without `--scope` | `--scope runtime` |
| --- | --- | --- | --- |
| Yocto 5.3.4, `core-image-minimal` | 144 | 144 | 40 |
| Yocto 5.3.4, `core-image-full-cmdline` | 696 | 696 | 454 |
| axios 1.23.0, CycloneDX of npm 11.21.3 | 682 | 682 | 26 |
| axios 1.23.0, CycloneDX of cdxgen 12.9.5 | 1,020 | 1,005 | 148 |
| Container image `alpine` 3.23, CycloneDX of Syft 1.58.0 | 18 | 1 | 1 |

- In the images of Yocto, the 40 and 454 packages are 39 and 453 installed packages and one archive, the root file system. The others are mostly source archives.
- npm marks 656 packages of axios as development dependencies. The 26 packages are axios and its 25 dependencies at runtime.
- cdxgen does not mark every development dependency of axios. The `info:` line says that 68 packages have the mark although a selected package depends on them. It names three, and the report names all of them.
- Syft does not write that the image contains its packages. `slice` says so in an `info:` line. The SPDX 2.3 output of Syft has these relationships.
