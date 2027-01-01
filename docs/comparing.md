# How diff and drift compare SBOMs

[Japanese](ja/comparing.md)

`bomsmith diff` lists the differences between two SBOMs, and `bomsmith drift` fails when a difference is not approved. Both use the same comparison. This document specifies what they compare, how they find the same component in both SBOMs, and how a policy decides. [Compare two SBOMs](usage.md#compare-two-sboms) and [Fail on a change that is not approved](usage.md#fail-on-a-change-that-is-not-approved) describe the command lines and the files.

## What a difference is

A difference is a component or a relationship that only one SBOM has, or a compared field with another value.

### Kinds of differences

In this example, `app` depends on `left-pad` and `openssl` in the old SBOM. The new SBOM has a newer `openssl`, and `zlib` in place of `left-pad`. A dashed box is not in the new SBOM, and the box with the thick line is the root element.

**`OLD`**

![OLD](assets/figures/compare-diff-old.svg)

The old SBOM has `left-pad` 1.3.0 and `openssl` 3.0.1.

**`NEW`**

![NEW](assets/figures/compare-diff-new.svg)

The new SBOM has `openssl` 3.0.2 and `zlib` 1.3.1.

**`diff`**

![diff](assets/figures/compare-diff-result.svg)

`diff` lists one removed, one changed, and one added component. It also counts one added and one removed relationship.

### Compared fields

A component is a package, a file, or a snippet. bomsmith compares these fields:

- name, version, Package URLs, supplier, and hashes
- the file name of a package, which SPDX 2.3 has in `packageFileName`
- declared and concluded license
- class, such as `Package` or `AIPackage`

For a custom license, bomsmith compares the text and not the identifier. When the input gives such a license a name and no identifier, the output shows this name in quotation marks. For a supplier, it compares the name and not the email address. A blank text and `NOASSERTION` count as no value. New identifiers, a new order, and a new creation time are no difference. bomsmith does not compare other fields, such as the download location, the originator, the CycloneDX `group`, and the line range of a snippet.

### Compared relationships

bomsmith also compares each relationship by its two ends, its type, and its scope, such as `dependsOn (test)`. When components have the same values in every compared field, bomsmith does not say which of them a relationship belongs to.

## Which components are the same

`diff` can only tell a changed component from a removed and an added one when it finds the same component in both SBOMs.

### Order of the rules

bomsmith uses the first of these that finds one counterpart:

1. The same values in every compared field
2. The same Package URL with its version
3. The same SPDX 3 IRI, name, and version. A conversion makes the IRI from the identifiers of the input
4. The same hash, except weak ones such as MD5 and the hash of an empty file
5. The same name, version, and supplier
6. The same SPDX 3 IRI and name
7. The same Package URL without its version
8. The same name

Two components are never the same when their Package URLs name different packages, or when one is a package and the other a file. A CPE is no evidence, because one CPE can stand for several packages.

### Examples of the rules

| Old component | New component | Result |
| --- | --- | --- |
| `a` 1.0, `pkg:npm/a@1.0` | `a` 2.0, `pkg:npm/a@2.0` | One changed component, by rule 7 |
| `a` 1.0, `pkg:npm/a@1.0` | `a` 1.0, `pkg:pypi/a@1.0` | One removed and one added component |
| `a` 1.0 without a Package URL | `a` 2.0 without a Package URL | One changed component, by rule 8 |
| `a` 3.0 and `a` 4.0 | `a` 4.1 and `a` 5.0 | One ambiguous group, because rule 8 finds several counterparts |
| `a` 3.0 and `a` 4.0 | `a` 4.0 and `a` 5.0 | `a` 4.0 is the same by rule 1, and `a` 3.0 becomes `a` 5.0 |

## Two formats or two tools

When the formats differ, a value that only one file has may be a value that the other format or tool does not write. The report counts such values under `notCompared` and does not show them as changes. It does the same with a type of relationship that only one file has. Two tools can also describe the same software in different ways, so compare SBOMs of one tool when you can.

## How drift decides

`drift` takes each difference that `diff` finds and looks for a policy entry that fits it. A difference without an entry is a violation, and one violation makes `drift` exit with 1.

### Effect of a policy

This example uses the two SBOMs of the first figure. A red box is a violation. The first policy has one entry:

```toml
[[allow]]
change = "changed"
name = "openssl"
update = "patch"
reason = "Patch updates"
```

The second policy has this entry and two more:

```toml
[[allow]]
change = "removed"
name = "left-pad"
reason = "Ticket 1234"

[[allow]]
change = "added"
name = "zlib"
reason = "Ticket 1234"
```

**No policy**

![No policy](assets/figures/compare-drift-none.svg)

Each difference is a violation, and `drift` exits with 1.

**One entry**

![One entry](assets/figures/compare-drift-patch.svg)

The entry allows the update from 3.0.1 to 3.0.2. The removed and the added component stay violations, and `drift` exits with 1.

**Three entries**

![Three entries](assets/figures/compare-drift-all.svg)

Every difference has an entry, and `drift` exits with 0.

The relationships of `left-pad` and `zlib` give no violation of their own, because these components are removed and added.

### What an entry allows

| Entry | Change | Result |
| --- | --- | --- |
| `update = "patch"` | 1.2.3 to 1.2.4 | Allowed |
| `update = "patch"` | 1.2.3 to 1.3.0 | Violation |
| `update = "minor"` | 1.2.3 to 1.3.0 | Allowed |
| `update = "patch"` | 1.2.3 to 1.2.4-beta | Violation |
| `update = "patch"` | 1.2.4 to 1.2.3 | Violation |
| `fields = ["version", "purl"]` | The version and the license change | Violation for the license |

An entry for a component does not allow that another package takes its place.
