# Usage

[Japanese](ja/usage.md)

bomsmith converts, checks, and compares SBOMs, and prepares them for a release. This page describes its commands in the order of these tasks. The [command examples](https://kazuyoshiakiyama.github.io/bomsmith/command-examples/) show the commands from `diff` to `verify` with real files. Each command reads files and writes files. Warnings and errors go to standard error. `convert spdx3`, `restore`, `validate`, `check`, `diff`, `drift`, `merge`, `slice`, `notice`, `sign`, and `verify` print a summary on standard output.

`CONTEXT` is the JSON-LD context file of SPDX 3.0.1. The repository has it as `spec-sources/spdx-context.jsonld`, and SPDX publishes it at <https://spdx.org/rdf/3.0.1/spdx-context.jsonld>. bomsmith does not use the network, so every command takes the file as an argument.

`bomsmith --help` prints the usage of each command, and `bomsmith --version` prints the version. Both print to standard output and exit with 0.

## Convert SBOMs

A conversion writes an SBOM in another format. It can also save what the other format cannot hold, so that you can restore the input.

### Convert an SBOM

```sh
bomsmith convert FORMAT CONTEXT INPUT OUTPUT REPORT
```

| `FORMAT` | Input | Output |
| --- | --- | --- |
| `json` | SPDX 2.3 JSON | SPDX 3.0.1 JSON-LD |
| `tv` | SPDX 2.3 tag-value | SPDX 3.0.1 JSON-LD |
| `cdx` | CycloneDX 1.6 JSON | SPDX 3.0.1 JSON-LD |
| `spdx3` | SPDX 3.0.1 JSON-LD | SPDX 2.3 JSON |
| `spdx3-to-cdx` | SPDX 3.0.1 JSON-LD | CycloneDX 1.6 JSON |

`REPORT` is a JSON file with the losses, which are the values that `OUTPUT` does not hold. To convert between SPDX 2.3 and CycloneDX, convert to SPDX 3.0.1 first.

| Option | Effect |
| --- | --- |
| `--loss-list FILE` | Writes the lost values to `FILE`, so that `bomsmith restore` can give the input back. The conversion then takes longer. |
| `--fail-on-loss` | Exits with 3 when the output alone does not give a value of the input back. This is the case when `summary.total` of the [loss list](loss-list.md) is not 0, and it can differ from the number of losses in `REPORT`. The output is still written. |
| `--tv FILE` | With `spdx3`, also writes the document as tag-value. When tag-value cannot hold the document, the command removes an existing `FILE` and exits with 1. |
| `--repeat-purl` | With `json`, `tv`, and `cdx`, also writes each `software_packageUrl` as an `externalIdentifier` of the type `packageUrl`. Use it for a tool that reads a Package URL only there, such as Black Duck according to its documentation. |
| `--assume-library` | With `spdx3-to-cdx`, writes the type `library` for a package that has a `software_packageUrl` and no purpose. Without the option, the type is `application`. In `metadata.component`, a package without a purpose is always an `application`. Use the option for a tool that skips each `application`, such as Mend and GitLab according to their documentation. |
| `--keep-dependency-scope` | With `spdx3`, writes a `dependsOn` relationship that has a `scope` with the SPDX 2.3 type of that scope, such as `log RUNTIME_DEPENDENCY_OF app`. Without the option, the output has `app DEPENDS_ON log`, and the scope is a loss. A reader of that output cannot tell a development dependency from a runtime dependency. The documentation of Checkmarx and Mend names `DEPENDS_ON` and no type with a scope. |
| `--nt FILE` | With `json`, `tv`, and `cdx`, also writes the output as N-Triples. |
| `--verify` | With every format except `spdx3-to-cdx`, reads the output again and compares it with the converted document. |

A CycloneDX input with no `metadata.timestamp` gets the time of the run as `created`. The environment variable [`SOURCE_DATE_EPOCH`](https://reproducible-builds.org/specs/source-date-epoch/) gives another time, in seconds since 1970, so that a build can give the same output again.

### Restore the input

```sh
bomsmith restore CONTEXT OUTPUT LOSSES RESTORED REPORT
```

`OUTPUT` and `LOSSES` are the output and the loss list of a conversion. `RESTORED` gets the input again, and `REPORT` says whether it has the content of the input. For tag-value input, `RESTORED` is the same document in SPDX 2.3 JSON.

You can edit `OUTPUT` before you restore it. Your change then takes precedence over the loss list, and `REPORT` lists each lost value that no longer fits. It also lists each of your changes that `RESTORED` does not have. [Loss list and restoration](loss-list.md) gives the exact guarantee.

After a conversion in two steps, restore the last step first. [How convert and restore keep values](converting.md) shows with an example where each value goes.

## Validate and check SBOMs

`validate` tests whether a file follows the specification of its format. `check` tests whether its content meets a standard.

### Validate an SBOM

```sh
bomsmith validate FORMAT CONTEXT INPUT REPORT [--sarif FILE]
```

`validate` tells whether a document follows the specification of its format. It uses the official rules, which are built into the program.

| `FORMAT` | Input | Rules |
| --- | --- | --- |
| `json` | SPDX 2.3 JSON | The JSON Schema of SPDX 2.3.1, and then the rules `core` for SPDX 2.3 |
| `tv` | SPDX 2.3 tag-value | The same rules, on the JSON form of the document |
| `cdx` | CycloneDX 1.6 JSON | The JSON Schema of CycloneDX 1.6, and then the rules `core` for CycloneDX |
| `spdx3` | SPDX 3.0.1 JSON-LD | The JSON Schema of SPDX 3.0.1, and then the rule packs `spdx-3.0.1` and `core` of `bomsmith check` |

SPDX 2.3.1 corrects errors of SPDX 2.3, and it does not change the format. A document that states another version, such as CycloneDX 1.5, gets a warning, and the rules of the table still apply to it.

The rules `core` of SPDX 2.3 find mistakes that a JSON Schema cannot find:

| Rule | A result means |
| --- | --- |
| `spdx2/duplicate-id` | Two elements, two extracted licenses, or two external documents have the same identifier. |
| `spdx2/undefined-reference` | A reference names an element or an external document that the document does not have. |
| `spdx2/license-expression` | A license is not a valid license expression, or its identifier is not on the SPDX License List. |
| `spdx2/undefined-license` | The document does not define a `LicenseRef-`, or does not declare its `DocumentRef-`. |
| `spdx2/package-url`, `spdx2/cpe` | A locator does not have the syntax of its type. |
| `spdx2/checksum-length` | A checksum does not have the length of its algorithm. This is a warning. |
| `spdx2/file-checksum` | A file has no SHA1 checksum. This is a warning. |

The rules `core` of CycloneDX are similar:

| Rule | A result means |
| --- | --- |
| `cyclonedx/duplicate-id` | Two parts of the document have the same `bom-ref`. |
| `cyclonedx/undefined-reference` | A reference names a `bom-ref` that the document does not have. This is a warning. |
| `cyclonedx/license-expression` | An `expression` is not a valid license expression. |
| `cyclonedx/package-url`, `cyclonedx/cpe` | A `purl` or a `cpe` does not have its syntax. |
| `cyclonedx/checksum-length` | A hash does not have the length of its algorithm. This is a warning. |

For `tv`, the report also has the set `tag-value`. It names each line that bomsmith cannot read, in the member `line`. A line that breaks the format is a violation. Another unread line gives a warning, such as the first of two `DocumentComment` lines. The other results have a JSON Pointer into the JSON form of the document and no line.

The command prints one line for each set of rules and exits with 1 when it finds a violation. `REPORT` has the same form as the report of `check`. A result has the rule, a JSON Pointer in `location`, its line and column, and a message:

```json
{
  "rule": "spdx-3.0.1.schema.json#/$defs/prop_Annotation_annotationType/enum",
  "severity": "violation",
  "component": "enum",
  "location": "/@graph/5/annotationType",
  "line": 87,
  "column": 25,
  "value": "nice",
  "message": "the value is not one of \"other\" or \"review\""
}
```

When an SPDX 3 object has a property that is not allowed, and the object or a part of it also has another violation, the report can name only the other violation. Validate again after you correct it.

### Check an SBOM against a standard

```sh
bomsmith check FORMAT CONTEXT INPUT REPORT [--pack ID]... [--sarif FILE]
```

`FORMAT` is `json`, `tv`, `cdx`, or `spdx3`, as for `validate`. For example, this command checks a CycloneDX document against the NTIA Minimum Elements:

```sh
bomsmith check cdx spec-sources/spdx-context.jsonld bom.cdx.json report.json --pack ntia
```

A rule pack is a set of SHACL rules. For `spdx3`, bomsmith applies `spdx-3.0.1` and `core` when you give no `--pack`. The other formats need `--pack`. The command prints one line for each pack and exits with 1 when a pack finds a violation. `REPORT` lists each violation with the element and the rule.

| Pack | Rules |
| --- | --- |
| `spdx-3.0.1` | The official SPDX 3.0.1 model |
| `core` | Checks that the model cannot express, such as the syntax of a license expression |
| `ntia` | The data fields of the NTIA Minimum Elements (2021) |
| `cisa` | The data fields of the CISA 2026 Minimum Elements |
| `cisa-vex` | The CISA Minimum Requirements for VEX (2023) |
| `bsi-tr-03183-2` | The required data fields of BSI TR-03183-2 2.1.0 |
| `blackduck` | The conditions of Black Duck SCA for an SBOM |
| `mend` | The conditions of Mend for an SBOM |
| `gitlab` | The conditions of the GitLab dependency list for an SBOM |
| `checkmarx` | The conditions of Checkmarx One SCA for an SBOM |
| `snyk` | The conditions of `snyk sbom test` for an SBOM |

The rules are for SPDX 3.0.1, so bomsmith first converts another format in memory. Each `focus` in the report is therefore the IRI of an element in the converted document. `location`, `line`, and `column` name the element in the input. They are absent when bomsmith cannot find the element, for example a component without a `bom-ref`, and for `tv`. `check` does not add the time of the run to a CycloneDX document without a timestamp, so the rules for the timestamp still find that it is absent.

In the packs for a standard, a blank text and `NOASSERTION` do not count as a value. `NONE` counts, because it says that there is none. Run `validate` first, because it finds the mistakes of the format, such as two packages with one identifier.

The packs for a standard are drafts, and a person who knows the standard has not reviewed them yet.

#### Find the components that a product skips

A commercial product can skip a component of a valid SBOM and show no message. To find such components before the import, apply the pack of the product:

```sh
bomsmith check json spec-sources/spdx-context.jsonld sbom.spdx.json report.json --pack mend
```

Each result in the report has one of these severities:

- A violation means that the product skips the component or does not identify it. For example, Checkmarx skips a component without a Package URL.
- A warning means that the result depends on a setting, the format, or the version of the product, or that the documentation does not state the result.

The packs state the conditions in the public documentation of each product on 2027-01-02. We did not test bomsmith with the products. The packs do not check these parts of an SBOM:

- The product itself, which is the only root of the SBOM. If the SBOM has several roots, the packs check each root.
- A CycloneDX component of the type `file`, and a CycloneDX service.
- The place of a CycloneDX component. GitLab skips a component inside another component, and the pack `gitlab` does not report it.
- The format, its version, and the size of the file.

Black Duck reads VEX only from SPDX 3.0. If your SBOM has another format, the VEX results of the pack `blackduck` apply to the output of `convert`.

To check the rules of your own organization, [write a rule pack](custom-packs.md).

## Compare, merge, and divide SBOMs

These commands read SPDX 2.3, SPDX 3.0.1, or CycloneDX, except `slice`, which reads SPDX 3.0.1.

### Compare two SBOMs

```sh
bomsmith diff CONTEXT OLD NEW REPORT
```

`OLD` and `NEW` can have different formats. bomsmith finds the format of each file itself. For example, this command compares two releases:

```sh
bomsmith diff spec-sources/spdx-context.jsonld app-1.0.spdx.json app-1.1.cdx.json diff.json
```

The command prints one line for each component that differs, and then the counts:

```text
- left-pad 1.3.0
+ zlib 1.3.1
~ openssl 3.0.1: version: 3.0.1 -> 3.0.2; concludedLicense: Apache-2.0 -> (none)
? lodash 3.0.0, lodash 4.0.0 -> lodash 4.1.0, lodash 5.0.0
components: added=1 removed=1 changed=1 ambiguous=1
relationships: added=1 removed=1
not compared: relationships=4
```

`-` is a removed component, `+` an added one, `~` a changed one, and `?` a group in which bomsmith cannot tell which component became which. The last line counts what bomsmith cannot compare, such as the relationships of such components. `REPORT` has the same content as JSON, and also the identifiers, the Package URLs, and each relationship. `diff` exits with 0 also when the SBOMs differ.

New identifiers, a new order, and a new creation time are no difference. [How diff and drift compare SBOMs](comparing.md) specifies the fields that bomsmith compares and how it finds the same component in both SBOMs, with figures. Two tools can describe the same software in different ways, so compare SBOMs of one tool when you can.

### Fail on a change that is not approved

```sh
bomsmith drift CONTEXT APPROVED CURRENT REPORT [--policy FILE] [--sarif FILE]
```

`drift` compares the SBOM that you approved with a new SBOM of the same software. It exits with 1 when it finds a change that the policy does not allow, so a build can stop there. bomsmith does not scan a system. Make the new SBOM with the tool that made the approved one.

Without `--policy`, each change that `diff` finds is a violation. `drift` does not see a change of a field that `diff` does not compare, such as the download location. A policy is a TOML file with one entry for each change that you allow:

```toml
[[allow]]
change = "changed"
purl = "pkg:deb/debian/*"
fields = ["version", "purl", "hashes"]
update = "patch"
reason = "Security updates of Debian"
expires = 2027-06-30

[[allow]]
change = "added"
name = "ca-certificates"
reason = "Ticket 1234"
```

A scanner can write the version of the operating system into each Package URL, such as `distro=debian-12.11`. After an update of the operating system, `drift` then reports packages that did not change. This entry allows a change of the Package URL, and a change of the version stays a violation:

```toml
[[allow]]
change = "changed"
purl = "pkg:deb/debian/*"
fields = ["purl"]
reason = "The Package URL has the version of Debian"
```

| Key | Meaning |
| --- | --- |
| `change` | `added`, `removed`, `changed`, `ambiguous`, `relationship-added`, or `relationship-removed`. Required. |
| `name`, `purl` | The component. One of them is required, and a component must fit both when both are there. A `*` at the end stands for any rest. A `purl` without a version fits every version. A `purl` without `?` does not fit a Package URL with `repository_url`, `download_url`, or `vcs_url`, because these name another source. A changed component must fit in the approved SBOM, and its new name and package must be the same or fit too. For `ambiguous`, every component of the group must fit. For a relationship, the component is the one that it starts from. |
| `reason` | Why the change is allowed. Required. |
| `fields` | Only for `changed`: the fields that may change, with the names of the report of `diff`. Without it, every field may change. |
| `update` | Only for `changed`: `patch` when the first two numbers of the version must stay the same, or `minor` for the first number. The version must become newer, and the version in each Package URL too. Only the numbers may differ, so `1.2.3` to `1.2.4-beta` does not fit. |
| `expires` | The last day of the entry, in UTC. After it, the change is a violation again. |

An unknown key or a wrong value is an error, so a typing mistake does not allow a change. `drift` uses the same rules as `diff` to find the same component. A relationship of an added or a removed component gives no violation of its own, unless both SBOMs have another component with the same values.

`REPORT` and the SARIF file have the same form as those of `check`. A warning names the fields and counts the relationships that bomsmith cannot compare, and an entry that fits no change appears as information. When `SOURCE_DATE_EPOCH` is set, `drift` uses its day instead of today.

### Merge SBOMs

```sh
bomsmith merge CONTEXT OUTPUT REPORT [--policy FILE] [--name NAME] [--namespace IRI] OLD NEW...
```

`merge` makes one SPDX 3.0.1 SBOM from two or more SBOMs, such as the SBOMs of the parts of a product. Name them from the oldest to the newest, because `merge` expects each input to be newer than the ones before it ([order of the inputs](merging.md#order-of-the-inputs)). The inputs can have different formats. The output has each component and relationship of the inputs. When `merge` finds a component in several inputs, it writes the component once, with the relationships of all inputs.

`merge` takes components of two inputs as the same when they have the same Package URL and version, or when one of three weaker rules pairs them. When the output has several components with one name and version, a line that starts with `info:` counts them, and `repeated` in the report lists them.

When one input says that a component has no dependencies and another input has some, the output has the dependencies, and an `info:` line reports it. [How merge combines SBOMs](merging.md) specifies the rules for components, values, and relationships, with figures.

When two inputs give one component different values for a field that can have only one, `merge` lists the disagreement, writes no output, and exits with 1. A field without a value, or with `NOASSERTION`, does not disagree. A policy is a TOML file that says which input decides:

```toml
[[resolve]]
field = "supplier"
name = "openssl*"
use = "last"
reason = "The SBOM of the vendor comes last"

[[resolve]]
field = "comment"
use = "first"
reason = "Only a note of the tool"
```

| Key | Meaning |
| --- | --- |
| `field` | The field, with the name that the report uses. `*` stands for every field. Required. |
| `use` | `first` for the value of the earlier input on the command line, which is the older one, or `last` for the later one. Required. |
| `reason` | Why this input decides. Required. |
| `name` | The name and the version of the component, such as `openssl 3.0.11`. A `*` at the end stands for any rest. The name in either input matches. Without `name`, the entry is for every component. |

Two VEX statements disagree when they give one vulnerability different statuses in the same product, such as `affects` and `doesNotAffect`. The field is `vexStatus`, and `name` can also be the identifier of the vulnerability, such as `CVE-2026-0001`. The output then has only the statements of the input that decides.

The first matching entry decides. The report lists every disagreement with both values, even when the policy decides it. A value that is not in the output is therefore still in the report.

The output has a new document and one new `software_Sbom` with the root elements of all inputs. bomsmith is the creator of both. Every other element keeps the creator and the time of its first input. `--name` sets the name of the new document, and `--namespace` sets the start of its identifiers. Without them, `merge` joins the names of the inputs and derives the identifiers from the input documents.

A statement of one input about itself, such as its comment or `software_sbomType`, moves to an annotation on the new `software_Sbom` ([What an input says about itself](merging.md#what-an-input-says-about-itself)). `leftOut` in the report names what the output does not keep, such as a profile that another input does not conform to.

The inputs become SPDX 3 before the merge. A warning names the kinds of SPDX 2.3 values that SPDX 3 does not have. When you merge CycloneDX SBOMs and convert the result back to CycloneDX, two services or vulnerabilities can have the same `bom-ref`. `validate cdx` reports this.

An input can also be a VEX document that `vex to-spdx3` made. Its statements then belong to the components of the SBOMs. When a statement is about a component that no SBOM has, the output gets this component too, and a warning names it.

When one IRI names different elements in two inputs, `merge` exits with 2. Change the namespace of one of the inputs.

### Take a part of an SBOM

```sh
bomsmith slice CONTEXT INPUT OUTPUT REPORT --root COMPONENT... [--up] [--depth N] [--type TYPE...]
  [--scope SCOPE...] [--drop-references] [--name NAME] [--namespace IRI]
```

`slice` writes an SPDX 3.0.1 SBOM of the components that you name with `--root` and of everything that they are made of or depend on. Use it to give a customer the part of an SBOM that concerns one product.

`INPUT` is an SPDX 3.0.1 file. For an SBOM in another format, slice the output of [`bomsmith convert`](#convert-an-sbom).

A `COMPONENT` is a name such as `openssl`, a name with a version such as `openssl 3.0.11`, a Package URL such as `pkg:deb/debian/openssl`, or the IRI of the element. A `*` at the end stands for any rest, and a Package URL without a version stands for every version. When several components match, `slice` takes all of them, and the report lists them in `roots`. When none matches, `slice` exits with 2.

| Option | Meaning |
| --- | --- |
| `--up` | Take the components that use the named ones, in place of their parts. |
| `--depth N` | Follow at most `N` relationships from a named component. |
| `--type TYPE` | Follow only relationships of this SPDX 3 type, such as `dependsOn`. |
| `--scope SCOPE` | Follow only relationships of this scope, such as `runtime`, and those without a scope. `--scope runtime` takes the components that the product needs to run. |
| `--drop-references` | Leave out the identifiers of the parts that are not in the output. |

`--root`, `--type`, and `--scope` can occur several times.

When `slice` may have stopped earlier than you expect, an `info:` line gives the reason. For example, an SBOM can list components without saying what they are a part of. [How slice selects components](slicing.md) specifies which relationships `slice` follows, how it reads scopes, builds, and the marks of CycloneDX, and where it stops.

The output has the creators, licenses, annotations, vulnerabilities, and VEX statements of the components that stay. It has no relationship that names a component that uses them. A VEX statement or another relationship can also name components that are not in the output. It then keeps only the components in the output, and its completeness is `incomplete`. A statement about a part of a product keeps the identifier of the part.

`--depth`, `--type`, `--scope`, and `--up` can leave out a part of a component that stays. The relationship then still has the identifier of the part, and an `ExternalMap` says that the element is not in this file. `--drop-references` removes these identifiers, and it leaves out a VEX statement about such a part, because the statement would otherwise be about the whole product. The report counts what it removed in `referencesDropped`.

`slice` does not change free text or the identifiers of the elements that stay, and an identifier can contain the name of a product. Read the output before you pass it on. The output also has the creators of the elements that stay, such as the organization that made the SBOM.

A file that `bomsmith convert cdx` wrote also has the CycloneDX data that SPDX 3 does not have. When something is left out, `slice` removes the part of this data that can name other components, such as the pedigree. `leftOut` in the report names the removed data.

The output has a new document with bomsmith as its creator, and its comment says that it is a part of a larger SBOM. `--name` and `--namespace` work as in `merge`.

## Release an SBOM

These commands write the files that go with a release, and check the signature of an SBOM.

### Write the third-party notices

```sh
bomsmith notice CONTEXT INPUT OUTPUT REPORT [--format (txt|csv|html|md)]... [--license-texts DIR]
  [--files] [--fail-on-missing]
```

`notice` writes the notices that a release needs to name the software of others. For each package, they have the name, the version, the license, the copyright text, and the attribution texts. They have each license text once.

`OUTPUT` is a name without an extension. The command writes the same notices in every format, and the format is the extension of the file. With `NOTICE` as `OUTPUT`, the files are `NOTICE.txt`, `NOTICE.csv`, `NOTICE.html`, and `NOTICE.md`. `--format` writes only the formats that you name.

`notice` uses the concluded license, or the declared license when there is no concluded one. It uses the license text in the SBOM when there is one. For licenses of the SPDX License List without a text in the SBOM, download [license-list-data](https://github.com/spdx/license-list-data) and give its directory `text` as `--license-texts`:

```sh
git clone --depth 1 --branch v3.29.0 https://github.com/spdx/license-list-data
bomsmith notice spdx-context.jsonld app.spdx.json NOTICE report.json --license-texts license-list-data/text
```

| Option | Meaning |
| --- | --- |
| `--format FORMAT` | Write only this format: `txt`, `csv`, `html`, or `md`, which is Markdown. Repeat the option for more formats. |
| `--license-texts DIR` | Read the license texts that the SBOM does not have from this directory. |
| `--files` | Also list each file and snippet, which can have a license and a copyright text of its own. |
| `--fail-on-missing` | Exit with 3 when something is missing. |

The CSV file has a comma as its separator. It has one row with the name of the document, one row for each component, and one row for each license text. The column `kind` is `document`, `component`, or `licenseText`, and `licenseTexts` of a component gives the `name` of each row with its texts. `count` is the number of equal components, and an empty cell is a value that the SBOM does not have. The file is UTF-8 with a byte order mark, so that Excel shows every character.

A cell that starts with `=`, `+`, `-`, or `@`, also in their full-width forms, gets a `'` in front, because a spreadsheet can run it as a formula. For example, the name `@angular/core` becomes `'@angular/core`, and `packageUrl` has the exact name. This protects you only when the program reads the comma as the separator. Excel holds at most 32,767 characters in a cell, so use another format to read a longer license text.

`notice` does not guess. `missing` in the report lists the packages without a license or a copyright text, and the licenses without a text. Most scanners write no copyright texts, so this list is often long. Take the missing texts from the source of the package, and add them to the SBOM.

A license that is not written as a license expression, such as `Not MIT licensed`, does not say which texts it needs. `missing` lists it as a whole.

The notices list every package of the SBOM, including the packages that you need only for the build. Use [`slice`](#take-a-part-of-an-sbom) with `--scope runtime` first when the release has fewer packages, and give its output to `notice`. The notices are not legal advice, and they do not show that you meet the obligations of a license.

### Sign an SBOM

```sh
bomsmith sign INPUT SIGNATURE --key FILE
bomsmith verify INPUT SIGNATURE --key FILE
```

`sign` writes a signature of the file `INPUT` into the new file `SIGNATURE`. It does not change `INPUT`, which can have any format. `verify` checks that the signature was made with the private key that belongs to the public key, and that nobody changed the file. It exits with 0 when both are true. Otherwise, it exits with 1.

`--key` names the key file. `sign` needs a private P-256 key in PKCS #8 PEM without a password, and `verify` needs the public key. You can make them with OpenSSL:

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out sbom.key
openssl pkey -in sbom.key -pubout -out sbom.pub
bomsmith sign app.spdx.json app.spdx.json.sigstore.json --key sbom.key
bomsmith verify app.spdx.json app.spdx.json.sigstore.json --key sbom.pub
```

Keep the private key secret. To use a key with a password, let OpenSSL read it. The key is then never on the disk without its password:

```sh
openssl pkey -in locked.key | bomsmith sign app.spdx.json app.spdx.json.sigstore.json --key /dev/stdin
```

Send the public key to the recipients through a different channel than the SBOM. If all three files travel together, somebody can replace the SBOM, the signature, and the key at once.

The signature covers the exact bytes of the file. After a conversion, a merge, a slice, or a change of white space, sign the new file again. The signature has no time, and bomsmith does not check whether a key was revoked.

The signature file is a [Sigstore bundle](https://docs.sigstore.dev/about/bundle/), so a recipient can also check it with [cosign](https://github.com/sigstore/cosign) 3:

```sh
cosign verify-blob-attestation --key sbom.pub --bundle app.spdx.json.sigstore.json \
  --type urn:bomsmith:signature:v1 --rekor-threshold=0 app.spdx.json
```

`--rekor-threshold=0` is necessary because bomsmith works offline and does not write to the public log of Sigstore.

## Work with VEX documents

The `vex` commands keep the VEX statements of a product in files of their own. [How the vex commands decide about claims](vex.md) specifies with figures how `vex merge` chooses a claim and when `vex drift` reports one.

### Read a VEX document

A VEX document says for a product whether a vulnerability affects it. bomsmith reads [OpenVEX](https://github.com/openvex/spec) 0.2 and [CSAF](https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html) 2.0. Of CSAF, it reads the documents of the category `csaf_vex`. It ignores a CSAF document of another category and prints a warning that names the category.

```sh
bomsmith vex validate CONTEXT INPUT REPORT [--sarif FILE]
bomsmith vex to-spdx3 CONTEXT INPUT OUTPUT REPORT
```

`vex validate` checks `INPUT` against the official JSON Schema of its format and nothing else. It finds the format from the content, which can be OpenVEX 0.2, CSAF 2.0, CycloneDX 1.6, or SPDX 3.0.1. `REPORT` has the same form as the report of `validate`. For CSAF, `REPORT` also states that the tests of section 6 of the CSAF specification did not run.

`vex to-spdx3` writes the statements of an OpenVEX or CSAF document as an SPDX 3.0.1 document. For OpenVEX, a package in the output has the name and the version of the Package URL in the statement. For CSAF, it has those of the `product_name` and `product_version` branches, or else those of the Package URL. The output is not an SBOM, and it states this in the following ways:

- It has no `software_Sbom`, its only profile is `security`, and the comment of the `SpdxDocument` states that the document is not an SBOM.
- The external reference of the `SpdxDocument` has the `@id` of the OpenVEX document. For CSAF, it has the `url` of the reference with the category `self`.
- `createdBy` of a statement is the author of the OpenVEX document or the publisher of the CSAF document, and the comment of its `CreationInfo` names the document. The statement keeps both when you merge it into an SBOM.

`REPORT` has two lists. `losses` has the values that are not in the output, such as a field that OpenVEX does not define. `warnings` has the values that the output has in another form, such as a hash algorithm that SPDX 3 does not have. A statement without a product, a vulnerability, or a known status is an error. So is `affected` without an `action_statement`, and `not_affected` without a `justification` or an `impact_statement`, because OpenVEX and SPDX 3 require them.

The same is true for CSAF. A product in `known_affected` needs an entry in `remediations`, and a product in `known_not_affected` needs one in `flags` or a threat of the category `impact`. A product that names a part of a part is an error, because SPDX 3 has no place for it. The output also has the CVSS 2 and CVSS 3 scores.

To convert the VEX statements of a CycloneDX document, use `bomsmith convert cdx`.

### Take the VEX statements out of an SBOM

```sh
bomsmith vex extract CONTEXT SBOM REPORT [--openvex FILE] [--csaf FILE [CSAF OPTIONS]] [--sbom FILE]
```

`vex extract` writes the VEX statements of an SBOM as an OpenVEX 0.2 document to the file of `--openvex`, as a CSAF 2.0 document to the file of `--csaf`, or both. [Write CSAF](#write-csaf) describes the CSAF OPTIONS. `SBOM` can have each format that `merge` reads, and it can also be a document of `vex to-spdx3`. An SBOM without a VEX statement is an error.

`--sbom FILE` also writes the SBOM as SPDX 3.0.1 without its security elements. These are the vulnerabilities, all assessments, such as VEX, CVSS, EPSS, and SSVC, and the relationships that name a vulnerability. The external references of a package stay, such as the address of its security advisories. When the roots of the input are only VEX statements, as in a document of `vex to-spdx3`, no SBOM is left, and `--sbom` is an error.

`openvex.losses` in `REPORT` lists what the OpenVEX document does not have. Examples are a CVSS score, an annotation about a vulnerability, a statement that its author withdrew, and a vulnerability that no VEX statement is about. `openvex.warnings` lists each product without a Package URL, because a scanner cannot match it. `removed` counts the elements that the SBOM of `--sbom` no longer has.

OpenVEX has one author for the whole document. When the statements of the SBOM have several authors, `author` names all of them, and a warning says so.

### Merge VEX documents

```sh
bomsmith vex merge CONTEXT OUTPUT REPORT --to (openvex|csaf|spdx3) [--policy FILE] [CSAF OPTIONS] INPUT INPUT...
```

`vex merge` makes one VEX document of several. An input can be OpenVEX, CSAF, or an SBOM with VEX statements in SPDX 3 or CycloneDX. `--to` chooses the format of the output. The output has only the VEX statements and the products that they name, with one claim for each vulnerability and product. The following rules choose the claim, in this order.

1. When claims of one author disagree, the newest one counts.
2. When claims of several authors have different statuses, the policy decides.
3. When the claims that are left have the same status, the newest one counts.

A statement that one input withdraws with `security_withdrawnTime` does not count in any input. The inputs must have the same IRI for it.

With `--to csaf`, the output also has the CVSS 2 and CVSS 3 scores of its products. When inputs have different scores for one vulnerability and product, the output has the score from the input of the chosen claim. If that input has no score, the output has the one from the last input. `REPORT` lists the others.

`vex merge` finds the same product in the inputs by the rules of `merge`. The CVE identifier, or another identifier when there is no CVE, tells which vulnerabilities are the same. A claim about a part of a product is not compared with a claim about the whole product.

```toml
authors = ["security@example.com", "Upstream *"]

[[exception]]
vulnerability = "CVE-2026-0001"
product = "pkg:npm/a@1.0"
author = "Upstream *"
reason = "The upstream project tested this version"
```

The first author in `authors` wins over the ones after it. An author is a name or an email address, and a `*` at the end stands for any rest. An `exception` wins over `authors`. It needs `author`, `reason`, and `vulnerability` or `product`. `product` can be a Package URL, with or without the version, or the name with the version.

When the policy does not decide, `vex merge` lists the claims, writes no output, and exits with 1. `lost` in `REPORT` has each claim that does not count, with the reason. `differences` has the other values in which the inputs disagree, such as the description of a vulnerability. There the value of the first input counts.

### Write CSAF

`vex extract --csaf FILE` and `vex merge --to csaf` write a CSAF 2.0 document of the category `csaf_vex`. CSAF requires values that no SBOM has, so both commands take them as CSAF OPTIONS.

```sh
bomsmith vex extract spdx-context.jsonld app.cdx.json report.json --csaf example-2026-0001.json \
  --publisher-name "Example Security" --publisher-namespace https://example.com --publisher-category vendor \
  --title "VEX of app 2.1.0" --tracking-id EXAMPLE-2026-0001 --tracking-status final \
  --revision-summary "Initial version" --default-note "See the CVE record."
```

| Option | Value in CSAF |
| --- | --- |
| `--publisher-name` | Name of the publisher |
| `--publisher-namespace` | IRI of the publisher, such as the address of its website |
| `--publisher-category` | `coordinator`, `discoverer`, `other`, `translator`, `user`, or `vendor` |
| `--title` | Title of the document |
| `--tracking-id` | Identifier of the document, which each version keeps |
| `--tracking-status` | `draft`, `final`, or `interim` |
| `--revision-summary` | What this version changes |
| `--note CVE=TEXT` | Note of one vulnerability, in place of its description. The option can be given several times. |
| `--default-note` | Note of each vulnerability that has no description and no `--note` |
| `--previous FILE` | The CSAF document that the new one replaces |

When a value is absent and the command runs in a terminal, it asks for the value. The Enter key accepts the suggestion in brackets. At the end, the command prints the options that give the same answers. Without a terminal, as in a CI job, the command lists the absent options, writes nothing, and exits with 2.

With `--previous`, the new document takes the publisher, the title, the tracking identifier, the status, and the revision history from the previous one. The version is one higher. `--revision-summary` is still necessary. The document of `vex to-spdx3` for a CSAF file also has these values, so a CSAF document that comes from it is the next version of that file.

A statement with the status `not_affected` needs a justification or an impact statement, and one with `affected` needs an action statement. When one is absent, the command lists the statements and writes nothing, because only their author can give the reason. When statements of the SBOM contradict each other, `vex extract --csaf` lists them and writes nothing. Use `vex merge` with a policy for them.

An action statement becomes a remediation of the category `mitigation`. A line that starts with a CSAF category, such as `vendor_fix: Update to 2.1.1`, gets that category instead.

`REPORT` lists what CSAF does not have, such as an EPSS score or a CVSS rating of a CycloneDX SBOM, and has these warnings:

- A product has no Package URL and no CPE, so a scanner cannot match it.
- The file name is not the one that CSAF derives from the tracking identifier.
- A statement has an author other than the publisher, or a time of its own. CSAF has one publisher and one date for the whole document.

After a merge, bomsmith cannot tell to which product a threat or the `url` of a remediation in a CSAF input belongs. The output does not have them, and `REPORT` lists them.

The commands check the output against the CSAF schema. They do not run the tests of section 6 of the CSAF specification.

### Compare VEX documents

```sh
bomsmith vex diff CONTEXT OLD NEW REPORT
```

`vex diff` lists the claims that `NEW` adds, removes, or changes. An input can be OpenVEX, CSAF, or an SBOM with VEX statements in SPDX 3 or CycloneDX. A claim is what one author says about one vulnerability in one product. When a file has several claims of one author about the same product and vulnerability, `vex diff` compares the newest ones.

It compares the status, the justification, the impact statement, the status notes, and the action statement. `onlyTimeChanged` in `REPORT` counts the claims in which only the time changed. The exit code is 0 even when the documents differ.

### Find VEX claims that need a new look

```sh
bomsmith vex drift CONTEXT VEX SBOM REPORT [--approved FILE] [--detected FILE]... [--policy FILE] [--sarif FILE]
```

`vex drift` compares the claims in `VEX` with `SBOM`, the SBOM of today. It exits with 1 when it finds a violation, so a CI job can stop there.

| Finding | Meaning | Severity |
| --- | --- | --- |
| `version-changed` | The SBOM has the product, or the part that the claim names, only in another version. | Violation |
| `fixed-but-detected` | The claim is `fixed`, but a scanner still finds the vulnerability. Needs `--detected`. | Violation |
| `basis-changed` | The claim is `not_affected`, but the product, the part, or something that they need changed after the approval. Needs `--approved`. | Violation |
| `conflict` | Claims disagree, and the policy does not decide. | Violation |
| `product-gone` | The SBOM does not have the product or the part. | Warning |
| `undecided` | A scanner finds a vulnerability that no claim is about. Needs `--detected`. | Warning |

`--approved` is the SBOM for which the team accepted the claims. `vex drift` follows the relationships such as `contains` and `dependsOn` in both SBOMs, over any number of steps. It compares the versions, and the hashes when both SBOMs have one of the same algorithm. A relationship for the design, the development, the build, or a test does not count.

Make both SBOMs with the same tool and in the same format, because another tool or format often lists other components and relationships.

`--detected` is the result of a scanner in CycloneDX, SPDX 3, OpenVEX, or CSAF, and it can be given several times. When a scan names a part of a product, a claim about the product covers it. For example, Trivy writes such a file with `trivy image --format cyclonedx --scanners vuln`. `--policy` has the form that `vex merge` reads.

A claim about a Package URL without a version is about every version. A claim about a product also covers a vulnerability that a scanner finds in something that the product needs. When an option is absent, the finding `not-checked` names the checks that did not run.

## Results and exit codes

This section applies to several commands.

### Write the results as SARIF

`--sarif FILE` of `validate`, `check`, `drift`, `vex validate`, and `vex drift` also writes the results as SARIF 2.1.0. A code scanning service, such as the one of GitHub, can show such a file at the lines of the SBOM. A violation is an `error`, and a warning is a `warning`. Give `INPUT` as a path from the root of the repository, because the file has this path. A result without a place gets line 1. GitHub accepts at most 25,000 results in one file.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The command succeeded. `restore` exits with 0 also when `givesInputBack` is `false`. |
| 1 | `validate`, `check`, `drift`, `vex validate`, or `vex drift` found a violation, `--verify` found a difference, tag-value cannot hold the document of `--tv`, `merge` or `vex merge` found a disagreement that the policy does not decide, or `verify` found that the signature is not valid. |
| 2 | The arguments are wrong, or a file cannot be read or written, or the input is over a [limit](conversion-rules.md#13-input-limits), or a VEX statement cannot be written in the format of the output. |
| 3 | `--fail-on-loss` is given and `summary.total` of the loss list is not 0, or `--fail-on-missing` is given and `notice` misses something. |

### Print the rules

`bomsmith rules` and `bomsmith rules-to-spdx2` print the rules between SPDX 2.3 and SPDX 3.0.1. `bomsmith tables` prints the tables of values, and `bomsmith cdx-tables` prints the tables for CycloneDX. `bomsmith loss-list-schema` prints the JSON Schema of the loss list.
