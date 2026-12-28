# Usage

bomsmith converts an SBOM, restores the input of a conversion, validates an SBOM, and checks an SPDX 3.0.1 document against rule packs. Each command reads files and writes files. Warnings and errors go to standard error. `convert spdx3`, `restore`, `validate`, and `check` print a summary on standard output.

`CONTEXT` is the JSON-LD context file of SPDX 3.0.1. The repository has it as `spec-sources/spdx-context.jsonld`, and SPDX publishes it at <https://spdx.org/rdf/3.0.1/spdx-context.jsonld>. bomsmith does not use the network, so every command takes the file as an argument.

## Convert an SBOM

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
| `--nt FILE` | With `json`, `tv`, and `cdx`, also writes the output as N-Triples. |
| `--verify` | With every format except `spdx3-to-cdx`, reads the output again and compares it with the converted document. |

A CycloneDX input with no `metadata.timestamp` gets the time of the run as `created`. The environment variable [`SOURCE_DATE_EPOCH`](https://reproducible-builds.org/specs/source-date-epoch/) gives another time, in seconds since 1970, so that a build can give the same output again.

## Restore the input

```sh
bomsmith restore CONTEXT OUTPUT LOSSES RESTORED REPORT
```

`OUTPUT` and `LOSSES` are the output and the loss list of a conversion. `RESTORED` gets the input again, and `REPORT` says whether it has the content of the input. For tag-value input, `RESTORED` is the same document in SPDX 2.3 JSON.

You can edit `OUTPUT` before you restore it. Your change then takes precedence over the loss list, and `REPORT` lists each lost value that no longer fits. [Loss list and restoration](loss-list.md) gives the exact guarantee.

After a conversion in two steps, restore the last step first.

## Validate an SBOM

```sh
bomsmith validate FORMAT CONTEXT INPUT REPORT
```

`validate` tells whether a document follows the specification of its format. It uses the official rules, which are built into the program.

| `FORMAT` | Input | Rules |
| --- | --- | --- |
| `json` | SPDX 2.3 JSON | The JSON Schema of SPDX 2.3.1 |
| `cdx` | CycloneDX 1.6 JSON | The JSON Schema of CycloneDX 1.6 |
| `spdx3` | SPDX 3.0.1 JSON-LD | The JSON Schema of SPDX 3.0.1, and then the rule packs `spdx-3.0.1` and `core` of `bomsmith check` |

SPDX 2.3.1 corrects errors of SPDX 2.3, and it does not change the format. A document that states another version, such as CycloneDX 1.5, gets a warning, and the rules of the table still apply to it.

The command prints one line for each set of rules and exits with 1 when it finds a violation. `REPORT` has the same form as the report of `check`. A result of a JSON Schema has the rule, a JSON Pointer in `location`, and a message:

```json
{
  "rule": "spdx-3.0.1.schema.json#/$defs/prop_Annotation_annotationType/enum",
  "severity": "violation",
  "component": "enum",
  "location": "/@graph/5/annotationType",
  "value": "nice",
  "message": "the value is not one of \"other\" or \"review\""
}
```

When an SPDX 3 object has a property that is not allowed, and the object or a part of it also has another violation, the report can name only the other violation. Validate again after you correct it.

## Check an SPDX 3.0.1 document

```sh
bomsmith check CONTEXT INPUT REPORT [--pack ID]...
```

A rule pack is a set of SHACL rules. Without `--pack`, bomsmith applies `spdx-3.0.1` and `core`. The command prints one line for each pack and exits with 1 when a pack finds a violation. `REPORT` lists each violation with the element and the rule.

| Pack | Rules |
| --- | --- |
| `spdx-3.0.1` | The official SPDX 3.0.1 model |
| `core` | Checks that the model cannot express, such as the syntax of a license expression |
| `ntia` | The data fields of the NTIA Minimum Elements (2021) |
| `cisa` | The data fields of the CISA 2026 Minimum Elements |
| `cisa-vex` | The CISA Minimum Requirements for VEX (2023) |
| `bsi-tr-03183-2` | The required data fields of BSI TR-03183-2 2.1.0 |

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The command succeeded. `restore` exits with 0 also when `givesInputBack` is `false`. |
| 1 | `validate` or `check` found a violation, `--verify` found a difference, or tag-value cannot hold the document of `--tv`. |
| 2 | The arguments are wrong, or a file cannot be read or written, or the input is over a [limit](conversion-rules.md#13-input-limits). |
| 3 | `--fail-on-loss` is given and `summary.total` of the loss list is not 0. |

## Print the rules

`bomsmith rules` and `bomsmith rules-to-spdx2` print the rules between SPDX 2.3 and SPDX 3.0.1. `bomsmith tables` prints the tables of values, and `bomsmith cdx-tables` prints the tables for CycloneDX. `bomsmith loss-list-schema` prints the JSON Schema of the loss list.
