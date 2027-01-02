# Rule packs

[Japanese](README.ja.md)

A rule pack is a set of SHACL rules that `bomsmith check --pack ID` applies to an SBOM. bomsmith converts SPDX 2.3 and CycloneDX to SPDX 3.0.1 before it applies the rules. The packs are built into the program.

| ID | Directory | Rules |
| --- | --- | --- |
| `core` | `core/` | Checks that the SPDX 3.0.1 model cannot express |
| `ntia` | `ntia/` | NTIA Minimum Elements (2021), data fields |
| `cisa` | `cisa/` | CISA 2026 Minimum Elements, data fields |
| `cisa-vex` | `cisa-vex/` | CISA Minimum Requirements for VEX (2023), document and statement elements |
| `bsi-tr-03183-2` | `bsi/` | BSI TR-03183-2 2.1.0, required fields (sections 5.2.1 and 5.2.2) |
| `blackduck` | `blackduck/` | Black Duck SCA, import of an SBOM |
| `mend` | `mend/` | Mend, import of an SBOM |
| `gitlab` | `gitlab/` | GitLab, import of an SBOM |
| `checkmarx` | `checkmarx/` | Checkmarx One SCA, import of an SBOM |
| `snyk` | `snyk/` | Snyk, import of an SBOM |

The pack `spdx-3.0.1` comes from the official model, `spec-sources/spdx-model.ttl`. `lib/` holds constraint components and shapes that a pack can use. [Write a rule pack](../../docs/custom-packs.md) shows how to add a pack of your own.

The packs for a standard are drafts. A person who knows the standard has not reviewed them yet. The version of such a pack starts with the year or the version of its standard.

The packs for a product state the conditions in its public documentation. We did not test bomsmith with the products. The version of such a pack is the date on which we read the documentation. `sets/` lists the types of Package URLs that the product reads.

Each rule has a stable IRI, which the report of `bomsmith check` gives. In the Turtle files, each rule of a standard or a product also links to its source.
