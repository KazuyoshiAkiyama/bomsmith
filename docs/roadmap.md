# Roadmap

[Japanese](ja/roadmap.md)

bomsmith converts, validates, and checks SBOMs. This page lists the functions that build on these, and their state.

`diff`, `drift`, `merge`, and `notice` read SPDX 2.3, SPDX 3.0.1, and CycloneDX 1.6. They convert the input to SPDX 3.0.1 first, so they also work on files of different formats. `slice` reads SPDX 3.0.1. `sign` and `verify` work on any file. The `vex` commands also read OpenVEX 0.2 and CSAF 2.0.

| Order | Command | What it is for | State |
| --- | --- | --- | --- |
| 1 | `bomsmith diff` | See what changed between two SBOMs | [Available](usage.md#compare-two-sboms) |
| 2 | `bomsmith drift` | Fail a build when an SBOM leaves the approved state | [Available](usage.md#fail-on-a-change-that-is-not-approved) |
| 3 | `bomsmith merge` | Make one SBOM from the SBOMs of the parts of a product | [Available](usage.md#merge-sboms) |
| 4 | `bomsmith slice` | Give a customer the part of an SBOM that concerns one product | [Available](usage.md#take-a-part-of-an-sbom) |
| 5 | `bomsmith notice` | Write the notices with the licenses and copyright texts for a release | [Available](usage.md#write-the-third-party-notices) |
| 6 | `bomsmith sign` and `bomsmith verify` | Prove who published an SBOM, and that nobody changed it | [Available](usage.md#sign-an-sbom) |
| 7 | `bomsmith vex` | Keep the VEX statements of a product in files of their own, and check that they still fit its SBOM | [Available](usage.md#read-a-vex-document) |

## What each function does

### `diff`

`diff` lists the components that were added, removed, or changed, and the relationships that were added or removed. For a changed component, it shows the old and the new version, license, hash, and supplier. A new creation time, a new order, or a new generated identifier is no difference.

### `drift`

`drift` compares an approved SBOM with a new one and fails on each change that a policy file does not allow. An entry of the policy can have a reason and an expiry date. bomsmith does not scan a system. Another tool makes the new SBOM.

### `merge`

`merge` writes a component that occurs in several inputs once, and keeps its relationships. When two inputs disagree on a value, `merge` fails and lists the disagreement, unless a policy file says which value to use.

### `slice`

`slice` starts at the components that you name and follows their dependencies. It keeps the creators, licenses, annotations, and VEX statements of the components that stay. The output says that it is a part of a larger SBOM, and `slice` can leave out the identifiers of the parts that were cut.

### `notice`

`notice` collects the name, version, copyright text, and license text of each component as text, CSV, HTML, and Markdown. It lists what is missing and does not guess. The notices are not legal advice.

### `sign` and `verify`

`sign` writes a signature into a separate file and does not change the SBOM. `verify` checks the signature and says whether it fits the file. A conversion, a merge, or a slice gives a new file, which needs a new signature.

### `vex`

The `vex` commands validate VEX documents, convert them to SPDX 3.0.1, take the VEX statements out of an SBOM, and merge and compare them. They write OpenVEX, CSAF, and SPDX 3.0.1. `vex drift` fails when the version that a statement is about changed in the SBOM of today, or when a scanner still finds a vulnerability that a statement calls fixed.

## When a function is done

A function is done when all of these points are met:

- Tests fail when its behavior breaks.
- It gives a correct result for SBOMs of real tools, and its time and memory on an SBOM of 48 MB are known.
- The usage page and an example describe it in English and in Japanese.

## What bomsmith does not do

- It does not look up vulnerabilities. It reads and converts the VEX statements in an SBOM or in a VEX document.
- It does not scan source code for licenses.
