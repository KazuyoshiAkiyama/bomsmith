# bomsmith

[Japanese](/README.ja.md)

[![CI](https://github.com/KazuyoshiAkiyama/bomsmith/actions/workflows/ci.yml/badge.svg)](https://github.com/KazuyoshiAkiyama/bomsmith/actions/workflows/ci.yml)
[![GitHub Pages](https://github.com/KazuyoshiAkiyama/bomsmith/actions/workflows/pages.yml/badge.svg)](https://kazuyoshiakiyama.github.io/bomsmith/)
[![crates.io](https://img.shields.io/crates/v/bomsmith)](https://crates.io/crates/bomsmith)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](/LICENSE)

<img src="/docs/assets/logo-512.png" alt="The bomsmith logo: a blacksmith at an anvil hammers a dependency graph, and sparks fly" width="240">

bomsmith is a command-line program that converts SBOMs between SPDX 2.3, SPDX 3.0.1, and CycloneDX 1.6, validates them, and checks them against rule packs. It also compares, merges, slices, and signs SBOMs, writes third-party notices, and handles VEX documents in OpenVEX, CSAF, and SPDX 3.0.1.

The three formats hold different data, so a conversion can lose values. bomsmith reports each value that the output cannot hold. It can also save these values in a loss list, and `bomsmith restore` uses the list to give the input back.

## Install

You need a Rust toolchain. This command builds the release on [crates.io](https://crates.io/crates/bomsmith). With `--locked`, Cargo uses the dependency versions that bomsmith was tested with.

```sh
cargo install --locked bomsmith
```

To build the source of the repository instead, clone the repository and run `cargo install --locked --path bomsmith` in it.

## Convert, restore, validate, and check

The commands read the SPDX 3.0.1 context file and an example from the repository, so clone the repository first.

```sh
git clone https://github.com/KazuyoshiAkiyama/bomsmith
cd bomsmith

# SPDX 2.3 JSON to SPDX 3.0.1
bomsmith convert json spec-sources/spdx-context.jsonld examples/full/input.spdx.json \
	output.spdx3.json report.json --loss-list losses.json

# The SPDX 2.3 document again
bomsmith restore spec-sources/spdx-context.jsonld output.spdx3.json losses.json \
	restored.spdx.json restore-report.json

# Validate the SPDX 3.0.1 document against the official schema and model
bomsmith validate spdx3 spec-sources/spdx-context.jsonld output.spdx3.json validation.json

# Check it against the NTIA Minimum Elements
bomsmith check spdx3 spec-sources/spdx-context.jsonld output.spdx3.json check.json --pack ntia
```

`restore` prints `givesInputBack=true` when the restored document has the content of the input. The [command examples](https://kazuyoshiakiyama.github.io/bomsmith/command-examples/) show how to compare, merge, slice, and sign SBOMs, how to write third-party notices, and how to work with VEX documents.

## Documentation

### Use bomsmith

- [Usage](/docs/usage.md) describes each command, its files, and its exit codes.
  - [How convert and restore keep values](/docs/converting.md) specifies where a value of the input goes, and what `bomsmith restore` does with an edited output.
  - [How diff and drift compare SBOMs](/docs/comparing.md) specifies what `bomsmith diff` and `bomsmith drift` compare, and how a policy decides.
  - [How merge combines SBOMs](/docs/merging.md) specifies which components, values, and relationships of the inputs `bomsmith merge` joins.
  - [How slice selects components](/docs/slicing.md) specifies which relationships `bomsmith slice` follows, and where it stops.
  - [How the vex commands decide about claims](/docs/vex.md) specifies which claim `bomsmith vex merge` chooses, and which claims `bomsmith vex drift` reports.
  - [Write a rule pack](/docs/custom-packs.md) shows how to add the rules of your organization to `bomsmith check`.
- [Conversion examples](https://kazuyoshiakiyama.github.io/bomsmith/conversion-examples/) and [command examples](https://kazuyoshiakiyama.github.io/bomsmith/command-examples/) show with real files what bomsmith does. The [conversion examples](https://kazuyoshiakiyama.github.io/bomsmith/conversion-examples/ja/) and the [command examples](https://kazuyoshiakiyama.github.io/bomsmith/command-examples/ja/) are also in Japanese.

### Look up the rules

- [Conversion rules](/docs/conversion-rules.md) are the reference for SPDX 2.3 and SPDX 3.0.1.
- [Loss list and restoration](/docs/loss-list.md) specifies the loss list for programs that read or write one.
- [Rule packs](/spec-sources/packs/README.md) lists the rules that `bomsmith check` can apply.

### Follow the project

- [Changelog](/CHANGELOG.md) lists what each version changes.
- [Roadmap](/docs/roadmap.md) describes the functions that build on conversion and validation, and their state.

To work on bomsmith, start with [docs/development/](/docs/development/README.md).

## License

bomsmith is under [Apache-2.0](/LICENSE). [THIRD-PARTY.md](/THIRD-PARTY.md) and `REUSE.toml` give the license of each file from another source.
