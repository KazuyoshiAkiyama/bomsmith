# bomsmith

[![CI](https://github.com/KazuyoshiAkiyama/bomsmith/actions/workflows/ci.yml/badge.svg)](https://github.com/KazuyoshiAkiyama/bomsmith/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

SBOM conversion, validation, and conformance checking for SPDX 2.3, SPDX 3.0.1,
and CycloneDX 1.6. The implementation is in Rust. It follows a Lean 4 model with
proofs of correctness, which the branch
[`lean-model`](https://github.com/KazuyoshiAkiyama/bomsmith/tree/lean-model) keeps.

The previous implementation is bomsmith 0.1 (frozen). This repository carries
over its tests and its functional specification, not its code or interfaces.

- `bomsmith/`: the program
- `crates/`: the libraries, one for each function
- `xtask/`: the generator of the SPDX 3 tables and the rules from `spec-sources/`
- `schema/`: the JSON Schema of the loss list, and the tables of the SPDX 3 model
- `spec-sources/`: the official SPDX 3.0.1 model and context, and the rule packs
- `tests/regression/`: inputs carried over from bomsmith 0.1
- `docs/`: specification, mappings, open questions, and the ambiguity ledger. The terms of the project are in section 12 of `docs/conversion-rules.md`
