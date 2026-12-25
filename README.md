# bomsmith

[![CI](https://github.com/KazuyoshiAkiyama/bomsmith/actions/workflows/ci.yml/badge.svg)](https://github.com/KazuyoshiAkiyama/bomsmith/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Lean 4.36.0](https://img.shields.io/badge/Lean-4.36.0-orange.svg)](formal/lean-toolchain)

SBOM conversion, validation, and conformance checking for SPDX 2.3, SPDX 3.0.1,
CycloneDX, OpenVEX, and CSAF. The implementation is a Lean 4 formalization.
Reading SPDX 3, converting between formats, and checking SHACL conformance ship
with proofs of correctness.

The previous implementation is bomsmith 0.1 (frozen). This repository carries
over its tests and its functional specification, not its code or interfaces.

- `formal/`: the Lean project (Lean 4.36.0, Batteries only)
- `xtask/`: the generator of Lean definitions from the official SPDX 3 model
- `spec-sources/`: the official SPDX 3.0.1 model and context, and the rule packs
- `tests/regression/`: inputs carried over from bomsmith 0.1
- `docs/`: specification, mappings, open questions, and the ambiguity ledger. The terms of the project are in section 12 of `docs/conversion-rules.md`
