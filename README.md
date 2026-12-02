# bomsmith

SBOM conversion, validation and conformance checking (SPDX 2.3, SPDX 3.0.1,
CycloneDX, OpenVEX, CSAF), rebuilt on a Lean 4 formalization: reading SPDX 3,
converting between formats and SHACL conformance checking are implemented
together with proofs of their correctness.

The previous implementation is bomsmith 0.1 (frozen). This repository carries
over its tests and its functional specification, not its code or interfaces.

- `formal/` — the Lean project (Lean 4.36.0, Batteries only)
- `xtask/` — the generator of Lean definitions from the official SPDX 3 model
- `spec-sources/` — the official SPDX 3.0.1 model and context, the rule packs
- `tests/regression/` — inputs carried over from bomsmith 0.1
- `docs/` — specification, mappings, open questions, ambiguity ledger (Japanese)
