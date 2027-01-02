# Third-party material

bomsmith is licensed under the Apache License 2.0 (see `LICENSE`), except
for the material below, which keeps its own license. `REUSE.toml` gives the
copyright holder and the license of each file, by path.

## Redistributed in this repository

| Material | Source | License |
| --- | --- | --- |
| `spec-sources/spdx-model.ttl` (SPDX 3.0.1 model) | SPDX Project, https://spdx.org/rdf/3.0.1/ | Community Specification License 1.0 (`LICENSES/Community-Spec-1.0.txt`) |
| `spec-sources/spdx-context.jsonld` (SPDX 3.0.1 JSON-LD context) | SPDX Project, https://spdx.org/rdf/3.0.1/ | Community Specification License 1.0 (`LICENSES/Community-Spec-1.0.txt`) |
| `spec-sources/schemas/spdx-3.0.1.schema.json` (SPDX 3.0.1 JSON Schema) | SPDX Project, https://spdx.org/schema/3.0.1/spdx-json-schema.json | Community Specification License 1.0 (`LICENSES/Community-Spec-1.0.txt`) |
| `spec-sources/schemas/spdx-2.3.1.schema.json` (SPDX 2.3.1 JSON Schema) | SPDX Project, https://github.com/spdx/spdx-spec, commit `6f2cb47` (tag `v2.3.1`) | CC-BY-3.0 (`LICENSES/CC-BY-3.0.txt`) |
| `cyclonedx-1.6.schema.json` and `jsf-0.82.schema.json` in `spec-sources/schemas/` (CycloneDX 1.6 JSON Schemas) | OWASP CycloneDX, https://github.com/CycloneDX/specification, commit `e833d73` (tag `1.6.2`) | Apache-2.0 |
| `spec-sources/schemas/cyclonedx-spdx.schema.json` (the license names of SPDX License List 3.29.0) | OWASP CycloneDX, https://github.com/CycloneDX/specification, commit `349314a` (tag `1.7.2`) | Apache-2.0 |
| `spec-sources/schemas/openvex-0.2.0.schema.json` (OpenVEX 0.2.0 JSON Schema) | OpenVEX, `openvex_json_schema.json` in https://github.com/openvex/spec, commit `93139bd` | CC0-1.0 (`LICENSES/CC0-1.0.txt`) |
| `spec-sources/schemas/csaf-2.0.schema.json` (CSAF 2.0 JSON Schema) | OASIS Open, https://docs.oasis-open.org/csaf/csaf/v2.0/os/schemas/csaf_json_schema.json | The notices of the standard (`LICENSES/LicenseRef-OASIS-Notices.txt`) |
| `cvss-2.0.schema.json`, `cvss-3.0.schema.json`, and `cvss-3.1.schema.json` in `spec-sources/schemas/` (CVSS JSON Schemas) | FIRST.ORG, https://www.first.org/cvss/ | BSD-3-Clause (`LICENSES/BSD-3-Clause.txt`) |
| Tables of `docs/diffs-from-previous-editions.md`, in `docs/development/mapping/spdx2-spdx3.md`, `docs/conversion-rules.md`, `docs/ja/conversion-rules.md`, `crates/bomsmith-convert/src/mapping.rs`, and `tests/convert/tables.baseline.tsv` | SPDX "Using SPDX", https://github.com/spdx/using, commit `10e4b14`, with two rows from commit `80eba34d` | Community Specification License 1.0 |
| Values of examples in the OpenVEX specification, in `example.openvex.json`, `app.openvex.json`, and `app.csaf.json` under `tests/regression/files/` | OpenVEX, `OPENVEX-SPEC.md` in https://github.com/openvex/spec, commit `93139bd` | CC0-1.0 (`LICENSES/CC0-1.0.txt`) |

The files `schema/spdx3-model.json` and
`crates/bomsmith-check/src/generated.rs` are generated from the SPDX 3.0.1
model by `xtask`, and are under Apache-2.0 and the Community Specification
License 1.0. The rule packs in `spec-sources/packs/` are
original work and are Apache-2.0 like the rest of the repository.

The logo in `docs/assets/` is not from a third party. The image generation of
Muse made it for this project in 2026.

## Build-time dependencies (not redistributed)

Fetched or installed at build time; none of their code is in this
repository.

| Dependency | Version | License | Used by |
| --- | --- | --- | --- |
| oxttl | 0.2.6 | MIT OR Apache-2.0 | `xtask/` |
| oxrdf | 0.3.6 | MIT OR Apache-2.0 | `xtask/` |
| spargebra | 0.4.9 | MIT OR Apache-2.0 | `xtask/` |
| serde_json | 1.0.157 | MIT OR Apache-2.0 | `crates/bomsmith-validate/`, `xtask/` |
| jsonschema | 0.68.0 | MIT | `crates/bomsmith-validate/` |
| regex | 1.13.2 | MIT OR Apache-2.0 | `crates/bomsmith-check/`, `xtask/` |
| regex-syntax | 0.8.12 | MIT OR Apache-2.0 | `xtask/` |
| sha2 | 0.11.3 | MIT OR Apache-2.0 | `bomsmith/`, `crates/bomsmith-compare/`, `crates/bomsmith-convert/` |
| sha2 | 0.10.9 | MIT OR Apache-2.0 | `xtask/` |
| p256 | 0.14.0 | Apache-2.0 OR MIT | `bomsmith/` |
| base64ct | 1.8.3 | Apache-2.0 OR MIT | `bomsmith/`, `crates/bomsmith-compare/` |
| spdx3-rs | 0.1.0 | MIT OR Apache-2.0 | `crates/bomsmith-fmt-spdx3/` |
| toml | 1.2.3 | MIT OR Apache-2.0 | `crates/bomsmith-compare/`, `crates/bomsmith-vex/` |
| pyshacl | 0.40.2 | Apache-2.0 | CI checks |
| rdflib | 7.6.0 | BSD-3-Clause | CI checks |
| reuse | 6.3.0 | Apache-2.0 AND CC0-1.0 AND CC-BY-SA-4.0 AND GPL-3.0-or-later | CI checks |

## Add a file

Do not add a license header to an original file. `REUSE.toml` declares each file by its path. Two gaps of `reuse lint` make the check below necessary:

- It accepts a file from another source without a header in a folder of the first table, because that table declares the file as original work.
- It skips `*.spdx` and `*.spdx.json`.

1. For a file from another source, find the copyright holder and the license that the source states. If the source states no license, do not add the file, and ask the maintainer.
2. Add a table for the file at the end of `REUSE.toml`. If the source names no copyright holder, write `NOASSERTION`.
3. If `LICENSES/` does not have the license, run `pipx run reuse==6.3.0 download <identifier>`.
4. Run `pipx run reuse==6.3.0 lint`. CI runs the same command.
