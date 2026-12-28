# Third-party material

bomsmith is licensed under the Apache License 2.0 (see `LICENSE`), except
for the material below, which keeps its own license. `REUSE.toml` gives the
copyright holder and the license of each file, by path.

## Redistributed in this repository

| Material | Source | License |
| --- | --- | --- |
| `spec-sources/spdx-model.ttl` (SPDX 3.0.1 model) | SPDX Project, https://spdx.org/rdf/3.0.1/ | Community Specification License 1.0 (`LICENSES/Community-Spec-1.0.txt`) |
| `spec-sources/spdx-context.jsonld` (SPDX 3.0.1 JSON-LD context) | SPDX Project, https://spdx.org/rdf/3.0.1/ | Community Specification License 1.0 (`LICENSES/Community-Spec-1.0.txt`) |
| Tables of `docs/diffs-from-previous-editions.md`, in `docs/development/mapping/spdx2-spdx3.md`, `docs/conversion-rules.md`, `crates/bomsmith-convert/src/mapping.rs`, and `tests/convert/tables.baseline.tsv` | SPDX "Using SPDX", https://github.com/spdx/using, commit `10e4b14` | Community Specification License 1.0 |
| Values of examples in the OpenVEX specification, in `example.openvex.json`, `app.openvex.json`, and `app.csaf.json` under `tests/regression/files/` | OpenVEX, `OPENVEX-SPEC.md` in https://github.com/openvex/spec, commit `93139bd` | CC0-1.0 (`LICENSES/CC0-1.0.txt`) |

The files `schema/spdx3-model.json` and
`crates/bomsmith-check/src/generated.rs` are generated from the SPDX 3.0.1
model by `xtask`, and are under Apache-2.0 and the Community Specification
License 1.0. The rule packs in `spec-sources/packs/` are
original work and are Apache-2.0 like the rest of the repository.

## Build-time dependencies (not redistributed)

Fetched or installed at build time; none of their code is in this
repository.

| Dependency | Version | License | Used by |
| --- | --- | --- | --- |
| oxttl | 0.2.5 | MIT OR Apache-2.0 | `xtask/` |
| oxrdf | 0.3.5 | MIT OR Apache-2.0 | `xtask/` |
| spargebra | 0.4.8 | MIT OR Apache-2.0 | `xtask/` |
| serde_json | 1.0.154 | MIT OR Apache-2.0 | `xtask/` |
| regex | 1.13.2 | MIT OR Apache-2.0 | `crates/bomsmith-check/`, `xtask/` |
| regex-syntax | 0.8.12 | MIT OR Apache-2.0 | `xtask/` |
| sha2 | 0.10.9 | MIT OR Apache-2.0 | `crates/bomsmith-convert/`, `xtask/` |
| spdx3-rs | commit `91b7f18` | MIT OR Apache-2.0 | `crates/bomsmith-fmt-spdx3/` |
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
