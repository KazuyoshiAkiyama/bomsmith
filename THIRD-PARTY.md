# Third-party material

bomsmith is licensed under the Apache License 2.0 (see `LICENSE`), except
for the SPDX model files below, which keep their own license.

## Redistributed in this repository

| Material | Source | License |
| --- | --- | --- |
| `spec-sources/spdx-model.ttl` (SPDX 3.0.1 model) | SPDX Project, https://spdx.org/rdf/3.0.1/ | Community Specification License 1.0 (`LICENSES/Community-Specification-1.0.txt`) |
| `spec-sources/spdx-context.jsonld` (SPDX 3.0.1 JSON-LD context) | SPDX Project, https://spdx.org/rdf/3.0.1/ | Community Specification License 1.0 (`LICENSES/Community-Specification-1.0.txt`) |

`formal/Bomsmith/Generated/Model.lean` is generated from the SPDX 3.0.1
model by `xtask`. The rule packs in `spec-sources/packs/` are original
work and are Apache-2.0 like the rest of the repository.

## Build-time dependencies (not redistributed)

Fetched or installed at build time; none of their code is in this
repository.

| Dependency | Version | License | Used by |
| --- | --- | --- | --- |
| Lean 4 | 4.36.0 | Apache-2.0 | `formal/` toolchain |
| Batteries | v4.36.0 | Apache-2.0 | `formal/` |
| oxttl | 0.2.5 | MIT OR Apache-2.0 | `xtask/` |
| oxrdf | 0.3.5 | MIT OR Apache-2.0 | `xtask/` |
| spargebra | 0.4.8 | MIT OR Apache-2.0 | `xtask/` |
| serde_json | 1.0.154 | MIT OR Apache-2.0 | `xtask/` |
| regex | 1.13.2 | MIT OR Apache-2.0 | `xtask/` |
| sha2 | 0.10.9 | MIT OR Apache-2.0 | `xtask/` |
| rdflib | 7.6.0 | BSD-3-Clause | CI checks |
