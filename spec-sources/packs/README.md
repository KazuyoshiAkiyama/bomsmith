# Reference rule packs

SHACL rule packs shipped with bomsmith. Each pack is a directory with Turtle files of SHACL shapes and a `pack.toml` (see `docs/spec.md` §8). Packs are versioned independently of the tool.

| Directory | Standard | Status |
| --- | --- | --- |
| `lib/` | Constraint components wrapping bomsmith host functions (added to every pack) | draft |
| `core/` | Semantic checks of `bomsmith validate` (spec §7) | draft |
| `ntia/` | NTIA Minimum Elements (2021), data fields — pack `ntia` | draft |
| `cisa/` | CISA 2026 Minimum Elements, data fields — pack `cisa` | draft |
| `cisa-vex/` | CISA Minimum Requirements for VEX (2023), document and statement elements — pack `cisa-vex` | draft |
| `bsi/` | BSI TR-03183-2 2.1.0, required fields (§5.2.1, §5.2.2) — pack `bsi-tr-03183-2` | draft |

The packs are built into the bomsmith binary (`crates/bomsmith-check/src/builtin.rs`); `bomsmith packs` lists them and `bomsmith check --pack <id>` uses them. The pack format is described in `docs/formats.md` §10.

Each rule is a SHACL node shape with a stable IRI and an annotation referring to the clause it implements. Do not copy the text of a standard into this repository; write a short summary instead. Pack content requires human review (`docs/open-questions.md` B10).
