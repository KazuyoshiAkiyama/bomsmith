# Development records

These documents are for people who change bomsmith. The documents for users are in [docs/](../).

- [worklog.md](worklog.md) records the state of the work and the next task.
- [spec.md](spec.md) holds the requirements.
- [vex.md](vex.md) has the arguments and the rules of the `vex` commands.
- [rust-implementation.md](rust-implementation.md) describes the structure of the code, the tests behind each property, and the speed.
- [open-questions.md](open-questions.md) records each decision with its options.
- [ambiguities.md](ambiguities.md) lists the places where SPDX 3 or the mapping has two readings.
- [dependency-update.md](dependency-update.md) describes the daily scan for vulnerabilities and the update of the crates.
- [patch-release.md](patch-release.md) describes the automatic patch release for a vulnerable dependency.
- [real-sboms.md](real-sboms.md) reports a check with real SBOMs, and the problems that it found in the source data.
- [terms.md](terms.md) defines the terms and labels of these records.
- [mapping/](mapping/) holds the mappings between the formats.
- [p0/](p0/) and [p1/](p1/) hold the contracts and reports of the early stages of the work.
- [inherited/](inherited/README.md) holds test notes of bomsmith 0.1.

`scripts/check.sh` runs the checks of CI, except the license check and the comparison with pyshacl.

| Directory | Content |
| --- | --- |
| `bomsmith/` | The program |
| `crates/` | The libraries, one for each function |
| `xtask/` | The generator of the SPDX 3 tables and of the rules from `spec-sources/` |
| `schema/` | The JSON Schema of the loss list and the tables of the SPDX 3 model |
| `spec-sources/` | The official SPDX 3.0.1 model and context, the official JSON Schemas, and the rule packs |
| `tests/` | The inputs of the tests. `tests/regression/` comes from bomsmith 0.1. |
