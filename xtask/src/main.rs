//! Development tasks. `gen-lean` writes the Lean definitions of the SPDX 3
//! model from `spec-sources/spdx-model.ttl`.

mod difftest;
mod genlean;
mod sparqlfeat;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("gen-lean") => genlean::run(),
        Some("diff-test") => difftest::run_all(),
        Some("sparql-features") => sparqlfeat::run(),
        _ => Err("usage: cargo xtask gen-lean | diff-test | sparql-features".to_owned()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask: {e}");
            ExitCode::FAILURE
        }
    }
}
