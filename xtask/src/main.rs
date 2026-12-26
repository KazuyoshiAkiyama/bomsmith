mod difftest;
mod genlean;
mod genrust;
mod genshapes;
mod sparqlfeat;
mod validate;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("validate-spdx3") {
        return match validate::run(&args[1..]) {
            Ok(validate::Outcome::Clean) => ExitCode::SUCCESS,
            Ok(validate::Outcome::Violations) => ExitCode::from(1),
            Err(e) => {
                eprintln!("xtask: {e}");
                ExitCode::from(2)
            }
        };
    }
    let result = match args.first().map(String::as_str) {
        Some("gen-lean") => genlean::run().and_then(|()| genshapes::run()),
        Some("gen-rust") => genrust::run(),
        Some("diff-test") => difftest::run_all(),
        Some("sparql-features") => sparqlfeat::run(),
        _ => Err(
            "usage: cargo xtask gen-lean | gen-rust | diff-test | sparql-features | validate-spdx3"
                .to_owned(),
        ),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask: {e}");
            ExitCode::FAILURE
        }
    }
}
