mod genrust;
mod model;
mod pack_lint;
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
        Some("gen-rust") => model::run().and_then(|()| genrust::run()),
        Some("sparql-features") => sparqlfeat::run(),
        _ => Err("usage: cargo xtask gen-rust | sparql-features | validate-spdx3".to_owned()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask: {e}");
            ExitCode::FAILURE
        }
    }
}
