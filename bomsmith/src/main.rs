use std::io::{BufWriter, Write};
use std::process::ExitCode;

use bomsmith::graph::{Graph, Term};
use bomsmith::spdx2::document::Value;
use bomsmith::spdx2::tag_value;
use bomsmith::spdx2_to_spdx3::unread::{self, Input};
use bomsmith::spdx2_to_spdx3::{self, report, rules};
use bomsmith::spdx3::{self, Context, Lists};
use bomsmith::{json, mapping};

const REFUSED: u8 = 2;
const USAGE: &str = "usage: bomsmith convert (json|tv) CONTEXT INPUT OUTPUT REPORT\n       bomsmith tables\n       bomsmith rules\n       bomsmith spdx2-convert (json|tv) (json|tv) FILE\n       bomsmith read-jsonld CONTEXT FILE --nt\n       bomsmith jsonld-roundtrip CONTEXT FILE --write";
const MODEL: &[u8] = include_bytes!("../../formal/Bomsmith/Generated/model.json");

fn main() -> ExitCode {
    let arguments: Result<Vec<String>, _> = std::env::args_os()
        .skip(1)
        .map(|argument| argument.into_string())
        .collect();
    let done = arguments
        .map_err(|argument| format!("{}: the argument is not UTF-8", argument.display()))
        .and_then(|arguments| run(&arguments));
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(REFUSED)
        }
    }
}

fn run(arguments: &[String]) -> Result<(), String> {
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match arguments[..] {
        ["read-jsonld", context, file, "--nt"] => {
            print_triples_without_blank_nodes(&read_graph(&read_context(context)?, file)?)
        }
        [
            "spdx2-convert",
            from @ ("json" | "tv"),
            to @ ("json" | "tv"),
            file,
        ] => {
            let Input {
                document, warnings, ..
            } = read_spdx2(from, file)?;
            for warning in warnings {
                eprintln!(
                    "{file}:{}: warning: {}",
                    warning.line.unwrap_or(0),
                    warning.message
                );
            }
            print(&if to == "tv" {
                tag_value::write(&document)
            } else {
                format!("{}\n", document.to_json().pretty(&[]))
            })
        }
        ["jsonld-roundtrip", context, file, "--write"] => {
            let context = read_context(context)?;
            let graph = read_graph(&context, file)?;
            print(&spdx3_text(&context, &graph)?)
        }
        [
            "convert",
            from @ ("json" | "tv"),
            context,
            input,
            output,
            report,
        ] => {
            let input = read_spdx2(from, input)?;
            let conversion = spdx2_to_spdx3::convert(&input.document);
            write_file(
                output,
                &spdx3_text(&read_context(context)?, &conversion.graph)?,
            )?;
            let losses = report::report(&conversion, &input.losses);
            write_file(report, &format!("{}\n", losses.pretty(&report::KEY_ORDER)))
        }
        ["tables"] => print(&mapping::tables()),
        ["rules"] => print(&rules::rules()),
        _ => Err(USAGE.to_owned()),
    }
}

fn file_bytes(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{path}: {e}"))
}

fn read_context(path: &str) -> Result<Context, String> {
    Context::from_json(&json::parse(&file_bytes(path)?)?).map_err(|e| format!("{path}: {e}"))
}

fn read_graph(context: &Context, path: &str) -> Result<Graph, String> {
    spdx3::read(context, &file_bytes(path)?).map_err(|e| format!("{path}: {e}"))
}

fn read_spdx2(format: &str, path: &str) -> Result<Input, String> {
    let bytes = file_bytes(path)?;
    let input = if format == "json" {
        unread::read_json(&bytes)
    } else {
        unread::read_tag_value(&bytes)
    };
    input.map_err(|e| format!("{path}: {e}"))
}

fn spdx3_text(context: &Context, graph: &Graph) -> Result<String, String> {
    let written = spdx3::write(context, &Lists::from_model(&json::parse(MODEL)?), graph)?;
    Ok(format!("{}\n", written.pretty(&spdx3::KEY_ORDER)))
}

fn write_file(path: &str, text: &str) -> Result<(), String> {
    std::fs::write(path, text).map_err(|e| format!("{path}: {e}"))
}

fn print(text: &str) -> Result<(), String> {
    std::io::stdout()
        .write_all(text.as_bytes())
        .map_err(|e| e.to_string())
}

fn print_triples_without_blank_nodes(graph: &Graph) -> Result<(), String> {
    let mut out = BufWriter::new(std::io::stdout().lock());
    for (subject, properties) in &graph.nodes {
        let Term::Iri(subject) = subject else {
            continue;
        };
        for (predicate, object) in properties
            .iter()
            .flat_map(|(p, objects)| objects.iter().map(move |o| (p, o)))
        {
            if let Term::Iri(object) | Term::Literal { text: object, .. } = object {
                writeln!(out, "{subject}\t{predicate}\t{object}").map_err(|e| e.to_string())?;
            }
        }
    }
    out.flush().map_err(|e| e.to_string())
}
