use std::io::Write;
use std::process::ExitCode;

use bomsmith::graph::{Graph, Term};
use bomsmith::json;
use bomsmith::spdx3::{self, Context, Lists};

const REFUSED: u8 = 2;
const USAGE: &str = "usage: bomsmith read-jsonld CONTEXT FILE --nt\n       bomsmith jsonld-roundtrip CONTEXT FILE --write";
const MODEL: &[u8] = include_bytes!("../../formal/Bomsmith/Generated/model.json");

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match run(&arguments) {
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
        ["jsonld-roundtrip", context, file, "--write"] => {
            let context = read_context(context)?;
            let graph = read_graph(&context, file)?;
            let written = spdx3::write(&context, &Lists::from_model(&json::parse(MODEL)?), &graph)?;
            print(&format!("{}\n", written.pretty(&spdx3::KEY_ORDER)))
        }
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

fn print(text: &str) -> Result<(), String> {
    std::io::stdout()
        .write_all(text.as_bytes())
        .map_err(|e| e.to_string())
}

fn print_triples_without_blank_nodes(graph: &Graph) -> Result<(), String> {
    let mut lines = String::new();
    for (subject, properties) in &graph.nodes {
        for (predicate, object) in properties
            .iter()
            .flat_map(|(p, objects)| objects.iter().map(move |o| (p, o)))
        {
            if let (Term::Iri(subject), Term::Iri(object) | Term::Literal { text: object, .. }) =
                (subject, object)
            {
                lines.push_str(&format!("{subject}\t{predicate}\t{object}\n"));
            }
        }
    }
    print(&lines)
}
