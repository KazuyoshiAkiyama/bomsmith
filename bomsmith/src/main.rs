use std::ffi::OsStr;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::process::ExitCode;

use bomsmith::graph::{Graph, Term};
use bomsmith::json::{self, Json};
use bomsmith::spdx2::document::Value;
use bomsmith::spdx2::tag_value;
use bomsmith::spdx2_to_spdx3::unread::{self, Input};
use bomsmith::spdx2_to_spdx3::{self, report, rules};
use bomsmith::spdx3::{self, Context, Lists};
use bomsmith::{cdx, cdx_to_spdx3, mapping, spdx3_to_cdx, spdx3_to_spdx2};

const REFUSED: u8 = 2;
const USAGE: &str = "usage: bomsmith convert (json|tv|cdx|spdx3-to-cdx) CONTEXT INPUT OUTPUT REPORT\n       bomsmith convert spdx3 CONTEXT INPUT OUTPUT REPORT [--tv FILE]\n       bomsmith tables\n       bomsmith cdx-json FILE...\n       bomsmith cdx-tables\n       bomsmith rules\n       bomsmith rules-to-spdx2\n       bomsmith spdx2-convert (json|tv) (json|tv) FILE\n       bomsmith read-jsonld CONTEXT FILE --nt\n       bomsmith jsonld-roundtrip CONTEXT FILE --write";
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
        Ok(code) => code,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(REFUSED)
        }
    }
}

fn run(arguments: &[String]) -> Result<ExitCode, String> {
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
        ["convert", "cdx", context, input, output, report] => {
            convert_cyclonedx(context, input, output, report)
        }
        ["convert", "spdx3-to-cdx", context, input, output, report] => {
            convert_to_cyclonedx(context, input, output, report)
        }
        ["convert", "spdx3", context, input, output, report] => {
            return convert_to_spdx2(context, input, output, report, None);
        }
        [
            "convert",
            "spdx3",
            context,
            input,
            output,
            report,
            "--tv",
            tag_value,
        ] => return convert_to_spdx2(context, input, output, report, Some(tag_value)),
        ["cdx-json", ref files @ ..] => return read_and_write_cyclonedx(files),
        ["cdx-tables"] => print(&cdx::tables::tables()),
        ["rules-to-spdx2"] => print(&spdx3_to_spdx2::rules::rules()),
        ["tables"] => print(&mapping::tables()),
        ["rules"] => print(&rules::rules()),
        _ => Err(USAGE.to_owned()),
    }?;
    Ok(ExitCode::SUCCESS)
}

fn convert_cyclonedx(context: &str, input: &str, output: &str, report: &str) -> Result<(), String> {
    let cdx::Input {
        fields,
        spec_version,
        lone_surrogates,
    } = cdx::read(&file_bytes(input)?).map_err(|e| format!("{input}: {e}"))?;
    if *spec_version < *"1.6" {
        eprintln!("{input}: warning: CycloneDX {spec_version} is read as 1.6");
    }
    let name = Path::new(input)
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or(input);
    let graph = cdx_to_spdx3::convert(&fields, name);
    write_file(output, &spdx3_text(&read_context(context)?, &graph)?)?;
    let loss = |(path, value): &(String, Json)| {
        Json::object([
            ("pattern", "cdx-to-spdx3/lone-surrogate".into()),
            ("location", path.as_str().into()),
            ("detail", Json::Text(value.to_string())),
        ])
    };
    let losses = Json::Array(lone_surrogates.iter().map(loss).collect());
    write_file(
        report,
        &format!("{}\n", Json::object([("losses", losses)]).pretty(&[])),
    )
}

fn convert_to_cyclonedx(
    context: &str,
    input: &str,
    output: &str,
    report: &str,
) -> Result<(), String> {
    let context = read_context(context)?;
    let bytes = file_bytes(input)?;
    let graph = spdx3::read(&context, &bytes).map_err(|e| format!("{input}: {e}"))?;
    let classes = spdx3::classes(&json::parse(MODEL)?);
    let conversion =
        spdx3_to_cdx::convert(&graph, &classes).map_err(|e| format!("{input}: {e}"))?;
    write_file(output, &conversion.output)?;
    let losses = conversion.report(&context, &graph, &bytes)?;
    write_file(report, &format!("{}\n", losses.pretty(&[])))
}

fn convert_to_spdx2(
    context: &str,
    input: &str,
    output: &str,
    report: &str,
    tag_value_output: Option<&str>,
) -> Result<ExitCode, String> {
    let context = read_context(context)?;
    let bytes = file_bytes(input)?;
    let graph = spdx3::read(&context, &bytes).map_err(|e| format!("{input}: {e}"))?;
    let classes = spdx3::classes(&json::parse(MODEL)?);
    let mut conversion = spdx3_to_spdx2::convert(&graph, &classes);
    spdx3_to_spdx2::unread::lose_unread(&mut conversion, &context, &graph, &bytes)?;
    let document = &conversion.document;
    write_file(output, &format!("{}\n", document.to_json().pretty(&[])))?;
    let report_json = spdx3_to_spdx2::report::report(&conversion);
    let report_text = report_json.pretty(&spdx3_to_spdx2::report::KEY_ORDER);
    write_file(report, &format!("{report_text}\n"))?;
    let is_writable = tag_value::is_writable(document);
    let count = |list: &str| {
        report_json
            .get(list)
            .and_then(Json::as_array)
            .map_or(0, <[Json]>::len)
    };
    print(&format!(
        "valid2=true\ttvOk={is_writable}\tlosses={}\tsynthesized={}\n",
        count("losses"),
        count("synthesized")
    ))?;
    let Some(path) = tag_value_output else {
        return Ok(ExitCode::SUCCESS);
    };
    if is_writable {
        write_file(path, &tag_value::write(document))?;
        return Ok(ExitCode::SUCCESS);
    }
    if std::fs::exists(path).map_err(|e| format!("{path}: {e}"))? {
        std::fs::remove_file(path).map_err(|e| format!("{path}: {e}"))?;
    }
    eprintln!("{path}: the document cannot be written as tag-value");
    Ok(ExitCode::FAILURE)
}

fn read_and_write_cyclonedx(files: &[&str]) -> Result<ExitCode, String> {
    let mut code = ExitCode::SUCCESS;
    for file in files {
        let (comes_back, row) = file_bytes(file)
            .and_then(|bytes| cdx::read_and_write(&bytes))
            .unwrap_or_else(|error| (false, format!("ERROR\t{error}")));
        print(&format!("{file}\t{row}\n"))?;
        if !comes_back {
            code = ExitCode::FAILURE;
        }
    }
    Ok(code)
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
    if let Some(folder) = Path::new(path).parent() {
        std::fs::create_dir_all(folder).map_err(|e| format!("{path}: {e}"))?;
    }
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
