mod comparison;
mod csaf_request;
mod signing;
mod validation;
mod vex;

use bomsmith_convert::spdx3_to_cdx::{self, TypeWithoutPurpose};
use bomsmith_convert::spdx3_to_spdx2::ScopedDependency;
use bomsmith_convert::{cdx_to_spdx3, mapping, package_url, spdx3_to_spdx2};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use bomsmith_compare::one_line;
use bomsmith_convert::loss_list::{self, Direction, Failure, LossList, with_content_labels};
use bomsmith_convert::spdx2_to_spdx3::unread::{self, Input};
use bomsmith_convert::spdx2_to_spdx3::{self, report, rules};
use bomsmith_fmt_cdx as cdx;
use bomsmith_fmt_spdx2::document::{Document, Value};
use bomsmith_fmt_spdx2::tag_value;
use bomsmith_fmt_spdx3::{self as spdx3, Model};
use bomsmith_model::graph::{Graph, Term};
use bomsmith_model::json::{self, Json, List};
use bomsmith_model::n_triples;
use validation::Files;

const REFUSED: u8 = 2;
const HAS_LOSSES: u8 = 3;
const LOSS_LIST_SCHEMA: &str = include_str!("../loss-list.schema.json");
const USAGE: &str = "usage:
  bomsmith --help
  bomsmith --version
  bomsmith convert (json|tv|cdx) CONTEXT INPUT OUTPUT REPORT [--repeat-purl] [--nt FILE] [--verify] [--loss-list FILE] [--fail-on-loss]
  bomsmith convert spdx3 CONTEXT INPUT OUTPUT REPORT [--keep-dependency-scope] [--tv FILE] [--verify] [--loss-list FILE] [--fail-on-loss]
  bomsmith convert spdx3-to-cdx CONTEXT INPUT OUTPUT REPORT [--assume-library] [--loss-list FILE] [--fail-on-loss]
  bomsmith restore CONTEXT OUTPUT LOSSES RESTORED REPORT
  bomsmith validate (json|tv|cdx|spdx3) CONTEXT INPUT REPORT [--sarif FILE]
  bomsmith check (json|tv|cdx) CONTEXT INPUT REPORT --pack ID... [--sarif FILE]
  bomsmith check spdx3 CONTEXT INPUT REPORT [--pack ID]... [--sarif FILE]
  bomsmith diff CONTEXT OLD NEW REPORT
  bomsmith drift CONTEXT APPROVED CURRENT REPORT [--policy FILE] [--sarif FILE]
  bomsmith merge CONTEXT OUTPUT REPORT [--policy FILE] [--name NAME] [--namespace IRI] OLD NEW...
  bomsmith slice CONTEXT INPUT OUTPUT REPORT --root COMPONENT... [--up] [--depth N] [--type TYPE...] [--scope SCOPE...] [--drop-references] [--name NAME] [--namespace IRI]
  bomsmith notice CONTEXT INPUT OUTPUT REPORT [--format (txt|csv|html|md)]... [--license-texts DIR] [--files] [--fail-on-missing]
  bomsmith sign INPUT SIGNATURE --key FILE
  bomsmith verify INPUT SIGNATURE --key FILE
  bomsmith vex validate CONTEXT INPUT REPORT [--sarif FILE]
  bomsmith vex to-spdx3 CONTEXT INPUT OUTPUT REPORT
  bomsmith vex extract CONTEXT SBOM REPORT [--openvex FILE] [--csaf FILE [CSAF OPTIONS]] [--sbom FILE]
  bomsmith vex diff CONTEXT OLD NEW REPORT
  bomsmith vex drift CONTEXT VEX SBOM REPORT [--approved FILE] [--detected FILE]... [--policy FILE] [--sarif FILE]
  bomsmith vex merge CONTEXT OUTPUT REPORT --to (openvex|csaf|spdx3) [--policy FILE] [CSAF OPTIONS] INPUT INPUT...
  OLD NEW... of merge: two or more SBOMs, from the oldest to the newest
  CSAF OPTIONS: [--previous FILE] [--publisher-name TEXT] [--publisher-namespace IRI] [--publisher-category CATEGORY] [--title TEXT] [--tracking-id ID] [--tracking-status (draft|final|interim)] [--revision-summary TEXT] [--note CVE=TEXT]... [--default-note TEXT]
  bomsmith loss-list-schema
  bomsmith tables
  bomsmith cdx-json FILE...
  bomsmith cdx-tables
  bomsmith rules
  bomsmith rules-to-spdx2
  bomsmith spdx2-convert (json|tv) (json|tv) FILE
  bomsmith read-jsonld CONTEXT FILE --nt
  bomsmith jsonld-roundtrip CONTEXT FILE --write";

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
            let lines: Vec<String> = message.lines().map(one_line).collect();
            let _ = writeln!(std::io::stderr(), "{}", lines.join("\n"));
            ExitCode::from(REFUSED)
        }
    }
}

fn run(arguments: &[String]) -> Result<ExitCode, String> {
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match arguments[..] {
        ["--help"] => print(&format!("{USAGE}\n")),
        ["--version"] => print(concat!("bomsmith ", env!("CARGO_PKG_VERSION"), "\n")),
        ["read-jsonld", context, file, "--nt"] => {
            print_triples_without_blank_nodes(&read_graph(&read_model(context)?, file)?)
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
                document.to_json().pretty(&[])
            })
        }
        ["jsonld-roundtrip", context, file, "--write"] => {
            let model = read_model(context)?;
            let graph = read_graph(&model, file)?;
            print(&model.write_text(&graph))
        }
        [
            "convert",
            from @ ("json" | "tv" | "spdx3" | "cdx" | "spdx3-to-cdx"),
            context,
            input,
            output,
            report,
            ref options @ ..,
        ] => {
            let command = Convert {
                model: read_model(context)?,
                input,
                output,
                report,
                options: Options::parse(from, options).ok_or(USAGE)?,
            };
            return command.run(from);
        }
        ["restore", context, output, losses, restored, report] => {
            restore(context, output, losses, restored, report)
        }
        [
            "validate",
            format @ ("json" | "tv" | "cdx" | "spdx3"),
            context,
            input,
            report,
            ref options @ ..,
        ] => {
            let files = Files {
                format,
                input,
                report,
            };
            return validation::validate(&files, context, options);
        }
        [
            "check",
            format @ ("json" | "tv" | "cdx" | "spdx3"),
            context,
            input,
            report,
            ref options @ ..,
        ] => {
            let files = Files {
                format,
                input,
                report,
            };
            return validation::check_packs(&files, context, options);
        }
        ["diff", context, old, new, report] => comparison::diff(context, old, new, report),
        [
            "drift",
            context,
            approved,
            current,
            report,
            ref options @ ..,
        ] => {
            return comparison::drift(context, approved, current, report, options);
        }
        ["slice", context, input, output, report, ref rest @ ..] => {
            comparison::slice(context, input, output, report, rest)
        }
        ["sign", input, signature, "--key", key] => return signing::sign(input, signature, key),
        ["verify", input, signature, "--key", key] => {
            return signing::verify(input, signature, key);
        }
        ["notice", context, input, output, report, ref rest @ ..] => {
            return comparison::notice(context, input, output, report, rest);
        }
        ["merge", context, output, report, ref rest @ ..] => {
            return comparison::merge(context, output, report, rest);
        }
        ["vex", ref rest @ ..] => return vex::run(rest),
        ["loss-list-schema"] => print(LOSS_LIST_SCHEMA),
        ["cdx-json", ref files @ ..] => return read_and_write_cyclonedx(files),
        ["cdx-tables"] => print(&cdx::tables::tables()),
        ["rules-to-spdx2"] => print(&spdx3_to_spdx2::rules::rules()),
        ["tables"] => print(&mapping::tables()),
        ["rules"] => print(&rules::rules()),
        _ => Err(USAGE.to_owned()),
    }?;
    Ok(ExitCode::SUCCESS)
}

#[derive(Default)]
struct Options<'a> {
    tag_value: Option<&'a str>,
    n_triples: Option<&'a str>,
    verifies: bool,
    repeats_purl: bool,
    without_purpose: TypeWithoutPurpose,
    scoped_dependency: ScopedDependency,
    loss_list: Option<&'a str>,
    fails_on_loss: bool,
}

/// `SOURCE_DATE_EPOCH` is the variable of <https://reproducible-builds.org/specs/source-date-epoch/>.
fn time_of_run() -> Result<String, String> {
    let seconds = match std::env::var_os("SOURCE_DATE_EPOCH") {
        Some(seconds) => seconds.to_str().and_then(|seconds| seconds.parse().ok()),
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|now| now.as_secs()),
    };
    seconds
        .and_then(cdx_to_spdx3::of_unix_seconds)
        .ok_or("SOURCE_DATE_EPOCH or the clock gives no time from 1970 to 9999".to_owned())
}

impl<'a> Options<'a> {
    fn parse(from: &str, mut arguments: &[&'a str]) -> Option<Options<'a>> {
        let mut options = Options::default();
        while let [option, rest @ ..] = arguments {
            arguments = rest;
            let mut file = || {
                let (file, rest) = arguments.split_first()?;
                arguments = rest;
                Some(*file)
            };
            match *option {
                "--loss-list" => options.loss_list = Some(file()?),
                "--fail-on-loss" => options.fails_on_loss = true,
                "--tv" if from == "spdx3" => options.tag_value = Some(file()?),
                "--nt" if matches!(from, "json" | "tv" | "cdx") => {
                    options.n_triples = Some(file()?);
                }
                "--repeat-purl" if matches!(from, "json" | "tv" | "cdx") => {
                    options.repeats_purl = true;
                }
                "--assume-library" if from == "spdx3-to-cdx" => {
                    options.without_purpose = TypeWithoutPurpose::Library;
                }
                "--keep-dependency-scope" if from == "spdx3" => {
                    options.scoped_dependency = ScopedDependency::OfScope;
                }
                "--verify" if from != "spdx3-to-cdx" => options.verifies = true,
                _ => return None,
            }
        }
        Some(options)
    }
}

struct Convert<'a> {
    model: Model,
    input: &'a str,
    output: &'a str,
    report: &'a str,
    options: Options<'a>,
}

impl Convert<'_> {
    fn run(&self, from: &str) -> Result<ExitCode, String> {
        let bytes = file_bytes(self.input)?;
        match from {
            "cdx" => self.cyclonedx_to_spdx3(&bytes),
            "spdx3-to-cdx" => self.spdx3_to_cyclonedx(&bytes),
            "spdx3" => self.spdx3_to_spdx2(&bytes),
            _ => self.spdx2_to_spdx3(from == "tv", &bytes),
        }
    }

    fn at_input<T>(&self, read: Result<T, String>) -> Result<T, String> {
        read.map_err(|e| format!("{}: {e}", self.input))
    }

    fn write_report(&self, lists: Vec<List>, key_order: &[&str]) -> Result<(), String> {
        let mut file = BufWriter::new(new_file(self.report)?);
        json::write_lists(&mut file, key_order, lists)
            .and_then(|()| file.flush())
            .map_err(|e| format!("{}: {e}", self.report))
    }

    fn spdx2_to_spdx3(&self, is_tag_value: bool, bytes: &[u8]) -> Result<ExitCode, String> {
        let input = self.at_input(if is_tag_value {
            unread::read_tag_value(bytes)
        } else {
            unread::read_json(bytes)
        })?;
        let mut conversion = spdx2_to_spdx3::convert(&input.document);
        if self.options.repeats_purl {
            package_url::repeat_as_identifier(&mut conversion.graph);
        }
        let output = self.model.write_text(&conversion.graph);
        let losses = self.loss_list(|| {
            loss_list::from_spdx2(&input, is_tag_value, bytes, &conversion, &output)
        })?;
        write_file(self.output, &output)?;
        self.write_report(
            report::report(&conversion, &input.losses),
            &report::KEY_ORDER,
        )?;
        let has_losses = !(conversion.losses.is_empty() && input.losses.is_empty());
        let code = self.write_losses(Direction::Spdx2ToSpdx3, has_losses, losses)?;
        self.finish_spdx3(&conversion.graph, &output, code)
    }

    fn cyclonedx_to_spdx3(&self, bytes: &[u8]) -> Result<ExitCode, String> {
        let input = self.at_input(cdx::read(bytes))?;
        if *input.spec_version < *"1.6" {
            eprintln!(
                "{}: warning: CycloneDX {} is read as 1.6",
                self.input, input.spec_version
            );
        }
        let mut graph =
            cdx_to_spdx3::convert(&input.fields, file_name(self.input), Some(&time_of_run()?));
        if self.options.repeats_purl {
            package_url::repeat_as_identifier(&mut graph);
        }
        let output = self.model.write_text(&graph);
        let loss = |(path, value): &(String, Json)| {
            Json::object([
                ("pattern", "cdx-to-spdx3/lone-surrogate".into()),
                ("location", path.as_str().into()),
                ("detail", Json::Text(value.to_string())),
            ])
        };
        let reported: Vec<Json> = input.lone_surrogates.iter().map(loss).collect();
        let has_losses = !reported.is_empty();
        let losses =
            self.loss_list(|| Ok(loss_list::from_cyclonedx(input, bytes, &graph, &output)))?;
        write_file(self.output, &output)?;
        self.write_report(vec![("losses", Box::new(reported.into_iter()))], &[])?;
        let code = self.write_losses(Direction::CycloneDxToSpdx3, has_losses, losses)?;
        self.finish_spdx3(&graph, &output, code)
    }

    fn spdx3_to_cyclonedx(&self, bytes: &[u8]) -> Result<ExitCode, String> {
        let graph = self.at_input(spdx3::read(&self.model.context, bytes))?;
        let conversion = self.at_input(spdx3_to_cdx::convert(
            &graph,
            &self.model.classes,
            self.options.without_purpose,
        ))?;
        let reported = conversion.reported_losses(&self.model.context, &graph, bytes)?;
        let has_losses = !reported.is_empty();
        let losses =
            self.loss_list(|| loss_list::to_cyclonedx(&self.model, graph, bytes, &conversion))?;
        write_file(self.output, &conversion.output)?;
        self.write_report(vec![("losses", Box::new(reported.into_iter()))], &[])?;
        self.write_losses(Direction::Spdx3ToCycloneDx, has_losses, losses)
    }

    fn spdx3_to_spdx2(&self, bytes: &[u8]) -> Result<ExitCode, String> {
        let graph = self.at_input(spdx3::read(&self.model.context, bytes))?;
        let mut conversion =
            spdx3_to_spdx2::convert(&graph, &self.model.classes, self.options.scoped_dependency);
        let context = &self.model.context;
        let unread = spdx3_to_spdx2::unread::lose_unread(&mut conversion, context, &graph, bytes)?;
        let output = conversion.document.to_json().pretty(&[]);
        let losses = self.loss_list(|| {
            Ok(loss_list::to_spdx2(
                graph,
                bytes,
                &conversion,
                unread,
                &output,
            ))
        })?;
        write_file(self.output, &output)?;
        let report = spdx3_to_spdx2::report::Report::new(&conversion);
        self.write_report(report.lists(), &spdx3_to_spdx2::report::KEY_ORDER)?;
        let has_losses = !conversion.losses.is_empty();
        let code = self.write_losses(Direction::Spdx3ToSpdx2, has_losses, losses)?;
        let document = &conversion.document;
        let is_writable = tag_value::is_writable(document);
        print(&format!(
            "valid2=true\ttvOk={is_writable}\tlosses={}\tsynthesized={}\n",
            report.loss_count(),
            report.synthesized.len()
        ))?;
        let text = is_writable.then(|| tag_value::write(document));
        if let Some(path) = self.options.tag_value {
            match &text {
                Some(text) => write_file(path, text)?,
                None => {
                    if std::fs::exists(path).map_err(|e| format!("{path}: {e}"))? {
                        std::fs::remove_file(path).map_err(|e| format!("{path}: {e}"))?;
                    }
                    eprintln!("{path}: the document cannot be written as tag-value");
                    return Ok(ExitCode::FAILURE);
                }
            }
        }
        if self.options.verifies {
            let read = Document::from_sbom(&json::parse(output.as_bytes())?);
            if read.as_ref() != Ok(document) {
                eprintln!("{}: the document does not read back", self.output);
                return Ok(ExitCode::FAILURE);
            }
            if let Some(text) = text
                && tag_value::read(&text)?.0 != tag_value::normal_form(document)
            {
                eprintln!("{}: the tag-value text does not read back", self.output);
                return Ok(ExitCode::FAILURE);
            }
        }
        Ok(code)
    }

    fn loss_list<'c>(
        &self,
        conversion: impl FnOnce() -> Result<loss_list::Conversion<'c>, String>,
    ) -> Result<Option<LossList>, String> {
        if self.options.loss_list.is_none() && !self.options.fails_on_loss {
            return Ok(None);
        }
        self.at_input(conversion()?.loss_list(&self.model))
            .map(Some)
    }

    fn write_losses(
        &self,
        direction: Direction,
        has_losses: bool,
        losses: Option<LossList>,
    ) -> Result<ExitCode, String> {
        let name = direction.name();
        let Some(losses) = losses else {
            if has_losses {
                eprintln!(
                    "bomsmith: {name}: the report lists losses. Use --loss-list FILE to keep the lost values."
                );
            }
            return Ok(ExitCode::SUCCESS);
        };
        let total = losses.total();
        if let Some(path) = self.options.loss_list {
            write_file(path, &losses.text)?;
        } else if total > 0 {
            let counts = losses.counts.iter();
            let counts: Vec<String> = counts
                .map(|(kind, count)| format!("{kind} {count}"))
                .collect();
            eprintln!("bomsmith: {name}: {total} losses ({})", counts.join(", "));
        }
        Ok(if self.options.fails_on_loss && total > 0 {
            ExitCode::from(HAS_LOSSES)
        } else {
            ExitCode::SUCCESS
        })
    }

    fn finish_spdx3(
        &self,
        graph: &Graph,
        output: &str,
        code: ExitCode,
    ) -> Result<ExitCode, String> {
        if let Some(path) = self.options.n_triples {
            write_file(path, &n_triples::write(graph))?;
        }
        if self.options.verifies {
            let read = spdx3::read(&self.model.context, output.as_bytes())?;
            let triples = |graph| n_triples::write(&with_content_labels(graph));
            if triples(&read) != triples(graph) {
                eprintln!("{}: the document does not read back", self.output);
                return Ok(ExitCode::FAILURE);
            }
        }
        Ok(code)
    }
}

fn restore(
    context: &str,
    output: &str,
    losses: &str,
    restored: &str,
    report: &str,
) -> Result<(), String> {
    let model = read_model(context)?;
    let restoration = loss_list::restore(&model, &file_bytes(output)?, &file_bytes(losses)?)
        .map_err(|failure| match failure {
            Failure::Output(message) => format!("{output}: {message}"),
            Failure::LossList(message) => format!("{losses}: {message}"),
        })?;
    if !restoration.is_output_unchanged {
        eprintln!(
            "{output}: warning: not the bytes that {losses} names, so the result can differ from the input"
        );
    }
    match &restoration.lost_edits {
        Ok(0) => {}
        Ok(count) => eprintln!(
            "{output}: warning: a conversion of {restored} differs from the changed file in {count} values. {report} lists them in lostEdits."
        ),
        Err(reason) => eprintln!(
            "{output}: warning: no check whether {restored} gives back every value of the changed file: {reason}"
        ),
    }
    write_file(restored, &restoration.document)?;
    write_file(report, &restoration.report)?;
    print(&format!(
        "givesInputBack={}\tapplied={}\tnotApplied={}\n",
        restoration.gives_input_back, restoration.applied, restoration.not_applied
    ))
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

fn read_model(path: &str) -> Result<Model, String> {
    Model::with_context(&json::parse(&file_bytes(path)?)?).map_err(|e| format!("{path}: {e}"))
}

fn file_name(path: &str) -> &str {
    let name = Path::new(path).file_name().and_then(OsStr::to_str);
    name.unwrap_or(path)
}

fn read_graph(model: &Model, path: &str) -> Result<Graph, String> {
    spdx3::read(&model.context, &file_bytes(path)?).map_err(|e| format!("{path}: {e}"))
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

fn new_file(path: &str) -> Result<File, String> {
    if let Some(folder) = Path::new(path).parent() {
        std::fs::create_dir_all(folder).map_err(|e| format!("{path}: {e}"))?;
    }
    File::create(path).map_err(|e| format!("{path}: {e}"))
}

fn write_file(path: &str, text: &str) -> Result<(), String> {
    new_file(path)?
        .write_all(text.as_bytes())
        .map_err(|e| format!("{path}: {e}"))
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
