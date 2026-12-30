use std::collections::HashSet;
use std::process::ExitCode;

use bomsmith_compare::Settings;
use bomsmith_fmt_spdx3::Model;
use bomsmith_model::json::{self, Json, Number};
use bomsmith_validate::{Format, check_schema};
use bomsmith_vex::{AuthorPolicy, DriftInputs, Identity, Input, REPORT_KEYS, Read, Report};
use bomsmith_vex::{read_openvex, without_security, write_openvex};

use super::comparison::{is_spdx3, read_graph, read_policy};
use super::validation::Files;
use super::{USAGE, file_bytes, file_name, print, read_model, time_of_run, write_file};

pub(super) fn run(arguments: &[&str]) -> Result<ExitCode, String> {
    match *arguments {
        ["validate", _context, input, report, ref options @ ..] => {
            let sarif = match options {
                [] => None,
                ["--sarif", file] => Some(*file),
                _ => return Err(USAGE.to_owned()),
            };
            validate(input, report, sarif)
        }
        ["to-spdx3", context, input, output, report] => to_spdx3(context, input, output, report),
        ["extract", context, sbom, report, ref options @ ..] => {
            extract(context, sbom, report, options)
        }
        ["diff", context, old, new, report] => diff(context, old, new, report),
        ["drift", context, vex, sbom, report, ref options @ ..] => {
            drift(context, [vex, sbom, report], options)
        }
        ["merge", context, output, report, ref rest @ ..] => merge(context, output, report, rest),
        _ => Err(USAGE.to_owned()),
    }
}

fn format_of(json: &Json) -> Result<Format, String> {
    let context = json.get("@context").map(Json::to_string);
    let context = context.unwrap_or_default();
    let is_openvex = context.starts_with("\"https://openvex.dev/ns") && has(json, "statements");
    let is_cyclonedx = json.get("bomFormat").and_then(Json::as_text) == Some("CycloneDX");
    let formats = [
        (is_openvex, Format::OpenVex),
        (is_cyclonedx, Format::CycloneDx),
        (!is_openvex && is_spdx3(json), Format::Spdx3),
    ];
    let mut fits = formats.into_iter().filter(|(fits, _)| *fits);
    match (fits.next(), fits.next()) {
        (Some((_, format)), None) => Ok(format),
        (None, _) => Err("neither OpenVEX, CycloneDX, nor SPDX 3".to_owned()),
        _ => Err("the file has the marks of more than one format".to_owned()),
    }
}

fn has(json: &Json, list: &str) -> bool {
    json.get(list).is_some_and(|list| list.as_array().is_some())
}

fn read(input: &str) -> Result<(Vec<u8>, Format), String> {
    let bytes = file_bytes(input)?;
    let format = json::parse_sbom(&bytes).and_then(|json| format_of(&json));
    Ok((bytes, format.map_err(|e| format!("{input}: {e}"))?))
}

fn validate(input: &str, report: &str, sarif: Option<&str>) -> Result<ExitCode, String> {
    let (bytes, format) = read(input)?;
    let outcome = check_schema(format, &bytes).map_err(|e| format!("{input}: {e}"))?;
    let files = Files {
        format: "vex",
        input,
        report,
    };
    files.write(vec![outcome], sarif)
}

fn to_spdx3(context: &str, input: &str, output: &str, report: &str) -> Result<ExitCode, String> {
    let (bytes, format) = read(input)?;
    if format != Format::OpenVex {
        return Err(format!("{input}: `vex to-spdx3` reads OpenVEX"));
    }
    let read = read_openvex(&bytes, &time_of_run()?).map_err(|e| format!("{input}: {e}"))?;
    write_file(output, &read_model(context)?.write_text(&read.graph))?;
    write_file(report, &read.report.to_json().pretty(&REPORT_KEYS))?;
    let (losses, warnings) = (read.report.losses.len(), read.report.warnings.len());
    print(&format!(
        "statements={} losses={losses} warnings={warnings}\n",
        read.report.statement_count
    ))?;
    Ok(ExitCode::SUCCESS)
}

fn extract(
    context: &str,
    sbom: &str,
    report: &str,
    mut options: &[&str],
) -> Result<ExitCode, String> {
    let (mut openvex, mut rest) = (None, None);
    while let [option, file, others @ ..] = options {
        let slot = match *option {
            "--openvex" => &mut openvex,
            "--sbom" => &mut rest,
            _ => return Err(USAGE.to_owned()),
        };
        if slot.replace(*file).is_some() {
            return Err(USAGE.to_owned());
        }
        options = others;
    }
    let openvex = openvex.filter(|_| options.is_empty()).ok_or(USAGE)?;
    let files: Vec<&str> = [sbom, report, openvex].into_iter().chain(rest).collect();
    let places = files.iter().map(|file| std::path::absolute(file).ok());
    if places.collect::<HashSet<_>>().len() < files.len() {
        return Err("SBOM, REPORT, --openvex, and --sbom need four different files".to_owned());
    }
    let model = read_model(context)?;
    let time = time_of_run()?;
    let mut graph = read_graph(sbom, file_name(sbom), Some(&time), &model)?.1;
    let at_sbom = |e| format!("{sbom}: {e}");
    let written = write_openvex(&graph, Identity::OfSource).map_err(at_sbom)?;
    let mut removed = Vec::new();
    if let Some(rest) = rest {
        let count = without_security(&mut graph).map_err(at_sbom)?;
        write_file(rest, &model.write_text(&graph))?;
        removed.extend(count);
    }
    write_file(openvex, &written.text)?;
    let count = |(class, count): (String, usize)| (class, Json::Number(Number::from_count(count)));
    let removed = Json::Object(removed.into_iter().map(count).collect());
    let report_of_openvex = written.report.to_json();
    let json = Json::object([("openvex", report_of_openvex), ("removed", removed)]);
    write_file(report, &json.pretty(&REPORT_KEYS))?;
    print(&format!(
        "statements={} losses={} warnings={}\n",
        written.report.statement_count,
        written.report.losses.len(),
        written.report.warnings.len()
    ))?;
    Ok(ExitCode::SUCCESS)
}

fn read_as_graph(input: &str, time: &str, model: &Model) -> Result<Read, String> {
    let (bytes, format) = read(input)?;
    if format == Format::OpenVex {
        return read_openvex(&bytes, time).map_err(|e| format!("{input}: {e}"));
    }
    Ok(Read {
        graph: read_graph(input, file_name(input), Some(time), model)?.1,
        report: Report::default(),
    })
}

fn report_of_input(input: &str, report: &Report) -> Json {
    let Json::Object(mut fields) = report.to_json() else {
        return Json::Null;
    };
    fields.insert("input".to_owned(), input.into());
    Json::Object(fields)
}

fn diff(context: &str, old: &str, new: &str, report: &str) -> Result<ExitCode, String> {
    let model = read_model(context)?;
    let time = time_of_run()?;
    let of_old = read_as_graph(old, &time, &model)?;
    let of_new = read_as_graph(new, &time, &model)?;
    let diff = bomsmith_vex::diff(&of_old.graph, &of_new.graph, &model.classes);
    let Json::Object(mut json) = diff.report() else {
        return Err("the report is no object".to_owned());
    };
    let inputs = [(old, &of_old.report), (new, &of_new.report)];
    let inputs = inputs.map(|(input, report)| report_of_input(input, report));
    json.insert("inputs".to_owned(), Json::Array(inputs.into()));
    write_file(report, &Json::Object(json).pretty(&REPORT_KEYS))?;
    print(&diff.summary())?;
    Ok(ExitCode::SUCCESS)
}

fn drift(
    context: &str,
    [vex, sbom, report]: [&str; 3],
    mut options: &[&str],
) -> Result<ExitCode, String> {
    let (mut approved, mut policy, mut sarif) = (None, None, None);
    let mut detected = Vec::new();
    while let [option, rest @ ..] = options {
        let (file, rest) = rest.split_first().ok_or(USAGE)?;
        options = rest;
        let slot = match *option {
            "--approved" => &mut approved,
            "--policy" => &mut policy,
            "--sarif" => &mut sarif,
            "--detected" => {
                detected.push(*file);
                continue;
            }
            _ => return Err(USAGE.to_owned()),
        };
        if slot.replace(*file).is_some() {
            return Err(USAGE.to_owned());
        }
    }
    let policy = match policy {
        None => AuthorPolicy::default(),
        Some(path) => read_policy(path, AuthorPolicy::parse)?,
    };
    let model = read_model(context)?;
    let time = time_of_run()?;
    let graph = |input: &str| Ok::<_, String>(read_as_graph(input, &time, &model)?.graph);
    let sbom_graph = |input: &str| {
        let read = read_graph(input, file_name(input), Some(&time), &model)?;
        Ok::<_, String>(read.1)
    };
    let approved = approved.map(sbom_graph).transpose()?;
    let detected = detected.into_iter().map(graph);
    let detected = detected.collect::<Result<Vec<_>, _>>()?;
    let inputs = DriftInputs {
        vex: (vex, &graph(vex)?),
        sbom: &sbom_graph(sbom)?,
        approved: approved.as_ref(),
        detected: &detected,
    };
    let outcome = bomsmith_vex::drift(&inputs, &policy, &model.classes)?;
    for diagnostic in &outcome.diagnostics {
        print(&format!("{}: {}\n", diagnostic.rule, diagnostic.message))?;
    }
    let files = Files {
        format: "vex",
        input: vex,
        report,
    };
    files.write(vec![outcome], sarif)
}

fn merge(context: &str, output: &str, report: &str, mut rest: &[&str]) -> Result<ExitCode, String> {
    let (mut to, mut policy, mut inputs) = (None, None, Vec::new());
    while let [first, others @ ..] = rest {
        rest = others;
        let slot = match *first {
            "--to" => &mut to,
            "--policy" => &mut policy,
            option if option.starts_with("--") => return Err(USAGE.to_owned()),
            input => {
                inputs.push(input);
                continue;
            }
        };
        let (value, others) = rest.split_first().ok_or(USAGE)?;
        if slot.replace(*value).is_some() {
            return Err(USAGE.to_owned());
        }
        rest = others;
    }
    let to = to
        .filter(|to| ["openvex", "spdx3"].contains(to))
        .ok_or(USAGE)?;
    if inputs.len() < 2 {
        return Err(USAGE.to_owned());
    }
    let policy = match policy {
        None => AuthorPolicy::default(),
        Some(path) => read_policy(path, AuthorPolicy::parse)?,
    };
    let model = read_model(context)?;
    let time = time_of_run()?;
    let inputs = inputs.into_iter().map(|input| {
        Ok(Input {
            name: input.to_owned(),
            read: read_as_graph(input, &time, &model)?,
        })
    });
    let settings = Settings {
        name: None,
        namespace: None,
        time: &time,
        classes: &model.classes,
        has_one_value: &|property| model.has_one_value(property),
    };
    let inputs = inputs.collect::<Result<_, String>>()?;
    let merged = bomsmith_vex::merge(inputs, &policy, &settings)?;
    let mut of_output = None;
    if let Some(graph) = &merged.graph {
        let text = if to == "openvex" {
            let written = write_openvex(graph, Identity::New)?;
            of_output = Some(written.report);
            written.text
        } else {
            model.write_text(graph)
        };
        write_file(output, &text)?;
    }
    write_file(
        report,
        &merged.report(of_output.as_ref()).pretty(&REPORT_KEYS),
    )?;
    print(&merged.summary())?;
    Ok(match merged.graph {
        Some(_) => ExitCode::SUCCESS,
        None => ExitCode::from(1),
    })
}
