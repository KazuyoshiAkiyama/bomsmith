use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use bomsmith_compare::Settings;
use bomsmith_fmt_spdx3::Model;
use bomsmith_model::json::{self, Json, Number};
use bomsmith_validate::{Format, check_schema};
use bomsmith_vex::{AuthorPolicy, DriftInputs, Identity, Input, REPORT_KEYS, Read, Report};
use bomsmith_vex::{CSAF_CATEGORY, category_of_csaf, read_csaf};
use bomsmith_vex::{read_openvex, without_security, write_openvex};

use super::comparison::{is_spdx3, read_graph, read_policy};
use super::csaf_request::{CsafInput, CsafOptions};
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
    let is_csaf = json.get("document").is_some_and(|document| {
        ["category", "csaf_version"]
            .iter()
            .all(|field| document.get(field).is_some())
    });
    let formats = [
        (is_openvex, Format::OpenVex),
        (is_csaf, Format::Csaf),
        (is_cyclonedx, Format::CycloneDx),
        (!is_openvex && is_spdx3(json), Format::Spdx3),
    ];
    let mut fits = formats.into_iter().filter(|(fits, _)| *fits);
    match (fits.next(), fits.next()) {
        (Some((_, format)), None) => Ok(format),
        (None, _) => Err("neither OpenVEX, CSAF, CycloneDX, nor SPDX 3".to_owned()),
        _ => Err("the file has the marks of more than one format".to_owned()),
    }
}

/// Fails when an output would replace an input or another output.
fn check_places<'f>(
    outputs: impl IntoIterator<Item = Option<&'f str>>,
    inputs: impl IntoIterator<Item = Option<&'f str>>,
) -> Result<(), String> {
    let is_device = |file: &&str| fs::metadata(file).is_ok_and(|of| !of.is_file());
    let mut known: HashSet<PathBuf> = inputs.into_iter().flatten().map(place).collect();
    for output in outputs.into_iter().flatten().filter(|of| !is_device(of)) {
        if !known.insert(place(output)) {
            return Err(format!(
                "{output}: an output needs a file that no other argument names"
            ));
        }
    }
    Ok(())
}

/// The path without symbolic links, also for a file that does not exist yet.
fn place(file: &str) -> PathBuf {
    let path = Path::new(file);
    fs::canonicalize(path).unwrap_or_else(|_| {
        let parent = path.parent().filter(|of| !of.as_os_str().is_empty());
        let parent = fs::canonicalize(parent.unwrap_or(Path::new("."))).unwrap_or_default();
        parent.join(path.file_name().unwrap_or_default())
    })
}

fn has(json: &Json, list: &str) -> bool {
    json.get(list).is_some_and(|list| list.as_array().is_some())
}

struct VexFile {
    bytes: Vec<u8>,
    format: Format,
    is_ignored: bool,
}

fn open(input: &str) -> Result<VexFile, String> {
    let bytes = file_bytes(input)?;
    let at = |e| format!("{input}: {e}");
    let json = json::parse_sbom(&bytes).map_err(at)?;
    let format = format_of(&json).map_err(at)?;
    let category = category_of_csaf(&json).filter(|_| format == Format::Csaf);
    let other = category.filter(|category| *category != CSAF_CATEGORY);
    if let Some(other) = other {
        eprintln!(
            "{input}: warning: the CSAF category is {other:?}, not {CSAF_CATEGORY}, so bomsmith ignores the VEX statements of this file"
        );
    }
    Ok(VexFile {
        bytes,
        format,
        is_ignored: other.is_some(),
    })
}

fn read(input: &str, file: &VexFile, time: &str) -> Result<Option<Read>, String> {
    let read = match file.format {
        _ if file.is_ignored => return Err(format!("{input}: the file has no VEX statement")),
        Format::OpenVex => read_openvex(&file.bytes, time),
        Format::Csaf => read_csaf(&file.bytes, time),
        _ => return Ok(None),
    };
    read.map(Some).map_err(|e| format!("{input}: {e}"))
}

fn validate(input: &str, report: &str, sarif: Option<&str>) -> Result<ExitCode, String> {
    check_places([Some(report), sarif], [Some(input)])?;
    let file = open(input)?;
    let outcome = check_schema(file.format, &file.bytes).map_err(|e| format!("{input}: {e}"))?;
    let files = Files {
        format: "vex",
        input,
        report,
    };
    files.write(vec![outcome], sarif)
}

fn to_spdx3(context: &str, input: &str, output: &str, report: &str) -> Result<ExitCode, String> {
    check_places([Some(output), Some(report)], [Some(context), Some(input)])?;
    let read = read(input, &open(input)?, &time_of_run()?)?;
    let read = read.ok_or_else(|| format!("{input}: `vex to-spdx3` reads OpenVEX and CSAF"))?;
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
    let (mut openvex, mut csaf, mut rest) = (None, None, None);
    let mut of_csaf = CsafOptions::default();
    while let [option, file, others @ ..] = options {
        let slot = match *option {
            "--openvex" => &mut openvex,
            "--csaf" => &mut csaf,
            "--sbom" => &mut rest,
            option => {
                of_csaf.set(option, file)?;
                options = others;
                continue;
            }
        };
        if slot.replace(*file).is_some() {
            return Err(USAGE.to_owned());
        }
        options = others;
    }
    let is_usable = csaf.is_some() || (openvex.is_some() && !of_csaf.is_used);
    if !options.is_empty() || !is_usable {
        return Err(USAGE.to_owned());
    }
    let outputs = [Some(report), openvex, csaf, rest];
    let inputs = [Some(context), Some(sbom), of_csaf.previous()];
    check_places(outputs, inputs)?;
    let model = read_model(context)?;
    let time = time_of_run()?;
    let mut graph = read_graph(sbom, file_name(sbom), Some(&time), &model)?.1;
    let at_sbom = |e| format!("{sbom}: {e}");
    let mut written = Vec::new();
    if let Some(file) = openvex {
        let openvex = write_openvex(&graph, Identity::OfSource).map_err(at_sbom)?;
        written.push(("openvex", file, openvex));
    }
    if let Some(file) = csaf {
        let input = CsafInput {
            graph: &graph,
            classes: &model.classes,
            identity: Identity::OfSource,
            time: &time,
        };
        written.push(("csaf", file, of_csaf.write(&input, file).map_err(at_sbom)?));
    }
    let mut removed = Vec::new();
    if let Some(rest) = rest {
        let count = without_security(&mut graph).map_err(at_sbom)?;
        write_file(rest, &model.write_text(&graph))?;
        removed.extend(count);
    }
    let count = |(class, count): (String, usize)| (class, Json::Number(Number::from_count(count)));
    let removed = Json::Object(removed.into_iter().map(count).collect());
    let mut json = Vec::new();
    for (format, file, written) in &written {
        write_file(file, &written.text)?;
        json.push(((*format).to_owned(), written.report.to_json()));
        print(&format!(
            "{format}: statements={} losses={} warnings={}\n",
            written.report.statement_count,
            written.report.losses.len(),
            written.report.warnings.len()
        ))?;
    }
    json.push(("removed".to_owned(), removed));
    let json = Json::Object(json.into_iter().collect());
    write_file(report, &json.pretty(&REPORT_KEYS))?;
    Ok(ExitCode::SUCCESS)
}

fn open_all<'i>(inputs: &[&'i str]) -> Result<Vec<(&'i str, VexFile)>, String> {
    let files = inputs.iter().map(|input| Ok((*input, open(input)?)));
    let files = files.filter(|file| file.as_ref().map_or(true, |(_, file)| !file.is_ignored));
    files.collect()
}

fn read_as_graph(input: &str, time: &str, model: &Model) -> Result<Read, String> {
    let file = open(input)?;
    read_file(input, &file, time, model)
}

fn read_file(input: &str, file: &VexFile, time: &str, model: &Model) -> Result<Read, String> {
    if let Some(read) = read(input, file, time)? {
        return Ok(read);
    }
    Ok(Read {
        graph: read_graph(input, file_name(input), Some(time), model)?.1,
        report: Report::default(),
    })
}

fn diff(context: &str, old: &str, new: &str, report: &str) -> Result<ExitCode, String> {
    check_places([Some(report)], [context, old, new].map(Some))?;
    let model = read_model(context)?;
    let time = time_of_run()?;
    let of_old = read_as_graph(old, &time, &model)?;
    let of_new = read_as_graph(new, &time, &model)?;
    let diff = bomsmith_vex::diff(&of_old.graph, &of_new.graph, &model.classes);
    let inputs = vec![of_old.report.of_input(old), of_new.report.of_input(new)];
    write_file(report, &diff.report(inputs).pretty(&REPORT_KEYS))?;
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
    let inputs = [Some(context), Some(vex), Some(sbom), approved, policy];
    let inputs = inputs.into_iter().chain(detected.iter().copied().map(Some));
    check_places([Some(report), sarif], inputs)?;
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
    let detected = open_all(&detected)?;
    let detected = detected
        .iter()
        .map(|(input, file)| Ok(read_file(input, file, &time, &model)?.graph));
    let detected = detected.collect::<Result<Vec<_>, String>>()?;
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
    let mut of_csaf = CsafOptions::default();
    while let [first, others @ ..] = rest {
        rest = others;
        let slot = match *first {
            "--to" => &mut to,
            "--policy" => &mut policy,
            option if option.starts_with("--") => {
                let (value, others) = rest.split_first().ok_or(USAGE)?;
                of_csaf.set(option, value)?;
                rest = others;
                continue;
            }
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
        .filter(|to| ["openvex", "csaf", "spdx3"].contains(to))
        .ok_or(USAGE)?;
    if inputs.len() < 2 || (of_csaf.is_used && to != "csaf") {
        return Err(USAGE.to_owned());
    }
    let others = [Some(context), policy, of_csaf.previous()].into_iter();
    let others = others.chain(inputs.iter().copied().map(Some));
    check_places([Some(output), Some(report)], others)?;
    let policy = match policy {
        None => AuthorPolicy::default(),
        Some(path) => read_policy(path, AuthorPolicy::parse)?,
    };
    let model = read_model(context)?;
    let time = time_of_run()?;
    let files = open_all(&inputs)?;
    if files.is_empty() {
        return Err("no input has a VEX statement".to_owned());
    }
    let inputs = files.iter().map(|(input, file)| {
        Ok(Input {
            name: (*input).to_owned(),
            read: read_file(input, file, &time, &model)?,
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
    let merged = bomsmith_vex::merge(inputs, &policy, &settings, to == "csaf")?;
    let mut of_output = None;
    if let Some(graph) = &merged.graph {
        let written = match to {
            "openvex" => Some(write_openvex(graph, Identity::New)?),
            "csaf" => {
                let input = CsafInput {
                    graph,
                    classes: &model.classes,
                    identity: Identity::New,
                    time: &time,
                };
                Some(of_csaf.write(&input, output)?)
            }
            _ => None,
        };
        let text = match written {
            Some(written) => {
                of_output = Some(written.report);
                written.text
            }
            None => model.write_text(graph),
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
