use std::process::ExitCode;

use bomsmith_model::json::{self, Json};
use bomsmith_validate::{Format, check_schema};
use bomsmith_vex::read_openvex;

use super::comparison::is_spdx3;
use super::validation::Files;
use super::{USAGE, file_bytes, print, read_model, time_of_run, write_file};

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
    write_file(report, &read.report())?;
    let (losses, warnings) = (read.losses.len(), read.warnings.len());
    print(&format!(
        "statements={} losses={losses} warnings={warnings}\n",
        read.statements
    ))?;
    Ok(ExitCode::SUCCESS)
}
