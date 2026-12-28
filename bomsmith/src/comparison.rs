use std::process::ExitCode;

use bomsmith_compare::{self as compare, Policy, Sbom};
use bomsmith_fmt_spdx3::Model;
use bomsmith_model::json;

use super::validation::{Files, read_as_spdx3, read_spdx3};
use super::{USAGE, file_bytes, print, read_model, time_of_run, write_file};

/// The usual size for the main thread, because a reader calls itself for nested values.
const STACK: usize = 8 << 20;

fn format_of(path: &str) -> Result<&'static str, String> {
    let unknown = || format!("{path}: neither SPDX nor CycloneDX");
    let bytes = file_bytes(path)?;
    let first = bytes.iter().find(|byte| !byte.is_ascii_whitespace());
    if first != Some(&b'{') {
        let text = String::from_utf8_lossy(&bytes);
        let version = text.lines().find_map(|line| {
            let (tag, value) = line.split_once(':')?;
            let tag = tag.trim_start_matches('\u{feff}').trim();
            (tag == "SPDXVersion").then(|| value.trim())
        });
        let is_tag_value = version.is_some_and(|version| version.starts_with("SPDX-2."));
        return if is_tag_value {
            Ok("tv")
        } else {
            Err(unknown())
        };
    }
    let json = json::parse_sbom(&bytes).map_err(|e| format!("{path}: {e}"))?;
    let formats = [
        ("spdxVersion", "\"SPDX-2.", "json"),
        ("bomFormat", "\"CycloneDX\"", "cdx"),
        ("@context", "spdx", "spdx3"),
    ];
    let format = formats.iter().find(|(key, part, format)| {
        let value = json.get(key);
        // The context can be a local file with any name.
        let is_graph = || *format == "spdx3" && json.to_string().contains("\"CreationInfo\"");
        value.is_some_and(|value| value.to_string().contains(part) || is_graph())
    });
    format.map(|(_, _, format)| *format).ok_or_else(unknown)
}

fn read(path: &str, model: &Model) -> Result<(&'static str, Sbom), String> {
    let format = format_of(path)?;
    let graph = match format {
        "spdx3" => read_spdx3(path, model)?,
        _ => read_as_spdx3(format, path)?,
    };
    Ok((format, Sbom::new(&graph, &model.classes)))
}

type Read = (&'static str, Sbom);

fn read_both(context: &str, old: &str, new: &str) -> Result<(Read, Read), String> {
    let model = read_model(context)?;
    let (old, new) = std::thread::scope(|scope| {
        let thread = std::thread::Builder::new().stack_size(STACK);
        let new = thread
            .spawn_scoped(scope, || read(new, &model))
            .map_err(|e| e.to_string())?;
        let old = read(old, &model);
        Ok::<_, String>((old, new.join()))
    })?;
    Ok((old?, new.map_err(|_| "a reader stopped")??))
}

fn is_one_format(old: &str, new: &str) -> bool {
    let kind = |format| if format == "tv" { "json" } else { format };
    kind(old) == kind(new)
}

pub(super) fn diff(context: &str, old: &str, new: &str, report: &str) -> Result<(), String> {
    let ((old_format, old), (new_format, new)) = read_both(context, old, new)?;
    let diff = compare::diff(&old, &new, is_one_format(old_format, new_format));
    write_file(report, &diff.report())?;
    print(&diff.summary())
}

pub(super) fn drift(
    context: &str,
    approved: &str,
    current: &str,
    report: &str,
    mut options: &[&str],
) -> Result<ExitCode, String> {
    let (mut policy, mut sarif) = (None, None);
    while let [option, rest @ ..] = options {
        let slot = match *option {
            "--policy" => &mut policy,
            "--sarif" => &mut sarif,
            _ => return Err(USAGE.to_owned()),
        };
        let (file, rest) = rest.split_first().ok_or(USAGE)?;
        if slot.replace(*file).is_some() {
            return Err(USAGE.to_owned());
        }
        options = rest;
    }
    let policy = match policy {
        None => Policy::default(),
        Some(path) => {
            let at_policy = |e: String| format!("{path}: {e}");
            let text =
                String::from_utf8(file_bytes(path)?).map_err(|e| at_policy(e.to_string()))?;
            Policy::parse(&text).map_err(at_policy)?
        }
    };
    let ((approved_format, approved), (format, sbom)) = read_both(context, approved, current)?;
    let diff = compare::diff(&approved, &sbom, is_one_format(approved_format, format));
    let now = time_of_run()?;
    let outcome = compare::drift(&diff, &policy, &now);
    for diagnostic in &outcome.diagnostics {
        print(&format!("{}: {}\n", diagnostic.rule, diagnostic.message))?;
    }
    let files = Files {
        format,
        input: current,
        report,
    };
    files.write(vec![outcome], sarif)
}
