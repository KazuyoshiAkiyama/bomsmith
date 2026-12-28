use bomsmith_compare::{self as compare, Sbom};
use bomsmith_fmt_spdx3::Model;
use bomsmith_model::json;

use super::validation::read_as_spdx3;
use super::{file_bytes, print, read_model, write_file};

/// The usual size for the main thread, because a reader calls itself for nested values.
const STACK: usize = 8 << 20;

fn format_of(path: &str) -> Result<&'static str, String> {
    let unknown = || format!("{path}: neither SPDX nor CycloneDX");
    let bytes = file_bytes(path)?;
    let first = bytes.iter().find(|byte| !byte.is_ascii_whitespace());
    if first != Some(&b'{') {
        let is_tag_value = bytes.windows(12).any(|part| part == b"SPDXVersion:");
        return if is_tag_value {
            Ok("tv")
        } else {
            Err(unknown())
        };
    }
    let json = json::parse_sbom(&bytes).map_err(|e| format!("{path}: {e}"))?;
    let formats = [
        ("spdxVersion", "json"),
        ("bomFormat", "cdx"),
        ("@context", "spdx3"),
    ];
    let format = formats.iter().find(|(key, _)| json.get(key).is_some());
    format.map(|(_, format)| *format).ok_or_else(unknown)
}

fn read(path: &str, model: &Model) -> Result<(&'static str, Sbom), String> {
    let format = format_of(path)?;
    let graph = read_as_spdx3(format, path, model)?;
    Ok((format, Sbom::new(&graph, &model.classes)))
}

pub(super) fn diff(context: &str, old: &str, new: &str, report: &str) -> Result<(), String> {
    let model = read_model(context)?;
    let (old, new) = std::thread::scope(|scope| {
        let thread = std::thread::Builder::new().stack_size(STACK);
        let new = thread
            .spawn_scoped(scope, || read(new, &model))
            .map_err(|e| e.to_string())?;
        let old = read(old, &model);
        Ok::<_, String>((old, new.join()))
    })?;
    let (old_format, old) = old?;
    let (new_format, new) = new.map_err(|_| "a reader stopped")??;
    let kind = |format| if format == "tv" { "json" } else { format };
    let diff = compare::diff(&old, &new, kind(old_format) == kind(new_format));
    write_file(report, &diff.report())?;
    print(&diff.summary())
}
