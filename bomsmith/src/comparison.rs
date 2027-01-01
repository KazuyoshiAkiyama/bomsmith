use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::rc::Rc;

use bomsmith_compare::{
    self as compare, Choice, Direction, Form, Notice, Part, Policy, Resolutions, Sbom, Settings,
};
use bomsmith_fmt_spdx3::Model;
use bomsmith_model::graph::Graph;
use bomsmith_model::json::{self, Json};

use super::validation::{Files, read_as_spdx3, read_spdx3};
use super::{USAGE, file_bytes, file_name, print, read_model, time_of_run, write_file};

/// The usual size for the main thread, because a reader calls itself for nested values.
const STACK: usize = 8 << 20;

pub(super) fn is_spdx3(json: &Json) -> bool {
    // The context can be a local file with any name.
    let is_graph = || json.to_string().contains("\"CreationInfo\"");
    let context = json.get("@context");
    context.is_some_and(|context| context.to_string().contains("spdx") || is_graph())
}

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
        *format == "spdx3" && is_spdx3(&json)
            || value.is_some_and(|value| value.to_string().contains(part))
    });
    format.map(|(_, _, format)| *format).ok_or_else(unknown)
}

pub(super) fn read_graph(
    path: &str,
    name: &str,
    time: Option<&str>,
    model: &Model,
) -> Result<(&'static str, Graph), String> {
    let format = format_of(path)?;
    let graph = match format {
        "spdx3" => read_spdx3(path, model)?,
        _ => read_as_spdx3(format, path, name, time)?,
    };
    Ok((format, graph))
}

type Read = (&'static str, Sbom);

fn read_both(context: &str, old: &str, new: &str) -> Result<(Read, Read), String> {
    let model = read_model(context)?;
    let read = |path| read_graph(path, file_name(path), None, &model);
    let (old, new) = std::thread::scope(|scope| {
        let thread = std::thread::Builder::new().stack_size(STACK);
        let new = thread
            .spawn_scoped(scope, || read(new))
            .map_err(|e| e.to_string())?;
        let old = read(old);
        Ok::<_, String>((old, new.join()))
    })?;
    let ((old_format, old), (new_format, new)) = (old?, new.map_err(|_| "a reader stopped")??);
    let [old, new] = Sbom::both_with_file_names([&old, &new], &model.classes);
    Ok(((old_format, old), (new_format, new)))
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

pub(super) fn read_policy<T>(
    path: &str,
    parse: impl Fn(&str) -> Result<T, String>,
) -> Result<T, String> {
    let at_policy = |e: String| format!("{path}: {e}");
    let text = String::from_utf8(file_bytes(path)?).map_err(|e| at_policy(e.to_string()))?;
    parse(&text).map_err(at_policy)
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
        Some(path) => read_policy(path, Policy::parse)?,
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

fn check_namespace(namespace: Option<&str>) -> Result<(), String> {
    let is_iri = |iri: &str| {
        let scheme = iri.split_once(':').map(|(scheme, _)| scheme);
        let is_scheme = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.');
        let is_wrong = |c: char| c.is_whitespace() || c.is_control() || "<>\"{}|\\^`".contains(c);
        scheme.is_some_and(|scheme| !scheme.is_empty() && scheme.chars().all(is_scheme))
            && !iri.contains(is_wrong)
    };
    match namespace {
        Some(namespace) if !is_iri(namespace) => {
            Err(format!("--namespace {namespace:?} is no absolute IRI"))
        }
        _ => Ok(()),
    }
}

pub(super) fn merge(
    context: &str,
    output: &str,
    report: &str,
    mut rest: &[&str],
) -> Result<ExitCode, String> {
    let (mut policy, mut name, mut namespace) = (None, None, None);
    let mut paths = Vec::new();
    while let [first, others @ ..] = rest {
        rest = others;
        let slot = match *first {
            "--policy" => &mut policy,
            "--name" => &mut name,
            "--namespace" => &mut namespace,
            option if option.starts_with("--") => return Err(USAGE.to_owned()),
            path => {
                paths.push(path);
                continue;
            }
        };
        let (value, others) = rest.split_first().ok_or(USAGE)?;
        if slot.replace(*value).is_some() {
            return Err(USAGE.to_owned());
        }
        rest = others;
    }
    if paths.len() < 2 {
        return Err(USAGE.to_owned());
    }
    check_namespace(namespace)?;
    let resolutions = match policy {
        None => Resolutions::default(),
        Some(path) => read_policy(path, Resolutions::parse)?,
    };
    let model = read_model(context)?;
    let time = time_of_run()?;
    let mut parts = Vec::new();
    for path in &paths {
        let same_name = paths.iter().filter(|p| file_name(p) == file_name(path));
        let name = if same_name.count() > 1 {
            path
        } else {
            file_name(path)
        };
        parts.push(Part {
            name: (*path).to_owned(),
            graph: read_graph(path, name, Some(&time), &model)?.1,
        });
    }
    let settings = Settings {
        name,
        namespace,
        time: &time,
        classes: &model.classes,
        has_one_value: &|property| model.has_one_value(property),
    };
    let merged = compare::merge(parts, &resolutions, &settings)?;
    write_file(report, &merged.report())?;
    print(&merged.summary())?;
    match &merged.graph {
        Some(graph) => {
            write_file(output, &model.write_text(graph))?;
            Ok(ExitCode::SUCCESS)
        }
        None => Ok(ExitCode::from(1)),
    }
}

pub(super) fn slice(
    context: &str,
    input: &str,
    output: &str,
    report: &str,
    mut rest: &[&str],
) -> Result<(), String> {
    let mut choice = Choice {
        roots: Vec::new(),
        direction: Direction::Down,
        depth: None,
        types: Vec::new(),
        scopes: Vec::new(),
        drops_references: false,
    };
    let (mut name, mut namespace) = (None, None);
    while let [option, others @ ..] = rest {
        rest = others;
        match *option {
            "--up" => choice.direction = Direction::Up,
            "--drop-references" => choice.drops_references = true,
            _ => {
                let (value, others) = rest.split_first().ok_or(USAGE)?;
                rest = others;
                match *option {
                    "--root" => choice.roots.push(value),
                    "--type" => choice.types.push(value),
                    "--scope" => choice.scopes.push(value),
                    "--depth" => {
                        let depth = value.parse().map_err(|_| format!("--depth {value}"))?;
                        choice.depth = Some(depth);
                    }
                    "--name" => name = Some(*value),
                    "--namespace" => namespace = Some(*value),
                    _ => return Err(USAGE.to_owned()),
                }
            }
        }
    }
    if choice.roots.is_empty() {
        return Err(USAGE.to_owned());
    }
    check_namespace(namespace)?;
    let format = format_of(input)?;
    if format != "spdx3" {
        return Err(format!(
            "{input}: slice reads only SPDX 3.0.1. Convert this file first with `bomsmith convert {format}`"
        ));
    }
    let model = read_model(context)?;
    let time = time_of_run()?;
    let settings = Settings {
        name,
        namespace,
        time: &time,
        classes: &model.classes,
        has_one_value: &|property| model.has_one_value(property),
    };
    let graph = read_spdx3(input, &model)?;
    let slice = compare::slice(&graph, &choice, &settings)?;
    write_file(output, &model.write_text(&slice.graph))?;
    write_file(report, &slice.report())?;
    print(&slice.summary())
}

/// License identifiers ignore case in an expression.
fn listed_texts(directory: &str) -> Result<HashMap<String, PathBuf>, String> {
    let at = |e| format!("{directory}: {e}");
    let mut found = HashMap::new();
    for file in std::fs::read_dir(directory).map_err(at)? {
        let path = file.map_err(at)?.path();
        let name = path.file_name().and_then(|name| name.to_str());
        if let Some(id) = name.and_then(|name| name.strip_suffix(".txt")) {
            let id = id.strip_prefix("deprecated_").unwrap_or(id);
            found.insert(id.to_ascii_lowercase(), path);
        }
    }
    Ok(found)
}

type Write = fn(&Notice) -> String;

const WRITERS_BY_EXTENSION: [(&str, Write); 4] = [
    ("txt", |notice| notice.page(Form::Text)),
    ("csv", Notice::csv),
    ("html", |notice| notice.page(Form::Html)),
    ("md", |notice| notice.page(Form::Markdown)),
];

pub(super) fn notice(
    context: &str,
    input: &str,
    output: &str,
    report: &str,
    mut rest: &[&str],
) -> Result<ExitCode, String> {
    let mut formats = Vec::new();
    let (mut texts, mut has_files, mut fails) = (None, false, false);
    while let [option, others @ ..] = rest {
        rest = match (*option, others) {
            ("--files", _) => {
                has_files = true;
                others
            }
            ("--fail-on-missing", _) => {
                fails = true;
                others
            }
            ("--license-texts", [directory, others @ ..]) => {
                texts = Some(listed_texts(directory)?);
                others
            }
            ("--format", [name, others @ ..]) => {
                if !WRITERS_BY_EXTENSION
                    .iter()
                    .any(|(format, _)| format == name)
                {
                    return Err(USAGE.to_owned());
                }
                formats.push(*name);
                others
            }
            _ => return Err(USAGE.to_owned()),
        };
    }
    if output.ends_with('/') || Path::new(output).file_name().is_none() {
        return Err(format!(
            "{output}: OUTPUT is the name of a file without its extension"
        ));
    }
    let extensions = WRITERS_BY_EXTENSION.map(|(extension, _)| extension);
    if let Some(extension) = extensions
        .iter()
        .find(|e| output.ends_with(&format!(".{e}")))
    {
        return Err(format!(
            "{output}: OUTPUT is a name without .{extension}, because notice adds it"
        ));
    }
    let source = file_bytes(input)?;
    for extension in extensions {
        let path = format!("{output}.{extension}");
        if std::path::absolute(&path).ok() == std::path::absolute(report).ok() {
            return Err(format!("{path}: REPORT is also a file of the notices"));
        }
        if Path::new(&path).is_file() && file_bytes(&path)? == source {
            return Err(format!(
                "{path}: this file has the content of INPUT, and the notices would replace it"
            ));
        }
    }
    drop(source);
    let model = read_model(context)?;
    let (_, graph) = read_graph(input, file_name(input), None, &model)?;
    let paths = texts.unwrap_or_default();
    let read: RefCell<HashMap<String, Rc<str>>> = RefCell::default();
    let failure = RefCell::new(None);
    let notice = compare::notice(&graph, &model.classes, has_files, &|id| {
        let id = id.to_ascii_lowercase();
        let path = paths
            .get(&id)
            .or_else(|| paths.get(id.strip_suffix('+')?))?;
        if let Some(text) = read.borrow().get(&id) {
            return Some(text.clone());
        }
        match std::fs::read(path) {
            Ok(text) => {
                let text: Rc<str> = String::from_utf8_lossy(&text).into();
                read.borrow_mut().insert(id, text.clone());
                Some(text)
            }
            Err(e) => {
                failure.replace(Some(format!("{}: {e}", path.display())));
                None
            }
        }
    });
    if let Some(e) = failure.take() {
        return Err(e);
    }
    for (extension, write) in WRITERS_BY_EXTENSION {
        if formats.is_empty() || formats.contains(&extension) {
            write_file(&format!("{output}.{extension}"), &write(&notice))?;
        }
    }
    write_file(report, &notice.report())?;
    print(&notice.summary())?;
    Ok(if fails && !notice.is_complete() {
        ExitCode::from(3)
    } else {
        ExitCode::SUCCESS
    })
}
