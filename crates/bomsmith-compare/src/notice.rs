use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write;
use std::rc::Rc;

use base64ct::{Base64, Encoding};
use bomsmith_model::graph::{Graph, Iri, Properties, Term};
use bomsmith_model::json::{self, Json, Number};
use bomsmith_model::vocabulary::member;

use crate::component::{Field, LicenseText, Licenses, Sbom, Source, Terms, texts};
use crate::diff::{is_hidden, label, name_or_id, one_line};
use crate::document::{is_a, objects};
use crate::text::joined;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Text,
    Markdown,
    Html,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Entry {
    label: String,
    name: String,
    version: Option<String>,
    license: Option<String>,
    package_url: Option<String>,
    copyright: Option<String>,
    attributions: BTreeSet<String>,
    texts: BTreeSet<TextOf>,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct TextOf {
    heading: String,
    is_in_expression: bool,
}

pub struct Notice {
    title: String,
    entries: BTreeMap<Entry, usize>,
    texts: BTreeMap<String, Rc<str>>,
    headings: HashMap<String, HashMap<Rc<str>, String>>,
    missing: BTreeMap<&'static str, BTreeSet<String>>,
}

type TermsOf<'g> = HashMap<(&'g Term, Field), Vec<Rc<Terms>>>;

/// `listed` gives the text of a license or an exception of the SPDX License List.
pub fn notice(
    graph: &Graph,
    classes: &HashSet<Iri>,
    has_files: bool,
    listed: &dyn Fn(&str) -> Option<Rc<str>>,
) -> Notice {
    let documents = graph
        .nodes
        .values()
        .filter(|node| is_a(node, "SpdxDocument"));
    let title = documents
        .filter_map(|document| texts(document, "name").next())
        .next();
    let mut notice = Notice {
        title: title.unwrap_or_default(),
        entries: BTreeMap::new(),
        texts: BTreeMap::new(),
        headings: HashMap::new(),
        missing: BTreeMap::new(),
    };
    let licenses = licenses_of(graph, &Licenses::new(graph, classes));
    for component in Sbom::new(graph, classes).components {
        if component.kind != "package" && !has_files {
            continue;
        }
        let properties = &graph.nodes[&component.node];
        let label = label(&component);
        let terms = [Field::ConcludedLicense, Field::DeclaredLicense]
            .iter()
            .find_map(|field| licenses.get(&(&component.node, *field)));
        let copyright = texts(properties, "software_copyrightText").next();
        if copyright.is_none() {
            notice.miss("copyright", &label);
        }
        if terms.is_none() {
            notice.miss("license", &label);
        }
        let kept = kept_texts(graph, properties);
        let mut headings = BTreeSet::new();
        for LicenseText {
            id,
            custom_name,
            text,
        } in terms.into_iter().flatten().flat_map(|of| &of.texts)
        {
            let text = match text {
                Source::Own(own) => kept.get(&**own).cloned().unwrap_or(Some(own.clone())),
                Source::Listed => match kept.get(&**id) {
                    Some(Some(text)) => Some(text.clone()),
                    _ => listed(id),
                },
                Source::Missing => None,
            };
            let Some(text) = text else {
                notice.miss("licenseText", id);
                continue;
            };
            let title = match custom_name {
                Some(name) => format!("{id}: {name}"),
                None => id.clone(),
            };
            let heading = notice.heading(title, text);
            headings.insert(TextOf {
                is_in_expression: heading == *id,
                heading,
            });
        }
        let mut expressions: Vec<&str> = Vec::new();
        for terms in terms.into_iter().flatten() {
            if !expressions.contains(&&*terms.expression) {
                expressions.push(&terms.expression);
            }
        }
        let entry = Entry {
            label,
            name: name_or_id(&component),
            version: component.shown(Field::Version).map(str::to_owned),
            license: terms.map(|_| joined(&expressions, "AND")),
            package_url: component.shown(Field::PackageUrl).map(str::to_owned),
            copyright,
            attributions: texts(properties, "software_attributionText").collect(),
            texts: headings,
        };
        *notice.entries.entry(entry).or_default() += 1;
    }
    notice
}

fn kept_texts(graph: &Graph, properties: &Properties) -> HashMap<String, Option<Rc<str>>> {
    let entries = objects(properties, "extension").filter_map(|node| graph.nodes.get(node));
    let entries = entries.flat_map(|extension| objects(extension, "extension_cdxProperty"));
    let kept = entries.filter_map(|entry| {
        let entry = graph.nodes.get(entry)?;
        texts(entry, "extension_cdxPropName").find(|name| name == "bomsmith:cdx:licenses")?;
        json::parse(texts(entry, "extension_cdxPropValue").next()?.as_bytes()).ok()
    });
    let mut found = HashMap::new();
    for choices in kept {
        for choice in choices.as_array().unwrap_or_default() {
            let Some(license) = choice.get("license") else {
                continue;
            };
            let Some(text) = license.get("text") else {
                continue;
            };
            let content = text
                .get("content")
                .and_then(Json::as_text)
                .unwrap_or_default();
            let decoded = if text.get("encoding").and_then(Json::as_text) == Some("base64") {
                let packed: String = content.split_whitespace().collect();
                let bytes = Base64::decode_vec(&packed).ok();
                bytes.and_then(|bytes| String::from_utf8(bytes).ok())
            } else {
                Some(content.to_owned())
            };
            let decoded = decoded.filter(|text| !text.trim().is_empty()).map(Rc::from);
            let id = license.get("id").and_then(Json::as_text);
            found.insert(id.unwrap_or(content).to_owned(), decoded);
        }
    }
    found
}

fn licenses_of<'g>(graph: &'g Graph, licenses: &Licenses) -> TermsOf<'g> {
    let mut found: TermsOf = HashMap::new();
    let mut known: HashMap<&Term, Rc<Terms>> = HashMap::new();
    let field = |properties: &Properties| {
        let Term::Iri(kind) = objects(properties, "relationshipType").next()? else {
            return None;
        };
        match member("RelationshipType", kind)? {
            "hasDeclaredLicense" => Some(Field::DeclaredLicense),
            "hasConcludedLicense" => Some(Field::ConcludedLicense),
            _ => None,
        }
    };
    for properties in graph.nodes.values() {
        let Some(field) = field(properties) else {
            continue;
        };
        for license in objects(properties, "to") {
            let of_license = || Rc::new(licenses.terms(license, &mut Vec::new()));
            let terms = known.entry(license).or_insert_with(of_license);
            if terms.expression == "NOASSERTION" {
                continue;
            }
            for from in objects(properties, "from") {
                found.entry((from, field)).or_default().push(terms.clone());
            }
        }
    }
    found
}

impl Notice {
    fn miss(&mut self, what: &'static str, of: &str) {
        self.missing.entry(what).or_default().insert(of.to_owned());
    }

    /// Two inputs of one SBOM can use one `LicenseRef-` for two texts.
    fn heading(&mut self, title: String, text: Rc<str>) -> String {
        let headings = self.headings.entry(title.clone()).or_default();
        if let Some(heading) = headings.get(&text) {
            return heading.clone();
        }
        let mut candidates = (headings.len() + 1..).map(|number| match number {
            1 => title.clone(),
            _ => format!("{title} ({number})"),
        });
        let is_free = |heading: &String| !self.texts.contains_key(heading);
        let heading = candidates.find(is_free).unwrap_or_default();
        headings.insert(text.clone(), heading.clone());
        self.texts.insert(heading.clone(), text);
        heading
    }

    pub fn is_complete(&self) -> bool {
        self.missing.is_empty()
    }

    pub fn page(&self, form: Form) -> String {
        let mut page = Page {
            form,
            out: String::new(),
        };
        let title = match &*self.title {
            "" => "Third-party notices".to_owned(),
            title => format!("Third-party notices for {title}"),
        };
        if form == Form::Html {
            let title = html(&title);
            page.out = format!(
                "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>{title}</title>\n</head>\n<body>\n"
            );
        }
        page.heading(1, &title);
        page.heading(2, "Components");
        let mut counts: BTreeMap<_, usize> = BTreeMap::new();
        for (entry, count) in &self.entries {
            let headings = entry.texts.iter().filter(|text| !text.is_in_expression);
            let headings: Vec<&str> = headings.map(|text| &*text.heading).collect();
            let key = (
                &entry.label,
                &entry.license,
                &entry.package_url,
                &entry.copyright,
            );
            *counts
                .entry((key, &entry.attributions, headings))
                .or_default() += count;
        }
        for (((label, license, package_url, copyright), attributions, headings), count) in counts {
            page.heading(3, label);
            let license = license.as_deref().unwrap_or("not stated");
            page.line("License", license);
            if let Some(package_url) = package_url {
                page.line("Package URL", package_url);
            }
            if count > 1 {
                page.line("Components", &count.to_string());
            }
            for heading in headings {
                page.line("License text", heading);
            }
            match copyright {
                Some(copyright) => page.block(copyright),
                None => page.line("Copyright", "not stated"),
            }
            for attribution in attributions {
                page.block(attribution);
            }
        }
        page.heading(2, "License texts");
        for (heading, text) in &self.texts {
            page.heading(3, heading);
            page.block(text);
        }
        if form == Form::Html {
            page.out.push_str("</body>\n</html>\n");
        }
        page.out
    }

    pub fn csv(&self) -> String {
        // Excel reads a file without this mark in the character set of the system.
        let mut out = "\u{FEFF}".to_owned();
        let columns = [
            "kind",
            "name",
            "version",
            "count",
            "license",
            "licenseTexts",
            "packageUrl",
            "copyright",
            "attribution",
            "text",
        ];
        write_row(&mut out, &columns.map(str::to_owned));
        let of_name = |kind: &str, name: &str, text: String| {
            let mut row = [const { String::new() }; 10];
            row[0] = kind.to_owned();
            row[1] = one_line(name);
            row[9] = text;
            row
        };
        if !self.title.is_empty() {
            write_row(&mut out, &of_name("document", &self.title, String::new()));
        }
        for (entry, count) in &self.entries {
            let of = |value: &Option<String>| one_line(value.as_deref().unwrap_or_default());
            let headings: Vec<String> =
                entry.texts.iter().map(|of| one_line(&of.heading)).collect();
            let attributions: Vec<&str> = entry.attributions.iter().map(|text| &**text).collect();
            let row = [
                "component".to_owned(),
                one_line(&entry.name),
                of(&entry.version),
                count.to_string(),
                of(&entry.license),
                headings.join("\n"),
                of(&entry.package_url),
                shown_lines(entry.copyright.as_deref().unwrap_or_default()),
                shown_lines(&attributions.join("\n\n")),
                String::new(),
            ];
            write_row(&mut out, &row);
        }
        for (heading, text) in &self.texts {
            write_row(
                &mut out,
                &of_name("licenseText", heading, shown_lines(text)),
            );
        }
        out
    }

    pub fn summary(&self) -> String {
        let missing = |what| self.missing.get(what).map_or(0, BTreeSet::len);
        format!(
            "components={} licenseTexts={}\nmissing: license={} copyright={} licenseText={}\n",
            self.entries.values().sum::<usize>(),
            self.texts.len(),
            missing("license"),
            missing("copyright"),
            missing("licenseText")
        )
    }

    pub fn report(&self) -> String {
        let count = |count: usize| Json::Number(Number::from_count(count));
        let missing = ["license", "copyright", "licenseText"].map(|what| {
            let of = self.missing.get(what).into_iter().flatten();
            let of = of.map(|name| name.as_str().into());
            (what, Json::Array(of.collect()))
        });
        let report = Json::object([
            ("components", count(self.entries.values().sum())),
            ("licenseTexts", count(self.texts.len())),
            ("missing", Json::object(missing)),
        ]);
        let order = [
            "components",
            "licenseTexts",
            "missing",
            "license",
            "copyright",
            "licenseText",
        ];
        report.pretty(&order)
    }
}

struct Page {
    form: Form,
    out: String,
}

impl Page {
    fn heading(&mut self, level: usize, text: &str) {
        let text = one_line(text);
        let _ = match self.form {
            Form::Text => {
                let line = if level < 3 { "=" } else { "-" };
                let width = text.chars().count().min(78);
                writeln!(self.out, "{text}\n{}\n", line.repeat(width))
            }
            Form::Markdown => writeln!(self.out, "{} {}\n", "#".repeat(level), markdown(&text)),
            Form::Html => writeln!(self.out, "<h{level}>{}</h{level}>", html(&text)),
        };
    }

    fn line(&mut self, name: &str, value: &str) {
        let value = one_line(value);
        let _ = match self.form {
            Form::Text => writeln!(self.out, "{name}: {value}\n"),
            Form::Markdown => writeln!(self.out, "{name}: {}\n", markdown(&value)),
            Form::Html => writeln!(self.out, "<p>{name}: {}</p>", html(&value)),
        };
    }

    fn block(&mut self, text: &str) {
        let text = shown_lines(text);
        let _ = match self.form {
            Form::Text => writeln!(self.out, "{text}\n"),
            Form::Markdown => {
                let runs = text.split(|c| c != '`').map(str::len);
                let fence = "`".repeat(runs.max().unwrap_or(0).max(2) + 1);
                writeln!(self.out, "{fence}text\n{text}\n{fence}\n")
            }
            Form::Html => writeln!(self.out, "<pre>{}</pre>", html(&text)),
        };
    }
}

fn shown_lines(text: &str) -> String {
    let is_shown = |c: &char| !is_hidden(*c) && (!c.is_control() || matches!(c, '\n' | '\t'));
    let text = text
        .replace("\r\n", "\n")
        .replace(['\r', '\u{2028}', '\u{2029}'], "\n");
    let text: String = text.chars().filter(is_shown).collect();
    text.trim_matches('\n').to_owned()
}

/// A spreadsheet runs a cell that starts with one of these characters as a formula.
/// <https://community.owasp.org/attacks/CSV_Injection>
fn write_row(out: &mut String, cells: &[String; 10]) {
    let cells = cells.each_ref().map(|cell| {
        let mark = if cell.starts_with(['=', '+', '-', '@', '\t', '＝', '＋', '－', '＠']) {
            "'"
        } else {
            ""
        };
        format!("\"{mark}{}\"", cell.replace('"', "\"\""))
    });
    out.push_str(&cells.join(","));
    out.push_str("\r\n");
}

fn markdown(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if matches!(
            c,
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '#' | '|' | '&' | '~' | '!'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn html(text: &str) -> String {
    let text = text.replace('&', "&amp;").replace('<', "&lt;");
    text.replace('>', "&gt;").replace('"', "&quot;")
}
