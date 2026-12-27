use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use super::identifiers::namespace_base;
use super::loss_kind::LossKind;
use super::{Loss, Place};
use bomsmith_fmt_spdx2::document::{Document, Relationship, Value};
use bomsmith_fmt_spdx2::tag_value::{self, Line, TaggedLines, Warning};
use bomsmith_model::json::{self, ELEMENTS, Json};
use bomsmith_model::record::unread_keys;

pub struct Input {
    pub document: Document,
    pub losses: Vec<Loss>,
    pub warnings: Vec<Warning>,
}

fn at_path(kind: LossKind, path: String, value: &Json) -> Loss {
    Loss {
        kind,
        place: Rc::new(Place::InputPath(path)),
        detail: value.to_string(),
    }
}

pub fn read_json(bytes: &[u8]) -> Result<Input, String> {
    let json = json::parse_sbom(bytes)?;
    let document = Document::from_sbom(&json)?;
    let mut unread = Vec::new();
    unread_keys(&json, &document.to_json(), "", &mut unread);
    let lose = |(path, key, value)| {
        let kind = if key == "artifactOfs" {
            LossKind::DeprecatedField
        } else {
            LossKind::UnreadInput
        };
        at_path(kind, path, value)
    };
    let mut losses: Vec<Loss> = unread.into_iter().map(lose).collect();
    let surrogates = json::lone_surrogates(&String::from_utf8_lossy(bytes), &json);
    losses.extend(
        surrogates
            .iter()
            .map(|(path, value)| at_path(LossKind::LoneSurrogate, path.clone(), value)),
    );
    losses.extend(repeated_identifiers(&document));
    Ok(Input {
        document,
        losses,
        warnings: Vec::new(),
    })
}

fn repeated_identifiers(document: &Document) -> Vec<Loss> {
    fn elements<'a, T: Value>(
        list: &str,
        items: &'a [T],
        id: impl Fn(&'a T) -> &'a str,
        is_repeated: impl Fn(&str) -> bool,
    ) -> impl Iterator<Item = (String, &'a str, Json)> {
        let items = items.iter().enumerate();
        items
            .map(move |(i, item)| (i, id(item), item))
            .filter(move |(_, id, _)| is_repeated(id))
            .map(move |(i, id, item)| (format!("/{list}/{i}"), id, item.to_json()))
    }
    let d = document;
    let ids = d.packages.iter().map(|p| &p.id);
    let ids = ids.chain(d.files.iter().map(|f| &f.id));
    let ids = ids.chain(d.snippets.iter().map(|s| &s.id));
    let ids = ids.chain(d.licenses.iter().map(|l| &l.id));
    let mut seen = HashSet::from([d.id.as_str()]);
    let repeated: HashSet<&str> = ids
        .map(String::as_str)
        .filter(|id| !seen.insert(id))
        .collect();
    let is_repeated = |id: &str| repeated.contains(id);
    let licenses = &d.licenses;
    let all = elements("packages", &d.packages, |p| &p.id, is_repeated)
        .chain(elements("files", &d.files, |f| &f.id, is_repeated))
        .chain(elements("snippets", &d.snippets, |s| &s.id, is_repeated))
        .chain(elements(
            "hasExtractedLicensingInfos",
            licenses,
            |l| &l.id,
            is_repeated,
        ));
    let mut first_with_id = HashMap::from([(d.id.as_str(), Json::Null)]);
    let mut losses = Vec::new();
    for (path, id, value) in all {
        match first_with_id.get(id) {
            Some(first) if *first != value => {
                losses.push(at_path(LossKind::RepeatedIdentifier, path, &value))
            }
            Some(_) => {}
            None => drop(first_with_id.insert(id, value)),
        }
    }
    let refs = &d.external_document_refs;
    let with_checksum: HashSet<String> = refs
        .iter()
        .filter(|r| r.checksum.is_some())
        .map(|r| namespace_base(&r.document))
        .collect();
    for (i, r) in refs.iter().enumerate() {
        if r.checksum.is_none() && with_checksum.contains(&namespace_base(&r.document)) {
            losses.push(at_path(
                LossKind::RepeatedIdentifier,
                format!("/externalDocumentRefs/{i}"),
                &r.to_json(),
            ));
        }
    }
    losses
}

fn each_part_is_within_limits(document: &mut Document) -> bool {
    let packages = std::mem::take(&mut document.packages);
    let files = std::mem::take(&mut document.files);
    let snippets = std::mem::take(&mut document.snippets);
    let is_within = packages.len() + files.len() + snippets.len() <= ELEMENTS
        && std::iter::once(document.to_json())
            .chain(packages.iter().map(Value::to_json))
            .chain(files.iter().map(Value::to_json))
            .chain(snippets.iter().map(Value::to_json))
            .all(|part| json::check_limits(&part).is_ok());
    document.packages = packages;
    document.files = files;
    document.snippets = snippets;
    is_within
}

pub fn read_tag_value(bytes: &[u8]) -> Result<Input, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
    let (mut document, warnings) = tag_value::read(text)?;
    if !each_part_is_within_limits(&mut document) {
        json::check_limits(&document.to_json())?;
    }
    let lines = tag_value::lines_of(text);
    let mut losses: Vec<Loss> = warnings
        .iter()
        .map(|warning| of_warning(&lines, warning))
        .collect();
    let warned: HashSet<usize> = warnings.iter().filter_map(|warning| warning.line).collect();
    let unread = unread_lines(&document, &lines, &warned);
    losses.extend(unread.into_iter().map(|number| Loss {
        kind: LossKind::UnreadInput,
        place: Rc::new(Place::InputLine(number)),
        detail: trimmed_text(&lines, number),
    }));
    for loss in &losses {
        if let Place::InputLine(number) = *loss.place {
            let value = tag_value::text_from_line(&lines, number);
            json::check_limits(&Json::Text(value))
                .map_err(|e| e.replace("the document", &format!("line {number}")))?;
        }
    }
    losses.extend(repeated_identifiers(&document));
    Ok(Input {
        document,
        losses,
        warnings,
    })
}

fn trimmed_text(lines: &[&str], number: usize) -> String {
    tag_value::trim(&tag_value::text_from_line(lines, number)).to_owned()
}

fn of_warning(lines: &[&str], warning: &Warning) -> Loss {
    let Some(number) = warning.line else {
        return Loss {
            kind: LossKind::UnreadInput,
            place: Rc::new(Place::Input),
            detail: warning.message.clone(),
        };
    };
    let text = trimmed_text(lines, number);
    let kind = if text.starts_with("ArtifactOf") {
        LossKind::DeprecatedField
    } else {
        LossKind::UnreadInput
    };
    Loss {
        kind,
        place: Rc::new(Place::InputLine(number)),
        detail: format!("{}: {text}", warning.message),
    }
}

fn unread_lines(document: &Document, lines: &[&str], warned: &HashSet<usize>) -> Vec<usize> {
    let mut written: HashMap<Line, usize> = HashMap::new();
    tag_value::write_lines(document, &mut |line| {
        *written.entry(as_written(document, &line)).or_default() += 1;
    });
    let TaggedLines {
        lines: read,
        with_text_after_value,
        ..
    } = tag_value::tagged_lines(lines);
    // The last line of a tag that is given once is the one that the reader keeps.
    let mut unread = Vec::new();
    for (number, line) in read
        .iter()
        .rev()
        .filter(|(number, _)| !warned.contains(number))
    {
        match written.get_mut(&as_written(document, line)) {
            Some(count) if *count > 0 => *count -= 1,
            _ => unread.push(*number),
        }
    }
    unread.reverse();
    let is_new = |number: &usize| !warned.contains(number) && unread.binary_search(number).is_err();
    let read_in_part: Vec<usize> = with_text_after_value.into_iter().filter(is_new).collect();
    unread.into_iter().chain(read_in_part).collect()
}

fn as_written(document: &Document, Line { tag, value }: &Line) -> Line {
    let text = match tag.as_str() {
        "PackageChecksum" | "FileChecksum" => {
            tag_value::checksum_of(value).map(|c| tag_value::checksum_text(&c))
        }
        "ExternalDocumentRef" => tag_value::external_document_ref_of(value)
            .filter(|r| r.checksum.is_some() || tag_value::words(value).count() <= 2)
            .map(|r| tag_value::external_document_ref_text(&r)),
        "ExternalRef" => {
            tag_value::external_ref_of(value).map(|r| tag_value::external_ref_text(&r))
        }
        "Relationship" => {
            tag_value::relationship_of(value).map(|r| tag_value::relationship_text(&r))
        }
        "PackageVerificationCode" => Some(tag_value::verification_code_text(
            &tag_value::verification_code_of(value),
        )),
        "SnippetByteRange" | "SnippetLineRange" => tag_value::range_of(tag, "", value)
            .and_then(|range| tag_value::range_line(&range))
            .map(|line| line.value),
        "DocumentDescribes" => {
            let described = Relationship {
                element: document.id.clone(),
                related: value.clone(),
                kind: "DESCRIBES".to_owned(),
                comment: None,
            };
            return Line {
                tag: "Relationship".to_owned(),
                value: tag_value::relationship_text(&described),
            };
        }
        _ => None,
    };
    Line {
        tag: tag.clone(),
        value: text.unwrap_or_else(|| value.clone()),
    }
}
