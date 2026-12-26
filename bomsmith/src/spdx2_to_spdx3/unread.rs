//! Reads an SPDX 2.3 file, with a loss for each part that the document does not hold.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use super::identifiers::namespace_base;
use super::loss_kind::LossKind;
use super::{Loss, Place};
use crate::json::{self, Json, pointer_key};
use crate::spdx2::document::{Document, Relationship, Value};
use crate::spdx2::tag_value::{self, Line, TaggedLines, Warning};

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
    let mut losses = Vec::new();
    unread_keys(&json, &document.to_json(), "", &mut losses);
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

fn unread_keys(input: &Json, read: &Json, path: &str, losses: &mut Vec<Loss>) {
    match (input, read) {
        (Json::Object(input), Json::Object(read)) => {
            for (key, value) in input {
                let path = format!("{path}/{}", pointer_key(key));
                match read.get(key) {
                    Some(read) => unread_keys(value, read, &path, losses),
                    None if value.as_array().is_some_and(<[Json]>::is_empty) => {}
                    None => {
                        let kind = if key == "artifactOfs" {
                            LossKind::DeprecatedField
                        } else {
                            LossKind::UnreadInput
                        };
                        losses.push(at_path(kind, path, value));
                    }
                }
            }
        }
        (Json::Array(input), Json::Array(read)) => {
            for (i, (value, read)) in input.iter().zip(read).enumerate() {
                unread_keys(value, read, &format!("{path}/{i}"), losses);
            }
        }
        _ => {}
    }
}

fn repeated_identifiers(document: &Document) -> Vec<Loss> {
    fn elements<'a, T: Value>(
        list: &str,
        items: &'a [T],
        id: impl Fn(&'a T) -> &'a str,
    ) -> Vec<(String, &'a str, Json)> {
        items
            .iter()
            .enumerate()
            .map(|(i, item)| (format!("/{list}/{i}"), id(item), item.to_json()))
            .collect()
    }
    let d = document;
    let all = elements("packages", &d.packages, |p| &p.id)
        .into_iter()
        .chain(elements("files", &d.files, |f| &f.id))
        .chain(elements("snippets", &d.snippets, |s| &s.id))
        .chain(elements("hasExtractedLicensingInfos", &d.licenses, |l| {
            &l.id
        }));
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

pub fn read_tag_value(bytes: &[u8]) -> Result<Input, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
    let (document, warnings) = tag_value::read(text)?;
    json::check_limits(&document.to_json())?;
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
        json::check_limits(&Json::Text(loss.detail.clone()))?;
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

/// The lines with no warning that the document does not give back, and then the lines that it gives back only in part.
fn unread_lines(document: &Document, lines: &[&str], warned: &HashSet<usize>) -> Vec<usize> {
    let mut written: HashMap<Line, usize> = HashMap::new();
    for line in tag_value::lines_of_document(document) {
        *written.entry(as_written(document, &line)).or_default() += 1;
    }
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

/// The line as the writer writes it, so that a difference in form is no difference.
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
