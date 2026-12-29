use std::collections::{HashMap, HashSet};

use crate::document::{
    Annotation, Checksum, Document, ExternalDocumentRef, ExternalRef, ExtractedLicensingInfo, File,
    Natural, Package, PackageVerificationCode, Pointer, Range, Relationship, Review, Snippet,
};

const TEXT_OPEN: &str = "<text>";
const TEXT_CLOSE: &str = "</text>";
const FIRST_TAGS_OF_ELEMENTS: [&str; 6] = [
    "PackageName",
    "FileName",
    "SnippetSPDXID",
    "LicenseID",
    "Annotator",
    "Reviewer",
];
const RANGE_TAGS: [&str; 2] = ["SnippetByteRange", "SnippetLineRange"];
const RANGE_DIGITS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Line {
    pub tag: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Warning {
    pub line: Option<usize>,
    pub message: String,
}

fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

pub fn trim(text: &str) -> &str {
    text.trim_matches(is_space)
}

pub fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(is_space).filter(|word| !word.is_empty())
}

fn joined_words<'a>(words: impl Iterator<Item = &'a str>) -> String {
    words.collect::<Vec<_>>().join(" ")
}

pub fn lines_of(text: &str) -> Vec<&str> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = Vec::new();
    let mut is_in_text = false;
    for line in text.split('\n') {
        let content = line.trim_end_matches('\r');
        let mut start = 0;
        while let Some(length) = length_to_carriage_return(&content[start..], &mut is_in_text) {
            lines.push(&line[start..start + length]);
            start += length + 1;
        }
        lines.push(&line[start..]);
    }
    lines
}

/// A carriage return ends a line too, except inside `<text>`, where it is a part of the value.
fn length_to_carriage_return(content: &str, is_in_text: &mut bool) -> Option<usize> {
    let mut start_of_text = 0;
    if !*is_in_text {
        let end = content.find('\r');
        let first = &content[..end.unwrap_or(content.len())];
        let opened = opened_text(first).filter(|_| !trim(first).starts_with('#'));
        let Some(text) = opened.filter(|text| !text.contains(TEXT_CLOSE)) else {
            return end;
        };
        *is_in_text = true;
        start_of_text = first.len() - text.len();
    }
    let close = start_of_text + content[start_of_text..].find(TEXT_CLOSE)?;
    *is_in_text = false;
    Some(close + content[close..].find('\r')?)
}

pub fn text_from_line(lines: &[&str], number: usize) -> String {
    let lines = &lines[number - 1..];
    if opened_text(lines[0]).is_none_or(|text| text.contains(TEXT_CLOSE)) {
        return lines[0].to_owned();
    }
    let last = lines[1..]
        .iter()
        .position(|line| line.contains(TEXT_CLOSE))
        .map_or(lines.len(), |at| at + 2);
    lines[..last].join("\n")
}

pub(crate) type NumberedLine = (usize, Line);

pub(crate) fn opened_text(line: &str) -> Option<&str> {
    line.split_once(':')?
        .1
        .trim_start_matches(is_space)
        .strip_prefix(TEXT_OPEN)
}

#[derive(Debug, Default)]
pub struct TaggedLines {
    pub lines: Vec<NumberedLine>,
    pub(crate) warnings: Vec<Warning>,
    pub with_text_after_value: Vec<usize>,
}

pub fn tagged_lines(lines: &[&str]) -> TaggedLines {
    let mut out = TaggedLines::default();
    let has_more = |line: &str| {
        line.split_once(TEXT_CLOSE)
            .is_some_and(|(_, rest)| !trim(rest).is_empty())
    };
    let mut open: Option<NumberedLine> = None;
    for (i, line) in lines.iter().enumerate() {
        if let Some((_, started)) = &mut open {
            started.value.push('\n');
            started.value.push_str(
                line.split_once(TEXT_CLOSE)
                    .map_or(line, |(before, _)| before),
            );
            if line.contains(TEXT_CLOSE) {
                out.lines.extend(open.take());
                out.with_text_after_value
                    .extend(has_more(line).then_some(i + 1));
            }
            continue;
        }
        let trimmed = trim(line);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((tag, value)) = line.split_once(':') else {
            out.warnings.push(Warning {
                line: Some(i + 1),
                message: format!("line is not `Tag: value`: {trimmed}"),
            });
            continue;
        };
        let tag = trim(tag).to_owned();
        let number = i + 1;
        let numbered = |value: &str| {
            (
                number,
                Line {
                    tag,
                    value: value.to_owned(),
                },
            )
        };
        match opened_text(line).map(|text| (text, text.split_once(TEXT_CLOSE))) {
            None => out.lines.push(numbered(trim(value))),
            Some((text, None)) => open = Some(numbered(text)),
            Some((_, Some((value, _)))) => {
                out.lines.push(numbered(value));
                out.with_text_after_value
                    .extend(has_more(line).then_some(number));
            }
        }
    }
    if let Some((line, Line { tag, .. })) = open {
        out.warnings.push(Warning {
            line: Some(line),
            message: format!("`{tag}`: <text> is not closed"),
        });
    }
    out
}

pub fn checksum_text(checksum: &Checksum) -> String {
    format!("{}: {}", checksum.algorithm, checksum.value)
}

pub fn checksum_of(text: &str) -> Option<Checksum> {
    let (algorithm, value) = text.split_once(':')?;
    Some(Checksum {
        algorithm: trim(algorithm).to_owned(),
        value: trim(value).to_owned(),
    })
}

pub fn external_document_ref_text(r: &ExternalDocumentRef) -> String {
    let checksum = r
        .checksum
        .as_ref()
        .map(|c| format!(" {}", checksum_text(c)))
        .unwrap_or_default();
    format!("{} {}{checksum}", r.id, r.document)
}

pub fn external_document_ref_of(text: &str) -> Option<ExternalDocumentRef> {
    let mut words = words(text);
    let (id, document) = (words.next()?.to_owned(), words.next()?.to_owned());
    Some(ExternalDocumentRef {
        id,
        document,
        checksum: checksum_of(&joined_words(words)),
    })
}

pub fn external_ref_text(r: &ExternalRef) -> String {
    format!("{} {} {}", r.category, r.kind, r.locator)
}

pub fn external_ref_of(text: &str) -> Option<ExternalRef> {
    let mut words = words(text).peekable();
    let (category, kind) = (words.next()?.to_owned(), words.next()?.to_owned());
    words.peek()?;
    Some(ExternalRef {
        category,
        kind,
        locator: joined_words(words),
        comment: None,
    })
}

pub fn relationship_text(r: &Relationship) -> String {
    format!("{} {} {}", r.element, r.kind, r.related)
}

pub fn relationship_of(text: &str) -> Option<Relationship> {
    let mut words = words(text).map(str::to_owned);
    let (element, kind, related) = (words.next()?, words.next()?, words.next()?);
    words.next().is_none().then_some(Relationship {
        element,
        related,
        kind,
        comment: None,
    })
}

pub fn verification_code_text(code: &PackageVerificationCode) -> String {
    if code.excluded_files.is_empty() {
        return code.value.clone();
    }
    format!(
        "{} (excludes: {})",
        code.value,
        code.excluded_files.join(", ")
    )
}

pub fn verification_code_of(text: &str) -> PackageVerificationCode {
    let (value, files) = text.split_once('(').unwrap_or((text, ""));
    let files = files
        .strip_suffix(')')
        .unwrap_or(files)
        .trim_start_matches(is_space);
    let files = files
        .strip_prefix("excludes:")
        .unwrap_or(files)
        .split(',')
        .map(trim);
    PackageVerificationCode {
        value: trim(value).to_owned(),
        excluded_files: files
            .filter(|file| !file.is_empty())
            .map(str::to_owned)
            .collect(),
    }
}

/// SPDX 2.3 has one tag for a byte range and one for a line range.
pub fn range_line(range: &Range) -> Option<Line> {
    let line = |tag: &str, start: &Option<Natural>, end: &Option<Natural>| {
        let value = format!("{}:{}", start.as_ref()?.text(), end.as_ref()?.text());
        Some(Line {
            tag: tag.to_owned(),
            value,
        })
    };
    line("SnippetByteRange", &range.start.offset, &range.end.offset).or_else(|| {
        line(
            "SnippetLineRange",
            &range.start.line_number,
            &range.end.line_number,
        )
    })
}

pub fn range_of(tag: &str, file: &str, text: &str) -> Option<Range> {
    let (start, end) = text.split_once(':')?;
    let pointer = |text: &str| {
        let number = Some(Natural::from_text(trim(text))?);
        let (offset, line_number) = if tag == "SnippetByteRange" {
            (number, None)
        } else {
            (None, number)
        };
        Some(Pointer {
            reference: Some(file.to_owned()),
            offset,
            line_number,
        })
    };
    Some(Range {
        start: pointer(start)?,
        end: pointer(end)?,
    })
}

struct Lines<'w>(&'w mut dyn FnMut(Line));

impl Lines<'_> {
    fn one(&mut self, tag: &str, value: impl Into<String>) {
        (self.0)(Line {
            tag: tag.to_owned(),
            value: value.into(),
        });
    }

    fn each<'a>(&mut self, tag: &str, values: impl IntoIterator<Item = &'a String>) {
        for value in values {
            self.one(tag, value);
        }
    }

    fn annotations(&mut self, element: &str, annotations: &[Annotation]) {
        for a in annotations {
            self.one("Annotator", &a.annotator);
            self.one("AnnotationDate", &a.date);
            self.one("AnnotationType", &a.kind);
            self.one("SPDXREF", element);
            self.one("AnnotationComment", &a.comment);
        }
    }

    fn package(&mut self, p: &Package) {
        self.one("PackageName", &p.name);
        self.one("SPDXID", &p.id);
        self.each("PackageVersion", &p.version_info);
        self.each("PackageFileName", &p.file_name);
        self.each("PackageSupplier", &p.supplier);
        self.each("PackageOriginator", &p.originator);
        self.each("PackageDownloadLocation", &p.download_location);
        self.each("FilesAnalyzed", &p.files_analyzed.map(|b| b.to_string()));
        self.each(
            "PackageVerificationCode",
            &p.verification_code.as_ref().map(verification_code_text),
        );
        self.each(
            "PackageChecksum",
            &p.checksums.iter().map(checksum_text).collect::<Vec<_>>(),
        );
        self.each("PackageHomePage", &p.homepage);
        self.each("PackageSourceInfo", &p.source_info);
        self.each("PackageLicenseConcluded", &p.license_concluded);
        self.each("PackageLicenseInfoFromFiles", &p.license_info_from_files);
        self.each("PackageLicenseDeclared", &p.license_declared);
        self.each("PackageLicenseComments", &p.license_comments);
        self.each("PackageCopyrightText", &p.copyright_text);
        self.each("PackageSummary", &p.summary);
        self.each("PackageDescription", &p.description);
        self.each("PackageComment", &p.comment);
        for r in &p.external_refs {
            self.one("ExternalRef", external_ref_text(r));
            self.each("ExternalRefComment", &r.comment);
        }
        self.each("PackageAttributionText", &p.attribution_texts);
        self.each("PrimaryPackagePurpose", &p.primary_purpose);
        self.each("ReleaseDate", &p.release_date);
        self.each("BuiltDate", &p.built_date);
        self.each("ValidUntilDate", &p.valid_until_date);
        self.annotations(&p.id, &p.annotations);
    }

    fn file(&mut self, f: &File) {
        self.one("FileName", &f.name);
        self.one("SPDXID", &f.id);
        self.each("FileType", &f.types);
        self.each(
            "FileChecksum",
            &f.checksums.iter().map(checksum_text).collect::<Vec<_>>(),
        );
        self.each("LicenseConcluded", &f.license_concluded);
        self.each("LicenseInfoInFile", &f.license_info_in_files);
        self.each("LicenseComments", &f.license_comments);
        self.each("FileCopyrightText", &f.copyright_text);
        self.each("FileComment", &f.comment);
        self.each("FileNotice", &f.notice_text);
        self.each("FileContributor", &f.contributors);
        self.each("FileAttributionText", &f.attribution_texts);
        self.each("FileDependency", &f.dependencies);
        self.annotations(&f.id, &f.annotations);
    }

    fn snippet(&mut self, s: &Snippet) {
        self.one("SnippetSPDXID", &s.id);
        self.one("SnippetFromFileSPDXID", &s.from_file);
        s.ranges
            .iter()
            .filter_map(range_line)
            .for_each(&mut *self.0);
        self.each("SnippetLicenseConcluded", &s.license_concluded);
        self.each("LicenseInfoInSnippet", &s.license_info_in_snippets);
        self.each("SnippetLicenseComments", &s.license_comments);
        self.each("SnippetCopyrightText", &s.copyright_text);
        self.each("SnippetComment", &s.comment);
        self.each("SnippetName", &s.name);
        self.each("SnippetAttributionText", &s.attribution_texts);
        self.annotations(&s.id, &s.annotations);
    }

    fn license(&mut self, l: &ExtractedLicensingInfo) {
        self.one("LicenseID", &l.id);
        self.each("ExtractedText", &l.extracted_text);
        self.each("LicenseName", &l.name);
        self.each("LicenseCrossReference", &l.see_alsos);
        self.each("LicenseComment", &l.comment);
    }

    fn relationship(&mut self, r: &Relationship) {
        self.one("Relationship", relationship_text(r));
        self.each("RelationshipComment", &r.comment);
    }

    fn header(&mut self, d: &Document) {
        self.one("SPDXVersion", &d.version);
        self.one("DataLicense", &d.data_license);
        self.one("SPDXID", &d.id);
        self.one("DocumentName", &d.name);
        self.one("DocumentNamespace", &d.namespace);
        self.each(
            "ExternalDocumentRef",
            &d.external_document_refs
                .iter()
                .map(external_document_ref_text)
                .collect::<Vec<_>>(),
        );
        self.each("DocumentComment", &d.comment);
        self.each("LicenseListVersion", &d.creation_info.license_list_version);
        self.each("Creator", &d.creation_info.creators.0);
        self.each("Created", &d.creation_info.created);
        self.each("CreatorComment", &d.creation_info.comment);
    }
}

fn plain_relationship(element: &str, kind: &str, related: &str) -> Relationship {
    Relationship {
        element: element.to_owned(),
        related: related.to_owned(),
        kind: kind.to_owned(),
        comment: None,
    }
}

fn describes_relationships(d: &Document) -> Vec<Relationship> {
    let stated: HashSet<&str> = d
        .relationships
        .iter()
        .filter(|r| r.element == d.id && r.kind == "DESCRIBES")
        .map(|r| r.related.as_str())
        .collect();
    d.describes
        .iter()
        .filter(|member| !stated.contains(member.as_str()))
        .map(|member| plain_relationship(&d.id, "DESCRIBES", member))
        .collect()
}

fn has_files_relationships(d: &Document) -> impl Iterator<Item = Relationship> {
    d.packages.iter().flat_map(|p| {
        p.has_files
            .iter()
            .map(|file| plain_relationship(&p.id, "CONTAINS", file))
    })
}

fn first_package_by_file(d: &Document) -> HashMap<&str, usize> {
    let mut files: HashMap<&str, Vec<&str>> = HashMap::new();
    for r in &d.relationships {
        match r.kind.as_str() {
            "CONTAINS" => files.entry(&r.element).or_default().push(&r.related),
            "CONTAINED_BY" => files.entry(&r.related).or_default().push(&r.element),
            _ => {}
        }
    }
    for p in &d.packages {
        files
            .entry(&p.id)
            .or_default()
            .extend(p.has_files.iter().map(String::as_str));
    }
    let mut first = HashMap::new();
    for (i, p) in d.packages.iter().enumerate() {
        for file in files.remove(p.id.as_str()).unwrap_or_default() {
            first.entry(file).or_insert(i);
        }
    }
    first
}

fn files_by_place(d: &Document) -> (Vec<&File>, Vec<Vec<&File>>) {
    let first_package_by_file = first_package_by_file(d);
    let mut in_no_package = Vec::new();
    let mut in_package = vec![Vec::new(); d.packages.len()];
    for f in &d.files {
        first_package_by_file
            .get(f.id.as_str())
            .map_or(&mut in_no_package, |i| &mut in_package[*i])
            .push(f);
    }
    (in_no_package, in_package)
}

/// A file stands after the first package that contains it (SPDX 2.3, clause 5.2.3).
pub fn write_lines(d: &Document, write: &mut dyn FnMut(Line)) {
    let (in_no_package, in_package) = files_by_place(d);
    let mut lines = Lines(write);
    lines.header(d);
    lines.annotations(&d.id, &d.annotations);
    for r in &d.reviews {
        lines.one("Reviewer", r.reviewer.clone().unwrap_or_default());
        lines.one("ReviewDate", &r.date);
        lines.each("ReviewComment", &r.comment);
    }
    describes_relationships(d)
        .iter()
        .for_each(|r| lines.relationship(r));
    in_no_package.into_iter().for_each(|f| lines.file(f));
    for (p, files) in d.packages.iter().zip(in_package) {
        lines.package(p);
        files.into_iter().for_each(|f| lines.file(f));
    }
    d.snippets.iter().for_each(|s| lines.snippet(s));
    d.licenses.iter().for_each(|l| lines.license(l));
    d.relationships.iter().for_each(|r| lines.relationship(r));
    has_files_relationships(d).for_each(|r| lines.relationship(&r));
}

fn is_plain(value: &str) -> bool {
    trim(value) == value && !value.contains(['\n', '\r']) && !value.starts_with(TEXT_OPEN)
}

fn is_word(text: &str) -> bool {
    !text.is_empty() && !text.contains(is_space)
}

/// What `read` gives for the text of `write`: relationships take the place of `documentDescribes` and `hasFiles`.
pub fn normal_form(d: &Document) -> Document {
    let (in_no_package, in_package) = files_by_place(d);
    let contained = d.packages.iter().zip(&in_package).flat_map(|(p, files)| {
        files
            .iter()
            .map(|f| plain_relationship(&p.id, "CONTAINS", &f.id))
    });
    let mut normal = d.clone();
    normal.relationships = describes_relationships(d);
    normal.relationships.extend_from_slice(&d.relationships);
    normal.relationships.extend(has_files_relationships(d));
    normal.relationships.extend(contained);
    let files = in_no_package.into_iter();
    normal.files = files
        .chain(in_package.iter().flatten().copied())
        .cloned()
        .collect();
    normal.describes.clear();
    normal.packages.iter_mut().for_each(|p| p.has_files.clear());
    normal
}

/// Whether `read` gives back the document that `write` writes.
pub fn is_writable(d: &Document) -> bool {
    let is_checksum =
        |c: &Checksum| is_word(&c.algorithm) && !c.algorithm.contains(':') && is_word(&c.value);
    let is_verification_code = |code: &PackageVerificationCode| {
        let is_file = |f: &String| !f.is_empty() && trim(f) == f && !f.contains([',', '\n']);
        is_word(&code.value) && !code.value.contains('(') && code.excluded_files.iter().all(is_file)
    };
    let is_range = |file: &String, range: &Range| {
        let ends = [&range.start, &range.end];
        let have = |has_offset: bool| {
            ends.iter()
                .all(|p| p.offset.is_some() == has_offset && p.line_number.is_some() != has_offset)
        };
        ends.iter().all(|p| p.reference.as_ref() == Some(file)) && (have(true) || have(false))
    };
    let elements = d.packages.iter().map(|p| &p.id);
    let elements = elements.chain(d.files.iter().map(|f| &f.id));
    let mut ids = elements
        .chain(d.snippets.iter().map(|s| &s.id))
        .chain([&d.id]);
    let mut seen = HashSet::new();
    let mut values_are_writable = true;
    write_lines(d, &mut |Line { value, .. }| {
        values_are_writable &= is_plain(&value) || !value.contains(TEXT_CLOSE);
    });
    values_are_writable
        && ids.all(|id| is_word(id) && seen.insert(id))
        && d.external_document_refs.iter().all(|r| {
            is_word(&r.id) && is_word(&r.document) && r.checksum.as_ref().is_none_or(is_checksum)
        })
        && d.describes.iter().all(|id| is_word(id))
        && d.reviews.iter().all(|review| review.reviewer.is_some())
        && d.packages.iter().all(|p| {
            p.checksums.iter().all(is_checksum)
                && p.verification_code
                    .as_ref()
                    .is_none_or(is_verification_code)
                && p.has_files.iter().all(|id| is_word(id))
                && p.external_refs.iter().all(|r| {
                    [&r.category, &r.kind, &r.locator]
                        .into_iter()
                        .all(|text| is_word(text))
                })
        })
        && d.files.iter().all(|f| f.checksums.iter().all(is_checksum))
        && d.snippets
            .iter()
            .all(|s| s.ranges.iter().all(|range| is_range(&s.from_file, range)))
        && d.relationships.iter().all(|r| {
            [&r.element, &r.kind, &r.related]
                .into_iter()
                .all(|text| is_word(text))
        })
}

pub fn write(d: &Document) -> String {
    let mut out = String::new();
    write_lines(d, &mut |Line { tag, value }| {
        if FIRST_TAGS_OF_ELEMENTS.contains(&tag.as_str()) {
            out.push('\n');
        }
        let (open, close) = if is_plain(&value) {
            ("", "")
        } else {
            (TEXT_OPEN, TEXT_CLOSE)
        };
        out.push_str(&format!("{tag}: {open}{value}{close}\n"));
    });
    out
}

enum Current {
    Header,
    Package(Box<Package>),
    File(File),
    Snippet(Snippet),
    License(ExtractedLicensingInfo),
    Annotation {
        element: String,
        annotation: Annotation,
    },
    Review(Review),
    Relationship(Relationship),
}

struct Reader {
    document: Document,
    current: Current,
    /// The identifier of the package that the next files belong to (SPDX 2.3, clause 5.2.3).
    package: Option<String>,
    contained: Vec<Relationship>,
    annotations: Vec<(String, Annotation)>,
}

type Refusal = String;

fn unexpected(tag: &str) -> Result<(), Refusal> {
    Err(format!("unexpected tag `{tag}` here; ignored"))
}

impl Document {
    fn set(&mut self, tag: &str, value: String) -> Result<(), Refusal> {
        match tag {
            "SPDXVersion" => self.version = value,
            "DataLicense" => self.data_license = value,
            "SPDXID" => self.id = value,
            "DocumentName" => self.name = value,
            "DocumentNamespace" => self.namespace = value,
            "DocumentComment" => self.comment = Some(value),
            "LicenseListVersion" => self.creation_info.license_list_version = Some(value),
            "Creator" => self.creation_info.creators.0.push(value),
            "Created" => self.creation_info.created = Some(value),
            "CreatorComment" => self.creation_info.comment = Some(value),
            "DocumentDescribes" => self.describes.push(value),
            "ExternalDocumentRef" => {
                let read = external_document_ref_of(&value)
                    .ok_or_else(|| format!("malformed ExternalDocumentRef `{value}`"))?;
                self.external_document_refs.push(read);
            }
            _ => return unexpected(tag),
        }
        Ok(())
    }
}

fn checksum_in(tag: &str, value: &str) -> Result<Checksum, Refusal> {
    checksum_of(value).ok_or_else(|| format!("malformed {tag} `{value}`; it is not read"))
}

impl Package {
    fn set(&mut self, tag: &str, value: String) -> Result<(), Refusal> {
        match tag {
            "SPDXID" => self.id = value,
            "PackageVersion" => self.version_info = Some(value),
            "PackageFileName" => self.file_name = Some(value),
            "PackageSupplier" => self.supplier = Some(value),
            "PackageOriginator" => self.originator = Some(value),
            "PackageDownloadLocation" => self.download_location = Some(value),
            "FilesAnalyzed" => {
                self.files_analyzed = Some(value.eq_ignore_ascii_case("true"));
                if value != "true" && value != "false" {
                    return Err(format!(
                        "FilesAnalyzed `{value}` is not `true` or `false` (7.8)"
                    ));
                }
            }
            "PackageVerificationCode" => {
                self.verification_code = Some(verification_code_of(&value))
            }
            "PackageChecksum" => self.checksums.push(checksum_in(tag, &value)?),
            "PackageHomePage" => self.homepage = Some(value),
            "PackageSourceInfo" => self.source_info = Some(value),
            "PackageLicenseConcluded" => self.license_concluded = Some(value),
            "PackageLicenseInfoFromFiles" => self.license_info_from_files.push(value),
            "PackageLicenseDeclared" => self.license_declared = Some(value),
            "PackageLicenseComments" => self.license_comments = Some(value),
            "PackageCopyrightText" => self.copyright_text = Some(value),
            "PackageSummary" => self.summary = Some(value),
            "PackageDescription" => self.description = Some(value),
            "PackageComment" => self.comment = Some(value),
            "ExternalRef" => {
                let read = external_ref_of(&value).ok_or_else(|| {
                    format!(
                        "ExternalRef `{value}` is not `<category> <type> <locator>`; it is not read"
                    )
                })?;
                self.external_refs.push(read);
            }
            "ExternalRefComment" => {
                let last = self
                    .external_refs
                    .last_mut()
                    .filter(|r| r.comment.is_none());
                last.ok_or(
                    "ExternalRefComment does not follow an ExternalRef (7.22); it is not read",
                )?
                .comment = Some(value);
            }
            "PackageAttributionText" => self.attribution_texts.push(value),
            "PrimaryPackagePurpose" => self.primary_purpose = Some(value),
            "ReleaseDate" => self.release_date = Some(value),
            "BuiltDate" => self.built_date = Some(value),
            "ValidUntilDate" => self.valid_until_date = Some(value),
            _ => return unexpected(tag),
        }
        Ok(())
    }
}

impl File {
    fn set(&mut self, tag: &str, value: String) -> Result<(), Refusal> {
        match tag {
            "SPDXID" => self.id = value,
            "FileType" => self.types.push(value),
            "FileChecksum" => self.checksums.push(checksum_in(tag, &value)?),
            "LicenseConcluded" => self.license_concluded = Some(value),
            "LicenseInfoInFile" => self.license_info_in_files.push(value),
            "LicenseComments" => self.license_comments = Some(value),
            "FileCopyrightText" => self.copyright_text = Some(value),
            "FileComment" => self.comment = Some(value),
            "FileNotice" => self.notice_text = Some(value),
            "FileContributor" => self.contributors.push(value),
            "FileAttributionText" => self.attribution_texts.push(value),
            "FileDependency" => self.dependencies.push(value),
            _ => return unexpected(tag),
        }
        Ok(())
    }
}

impl Snippet {
    fn set(&mut self, tag: &str, value: String) -> Result<(), Refusal> {
        match tag {
            "SnippetFromFileSPDXID" => self.from_file = value,
            "SnippetByteRange" | "SnippetLineRange" => {
                let read = range_of(tag, &self.from_file, &value)
                    .ok_or_else(|| format!("malformed {tag} `{value}`; it is not read"))?;
                self.ranges.push(read);
            }
            "SnippetLicenseConcluded" => self.license_concluded = Some(value),
            "LicenseInfoInSnippet" => self.license_info_in_snippets.push(value),
            "SnippetLicenseComments" => self.license_comments = Some(value),
            "SnippetCopyrightText" => self.copyright_text = Some(value),
            "SnippetComment" => self.comment = Some(value),
            "SnippetName" => self.name = Some(value),
            "SnippetAttributionText" => self.attribution_texts.push(value),
            _ => return unexpected(tag),
        }
        Ok(())
    }
}

impl Current {
    fn first_line(tag: &str, value: &str) -> Option<Result<Current, Refusal>> {
        let value = value.to_owned();
        Some(Ok(match tag {
            "PackageName" => Current::Package(Box::new(Package {
                name: value,
                ..Package::default()
            })),
            "FileName" => Current::File(File {
                name: value,
                ..File::default()
            }),
            "SnippetSPDXID" => Current::Snippet(Snippet {
                id: value,
                ..Snippet::default()
            }),
            "LicenseID" => Current::License(ExtractedLicensingInfo {
                id: value,
                ..ExtractedLicensingInfo::default()
            }),
            "Annotator" => Current::Annotation {
                element: String::new(),
                annotation: Annotation {
                    annotator: value,
                    ..Annotation::default()
                },
            },
            "Reviewer" => Current::Review(Review {
                reviewer: Some(value),
                ..Review::default()
            }),
            "Relationship" => {
                return Some(
                    relationship_of(&value)
                        .map(Current::Relationship)
                        .ok_or_else(|| format!("malformed Relationship `{value}`")),
                );
            }
            _ => return None,
        }))
    }
}

impl Reader {
    fn end_current(&mut self) {
        match std::mem::replace(&mut self.current, Current::Header) {
            Current::Header => {}
            Current::Package(p) => {
                self.package = (!p.id.is_empty()).then(|| p.id.clone());
                self.document.packages.push(*p);
            }
            Current::File(f) => {
                if let Some(package) = self.package.as_ref().filter(|_| !f.id.is_empty()) {
                    self.contained
                        .push(plain_relationship(package, "CONTAINS", &f.id));
                }
                self.document.files.push(f);
            }
            Current::Snippet(s) => self.document.snippets.push(s),
            Current::License(l) => self.document.licenses.push(l),
            Current::Annotation {
                element,
                annotation,
            } => self.annotations.push((element, annotation)),
            Current::Review(r) => self.document.reviews.push(r),
            Current::Relationship(r) => self.document.relationships.push(r),
        }
    }

    fn line(&mut self, Line { tag, value }: Line) -> Result<(), Refusal> {
        if let Some(first) = Current::first_line(&tag, &value) {
            self.end_current();
            self.current = first?;
            return Ok(());
        }
        match &mut self.current {
            Current::Header => return self.document.set(&tag, value),
            Current::Package(p) => return p.set(&tag, value),
            Current::File(f) => return f.set(&tag, value),
            Current::Snippet(s) => return s.set(&tag, value),
            Current::License(l) => match tag.as_str() {
                "ExtractedText" => l.extracted_text = Some(value),
                "LicenseName" => l.name = Some(value),
                "LicenseCrossReference" => l.see_alsos.push(value),
                "LicenseComment" => l.comment = Some(value),
                _ => return unexpected(&tag),
            },
            Current::Annotation {
                element,
                annotation,
            } => match tag.as_str() {
                "AnnotationDate" => annotation.date = value,
                "AnnotationType" => annotation.kind = value,
                "SPDXREF" => *element = value,
                "AnnotationComment" => annotation.comment = value,
                _ => return unexpected(&tag),
            },
            Current::Review(r) => match tag.as_str() {
                "ReviewDate" => r.date = value,
                "ReviewComment" => r.comment = Some(value),
                _ => return unexpected(&tag),
            },
            Current::Relationship(r) => match tag.as_str() {
                "RelationshipComment" => r.comment = Some(value),
                _ => return unexpected(&tag),
            },
        }
        Ok(())
    }

    fn finish(mut self, warnings: &mut Vec<Warning>) -> Document {
        self.end_current();
        let mut document = self.document;
        document.relationships.extend(self.contained);
        let mut of_element: HashMap<&str, Vec<&Annotation>> = HashMap::new();
        for (element, annotation) in &self.annotations {
            if element.is_empty() || *element == document.id {
                document.annotations.push(annotation.clone());
            }
            if !element.is_empty() {
                of_element.entry(element).or_default().push(annotation);
            }
        }
        let mut known = HashSet::from([String::new(), document.id.clone()]);
        let packages = document
            .packages
            .iter_mut()
            .map(|p| (&p.id, &mut p.annotations));
        let files = document
            .files
            .iter_mut()
            .map(|f| (&f.id, &mut f.annotations));
        let snippets = document
            .snippets
            .iter_mut()
            .map(|s| (&s.id, &mut s.annotations));
        for (id, annotations) in packages.chain(files).chain(snippets) {
            annotations.extend(
                of_element
                    .get(id.as_str())
                    .into_iter()
                    .flatten()
                    .map(|a| (*a).clone()),
            );
            known.insert(id.clone());
        }
        for (element, _) in self
            .annotations
            .iter()
            .filter(|(element, _)| !known.contains(element))
        {
            let message = format!(
                "annotation of `{element}`, which is not an element of this document; it is not read"
            );
            warnings.push(Warning {
                line: None,
                message,
            });
        }
        document
    }
}

pub fn read(text: &str) -> Result<(Document, Vec<Warning>), String> {
    let TaggedLines {
        lines,
        mut warnings,
        ..
    } = tagged_lines(&lines_of(text));
    let mut reader = Reader {
        document: Document::default(),
        current: Current::Header,
        package: None,
        contained: Vec::new(),
        annotations: Vec::new(),
    };
    for (number, line) in lines {
        let has_long_number = |text: &str| {
            text.split(|c: char| !(c.is_ascii_digit() || c == '_'))
                .any(|digits| digits.len() > RANGE_DIGITS)
        };
        if RANGE_TAGS.contains(&line.tag.as_str()) && has_long_number(&line.value) {
            return Err(format!(
                "line {number}: more than {RANGE_DIGITS} characters in a number"
            ));
        }
        if let Err(message) = reader.line(line) {
            warnings.push(Warning {
                line: Some(number),
                message,
            });
        }
    }
    Ok((reader.finish(&mut warnings), warnings))
}
