//! The section "The file" of `docs/loss-list.md`.

use std::collections::BTreeMap;

use super::Direction;
use super::entries::{Entry, Losses, member, text};
use super::kinds::OTHER_FORM;
use super::written_form::Renamed;
use bomsmith_model::json::{Json, Number};

const VERSION: usize = 5;

pub(super) const KEY_ORDER: [&str; 30] = [
    "version",
    "tool",
    "toolVersion",
    "from",
    "to",
    "input",
    "output",
    "givesInputBack",
    "summary",
    "renamed",
    "convertedOnly",
    "losses",
    "unread",
    "format",
    "serialization",
    "documentId",
    "sha256",
    "contentSha256",
    "total",
    "byKind",
    "kind",
    "action",
    "location",
    "element",
    "field",
    "original",
    "originalElement",
    "converted",
    "convertedElement",
    "detail",
];

pub(super) struct Unread {
    pub kind: String,
    pub location: String,
    pub original: Json,
    pub detail: String,
}

pub(super) struct Origin {
    pub document_id: String,
    pub sha256: String,
}

pub(super) struct File<'a> {
    pub direction: Direction,
    pub serialization: String,
    pub input: Origin,
    pub content_sha256: Option<String>,
    pub output: Origin,
    pub gives_input_back: bool,
    pub renamed: Renamed,
    pub losses: Losses<'a>,
    pub unread: Vec<Unread>,
}

/// No string of JSON holds a quote without a backslash.
pub(super) fn without_promise(promising_text: &str) -> String {
    promising_text.replacen(r#""givesInputBack": true"#, r#""givesInputBack": false"#, 1)
}

fn count(count: usize) -> Json {
    Json::Number(Number::from_count(count))
}

fn items<'a>(json: &'a Json, key: &str) -> Result<&'a [Json], String> {
    let items = member(json, key)?.as_array();
    items.ok_or(format!("{key} is not an array"))
}

impl<'a> File<'a> {
    pub(crate) fn counts_by_kind(&self) -> BTreeMap<&str, usize> {
        let lost = self.losses.entries.iter();
        let lost = lost.filter(|entry| entry.original.is_some());
        let unread = self.unread.iter().map(|unread| &unread.kind);
        let mut counts = BTreeMap::new();
        for kind in lost.map(|entry| &entry.kind).chain(unread) {
            *counts.entry(kind.as_str()).or_default() += 1;
        }
        counts
    }

    pub(crate) fn to_text(&self) -> String {
        let by_kind = self.counts_by_kind();
        let total = by_kind.iter().filter(|(kind, _)| **kind != OTHER_FORM.name);
        let total = total.map(|(_, count)| count).sum();
        let by_kind = by_kind.into_iter();
        let by_kind = by_kind.map(|(kind, number)| (kind.to_owned(), count(number)));
        let (source, target) = (self.direction.source(), self.direction.target());
        let format = |format: &super::facts::Format, serialization: &str| {
            Json::object([
                ("format", format.name.into()),
                ("version", format.version.into()),
                ("serialization", serialization.into()),
            ])
        };
        let origin = |origin: &Origin| {
            [
                ("documentId", origin.document_id.as_str().into()),
                ("sha256", origin.sha256.as_str().into()),
            ]
            .map(|(key, value)| (key.to_owned(), value))
        };
        let content = self.content_sha256.as_deref();
        let content = content.map(|digest| ("contentSha256".to_owned(), digest.into()));
        let input = origin(&self.input).into_iter().chain(content);
        let renamed = self.renamed.iter().map(|(original, converted)| {
            Json::object([
                ("original", original.as_str().into()),
                ("converted", converted.as_str().into()),
            ])
        });
        let converted_only = self.losses.converted_only.iter();
        let unread = self.unread.iter().map(|unread| {
            Json::object([
                ("kind", unread.kind.as_str().into()),
                ("location", unread.location.as_str().into()),
                ("original", unread.original.clone()),
                ("detail", unread.detail.as_str().into()),
            ])
        });
        let file = Json::object([
            ("version", count(VERSION)),
            ("tool", "bomsmith".into()),
            ("toolVersion", env!("CARGO_PKG_VERSION").into()),
            ("from", format(source, &self.serialization)),
            ("to", format(target, self.direction.written_serialization())),
            ("input", Json::Object(input.collect())),
            ("output", Json::Object(origin(&self.output).into())),
            ("givesInputBack", Json::Bool(self.gives_input_back)),
            (
                "summary",
                Json::object([
                    ("total", count(total)),
                    ("byKind", Json::Object(by_kind.collect())),
                ]),
            ),
            ("renamed", Json::Array(renamed.collect())),
            (
                "convertedOnly",
                Json::Array(converted_only.map(|id| id.as_str().into()).collect()),
            ),
            (
                "losses",
                Json::Array(self.losses.entries.iter().map(Entry::to_json).collect()),
            ),
            ("unread", Json::Array(unread.collect())),
        ]);
        let mut text = file.pretty(&KEY_ORDER);
        text.shrink_to_fit();
        text
    }

    pub(crate) fn from_json(json: &'a Json) -> Result<File<'a>, String> {
        let version = member(json, "version")?;
        if *version != count(VERSION) {
            return Err(format!(
                "the version {version} of the loss list is not known"
            ));
        }
        let format = |key: &str| -> Result<(&str, &str), String> {
            let format = member(json, key)?;
            Ok((text(format, "format")?, text(format, "version")?))
        };
        let (source, target) = (format("from")?, format("to")?);
        let is_wanted = |direction: &Direction| {
            let (from, to) = (direction.source(), direction.target());
            (from.name, from.version) == source && (to.name, to.version) == target
        };
        let direction = Direction::ALL.into_iter().find(is_wanted).ok_or(format!(
            "no conversion from {} {} to {} {}",
            source.0, source.1, target.0, target.1
        ))?;
        let origin = |key: &str| -> Result<Origin, String> {
            let origin = member(json, key)?;
            Ok(Origin {
                document_id: text(origin, "documentId")?.to_owned(),
                sha256: text(origin, "sha256")?.to_owned(),
            })
        };
        let content = member(json, "input")?.get("contentSha256");
        let Json::Bool(gives_input_back) = *member(json, "givesInputBack")? else {
            return Err("givesInputBack is not a boolean".to_owned());
        };
        let renamed = items(json, "renamed")?.iter().map(|pair| {
            let (original, converted) = (text(pair, "original")?, text(pair, "converted")?);
            Ok((original.to_owned(), converted.to_owned()))
        });
        let converted_only = items(json, "convertedOnly")?.iter();
        let converted_only = converted_only.map(|id| {
            let id = id.as_text().map(str::to_owned);
            id.ok_or("convertedOnly has a value that is not a string".to_owned())
        });
        let unread = items(json, "unread")?.iter().map(|unread| {
            Ok(Unread {
                kind: text(unread, "kind")?.to_owned(),
                location: text(unread, "location")?.to_owned(),
                original: member(unread, "original")?.clone(),
                detail: text(unread, "detail")?.to_owned(),
            })
        });
        Ok(File {
            direction,
            serialization: text(member(json, "from")?, "serialization")?.to_owned(),
            input: origin("input")?,
            content_sha256: content.and_then(Json::as_text).map(str::to_owned),
            output: origin("output")?,
            gives_input_back,
            renamed: renamed.collect::<Result<_, String>>()?,
            losses: Losses {
                converted_only: converted_only.collect::<Result<_, _>>()?,
                entries: items(json, "losses")?
                    .iter()
                    .map(Entry::from_json)
                    .collect::<Result<_, _>>()?,
            },
            unread: unread.collect::<Result<_, String>>()?,
        })
    }
}
