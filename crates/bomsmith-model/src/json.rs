//! Reads and writes JSON.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};
use std::fmt::{self, Write as _};
use std::io;

use crate::small_map::SmallMap;

pub const DEPTH: usize = 64;
pub const LOSS_LIST_DEPTH: usize = 3 * DEPTH;
pub const ID_BYTES: usize = 32 << 10;
const NAME_BYTES: usize = 1 << 10;
pub const STRING_BYTES: usize = 4 << 20;
pub const NUMBER_CHARS: usize = 64;
const PROPERTIES: usize = 256;
const TYPES: usize = 100;
pub const ELEMENTS: usize = 8 << 20;

struct Limits {
    depth: usize,
    string_bytes: usize,
    id_bytes: usize,
    names: usize,
}

const OF_SBOM: Limits = Limits {
    depth: DEPTH,
    string_bytes: STRING_BYTES,
    id_bytes: ID_BYTES,
    names: 4096,
};

const OF_LOSS_LIST: Limits = Limits {
    depth: LOSS_LIST_DEPTH,
    string_bytes: usize::MAX,
    id_bytes: usize::MAX,
    names: 2 * OF_SBOM.names,
};

const ID_NAMES: [&str; 6] = [
    "spdxId",
    "@id",
    "SPDXID",
    "documentNamespace",
    "bom-ref",
    "serialNumber",
];
const TYPE_NAMES: [&str; 2] = ["type", "@type"];
const ELEMENT_LISTS: [&str; 7] = [
    "@graph",
    "packages",
    "files",
    "snippets",
    "components",
    "services",
    "vulnerabilities",
];

pub type Object = SmallMap<String, Json>;

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(Number),
    Text(String),
    Array(Vec<Json>),
    Object(Object),
}

/// An exact decimal number, `digits` × 10^-`scale`.
#[derive(Debug, Clone, PartialEq)]
pub struct Number {
    negative: bool,
    digits: String,
    scale: usize,
}

impl Number {
    pub fn from_count(count: usize) -> Number {
        Number::from_json(&count.to_string())
    }

    pub fn from_json(text: &str) -> Number {
        let (negative, text) = text
            .strip_prefix('-')
            .map_or((false, text), |rest| (true, rest));
        let (mantissa, exponent) = text.split_once(['e', 'E']).unwrap_or((text, "0"));
        let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
        let exponent: isize = exponent.parse().unwrap_or(0);
        let mut digits = format!("{whole}{fraction}");
        let scale = fraction.len().saturating_add_signed(-exponent);
        for _ in fraction.len()..usize::try_from(exponent).unwrap_or(0) {
            digits.push('0');
        }
        let digits = digits.trim_start_matches('0');
        Number {
            negative: negative && !digits.is_empty(),
            digits: digits.to_owned(),
            scale,
        }
    }

    pub fn has_no_decimal_places(&self) -> bool {
        self.scale == 0
    }

    pub fn is_natural(&self) -> bool {
        self.has_no_decimal_places() && !self.negative
    }

    pub fn is_integer(&self) -> bool {
        self.fraction().is_empty()
    }

    fn padded(&self) -> String {
        format!("{:0>width$}", self.digits, width = self.scale + 1)
    }

    fn fraction(&self) -> String {
        let padded = self.padded();
        padded[padded.len() - self.scale..]
            .trim_end_matches('0')
            .to_owned()
    }

    fn sign(&self) -> &'static str {
        if self.negative { "-" } else { "" }
    }

    /// The canonical text of `docs/loss-list.md`, which has no exponent.
    pub fn canonical(&self) -> String {
        let padded = self.padded();
        let whole = &padded[..padded.len() - self.scale];
        let fraction = self.fraction();
        let point = if fraction.is_empty() { "" } else { "." };
        format!("{}{whole}{point}{fraction}", self.sign())
    }

    fn written(&self) -> String {
        let zeros = self.scale.saturating_sub(self.digits.len().max(1) + 9);
        if zeros == 0 {
            return self.canonical();
        }
        let shifted = Number {
            scale: self.scale - zeros,
            ..self.clone()
        };
        format!("{}e-{zeros}", shifted.canonical())
    }
}

impl From<&str> for Json {
    fn from(text: &str) -> Json {
        Json::Text(text.to_owned())
    }
}

impl Json {
    pub fn object<const N: usize>(entries: [(&str, Json); N]) -> Json {
        Json::Object(entries.map(|(key, value)| (key.to_owned(), value)).into())
    }

    fn with_text(&self, change: &impl Fn(&str) -> String) -> Json {
        match self {
            Json::Text(text) => Json::Text(change(text)),
            Json::Array(items) => {
                Json::Array(items.iter().map(|item| item.with_text(change)).collect())
            }
            Json::Object(object) => Json::Object(
                object
                    .iter()
                    .map(|(key, value)| (change(key), value.with_text(change)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }

    pub fn with_shortest_numbers(self) -> Json {
        match self {
            Json::Number(number) => Json::Number(Number::from_json(&number.canonical())),
            Json::Array(items) => {
                Json::Array(items.into_iter().map(Json::with_shortest_numbers).collect())
            }
            Json::Object(object) => Json::Object(
                object
                    .into_iter()
                    .map(|(key, value)| (key, value.with_shortest_numbers()))
                    .collect(),
            ),
            other => other,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Json::Text(text) => Some(text),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&Object> {
        match self {
            Json::Object(object) => Some(object),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn has_number(&self, is_wanted: &impl Fn(&Number) -> bool) -> bool {
        match self {
            Json::Number(number) => is_wanted(number),
            Json::Array(items) => items.iter().any(|item| item.has_number(is_wanted)),
            Json::Object(object) => object.values().any(|value| value.has_number(is_wanted)),
            _ => false,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Json> {
        self.as_object()?.get(key)
    }

    /// The text with two spaces for each level. The keys of `first` come first, then the others in order.
    pub fn pretty(&self, first: &[&str]) -> String {
        let mut out = String::new();
        self.write_pretty(first, 0, &mut out);
        out.push('\n');
        out
    }

    pub fn write_pretty(&self, first: &[&str], level: usize, out: &mut String) {
        let line = |out: &mut String, level: usize| {
            out.push('\n');
            out.extend(std::iter::repeat_n("  ", level));
        };
        match self {
            Json::Array(items) if !items.is_empty() => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    out.push_str(if i == 0 { "" } else { "," });
                    line(out, level + 1);
                    item.write_pretty(first, level + 1, out);
                }
                line(out, level);
                out.push(']');
            }
            Json::Object(object) if !object.is_empty() => {
                let place = |key: &str| first.iter().position(|name| *name == key);
                let mut entries: Vec<_> = object.iter().collect();
                entries.sort_by_key(|(key, _)| place(key).unwrap_or(first.len()));
                out.push('{');
                for (i, (key, value)) in entries.into_iter().enumerate() {
                    out.push_str(if i == 0 { "" } else { "," });
                    line(out, level + 1);
                    push_quoted(key, out);
                    out.push_str(": ");
                    value.write_pretty(first, level + 1, out);
                }
                line(out, level);
                out.push('}');
            }
            Json::Text(text) => push_quoted(text, out),
            other => {
                let _ = write!(out, "{other}");
            }
        }
    }
}

pub type List<'a> = (&'a str, Box<dyn Iterator<Item = Json> + 'a>);

/// Writes the text that `pretty` gives for an object with these arrays, and holds one entry at a time.
pub fn write_lists(out: &mut impl io::Write, first: &[&str], lists: Vec<List>) -> io::Result<()> {
    let mut text = String::new();
    for (i, (name, entries)) in lists.into_iter().enumerate() {
        write!(
            out,
            "{}\n  {}: [",
            if i == 0 { "{" } else { "," },
            quoted(name)
        )?;
        let mut end = "]";
        for (i, entry) in entries.enumerate() {
            text.clear();
            entry.write_pretty(first, 2, &mut text);
            write!(out, "{}\n    {text}", if i == 0 { "" } else { "," })?;
            end = "\n  ]";
        }
        out.write_all(end.as_bytes())?;
    }
    out.write_all(b"\n}\n")
}

impl fmt::Display for Json {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Json::Null => f.write_str("null"),
            Json::Bool(b) => write!(f, "{b}"),
            Json::Number(n) => f.write_str(&n.written()),
            Json::Text(text) => f.write_str(&quoted(text)),
            Json::Array(items) => {
                f.write_char('[')?;
                for (i, item) in items.iter().enumerate() {
                    write!(f, "{}{item}", if i == 0 { "" } else { "," })?;
                }
                f.write_char(']')
            }
            Json::Object(object) => {
                f.write_char('{')?;
                for (i, (key, value)) in object.iter().enumerate() {
                    write!(
                        f,
                        "{}{}:{value}",
                        if i == 0 { "" } else { "," },
                        quoted(key)
                    )?;
                }
                f.write_char('}')
            }
        }
    }
}

/// The order of the two texts as JSON strings, with their quotes and escapes.
pub fn cmp_quoted(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let is_same = |(a, b): &(u8, u8)| a == b;
    let same = a.bytes().zip(b.bytes()).take_while(is_same).count();
    let written = |text: &str| written_byte_or_end(text.as_bytes().get(same).copied());
    written(a).cmp(&written(b))
}

fn written_byte_or_end(byte: Option<u8>) -> [u8; 6] {
    let hex = |digit: u8| b"0123456789abcdef"[usize::from(digit)];
    match byte {
        None => [b'"', 0, 0, 0, 0, 0],
        Some(c @ (b'"' | b'\\')) => [b'\\', c, 0, 0, 0, 0],
        Some(b'\n') => [b'\\', b'n', 0, 0, 0, 0],
        Some(b'\r') => [b'\\', b'r', 0, 0, 0, 0],
        Some(c) if c < b' ' => [b'\\', b'u', b'0', b'0', hex(c >> 4), hex(c & 15)],
        Some(c) => [c, 0, 0, 0, 0, 0],
    }
}

fn quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    push_quoted(text, &mut out);
    out
}

fn push_quoted(text: &str, out: &mut String) {
    out.push('"');
    let mut rest = text;
    while let Some(at) = rest.bytes().position(needs_escape) {
        out.push_str(&rest[..at]);
        match rest.as_bytes()[at] {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            c => {
                let _ = write!(out, "\\u{c:04x}");
            }
        }
        rest = &rest[at + 1..];
    }
    out.push_str(rest);
    out.push('"');
}

fn needs_escape(byte: u8) -> bool {
    byte < b' ' || byte == b'"' || byte == b'\\'
}

/// Like [`parse`], and refuses an SBOM over a limit of section 13 of `docs/conversion-rules.md`.
pub fn parse_sbom(bytes: &[u8]) -> Result<Json, String> {
    let json = parse(bytes)?;
    check_limits(&json)?;
    Ok(json)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Skimmed {
    HasWantedKey,
    LacksWantedKey,
    NeedsParse,
}

/// Applies the limits of [`parse_sbom`] with no tree. Only that function has the message of a refusal.
pub fn skim_sbom(bytes: &[u8], wanted: &str, seen: impl FnMut(&str)) -> Skimmed {
    let Ok(text) = utf8(bytes) else {
        return Skimmed::NeedsParse;
    };
    let mut skim = Skim {
        parser: Parser {
            text,
            at: 0,
            mark: None,
            depth: DEPTH,
            has_lone_surrogate: false,
        },
        wanted,
        seen,
        found: false,
        elements: 0,
        keys_of_open_objects: Vec::new(),
        names: HashSet::new(),
    };
    let is_accepted = skim.value(0, None).is_some();
    skim.parser.space();
    match skim.found {
        _ if !is_accepted || skim.parser.at < bytes.len() => Skimmed::NeedsParse,
        true => Skimmed::HasWantedKey,
        false => Skimmed::LacksWantedKey,
    }
}

struct Skim<'a, 'w, F> {
    parser: Parser<'a>,
    wanted: &'w str,
    seen: F,
    found: bool,
    elements: usize,
    keys_of_open_objects: Vec<Cow<'a, str>>,
    names: HashSet<Cow<'a, str>>,
}

impl<'a, F: FnMut(&str)> Skim<'a, '_, F> {
    fn value(&mut self, depth: usize, key_of_value: Option<&str>) -> Option<()> {
        let is_under = |names: &[&str]| key_of_value.is_some_and(|key| names.contains(&key));
        self.parser.space();
        match self.parser.peek() {
            Some(b'{') => self.object(depth + 1),
            Some(b'[') => {
                let items = self.array(depth + 1)?;
                if depth == 1 && is_under(&ELEMENT_LISTS) {
                    self.elements += items;
                }
                (self.elements <= ELEMENTS && (items <= TYPES || !is_under(&TYPE_NAMES)))
                    .then_some(())
            }
            Some(b'"') => {
                let text = self.parser.string().ok()?;
                (self.seen)(&text);
                (text.len() <= STRING_BYTES && (text.len() <= ID_BYTES || !is_under(&ID_NAMES)))
                    .then_some(())
            }
            _ => self.parser.value(depth).ok().map(drop),
        }
    }

    fn array(&mut self, depth: usize) -> Option<usize> {
        self.parser.open(depth).ok()?;
        if self.parser.eat(b']') {
            return Some(0);
        }
        let mut items = 0;
        loop {
            self.value(depth, None)?;
            items += 1;
            if self.parser.eat(b']') {
                return Some(items);
            }
            if !self.parser.eat(b',') {
                return None;
            }
        }
    }

    fn object(&mut self, depth: usize) -> Option<()> {
        self.parser.open(depth).ok()?;
        if self.parser.eat(b'}') {
            return Some(());
        }
        let first = self.keys_of_open_objects.len();
        loop {
            self.parser.space();
            let key = self.parser.string().ok()?;
            (self.seen)(&key);
            let is_new = !self.keys_of_open_objects[first..].contains(&key);
            if !is_new || key.len() > NAME_BYTES || !self.parser.eat(b':') {
                return None;
            }
            self.found |= depth == 1 && key == self.wanted;
            self.names.insert(key.clone());
            self.keys_of_open_objects.push(key.clone());
            if self.keys_of_open_objects.len() - first > PROPERTIES
                || self.names.len() > OF_SBOM.names
            {
                return None;
            }
            self.value(depth, Some(&key))?;
            if self.parser.eat(b'}') {
                self.keys_of_open_objects.truncate(first);
                return Some(());
            }
            if !self.parser.eat(b',') {
                return None;
            }
        }
    }
}

pub fn parse_loss_list(bytes: &[u8]) -> Result<Json, String> {
    let (json, _) = parse_marked(utf8(bytes)?, None, OF_LOSS_LIST.depth)?;
    check(&OF_LOSS_LIST, &json)?;
    Ok(json)
}

fn utf8(bytes: &[u8]) -> Result<&str, String> {
    std::str::from_utf8(bytes).map_err(|e| e.to_string())
}

/// Each lone surrogate becomes U+FFFD.
pub fn parse(bytes: &[u8]) -> Result<Json, String> {
    parse_marked(utf8(bytes)?, None, DEPTH).map(|(json, _)| json)
}

/// `mark` takes the place of the `\\` of each lone surrogate. The result says whether there is one.
fn parse_marked(text: &str, mark: Option<char>, depth: usize) -> Result<(Json, bool), String> {
    let mut parser = Parser {
        text,
        at: 0,
        mark,
        depth,
        has_lone_surrogate: false,
    };
    let value = parser.value(0)?;
    parser.space();
    if parser.at < text.len() {
        Err(parser.error("the text goes on after the value"))
    } else {
        Ok((value, parser.has_lone_surrogate))
    }
}

/// The JSON pointer and the value of each part of `json` that has a lone surrogate in `text`, with the escape as text.
pub fn lone_surrogates(text: &str, json: &Json) -> Vec<(String, Json)> {
    if !text.contains("\\u") {
        return Vec::new();
    }
    let private_use = '\u{e000}'..'\u{f900}';
    let escaped = text.match_indices(['\\']).filter_map(|(at, _)| {
        text.get(at + 1..at + 2)
            .filter(|c| c.eq_ignore_ascii_case("u"))?;
        let digits = text.get(at + 2..at + 6)?;
        char::from_u32(u32::from_str_radix(digits, 16).ok()?)
    });
    let used: HashSet<char> = text
        .chars()
        .chain(escaped)
        .filter(|c| private_use.contains(c))
        .collect();
    let mark = private_use.clone().find(|c| !used.contains(c));
    match parse_marked(text, mark, DEPTH) {
        Ok((_, false)) => Vec::new(),
        Ok((marked, true)) if let Some(mark) = mark => {
            let mut parts = Vec::new();
            marked_parts(json, &marked, "", &mut parts);
            let with_escape = |(path, value): (String, &Json)| {
                (
                    path.replace(mark, "\\"),
                    value.with_text(&|text| text.replace(mark, "\\")),
                )
            };
            parts.into_iter().map(with_escape).collect()
        }
        _ => vec![(String::new(), Json::Null)],
    }
}

fn marked_parts<'a>(
    json: &Json,
    marked: &'a Json,
    path: &str,
    parts: &mut Vec<(String, &'a Json)>,
) {
    match (json, marked) {
        (Json::Text(a), Json::Text(b)) if a != b => parts.push((path.to_owned(), marked)),
        (Json::Array(a), Json::Array(b)) => {
            for (i, (a, b)) in a.iter().zip(b).enumerate() {
                marked_parts(a, b, &format!("{path}/{i}"), parts);
            }
        }
        (Json::Object(a), Json::Object(b)) => {
            for (key, b) in b {
                let path = format!("{path}/{}", pointer_key(key));
                match a.get(key) {
                    Some(a) => marked_parts(a, b, &path, parts),
                    None => parts.push((path, b)),
                }
            }
        }
        _ => {}
    }
}

struct Parser<'a> {
    text: &'a str,
    at: usize,
    mark: Option<char>,
    depth: usize,
    has_lone_surrogate: bool,
}

impl<'a> Parser<'a> {
    fn error(&self, what: &str) -> String {
        format!("offset {}: {what}", self.at)
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.at += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> bool {
        self.space();
        let found = self.peek() == Some(byte);
        self.at += usize::from(found);
        found
    }

    fn value(&mut self, depth: usize) -> Result<Json, String> {
        self.space();
        match self.peek() {
            Some(b'{') => self.object(depth + 1),
            Some(b'[') => self.array(depth + 1),
            Some(b'"') => Ok(Json::Text(self.string()?.into_owned())),
            Some(b'-' | b'0'..=b'9') => self.number().map(Json::Number),
            _ => {
                for (word, value) in [
                    ("null", Json::Null),
                    ("true", Json::Bool(true)),
                    ("false", Json::Bool(false)),
                ] {
                    if self.text[self.at..].starts_with(word) {
                        self.at += word.len();
                        return Ok(value);
                    }
                }
                Err(self.error("expected a value"))
            }
        }
    }

    fn open(&mut self, depth: usize) -> Result<(), String> {
        if depth > self.depth {
            return Err(self.error(&format!("more than {} levels", self.depth)));
        }
        self.at += 1;
        Ok(())
    }

    fn array(&mut self, depth: usize) -> Result<Json, String> {
        self.open(depth)?;
        let mut items = Vec::new();
        if self.eat(b']') {
            return Ok(Json::Array(items));
        }
        loop {
            items.push(self.value(depth)?);
            if self.eat(b']') {
                return Ok(Json::Array(items));
            }
            if !self.eat(b',') {
                return Err(self.error("expected `,` or `]`"));
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Json, String> {
        self.open(depth)?;
        if self.eat(b'}') {
            return Ok(Json::Object(Object::new()));
        }
        let mut in_any_order = BTreeMap::new();
        loop {
            self.space();
            let key = self.string()?.into_owned();
            if !self.eat(b':') {
                return Err(self.error("expected `:`"));
            }
            let value = self.value(depth)?;
            if in_any_order.contains_key(&key) {
                return Err(self.error(&format!("the key {} occurs twice", quoted(&key))));
            }
            in_any_order.insert(key, value);
            if self.eat(b'}') {
                return Ok(Json::Object(in_any_order.into_iter().collect()));
            }
            if !self.eat(b',') {
                return Err(self.error("expected `,` or `}`"));
            }
        }
    }

    fn digits(&mut self) -> Result<usize, String> {
        let start = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        if self.at == start {
            Err(self.error("expected a digit"))
        } else {
            Ok(self.at - start)
        }
    }

    fn number(&mut self) -> Result<Number, String> {
        let start = self.at;
        self.at += usize::from(self.peek() == Some(b'-'));
        let zero = self.peek() == Some(b'0');
        if self.digits()? > 1 && zero {
            return Err(self.error("a number starts with 0"));
        }
        if self.peek() == Some(b'.') {
            self.at += 1;
            self.digits()?;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            self.at += usize::from(matches!(self.peek(), Some(b'+' | b'-')));
            self.digits()?;
        }
        let text = &self.text[start..self.at];
        if text.len() > NUMBER_CHARS {
            return Err(self.error(&format!("more than {NUMBER_CHARS} characters in a number")));
        }
        if length_without_exponent(text) > NUMBER_CHARS {
            return Err(self.error(&format!(
                "more than {NUMBER_CHARS} characters in a number without its exponent"
            )));
        }
        Ok(Number::from_json(text))
    }

    fn string(&mut self) -> Result<Cow<'a, str>, String> {
        if self.peek() != Some(b'"') {
            return Err(self.error("expected a text"));
        }
        self.at += 1;
        let mut out = String::new();
        loop {
            let rest = &self.text[self.at..];
            let plain = rest
                .bytes()
                .position(needs_escape)
                .ok_or_else(|| self.error("a text has no end"))?;
            self.at += plain;
            if out.is_empty() && self.peek() == Some(b'"') {
                self.at += 1;
                return Ok(Cow::Borrowed(&rest[..plain]));
            }
            out.push_str(&rest[..plain]);
            match self.peek() {
                Some(b'"') => {
                    self.at += 1;
                    return Ok(Cow::Owned(out));
                }
                Some(b'\\') => {
                    self.at += 1;
                    let start = self.at;
                    match self.escape()? {
                        Some(c) => out.push(c),
                        None => {
                            self.has_lone_surrogate = true;
                            match self.mark {
                                Some(mark) => {
                                    out.push(mark);
                                    out.push_str(&self.text[start..self.at]);
                                }
                                None => out.push(char::REPLACEMENT_CHARACTER),
                            }
                        }
                    }
                }
                _ => return Err(self.error("a control character in a text")),
            }
        }
    }

    /// `None` is a lone surrogate.
    fn escape(&mut self) -> Result<Option<char>, String> {
        let escape = self.peek();
        self.at += 1;
        Ok(Some(match escape {
            Some(c @ (b'"' | b'\\' | b'/')) => char::from(c),
            Some(b'b') => '\u{8}',
            Some(b'f') => '\u{c}',
            Some(b'n') => '\n',
            Some(b'r') => '\r',
            Some(b't') => '\t',
            Some(b'u') => {
                let first = self
                    .hex(self.at)
                    .ok_or_else(|| self.error("expected 4 hexadecimal digits"))?;
                self.at += 4;
                let second = if self.text[self.at..].starts_with("\\u") {
                    self.hex(self.at + 2)
                } else {
                    None
                };
                match second {
                    Some(low @ 0xDC00..=0xDFFF) if (0xD800..0xDC00).contains(&first) => {
                        self.at += 6;
                        return Ok(char::from_u32(
                            0x10000 + ((first - 0xD800) << 10) + (low - 0xDC00),
                        ));
                    }
                    _ => return Ok(char::from_u32(first)),
                }
            }
            _ => return Err(self.error("an escape that JSON does not have")),
        }))
    }

    fn hex(&self, at: usize) -> Option<u32> {
        let digits = self.text.get(at..at + 4)?;
        if digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            u32::from_str_radix(digits, 16).ok()
        } else {
            None
        }
    }
}

fn length_without_exponent(number: &str) -> usize {
    let (sign, number) = number
        .strip_prefix('-')
        .map_or((0, number), |rest| (1, rest));
    let (mantissa, exponent) = number.split_once(['e', 'E']).unwrap_or((number, "0"));
    let (whole, fraction) = mantissa
        .split_once('.')
        .map_or((mantissa.len(), 0), |(w, f)| (w.len(), f.len()));
    let places = exponent
        .trim_start_matches(['+', '-'])
        .parse()
        .unwrap_or(usize::MAX / 2);
    let (whole, fraction) = if exponent.starts_with('-') {
        (whole.saturating_sub(places).max(1), fraction + places)
    } else {
        (whole + places, fraction.saturating_sub(places))
    };
    sign + whole + if fraction == 0 { 0 } else { fraction + 1 }
}

pub fn check_limits(json: &Json) -> Result<(), String> {
    check(&OF_SBOM, json)
}

fn check(limits: &Limits, json: &Json) -> Result<(), String> {
    let elements: usize = ELEMENT_LISTS
        .iter()
        .filter_map(|name| json.get(name)?.as_array())
        .map(<[Json]>::len)
        .sum();
    if elements > ELEMENTS {
        return Err(format!("the document: more than {ELEMENTS} elements"));
    }
    check_value(limits, json, &mut Vec::new(), &mut HashSet::new())
}

fn check_value<'a>(
    limits: &Limits,
    json: &'a Json,
    path: &mut Vec<String>,
    names: &mut HashSet<&'a str>,
) -> Result<(), String> {
    let exceeds = |limit: usize, what: &str, path: &[String]| {
        Err(format!("{}: more than {limit} {what}", pointer(path)))
    };
    let is_under = |names: &[&str], path: &[String]| {
        path.last().is_some_and(|key| names.contains(&key.as_str()))
    };
    match json {
        Json::Text(text) if text.len() > limits.string_bytes => {
            return exceeds(limits.string_bytes, "bytes in a string", path);
        }
        Json::Text(text) if text.len() > limits.id_bytes && is_under(&ID_NAMES, path) => {
            return exceeds(limits.id_bytes, "bytes in an identifier", path);
        }
        Json::Array(items) => {
            if items.len() > TYPES && is_under(&TYPE_NAMES, path) {
                return exceeds(TYPES, "items in a list of types", path);
            }
            for (i, item) in items.iter().enumerate() {
                path.push(i.to_string());
                check_value(limits, item, path, names)?;
                path.pop();
            }
        }
        Json::Object(object) => {
            if object.len() > PROPERTIES {
                return exceeds(PROPERTIES, "properties in an object", path);
            }
            for (key, value) in object {
                if key.len() > NAME_BYTES {
                    return exceeds(NAME_BYTES, "bytes in a property name", path);
                }
                names.insert(key);
                if names.len() > limits.names {
                    return exceeds(limits.names, "different property names", path);
                }
                path.push(key.clone());
                check_value(limits, value, path, names)?;
                path.pop();
            }
        }
        _ => {}
    }
    Ok(())
}

fn pointer(path: &[String]) -> String {
    if path.is_empty() {
        return "the document".to_owned();
    }
    path.iter()
        .map(|key| format!("/{}", pointer_key(key)))
        .collect()
}

pub fn pointer_key(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn number(text: &str) -> Number {
        Number::from_json(text)
    }

    #[test]
    fn cmp_quoted_gives_the_order_of_the_written_texts() {
        let parts = [
            "", "a", "b", " ", "!", "#", "\"", "\\", "n", "\n", "\r", "\t", "\u{1}", "\u{10}",
            "\u{1f}", "\u{7f}", "é", "è", "\u{65e5}",
        ];
        let pairs = parts
            .iter()
            .flat_map(|a| parts.iter().map(move |b| format!("{a}{b}")));
        let texts: Vec<String> = pairs.flat_map(|text| [format!("é{text}"), text]).collect();
        for (a, b) in texts.iter().flat_map(|a| texts.iter().map(move |b| (a, b))) {
            assert_eq!(cmp_quoted(a, b), quoted(a).cmp(&quoted(b)), "{a:?} {b:?}");
        }
    }

    #[test]
    fn a_string_is_written_with_an_escape_for_each_character_that_needs_one() {
        let text = "\"\\\\é\n\r\t\u{1f}\u{7f}\u{65e5}\u{672c} end\"";
        let written = r#""\"\\\\é\n\r\u0009\u001f"#.to_owned() + "\u{7f}\u{65e5}\u{672c} end\\\"\"";
        assert_eq!(quoted(text), written);
        assert_eq!(quoted(""), "\"\"");
        assert_eq!(Json::Text(text.to_owned()).pretty(&[]), written + "\n");
    }

    #[test]
    fn a_skim_accepts_what_parse_sbom_accepts() {
        let text = |length: usize| format!("\"{}\"", "a".repeat(length));
        let list = |items: usize| format!("[{}]", vec!["1"; items].join(","));
        let object = |first: usize, count: usize| {
            let entries: Vec<_> = (first..first + count)
                .map(|i| format!("\"k{i}\":0"))
                .collect();
            format!("{{{}}}", entries.join(","))
        };
        let nested = |levels: usize| "[".repeat(levels) + &"]".repeat(levels);
        let of_objects = |names: usize| {
            let objects: Vec<_> = (0..names)
                .step_by(PROPERTIES)
                .map(|first| object(first, PROPERTIES.min(names - first)))
                .collect();
            format!("[{}]", objects.join(","))
        };
        let mut cases = vec![
            r#"{"@graph":[{"a":"_:g\u0030","b":[true,null,-1.5e3],"c":{}}]} "#.to_owned(),
            r#"{"a":1,"\u0061":2}"#.to_owned(),
            r#"{"a":{"b":1},"b":{"a":1}}"#.to_owned(),
            "[1,]".to_owned(),
            "{} x".to_owned(),
            "\"\u{1}\"".to_owned(),
            "01".to_owned(),
        ];
        for over in [0, 1] {
            cases.extend([
                nested(DEPTH + over),
                text(STRING_BYTES + over),
                format!("{{\"spdxId\":{}}}", text(ID_BYTES + over)),
                format!("{{\"spdxId\":[{}]}}", text(ID_BYTES + over)),
                format!("{{\"type\":{}}}", list(TYPES + over)),
                format!("{{\"type\":[{}]}}", list(TYPES + over)),
                format!("{{{}:1}}", text(NAME_BYTES + over)),
                object(0, PROPERTIES + over),
                of_objects(OF_SBOM.names + over),
            ]);
        }
        for case in cases {
            let parsed = parse_sbom(case.as_bytes());
            let found = skim_sbom(case.as_bytes(), "@graph", |_| {});
            let expected = match parsed.map(|json| json.get("@graph").is_some()) {
                Ok(true) => Skimmed::HasWantedKey,
                Ok(false) => Skimmed::LacksWantedKey,
                Err(_) => Skimmed::NeedsParse,
            };
            let start: String = case.chars().take(60).collect();
            assert_eq!(found, expected, "{start}");
        }
    }

    #[test]
    fn a_number_keeps_its_exact_value() {
        for (text, canonical) in [
            ("0", "0"),
            ("-0", "0"),
            ("-0.0", "0"),
            ("1e2", "100"),
            ("1.50", "1.5"),
            ("5.0", "5"),
            ("12e-1", "1.2"),
            ("1.25e1", "12.5"),
            ("-1E-3", "-0.001"),
            ("0e5", "0"),
            (
                "123456789012345678901234567890.5",
                "123456789012345678901234567890.5",
            ),
        ] {
            assert_eq!(number(text).canonical(), canonical, "{text}");
        }
    }

    #[test]
    fn a_small_number_is_written_with_an_exponent() {
        for (text, written) in [
            ("1e-9", "0.000000001"),
            ("1e-10", "0.0000000001"),
            ("1e-11", "0.0000000001e-1"),
            ("-25e-20", "-0.00000000025e-9"),
        ] {
            assert_eq!(Json::Number(number(text)).to_string(), written);
        }
    }

    #[test]
    fn an_object_is_written_with_the_given_keys_first_and_each_key_once() {
        let object = Json::object(["a", "b", "c"].map(|key| (key, Json::Null)));
        let text = object.pretty(&["c", "x", "b", "c"]);
        assert_eq!(
            text,
            "{\n  \"c\": null,\n  \"b\": null,\n  \"a\": null\n}\n"
        );
    }

    #[test]
    fn lists_are_written_as_the_object_that_holds_them() -> Result<(), String> {
        let entry = || Json::object([("x", Json::Array(vec!["\u{1}".into()])), ("y", Json::Null)]);
        for counts in [[0, 0], [1, 0], [0, 2], [3, 1]] {
            let entries = |count| std::iter::repeat_with(entry).take(count);
            let [a, b] = counts.map(entries);
            let lists: Vec<List> = vec![("a", Box::new(a)), ("b", Box::new(b))];
            let mut out = Vec::new();
            write_lists(&mut out, &["y"], lists).map_err(|e| e.to_string())?;
            let [a, b] = counts.map(|count| Json::Array(entries(count).collect()));
            let object = Json::object([("a", a), ("b", b)]);
            assert_eq!(String::from_utf8(out), Ok(object.pretty(&["y"])));
        }
        Ok(())
    }

    #[test]
    fn a_text_that_is_not_json_is_refused() {
        for text in [
            "",
            "{",
            "[1,]",
            "01",
            "1.",
            "-",
            "+1",
            "nul",
            "\"\t\"",
            "\"\\x\"",
            "\"\\u12g4\"",
            "\u{feff}1",
            "1 2",
            "{\"a\":1,\"a\":2}",
            "{a:1}",
            "\"\\",
            "\"\\u12",
        ] {
            assert!(parse(text.as_bytes()).is_err(), "{text}");
        }
    }

    #[test]
    fn a_pair_of_surrogates_is_one_character_and_a_lone_one_is_replaced() {
        for (text, wanted) in [
            ("\"\\ud83d\\ude00\"", "\u{1f600}"),
            ("\"\\ud800\"", "\u{fffd}"),
            ("\"\\ude00\\ud83d\"", "\u{fffd}\u{fffd}"),
            ("\"\\ud800\\u0041\"", "\u{fffd}A"),
        ] {
            assert_eq!(parse(text.as_bytes()), Ok(Json::Text(wanted.to_owned())));
        }
    }

    #[test]
    fn a_lone_surrogate_is_reported_with_its_escape() -> Result<(), String> {
        for (text, wanted) in [
            (
                r#"{"a/b":["x","y\uD800"]}"#,
                vec![("/a~1b/1", r#""y\\uD800""#)],
            ),
            (r#"{"\ude00":1}"#, vec![(r"/\ude00", "1")]),
            (r#"["\ud83d\ude00","\\ud800"]"#, vec![]),
            (
                "[\"\\ud800 \u{e000} \\uE001 \\ue002\"]",
                vec![("/0", "\"\\\\ud800 \u{e000} \u{e001} \u{e002}\"")],
            ),
            (
                "{\"\\\\UE000\":0,\"\\ud800\":1,\"\u{e001}\\ud800\":2}",
                vec![("/\u{e001}\\ud800", "2"), ("/\\ud800", "1")],
            ),
        ] {
            let found = lone_surrogates(text, &parse(text.as_bytes())?);
            let found: Vec<_> = found
                .iter()
                .map(|(path, value)| (path.as_str(), value.to_string()))
                .collect();
            let wanted: Vec<_> = wanted
                .into_iter()
                .map(|(path, value)| (path, value.to_owned()))
                .collect();
            assert_eq!(found, wanted, "{text}");
        }
        Ok(())
    }

    #[test]
    fn a_number_over_the_limit_without_its_exponent_is_refused() {
        for (text, is_read) in [
            ("1e63", true),
            ("1e64", false),
            ("-1e62", true),
            ("-1e63", false),
            ("1e-62", true),
            ("1e-63", false),
            ("0e100", false),
            ("1e99999999999999999999", false),
        ] {
            assert_eq!(parse(text.as_bytes()).is_ok(), is_read, "{text}");
        }
    }
}
