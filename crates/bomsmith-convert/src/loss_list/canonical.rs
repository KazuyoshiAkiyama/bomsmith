//! The section "Canonical text" of `docs/loss-list.md`.

use std::fmt::Write;

use sha2::{Digest, Sha256};

use bomsmith_model::json::Json;

fn push_text(text: &str, out: &mut String) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub(super) fn array(mut items: Vec<String>) -> String {
    items.sort_unstable();
    items.dedup();
    format!("[{}]", items.join(","))
}

fn push(json: &Json, out: &mut String) {
    match json {
        Json::Null => out.push_str("null"),
        Json::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
        Json::Number(number) => out.push_str(&number.canonical()),
        Json::Text(text) => push_text(text, out),
        Json::Array(items) => out.push_str(&array(items.iter().map(text).collect())),
        Json::Object(object) => {
            out.push('{');
            for (i, (key, value)) in object.iter().enumerate() {
                out.push_str(if i == 0 { "" } else { "," });
                push_text(key, out);
                out.push(':');
                push(value, out);
            }
            out.push('}');
        }
    }
}

pub(super) fn text(json: &Json) -> String {
    let mut out = String::new();
    push(json, &mut out);
    out
}

pub(super) fn sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let halves = digest.iter().flat_map(|byte| [byte >> 4, byte & 15]);
    halves
        .filter_map(|half| char::from_digit(half.into(), 16))
        .collect()
}

pub(super) fn digest(json: &Json) -> String {
    sha256(text(json).as_bytes())
}
