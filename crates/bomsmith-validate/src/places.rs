//! The places of results in the text of a JSON document.

use std::collections::{HashMap, HashSet};

use bomsmith_model::diagnostic::{Outcome, Position};
use bomsmith_model::json::{Json, parse, pointer_key};

#[derive(Clone, Copy)]
pub(super) enum Step<'a> {
    Key(&'a str),
    Index(usize),
}

#[derive(Clone, Copy)]
pub(super) struct Path<'a> {
    pub(super) parent: Option<&'a Path<'a>>,
    pub(super) step: Step<'a>,
}

impl<'a> Path<'a> {
    pub(super) fn key(&self) -> &'a str {
        match (self.step, self.parent) {
            (Step::Key(key), _) => key,
            (Step::Index(_), Some(parent)) => parent.key(),
            (Step::Index(_), None) => "",
        }
    }

    pub(super) fn pointer(&self) -> String {
        let parent = self.parent.map(Path::pointer).unwrap_or_default();
        match self.step {
            Step::Key(key) => format!("{parent}/{}", pointer_key(key)),
            Step::Index(index) => format!("{parent}/{index}"),
        }
    }
}

pub(super) fn visit<'a>(
    value: &'a Json,
    path: Option<&Path>,
    seen: &mut impl FnMut(&'a Json, &Path),
) {
    if let Some(path) = path {
        seen(value, path);
    }
    match value {
        Json::Object(object) => {
            for (key, value) in object {
                visit(
                    value,
                    Some(&Path {
                        parent: path,
                        step: Step::Key(key),
                    }),
                    seen,
                );
            }
        }
        Json::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                visit(
                    item,
                    Some(&Path {
                        parent: path,
                        step: Step::Index(index),
                    }),
                    seen,
                );
            }
        }
        _ => {}
    }
}

/// A conversion to SPDX 3 ends the IRI of a node with `SPDXID`, or with `bom-ref` in the form of `encode`.
fn locations_of_nodes(
    document: &Json,
    nodes: &HashSet<&str>,
    encode: fn(&str) -> String,
) -> HashMap<String, String> {
    let mut by_ending: HashMap<&str, Vec<&str>> = HashMap::new();
    for node in nodes {
        if let Some((_, ending)) = node.rsplit_once('#') {
            by_ending.entry(ending).or_default().push(node);
        }
    }
    let mut found: HashMap<String, String> = HashMap::new();
    let mut seen = |value: &Json, path: Option<&Path>| {
        let id = |key| value.get(key).and_then(Json::as_text);
        let is_reference = value
            .as_object()
            .is_some_and(|object| object.into_iter().count() == 1);
        let named: &[&str] = if let Some(id) = id("spdxId").or(id("@id")).filter(|_| !is_reference)
        {
            nodes.get(id).map(std::slice::from_ref).unwrap_or_default()
        } else if let Some(id) = id("SPDXID") {
            by_ending.get(id).map(Vec::as_slice).unwrap_or_default()
        } else if let Some(id) = id("bom-ref") {
            let ending = encode(id);
            by_ending
                .get(ending.as_str())
                .map(Vec::as_slice)
                .unwrap_or_default()
        } else {
            return;
        };
        for node in named {
            if !found.contains_key(*node) {
                let location = path.map(Path::pointer).unwrap_or_default();
                found.insert((*node).to_owned(), location);
            }
        }
    };
    seen(document, None);
    visit(document, None, &mut |value, path| seen(value, Some(path)));
    found
}

#[derive(Default)]
struct Wanted<'p> {
    pointer: Option<&'p str>,
    children: HashMap<String, Wanted<'p>>,
}

impl<'p> Wanted<'p> {
    fn add(&mut self, pointer: &'p str) {
        let mut wanted = self;
        for key in pointer.split('/').skip(1) {
            let key = key.replace("~1", "/").replace("~0", "~");
            wanted = wanted.children.entry(key).or_default();
        }
        wanted.pointer = Some(pointer);
    }
}

/// Reads a text that is already known to be JSON.
struct Scanner<'t, 'p> {
    text: &'t str,
    at: usize,
    offsets: Vec<(usize, &'p str)>,
}

impl<'p> Scanner<'_, 'p> {
    fn next_token(&mut self) -> Option<u8> {
        let bytes = self.text.as_bytes();
        while matches!(
            bytes.get(self.at)?,
            b' ' | b'\t' | b'\r' | b'\n' | b',' | b':'
        ) {
            self.at += 1;
        }
        bytes.get(self.at).copied()
    }

    fn string(&mut self) -> &str {
        let bytes = self.text.as_bytes();
        let start = self.at;
        self.at += 1;
        while let Some(byte) = bytes.get(self.at).filter(|byte| **byte != b'"') {
            self.at += if *byte == b'\\' { 2 } else { 1 };
        }
        self.at += 1;
        self.text.get(start..self.at).unwrap_or_default()
    }

    fn key(&mut self) -> String {
        let quoted = self.string();
        match parse(quoted.as_bytes()) {
            Ok(Json::Text(key)) => key,
            _ => quoted.to_owned(),
        }
    }

    fn value(&mut self, wanted: Option<&Wanted<'p>>) {
        let Some(first) = self.next_token() else {
            return;
        };
        if let Some(pointer) = wanted.and_then(|wanted| wanted.pointer) {
            self.offsets.push((self.at, pointer));
        }
        let children = wanted
            .map(|wanted| &wanted.children)
            .filter(|c| !c.is_empty());
        match first {
            b'{' => {
                self.at += 1;
                while self.next_token().is_some_and(|byte| byte != b'}') {
                    let child = match children {
                        Some(children) => children.get(&self.key()),
                        None => {
                            self.string();
                            None
                        }
                    };
                    self.value(child);
                }
                self.at += 1;
            }
            b'[' => {
                self.at += 1;
                let mut index = 0;
                while self.next_token().is_some_and(|byte| byte != b']') {
                    self.value(children.and_then(|children| children.get(&index.to_string())));
                    index += 1;
                }
                self.at += 1;
            }
            b'"' => drop(self.string().len()),
            _ => {
                let rest = self.text.as_bytes().iter().skip(self.at);
                self.at += rest
                    .take_while(|byte| !b",]} \t\r\n".contains(byte))
                    .count();
            }
        }
    }
}

fn positions<'p>(
    text: &str,
    pointers: impl Iterator<Item = &'p str>,
) -> HashMap<&'p str, Position> {
    let mut wanted = Wanted::default();
    pointers.for_each(|pointer| wanted.add(pointer));
    let mut scanner = Scanner {
        text,
        at: 0,
        offsets: Vec::new(),
    };
    scanner.value(Some(&wanted));
    let (mut line, mut column, mut from) = (1, 1, 0);
    let mut positions = HashMap::new();
    for (offset, pointer) in scanner.offsets {
        let passed = text.get(from..offset).unwrap_or_default();
        line += passed.matches('\n').count();
        column = match passed.rsplit_once('\n') {
            Some((_, last)) => 1 + last.chars().count(),
            None => column + passed.chars().count(),
        };
        from = offset;
        positions.insert(pointer, Position { line, column });
    }
    positions
}

pub fn add_places(
    outcomes: &mut [Outcome],
    document: &Json,
    text: &str,
    encode: fn(&str) -> String,
) {
    let subjects = || {
        outcomes
            .iter()
            .flat_map(|o| &o.diagnostics)
            .map(|d| &d.subject)
    };
    let nodes: HashSet<&str> = subjects().filter_map(|s| s.focus.as_deref()).collect();
    if !nodes.is_empty() {
        let locations = locations_of_nodes(document, &nodes, encode);
        for diagnostic in outcomes.iter_mut().flat_map(|o| &mut o.diagnostics) {
            let subject = &mut diagnostic.subject;
            if let Some(focus) = &subject.focus {
                subject.location = locations.get(focus).cloned();
            }
        }
    }
    let subjects = || {
        outcomes
            .iter()
            .flat_map(|o| &o.diagnostics)
            .map(|d| &d.subject)
    };
    let pointers: HashSet<String> = subjects().filter_map(|s| s.location.clone()).collect();
    if pointers.is_empty() {
        return;
    }
    let positions = positions(text, pointers.iter().map(String::as_str));
    for diagnostic in outcomes.iter_mut().flat_map(|o| &mut o.diagnostics) {
        let subject = &mut diagnostic.subject;
        subject.position = subject
            .location
            .as_deref()
            .and_then(|l| positions.get(l).copied());
    }
}
