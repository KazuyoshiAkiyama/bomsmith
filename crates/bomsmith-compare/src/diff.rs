use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use bomsmith_model::graph::key;
use bomsmith_model::json::{Json, Number};

use crate::component::{Component, End, Field, Relationship, Sbom, Value, Values};
use crate::identity::{matches, packages};

pub struct Change {
    pub field: Field,
    pub old: BTreeSet<Value>,
    pub new: BTreeSet<Value>,
}

impl Change {
    pub(crate) fn text(&self) -> String {
        let join = |values: &BTreeSet<Value>| match values.len() {
            0 => "(none)".to_owned(),
            _ => Vec::from_iter(values.iter().map(|value| &*value.shown)).join(", "),
        };
        let (old, new) = (join(&self.old), join(&self.new));
        format!("{}: {old} -> {new}", self.field.name())
    }
}

pub struct Changed<'s> {
    pub old: &'s Component,
    pub new: &'s Component,
    pub changes: Vec<Change>,
}

/// The fields that one side does not have, with the number of components, when the formats differ.
pub(crate) type NotCompared = BTreeMap<Field, usize>;

pub struct Diff<'s> {
    pub added: Vec<&'s Component>,
    pub removed: Vec<&'s Component>,
    pub changed: Vec<Changed<'s>>,
    pub ambiguous: Vec<(Vec<&'s Component>, Vec<&'s Component>)>,
    pub(crate) added_relationships: Vec<Row<'s>>,
    pub(crate) removed_relationships: Vec<Row<'s>>,
    pub(crate) not_compared: NotCompared,
    pub(crate) relationships_not_compared: usize,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum RowEnd<'s> {
    Document,
    Component(&'s Component),
    Other(&'s str),
}

impl RowEnd<'_> {
    pub(crate) fn label(&self) -> String {
        match self {
            RowEnd::Document => "the document".to_owned(),
            RowEnd::Component(component) => label(component),
            RowEnd::Other(name) => (*name).to_owned(),
        }
    }
}

pub(crate) type Row<'s> = (RowEnd<'s>, &'s str, RowEnd<'s>);

/// Components of both SBOMs that nothing but their identifiers tells apart have one number, except a changed one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Identity<'s> {
    Document,
    Component(usize),
    Other(&'s str),
}

type Rows<'s> = BTreeMap<(Identity<'s>, &'s str, Identity<'s>), usize>;

struct Side<'s> {
    sbom: &'s Sbom,
    numbers: Vec<Option<usize>>,
    /// A component of each number, if possible one that both sides have, so that `drift` does not skip its rows.
    examples: HashMap<usize, &'s Component>,
}

impl<'s> Side<'s> {
    fn new(sbom: &'s Sbom, numbers: Vec<Option<usize>>, is_only_here: &[bool]) -> Side<'s> {
        let mut examples = HashMap::new();
        for wanted in [false, true] {
            for (place, number) in numbers.iter().enumerate() {
                if let (Some(number), true) = (number, is_only_here[place] == wanted) {
                    examples.entry(*number).or_insert(&sbom.components[place]);
                }
            }
        }
        Side {
            sbom,
            numbers,
            examples,
        }
    }

    fn rows(&self, not_compared: &mut usize) -> Rows<'s> {
        let identity = |end: &'s End| match end {
            End::Document => Some(Identity::Document),
            End::Component(place) => self.numbers[*place].map(Identity::Component),
            End::Other(name) => Some(Identity::Other(name)),
            End::Nameless => None,
        };
        let mut seen = HashSet::new();
        let mut rows = Rows::new();
        for relationship in &self.sbom.relationships {
            let Relationship { from, kind, to } = relationship;
            if !seen.insert((from, kind, to)) {
                continue;
            }
            match (identity(from), identity(to)) {
                (Some(from), Some(to)) => *rows.entry((from, &**kind, to)).or_default() += 1,
                _ => *not_compared += 1,
            }
        }
        rows
    }

    fn only_here(&self, rows: &Rows<'s>, other: &Rows<'s>) -> Vec<Row<'s>> {
        let end = |identity: &Identity<'s>| match identity {
            Identity::Document => RowEnd::Document,
            Identity::Component(number) => RowEnd::Component(self.examples[number]),
            Identity::Other(name) => RowEnd::Other(name),
        };
        let mut found = Vec::new();
        for (row, count) in rows {
            let missing = count.saturating_sub(other.get(row).copied().unwrap_or(0));
            let (from, kind, to) = row;
            found.extend(std::iter::repeat_n((end(from), *kind, end(to)), missing));
        }
        let order = |end: &RowEnd| match end {
            RowEnd::Component(component) => (1, order(component)),
            end => (0, (Some(end.label()), None, String::new())),
        };
        found.sort_by_cached_key(|(from, kind, to)| (order(from), *kind, order(to)));
        found
    }
}

fn changes(
    old: &Values,
    new: &Values,
    is_one_format: bool,
    skipped: &mut NotCompared,
) -> Vec<Change> {
    let fields: BTreeSet<&Field> = old.keys().chain(new.keys()).collect();
    let mut changes = Vec::new();
    for field in fields {
        let [a, b] = [old, new].map(|side| side.get(field).cloned().unwrap_or_default());
        if a == b {
            continue;
        }
        // Only some formats can say that a package is an AI model or a dataset.
        if !is_one_format && (a.is_empty() || b.is_empty() || *field == Field::Class) {
            *skipped.entry(*field).or_default() += 1;
        } else {
            changes.push(Change {
                field: *field,
                old: a,
                new: b,
            });
        }
    }
    changes
}

pub fn diff<'s>(old: &'s Sbom, new: &'s Sbom, is_one_format: bool) -> Diff<'s> {
    let found = matches(&old.components, &new.components);
    let (old_components, new_components) = (old.components.len(), new.components.len());
    let mut number_of_content = HashMap::new();
    let mut numbers = |components: &'s [Component]| -> Vec<Option<usize>> {
        let numbers = components.iter().map(|component| {
            let next = number_of_content.len();
            let content = (component.kind, &component.values);
            Some(*number_of_content.entry(content).or_insert(next))
        });
        numbers.collect()
    };
    let mut numbers_of_old = numbers(&old.components);
    let mut numbers_of_new = numbers(&new.components);
    let mut is_only_old = vec![true; old.components.len()];
    let mut is_only_new = vec![true; new.components.len()];
    let mut not_compared = NotCompared::new();
    let mut changed = Vec::new();
    for (a, b) in found.new_of_old.iter().enumerate() {
        let Some(b) = *b else { continue };
        (is_only_old[a], is_only_new[b]) = (false, false);
        let (old, new) = (&old.components[a], &new.components[b]);
        let changes = changes(&old.values, &new.values, is_one_format, &mut not_compared);
        if !changes.is_empty() {
            changed.push(Changed { old, new, changes });
        }
        if old.values == new.values {
            numbers_of_new[b] = numbers_of_old[a];
        } else {
            let number = Some(old_components + new_components + a);
            (numbers_of_old[a], numbers_of_new[b]) = (number, number);
        }
    }
    for group in &found.ambiguous {
        for a in &group.old {
            (numbers_of_old[*a], is_only_old[*a]) = (None, false);
        }
        for b in &group.new {
            (numbers_of_new[*b], is_only_new[*b]) = (None, false);
        }
    }
    let of = |components: &'s [Component], places: &[usize]| -> Vec<&'s Component> {
        sorted(places.iter().map(|place| &components[*place]).collect())
    };
    let only = |components: &'s [Component], is_only_here: &[bool]| {
        let components = components.iter().zip(is_only_here);
        sorted(components.filter(|(_, is)| **is).map(|(c, _)| c).collect())
    };
    let added = only(&new.components, &is_only_new);
    let removed = only(&old.components, &is_only_old);
    let old_side = Side::new(old, numbers_of_old, &is_only_old);
    let new_side = Side::new(new, numbers_of_new, &is_only_new);
    let mut relationships_not_compared = 0;
    let mut rows_of_old = old_side.rows(&mut relationships_not_compared);
    let mut rows_of_new = new_side.rows(&mut relationships_not_compared);
    if !is_one_format {
        let kinds = |rows: &Rows<'s>| {
            rows.keys()
                .map(|(_, kind, _)| *kind)
                .collect::<HashSet<_>>()
        };
        let (kinds_of_old, kinds_of_new) = (kinds(&rows_of_old), kinds(&rows_of_new));
        let sides = [
            (&mut rows_of_old, kinds_of_new),
            (&mut rows_of_new, kinds_of_old),
        ];
        for (rows, kinds) in sides {
            rows.retain(|(_, kind, _), count| {
                let is_compared = kinds.contains(kind);
                relationships_not_compared += if is_compared { 0 } else { *count };
                is_compared
            });
        }
    }
    changed.sort_by_cached_key(|changed| order(changed.old));
    let ambiguous = found.ambiguous.iter();
    let mut ambiguous: Vec<_> = ambiguous
        .map(|group| {
            (
                of(&old.components, &group.old),
                of(&new.components, &group.new),
            )
        })
        .collect();
    ambiguous.sort_by_cached_key(|(old, _)| old.first().map(|component| order(component)));
    Diff {
        added,
        removed,
        changed,
        ambiguous,
        added_relationships: new_side.only_here(&rows_of_new, &rows_of_old),
        removed_relationships: old_side.only_here(&rows_of_old, &rows_of_new),
        not_compared,
        relationships_not_compared,
    }
}

type Order = (Option<String>, Option<String>, String);

fn order(component: &Component) -> Order {
    let value = |field| component.shown(field).map(str::to_owned);
    let id = key(&component.node).into_owned();
    (value(Field::Name), value(Field::Version), id)
}

fn sorted(mut components: Vec<&Component>) -> Vec<&Component> {
    components.sort_by_cached_key(|component| order(component));
    components
}

fn row(component: &Component) -> Json {
    let id = key(&component.node);
    let fields = [Field::Name, Field::Version, Field::PackageUrl];
    let fields = fields
        .into_iter()
        .filter_map(|field| Some((field.name().to_owned(), component.shown(field)?.into())));
    Json::Object(
        [("id".to_owned(), (&*id).into())]
            .into_iter()
            .chain(fields)
            .collect(),
    )
}

fn rows(components: &[&Component]) -> Json {
    Json::Array(components.iter().map(|component| row(component)).collect())
}

fn texts(values: &BTreeSet<Value>) -> Json {
    Json::Array(
        values
            .iter()
            .map(|value| value.shown.as_str().into())
            .collect(),
    )
}

fn count(count: usize) -> Json {
    Json::Number(Number::from_count(count))
}

pub(crate) fn name_or_id(component: &Component) -> String {
    let name = component.shown(Field::Name).map(str::to_owned);
    name.unwrap_or_else(|| key(&component.node).to_string())
}

pub(crate) fn label(component: &Component) -> String {
    let name = name_or_id(component);
    match component.shown(Field::Version) {
        Some(version) => format!("{name} {version}"),
        None => name,
    }
}

/// A line break or an escape of a terminal in a value must not look like a line of bomsmith.
pub fn one_line(text: &str) -> String {
    let characters = text.chars();
    let is_break = |c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}');
    characters
        .filter(|c| !is_hidden(*c))
        .map(|c| if is_break(c) { ' ' } else { c })
        .collect()
}

/// These characters change the order or the look of the text around them.
pub(crate) fn is_hidden(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{200B}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}')
}

impl Diff<'_> {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.removed.is_empty()
            && self.changed.is_empty()
            && self.ambiguous.is_empty()
            && self.added_relationships.is_empty()
            && self.removed_relationships.is_empty()
    }

    pub fn report(&self) -> String {
        let changed = self.changed.iter().map(|changed| {
            let changes = changed.changes.iter().map(|change| {
                Json::object([
                    ("field", change.field.name().into()),
                    ("old", texts(&change.old)),
                    ("new", texts(&change.new)),
                ])
            });
            Json::object([
                ("old", row(changed.old)),
                ("new", row(changed.new)),
                ("changes", Json::Array(changes.collect())),
            ])
        });
        let ambiguous = self.ambiguous.iter();
        let ambiguous =
            ambiguous.map(|(old, new)| Json::object([("old", rows(old)), ("new", rows(new))]));
        let relationships = |rows: &[Row]| {
            let end = |end: &RowEnd| match end {
                RowEnd::Document => "document".into(),
                RowEnd::Component(component) => row(component),
                RowEnd::Other(name) => Json::object([("name", (*name).into())]),
            };
            let rows = rows.iter().map(|(from, kind, to)| {
                Json::object([
                    ("from", end(from)),
                    ("type", (*kind).into()),
                    ("to", end(to)),
                ])
            });
            Json::Array(rows.collect())
        };
        let skipped = self.not_compared.iter().map(|(field, components)| {
            Json::object([
                ("field", field.name().into()),
                ("components", count(*components)),
            ])
        });
        let report = Json::object([
            (
                "components",
                Json::object([
                    ("added", rows(&self.added)),
                    ("removed", rows(&self.removed)),
                    ("changed", Json::Array(changed.collect())),
                    ("ambiguous", Json::Array(ambiguous.collect())),
                ]),
            ),
            (
                "relationships",
                Json::object([
                    ("added", relationships(&self.added_relationships)),
                    ("removed", relationships(&self.removed_relationships)),
                ]),
            ),
            (
                "notCompared",
                Json::object([
                    ("fields", Json::Array(skipped.collect())),
                    ("relationships", count(self.relationships_not_compared)),
                ]),
            ),
        ]);
        report.pretty(&[
            "components",
            "relationships",
            "notCompared",
            "added",
            "removed",
            "changed",
            "ambiguous",
            "field",
            "old",
            "new",
            "changes",
            "from",
            "type",
            "to",
            "id",
            "name",
            "version",
            "purl",
        ])
    }

    pub fn summary(&self) -> String {
        let mut out = String::new();
        let mut line = |text: String| {
            out.push_str(&one_line(&text));
            out.push('\n');
        };
        for component in &self.removed {
            line(format!("- {}", label(component)));
        }
        for component in &self.added {
            line(format!("+ {}", label(component)));
        }
        for changed in &self.changed {
            let has_new_version = changed.changes.iter().any(|c| c.field == Field::Version);
            let shown = changed.changes.iter();
            let is_same_package = changed
                .old
                .values
                .get(&Field::PackageUrl)
                .map(BTreeSet::len)
                == Some(1)
                && packages(changed.old) == packages(changed.new);
            let is_said =
                |c: &&Change| has_new_version && is_same_package && c.field == Field::PackageUrl;
            let shown = shown.filter(|c| !is_said(c));
            let changes = shown.map(Change::text);
            let changes: Vec<String> = changes.collect();
            line(format!("~ {}: {}", label(changed.old), changes.join("; ")));
        }
        for (old, new) in &self.ambiguous {
            let labels =
                |side: &[&Component]| side.iter().map(|c| label(c)).collect::<Vec<_>>().join(", ");
            line(format!("? {} -> {}", labels(old), labels(new)));
        }
        line(format!(
            "components: added={} removed={} changed={} ambiguous={}",
            self.added.len(),
            self.removed.len(),
            self.changed.len(),
            self.ambiguous.len()
        ));
        line(format!(
            "relationships: added={} removed={}",
            self.added_relationships.len(),
            self.removed_relationships.len()
        ));
        if !self.not_compared.is_empty() || self.relationships_not_compared > 0 {
            let fields = self.not_compared.iter();
            let mut parts: Vec<String> = fields
                .map(|(field, components)| format!("{}={components}", field.name()))
                .collect();
            if self.relationships_not_compared > 0 {
                parts.push(format!("relationships={}", self.relationships_not_compared));
            }
            line(format!("not compared: {}", parts.join(" ")));
        }
        out
    }
}
