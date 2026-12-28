use std::collections::{BTreeMap, BTreeSet};

use bomsmith_model::graph::key;
use bomsmith_model::json::{Json, Number};

use crate::component::{Component, End, Field, Relationship, Sbom, Values};
use crate::identity::matches;

pub struct Change {
    pub field: Field,
    pub old: BTreeSet<String>,
    pub new: BTreeSet<String>,
}

impl Change {
    pub(crate) fn text(&self) -> String {
        let join = |values: &BTreeSet<String>| match values.len() {
            0 => "(none)".to_owned(),
            _ => Vec::from_iter(values.iter().map(String::as_str)).join(", "),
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
    pub added_relationships: Vec<Row<'s>>,
    pub removed_relationships: Vec<Row<'s>>,
    pub(crate) not_compared: NotCompared,
    pub(crate) relationships_not_compared: usize,
}

/// `None` is the document.
pub(crate) type Row<'s> = (Option<&'s Component>, String, Option<&'s Component>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Identity {
    Document,
    Both(usize),
    Old(usize),
    New(usize),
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
        if !is_one_format && (a.is_empty() || b.is_empty()) {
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
    let mut identity_of_new: Vec<Option<Identity>> = (0..new.components.len())
        .map(|b| Some(Identity::New(b)))
        .collect();
    let mut identity_of_old: Vec<Option<Identity>> = (0..old.components.len())
        .map(|a| Some(Identity::Old(a)))
        .collect();
    let mut not_compared = NotCompared::new();
    let mut changed = Vec::new();
    for (a, b) in found.new_of_old.iter().enumerate() {
        let Some(b) = *b else { continue };
        identity_of_old[a] = Some(Identity::Both(a));
        identity_of_new[b] = Some(Identity::Both(a));
        let (old, new) = (&old.components[a], &new.components[b]);
        let changes = changes(&old.values, &new.values, is_one_format, &mut not_compared);
        if !changes.is_empty() {
            changed.push(Changed { old, new, changes });
        }
    }
    for group in &found.ambiguous {
        group.old.iter().for_each(|a| identity_of_old[*a] = None);
        group.new.iter().for_each(|b| identity_of_new[*b] = None);
    }
    let of = |components: &'s [Component], places: &[usize]| -> Vec<&'s Component> {
        sorted(places.iter().map(|place| &components[*place]).collect())
    };
    let only = |components: &'s [Component], identities: &[Option<Identity>]| {
        let places = identities
            .iter()
            .enumerate()
            .filter_map(|(place, identity)| {
                matches!(identity, Some(Identity::Old(_) | Identity::New(_))).then_some(place)
            });
        of(components, &places.collect::<Vec<_>>())
    };
    let mut relationships_not_compared = 0;
    let mut identified = |relationships: &[Relationship], identities: &[Option<Identity>]| {
        let identity = |end: &End| match end {
            End::Document => Some(Identity::Document),
            End::Component(place) => identities[*place],
        };
        let mut rows = BTreeSet::new();
        for Relationship { from, kind, to } in relationships {
            match (identity(from), identity(to)) {
                (Some(from), Some(to)) => drop(rows.insert((from, kind.clone(), to))),
                _ => relationships_not_compared += 1,
            }
        }
        rows
    };
    let of_old = identified(&old.relationships, &identity_of_old);
    let of_new = identified(&new.relationships, &identity_of_new);
    let rows = |rows: Vec<&(Identity, String, Identity)>, is_added: bool| {
        let component = |identity: Identity| match identity {
            Identity::Document => None,
            Identity::Both(a) if is_added => new.components.get(found.new_of_old[a]?),
            Identity::Both(a) | Identity::Old(a) => old.components.get(a),
            Identity::New(b) => new.components.get(b),
        };
        let mut rows: Vec<Row> = rows
            .into_iter()
            .map(|(from, kind, to)| (component(*from), kind.clone(), component(*to)))
            .collect();
        rows.sort_by_cached_key(|(from, kind, to)| (from.map(order), kind.clone(), to.map(order)));
        rows
    };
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
        added: only(&new.components, &identity_of_new),
        removed: only(&old.components, &identity_of_old),
        changed,
        ambiguous,
        added_relationships: rows(of_new.difference(&of_old).collect(), true),
        removed_relationships: rows(of_old.difference(&of_new).collect(), false),
        not_compared,
        relationships_not_compared,
    }
}

type Order = (Option<String>, Option<String>, String);

fn order(component: &Component) -> Order {
    let value = |field| component.value(field).map(str::to_owned);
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
        .filter_map(|field| Some((field.name().to_owned(), component.value(field)?.into())));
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

fn texts(values: &BTreeSet<String>) -> Json {
    Json::Array(values.iter().map(|value| value.as_str().into()).collect())
}

fn count(count: usize) -> Json {
    Json::Number(Number::from_count(count))
}

/// A name with its version, for a person.
pub(crate) fn label(component: &Component) -> String {
    let id = key(&component.node);
    let name = component.value(Field::Name).unwrap_or(&id);
    match component.value(Field::Version) {
        Some(version) => format!("{name} {version}"),
        None => name.to_owned(),
    }
}

/// A line break or an escape of a terminal in a value must not look like a line of bomsmith.
pub(crate) fn one_line(text: &str) -> String {
    let characters = text.chars();
    characters
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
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
            let end = |end: &Option<&Component>| end.map_or("document".into(), row);
            let rows = rows.iter().map(|(from, kind, to)| {
                Json::object([
                    ("from", end(from)),
                    ("type", kind.as_str().into()),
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

    /// One line for each component, and then the counts.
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
            let shown = shown.filter(|c| !(has_new_version && c.field == Field::PackageUrl));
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
