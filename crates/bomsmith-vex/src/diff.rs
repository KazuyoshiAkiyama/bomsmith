use std::collections::{BTreeMap, BTreeSet, HashSet};

use bomsmith_compare::{Sbom, one_line};
use bomsmith_model::graph::{Graph, Iri};
use bomsmith_model::json::{Json, Number};
use bomsmith_model::vocabulary::member;

use crate::claims::{About, Author, Claim, Claims, claims, text};

const TEXTS: [(&str, &str); 4] = [
    ("justification", "security_justificationType"),
    ("impactStatement", "security_impactStatement"),
    ("statusNotes", "security_statusNotes"),
    ("actionStatement", "security_actionStatement"),
];
const FIELDS: [&str; 5] = [
    "status",
    "justification",
    "impactStatement",
    "statusNotes",
    "actionStatement",
];

type Contents = BTreeMap<&'static str, String>;

struct Changed {
    old: usize,
    new: usize,
    fields: Vec<(&'static str, Option<String>, Option<String>)>,
}

pub struct Diff {
    claims: Claims,
    added: Vec<usize>,
    removed: Vec<usize>,
    changed: Vec<Changed>,
    only_time_changed: usize,
    equal: usize,
}

fn contents(graph: &Graph, claim: &Claim) -> Contents {
    let properties = &graph.nodes[&claim.statement];
    let texts = TEXTS.into_iter().filter_map(|(name, property)| {
        let text = text(properties, property)?;
        let justification = member("security_VexJustificationType", &text);
        Some((name, justification.map_or(text.clone(), str::to_owned)))
    });
    texts.chain([("status", claim.status.clone())]).collect()
}

pub fn diff(old: &Graph, new: &Graph, classes: &HashSet<Iri>) -> Diff {
    let graphs = [old, new];
    let sboms = graphs.map(|graph| Sbom::new(graph, classes));
    let claims = claims(&graphs, &sboms);
    let mut rows: BTreeMap<(&About, &BTreeSet<Author>), [Option<usize>; 2]> = BTreeMap::new();
    for (place, claim) in claims.claims.iter().enumerate() {
        let row = rows.entry((&claim.about, &claim.authors)).or_default();
        let newest = &mut row[claim.input_index];
        if newest.is_none_or(|known| claims.claims[known].time <= claim.time) {
            *newest = Some(place);
        }
    }
    let (mut added, mut removed, mut changed) = (Vec::new(), Vec::new(), Vec::new());
    let (mut only_time_changed, mut equal) = (0, 0);
    for row in rows.into_values() {
        let (old, new) = match row {
            [Some(old), Some(new)] => (old, new),
            [None, new] => {
                added.extend(new);
                continue;
            }
            [old, None] => {
                removed.extend(old);
                continue;
            }
        };
        let of = |place: usize| {
            let claim = &claims.claims[place];
            contents(graphs[claim.input_index], claim)
        };
        let (mut before, mut after) = (of(old), of(new));
        let fields = FIELDS.into_iter().filter_map(|field| {
            let (old, new) = (before.remove(field), after.remove(field));
            (old != new).then_some((field, old, new))
        });
        let fields: Vec<_> = fields.collect();
        if !fields.is_empty() {
            changed.push(Changed { old, new, fields });
        } else if claims.claims[old].time == claims.claims[new].time {
            equal += 1;
        } else {
            only_time_changed += 1;
        }
    }
    Diff {
        claims,
        added,
        removed,
        changed,
        only_time_changed,
        equal,
    }
}

impl Diff {
    pub fn report(&self, inputs: Vec<Json>) -> Json {
        let row = |place: &usize| Json::Object(self.claims.json(&self.claims.claims[*place]));
        let rows = |places: &[usize]| Json::Array(places.iter().map(row).collect());
        let changed = self.changed.iter().map(|changed| {
            let value = |text: &Option<String>| text.as_deref().map_or(Json::Null, Json::from);
            let fields = changed.fields.iter().map(|(field, old, new)| {
                Json::object([
                    ("field", (*field).into()),
                    ("old", value(old)),
                    ("new", value(new)),
                ])
            });
            Json::object([
                ("old", row(&changed.old)),
                ("new", row(&changed.new)),
                ("changes", Json::Array(fields.collect())),
            ])
        });
        let count = |count| Json::Number(Number::from_count(count));
        Json::object([
            ("added", rows(&self.added)),
            ("removed", rows(&self.removed)),
            ("changed", Json::Array(changed.collect())),
            ("onlyTimeChanged", count(self.only_time_changed)),
            ("equal", count(self.equal)),
            ("inputs", Json::Array(inputs)),
        ])
    }

    pub fn summary(&self) -> String {
        let mut out = String::new();
        let mut line = |text: String| {
            out.push_str(&one_line(&text));
            out.push('\n');
        };
        let said = |place: usize| {
            let claim = &self.claims.claims[place];
            let subject = self.claims.subject(claim);
            format!("{subject}: {} ({})", claim.status, claim.author())
        };
        for place in &self.removed {
            line(format!("- {}", said(*place)));
        }
        for place in &self.added {
            line(format!("+ {}", said(*place)));
        }
        for changed in &self.changed {
            let fields = changed.fields.iter().map(|(field, old, new)| {
                let shown = |text: &Option<String>| text.clone().unwrap_or("(none)".to_owned());
                format!("{field} {} -> {}", shown(old), shown(new))
            });
            let fields = fields.collect::<Vec<_>>().join("; ");
            let claim = &self.claims.claims[changed.new];
            let subject = self.claims.subject(claim);
            line(format!("~ {subject} ({}): {fields}", claim.author()));
        }
        line(format!(
            "claims: added={} removed={} changed={} onlyTimeChanged={} equal={}",
            self.added.len(),
            self.removed.len(),
            self.changed.len(),
            self.only_time_changed,
            self.equal
        ));
        out
    }
}
