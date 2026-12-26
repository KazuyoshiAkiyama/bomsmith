use super::Conversion;
use super::nodes::key;
use crate::graph::Term;
use crate::json::Json;

pub const KEY_ORDER: [&str; 10] = [
    "losses",
    "synthesized",
    "pattern",
    "location",
    "detail",
    "value",
    "reason",
    "kind",
    "id",
    "field",
];

fn node(term: &Term) -> Json {
    Json::object([("kind", "node".into()), ("id", (&*key(term)).into())])
}

fn sorted(entries: impl Iterator<Item = Json>) -> Json {
    let mut entries: Vec<(String, Json)> =
        entries.map(|entry| (entry.to_string(), entry)).collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries.dedup_by(|a, b| a.0 == b.0);
    Json::Array(entries.into_iter().map(|(_, entry)| entry).collect())
}

pub fn report(conversion: &Conversion) -> Json {
    let losses = conversion.losses.iter().map(|loss| {
        Json::object([
            ("pattern", loss.kind.pattern().as_str().into()),
            ("location", node(&loss.node)),
            ("detail", loss.detail.as_str().into()),
        ])
    });
    let synthesized = conversion.synthesized.iter().map(|synthesized| {
        Json::object([
            ("location", synthesized.place.to_json()),
            ("value", synthesized.value.as_str().into()),
            ("reason", synthesized.reason.as_str().into()),
        ])
    });
    Json::object([
        ("losses", sorted(losses)),
        ("synthesized", sorted(synthesized)),
    ])
}
