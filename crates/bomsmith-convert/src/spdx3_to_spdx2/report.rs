use super::nodes::key;
use super::{Conversion, Loss, Synthesized};
use bomsmith_model::graph::Term;
use bomsmith_model::json::{Json, List};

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

fn loss(loss: &Loss) -> Json {
    Json::object([
        ("pattern", loss.kind.pattern().as_str().into()),
        ("location", node(&loss.node)),
        ("detail", loss.detail.as_str().into()),
    ])
}

fn synthesized(synthesized: &Synthesized) -> Json {
    Json::object([
        ("location", synthesized.place.to_json()),
        ("value", synthesized.value.as_str().into()),
        ("reason", synthesized.reason.as_str().into()),
    ])
}

fn sorted<T>(items: &[T], entry: fn(&T) -> Json) -> Vec<&T> {
    let mut items: Vec<(String, &T)> = items
        .iter()
        .map(|item| (entry(item).to_string(), item))
        .collect();
    items.sort_by(|a, b| a.0.cmp(&b.0));
    items.dedup_by(|a, b| a.0 == b.0);
    items.into_iter().map(|(_, item)| item).collect()
}

pub struct Report<'a> {
    pub losses: Vec<&'a Loss>,
    pub synthesized: Vec<&'a Synthesized>,
}

impl<'a> Report<'a> {
    pub fn new(conversion: &'a Conversion) -> Report<'a> {
        Report {
            losses: sorted(&conversion.losses, loss),
            synthesized: sorted(&conversion.synthesized, synthesized),
        }
    }

    pub fn lists(&self) -> Vec<List<'_>> {
        vec![
            (
                "losses",
                Box::new(self.losses.iter().map(|item| loss(item))),
            ),
            (
                "synthesized",
                Box::new(self.synthesized.iter().map(|item| synthesized(item))),
            ),
        ]
    }
}
