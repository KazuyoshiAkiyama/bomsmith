use std::cmp::Ordering;

use super::loss_kind::LossKind;
use super::nodes::{key, sorted};
use super::{Conversion, Loss, LostCreators, Synthesized};
use bomsmith_model::graph::Term;
use bomsmith_model::json::{Json, List, cmp_quoted};

pub const KEY_ORDER: [&str; 12] = [
    "losses",
    "synthesized",
    "pattern",
    "location",
    "detail",
    "details",
    "value",
    "reason",
    "kind",
    "id",
    "ids",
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

fn lost_creators(lost: &LostCreators) -> Json {
    let texts = |texts: Vec<String>| Json::Array(texts.into_iter().map(Json::Text).collect());
    let ids = lost.annotations.iter().map(|node| key(node).into_owned());
    let location = Json::object([("kind", "nodes".into()), ("ids", texts(sorted(ids)))]);
    let pattern = LossKind::UnsupportedProperty.pattern();
    Json::object([
        ("pattern", pattern.as_str().into()),
        ("location", location),
        ("details", texts(lost.details.clone())),
    ])
}

fn synthesized(synthesized: &Synthesized) -> Json {
    Json::object([
        ("location", synthesized.place.to_json()),
        ("value", synthesized.value.as_str().into()),
        ("reason", synthesized.reason.as_str().into()),
    ])
}

fn in_order_of_text(a: &Loss, b: &Loss) -> Ordering {
    cmp_quoted(&a.detail, &b.detail)
        .then_with(|| cmp_quoted(&key(&a.node), &key(&b.node)))
        .then_with(|| cmp_quoted(&a.kind.pattern(), &b.kind.pattern()))
}

fn sorted_losses(losses: &[Loss]) -> Vec<&Loss> {
    let mut losses: Vec<&Loss> = losses
        .iter()
        .filter(|loss| !loss.is_reported_with_creation_info)
        .collect();
    losses.sort_by(|a, b| in_order_of_text(a, b));
    losses.dedup_by(|a, b| in_order_of_text(a, b).is_eq());
    losses
}

fn sorted_synthesized(items: &[Synthesized]) -> Vec<&Synthesized> {
    let texts = items
        .iter()
        .map(|item| (synthesized(item).to_string(), item));
    let mut items: Vec<(String, &Synthesized)> = texts.collect();
    items.sort_by(|a, b| a.0.cmp(&b.0));
    items.dedup_by(|a, b| a.0 == b.0);
    items.into_iter().map(|(_, item)| item).collect()
}

pub struct Report<'a> {
    losses: Vec<&'a Loss>,
    lost_creators: Vec<Json>,
    pub synthesized: Vec<&'a Synthesized>,
}

impl<'a> Report<'a> {
    pub fn new(conversion: &'a Conversion) -> Report<'a> {
        let mut lost_creators: Vec<Json> =
            conversion.lost_creators.iter().map(lost_creators).collect();
        lost_creators.sort_by_cached_key(Json::to_string);
        Report {
            lost_creators,
            losses: sorted_losses(&conversion.losses),
            synthesized: sorted_synthesized(&conversion.synthesized),
        }
    }

    pub fn loss_count(&self) -> usize {
        self.losses.len() + self.lost_creators.len()
    }

    pub fn lists(&self) -> Vec<List<'_>> {
        vec![
            (
                "losses",
                Box::new(
                    (self.losses.iter().map(|item| loss(item)))
                        .chain(self.lost_creators.iter().cloned()),
                ),
            ),
            (
                "synthesized",
                Box::new(self.synthesized.iter().map(|item| synthesized(item))),
            ),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn losses_have_the_order_of_their_json_texts() {
        let texts = ["", "a", "a b", "a!", "a\"", "a\\", "a\n", "ab", "é"];
        let nodes = texts.iter().flat_map(|text| {
            let text: &str = text;
            [Term::Iri(text.into()), Term::Blank(text.into())]
        });
        let losses: Vec<Loss> = nodes
            .flat_map(|node| texts.map(|detail| (node.clone(), detail)))
            .flat_map(|(node, detail)| {
                let kinds = [LossKind::UnsupportedProperty, LossKind::NodeIri];
                kinds.map(|kind| Loss {
                    kind,
                    node: node.clone(),
                    detail: detail.to_owned(),
                    property: None,
                    unplaced: None,
                    is_reported_with_creation_info: false,
                })
            })
            .collect();
        let text = |item: &Loss| loss(item).to_string();
        for (a, b) in losses
            .iter()
            .flat_map(|a| losses.iter().map(move |b| (a, b)))
        {
            assert_eq!(in_order_of_text(a, b), text(a).cmp(&text(b)), "{a:?} {b:?}");
        }
    }
}
