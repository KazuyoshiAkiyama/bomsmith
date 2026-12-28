use super::{Conversion, Loss, Place};
use bomsmith_model::graph::key;
use bomsmith_model::json::{Json, List, Number};

pub const KEY_ORDER: [&str; 10] = [
    "losses",
    "synthesized",
    "pattern",
    "location",
    "detail",
    "node",
    "type",
    "from",
    "kind",
    "id",
];

impl Place {
    pub(crate) fn to_json(&self) -> Json {
        match self {
            Place::Field { owner, id, key } => {
                let mut place = vec![("kind", owner.name()), ("field", key)];
                if *owner != super::Owner::Document {
                    place.push(("id", id));
                }
                Json::Object(
                    place
                        .into_iter()
                        .map(|(key, value)| (key.to_owned(), value.into()))
                        .collect(),
                )
            }
            Place::Relationship(r) => Json::object([
                ("kind", "relationship".into()),
                ("spdxElementId", r.element.as_str().into()),
                ("relationshipType", r.kind.as_str().into()),
                ("relatedSpdxElement", r.related.as_str().into()),
            ]),
            Place::InputPath(path) => Json::object([
                ("kind", "input-path".into()),
                ("path", path.as_str().into()),
            ]),
            Place::InputLine(line) => Json::object([
                ("kind", "input-line".into()),
                ("line", Json::Number(Number::from_count(*line))),
            ]),
            Place::Input => Json::object([("kind", "input".into())]),
            Place::Structure => Json::object([("kind", "structure".into())]),
        }
    }
}

pub fn report<'a>(conversion: &'a Conversion, of_reader: &'a [Loss]) -> Vec<List<'a>> {
    let losses = conversion.losses.iter().chain(of_reader).map(|loss| {
        Json::object([
            ("pattern", loss.kind.pattern().as_str().into()),
            ("location", loss.place.to_json()),
            ("detail", loss.detail.as_str().into()),
        ])
    });
    let mut nodes: Vec<_> = conversion
        .synthesized
        .iter()
        .map(|(node, synthesized)| (key(node), synthesized))
        .collect();
    nodes.sort_by(|a, b| a.0.cmp(&b.0));
    let synthesized = nodes.into_iter().map(|(node, synthesized)| {
        Json::object([
            ("node", (&*node).into()),
            (
                "type",
                Json::Array(
                    synthesized
                        .types
                        .iter()
                        .map(|class| class.as_str().into())
                        .collect(),
                ),
            ),
            (
                "from",
                Json::Array(
                    synthesized
                        .origins
                        .iter()
                        .map(|place| place.to_json())
                        .collect(),
                ),
            ),
        ])
    });
    vec![
        ("losses", Box::new(losses)),
        ("synthesized", Box::new(synthesized)),
    ]
}
