//! What an input states about itself as a whole. The merged SBOM keeps it only when every input states it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use bomsmith_model::graph::{Graph, Objects, Properties, Term, key};
use bomsmith_model::json::Json;
use bomsmith_model::vocabulary::{iri, short};

use crate::component::texts;
use crate::document::{
    NO_SBOM, NewDocument, is_a, literal, objects, remove_with_dependents, retain_objects, types,
};
use crate::merge::{content_of, created, field_name};

pub(crate) const WHOLE: [&str; 3] = ["software_sbomType", "externalIdentifier", "externalRef"];

/// The content of the output agrees with these statements of every input.
const STAY_TRUE: [&str; 2] = ["describes", "contains"];

const COMMENT_OF_CREATION: &str = "creationInfo";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Value {
    property: String,
    content: String,
}

/// The elements that say something about another element, and whether an element with more content refers to it too.
#[derive(Default)]
struct Followers {
    elements: Vec<Term>,
    has_other_user: bool,
}

#[derive(Default)]
pub(crate) struct OfInput {
    title: String,
    values: BTreeMap<Value, Json>,
    texts: BTreeSet<(Term, String, String)>,
    elements: BTreeMap<Term, Followers>,
}

pub(crate) struct Quoted {
    pub(crate) in_annotation: BTreeSet<String>,
    pub(crate) left_out: BTreeSet<String>,
}

impl OfInput {
    pub(crate) fn new(input: &Graph, texts: Vec<(Term, String, String)>) -> OfInput {
        let of_class = |class: &str| {
            let mut nodes = input.nodes.iter();
            nodes.find(|(_, properties)| is_a(properties, class))
        };
        let whole = of_class("SpdxDocument").or_else(|| of_class("software_Sbom"));
        let title = whole.map(|(node, properties)| {
            let id = key(node);
            let date = created(input, node).map(|date| format!(", created {date}"));
            let date = date.unwrap_or_default();
            match self::texts(properties, "name").next() {
                Some(name) => format!("{} ({id}{date})", Json::from(&*name)),
                None => format!("{id}{date}"),
            }
        });
        OfInput {
            title: title.unwrap_or_default(),
            texts: texts.into_iter().collect(),
            ..OfInput::default()
        }
    }

    pub(crate) fn names_of_texts(&self) -> impl Iterator<Item = String> {
        self.texts.iter().map(|(_, property, _)| property.clone())
    }

    pub(crate) fn add_values(&mut self, graph: &Graph, property: &str, values: &Objects) {
        for value in values.iter() {
            let content = content_of(graph, value);
            let property = property.to_owned();
            self.values
                .insert(Value { property, content }, json_of(graph, value));
        }
    }

    pub(crate) fn add_elements(
        &mut self,
        graph: &Graph,
        new: &NewDocument,
        new_name: &HashMap<Term, Term>,
    ) {
        let in_out = |node: &Term| new_name.get(node).unwrap_or(node).clone();
        for (node, properties) in &graph.nodes {
            if is_about(properties, |term| new.is_whole(term)) {
                let followers = followers(graph, node);
                let elements = followers.elements.iter().map(in_out).collect();
                let followers = Followers {
                    elements,
                    ..followers
                };
                self.elements.insert(in_out(node), followers);
            }
        }
    }
}

fn is_about(properties: &Properties, is_whole: impl Fn(&Term) -> bool) -> bool {
    let has = |property: &str| objects(properties, property).any(&is_whole);
    has("subject")
        || has("to")
        || (has("from") && !STAY_TRUE.contains(&&*relationship_type(properties)))
}

fn followers(graph: &Graph, element: &Term) -> Followers {
    let mut found = Followers::default();
    let mut known = HashSet::from([element]);
    loop {
        let mut is_changed = false;
        for (node, properties) in &graph.nodes {
            if known.contains(node) || matches!(node, Term::Blank(_)) {
                continue;
            }
            let is_known = |term: &Term| known.contains(term);
            let refers = |property: &str| objects(properties, property).any(is_known);
            let mut to = objects(properties, "to").peekable();
            let follows =
                refers("subject") || refers("from") || (to.peek().is_some() && to.all(is_known));
            if follows {
                known.insert(node);
                found.elements.push(node.clone());
                is_changed = true;
            }
        }
        if !is_changed {
            break;
        }
    }
    found.has_other_user = graph.nodes.iter().any(|(node, properties)| {
        let mut values = properties.iter().flat_map(|(_, objects)| objects.iter());
        !known.contains(node) && values.any(|value| known.contains(value))
    });
    found
}

/// Moves what only some inputs state about themselves into one annotation for each input.
pub(crate) fn quote(
    inputs: &[OfInput],
    is_sbom: &[bool],
    new: &NewDocument,
    out: &mut Graph,
) -> Vec<Quoted> {
    let of_sboms = inputs.iter().zip(is_sbom).filter(|(_, is_sbom)| **is_sbom);
    let deciding: Vec<&OfInput> = of_sboms.map(|(input, _)| input).collect();
    let of_all = |has: &dyn Fn(&OfInput) -> bool| deciding.iter().all(|input| has(input));
    let mut all_quoted = Vec::new();
    let mut lost = BTreeSet::new();
    let mut lost_values = BTreeSet::new();
    for input in inputs {
        let mut lines: BTreeSet<(String, String)> = BTreeSet::new();
        let mut left_out = BTreeSet::new();
        for (value, shown) in &input.values {
            if !of_all(&|other| other.values.contains_key(value)) {
                lines.insert((field_name(&iri(&value.property)), shown.to_string()));
                lost_values.insert(value);
            }
        }
        for text in &input.texts {
            let (node, property, value) = text;
            if value == NO_SBOM {
                left_out.insert(property.clone());
            } else if property != COMMENT_OF_CREATION && of_all(&|other| other.texts.contains(text))
            {
                out.insert(node, &iri(property), literal(value, "string"));
            } else {
                lines.insert((property.clone(), Json::from(&**value).to_string()));
            }
        }
        for (element, followers) in &input.elements {
            if of_all(&|other| other.elements.contains_key(element)) {
                continue;
            }
            lost.insert(element);
            for element in followers.elements.iter().chain([element]) {
                lines.extend(out.nodes.get(element).map(|properties| {
                    let name = match is_a(properties, "Annotation") {
                        true => "annotation",
                        false => "relationship",
                    };
                    let element = element_as_json(out, new, element, properties);
                    (name.to_owned(), element.to_string())
                }));
            }
            if followers.has_other_user {
                left_out.insert("reference to a quoted statement".to_owned());
            }
        }
        if !lines.is_empty() {
            let text = lines
                .iter()
                .map(|(name, value)| format!("\n- {name}: {value}"));
            let text = format!(
                "The input {} states this about itself, and not about the merged document:{}",
                input.title,
                String::from_iter(text)
            );
            new.annotate(&new.sbom, &text, out);
        }
        all_quoted.push(Quoted {
            in_annotation: lines.into_iter().map(|(name, _)| name).collect(),
            left_out,
        });
    }
    for property in WHOLE {
        for node in [&new.document, &new.sbom] {
            let Some(values) = out.nodes.get(node).and_then(|of| of.get(&iri(property))) else {
                continue;
            };
            let is_lost = |value: &Term| {
                let (property, content) = (property.to_owned(), content_of(out, value));
                lost_values.contains(&Value { property, content })
            };
            let found: HashSet<Term> = values.iter().filter(|v| is_lost(v)).cloned().collect();
            retain_objects(out, node, property, |value| !found.contains(value));
        }
    }
    let is_only_about_input = |element: &&Term| {
        let to = out.nodes.get(*element).map(|of| objects(of, "to"));
        let mut to = to.into_iter().flatten().peekable();
        let has_other = to.peek().is_some() && to.any(|to| !new.is_whole(to));
        let from = out.nodes.get(*element).map(|of| objects(of, "from"));
        !has_other || from.into_iter().flatten().any(|from| new.is_whole(from))
    };
    let (lost, shortened): (Vec<&Term>, Vec<&Term>) =
        lost.into_iter().partition(is_only_about_input);
    for element in shortened {
        retain_objects(out, element, "to", |to| !new.is_whole(to));
    }
    remove_with_dependents(out, lost.into_iter().cloned().collect());
    all_quoted
}

fn relationship_type(properties: &Properties) -> String {
    let kind = objects(properties, "relationshipType").next();
    kind.map(shown_iri).unwrap_or_default()
}

/// The entry of a vocabulary of SPDX without its prefix, and any other text as it is.
fn shown_iri(term: &Term) -> String {
    let id = key(term);
    let is_of_spdx = short(&id) != *id;
    let entry = id.rsplit('/').next().filter(|_| is_of_spdx);
    entry.unwrap_or(&id).to_owned()
}

const DEEPEST: usize = 8;

fn json_of(graph: &Graph, term: &Term) -> Json {
    let text = match graph.nodes.get(term) {
        Some(node) if matches!(term, Term::Blank(_)) => {
            return fields(graph, node, DEEPEST, &|_| false);
        }
        Some(node) => texts(node, "name").next(),
        None if matches!(term, Term::Iri(_)) => Some(shown_iri(term)),
        None => None,
    };
    Json::from(&*text.unwrap_or_else(|| key(term).into_owned()))
}

fn fields(
    graph: &Graph,
    node: &Properties,
    depth: usize,
    is_input: &dyn Fn(&Term) -> bool,
) -> Json {
    let mut all = bomsmith_model::json::Object::default();
    for (property, values) in node {
        let name = short(property);
        if ["type", "specVersion"].contains(&&*name) {
            continue;
        }
        let shown = values.in_insertion_order().into_iter().map(|value| {
            let inner = graph.nodes.get(value);
            match inner.filter(|_| matches!(value, Term::Blank(_)) && depth > 0) {
                _ if is_input(value) => Json::from("the input"),
                Some(inner) => fields(graph, inner, depth - 1, is_input),
                None if inner.is_some() && matches!(value, Term::Blank(_)) => Json::Null,
                None => json_of(graph, value),
            }
        });
        let mut shown = Vec::from_iter(shown);
        let value = match shown.len() {
            1 => shown.remove(0),
            _ => Json::Array(shown),
        };
        all.insert(name, value);
    }
    Json::Object(all)
}

fn element_as_json(
    graph: &Graph,
    new: &NewDocument,
    element: &Term,
    properties: &Properties,
) -> Json {
    let mut json = fields(graph, properties, DEEPEST, &|term| new.is_whole(term));
    if let Json::Object(all) = &mut json {
        all.insert("spdxId".to_owned(), Json::from(&*key(element)));
        let class = types(properties).map(shown_iri);
        let class = class.filter(|class| !["Annotation", "Relationship"].contains(&&**class));
        let class = Vec::from_iter(class).join(", ");
        if !class.is_empty() {
            all.insert("type".to_owned(), Json::from(&*class));
        }
    }
    json
}
